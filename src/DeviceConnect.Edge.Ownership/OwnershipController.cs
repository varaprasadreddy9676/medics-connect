using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Edge.Ownership;

public sealed class OwnershipController(
    OwnershipScope expectedScope,
    string lockDirectory,
    OwnershipLedger ledger,
    OwnershipAuthority assignmentAuthority,
    OwnershipAuthority freshnessAuthority,
    TimeProvider clock)
{
    private static readonly TimeSpan ChallengeLifetime = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan ClockTolerance = TimeSpan.FromSeconds(3);
    private readonly object gate = new();
    private Challenge? challenge;

    public Guid IssueOnlineChallenge()
    {
        lock (gate)
        {
            challenge = new Challenge(Guid.NewGuid(), clock.GetTimestamp());
            return challenge.Id;
        }
    }

    public AuthorizedOwnership Open(SignedOwnershipDocument grantDocument, SignedOwnershipDocument proofDocument,
        Func<IPhysicalOwnershipSession> openTransport)
    {
        ArgumentNullException.ThrowIfNull(openTransport);
        lock (gate)
        {
            var (grant, checkpoint, timestamp, deadline) = VerifyFreshGrant(grantDocument, proofDocument);

            var ownershipLock = ProcessHeldDeviceLock.Acquire(lockDirectory, expectedScope.PhysicalFingerprint);
            IPhysicalOwnershipSession? transport = null;
            try
            {
                ledger.Record(checkpoint);
                transport = openTransport();
                var observation = transport.Observe();
                if (!ValidPhysicalObservation(observation, grant))
                    throw new OwnershipRefusedException("OWNERSHIP_PHYSICAL_EVIDENCE_INVALID");
                return new AuthorizedOwnership(clock, ledger, ownershipLock, transport, grant, observation.SessionId,
                    checkpoint, timestamp, deadline, ClockTolerance);
            }
            catch
            {
                try
                {
                    transport?.Dispose();
                }
                finally
                {
                    ownershipLock.Dispose();
                }
                throw;
            }
        }
    }

    public void VerifyReplacement(SignedOwnershipDocument grantDocument, SignedOwnershipDocument proofDocument)
    {
        lock (gate)
        {
            var (_, checkpoint, _, _) = VerifyFreshGrant(grantDocument, proofDocument);
            ledger.VerifyReplacement(checkpoint);
        }
    }

    private (OwnershipGrant Grant, OwnershipLedgerEntry Checkpoint, long Timestamp, DateTimeOffset Deadline)
        VerifyFreshGrant(SignedOwnershipDocument grantDocument, SignedOwnershipDocument proofDocument)
    {
        var issued = challenge;
        challenge = null;
        var wall = clock.GetUtcNow().ToUniversalTime();
        var timestamp = clock.GetTimestamp();
        if (issued is null)
            throw new OwnershipRefusedException("OWNERSHIP_FRESH_CHALLENGE_REQUIRED");
        var age = clock.GetElapsedTime(issued.IssuedTimestamp, timestamp);
        if (age < TimeSpan.Zero || age >= ChallengeLifetime)
            throw new OwnershipRefusedException("OWNERSHIP_FRESH_CHALLENGE_REQUIRED");

        var grantBytes = Snapshot(grantDocument);
        string digest = WireJson.Sha256(grantBytes.Content);
        var grant = assignmentAuthority.Verify<OwnershipGrant>(grantBytes, OwnershipAuthorityRole.Assignment, wall);
        var proof = freshnessAuthority.Verify<OwnershipFreshnessProof>(Snapshot(proofDocument),
            OwnershipAuthorityRole.Freshness, wall);
        if (!grant.IsValid() || !expectedScope.IsValid() || grant.Scope != expectedScope ||
            proof is not { SchemaVersion: "2.0", Active: true } || proof.ChallengeId != issued.Id ||
            proof.GatewayId != expectedScope.GatewayId || proof.GrantSha256 != digest ||
            proof.TrustEpoch != grant.TrustEpoch || proof.TrustedUtc.Offset != TimeSpan.Zero ||
            proof.TrustExpiresAtUtc.Offset != TimeSpan.Zero ||
            (proof.TrustedUtc - wall).Duration() >= ClockTolerance)
            throw new OwnershipRefusedException("OWNERSHIP_GRANT_OR_FRESHNESS_INVALID");

        var trusted = Later(wall, proof.TrustedUtc);
        var deadline = Earlier(Earlier(proof.TrustExpiresAtUtc, grant.ExpiresAtUtc),
            Earlier(assignmentAuthority.TrustExpiresAtUtc, freshnessAuthority.TrustExpiresAtUtc));
        if (trusted < grant.ActivatesAtUtc || trusted >= deadline)
            throw new OwnershipRefusedException("OWNERSHIP_EXPIRED_OR_INACTIVE");

        return (grant, new OwnershipLedgerEntry(grant.Scope, grant.AssignmentId, grant.Generation, digest,
            grant.TrustEpoch, wall, trusted), timestamp, deadline);
    }

    internal static bool ValidPhysicalObservation(PhysicalObservation evidence, OwnershipGrant grant) =>
        evidence is { Connected: true } && evidence.SessionId != Guid.Empty &&
        evidence.Fingerprint == grant.Scope.PhysicalFingerprint &&
        evidence.Assurance == (grant.SyntheticOnly ? PhysicalAssurance.SyntheticExclusive : PhysicalAssurance.ExclusiveDeviceSession);

    private static SignedOwnershipDocument Snapshot(SignedOwnershipDocument document)
    {
        if (document.Content.Length is < 1 or > 16_384 || document.DetachedCms.Length is < 256 or > 32_768)
            throw new OwnershipRefusedException("SIGNED_DOCUMENT_INVALID");
        return new SignedOwnershipDocument(document.Content.ToArray(), document.DetachedCms.ToArray());
    }

    private static DateTimeOffset Earlier(DateTimeOffset left, DateTimeOffset right) => left < right ? left : right;
    internal static DateTimeOffset Later(DateTimeOffset left, DateTimeOffset right) => left > right ? left : right;
    private sealed record Challenge(Guid Id, long IssuedTimestamp);
}

public sealed class AuthorizedOwnership : IDisposable
{
    private readonly TimeProvider clock;
    private readonly OwnershipLedger ledger;
    private readonly ProcessHeldDeviceLock ownershipLock;
    private readonly IPhysicalOwnershipSession transport;
    private readonly OwnershipGrant grant;
    private readonly DateTimeOffset absoluteDeadline;
    private readonly DateTimeOffset offlineDeadline;
    private readonly DateTimeOffset wallAtOpen;
    private readonly DateTimeOffset trustedAtOpen;
    private readonly TimeSpan clockTolerance;
    private readonly long timestampAtOpen;
    private readonly object gate = new();
    private OwnershipLedgerEntry checkpoint;
    private TimeSpan elapsedAtLastPermit;
    private bool offline;
    private string? holdCode;

    internal AuthorizedOwnership(TimeProvider clock, OwnershipLedger ledger, ProcessHeldDeviceLock ownershipLock,
        IPhysicalOwnershipSession transport, OwnershipGrant grant, Guid physicalSessionId,
        OwnershipLedgerEntry checkpoint, long timestampAtOpen, DateTimeOffset absoluteDeadline, TimeSpan clockTolerance)
    {
        this.clock = clock;
        this.ledger = ledger;
        this.ownershipLock = ownershipLock;
        this.transport = transport;
        this.grant = grant;
        this.checkpoint = checkpoint;
        PhysicalSessionId = physicalSessionId;
        this.timestampAtOpen = timestampAtOpen;
        this.absoluteDeadline = absoluteDeadline;
        this.clockTolerance = clockTolerance;
        wallAtOpen = checkpoint.WallHighWaterUtc;
        trustedAtOpen = checkpoint.TrustedHighWaterUtc;
        offlineDeadline = trustedAtOpen.AddSeconds(grant.OfflineReceiveSeconds);
    }

    public Guid PhysicalSessionId { get; }
    public Guid AssignmentId => grant.AssignmentId;
    public long Generation => grant.Generation;

    public void MarkCloudDisconnected()
    {
        lock (gate)
            offline = true;
    }

    public void MarkTimeUncertain()
    {
        lock (gate)
            Hold("OWNERSHIP_CLOCK_UNCERTAIN");
    }

    public void MarkTrustRevoked()
    {
        lock (gate)
            Hold("OWNERSHIP_TRUST_REVOKED");
    }

    public OwnershipPermit Permit(AcquisitionOperation operation, DurableCaptureCommit? commit = null)
    {
        lock (gate)
        {
            if (holdCode is { } reason)
                return OwnershipPermit.Hold(reason);

            var elapsed = clock.GetElapsedTime(timestampAtOpen, clock.GetTimestamp());
            var wall = clock.GetUtcNow().ToUniversalTime();
            if (elapsed < elapsedAtLastPermit || wall < checkpoint.WallHighWaterUtc ||
                (wall - wallAtOpen - elapsed).Duration() > clockTolerance)
                return Hold("OWNERSHIP_CLOCK_UNCERTAIN");

            var trusted = OwnershipController.Later(wall, trustedAtOpen + elapsed);
            if (trusted >= absoluteDeadline || (offline && trusted >= offlineDeadline))
                return Hold("OWNERSHIP_LEASE_EXPIRED");

            try
            {
                var evidence = transport.Observe();
                if (evidence.SessionId != PhysicalSessionId || !OwnershipController.ValidPhysicalObservation(evidence, grant))
                    return Hold("OWNERSHIP_PHYSICAL_EVIDENCE_LOST");

                var denied = Denial(operation, commit);
                if (denied is not null)
                    return OwnershipPermit.Hold(denied);

                var current = checkpoint with { WallHighWaterUtc = wall, TrustedHighWaterUtc = trusted };
                ledger.Record(current);
                checkpoint = current;
                elapsedAtLastPermit = elapsed;
                return OwnershipPermit.Allow();
            }
            catch (OwnershipRefusedException error)
            {
                return Hold(error.Code);
            }
            catch (Exception error) when (error is IOException or SqliteException or UnauthorizedAccessException)
            {
                return Hold("OWNERSHIP_STORAGE_OR_TRANSPORT_UNAVAILABLE");
            }
        }
    }

    public void Dispose()
    {
        lock (gate)
            Hold("OWNERSHIP_CLOSED");
    }

    private string? Denial(AcquisitionOperation operation, DurableCaptureCommit? commit)
    {
        switch (operation)
        {
            case AcquisitionOperation.Receive:
                return null;
            case AcquisitionOperation.AcknowledgeDurableFrame:
                if (!grant.Capabilities.HasFlag(AcquisitionCapability.DurableFrameAcknowledgement) ||
                    (offline && !grant.OfflineDurableAcknowledgements))
                    return "OWNERSHIP_ACK_NOT_GRANTED";
                return commit is not null && commit.RawId != Guid.Empty && commit.AssignmentId == grant.AssignmentId &&
                    commit.Generation == grant.Generation && commit.PhysicalSessionId == PhysicalSessionId
                    ? null
                    : "OWNERSHIP_DURABLE_COMMIT_REQUIRED";
            case AcquisitionOperation.ActiveCaptureCommand:
                return !offline && grant.Capabilities.HasFlag(AcquisitionCapability.ActiveCaptureCommand)
                    ? null
                    : "OWNERSHIP_ACTIVE_CAPTURE_NOT_GRANTED";
            default:
                return "OWNERSHIP_OPERATION_NOT_GRANTED";
        }
    }

    private OwnershipPermit Hold(string reason)
    {
        if (holdCode is not null)
            return OwnershipPermit.Hold(holdCode);

        holdCode = reason;
        try
        {
            transport.Dispose();
        }
        finally
        {
            ownershipLock.Dispose();
        }

        return OwnershipPermit.Hold(reason);
    }
}
