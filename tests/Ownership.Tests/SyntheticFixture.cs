using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Ownership;

namespace DeviceConnect.Ownership.Tests;

internal sealed class SyntheticFixture : IDisposable
{
    internal DirectoryInfo Directory { get; } = System.IO.Directory.CreateTempSubdirectory("dc-own-");
    internal TestClock Clock { get; } = new();
    internal X509Certificate2 Signer { get; }
    internal readonly OwnershipScope Scope = new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
        Guid.NewGuid(), new string('a', 64), new string('b', 64));

    internal SyntheticFixture()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Synthetic ownership test only", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        Signer = request.CreateSelfSigned(Clock.GetUtcNow().AddDays(-1), Clock.GetUtcNow().AddDays(1));
    }

    internal OwnershipAuthority Authority(OwnershipAuthorityRole role) =>
        new(role, WireJson.Sha256(Signer.RawData), Clock.GetUtcNow().AddHours(8), Revoked: false);

    internal SignedOwnershipDocument Sign<T>(T document)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(document, WireJson.Options);
        var cms = new SignedCms(new ContentInfo(bytes), detached: true);
        var signer = new CmsSigner(Signer)
        {
            IncludeOption = X509IncludeOption.EndCertOnly,
            DigestAlgorithm = new Oid("2.16.840.1.101.3.4.2.1")
        };
        cms.ComputeSignature(signer, silent: true);
        return new SignedOwnershipDocument(bytes, cms.Encode());
    }

    internal AuthenticatedFileOwnershipAnchor CreateAnchor()
    {
        var anchor = new AuthenticatedFileOwnershipAnchor(Path.Combine(Directory.FullName, "authenticated-anchor"),
            Guid.NewGuid(), RandomNumberGenerator.GetBytes(32));
        anchor.ProvisionNew();
        return anchor;
    }

    internal OwnershipController Controller(OwnershipLedger ledger) =>
        new(Scope, Directory.FullName, ledger, Authority(OwnershipAuthorityRole.Assignment),
            Authority(OwnershipAuthorityRole.Freshness), Clock);

    internal OwnershipGrant Grant(long generation = 1, bool synthetic = true, int offlineSeconds = 15,
        bool offlineAck = false) => new("2.0", Guid.NewGuid(), Scope, Guid.NewGuid(), generation, new string('c', 64), 1,
        Clock.GetUtcNow().AddMinutes(-1), Clock.GetUtcNow().AddHours(1), offlineSeconds,
        AcquisitionCapability.PassiveReceive | AcquisitionCapability.DurableFrameAcknowledgement |
            AcquisitionCapability.ActiveCaptureCommand, offlineAck, synthetic);

    internal AuthorizedOwnership Open(OwnershipController controller, OwnershipGrant grant, SyntheticTransport transport)
    {
        var (document, proof) = Authorize(controller, grant);
        return controller.Open(document, proof, () => transport);
    }

    internal (SignedOwnershipDocument Assignment, SignedOwnershipDocument Freshness) Authorize(
        OwnershipController controller, OwnershipGrant grant)
    {
        var challenge = controller.IssueOnlineChallenge();
        var bytes = Sign(grant);
        return (bytes, Sign(new OwnershipFreshnessProof("2.0", challenge, grant.Scope.GatewayId,
            WireJson.Sha256(bytes.Content), grant.TrustEpoch, Clock.GetUtcNow(), Clock.GetUtcNow().AddMinutes(30), true)));
    }

    internal SyntheticTransport Transport() => new(new PhysicalObservation(Guid.NewGuid(), Scope.PhysicalFingerprint,
        PhysicalAssurance.SyntheticExclusive, Connected: true));

    public void Dispose()
    {
        Signer.Dispose();
        Directory.Delete(recursive: true);
    }
}

internal sealed class TestClock : TimeProvider
{
    private DateTimeOffset wall = new(2027, 1, 1, 8, 0, 0, TimeSpan.Zero);
    private long timestamp;

    public override DateTimeOffset GetUtcNow() => wall;
    public override long GetTimestamp() => timestamp;
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    internal void Advance(TimeSpan duration)
    {
        wall += duration;
        timestamp += duration.Ticks;
    }

    internal void MoveWall(TimeSpan duration) => wall += duration;
}

internal sealed class SyntheticTransport(PhysicalObservation initial) : IPhysicalOwnershipSession
{
    internal PhysicalObservation Observation { get; set; } = initial;
    internal bool Closed { get; private set; }
    public PhysicalObservation Observe() => Observation;
    public void Dispose() => Closed = true;
}
