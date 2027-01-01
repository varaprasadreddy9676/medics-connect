using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Globalization;
using DeviceConnect.Consumer.RelayReference;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Receipts;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;
using Npgsql;

internal sealed record CaptureCorrectionHandoff(Guid HandoffId, byte[] Representation);

internal sealed record CaptureCorrectionApplication(Guid ApplicationReceiptId, string EvidenceSha256, Guid CloudAcceptanceId);

internal sealed class CaptureCorrectionDelivery : IDisposable
{
    private sealed record Delivered(CanonicalCaptureEventV2 Event, Guid HandoffId, Guid AttemptId, byte[] Representation);

    private readonly RelayStore relay;
    private readonly Guid tenant;
    private readonly Guid facility;
    private readonly Guid relayId;
    private readonly Guid route;
    private readonly Guid destination;
    private readonly long grantEpoch = 1;
    private readonly string stateDirectory;
    private readonly X509Certificate2 targetSigner;
    private readonly X509Certificate2 relayClient;
    private readonly Dictionary<Guid, Delivered> delivered = [];
    private CanonicalCaptureEventV2? original;
    private CanonicalCaptureEventV2? correction;
    private bool disposed;

    internal CaptureCorrectionDelivery(NpgsqlDataSource database, Guid tenant, Guid facility, Guid relay,
        Guid route, Guid destination)
    {
        this.relay = new RelayStore(database);
        this.tenant = tenant;
        this.facility = facility;
        relayId = relay;
        this.route = route;
        this.destination = destination;
        if (tenant == Guid.Empty || facility == Guid.Empty || relay == Guid.Empty || route == Guid.Empty || destination == Guid.Empty)
            throw new ArgumentException("A complete relay scope is required.");

        var directory = Directory.CreateTempSubdirectory("dc-capture-correction-");
        stateDirectory = directory.FullName;
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(stateDirectory, PrivateFiles.ReadWrite | UnixFileMode.UserExecute);
        targetSigner = SigningCertificate();
        relayClient = ClientCertificate();
        TargetSignerSha256 = WireJson.Sha256(targetSigner.RawData);
        RelayClientFingerprint = WireJson.Sha256(relayClient.RawData);
        RelayPublicKeySha256 = RelayTargetProof.PublicKeySha256(relayClient);
    }

    internal string TargetSignerSha256 { get; }
    internal string RelayClientFingerprint { get; }
    internal string RelayPublicKeySha256 { get; }

    internal async Task<CanonicalCaptureEventV2> ReadEventAsync(long after, int revision, CancellationToken ct)
    {
        ThrowIfDisposed();
        if (revision is not (1 or 2) || after < 0)
            throw new ArgumentOutOfRangeException(nameof(revision));
        var feedResult = await relay.FeedAsync(RelayClientFingerprint, Grant, route, after, 1, ct);
        if (Status(feedResult) != StatusCodes.Status200OK ||
            Value<CanonicalCaptureFeedV2>(feedResult) is not { SchemaVersion: "2.0", Items.Length: 1, HasMore: false } feed)
            throw new InvalidDataException("The real relay feed did not return exactly one revision.");
        var item = feed.Items[0];
        if (item.Revision != revision || item.Cursor != (after + 1).ToString(CultureInfo.InvariantCulture) ||
            !item.IsDeliverableFor(destination))
            throw new InvalidDataException("The real relay feed returned an unexpected capture revision.");
        if (revision == 1)
        {
            if (original is not null || item.EventType != CanonicalCaptureEventV2.EligibleEventType)
                throw new InvalidDataException("The original relay revision was already pinned or is not eligible.");
            original = item;
        }
        else if (original is null || correction is not null || item.EventType != CanonicalCaptureEventV2.CorrectedEventType ||
            item.ResultId != original.ResultId || item.DestinationId != original.DestinationId)
            throw new InvalidDataException("The correction is not the next revision of the pinned result.");
        else
            correction = item;
        return item;
    }

    internal async Task<CaptureCorrectionHandoff> HandoffAsync(CanonicalCaptureEventV2 item, CancellationToken ct)
    {
        ThrowIfDisposed();
        if (item.DestinationId != destination || !item.IsDeliverableFor(destination) ||
            (item.Revision == 1 && original != item) || (item.Revision == 2 && correction != item) ||
            item.Revision is not (1 or 2))
            throw new InvalidDataException("The event is outside the relay fixture scope.");

        var representationResult = await relay.RepresentationAsync(RelayClientFingerprint, Grant, route, item.EventId, ct);
        if (representationResult is not FileContentHttpResult file ||
            item.ReadDeliverableRepresentation(file.FileContents.ToArray()) is null)
            throw new InvalidDataException("The real relay representation failed the event digest or revision check.");

        var representation = file.FileContents.ToArray();
        var handoffId = Guid.NewGuid();
        var request = new RelayHandoffRequestV2("2.0", handoffId, item.ResultId, item.Revision,
            item.RepresentationSha256, item.Cursor);
        var handoffResult = await relay.HandoffAsync(RelayClientFingerprint, Grant, route, item.EventId, request, ct);
        if (Status(handoffResult) != StatusCodes.Status201Created ||
            Value<RelayCloudHandoffAcceptanceV2>(handoffResult) is not
                { SchemaVersion: "2.0", State: "RELAY_ACCEPTED" } acceptance || acceptance.EventId != item.EventId ||
            acceptance.HandoffId != handoffId)
            throw new InvalidDataException("The real relay did not durably accept the capture handoff.");

        var attemptId = Guid.NewGuid();
        delivered.Add(item.EventId, new(item, handoffId, attemptId, representation));
        return new(handoffId, representation);
    }

    internal async Task<CaptureCorrectionApplication> ApplyAsync(CanonicalCaptureEventV2 item, Guid handoffId,
        byte[] exactRepresentation, CancellationToken ct)
    {
        ThrowIfDisposed();
        if (!delivered.TryGetValue(item.EventId, out var staged) || staged.Event != item || staged.HandoffId != handoffId ||
            !staged.Representation.AsSpan().SequenceEqual(exactRepresentation) ||
            WireJson.Sha256(exactRepresentation) != item.RepresentationSha256 || original is null ||
            (item.Revision == 2 && correction != item))
            throw new InvalidDataException("Only exact bytes from this helper's durable relay handoff can be applied.");

        var options = new ReceiverOptions("2.0", true, tenant, facility, relayId, route, destination,
            grantEpoch.ToString(CultureInfo.InvariantCulture), original.EventId, item.ResultId,
            original.RepresentationSha256, RelayClientFingerprint, new string('f', 64), TargetSignerSha256,
            RelayPublicKeySha256, stateDirectory, IPAddress.Loopback.ToString(), 8457,
            WireJson.Utc(DateTimeOffset.UtcNow.AddHours(1)), null,
            correction is null ? null : new ReceiverCorrectionOptions(correction.EventId, correction.RepresentationSha256));
        var receiver = new ReceiverStore(options, targetSigner);
        var idempotency = RelayTargetReceiptV2.ExpectedIdempotencyKey(tenant, facility, route, destination, item.EventId);
        var slot = options.Slot(item.EventId) ?? throw new InvalidDataException("The event is not a configured receiver revision.");
        var transport = new TransportSubmission(item.EventId, handoffId, staged.AttemptId, idempotency);
        if (receiver.Stage(transport, slot, exactRepresentation) is null)
            throw new InvalidDataException("The receiving application refused the exact handed-off revision.");
        var exactEvidence = receiver.CommitApplication(item.EventId)
            ?? throw new InvalidDataException("The receiving application did not commit an application receipt.");
        if (receiver.Stage(transport, slot, exactRepresentation) is null ||
            receiver.CommitApplication(item.EventId) is not { } replay || !replay.AsSpan().SequenceEqual(exactEvidence))
            throw new InvalidDataException("The receiving application did not retain exact replay evidence.");

        var submission = RelayTargetReceiptSubmissionV2.Decode(exactEvidence)
            ?? throw new InvalidDataException("The receiver emitted a noncanonical detached proof.");
        var proof = RelayTargetProof.Verify(submission, TargetSignerSha256, RelayPublicKeySha256, DateTimeOffset.UtcNow)
            ?? throw new InvalidDataException("The receiver emitted an invalid target signature.");
        var applicationResult = await relay.ApplicationReceiptAsync(RelayClientFingerprint, RelayPublicKeySha256,
            Grant, route, item.EventId, submission, ct);
        if (Status(applicationResult) != StatusCodes.Status201Created ||
            Value<RelayTargetReceiptAcceptanceV2>(applicationResult) is not
                { SchemaVersion: "2.0", State: "APPLICATION_RECEIPT_RECORDED" } acceptance ||
            acceptance.EventId != item.EventId || acceptance.ApplicationReceiptId != proof.ApplicationReceiptId ||
            acceptance.AuthenticatedEvidenceSha256 != WireJson.Sha256(exactEvidence))
            throw new InvalidDataException("The cloud relay did not retain the exact application evidence.");

        var replayResult = await relay.ApplicationReceiptAsync(RelayClientFingerprint, RelayPublicKeySha256,
            Grant, route, item.EventId, submission, ct);
        if (Status(replayResult) != StatusCodes.Status200OK || Value<RelayTargetReceiptAcceptanceV2>(replayResult) != acceptance)
            throw new InvalidDataException("The cloud relay exact replay changed its application acceptance.");
        return new(proof.ApplicationReceiptId, acceptance.AuthenticatedEvidenceSha256, acceptance.CloudAcceptanceId);
    }

    private RelayGrantExpectation Grant => new(relayId, grantEpoch);

    private static int Status(IResult result) =>
        (result as IStatusCodeHttpResult)?.StatusCode ?? StatusCodes.Status200OK;

    private static T? Value<T>(IResult result) where T : class => (result as IValueHttpResult)?.Value as T;

    private static X509Certificate2 SigningCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Capture correction target", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(4));
    }

    private static X509Certificate2 ClientCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Capture correction relay", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            [new Oid("1.3.6.1.5.5.7.3.2")], true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(4));
    }

    private void ThrowIfDisposed()
    {
        if (disposed)
            throw new ObjectDisposedException(nameof(CaptureCorrectionDelivery));
    }

    public void Dispose()
    {
        if (disposed)
            return;
        disposed = true;
        targetSigner.Dispose();
        relayClient.Dispose();
        Directory.Delete(stateDirectory, recursive: true);
    }
}
