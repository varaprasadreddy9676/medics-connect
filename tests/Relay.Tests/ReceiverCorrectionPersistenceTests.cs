using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Consumer.RelayReference;
using DeviceConnect.Contracts;
using DeviceConnect.Relay.Receipts;
using Microsoft.Data.Sqlite;
using Xunit;

namespace DeviceConnect.Relay.Tests;

public sealed class ReceiverCorrectionPersistenceTests : IDisposable
{
    private readonly string directory = Directory.CreateTempSubdirectory("dc-receiver-correction-").FullName;
    private readonly Guid tenant = Guid.NewGuid();
    private readonly Guid facility = Guid.NewGuid();
    private readonly Guid relay = Guid.NewGuid();
    private readonly Guid route = Guid.NewGuid();
    private readonly Guid destination = Guid.NewGuid();
    private readonly Guid result = Guid.NewGuid();
    private readonly Guid originalEvent = Guid.NewGuid();
    private readonly Guid correctionEvent = Guid.NewGuid();
    private readonly Guid contextId = Guid.NewGuid();
    private readonly Guid issuanceId = Guid.NewGuid();
    private readonly Guid deviceSessionId = Guid.NewGuid();
    private readonly Guid gatewayId = Guid.NewGuid();
    private readonly Guid deviceId = Guid.NewGuid();
    private readonly Guid assignmentId = Guid.NewGuid();
    private string cloudPublicKeySha256 = new('c', 64);

    [Fact]
    public void CorrectedRevisionPersistsWithSignedPredecessorAndReplayCannotMoveHeadBack()
    {
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

        using var signer = Signer();
        using var cloud = Signer();
        cloudPublicKeySha256 = RelayTargetProof.PublicKeySha256(cloud);
        var originalBody = Representation(1, null);
        var originalDigest = WireJson.Sha256(originalBody);
        var correctionOptions = new ReceiverCorrectionOptions(Guid.NewGuid(), new string('0', 64));
        var originalStore = new ReceiverStore(Options(originalDigest, correctionOptions), signer);

        var originalHandoff = Guid.NewGuid();
        var originalAttempt = Guid.NewGuid();
        var originalRequest = Submission(originalEvent, originalHandoff, originalAttempt);
        Assert.NotNull(originalStore.Stage(originalRequest, new(originalEvent, 1, originalDigest, false), originalBody));
        var originalProof = Assert.IsType<byte[]>(originalStore.CommitApplication(originalEvent));
        var originalReceipt = Proof(originalProof, signer, cloud);

        var correctedBody = Representation(2, new CanonicalCaptureCorrectionV2(Guid.NewGuid(), WireJson.Sha256("assertion"u8),
            route, destination, originalEvent, result, 1, originalDigest, originalHandoff,
            originalReceipt.ApplicationReceiptId, Guid.NewGuid(), WireJson.Sha256(originalProof)));
        var correctedDigest = WireJson.Sha256(correctedBody);
        correctionOptions = new(correctionEvent, correctedDigest);
        var correctionStore = new ReceiverStore(Options(originalDigest, correctionOptions), signer);
        var correctionRequest = Submission(correctionEvent, Guid.NewGuid(), Guid.NewGuid());
        var correctionAcceptance = Assert.IsType<TransportAcceptance>(correctionStore.Stage(correctionRequest,
            new(correctionEvent, 2, correctedDigest, true), correctedBody));
        var correctionProof = Assert.IsType<byte[]>(correctionStore.CommitApplication(correctionEvent));
        var correctionReceipt = Proof(correctionProof, signer, cloud);
        Assert.Equal(2, correctionReceipt.Revision);

        var reopened = new ReceiverStore(Options(originalDigest, correctionOptions), signer);
        Assert.Equal(correctionAcceptance, reopened.Stage(correctionRequest,
            new(correctionEvent, 2, correctedDigest, true), correctedBody));
        Assert.Null(reopened.Stage(correctionRequest with { AttemptId = Guid.NewGuid() },
            new(correctionEvent, 2, correctedDigest, true), correctedBody));
        Assert.Equal(originalProof, reopened.CommitApplication(originalEvent));
        Assert.Equal(correctionProof, reopened.CommitApplication(correctionEvent));
        Assert.Equal(originalProof, reopened.ReadReceipt(originalEvent));
        Assert.Equal(correctionProof, reopened.ReadReceipt(correctionEvent));

        using var db = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = Path.Combine(directory, "receiver.sqlite"), Pooling = false
        }.ToString());
        db.Open();
        using var head = db.CreateCommand();
        head.CommandText = "SELECT revision,event_id,receipt_id FROM logical_result_head WHERE result_id=$result";
        head.Parameters.AddWithValue("$result", result.ToString("D"));
        using var row = head.ExecuteReader();
        Assert.True(row.Read());
        Assert.Equal(2, row.GetInt32(0));
        Assert.Equal(correctionEvent.ToString("D"), row.GetString(1));
        Assert.Equal(correctionReceipt.ApplicationReceiptId.ToString("D"), row.GetString(2));
    }

    [Fact]
    public void WrongCorrectionLineageIsHeldBeforeItCanBeStaged()
    {
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        using var signer = Signer();
        var originalBody = Representation(1, null);
        var originalDigest = WireJson.Sha256(originalBody);
        var body = Representation(2, new CanonicalCaptureCorrectionV2(Guid.NewGuid(), WireJson.Sha256("assertion"u8),
            route, destination, originalEvent, result, 1, new string('f', 64), Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), WireJson.Sha256("unverified receipt"u8)));
        var digest = WireJson.Sha256(body);
        var configured = new ReceiverStore(Options(originalDigest, new(correctionEvent, digest)), signer);

        Assert.Null(configured.Stage(Submission(correctionEvent, Guid.NewGuid(), Guid.NewGuid()),
            new(correctionEvent, 2, digest, true), body));
        Assert.Null(configured.ReadWorkspace(correctionEvent).Representation);
    }

    private ReceiverOptions Options(string originalDigest, ReceiverCorrectionOptions correction) => new("2.0", true,
        tenant, facility, relay, route, destination, "1", originalEvent, result, originalDigest,
        new string('a', 64), new string('b', 64), WireJson.Sha256(signerRaw), cloudPublicKeySha256,
        directory, IPAddress.Loopback.ToString(), 8445, WireJson.Utc(DateTimeOffset.UtcNow.AddHours(1)), null, correction);

    private byte[] signerRaw = [];

    private X509Certificate2 Signer()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Receiver correction fixture", key, HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(2));
        if (signerRaw.Length == 0) signerRaw = certificate.RawData;
        return certificate;
    }

    private byte[] Representation(int revision, CanonicalCaptureCorrectionV2? correction)
    {
        var now = WireJson.Utc(DateTimeOffset.UtcNow);
        var digest = WireJson.Sha256("synthetic"u8);
        return JsonSerializer.SerializeToUtf8Bytes(new CanonicalCaptureV2("2.0", result, revision, "SYNTHETIC_CAPTURE",
            new(contextId, issuanceId, 1, "1", digest,
                new("urn:synthetic:issuer", "ORDER", "SYNTHETIC-ORDER"), null),
            new("REFERENCE_CAPTURE", [CanonicalCaptureObservationV2.ReferenceDecimal(1, "R", "RIGHT", "15.0"),
                CanonicalCaptureObservationV2.ReferenceDecimal(2, "L", "LEFT", "16.00")]),
            new(Guid.NewGuid(), Guid.NewGuid(), "FIXTURE", revision == 1 ? "FINAL" : "CORRECTED", "UNSOLICITED", null,
                deviceSessionId, gatewayId, deviceId, assignmentId, "1", "1", digest, digest, Guid.NewGuid(),
                "2.0.0", digest, digest, "2.0.0", digest, new("UNAVAILABLE", null, null), now, now),
            new(revision == 1 ? "TECHNICALLY_ELIGIBLE" : CanonicalCaptureEventV2.CorrectedDisposition,
                Guid.NewGuid(), digest, Guid.NewGuid(), 1, Guid.NewGuid(), "FIXTURE_APPROVED", now), correction), WireJson.Options);
    }

    private TransportSubmission Submission(Guid eventId, Guid handoff, Guid attempt) => new(eventId, handoff, attempt,
        RelayTargetReceiptV2.ExpectedIdempotencyKey(tenant, facility, route, destination, eventId));

    private RelayTargetReceiptV2 Proof(byte[] exact, X509Certificate2 target, X509Certificate2 relayCloud)
    {
        var wrapper = Assert.IsType<RelayTargetReceiptSubmissionV2>(RelayTargetReceiptSubmissionV2.Decode(exact));
        return Assert.IsType<RelayTargetReceiptV2>(RelayTargetProof.Verify(wrapper, WireJson.Sha256(target.RawData),
            RelayTargetProof.PublicKeySha256(relayCloud), DateTimeOffset.UtcNow));
    }

    public void Dispose() => Directory.Delete(directory, recursive: true);
}
