using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.LocalStatus;
using DeviceConnect.Edge.Ownership;
using DeviceConnect.Edge.WindowsService;
using DeviceConnect.Rollout;

[assembly: SupportedOSPlatform("windows")]

if (!OperatingSystem.IsWindows() || RuntimeInformation.ProcessArchitecture != Architecture.X64 || args is not ["--synthetic"])
    throw new InvalidOperationException("Use the synthetic rollout verifier probe on Windows x64.");

var now = DateTimeOffset.UtcNow;
using var publisher = Certificate("Synthetic profile publisher", now);
using var approver = Certificate("Synthetic rollout approver", now);
using var unrelated = Certificate("Unapproved authority", now);
var profile = """{"profileId":"dc.synthetic.tcp-profile"}"""u8.ToArray();
var current = new Assignment(true, Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 7,
    Guid.NewGuid(), WireJson.Sha256("previous trusted profile"u8), now.AddMinutes(-2), now.AddHours(1),
    new("https://localhost:8443/"), WireJson.Sha256("fixture gateway"u8), 5078);
var next = current with { Generation = 8, ProfileLockSha256 = WireJson.Sha256(profile) };
var manifest = JsonSerializer.SerializeToUtf8Bytes(next, WireJson.Options);
var manifestSignature = Sign(manifest, publisher).DetachedCms;
var archive = Archive(manifest, manifestSignature, profile);
var profileLock = new ExactPluginLock("dc.synthetic.tcp-profile", "1.0.1", "profile", "windows", "x64", 1, 0,
    WireJson.Sha256(publisher.RawData), WireJson.Sha256(archive), WireJson.Sha256(manifest), next.ProfileLockSha256,
    WindowsRolloutPackage.NoDependenciesSha256);
var scope = new RolloutScope(current.TenantId, Guid.NewGuid(), current.GatewayId, current.DeviceId);
var action = new RolloutHostAction(Guid.NewGuid(), Guid.NewGuid(), scope, 1, RolloutActionKind.Stage, profileLock,
    profileLock.ComputeSha256(), 8, Guid.NewGuid(), Guid.Empty, 1, WireJson.Sha256("trust"u8), null,
    now.AddSeconds(-1), now.AddSeconds(90));
var oldArchive = WireJson.Sha256("effective signed package"u8);
var approval = new RolloutStageApproval("2.0", action, oldArchive, 7);
var signed = Sign(JsonSerializer.SerializeToUtf8Bytes(approval, WireJson.Options), approver);
var material = new RolloutStageMaterial(archive, signed);
WindowsRolloutPackage.Verify(action, material, approver, publisher, current, oldArchive, now);
Reject(() => WindowsRolloutPackage.Verify(action, material, unrelated, publisher, current, oldArchive, now));
Reject(() => WindowsRolloutPackage.Verify(action, material, approver, publisher, current, WireJson.Sha256("other archive"u8), now));
Reject(() => WindowsRolloutPackage.Verify(action, material, approver, publisher, current with { Generation = 6 }, oldArchive, now));
Reject(() => WindowsRolloutPackage.Verify(action, material, approver, publisher, current, oldArchive, now.AddMinutes(3)));
var altered = archive.ToArray();
altered[^1] ^= 1;
Reject(() => WindowsRolloutPackage.Verify(action, material with { Archive = altered }, approver, publisher, current, oldArchive, now));
Reject(() => WindowsRolloutPackage.Verify(action with { Kind = RolloutActionKind.Apply }, material,
    approver, publisher, current, oldArchive, now));

var status = new StatusSnapshot
{
    SampledAtUtc = now.ToString("O"), CaptureObservedAtUtc = now.ToString("O"), ConfigurationState = "BOUND",
    OwnershipState = "AUTHORIZED_SYNTHETIC", AcquisitionState = "SESSION_OPEN", CaptureSessionId = action.PriorSessionId.ToString("D"),
    EffectiveAssignmentFingerprint = oldArchive, PendingRecords = 3, PendingBytes = 321, AvailableSpoolBytes = 132_000,
};
Require(WindowsRolloutStage.Observe(status, action, oldArchive, now) is not null, "exact measured ownership and journal are observed");
var stale = status.Clone();
stale.CaptureObservedAtUtc = now.AddSeconds(-7).ToString("O");
Require(WindowsRolloutStage.Observe(stale, action, oldArchive, now) is null, "stale owner observation is refused");
var missingJournal = status.Clone();
missingJournal.ClearPendingBytes();
Require(WindowsRolloutStage.Observe(missingJournal, action, oldArchive, now) is null, "missing journal measurement is refused");
var changedOwner = status.Clone();
changedOwner.CaptureSessionId = Guid.NewGuid().ToString("D");
Require(WindowsRolloutStage.Observe(changedOwner, action, oldArchive, now) is null, "new session is held");
var drain = status.Clone();
drain.UnsettledCaptureCommands = 0;
drain.UncertainCaptureCommands = 0;
drain.HeldCaptureFrames = 0;
Require(WindowsMaintenanceReadiness.Observe(drain, oldArchive, now).Outcome == "CAPTURE_WORK_PENDING", "pending receipts prevent a drain observation");
drain.PendingRecords = 0;
Require(WindowsMaintenanceReadiness.Observe(drain, oldArchive, now).Outcome == "CAPTURE_SESSION_ACTIVE", "an open capture session is explicit");
drain.CaptureSessionId = "";
drain.AcquisitionState = "RECONNECT_WAIT";
drain.UncertainCaptureCommands = 1;
Require(WindowsMaintenanceReadiness.Observe(drain, oldArchive, now).Outcome == "CAPTURE_REVIEW_REQUIRED", "uncertain outcomes remain visible");
drain.UncertainCaptureCommands = 0;
Require(WindowsMaintenanceReadiness.Observe(drain, oldArchive, now).Outcome == "CAPTURE_ADMISSION_UNVERIFIED",
    "an idle snapshot does not prove that maintenance stopped new admissions");
drain.CaptureState = "MAINTENANCE_HELD";
drain.CaptureIssueCode = "CAPTURE_MAINTENANCE_HOLD";
Require(WindowsMaintenanceReadiness.Observe(drain, oldArchive, now).Outcome == "DRAIN_OBSERVED",
    "known empty V2 journal under an active hold");
Require(WindowsCaptureMaintenance.Parse(System.Text.Encoding.ASCII.GetBytes(oldArchive), oldArchive) == CaptureMaintenanceState.Held &&
    WindowsCaptureMaintenance.Parse("malformed"u8, oldArchive) == CaptureMaintenanceState.Invalid &&
    WindowsCaptureMaintenance.Parse(System.Text.Encoding.ASCII.GetBytes(oldArchive), WireJson.Sha256("other binding"u8)) ==
        CaptureMaintenanceState.Invalid, "a maintenance hold must bind the exact approved assignment");
Require(WindowsMaintenanceReadiness.Observe(drain, WireJson.Sha256("other assignment"u8), now).Outcome ==
    "CAPTURE_STATUS_UNVERIFIED", "drain belongs to the approved assignment");
Require(WindowsMaintenanceReadiness.Observe(drain, oldArchive, now.AddSeconds(6)).Outcome ==
    "CAPTURE_STATUS_UNVERIFIED", "stale drain observation cannot pass");
drain.ClearHeldCaptureFrames();
Require(WindowsMaintenanceReadiness.Observe(drain, oldArchive, now).Outcome == "CAPTURE_STATUS_UNVERIFIED",
    "a missing journal counter is not a measured zero");
Console.WriteLine("PASS Windows synthetic rollout signer, exact profile bytes, stale generation and owner evidence gates.");

static X509Certificate2 Certificate(string name, DateTimeOffset now)
{
    using var key = RSA.Create(3072);
    var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    return request.CreateSelfSigned(now.AddHours(-1), now.AddHours(1));
}

static SignedOwnershipDocument Sign(byte[] data, X509Certificate2 cert)
{
    var cms = new SignedCms(new ContentInfo(data), detached: true);
    cms.ComputeSignature(new CmsSigner(cert) { DigestAlgorithm = new("2.16.840.1.101.3.4.2.1"), IncludeOption = X509IncludeOption.EndCertOnly });
    return new(data, cms.Encode());
}

static byte[] Archive(byte[] manifest, byte[] signature, byte[] profile)
{
    using var buffer = new MemoryStream();
    using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
    {
        Add("assignment.json", manifest);
        Add("assignment.p7s", signature);
        Add("profile-lock.json", profile);

        void Add(string name, byte[] bytes)
        {
            using var entry = zip.CreateEntry(name).Open();
            entry.Write(bytes);
        }
    }
    return buffer.ToArray();
}

static void Reject(Action action)
{
    try
    {
        action();
        throw new Exception("A changed rollout fixture was accepted.");
    }
    catch (Exception error) when (error is InvalidDataException or OwnershipRefusedException)
    {
    }
}

static void Require(bool condition, string check)
{
    if (!condition)
        throw new InvalidOperationException($"Windows rollout probe failed. {check}.");
}
