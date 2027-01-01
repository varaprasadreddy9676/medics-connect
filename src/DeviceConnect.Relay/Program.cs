using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using DeviceConnect.Contracts;
using DeviceConnect.Relay;
using DeviceConnect.Relay.Core;
using DeviceConnect.Relay.Receipts;
using Microsoft.Data.Sqlite;

var reconcileOnly = args is ["--reference", _, "--reconcile-only"];
var checkConfig = args is ["--check-config", _];
var checkRoute = args is ["--check-route", _];
var checkRecovery = args is ["--check-recovery-coverage", _];
var releaseRestore = args is ["--release-restored-journal", _, _];
var inspectPending = args is ["--inspect-pending", _] or ["--inspect-pending", _, _];
var backupJournal = args is ["--backup-journal", _, _];
var stageRestoredJournal = args is ["--stage-restored-journal", _, _];
if ((!reconcileOnly && !checkConfig && !checkRoute && !checkRecovery && !releaseRestore && !inspectPending && !backupJournal && !stageRestoredJournal && args is not ["--reference", _]) || !OperatingSystem.IsLinux())
{
    Console.Error.WriteLine("Usage on Linux: DeviceConnect.Relay --reference <protected-config-directory> [--reconcile-only]");
    Console.Error.WriteLine("                 DeviceConnect.Relay --check-config|--check-route <protected-config-directory>");
    Console.Error.WriteLine("                 DeviceConnect.Relay --check-recovery-coverage <protected-config-directory>");
    Console.Error.WriteLine("                 DeviceConnect.Relay --release-restored-journal <protected-config-directory> <site-reviewed-case-id>");
    Console.Error.WriteLine("                 DeviceConnect.Relay --inspect-pending <protected-config-directory> [after-cursor]");
    Console.Error.WriteLine("                 DeviceConnect.Relay --backup-journal <protected-config-directory> <new-absolute-sqlite-path>");
    Console.Error.WriteLine("                 DeviceConnect.Relay --stage-restored-journal <protected-config-directory> <backup-absolute-sqlite-path>");
    return 2;
}
var folder = args[1];

using var stop = new CancellationTokenSource();
Console.CancelKeyPress += (_, signal) =>
{
    signal.Cancel = true;
    stop.Cancel();
};
using var terminate = PosixSignalRegistration.Create(PosixSignal.SIGTERM, signal =>
{
    signal.Cancel = true;
    stop.Cancel();
});
try
{
    var clock = TimeProvider.System;
    var localJournalOperation = inspectPending || backupJournal || stageRestoredJournal;
    var options = ProtectedRelayFiles.Load(folder, clock.GetUtcNow(), requireActiveGrant: !localJournalOperation);
    ProtectedRelayFiles.CheckStateFiles(options.StateDirectory);
    if (localJournalOperation)
    {
        var offlineKey = ProtectedRelayFiles.ReadInboxKey(folder);
        try
        {
            if (backupJournal)
            {
                ProtectedRelayFiles.BackupJournal(folder, options, offlineKey, args[2]);
                Console.WriteLine("RELAY_REFERENCE_JOURNAL_BACKUP_COMPLETE");
                return 0;
            }
            if (stageRestoredJournal)
            {
                ProtectedRelayFiles.StageRestoredJournal(folder, options, offlineKey, args[2]);
                Console.WriteLine("RELAY_REFERENCE_RESTORED_JOURNAL_STAGED");
                return 0;
            }
            var report = RelayInbox.InspectPending(Path.Combine(options.StateDirectory, "relay.sqlite"),
                options.Binding, offlineKey, args.Length == 3 ? args[2] : "0");
            var reportOptions = new JsonSerializerOptions(WireJson.Options)
            {
                Converters = { new JsonStringEnumConverter<RelayEventState>() }
            };
            Console.WriteLine(JsonSerializer.Serialize(report, reportOptions));
            return 0;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(offlineKey);
        }
    }
    using var cloudIssuer = ProtectedRelayFiles.Certificate(folder, "cloud-ca.cer");
    using var targetIssuer = ProtectedRelayFiles.Certificate(folder, "target-ca.cer");
    if (cloudIssuer.RawData.AsSpan().SequenceEqual(targetIssuer.RawData) ||
        RelayTargetProof.PublicKeySha256(cloudIssuer) == RelayTargetProof.PublicKeySha256(targetIssuer))
        throw new CryptographicException("The reference relay requires independent cloud and target trust roots.");
    using var cloudIdentity = ProtectedRelayFiles.ClientCertificate(folder, "cloud", options.CloudCertificateSha256);
    using var targetIdentity = ProtectedRelayFiles.ClientCertificate(folder, "target", options.TargetCertificateSha256);
    if (RelayTargetProof.PublicKeySha256(cloudIdentity) == RelayTargetProof.PublicKeySha256(targetIdentity))
        throw new CryptographicException("The reference relay requires independent cloud and target client keys.");

    if (checkConfig || checkRoute || checkRecovery || releaseRestore)
    {
        if (options.TargetReceiptSignerSha256 is null)
            throw new InvalidDataException("The receiving application requires a pinned receipt signer.");
        var now = clock.GetUtcNow().UtcDateTime;
        foreach (var identity in new[] { cloudIssuer, targetIssuer, cloudIdentity, targetIdentity })
            if (identity.NotBefore.ToUniversalTime() > now || identity.NotAfter.ToUniversalTime() <= now)
                throw new CryptographicException("A configured relay certificate is outside its validity window.");
        var recoveryReview = checkRecovery || releaseRestore;
        using var recoveryLock = recoveryReview ? ProtectedRelayFiles.OpenJournalLock(options.StateDirectory, FileMode.Open) : null;
        RelayPendingInspection? restored = null;
        var candidateKey = ProtectedRelayFiles.ReadInboxKey(folder);
        try
        {
            if (recoveryReview)
            {
                if (!ProtectedRelayFiles.HasRestoreHold(options.StateDirectory))
                    throw new InvalidDataException("A staged restored journal and active hold are required.");
                restored = RelayInbox.InspectPending(Path.Combine(options.StateDirectory, "relay.sqlite"),
                    options.Binding, candidateKey);
                if (releaseRestore && (restored.Items.Length != 0 || restored.HasMore))
                {
                    Console.Error.WriteLine("RELAY_REFERENCE_RESTORED_JOURNAL_UNSETTLED");
                    return 1;
                }
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(candidateKey);
        }
        if (checkConfig)
        {
            Console.WriteLine("RELAY_REFERENCE_CONFIGURATION_VALID");
            return 0;
        }

        try
        {
            using var readinessHttp = RelayHttps.Create(options.CloudOrigin, cloudIssuer, cloudIdentity);
            var readiness = new ReferenceCloudRelay(readinessHttp, options);
            await readiness.CheckBindingAsync(stop.Token);
            if (restored is not null)
            {
                var coverage = await readiness.ReadRecoveryCoverageAsync(restored.JournalCursor, stop.Token);
                if (releaseRestore)
                {
                    if (coverage.FeedHeadCursor != restored.JournalCursor)
                    {
                        Console.Error.WriteLine("RELAY_REFERENCE_RESTORE_COVERAGE_MISMATCH");
                        return 1;
                    }
                    stop.Token.ThrowIfCancellationRequested();
                    ProtectedRelayFiles.ReleaseRestoreHold(options, restored, coverage, args[2], clock.GetUtcNow());
                    Console.WriteLine("RELAY_REFERENCE_RESTORED_JOURNAL_RELEASED");
                    return 0;
                }
                Console.WriteLine(JsonSerializer.Serialize(coverage, WireJson.Options));
                return coverage.FeedHeadCursor == restored.JournalCursor ? 0 : 1;
            }
            await readiness.ReadPageAsync("0", stop.Token);
            Console.WriteLine("RELAY_REFERENCE_CLOUD_ROUTE_READY");
            return 0;
        }
        catch (Exception error) when (error is HttpRequestException or IOException or InvalidDataException or OperationCanceledException or JsonException)
        {
            Console.Error.WriteLine("RELAY_REFERENCE_CLOUD_ROUTE_UNAVAILABLE_OR_REFUSED");
            return 1;
        }
    }

    var format = new FileStreamOptions
    {
        Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None,
        UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
    };
    using var instance = ProtectedRelayFiles.OpenJournalLock(options.StateDirectory, FileMode.OpenOrCreate);
    if (!reconcileOnly && ProtectedRelayFiles.HasRestoreHold(options.StateDirectory))
    {
        Console.Error.WriteLine("RELAY_REFERENCE_RESTORED_JOURNAL_REVIEW_REQUIRED");
        return 1;
    }
    var dbPath = Path.Combine(options.StateDirectory, "relay.sqlite");
    if (reconcileOnly && (!File.Exists(dbPath) || new FileInfo(dbPath).Length == 0))
    {
        Console.Error.WriteLine("RELAY_REFERENCE_MANUAL_RECONCILIATION_REQUIRED");
        return 1;
    }
    if (!reconcileOnly)
    {
        using var database = new FileStream(dbPath, format);
        database.Flush(flushToDisk: true);
    }

    using var cloudHttp = RelayHttps.Create(options.CloudOrigin, cloudIssuer, cloudIdentity);
    using var targetHttp = RelayHttps.Create(options.TargetEndpoint, targetIssuer, targetIdentity,
        IPAddress.Parse(options.TargetAddress), options.TargetServerSha256);
    var cloud = new ReferenceCloudRelay(cloudHttp, options);
    var target = new ReferenceRestTarget(targetHttp, options);
    RelayInbox? journal = null;
    var verifier = new ReferenceApplicationVerifier(options.TargetReceiptSignerSha256, RelayTargetProof.PublicKeySha256(cloudIdentity),
        clock, id => journal?.ReadCloudAcceptedHandoff(id));
    var key = ProtectedRelayFiles.ReadInboxKey(folder);
    try
    {
        journal = new RelayInbox(dbPath, options.Binding, key, clock, verifier);
    }
    finally
    {
        CryptographicOperations.ZeroMemory(key);
    }
    using (journal)
    {
        var reconciliation = options.TargetReceiptSignerSha256 is null ? null :
            new ReferenceApplicationReconciliation(target, cloud, verifier);
        var runner = new ReferenceRelayRunner(options, journal, cloud, target, reconciliation, clock, Console.WriteLine);
        return reconcileOnly ? await runner.RunReconciliationOnlyAsync(stop.Token) : await runner.RunAsync(stop.Token);
    }
}
catch (OperationCanceledException) when (stop.IsCancellationRequested)
{
    if (reconcileOnly)
        Console.Error.WriteLine("RELAY_REFERENCE_MANUAL_RECONCILIATION_REQUIRED");
    return reconcileOnly ? 1 : 0;
}
catch (Exception error) when (error is InvalidDataException or IOException or UnauthorizedAccessException or
    CryptographicException or JsonException or FormatException or ArgumentException or SqliteException)
{
    Console.Error.WriteLine("RELAY_REFERENCE_CONFIGURATION_STORAGE_OR_INTEGRITY_REFUSED");
    return 1;
}
