using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Relay;
using DeviceConnect.Relay.Core;
using DeviceConnect.Relay.Receipts;
using Microsoft.Data.Sqlite;

var reconcileOnly = args is ["--reference", _, "--reconcile-only"];
if ((!reconcileOnly && args is not ["--reference", _]) || !OperatingSystem.IsLinux())
{
    Console.Error.WriteLine("Usage on Linux: DeviceConnect.Relay --reference <protected-config-directory> [--reconcile-only]");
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
    var options = ProtectedRelayFiles.Load(folder, clock.GetUtcNow());
    ProtectedRelayFiles.CheckStateFiles(options.StateDirectory);
    var format = new FileStreamOptions
    {
        Mode = FileMode.OpenOrCreate, Access = FileAccess.ReadWrite, Share = FileShare.None,
        UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
    };
    using var instance = new FileStream(Path.Combine(options.StateDirectory, "relay.lock"), format);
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

    using var cloudIssuer = ProtectedRelayFiles.Certificate(folder, "cloud-ca.cer");
    using var targetIssuer = ProtectedRelayFiles.Certificate(folder, "target-ca.cer");
    if (cloudIssuer.RawData.AsSpan().SequenceEqual(targetIssuer.RawData) ||
        RelayTargetProof.PublicKeySha256(cloudIssuer) == RelayTargetProof.PublicKeySha256(targetIssuer))
        throw new CryptographicException("The reference relay requires independent cloud and target trust roots.");
    using var cloudIdentity = ProtectedRelayFiles.ClientCertificate(folder, "cloud", options.CloudCertificateSha256);
    using var targetIdentity = ProtectedRelayFiles.ClientCertificate(folder, "target", options.TargetCertificateSha256);
    if (RelayTargetProof.PublicKeySha256(cloudIdentity) == RelayTargetProof.PublicKeySha256(targetIdentity))
        throw new CryptographicException("The reference relay requires independent cloud and target client keys.");

    using var cloudHttp = RelayHttps.Create(options.CloudOrigin, cloudIssuer, cloudIdentity);
    using var targetHttp = RelayHttps.Create(options.TargetEndpoint, targetIssuer, targetIdentity,
        IPAddress.Parse(options.TargetAddress), options.TargetServerSha256);
    var cloud = new ReferenceCloudRelay(cloudHttp, options);
    var target = new ReferenceRestTarget(targetHttp, options);
    RelayInbox? journal = null;
    var verifier = new ReferenceApplicationVerifier(options.TargetReceiptSignerSha256, RelayTargetProof.PublicKeySha256(cloudIdentity),
        clock, id => journal?.ReadCloudAcceptedHandoff(id));
    var key = ProtectedRelayFiles.Read(folder, "inbox.key", 32);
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
