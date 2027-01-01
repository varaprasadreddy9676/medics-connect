using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Studio.Twin;

if (args is not ["--fixture", var path])
{
    Console.Error.WriteLine("Usage: DeviceConnect.Studio.Twin --fixture <synthetic-fixture.json>");
    return 2;
}

using var shutdown = new CancellationTokenSource();
Console.CancelKeyPress += (_, signal) =>
{
    signal.Cancel = true;
    shutdown.Cancel();
};
try
{
    var fullPath = Path.GetFullPath(path);
    if (new Uri(fullPath).IsUnc ||
        (OperatingSystem.IsWindows() && new DriveInfo(Path.GetPathRoot(fullPath)!).DriveType == DriveType.Network) ||
        new FileInfo(fullPath).Length is < 1 or > ReferenceTwin.MaximumFixtureBytes)
    {
        Console.Error.WriteLine("TWIN_FIXTURE_DOCUMENT_INVALID");
        return 2;
    }

    await using var input = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 4096,
        FileOptions.Asynchronous | FileOptions.SequentialScan);
    var bytes = new byte[ReferenceTwin.MaximumFixtureBytes + 1];
    var count = await input.ReadAtLeastAsync(bytes, bytes.Length, false, shutdown.Token);
    if (ReferenceTwin.DecodeFixture(bytes.AsSpan(0, count)) is not { } fixture)
    {
        Console.Error.WriteLine("TWIN_FIXTURE_DOCUMENT_INVALID");
        return 2;
    }

    var result = await ReferenceTwin.RunAsync(fixture, shutdown.Token);
    Console.WriteLine(JsonSerializer.Serialize(result, WireJson.Options));
    return result.State switch { "MATCH" => 0, "REFUSED" => 2, _ => 1 };
}
catch (OperationCanceledException) when (shutdown.IsCancellationRequested)
{
    return 130;
}
catch (Exception error) when (error is IOException or UnauthorizedAccessException or ArgumentException)
{
    Console.Error.WriteLine("TWIN_FIXTURE_UNAVAILABLE");
    return 2;
}
