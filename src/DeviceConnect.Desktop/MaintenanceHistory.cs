using System.IO;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DeviceConnect.Desktop;

internal enum ServiceAction { Start, Stop, Restart }
internal enum MaintenanceState { Requested, Running, Succeeded, Refused, Failed, Uncertain }

internal sealed record MaintenanceRecord(
    Guid OperationId, ServiceAction Action, string ActorSid, string ExpectedState, string Reason,
    DateTimeOffset RequestedAt, DateTimeOffset UpdatedAt, MaintenanceState State, string Evidence,
    string? ScmState = null, string? ServiceVersion = null);

internal static class MaintenanceHistory
{
    private static readonly string Storage = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DeviceConnect", "operations");
    private static readonly string LatestPath = Path.Combine(Storage, "latest");
    private static readonly JsonSerializerOptions Format = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter(allowIntegerValues: false) }
    };

    internal static string CurrentActor()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.Value ?? throw new UnauthorizedAccessException("No Windows actor identity.");
    }

    internal static MaintenanceRecord Request(ServiceAction action, string expectedState, string reason)
    {
        Directory.CreateDirectory(Storage);
        var now = DateTimeOffset.UtcNow;
        var record = new MaintenanceRecord(Guid.NewGuid(), action, CurrentActor(), expectedState, reason, now,
            now, MaintenanceState.Requested, "AWAITING_WINDOWS_CONTROL");
        Record(record);
        WriteAtomically(LatestPath, System.Text.Encoding.ASCII.GetBytes(record.OperationId.ToString("N")));
        return record;
    }

    internal static MaintenanceRecord? Latest()
    {
        var latest = ReadBounded(LatestPath, 32);
        if (latest is null || !Guid.TryParseExact(System.Text.Encoding.ASCII.GetString(latest), "N", out var id))
            return null;
        return Read(id);
    }

    internal static MaintenanceRecord? Read(Guid id)
    {
        try
        {
            var bytes = ReadBounded(PathFor(id), 4096);
            return bytes is null ? null : JsonSerializer.Deserialize<MaintenanceRecord>(bytes, Format);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    internal static FileStream Claim(Guid id) =>
        new(Path.Combine(Storage, id.ToString("N") + ".lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);

    internal static void Record(MaintenanceRecord record) =>
        WriteAtomically(PathFor(record.OperationId), JsonSerializer.SerializeToUtf8Bytes(record, Format));

    private static string PathFor(Guid id) => Path.Combine(Storage, id.ToString("N") + ".json");

    private static byte[]? ReadBounded(string path, int maxBytes)
    {
        try
        {
            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            if (input.Length is < 1 || input.Length > maxBytes)
                return null;
            var bytes = new byte[(int)input.Length];
            input.ReadExactly(bytes);
            return bytes;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static void WriteAtomically(string path, byte[] bytes)
    {
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                output.Write(bytes);
                output.Flush(flushToDisk: true);
            }

            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
