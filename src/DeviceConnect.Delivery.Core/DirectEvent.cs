using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using DeviceConnect.Contracts;

namespace DeviceConnect.Delivery.Core;

public static class DirectDelivery
{
    public const int MaxEventBytes = 8192;
    public const int MaxResultBytes = 65_536;
    public const string EventPath = "/api/v1/webhooks/device-connect";
    public const string ReceiptPath = "/api/v1/consumer-receipts";
    public const string EligibleEventType = "deviceconnect.result.eligible.v1";
    public const string ReferenceSource = "urn:deviceconnect:demo";

    public static string ResultPath(string resultId, int revision) =>
        FormattableString.Invariant($"/api/v1/results/{resultId}/revisions/{revision}");

    public static DirectEvent ReadEvent(ReadOnlySpan<byte> body)
    {
        if (body.IsEmpty || body.Length > MaxEventBytes)
        {
            throw new InvalidDataException("The direct event size is invalid.");
        }

        var message = JsonSerializer.Deserialize<DirectEvent>(body, WireJson.Options);
        if (message is null || message.SpecVersion != "1.0" || !WireJson.IsId(message.Id) ||
            message.Source != ReferenceSource || message.Type != EligibleEventType || !WireJson.IsUtc(message.Time) ||
            message.DataContentType != "application/json" || message.Data is not { } data ||
            !WireJson.IsId(data.ResultId) || data.Revision < 1 || message.Subject != $"results/{data.ResultId}" ||
            data.ResourcePath != ResultPath(data.ResultId, data.Revision))
        {
            throw new InvalidDataException("The reference event does not match its V1 contract.");
        }

        return message;
    }

    public static bool IsExactEligibleRevision(ReadOnlySpan<byte> body, EventData expected)
    {
        if (body.IsEmpty || body.Length > MaxResultBytes)
        {
            return false;
        }

        using var document = JsonDocument.Parse(body.ToArray(), new JsonDocumentOptions { AllowDuplicateProperties = false });
        var result = document.RootElement;
        return result.ValueKind == JsonValueKind.Object && ReadString(result, "schemaVersion") == "1.0" &&
            ReadString(result, "resultId") == expected.ResultId && ReadString(result, "technicalStatus") == "ELIGIBLE" &&
            result.TryGetProperty("revision", out var revision) && revision.ValueKind == JsonValueKind.Number &&
            revision.TryGetInt32(out var number) && number == expected.Revision;
    }

    public static string? ReadString(JsonElement value, string name) =>
        value.TryGetProperty(name, out var field) && field.ValueKind == JsonValueKind.String ? field.GetString() : null;

    public static string UnixTime(DateTimeOffset now) => now.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
}

public sealed record DirectEvent(
    [property: JsonPropertyName("specversion")] string SpecVersion,
    string Id,
    string Source,
    string Type,
    string Subject,
    string Time,
    [property: JsonPropertyName("datacontenttype")] string DataContentType,
    EventData Data);

public sealed record EventData(string ResultId, int Revision, string ResourcePath);

public sealed record ApplicationReceipt(
    string SchemaVersion,
    string EventId,
    string ResultId,
    int Revision,
    string ReceiptId,
    string Outcome,
    string ExternalCommitRef,
    string CommittedAtUtc);

public sealed record AcceptedReceipt(
    string ReceiptId,
    string EventId,
    string ResultId,
    int Revision,
    string Outcome,
    string ReceivedAtUtc)
{
    public bool Matches(ApplicationReceipt receipt) =>
        ReceiptId == receipt.ReceiptId && EventId == receipt.EventId && ResultId == receipt.ResultId &&
        Revision == receipt.Revision && Outcome == receipt.Outcome && WireJson.IsUtc(ReceivedAtUtc);
}
