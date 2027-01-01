using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;

var json = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "raw-envelope.v1.json"));
var envelope = JsonSerializer.Deserialize<RawEnvelope>(json, WireJson.Options)!;
var frame = Encoding.ASCII.GetString(envelope.DecodePayload());
Check(frame == "DC1|MID=SIM-0001|CTX=TEST-ORDER-1001|R=15.0|L=16.00\n", "exact fixture bytes");
Check(JsonSerializer.Deserialize<RawEnvelope>(JsonSerializer.Serialize(envelope, WireJson.Options),
    WireJson.Options) == envelope, "canonical round trip");

RejectEnvelope(envelope with { SchemaVersion = "2.0" }, "UNSUPPORTED_SCHEMA");
RejectEnvelope(envelope with { RawId = Guid.Empty.ToString() }, "INVALID_ENVELOPE");
RejectEnvelope(envelope with { Sequence = "9223372036854775808" }, "INVALID_ENVELOPE");
RejectEnvelope(envelope with { Generation = "01" }, "INVALID_ENVELOPE");
RejectEnvelope(envelope with { ReceivedAtUtc = "2027-02-29T00:00:00.000Z" }, "INVALID_ENVELOPE");
RejectEnvelope(envelope with { PayloadBase64 = envelope.PayloadBase64.Insert(4, " ") }, "INVALID_ENVELOPE");
RejectEnvelope(envelope with { PayloadSha256 = new string('0', 64) }, "HASH_OR_LENGTH_MISMATCH");
RejectEnvelope(envelope with { ByteLength = envelope.ByteLength - 1 }, "HASH_OR_LENGTH_MISMATCH");
RejectJson(json.Insert(json.IndexOf('{') + 1, "\"rawId\":null,"));
RejectJson(json.Insert(json.IndexOf('{') + 1, "\"tenantId\":\"untrusted\","));
RejectJson(json.Replace("\"sourceMessageId\": \"SIM-0001\",", ""));
RejectJson(json.Replace("\"schemaVersion\"", "\"SchemaVersion\""));
RejectJson(json.Replace("\"byteLength\": 52", "\"byteLength\": \"52\""));

var receipt = new RawReceipt("1.0", Guid.NewGuid().ToString(), envelope.RawId, envelope.AssignmentId,
    envelope.Generation, envelope.Sequence, "DURABLE_RECEIVED", envelope.PayloadSha256,
    envelope.ByteLength, envelope.ProfileLockSha256, WireJson.Utc(DateTimeOffset.UtcNow));
Check(receipt.Matches(envelope), "exact receipt");
Check(!(receipt with { Sequence = "2" }).Matches(envelope), "receipt lane mismatch");
Check(!(receipt with { ByteLength = 0 }).Matches(envelope), "receipt length mismatch");
Console.WriteLine("Device Connect V1 contract smoke passed.");

static void RejectEnvelope(RawEnvelope envelope, string code)
{
    try { envelope.DecodePayload(); }
    catch (WireException exception) when (exception.Code == code) { return; }
    throw new InvalidOperationException($"Expected envelope refusal {code}.");
}

static void RejectJson(string json)
{
    try { JsonSerializer.Deserialize<RawEnvelope>(json, WireJson.Options); }
    catch (JsonException) { return; }
    throw new InvalidOperationException("Invalid JSON was accepted.");
}

static void Check(bool condition, string description)
{
    if (!condition)
        throw new InvalidOperationException($"Failed assertion: {description}.");
}
