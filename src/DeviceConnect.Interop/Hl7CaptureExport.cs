using System.Globalization;
using System.Text;
using DeviceConnect.Contracts;

namespace DeviceConnect.Interop;

internal static class Hl7CaptureExport
{
    public static InteropExport.Ready Build(CanonicalCaptureV2 capture, ExportApproval approval, string controlId,
        DateTimeOffset messageCreatedAt)
    {
        var output = new StringBuilder(3500);
        Segment(output, "MSH", "^~\\&", approval.Hl7Sender, "", approval.Hl7Receiver, "", Timestamp(messageCreatedAt),
            "", "ORU^R01^ORU_R01", controlId, approval.Hl7ProcessingId, "2.5.1");

        var effective = capture.Source.DeviceAssertedCapture.ValueUtc is { } time ? Timestamp(time) : "";
        var obr = new string[25];
        obr[0] = "OBR";
        obr[1] = "1";
        obr[2] = Composite(capture.Context.Identifier.Value, approval.Hl7OrderNamespace);
        obr[4] = Composite(approval.ExportPanelCode, approval.ExportPanelDisplay, approval.Hl7CodeSystem);
        obr[7] = effective;
        Segment(output, [.. obr, approval.Hl7Status]);

        var fields = ExportProvenance.Fields(capture, approval);
        for (var index = 0; index < fields.Length; index++)
            Segment(output, "NTE", Number(index + 1), "O", Component(fields[index].Key + "=" + fields[index].Value));

        for (var index = 0; index < capture.Panel.Observations.Length; index++)
        {
            var measurement = capture.Panel.Observations[index];
            var mapping = approval.Measurements[index];
            var obx = new string[15];
            obx[0] = "OBX";
            obx[1] = Number(measurement.Position);
            obx[2] = "NM";
            obx[3] = Composite(mapping.ExportCode, mapping.Display, approval.Hl7CodeSystem);
            obx[4] = Number(measurement.Position);
            obx[5] = measurement.ValueOriginal;
            obx[11] = approval.Hl7Status;
            obx[14] = effective;
            Segment(output, obx);
        }

        return new("application/hl7-v2", Encoding.ASCII.GetBytes(output.ToString()));
    }

    private static string Number(int value) => value.ToString(CultureInfo.InvariantCulture);

    private static string Timestamp(string value) =>
        Timestamp(DateTimeOffset.ParseExact(value, WireJson.UtcFormat, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal));

    private static string Timestamp(DateTimeOffset value) =>
        value.ToUniversalTime().ToString("yyyyMMddHHmmss.fff'+0000'", CultureInfo.InvariantCulture);

    private static string Composite(params string[] components) => string.Join('^', components.Select(Component));

    private static string Component(string value) => value.Replace("\\", "\\E\\", StringComparison.Ordinal)
        .Replace("|", "\\F\\", StringComparison.Ordinal).Replace("^", "\\S\\", StringComparison.Ordinal)
        .Replace("~", "\\R\\", StringComparison.Ordinal).Replace("&", "\\T\\", StringComparison.Ordinal);

    private static void Segment(StringBuilder output, params string[] fields)
    {
        var length = fields.Length;
        while (length > 1 && string.IsNullOrEmpty(fields[length - 1]))
            length--;
        output.AppendJoin('|', fields.AsSpan(0, length).ToArray()).Append('\r');
    }
}
