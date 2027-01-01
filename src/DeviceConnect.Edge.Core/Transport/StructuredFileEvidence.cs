using System.Text;
using System.Text.Json;
using System.Xml;

namespace DeviceConnect.Edge.Core.Transport;

internal static class StructuredFileEvidence
{
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public static bool IsSupported(string mediaType, byte[] bytes)
    {
        try
        {
            return mediaType switch
            {
                "text/plain" => bytes.All(value => value is 0x09 or 0x0a or 0x0d or >= 0x20 and <= 0x7e),
                "text/csv" => ValidCsv(StrictUtf8.GetString(bytes)),
                "application/xml" => ValidXml(StrictUtf8.GetString(bytes)),
                "application/json" => ValidJson(bytes),
                _ => false,
            };
        }
        catch (Exception error) when (error is XmlException or JsonException or DecoderFallbackException)
        {
            return false;
        }
    }

    private static bool ValidJson(byte[] bytes)
    {
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { AllowDuplicateProperties = false, MaxDepth = 32 });
        return document.RootElement.ValueKind is JsonValueKind.Object or JsonValueKind.Array;
    }

    private static bool ValidXml(string text)
    {
        using var input = new StringReader(text);
        using var reader = XmlReader.Create(input, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
            MaxCharactersInDocument = ReadyFileInbox.MaximumStructuredBytes,
            ConformanceLevel = ConformanceLevel.Document,
        });
        while (reader.Read())
        {
            if (reader.NodeType == XmlNodeType.XmlDeclaration && reader.GetAttribute("encoding") is { } encoding &&
                !string.Equals(encoding, "UTF-8", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private static bool ValidCsv(string source)
    {
        var field = CsvField.Unstarted;
        var columns = 1;
        var expectedColumns = 0;
        var rows = 0;
        var rowActive = false;
        for (var index = 0; index < source.Length; index++)
        {
            var current = source[index];
            if (char.IsControl(current) && current is not ('\r' or '\n' or '\t'))
            {
                return false;
            }

            rowActive = true;
            if (field == CsvField.Quoted)
            {
                if (current == '"')
                {
                    field = CsvField.AfterQuote;
                }

                continue;
            }

            if (field == CsvField.AfterQuote && current == '"')
            {
                field = CsvField.Quoted;
                continue;
            }

            if (current == ',')
            {
                if (++columns > 128)
                {
                    return false;
                }

                field = CsvField.Unstarted;
                continue;
            }

            if (current is '\r' or '\n')
            {
                if (current == '\r' && (index + 1 >= source.Length || source[++index] != '\n'))
                {
                    return false;
                }

                expectedColumns = expectedColumns == 0 ? columns : expectedColumns;
                if (columns != expectedColumns || columns < 2 || ++rows > 4096)
                {
                    return false;
                }

                columns = 1;
                field = CsvField.Unstarted;
                rowActive = false;
                continue;
            }

            if (field == CsvField.AfterQuote || (current == '"' && field != CsvField.Unstarted))
            {
                return false;
            }

            field = current == '"' ? CsvField.Quoted : CsvField.Unquoted;
        }

        return field != CsvField.Quoted &&
            (rowActive ? columns >= 2 && (expectedColumns == 0 || columns == expectedColumns) && rows < 4096 : rows > 0);
    }

    private enum CsvField { Unstarted, Unquoted, Quoted, AfterQuote }
}
