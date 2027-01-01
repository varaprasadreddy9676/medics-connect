using DeviceConnect.Studio;

internal static class StudioFixtureConfiguration
{
    internal static StudioFixtureApproval Read(IConfiguration configuration)
    {
        var path = configuration["DC_STUDIO_APPROVED_FIXTURES_FILE"];
        if (string.IsNullOrEmpty(path))
            return new StudioFixtureApproval([]);
        if (!Path.IsPathFullyQualified(path))
            throw new InvalidDataException("The Studio fixture allowlist requires an absolute path.");

        const int size = StudioFixtureApproval.MaximumDigests * 66;
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var buffer = new byte[size + 1];
        var length = input.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
        if (length > size)
            throw new InvalidDataException("The Studio fixture allowlist exceeds its configured bound.");

        var entries = System.Text.Encoding.ASCII.GetString(buffer, 0, length).TrimEnd('\r', '\n');
        return new StudioFixtureApproval(entries.Length == 0 ? [] :
            entries.Split('\n').Select(line => line.TrimEnd('\r')));
    }
}
