using System.Diagnostics;
using System.Text.Json;
using DeviceConnect.Contracts;

internal sealed class HisCaptureBrowser(Process process, HisCaptureBrowser.CaptureEvidence evidence) : IAsyncDisposable
{
    internal CaptureEvidence Evidence { get; } = evidence;

    internal static async Task<HisCaptureBrowser> RequestAsync(RequestCaptureV2 exact, CancellationToken ct)
    {
        var start = new ProcessStartInfo("node", "ops/browser/his-capture.mjs")
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true
        };
        // Playwright's route.fetch uses Node's TLS store. Chromium trusts the same fixture CA through NSS.
        start.Environment["NODE_EXTRA_CA_CERTS"] = Path.GetFullPath(".dev/pki/tls-ca.pem");
        var child = Process.Start(start) ?? throw new InvalidOperationException("Reference HIS browser did not start.");
        try
        {
            await child.StandardInput.WriteLineAsync(JsonSerializer.Serialize(exact, WireJson.Options).AsMemory(), ct);
            await child.StandardInput.FlushAsync(ct);
            var output = await child.StandardOutput.ReadLineAsync(ct);
            var browserEvidence = JsonSerializer.Deserialize<CaptureEvidence>(output ?? "null", WireJson.Options)
                ?? throw new InvalidDataException("The browser returned no capture evidence.");
            return new(child, browserEvidence);
        }
        catch
        {
            await StopAsync(child);
            throw;
        }
    }

    internal async Task VerifyUnavailableAsync(CancellationToken ct)
    {
        await process.StandardInput.WriteLineAsync("verify-completion".AsMemory(), ct);
        await process.StandardInput.FlushAsync(ct);
        if (await process.StandardOutput.ReadLineAsync(ct) != "unavailable")
            throw new InvalidDataException("The real Reference HIS browser did not verify pre-approval refusal.");
    }

    internal async Task VerifyResultAsync(JsonElement expected, CancellationToken ct, ArtifactPreview? artifact = null)
    {
        var message = JsonSerializer.Serialize(new { result = expected, artifact }, WireJson.Options);
        await process.StandardInput.WriteLineAsync(message.AsMemory(), ct);
        process.StandardInput.Close();
        var evidenceLine = await process.StandardOutput.ReadLineAsync(ct);
        await process.WaitForExitAsync(ct);
        if (process.ExitCode != 0 || evidenceLine != "confirmed")
            throw new InvalidDataException("The real Reference HIS browser did not confirm the completed command.");
    }

    public ValueTask DisposeAsync() => new(StopAsync(process));

    private static async Task StopAsync(Process child)
    {
        using (child)
        {
            if (!child.HasExited)
                child.Kill(entireProcessTree: true);
            await child.WaitForExitAsync();
        }
    }

    internal sealed record ArtifactPreview(string ArtifactRawId, string Sha256, string Text);

    internal sealed record CaptureEvidence(JsonElement Command, RequestCaptureV2 Body, string IdempotencyKey, Guid CancelledCommandId);
}
