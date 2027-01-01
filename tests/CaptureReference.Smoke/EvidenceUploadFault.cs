using System.Net;
using System.Net.Http.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Capture;

internal sealed class EvidenceUploadFault(Uri evidenceUri, PendingCaptureEvidence pending) : DelegatingHandler
{
    private int attempts;

    internal CaptureEvidenceReceiptV2? CommittedReceipt { get; private set; }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        if (request.Method != HttpMethod.Post || request.RequestUri != evidenceUri || ++attempts > 2)
            throw new InvalidDataException("The receipt-loss fixture must target exactly two attempts for the synthetic capture.");

        if (attempts == 1)
            throw new SyntheticUploadInterrupted("before-send");

        using var response = await base.SendAsync(request, ct);
        if (response.StatusCode != HttpStatusCode.Created ||
            await response.Content.ReadFromJsonAsync<CaptureEvidenceReceiptV2>(WireJson.Options, ct) is not { } receipt ||
            !receipt.Matches(pending.Evidence, pending.CommandId))
            throw new InvalidDataException("The cloud did not commit the original synthetic capture before the response loss.");

        CommittedReceipt = receipt;
        throw new SyntheticUploadInterrupted("after-commit");
    }
}

internal sealed class SyntheticUploadInterrupted(string stage) : HttpRequestException("Synthetic capture upload interruption.")
{
    internal string Stage { get; } = stage;
}
