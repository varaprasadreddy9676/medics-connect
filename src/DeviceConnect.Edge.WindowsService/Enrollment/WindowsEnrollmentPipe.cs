using System.Buffers.Binary;
using System.ComponentModel;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.LocalStatus;

namespace DeviceConnect.Edge.WindowsService.Enrollment;

internal sealed class WindowsEnrollmentPipe(SecurityIdentifier service, WindowsEnrollmentService enrollment,
    ILogger<WindowsEnrollmentPipe> logger) : BackgroundService
{
    private const int MaximumFrameBytes = 4096;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            // No reader or service-operator group membership grants access to enrollment.
            var descriptor = $"O:{service}D:P(A;;GA;;;SY)(A;;GA;;;{service})" +
                $"(A;;0x{(int)StatusPipeClient.ClientRights:X};;;BA)";
            const uint firstOverlappedInstance = 0x40080000;
            while (!stoppingToken.IsCancellationRequested)
            {
                await using var pipe = WindowsStatusPipe.CreateLocal(LocalMaintenanceContract.EnrollmentPipeName, descriptor, firstOverlappedInstance, 1);
                await pipe.WaitForConnectionAsync(stoppingToken);
                try
                {
                    await RespondAsync(pipe, stoppingToken);
                }
                catch (Exception error) when (error is IOException or OperationCanceledException or InvalidDataException)
                {
                    // The peer can disconnect without affecting the protected enrollment attempt.
                }
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
        catch (Exception error) when (error is IOException or Win32Exception or UnauthorizedAccessException)
        {
            logger.LogError("ENROLLMENT_LOCAL_CHANNEL_UNAVAILABLE");
        }
    }

    private async Task RespondAsync(Stream pipe, CancellationToken stoppingToken)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(30));
        var ct = deadline.Token;
        var body = await ReadFrameAsync(pipe, ct);
        EnrollmentProgress progress;
        try
        {
            if (body.Length == 0)
            {
                progress = enrollment.GetStatus();
            }
            else
            {
                EnrollmentGrantV2? grant;
                try { grant = JsonSerializer.Deserialize<EnrollmentGrantV2>(body, WireJson.Options); }
                catch (JsonException) { grant = null; }
                progress = grant is null
                    ? new(EnrollmentStage.Held, "ENROLLMENT_GRANT_INVALID")
                    : await enrollment.RedeemAsync(grant, ct);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(body);
        }

        var response = JsonSerializer.SerializeToUtf8Bytes(
            new EnrollmentPipeReply(progress.Stage.ToString(), progress.Reason, progress.CertificateSha256, progress.ValidUntilUtc),
            WireJson.Options);
        await WriteFrameAsync(pipe, response, ct);
    }

    internal static async Task<int> RunClientAsync(bool redeem)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = deadline.Token;
        var payload = new byte[MaximumFrameBytes + 1];
        try
        {
            var length = 0;
            if (redeem)
            {
                if (!Console.IsInputRedirected)
                    throw new InvalidDataException("An approved grant must be supplied through redirected standard input.");
                using var input = Console.OpenStandardInput();
                length = await input.ReadAtLeastAsync(payload, payload.Length, throwOnEndOfStream: false, ct);
                if (length is < 1 or > MaximumFrameBytes)
                    throw new InvalidDataException("The grant payload exceeds its allowed size.");
            }

            await using var pipe = new NamedPipeClientStream(".", LocalMaintenanceContract.EnrollmentPipeName, StatusPipeClient.ClientRights,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous, HandleInheritability.None);
            await pipe.ConnectAsync(5000, ct);
            var owner = new NTAccount(@"NT SERVICE", StatusPipeClient.ServiceName).Translate(typeof(SecurityIdentifier));
            if (!owner.Equals(pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier))))
                throw new UnauthorizedAccessException("The enrollment channel did not match the installed service identity.");

            await WriteFrameAsync(pipe, payload.AsMemory(0, length), ct);
            var response = await ReadFrameAsync(pipe, ct);
            var reply = JsonSerializer.Deserialize<EnrollmentPipeReply>(response, WireJson.Options)
                ?? throw new InvalidDataException("Enrollment service returned no progress.");
            Console.WriteLine(JsonSerializer.Serialize(reply, WireJson.Options));
            return redeem && reply.Stage != nameof(EnrollmentStage.CertificateReady) ? 1 : 0;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or
            TimeoutException or OperationCanceledException or IdentityNotMappedException or JsonException)
        {
            Console.Error.WriteLine("ENROLLMENT_LOCAL_REQUEST_UNAVAILABLE");
            return 1;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(payload);
        }
    }

    private static async Task<byte[]> ReadFrameAsync(Stream pipe, CancellationToken ct)
    {
        var header = new byte[sizeof(int)];
        await pipe.ReadExactlyAsync(header, ct);
        var length = BinaryPrimitives.ReadInt32LittleEndian(header);
        if (length is < 0 or > MaximumFrameBytes)
            throw new InvalidDataException("Enrollment frame exceeds its bounds.");
        var body = new byte[length];
        try
        {
            await pipe.ReadExactlyAsync(body, ct);
            return body;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(body);
            throw;
        }
    }

    private static async Task WriteFrameAsync(Stream pipe, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        var header = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
        await pipe.WriteAsync(header, ct);
        await pipe.WriteAsync(payload, ct);
        await pipe.FlushAsync(ct);
    }

    private sealed record EnrollmentPipeReply(string Stage, string Reason, string? CertificateSha256, string? ValidUntilUtc);
}
