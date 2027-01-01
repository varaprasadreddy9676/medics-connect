using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using DeviceConnect.Artifacts;
using DeviceConnect.Contracts;
using Xunit;

namespace DeviceConnect.Artifact.Tests;

public sealed class ArtifactContractTests
{
    [Fact]
    public void GoldenArtifactManifestAndOriginalBytesMatch()
    {
        var request = Read<ArtifactInitV2>("artifact-init.v2.json");
        var complete = Read<ArtifactCompleteV2>("artifact-manifest.v2.json");
        var bytes = "opaque synthetic file\n"u8.ToArray();

        Assert.True(request.IsValid());
        Assert.True(complete.IsValid());
        Assert.Equal(WireJson.Sha256(bytes), request.ArtifactSha256);
        Assert.Equal(bytes.Length, request.ByteLength);
        Assert.Equal(complete.ManifestSha256, ArtifactV2.ManifestDigest(complete.Parts));
        Assert.Equal(bytes.Length, ArtifactV2.ExpectedPartBytes(request.ByteLength, 1));
    }

    [Fact]
    public void MultipartSizeFencingAndCanonicalManifestDenyAlteredMetadata()
    {
        var request = Read<ArtifactInitV2>("artifact-init.v2.json");
        var complete = Read<ArtifactCompleteV2>("artifact-manifest.v2.json");
        Assert.False((request with { SchemaVersion = "1.0" }).IsValid());
        Assert.False((request with { Sequence = "01" }).IsValid());
        Assert.False((request with { ByteLength = ArtifactV2.MaxBytes + 1 }).IsValid());
        Assert.False((request with { DeviceId = Guid.Empty.ToString("D") }).IsValid());
        Assert.False((request with { MediaType = "text/html" }).IsValid());
        Assert.False((complete with { Parts = [complete.Parts[0] with { PartNumber = 2 }] }).IsValid());
        Assert.False((complete with { Parts = [complete.Parts[0] with { ByteLength = 1 }] }).IsValid());

        var twoParts = ArtifactV2.PartBytes + 1L;
        Assert.Equal(2, ArtifactV2.PartCount(twoParts));
        Assert.Equal(ArtifactV2.PartBytes, ArtifactV2.ExpectedPartBytes(twoParts, 1));
        Assert.Equal(1, ArtifactV2.ExpectedPartBytes(twoParts, 2));
        Assert.Equal(0, ArtifactV2.ExpectedPartBytes(twoParts, 3));
    }

    [Theory]
    [InlineData("stream: OK", ArtifactScanDecision.Clean)]
    [InlineData("stream: scoped-synthetic-signature FOUND", ArtifactScanDecision.Blocked)]
    [InlineData("stream: scanner fault ERROR", ArtifactScanDecision.TemporarilyUnavailable)]
    public async Task ClamClientSendsLengthDelimitedExactBytesAndDistinguishesVerdicts(string response, ArtifactScanDecision expected)
    {
        using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var scanner = new ClamAvArtifactScanner(listener.LocalEndpoint);
        var bytes = Enumerable.Range(0, 130_000).Select(value => (byte)(value % 255)).ToArray();
        await using var input = new MemoryStream(bytes, writable: false);
        var scan = scanner.ScanAsync(input, bytes.LongLength, cancellation.Token);
        using var peer = await listener.AcceptTcpClientAsync(cancellation.Token);
        await using var connection = peer.GetStream();
        var command = new byte[10];
        await connection.ReadExactlyAsync(command, cancellation.Token);
        Assert.Equal("zINSTREAM\0"u8.ToArray(), command);

        var prefix = new byte[4];
        using var actual = new MemoryStream();
        while (true)
        {
            await connection.ReadExactlyAsync(prefix, cancellation.Token);
            var count = BinaryPrimitives.ReadUInt32BigEndian(prefix);
            if (count == 0)
            {
                break;
            }

            Assert.InRange(count, 1u, 65_536u);
            var payload = new byte[count];
            await connection.ReadExactlyAsync(payload, cancellation.Token);
            actual.Write(payload);
        }

        Assert.Equal(bytes, actual.ToArray());
        await connection.WriteAsync(System.Text.Encoding.ASCII.GetBytes(response + "\0"), cancellation.Token);
        Assert.Equal(expected, await scan);
    }

    private static T Read<T>(string fixture) =>
        JsonSerializer.Deserialize<T>(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, fixture)), WireJson.Options)!;
}
