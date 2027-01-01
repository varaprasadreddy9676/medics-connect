using System.Runtime.Versioning;
using System.Diagnostics;
using System.Text;
using DeviceConnect.Plugin.Contracts.Parser.V1;
using DeviceConnect.Plugin.SampleParser;
using DeviceConnect.Plugin.Sdk;
using Google.Protobuf;
using Grpc.Core;
using Xunit;

namespace DeviceConnect.Plugin.Tests;

public sealed class ParserTests
{
    private const string Fixture = "DC1|MID=SIM-0001|CTX=TEST-ORDER-1001|R=15.0|L=16.00\n";
    private static readonly byte[] Nonce = Enumerable.Range(1, 32).Select(x => (byte)x).ToArray();
    private static readonly string Manifest = new('a', 64);

    [UnixFact]
    [UnsupportedOSPlatform("windows")]
    public async Task LocalGrpcPreservesBytesAndSourcePrecision()
    {
        var directory = Directory.CreateTempSubdirectory("dc-p-");
        File.SetUnixFileMode(directory.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var path = Path.Combine(directory.FullName, "parser.sock");
        try
        {
            var identity = new ParserIdentity("dc.parser.sim-line", "1.0.0", Manifest, Nonce);
            await using var host = ParserApp.Create(path, identity);
            await ParserApp.StartAsync(host, path);
            using var client = new ParserClient(path, identity);

            var request = Request(Fixture);
            var result = await client.ParseAsync(request, "SIM-0001");
            Assert.Equal("b8e946039384de9f74754ed30757d0469a6f9a4487308939f8ea11f1542f3e83", result.PayloadSha256);
            Assert.Equal("TEST-ORDER-1001", result.SourceContextIdentifier);
            Assert.Equal("not-supplied", result.SourceStatus);
            Assert.Equal(ParseStatus.Parsed, result.Status);
            Assert.Collection(result.Fields,
                right => Assert.Equal("15.0", right.DecimalLexeme),
                left => Assert.Equal("16.00", left.DecimalLexeme));
            Assert.Equal(result.ToByteArray(), (await client.ParseAsync(request, "SIM-0001")).ToByteArray());

            var absentContext = await client.ParseAsync(Request(Fixture.Replace("TEST-ORDER-1001", "")), "SIM-0001");
            var warning = Assert.Single(absentContext.Warnings);
            Assert.Equal("UNMATCHED_CONTEXT", warning.Code);
            Assert.True(warning.Blocking);

            var malformed = await client.ParseAsync(Request(Fixture.Replace("15.0", "15.0|X=10")), "SIM-0001");
            Assert.Equal(ParseStatus.InvalidInput, malformed.Status);
            Assert.Empty(malformed.Fields);

            var wrongVersion = new ParserIdentity("dc.parser.sim-line", "1.0.1", Manifest, Nonce);
            using var rejected = new ParserClient(path, wrongVersion);
            var error = await Assert.ThrowsAsync<RpcException>(() => rejected.VerifyAsync());
            Assert.Equal(StatusCode.PermissionDenied, error.StatusCode);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    [UnixFact]
    [UnsupportedOSPlatform("windows")]
    public Task IndependentParserExecutableUsesPrivateGrpcSocket() =>
        RunParserExecutable(typeof(ReferenceParser).Assembly.Location, "1.0.0", Manifest);

    [UnsupportedOSPlatform("windows")]
    internal static async Task RunParserExecutable(string assemblyPath, string version, string manifestDigest)
    {
        var directory = Directory.CreateTempSubdirectory("dc-x-");
        File.SetUnixFileMode(directory.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var path = Path.Combine(directory.FullName, "parser.sock");
        var noncePath = Path.Combine(directory.FullName, "nonce");
        await File.WriteAllBytesAsync(noncePath, Nonce);
        var executable = new ProcessStartInfo
        {
            FileName = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet",
            UseShellExecute = false,
            RedirectStandardError = true
        };
        executable.ArgumentList.Add(assemblyPath);
        executable.Environment["DC_PARSER_SOCKET"] = path;
        executable.Environment["DC_PARSER_VERSION"] = version;
        executable.Environment["DC_PARSER_MANIFEST_SHA256"] = manifestDigest;
        executable.Environment["DC_PARSER_NONCE_FILE"] = noncePath;
        using var process = Process.Start(executable)!;
        using var startup = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        using var client = new ParserClient(path, new ParserIdentity("dc.parser.sim-line", version, manifestDigest, Nonce));
        try
        {
            while (!File.Exists(path))
            {
                if (process.HasExited)
                    throw new InvalidOperationException(await process.StandardError.ReadToEndAsync());
                await Task.Delay(30, startup.Token);
            }

            var result = await client.ParseAsync(Request(Fixture), "SIM-0001", startup.Token);
            Assert.Equal(ParseStatus.Parsed, result.Status);
            Assert.Equal("16.00", result.Fields[1].DecimalLexeme);
        }
        finally
        {
            if (!process.HasExited)
                process.Kill();
            await process.WaitForExitAsync();
            directory.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("DC1|MID=SIM-0001|CTX=TEST-ORDER-1001|R=15.0|L=16.00\r\n")]
    [InlineData("DC1|MID=SIM-0001|CTX=TEST-ORDER-1001|R=15.0|L=16.00")]
    [InlineData("DC1|MID=SIM-0001|CTX=TEST-ORDER-1001|R=١٥.٠|L=16.00\n")]
    [InlineData("DC1|MID=SIM-0001|CTX=TEST-ORDER-1001|R=15.0|L=1e1\n")]
    [InlineData("DC1|MID=SIM-0001|CTX=TEST-ORDER-1001|R=-15.0|L=16.00\n")]
    public void InvalidFramesCannotProduceReferenceCandidates(string input) =>
        Assert.Null(ParserWire.ReadReferenceFrame(Encoding.UTF8.GetBytes(input)));

    [Fact]
    public void AlteredCandidateFailsHostValidation()
    {
        var request = Request(Fixture);
        var reply = new ParseReply
        {
            AttemptId = request.AttemptId,
            RawId = request.RawId,
            PayloadSha256 = request.PayloadSha256,
            Status = ParseStatus.Parsed,
            SourceStatus = "not-supplied",
            SourceContextIdentifier = "TEST-ORDER-1001",
            SourceMessageId = "SIM-0001",
            Fields =
            {
                new CandidateField { SourceField = "R", ValueKind = "decimal", OriginalValue = "15.0", DecimalLexeme = "15.0" },
                new CandidateField { SourceField = "L", ValueKind = "decimal", OriginalValue = "16.00", DecimalLexeme = "16.00" }
            }
        };
        ParserWire.ValidateReply(request, reply, "SIM-0001");
        reply.Fields[1].DecimalLexeme = "16";
        Assert.Throws<ParserProtocolException>(() => ParserWire.ValidateReply(request, reply, "SIM-0001"));
    }

    private static ParseRequest Request(string input)
    {
        var payload = ByteString.CopyFromUtf8(input);
        return new ParseRequest
        {
            AttemptId = Guid.NewGuid().ToString("D"),
            RawId = Guid.NewGuid().ToString("D"),
            ProfileLockSha256 = new string('1', 64),
            PayloadSha256 = ParserWire.Sha256(payload.Span),
            Payload = payload,
            MappingVersion = ParserWire.MappingVersion
        };
    }
}

[AttributeUsage(AttributeTargets.Method)]
public sealed class UnixFactAttribute : FactAttribute
{
    public UnixFactAttribute()
    {
        if (OperatingSystem.IsWindows())
            Skip = "Unix-domain socket and staging tests require a supported Unix host.";
    }
}
