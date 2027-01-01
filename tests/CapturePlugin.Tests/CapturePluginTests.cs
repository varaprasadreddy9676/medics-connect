using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using DeviceConnect.Contracts;
using DeviceConnect.Plugin.CaptureParser;
using DeviceConnect.Plugin.CaptureSdk;
using DeviceConnect.Plugin.Contracts.Capture.V2;
using DeviceConnect.Plugin.Runner;
using Google.Protobuf;
using Grpc.Core;
using Xunit;

namespace DeviceConnect.CapturePlugin.Tests;

public sealed class CapturePluginTests
{
    [UnixFact]
    [UnsupportedOSPlatform("windows")]
    public async Task SignedCapturePackageExecutesAsItsOwnProcessAndPreservesExactOriginalFields()
    {
        var now = DateTimeOffset.UtcNow;
        using var rootKey = RSA.Create(2048);
        var caRequest = new CertificateRequest("CN=Synthetic capture publisher CA", rootKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var ca = caRequest.CreateSelfSigned(now.AddHours(-1), now.AddHours(1));

        using var signerKey = RSA.Create(2048);
        var signerRequest = new CertificateRequest("CN=Synthetic capture publisher", signerKey,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        signerRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        signerRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection
        {
            new("1.3.6.1.5.5.7.3.3")
        }, true));
        using var issued = signerRequest.Create(ca, now.AddMinutes(-1), now.AddMinutes(45), [8, 1, 2]);
        using var signer = issued.CopyWithPrivateKey(signerKey);

        var temporary = Directory.CreateTempSubdirectory("dc-v2p-");
        File.SetUnixFileMode(temporary.FullName, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        var publish = temporary.CreateSubdirectory("publish").FullName;
        var evidence = temporary.CreateSubdirectory("evidence").FullName;
        var stage = temporary.CreateSubdirectory("stage").FullName;
        var archive = Path.Combine(temporary.FullName, "capture.dcplugin");
        try
        {
            var appName = typeof(CaptureParserService).Assembly.GetName().Name!;
            var compiled = Path.GetDirectoryName(typeof(CaptureParserService).Assembly.Location)!;
            foreach (var file in Directory.EnumerateFiles(compiled))
            {
                var name = Path.GetFileName(file);
                if (name.StartsWith(appName, StringComparison.Ordinal) ||
                    name.StartsWith("DeviceConnect.Plugin.CaptureSdk.", StringComparison.Ordinal) ||
                    name.StartsWith("DeviceConnect.Contracts.", StringComparison.Ordinal) ||
                    name.StartsWith("Google.Protobuf.", StringComparison.Ordinal) ||
                    name.StartsWith("Grpc.", StringComparison.Ordinal))
                    File.Copy(file, Path.Combine(publish, name));
            }
            foreach (var report in new[] { "tests.json", "sbom.json", "scan.json" })
                File.WriteAllText(Path.Combine(evidence, report), "{\"syntheticTestFixture\":true}");

            string platform = RuntimeInformation.RuntimeIdentifier;
            const string publisher = "capture-fixture-publisher";
            var digest = PackageBuilder.BuildCapture(publish, evidence, "2.0.0", platform, publisher,
                "synthetic-fixture", signer, archive);
            var trust = new PublisherTrust(publisher, ca, WireJson.Sha256(signer.RawData), now.AddMinutes(20), new HashSet<string>());
            Assert.Throws<InvalidDataException>(() => PackageArchive.VerifyAndStage(archive, stage, digest, platform, trust, now));
            var approved = PackageArchive.VerifyCaptureAndStage(archive, stage, digest, platform, trust, now);
            Assert.Equal(CaptureProtocol.PluginId, approved.Manifest.Id);
            Assert.Equal(CaptureProtocol.ContractId, approved.Manifest.Contract.Id);
            Assert.Equal(CaptureProtocol.Capability, Assert.Single(approved.Manifest.Capabilities));
            Assert.Equal(CaptureProtocol.MaxPayloadBytes, approved.Manifest.Limits.MaxInputBytes);

            var nonce = RandomNumberGenerator.GetBytes(32);
            var noncePath = Path.Combine(temporary.FullName, "nonce");
            await File.WriteAllBytesAsync(noncePath, nonce);
            var socket = Path.Combine(temporary.FullName, "p.sock");
            var start = new ProcessStartInfo
            {
                FileName = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet",
                UseShellExecute = false,
                RedirectStandardError = true
            };
            start.ArgumentList.Add(Path.Combine(approved.Directory, approved.Manifest.EntryPoint) + ".dll");
            start.Environment["DC_CAPTURE_PARSER_SOCKET"] = socket;
            start.Environment["DC_CAPTURE_PARSER_VERSION"] = approved.Manifest.Version;
            start.Environment["DC_CAPTURE_PARSER_MANIFEST_SHA256"] = digest;
            start.Environment["DC_CAPTURE_PARSER_NONCE_FILE"] = noncePath;
            using var process = Process.Start(start)!;
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try
            {
                while (!Path.Exists(socket))
                {
                    if (process.HasExited)
                        throw new InvalidOperationException(await process.StandardError.ReadToEndAsync());
                    await Task.Delay(40, deadline.Token);
                }

                var credential = new CaptureParserIdentity("2.0.0", digest, nonce);
                using var client = new CaptureParserClient(socket, credential);
                var frame = Frame("CORRECTED");
                var request = Request(frame);
                var reply = await client.ParseAsync(request, frame, deadline.Token);
                Assert.Equal(ParseOutcome.Parsed, reply.Outcome);
                Assert.Equal(frame.IssuanceId.ToString("D"), reply.Candidate.IssuanceId);
                Assert.Equal(frame.CorrelationSha256, reply.Candidate.CorrelationSha256);
                Assert.Equal("CORRECTED", reply.Candidate.SourceStatus);
                Assert.Equal("15.0", reply.Candidate.RightLexeme);
                Assert.Equal("16.00", reply.Candidate.LeftLexeme);
                Assert.Empty(reply.Candidate.CommandId);

                var invalid = new CaptureParserIdentity("2.0.0", digest, RandomNumberGenerator.GetBytes(32));
                using var rejected = new CaptureParserClient(socket, invalid);
                var reason = await Assert.ThrowsAsync<RpcException>(() => rejected.VerifyAsync(deadline.Token));
                Assert.Equal(StatusCode.PermissionDenied, reason.StatusCode);
            }
            finally
            {
                if (!process.HasExited)
                    process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync();
            }
        }
        finally
        {
            temporary.Delete(recursive: true);
        }
    }

    [Theory]
    [InlineData("FINAL")]
    [InlineData("PRELIMINARY")]
    [InlineData("CORRECTED")]
    [InlineData("QC")]
    public void ExactHostGuardRejectsInventedContextSourceStatusOrLexicalValues(string status)
    {
        var frame = Frame(status);
        var request = Request(frame);
        var reply = new ParseReply { AttemptId = request.AttemptId, RawId = request.RawId,
            PayloadSha256 = request.PayloadSha256, Outcome = ParseOutcome.Parsed, Candidate = CaptureProtocol.CandidateFromFrame(frame) };
        CaptureProtocol.ValidateReply(request, reply, frame);

        foreach (var change in new Action<CaptureCandidate>[]
        {
            candidate => candidate.ContextId = Guid.NewGuid().ToString("D"),
            candidate => candidate.IssuanceId = Guid.NewGuid().ToString("D"),
            candidate => candidate.ContextVersion++,
            candidate => candidate.CommandId = Guid.NewGuid().ToString("D"),
            candidate => candidate.DeviceSessionId = Guid.NewGuid().ToString("D"),
            candidate => candidate.SourceStatus = "UNKNOWN",
            candidate => candidate.LeftLexeme = "16",
            candidate => candidate.CorrelationSha256 = new string('2', 64)
        })
        {
            var altered = reply.Clone();
            change(altered.Candidate);
            Assert.Equal("CAPTURE_PARSER_EVIDENCE_MISMATCH", Assert.Throws<CaptureParserProtocolException>(() =>
                CaptureProtocol.ValidateReply(request, altered, frame)).Code);
        }
    }

    [Fact]
    public void DemandCommandPreservesExactCommandAndSession()
    {
        var command = Guid.NewGuid();
        var frame = Frame("FINAL") with
        {
            Mode = ReferenceCaptureFrameV2.OnDemand,
            CommandId = command,
            SourceMessageId = ReferenceCaptureFrameV2.SourceIdForCommand(command)
        };
        var candidate = CaptureProtocol.CandidateFromFrame(ReferenceCaptureFrameV2.Parse(frame.Encode()));
        Assert.Equal(command.ToString("D"), candidate.CommandId);
        Assert.Equal(frame.DeviceSessionId.ToString("D"), candidate.DeviceSessionId);
        Assert.Equal(frame.ContextVersion, candidate.ContextVersion);
    }

    private static ReferenceCaptureFrameV2 Frame(string status) =>
        new(ReferenceCaptureFrameV2.Unsolicited, "CAPTURE-SYNTHETIC", null, Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), 2, new string('1', 64), status, "15.0", "16.00");

    private static ParseRequest Request(ReferenceCaptureFrameV2 frame)
    {
        var payload = frame.Encode();
        return new ParseRequest
        {
            AttemptId = Guid.NewGuid().ToString("D"),
            RawId = Guid.NewGuid().ToString("D"),
            Payload = ByteString.CopyFrom(payload),
            PayloadSha256 = WireJson.Sha256(payload),
            ProfileLockSha256 = new string('3', 64),
            MappingVersion = CaptureProtocol.MappingVersion
        };
    }
}

[AttributeUsage(AttributeTargets.Method)]
public sealed class UnixFactAttribute : FactAttribute
{
    public UnixFactAttribute()
    {
        if (OperatingSystem.IsWindows())
            Skip = "The external capture parser reference is a Linux/Unix socket executable.";
    }
}
