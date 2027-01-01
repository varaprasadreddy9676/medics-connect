using System.Buffers.Text;
using System.Net.Security;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Pkcs;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.Ownership;
using DeviceConnect.Edge.WindowsService.Enrollment;
using DeviceConnect.Edge.WindowsService;

[assembly: SupportedOSPlatform("windows")]

if (!OperatingSystem.IsWindows() || args is not (["--synthetic"] or ["--write-trust-fixtures", _]))
    throw new InvalidOperationException("Use the synthetic enrollment probe on the Windows validation host.");

using var httpsKey = RSA.Create(3072);
using var issuerKey = RSA.Create(3072);
using var otherKey = RSA.Create(3072);
var now = DateTimeOffset.UtcNow;
using var httpsCa = CreateAuthority(httpsKey, "Synthetic Enrollment HTTPS");
using var issuer = CreateAuthority(issuerKey, "Synthetic Enrollment Issuance");
using var other = CreateAuthority(otherKey, "Synthetic Other Enrollment Issuance");
var policy = new EnrollmentPolicy("2.0", "https://localhost:8447/", Guid.NewGuid().ToString("D"),
    Guid.NewGuid().ToString("D"), Guid.NewGuid().ToString("D"), WireJson.Sha256(httpsCa.RawData),
    WireJson.Sha256("synthetic-server-leaf-pin"u8), WireJson.Sha256(issuer.RawData), null);
Require(!((policy with { Origin = "https://localhost:8447/arbitrary" }).IsValid()), "endpoint cannot supply a path");
Require(!((policy with { Origin = "http://localhost:8447/" }).IsValid()), "HTTP is refused");
Require(!((policy with { Origin = "https://user@localhost:8447/" }).IsValid()), "URL credentials are refused");
using var trust = WindowsEnrollmentTrust.Create(policy, httpsCa.RawData, issuer.RawData);
Require(trust.RedeemUri == new Uri("https://localhost:8447/api/v2/enrollment/redeem-scoped"), "only scoped redeem route");
try
{
    using var ignored = WindowsEnrollmentTrust.Create(policy, httpsCa.RawData, other.RawData);
    throw new InvalidOperationException("An unapproved issuer was accepted.");
}
catch (InvalidDataException)
{
}

var serverRequest = new CertificateRequest("CN=Windows enrollment test server", otherKey, HashAlgorithmName.SHA256,
    RSASignaturePadding.Pkcs1);
var san = new SubjectAlternativeNameBuilder();
san.AddDnsName("localhost");
serverRequest.CertificateExtensions.Add(san.Build());
serverRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
serverRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, true));
using var server = serverRequest.Create(httpsCa, now.AddMinutes(-1), now.AddHours(1), RandomNumberGenerator.GetBytes(16));
var installPolicy = policy with { HttpsCertificateSha256 = WireJson.Sha256(server.RawData) };
if (args is ["--write-trust-fixtures", var outputDirectory])
{
    var directory = new DirectoryInfo(Path.GetFullPath(outputDirectory));
    if (directory.Exists || directory.Parent is not { Exists: true })
        throw new InvalidOperationException("Supply a new scratch directory under the test runner's fixture directory.");
    directory.Create();
    WriteTrustBundle("approved", installPolicy);
    WriteTrustBundle("wrong-pin", installPolicy with { HttpsCertificateSha256 = new string('a', 64) });
    WriteTrustBundle("changed-facility", installPolicy with { FacilityId = Guid.NewGuid().ToString("D") });
    return;

    void WriteTrustBundle(string name, EnrollmentPolicy approval)
    {
        var bundle = directory.CreateSubdirectory(name);
        File.WriteAllBytes(Path.Combine(bundle.FullName, WindowsEnrollmentTrust.PolicyFile),
            JsonSerializer.SerializeToUtf8Bytes(approval, WireJson.Options));
        File.WriteAllBytes(Path.Combine(bundle.FullName, WindowsEnrollmentTrust.HttpsAuthorityFile), httpsCa.RawData);
        File.WriteAllBytes(Path.Combine(bundle.FullName, WindowsEnrollmentTrust.ClientAuthorityFile), issuer.RawData);
        File.WriteAllBytes(Path.Combine(bundle.FullName, WindowsEnrollmentTrust.HttpsLeafFile), server.RawData);
    }
}

using var installed = WindowsEnrollmentTrust.Create(installPolicy, httpsCa.RawData, issuer.RawData);
Require(installed.VerifyServerLeaf(server.RawData, now) && !installed.VerifyServerLeaf(other.RawData, now),
    "install verifies the exact approved HTTPS leaf");
using var wrongHost = WindowsEnrollmentTrust.Create(installPolicy with { Origin = "https://other.example.invalid/" },
    httpsCa.RawData, issuer.RawData);
Require(!wrongHost.VerifyServerLeaf(server.RawData, now), "install refuses a mismatched hostname with the correct pin");
var update = installPolicy with { PriorCertificateSha256 = new string('a', 64) };
Require(WindowsEnrollmentTrustInstaller.CanUpdate(installPolicy, installPolicy) &&
    WindowsEnrollmentTrustInstaller.CanUpdate(installPolicy, update) &&
    !WindowsEnrollmentTrustInstaller.CanUpdate(update, installPolicy) &&
    !WindowsEnrollmentTrustInstaller.CanUpdate(installPolicy, update with { Origin = "https://other.example.invalid/" }) &&
    !WindowsEnrollmentTrustInstaller.CanUpdate(installPolicy, update with { FacilityId = Guid.NewGuid().ToString("D") }),
    "only the approved prior certificate selector can change in the installed policy");

var grant = Guid.NewGuid();
var nonce = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
var code = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
Require(EnrollmentV2.TryToken(nonce, out var nonceBytes), "test nonce bounds");
Require(EnrollmentV2.TryToken(code, out var codeBytes), "test code bounds");
var keyName = $"DeviceConnect.Enrollment.{policy.GatewayId}.{grant:D}";
var scratch = Directory.CreateTempSubdirectory("device-connect-machine-enrollment-");
try
{
    using var key = WindowsEnrollmentKey.Open(policy, grant.ToString("D"), create: true);
    var (csr, proof) = WindowsEnrollmentKey.PrepareRequest(key, grant, nonce);
    var csrBytes = Convert.FromBase64String(csr);
    var parsed = CertificateRequest.LoadSigningRequest(csrBytes.AsSpan(), HashAlgorithmName.SHA256, out var read,
        CertificateRequestLoadOptions.Default, RSASignaturePadding.Pkcs1);
    using (var publicKey = parsed.PublicKey.GetRSAPublicKey())
    {
        Require(read == csrBytes.Length && publicKey is not null && publicKey.KeySize == 3072 &&
            publicKey.VerifyData(EnrollmentV2.ProofMessage(grant, nonce, csrBytes), Convert.FromBase64String(proof),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1), "exact nonce-bound CSR proof");
    }
    using (var reopened = WindowsEnrollmentKey.Open(policy, grant.ToString("D"), create: false))
        Require(reopened.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(key.ExportSubjectPublicKeyInfo()), "same machine key survives open");
    try
    {
        _ = key.ExportParameters(includePrivateParameters: true);
        throw new InvalidOperationException("Enrollment key allowed private export.");
    }
    catch (CryptographicException)
    {
    }

    var attempt = new EnrollmentAttempt("2.0", trust.Fingerprint, grant.ToString("D"), WireJson.Sha256(codeBytes),
        WireJson.Sha256(nonceBytes), WireJson.Utc(now.AddMinutes(5)), csr, proof, null, null);
    var statePath = Path.Combine(scratch.FullName, "attempt");
    var state = new WindowsEnrollmentState(statePath, _ => { });
    using (state.Lock())
    {
        state.Write(attempt);
        Require(new WindowsEnrollmentState(statePath, _ => { }).Read() == attempt, "exact DPAPI request survives reopening");
    }

    using var leaf = Issue(issuer, key, policy.GatewayId);
    var reply = Receipt(leaf);
    Require(WindowsEnrollmentService.ValidateIssued(trust, attempt, reply, key, now), "exact independently issued certificate");
    Require(!WindowsEnrollmentService.ValidateIssued(trust, attempt, reply with { TenantId = Guid.NewGuid().ToString("D") }, key, now) &&
        !WindowsEnrollmentService.ValidateIssued(trust, attempt, reply with { FacilityId = Guid.NewGuid().ToString("D") }, key, now) &&
        !WindowsEnrollmentService.ValidateIssued(trust, attempt, reply with { GatewayId = Guid.NewGuid().ToString("D") }, key, now) &&
        !WindowsEnrollmentService.ValidateIssued(trust, attempt, reply with { PriorOverlapUntilUtc = WireJson.Utc(now) }, key, now),
        "scope and enrollment mode are checked on response");
    using (var wrongAuthority = Issue(other, key, policy.GatewayId))
    using (var wrongSubject = Issue(issuer, key, Guid.NewGuid().ToString("D")))
    using (var wrongKey = Issue(issuer, otherKey, policy.GatewayId))
        Require(!WindowsEnrollmentService.ValidateIssued(trust, attempt, Receipt(wrongAuthority), key, now) &&
            !WindowsEnrollmentService.ValidateIssued(trust, attempt, Receipt(wrongSubject), key, now) &&
            !WindowsEnrollmentService.ValidateIssued(trust, attempt, Receipt(wrongKey), key, now),
            "issuer, identity and persisted key are independently bound");

    var profileLock = "{}"u8.ToArray();
    var signedAssignment = new Assignment(true, Guid.Parse(policy.TenantId), Guid.Parse(policy.GatewayId),
        Guid.NewGuid(), 1, Guid.NewGuid(), WireJson.Sha256(profileLock), now.AddMinutes(-1), now.AddHours(1),
        new Uri("https://localhost:8443/"), reply.CertificateSha256, TcpPort: 10001, FacilityId: Guid.Parse(policy.FacilityId));
    var assignRequest = new CertificateRequest("CN=Synthetic assignment fixture", otherKey, HashAlgorithmName.SHA256,
        RSASignaturePadding.Pkcs1);
    assignRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    using var assignmentSigner = assignRequest.CreateSelfSigned(now.AddMinutes(-2), now.AddHours(1));
    Assignment ReadAssignment(Assignment value)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value, WireJson.Options);
        var signature = new SignedCms(new ContentInfo(bytes), detached: true);
        signature.ComputeSignature(new CmsSigner(assignmentSigner), silent: true);
        return Assignment.Read(assignmentSigner.RawData, bytes, signature.Encode(), profileLock);
    }

    var approved = ReadAssignment(signedAssignment);
    var approvedSpool = new CaptureSpoolLimits(536_870_912, 134_217_728);
    Require(approved.EffectiveCaptureSpool == CaptureSpoolLimits.Default &&
        ReadAssignment(signedAssignment with { CaptureSpool = approvedSpool }).EffectiveCaptureSpool == approvedSpool,
        "signed assignment binds the exact site V2 journal limits and keeps old defaults");
    foreach (var invalid in new[]
    {
        signedAssignment with { CaptureSpool = approvedSpool with { MinimumFreeBytes = 0 } },
        signedAssignment with { CaptureSpool = approvedSpool with { MaximumStoredBytes = long.MaxValue } },
        signedAssignment with { CaptureSpool = approvedSpool, FacilityId = null },
        signedAssignment with { CaptureSpool = approvedSpool, TcpPort = null, ReadyFile = new(Guid.NewGuid(), null) }
    })
    {
        try
        {
            _ = ReadAssignment(invalid);
            throw new InvalidOperationException("An invalid signed V2 journal limit was accepted.");
        }
        catch (InvalidDataException)
        {
        }
    }
    var privateOrigin = new Uri("https://ingress.pilot.example.invalid/");
    var privateBinding = ReadAssignment(signedAssignment with { CloudOrigin = privateOrigin,
        CloudTlsServerSha256 = WireJson.Sha256(assignmentSigner.RawData) });
    Require(privateBinding.HasPinnedSiteCloud, "the signed private pilot cloud has a facility and exact TLS leaf");
    try
    {
        _ = ReadAssignment(signedAssignment with { CloudOrigin = privateOrigin });
        throw new InvalidOperationException("An unpinned facility-bound cloud origin was accepted.");
    }
    catch (InvalidDataException)
    {
    }
    var pin = Convert.FromHexString(privateBinding.CloudTlsServerSha256!);
    Require(WindowsGatewayTls.MatchesPinnedLeaf(assignmentSigner, SslPolicyErrors.None, pin) &&
        !WindowsGatewayTls.MatchesPinnedLeaf(assignmentSigner, SslPolicyErrors.RemoteCertificateNameMismatch, pin) &&
        !WindowsGatewayTls.MatchesPinnedLeaf(assignmentSigner, SslPolicyErrors.RemoteCertificateChainErrors, pin) &&
        !WindowsGatewayTls.MatchesPinnedLeaf(issuer, SslPolicyErrors.None, pin),
        "private cloud TLS requires hostname, chain and the exact approved leaf");
    var complete = attempt with { Certificate = reply };
    Require(WindowsEnrollmentService.SelectCredential(trust, approved, complete, now) == reply,
        "signed assignment selects the issued credential");
    Require(WindowsEnrollmentService.SelectCredential(trust, approved with { FacilityId = null }, complete, now) is null &&
        WindowsEnrollmentService.SelectCredential(trust, approved with { FacilityId = Guid.NewGuid() }, complete, now) is null &&
        WindowsEnrollmentService.SelectCredential(trust, approved with { GatewayId = Guid.NewGuid() }, complete, now) is null &&
        WindowsEnrollmentService.SelectCredential(trust, approved with { TenantId = Guid.NewGuid() }, complete, now) is null &&
        WindowsEnrollmentService.SelectCredential(trust,
            approved with { GatewayCertificateSha256 = new string('0', 64) }, complete, now) is null,
        "the issued credential is unavailable for a different or incomplete signed binding");

    var renewalPolicy = policy with { PriorCertificateSha256 = reply.CertificateSha256 };
    using var renewalTrust = WindowsEnrollmentTrust.Create(renewalPolicy, httpsCa.RawData, issuer.RawData);
    Require(WindowsEnrollmentService.CanStartRenewal(renewalTrust, complete) &&
        WindowsEnrollmentService.SelectCredential(renewalTrust, approved, complete, now) == reply,
        "approved prior remains usable before the renewal attempt starts");
    using var changedTrust = WindowsEnrollmentTrust.Create(renewalPolicy with { Origin = "https://localhost:9447/" },
        httpsCa.RawData, issuer.RawData);
    Require(!WindowsEnrollmentService.CanStartRenewal(changedTrust, complete), "renewal cannot change the established trust scope");

    var renewing = attempt with { GrantId = Guid.NewGuid().ToString("D"), PolicySha256 = renewalTrust.Fingerprint,
        CredentialScopeSha256 = renewalTrust.CredentialScopeSha256, PreviousCertificate = reply };
    using var newLeaf = Issue(issuer, otherKey, policy.GatewayId);
    var renewed = Receipt(newLeaf) with { GrantId = renewing.GrantId, PriorOverlapUntilUtc = WireJson.Utc(now.AddMinutes(10)) };
    Require(WindowsEnrollmentService.ValidateIssued(renewalTrust, renewing, renewed, otherKey, now),
        "renewal verifies a new key and bounded old-certificate overlap");
    Require(WindowsEnrollmentService.SelectCredential(renewalTrust, approved, renewing, now) == reply,
        "pending renewal leaves the prior certificate available to the old assignment");
    var afterRenewal = renewing with { Certificate = renewed };
    var approvedRotation = new OwnershipCertificateRotation(reply.CertificateSha256, renewed.CertificateSha256);
    var replacement = approved with { Generation = approved.Generation + 1, GatewayCertificateSha256 = renewed.CertificateSha256 };
    Require(WindowsEnrollmentCutover.Matches(approved, replacement, approvedRotation) &&
        !WindowsEnrollmentCutover.Matches(approved, replacement with { Generation = approved.Generation }, approvedRotation) &&
        !WindowsEnrollmentCutover.Matches(approved, replacement with { DeviceId = Guid.NewGuid() }, approvedRotation) &&
        !WindowsEnrollmentCutover.Matches(approved, replacement with { CaptureSpool = approvedSpool }, approvedRotation) &&
        !WindowsEnrollmentCutover.Matches(approved, replacement with { FacilityId = Guid.NewGuid() }, approvedRotation),
        "the cutover changes the approved credential and advances the same assignment generation");
    Require(WindowsEnrollmentService.SelectCredential(renewalTrust, approved, afterRenewal, now) == reply &&
        WindowsEnrollmentService.SelectCredential(renewalTrust, approved, afterRenewal, now.AddMinutes(10)) is null &&
        WindowsEnrollmentService.SelectCredential(renewalTrust,
            approved with { GatewayCertificateSha256 = renewed.CertificateSha256 }, afterRenewal, now) == renewed,
        "only the matching signed assignment selects each credential before and after overlap");
    using (state.Lock())
    {
        state.Write(afterRenewal);
        Require(new WindowsEnrollmentState(statePath, _ => { }).Read() == afterRenewal,
            "the renewal and retained prior credential survive one atomic state write");
    }

    using var attached = leaf.CopyWithPrivateKey(key);
    Require(attached.HasPrivateKey, "certificate attaches to system-owned key reference");
    using (state.Lock())
    {
        state.Write(attempt with { Certificate = reply });
        Require(state.Read()?.Certificate == reply, "durable certificate response");
    }
    var stateBytes = File.ReadAllBytes(statePath);
    stateBytes[^1] ^= 1;
    File.WriteAllBytes(statePath, stateBytes);
    try
    {
        _ = state.Read();
        throw new InvalidOperationException("Modified DPAPI state was accepted.");
    }
    catch (CryptographicException)
    {
    }
    Console.WriteLine("PASS Windows synthetic enrollment: nonexportable machine key, scoped proof, approved leaf and exact durable state.");
}
finally
{
    if (CngKey.Exists(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey))
    {
        using var fixtureKey = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey);
        fixtureKey.Delete();
    }
    scratch.Delete(recursive: true);
    CryptographicOperations.ZeroMemory(codeBytes);
    CryptographicOperations.ZeroMemory(nonceBytes);
}

EnrollmentCertificateV2 Receipt(X509Certificate2 leaf) => new("2.0", grant.ToString("D"), policy.TenantId, policy.FacilityId,
    policy.GatewayId, Convert.ToBase64String(leaf.RawData), WireJson.Sha256(leaf.RawData),
    WireJson.Utc(leaf.NotAfter.ToUniversalTime()), null);

X509Certificate2 Issue(X509Certificate2 authority, RSA key, string gateway)
{
    var request = new CertificateRequest($"CN=Device Connect Gateway {gateway}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.2") }, true));
    return request.Create(authority, now.AddMinutes(-1), now.AddDays(29), RandomNumberGenerator.GetBytes(16));
}

X509Certificate2 CreateAuthority(RSA key, string name)
{
    var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
    return request.CreateSelfSigned(now.AddDays(-1), now.AddDays(60));
}

static void Require(bool condition, string check)
{
    if (!condition)
        throw new InvalidOperationException($"Windows enrollment probe failed. {check}.");
}
