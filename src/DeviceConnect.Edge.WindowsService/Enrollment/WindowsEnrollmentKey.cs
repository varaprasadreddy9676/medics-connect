using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace DeviceConnect.Edge.WindowsService.Enrollment;

internal static class WindowsEnrollmentKey
{
    private static readonly CngProvider Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;

    internal static RSACng Open(EnrollmentPolicy policy, string grantId, bool create)
    {
        var name = $"DeviceConnect.Enrollment.{policy.GatewayId}.{grantId}";
        const CngKeyOpenOptions scope = CngKeyOpenOptions.MachineKey | CngKeyOpenOptions.Silent;
        CngKey Key() => CngKey.Open(name, Provider, scope);
        using var key = create && !CngKey.Exists(name, Provider, scope) ? Create(name) : Key();
        if (!key.IsMachineKey || key.AlgorithmGroup != CngAlgorithmGroup.Rsa || key.KeySize != 3072 ||
            key.ExportPolicy != CngExportPolicies.None || key.KeyUsage != CngKeyUsages.Signing)
            throw new CryptographicException("Enrollment requires a nonexportable machine signing key.");
        return new RSACng(key);
    }

    private static CngKey Create(string keyName)
    {
        var length = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32LittleEndian(length, 3072);
        var parameters = new CngKeyCreationParameters
        {
            Provider = Provider, KeyCreationOptions = CngKeyCreationOptions.MachineKey,
            ExportPolicy = CngExportPolicies.None, KeyUsage = CngKeyUsages.Signing,
        };
        parameters.Parameters.Add(new CngProperty("Length", length, CngPropertyOptions.None));
        return CngKey.Create(CngAlgorithm.Rsa, keyName, parameters);
    }

    internal static (string Csr, string Proof) PrepareRequest(RSA rsa, Guid grant, string nonce)
    {
        var request = new CertificateRequest("CN=Device Connect Enrollment", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var csr = request.CreateSigningRequest();
        var proof = rsa.SignData(DeviceConnect.Contracts.EnrollmentV2.ProofMessage(grant, nonce, csr),
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return (Convert.ToBase64String(csr), Convert.ToBase64String(proof));
    }
}
