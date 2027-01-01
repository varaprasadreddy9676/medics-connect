using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using DeviceConnect.Contracts;

namespace DeviceConnect.Edge.Core;

public sealed record Assignment(
    bool SyntheticOnly, Guid TenantId, Guid GatewayId, Guid AssignmentId, long Generation, Guid DeviceId,
    string ProfileLockSha256, DateTimeOffset NotBeforeUtc, DateTimeOffset ExpiresAtUtc,
    Uri CloudOrigin, string GatewayCertificateSha256, int? TcpPort = null, SerialSettings? Serial = null,
    ReadyFileSettings? ReadyFile = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? FacilityId = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? CloudTlsServerSha256 = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] CaptureSpoolLimits? CaptureSpool = null)
{
    [JsonIgnore]
    public bool HasPinnedSiteCloud => !CloudOrigin.IsLoopback && CloudOrigin.HostNameType == UriHostNameType.Dns &&
        FacilityId is { } facility && facility != Guid.Empty && WireJson.IsDigest(CloudTlsServerSha256);

    [JsonIgnore]
    public CaptureSpoolLimits EffectiveCaptureSpool => CaptureSpool ?? CaptureSpoolLimits.Default;

    public LaneIdentity Lane => new(TenantId, GatewayId, AssignmentId, Generation, DeviceId, ProfileLockSha256);

    public static Assignment Read(string directory)
    {
        return Read(ReadBounded(directory, "assignment-authority.cer", 8192),
            ReadBounded(directory, "assignment.json", 16_384),
            ReadBounded(directory, "assignment.p7s", 16_384),
            ReadBounded(directory, "profile-lock.json", 65_536));
    }

    public static Assignment Read(ReadOnlySpan<byte> authorityCertificate, byte[] body, byte[] detachedSignature, byte[] profileLock)
    {
        if (authorityCertificate.Length is < 1 or > 8192 || body.Length is < 1 or > 16_384 ||
            detachedSignature.Length is < 1 or > 16_384 || profileLock.Length is < 1 or > 65_536)
            throw new InvalidDataException("Assignment input crosses size bound.");

        using var authority = X509CertificateLoader.LoadCertificate(authorityCertificate);
        var bytes = body.ToArray();
        var lockBytes = profileLock.ToArray();
        var signature = new SignedCms(new ContentInfo(bytes), detached: true);
        signature.Decode(detachedSignature.ToArray());
        var now = DateTimeOffset.UtcNow;
        if (signature.SignerInfos.Count != 1 || signature.SignerInfos[0].Certificate is not { } signer ||
            !CryptographicOperations.FixedTimeEquals(signer.GetCertHash(HashAlgorithmName.SHA256),
                authority.GetCertHash(HashAlgorithmName.SHA256)) ||
            signature.SignerInfos[0].DigestAlgorithm.Value is not
                ("2.16.840.1.101.3.4.2.1" or "2.16.840.1.101.3.4.2.2" or "2.16.840.1.101.3.4.2.3") ||
            authority.Extensions.OfType<X509KeyUsageExtension>().SingleOrDefault() is not { } authorityUsage ||
            !authorityUsage.KeyUsages.HasFlag(X509KeyUsageFlags.DigitalSignature) ||
            now.UtcDateTime < authority.NotBefore.ToUniversalTime() ||
            now.UtcDateTime >= authority.NotAfter.ToUniversalTime())
            throw new CryptographicException("Assignment signer is not authorized.");
        signature.CheckSignature(verifySignatureOnly: true);

        var assignment = JsonSerializer.Deserialize<Assignment>(bytes, WireJson.Options)
            ?? throw new InvalidDataException("Assignment body is missing.");
        assignment.Validate(now);
        if (!MatchesDigest(lockBytes, assignment.ProfileLockSha256))
            throw new CryptographicException("Profile lock is not bound to the assignment.");
        return assignment;
    }

    private static bool MatchesDigest(byte[] bytes, string expected) =>
        CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), Convert.FromHexString(expected));

    private void Validate(DateTimeOffset now)
    {
        var transports = (TcpPort.HasValue ? 1 : 0) + (Serial is null ? 0 : 1) + (ReadyFile is null ? 0 : 1);
        if (!SyntheticOnly || TenantId == Guid.Empty || GatewayId == Guid.Empty || AssignmentId == Guid.Empty ||
            DeviceId == Guid.Empty || FacilityId == Guid.Empty || Generation < 1 || !WireJson.IsDigest(ProfileLockSha256) || !WireJson.IsDigest(GatewayCertificateSha256) ||
            NotBeforeUtc.Offset != TimeSpan.Zero || ExpiresAtUtc.Offset != TimeSpan.Zero ||
            NotBeforeUtc > now || ExpiresAtUtc <= now || ExpiresAtUtc - NotBeforeUtc > TimeSpan.FromDays(7) ||
            CloudOrigin is null || !CloudOrigin.IsAbsoluteUri || CloudOrigin.Scheme != Uri.UriSchemeHttps ||
            CloudOrigin.AbsolutePath != "/" || CloudOrigin.UserInfo.Length != 0 || CloudOrigin.Query.Length != 0 ||
            CloudOrigin.Fragment.Length != 0 || transports != 1 ||
            (CloudTlsServerSha256 is not null && !HasPinnedSiteCloud) ||
            (FacilityId is not null && !CloudOrigin.IsLoopback && !HasPinnedSiteCloud) ||
            (TcpPort is { } port && port is < 1 or > 65_535) ||
            (Serial is { } serial && !serial.IsValid()) ||
            (ReadyFile is { } file && !file.IsValid()) ||
            (CaptureSpool is { } spool && (!spool.IsValid() || FacilityId is null || ReadyFile is not null)))
            throw new InvalidDataException("Assignment fields exceed the signed reference service policy.");
    }

    private static byte[] ReadBounded(string directory, string file, int limit)
    {
        using var input = new FileStream(Path.Combine(directory, file), FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length < 1 || input.Length > limit)
            throw new InvalidDataException("Assignment input crosses size bound.");
        byte[] bytes = new byte[(int)input.Length];
        input.ReadExactly(bytes);
        return bytes;
    }
}

public sealed record SerialSettings(string PortName, int BaudRate, int DataBits, int Parity, int StopBits)
{
    public bool IsValid() => PortName is not null &&
        Regex.IsMatch(PortName, @"\ACOM[1-9][0-9]{0,3}\z", RegexOptions.NonBacktracking) &&
        BaudRate is >= 300 and <= 115_200 && DataBits is >= 7 and <= 8 &&
        Parity is >= 0 and <= 4 && StopBits is 1 or 2;
}

public sealed record ReadyFileSettings(Guid InboxId, Guid? ArtifactId)
{
    public bool IsValid() => InboxId != Guid.Empty && ArtifactId != Guid.Empty;
}

public sealed record CaptureSpoolLimits(long MaximumStoredBytes, long MinimumFreeBytes)
{
    public const long DefaultMaximumStoredBytes = 104_857_600;
    public const long DefaultMinimumFreeBytes = 67_108_864;
    private const long MaximumSupportedBytes = 1L << 40;

    public static CaptureSpoolLimits Default { get; } = new(DefaultMaximumStoredBytes, DefaultMinimumFreeBytes);

    public bool IsValid() => MaximumStoredBytes is >= DefaultMaximumStoredBytes and <= MaximumSupportedBytes &&
        MinimumFreeBytes is >= DefaultMinimumFreeBytes and <= MaximumSupportedBytes;
}
