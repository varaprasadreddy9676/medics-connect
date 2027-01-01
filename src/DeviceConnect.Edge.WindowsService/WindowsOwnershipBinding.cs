using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.Core;
using DeviceConnect.Edge.Ownership;

namespace DeviceConnect.Edge.WindowsService;

internal sealed class WindowsOwnershipBinding : IDisposable
{
    private static readonly string ModeFile = Path.Combine(InstallerStorage.ConfigDirectory, "ownership-v2.json");
    private static readonly string LedgerPath = Path.Combine(InstallerStorage.DataDirectory, "ownership-v2.sqlite");
    private static readonly string AnchorPath = Path.Combine(InstallerStorage.DataDirectory, "ownership-v2.checkpoint");
    private static readonly string KeyPath = LedgerPath + ".dpapi";

    private readonly AuthenticatedFileOwnershipAnchor anchor;
    private readonly OwnershipController controller;
    private readonly SignedOwnershipDocument grantDocument;
    private readonly OwnershipGrant grant;

    private WindowsOwnershipBinding(AuthenticatedFileOwnershipAnchor anchor, OwnershipController controller,
        SignedOwnershipDocument grantDocument, OwnershipGrant grant)
    {
        this.anchor = anchor;
        this.controller = controller;
        this.grantDocument = grantDocument;
        this.grant = grant;
    }

    internal OwnershipGrant Grant => grant;
    internal string GrantSha256 => WireJson.Sha256(grantDocument.Content);
    internal string AssignmentSignerSha256 { get; private init; } = "";
    internal string FreshnessSignerSha256 { get; private init; } = "";

    internal static bool IsRequired => File.Exists(ModeFile) || File.Exists(AnchorPath) ||
        File.Exists(LedgerPath) || File.Exists(KeyPath);

    internal static string TransportFingerprint(Assignment assignment)
    {
        var transport = assignment switch
        {
            { TcpPort: { } port } => FormattableString.Invariant($"dc.synthetic.tcp.loopback.v1:{port}"),
            { Serial: { } serial } => $"dc.synthetic.windows.com.v1:{serial.PortName}",
            { ReadyFile: { } ready } => $"dc.synthetic.windows.ready-file.v1:{ready.InboxId:D}",
            _ => throw new OwnershipRefusedException("OWNERSHIP_TRANSPORT_REQUIRED"),
        };
        return WireJson.Sha256(Encoding.ASCII.GetBytes(transport));
    }

    internal static WindowsOwnershipBinding Load(Assignment assignment, OwnershipCertificateRotation? rotation = null,
        bool requireExistingCheckpoint = false)
    {
        if ((!assignment.CloudOrigin.IsLoopback && !assignment.HasPinnedSiteCloud) ||
            (assignment.TcpPort is null && assignment.ReadyFile is null))
            throw new OwnershipRefusedException("OWNERSHIP_LOCAL_REFERENCE_TRANSPORT_REQUIRED");

        var config = JsonSerializer.Deserialize<Mode>(ReadConfig("ownership-v2.json", 4096), WireJson.Options);
        if (config is not { SchemaVersion: "2.0" } || config.FacilityId == Guid.Empty ||
            (assignment.FacilityId is { } facility && facility != config.FacilityId))
            throw new OwnershipRefusedException("OWNERSHIP_CONFIG_INVALID");

        var assignmentAuthority = LoadAuthority("ownership-assignment-authority.cer", OwnershipAuthorityRole.Assignment);
        var freshnessAuthority = LoadAuthority("ownership-freshness-authority.cer", OwnershipAuthorityRole.Freshness);
        if (assignmentAuthority.SignerSha256 == freshnessAuthority.SignerSha256)
            throw new OwnershipRefusedException("OWNERSHIP_AUTHORITY_ROLES_NOT_SEPARATE");

        var document = new SignedOwnershipDocument(ReadConfig("ownership-grant.json", 16_384),
            ReadConfig("ownership-grant.p7s", 32_768));
        var grant = assignmentAuthority.Verify<OwnershipGrant>(document, OwnershipAuthorityRole.Assignment, DateTimeOffset.UtcNow);
        var scope = new OwnershipScope(assignment.TenantId, config.FacilityId, assignment.GatewayId, assignment.DeviceId,
            TransportFingerprint(assignment), assignment.GatewayCertificateSha256);
        if (!grant.SyntheticOnly || grant.Scope != scope || grant.AssignmentId != assignment.AssignmentId ||
            grant.Generation != assignment.Generation || grant.ProfileLockSha256 != assignment.ProfileLockSha256 ||
            grant.ExpiresAtUtc > assignment.ExpiresAtUtc ||
            (assignment.ReadyFile is not null && grant.Capabilities != AcquisitionCapability.PassiveReceive))
            throw new OwnershipRefusedException("OWNERSHIP_SIGNED_BINDING_MISMATCH");

        foreach (var path in new[] { LedgerPath, LedgerPath + "-wal", LedgerPath + "-shm", AnchorPath, KeyPath })
            InstallerStorage.VerifyEvidence(path);
        var hasAnchor = File.Exists(AnchorPath);
        if (requireExistingCheckpoint && (!hasAnchor || !File.Exists(LedgerPath)))
            throw new OwnershipRefusedException("OWNERSHIP_CHECKPOINT_MISSING");
        if ((!hasAnchor && (File.Exists(LedgerPath) || File.Exists(LedgerPath + "-wal") || File.Exists(KeyPath))) ||
            (!File.Exists(KeyPath) && hasAnchor))
            throw new OwnershipRefusedException("OWNERSHIP_CHECKPOINT_MISSING");

        var key = JournalKey.LoadOrCreate(KeyPath, LedgerPath);
        try
        {
            var anchor = new AuthenticatedFileOwnershipAnchor(AnchorPath, assignment.GatewayId, key);
            try
            {
                if (!hasAnchor)
                    anchor.ProvisionNew();
                var ledger = new OwnershipLedger(LedgerPath, anchor, rotation);
                return new WindowsOwnershipBinding(anchor, new OwnershipController(scope, InstallerStorage.DataDirectory,
                    ledger, assignmentAuthority, freshnessAuthority, TimeProvider.System), document, grant)
                {
                    AssignmentSignerSha256 = assignmentAuthority.SignerSha256,
                    FreshnessSignerSha256 = freshnessAuthority.SignerSha256
                };
            }
            catch
            {
                anchor.Dispose();
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    internal async Task VerifyReplacementAsync(Assignment assignment, HttpClient http, CancellationToken cancellationToken)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(7));
        var signed = await ReadFreshnessAsync(assignment, http, budget.Token);
        controller.VerifyReplacement(grantDocument, signed);
    }

    internal async Task<(AuthorizedOwnership Ownership, Stream? Transport, string? Inbox)> OpenAsync(
        Assignment assignment, HttpClient http, CancellationToken cancellationToken)
    {
        using var budget = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        budget.CancelAfter(TimeSpan.FromSeconds(7));
        var signed = await ReadFreshnessAsync(assignment, http, budget.Token);
        LocalSyntheticSession? local = null;
        WindowsReadyInboxOwnership? inbox = null;
        var access = controller.Open(grantDocument, signed, () =>
        {
            if (assignment.ReadyFile is { } settings)
                return inbox = WindowsReadyInboxOwnership.Open(settings, grant.Scope.PhysicalFingerprint);
            return local = LocalSyntheticSession.Connect(assignment.TcpPort!.Value, grant.Scope.PhysicalFingerprint, budget.Token);
        });
        return (access, local?.Stream, inbox?.DirectoryPath);
    }

    private async Task<SignedOwnershipDocument> ReadFreshnessAsync(Assignment assignment, HttpClient http, CancellationToken ct)
    {
        var challenge = controller.IssueOnlineChallenge();
        var uri = new Uri(assignment.CloudOrigin, "/api/v2/edge/ownership/freshness");
        using var post = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = JsonContent.Create(new FreshnessRequest("2.0", challenge,
                WireJson.Sha256(grantDocument.Content)), options: WireJson.Options)
        };
        using var response = await http.SendAsync(post, HttpCompletionOption.ResponseHeadersRead, ct);
        if (response.StatusCode != HttpStatusCode.OK)
            throw new OwnershipRefusedException("OWNERSHIP_ONLINE_FRESHNESS_REFUSED");

        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        var bytes = new byte[65_537];
        var length = await stream.ReadAtLeastAsync(bytes, bytes.Length, false, ct);
        if (length > 65_536)
            throw new OwnershipRefusedException("OWNERSHIP_FRESHNESS_DOCUMENT_TOO_LARGE");

        var signed = JsonSerializer.Deserialize<SignedOwnershipDocument>(bytes.AsSpan(0, length), WireJson.Options);
        if (signed is not { Content.Length: > 0, DetachedCms.Length: > 0 })
            throw new OwnershipRefusedException("OWNERSHIP_FRESHNESS_DOCUMENT_INVALID");
        return signed;
    }

    internal static OwnershipAuthority LoadAuthority(string file, OwnershipAuthorityRole role)
    {
        using var cert = X509CertificateLoader.LoadCertificate(ReadConfig(file, 8192));
        return new(role, Convert.ToHexStringLower(cert.GetCertHash(HashAlgorithmName.SHA256)),
            cert.NotAfter.ToUniversalTime(), Revoked: false);
    }

    private static byte[] ReadConfig(string filename, int limit)
    {
        var path = Path.Combine(InstallerStorage.ConfigDirectory, filename);
        InstallerStorage.VerifyConfiguration(path);
        using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (input.Length < 1 || input.Length > limit)
            throw new OwnershipRefusedException("OWNERSHIP_CONFIG_SIZE");
        var bytes = new byte[(int)input.Length];
        input.ReadExactly(bytes);
        return bytes;
    }

    public void Dispose() => anchor.Dispose();

    private sealed record Mode(string SchemaVersion, Guid FacilityId);
    private sealed record FreshnessRequest(string SchemaVersion, Guid ChallengeId, string GrantSha256);

    private sealed class LocalSyntheticSession(TcpClient client, int port, string fingerprint) : IPhysicalOwnershipSession
    {
        private readonly Guid id = Guid.NewGuid();

        internal Stream Stream => client.GetStream();

        internal static LocalSyntheticSession Connect(int port, string fingerprint, CancellationToken cancellationToken)
        {
            var client = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            try
            {
                client.ConnectAsync(IPAddress.Loopback, port, cancellationToken).AsTask().GetAwaiter().GetResult();
                return new(client, port, fingerprint);
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }

        public PhysicalObservation Observe()
        {
            try
            {
                var socket = client.Client;
                var connected = socket.RemoteEndPoint is IPEndPoint remote && remote.Address.Equals(IPAddress.Loopback)
                    && remote.Port == port && !(socket.Poll(0, SelectMode.SelectRead) && socket.Available == 0);
                return new(id, fingerprint, PhysicalAssurance.SyntheticExclusive, connected);
            }
            catch (Exception error) when (error is SocketException or ObjectDisposedException)
            {
                return new(id, fingerprint, PhysicalAssurance.SyntheticExclusive, false);
            }
        }

        public void Dispose() => client.Dispose();
    }
}
