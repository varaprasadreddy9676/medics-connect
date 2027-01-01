using System.ComponentModel;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using DeviceConnect.Contracts;
using DeviceConnect.Edge.LocalStatus;

namespace DeviceConnect.Edge.WindowsService.Enrollment;

internal static class WindowsEnrollmentTrustInstaller
{
    internal static int Install(string inputDirectory)
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            Console.Error.WriteLine("ENROLLMENT_TRUST_REQUIRES_ELEVATION");
            return 1;
        }

        try
        {
            var source = new DirectoryInfo(Path.GetFullPath(inputDirectory));
            if (!source.Exists || source.FullName.StartsWith(@"\\", StringComparison.Ordinal) ||
                source.Attributes.HasFlag(FileAttributes.ReparsePoint))
                throw new InvalidDataException("Select a regular local directory containing the approved trust files.");
            var policy = WindowsEnrollmentTrust.ReadPolicy(Input(WindowsEnrollmentTrust.PolicyFile));
            var https = WindowsEnrollmentTrust.ReadBounded(Input(WindowsEnrollmentTrust.HttpsAuthorityFile), 8192);
            var client = WindowsEnrollmentTrust.ReadBounded(Input(WindowsEnrollmentTrust.ClientAuthorityFile), 8192);
            var leaf = WindowsEnrollmentTrust.ReadBounded(Input(WindowsEnrollmentTrust.HttpsLeafFile), 8192);
            using var trust = WindowsEnrollmentTrust.Create(policy, https, client);
            if (!trust.VerifyServerLeaf(leaf, DateTimeOffset.UtcNow))
                throw new InvalidDataException("The approved HTTPS leaf does not match its hostname, pin or chain.");

            string Input(string file)
            {
                var entry = new FileInfo(Path.Combine(source.FullName, file));
                if (!entry.Exists || entry.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    throw new InvalidDataException("The trust bundle contains a missing or redirected file.");
                return entry.FullName;
            }

            var service = (SecurityIdentifier)new NTAccount(@"NT SERVICE", StatusPipeClient.ServiceName)
                .Translate(typeof(SecurityIdentifier));
            var lockFile = ApprovedPath("enrollment-trust.lck");
            using var locked = File.Exists(lockFile)
                ? new FileStream(lockFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None)
                : CreateProtectedFile(lockFile, service);
            InstallerStorage.VerifyConfiguration(lockFile);

            var policyPath = ApprovedPath(WindowsEnrollmentTrust.PolicyFile);
            var httpsPath = ApprovedPath(WindowsEnrollmentTrust.HttpsAuthorityFile);
            var clientPath = ApprovedPath(WindowsEnrollmentTrust.ClientAuthorityFile);
            var current = File.Exists(policyPath) ? WindowsEnrollmentTrust.ReadPolicy(policyPath) : null;
            if (current is not null && !CanUpdate(current, policy))
                throw new InvalidDataException("This enrollment update would change the approved site trust.");
            VerifyExisting(httpsPath, https);
            VerifyExisting(clientPath, client);

            if (!File.Exists(httpsPath))
                Publish(httpsPath, https, service, overwrite: false);
            if (!File.Exists(clientPath))
                Publish(clientPath, client, service, overwrite: false);
            if (current != policy)
                Publish(policyPath, JsonSerializer.SerializeToUtf8Bytes(policy, WireJson.Options), service, current is not null);

            Console.WriteLine("ENROLLMENT_TRUST_INSTALLED");
            return 0;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or InvalidDataException or
            CryptographicException or JsonException or ArgumentException or InvalidOperationException or Win32Exception or IdentityNotMappedException)
        {
            Console.Error.WriteLine("ENROLLMENT_TRUST_INSTALL_REFUSED");
            return 1;
        }
    }

    internal static bool CanUpdate(EnrollmentPolicy current, EnrollmentPolicy requested) =>
        current.IsValid() && requested.IsValid() &&
        (current == requested ||
            (requested.PriorCertificateSha256 is not null &&
             current with { PriorCertificateSha256 = requested.PriorCertificateSha256 } == requested));

    private static string ApprovedPath(string file)
    {
        var path = Path.Combine(InstallerStorage.ConfigDirectory, file);
        InstallerStorage.VerifyConfiguration(path);
        return path;
    }

    private static void VerifyExisting(string path, byte[] exact)
    {
        if (File.Exists(path) && !WindowsEnrollmentTrust.ReadBounded(path, 8192).AsSpan().SequenceEqual(exact))
            throw new InvalidDataException("An installed enrollment authority differs from the approved bundle.");
    }

    private static FileStream CreateProtectedFile(string path, SecurityIdentifier service)
    {
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var security = new FileSecurity();
        security.SetOwner(administrators);
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(administrators, FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(service, FileSystemRights.Read, AccessControlType.Allow));
        return new FileInfo(path).Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None,
            4096, FileOptions.None, security);
    }

    private static void Publish(string path, byte[] bytes, SecurityIdentifier service, bool overwrite)
    {
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var output = CreateProtectedFile(temporary, service))
            {
                output.Write(bytes);
                output.Flush(flushToDisk: true);
            }
            InstallerStorage.VerifyConfiguration(temporary);
            File.Move(temporary, path, overwrite);
            InstallerStorage.VerifyConfiguration(path);
        }
        finally
        {
            File.Delete(temporary);
        }
    }
}
