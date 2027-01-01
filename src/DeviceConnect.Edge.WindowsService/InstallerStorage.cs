using System.ComponentModel;
using System.Security.AccessControl;
using System.Security.Principal;
using DeviceConnect.Edge.LocalStatus;

namespace DeviceConnect.Edge.WindowsService;

internal static class InstallerStorage
{
    public static string Root => LocalMaintenanceContract.StorageRoot;
    public static string ConfigDirectory { get; } = Path.Combine(Root, "config");
    public static string DataDirectory { get; } = Path.Combine(Root, "data");

    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier System = new(WellKnownSidType.LocalSystemSid, null);
    private const FileSystemRights CanChange = FileSystemRights.Write | FileSystemRights.Delete |
        FileSystemRights.DeleteSubdirectoriesAndFiles | FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    internal static int Prepare()
    {
        using var actor = WindowsIdentity.GetCurrent();
        if (actor.User is not { } caller || (!System.Equals(caller) &&
            !new WindowsPrincipal(actor).IsInRole(WindowsBuiltInRole.Administrator)))
        {
            Console.Error.WriteLine("Storage preparation requires Windows Installer or an elevated administrator.");
            return 1;
        }

        var step = "IDENTITIES";
        try
        {
            var service = (SecurityIdentifier)new NTAccount(@"NT SERVICE", StatusPipeClient.ServiceName)
                .Translate(typeof(SecurityIdentifier));
            var operators = (SecurityIdentifier)new NTAccount(Environment.MachineName, LocalMaintenanceContract.OperatorsGroup)
                .Translate(typeof(SecurityIdentifier));

            step = "PROGRAM_DATA_PARENT";
            RejectReparse(new DirectoryInfo(Path.GetDirectoryName(Root)!));
            step = "STORAGE_ROOT";
            CreateProtectedDirectory(Root, service, FileSystemRights.ReadAndExecute);
            step = "CONFIGURATION";
            CreateProtectedDirectory(ConfigDirectory, service, FileSystemRights.ReadAndExecute);
            step = "JOURNAL";
            CreateProtectedDirectory(DataDirectory, service, FileSystemRights.Modify);
            step = "CONTROL_PATH";
            PrepareControlPath(operators);
            step = "PROVISIONING";
            PrepareProvisioning(service, operators);
            step = "SCM";
            // MSI registers an auto-start service before this action. The dev installer
            // keeps it disabled here and sets delayed-auto only after provisioning.
            InstalledServiceConfiguration.Apply(operators, configureDelayedStart: System.Equals(caller));
            return 0;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Win32Exception
            or InvalidOperationException or IdentityNotMappedException)
        {
            var operation = error is ServicePreparationException native ? native.Operation : step;
            var policyCode = error is StoragePolicyException policy ? $" policy={policy.Code}" : "";
            var nativeCode = error is Win32Exception win32 ? $" win32={win32.NativeErrorCode}" : "";
            Console.Error.WriteLine(FormattableString.Invariant(
                $"DC_PREPARE_FAILED step={operation}{policyCode}{nativeCode} hresult=0x{error.HResult:X8}"));
            return 1;
        }
    }

    private static void PrepareControlPath(SecurityIdentifier operators)
    {
        var root = new DirectoryInfo(Root);
        var rootSecurity = root.GetAccessControl();
        rootSecurity.SetAccessRule(new FileSystemAccessRule(operators,
            FileSystemRights.ReadAttributes | FileSystemRights.ReadPermissions | FileSystemRights.Traverse,
            AccessControlType.Allow));
        root.SetAccessControl(rootSecurity);

        CreateProtectedDirectory(LocalMaintenanceContract.ControlDirectory, operators, FileSystemRights.ReadAndExecute);
        var file = new FileInfo(LocalMaintenanceContract.CoordinationPath);
        if (!file.Exists)
        {
            var security = new FileSecurity();
            security.SetOwner(Administrators);
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(Administrators, FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(System, FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(operators, FileSystemRights.Read, AccessControlType.Allow));
            using var stream = file.Create(FileMode.CreateNew, FileSystemRights.Write, FileShare.None,
                4096, FileOptions.None, security);
            stream.Flush(flushToDisk: true);
        }
        RejectReparse(file);
        VerifyPermissions(file.GetAccessControl(), owner: null, writer: null);
    }

    private static void PrepareProvisioning(SecurityIdentifier service, SecurityIdentifier operators)
    {
        var directory = new DirectoryInfo(LocalMaintenanceContract.ProvisioningDirectory);
        CreateProtectedDirectory(directory.FullName, operators, FileSystemRights.Modify);
        var security = directory.GetAccessControl();
        security.SetAccessRule(new FileSystemAccessRule(service, FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None, AccessControlType.Allow));
        directory.SetAccessControl(security);
        VerifyProvisioningDirectory();
    }

    internal static void VerifyProvisioningDirectory()
    {
        var operators = (SecurityIdentifier)new NTAccount(Environment.MachineName, LocalMaintenanceContract.OperatorsGroup)
            .Translate(typeof(SecurityIdentifier));
        VerifyDirectory(new DirectoryInfo(LocalMaintenanceContract.ProvisioningDirectory), operators);
    }

    internal static void VerifyConfiguration(string path)
    {
        VerifyDirectory(new DirectoryInfo(Root), writer: null);
        VerifyDirectory(new DirectoryInfo(ConfigDirectory), writer: null);
        if (!File.Exists(path))
            return;

        var file = new FileInfo(path);
        RejectReparse(file);
        VerifyPermissions(file.GetAccessControl(), owner: null, writer: null);
    }

    internal static void VerifyEvidence(string path)
    {
        using var actor = WindowsIdentity.GetCurrent();
        var directory = new DirectoryInfo(DataDirectory);
        VerifyDirectory(directory, writer: actor.User);

        if (!File.Exists(path))
            return;

        var file = new FileInfo(path);
        RejectReparse(file);
        VerifyPermissions(file.GetAccessControl(), owner: actor.User, writer: actor.User);
    }

    private static void CreateProtectedDirectory(string path, SecurityIdentifier service, FileSystemRights rights)
    {
        var directory = new DirectoryInfo(path);
        var security = new DirectorySecurity();
        security.SetOwner(Administrators);
        security.SetAccessRuleProtection(true, false);
        const InheritanceFlags children = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        security.AddAccessRule(new FileSystemAccessRule(Administrators, FileSystemRights.FullControl,
            children, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(System, FileSystemRights.FullControl,
            children, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(service, rights,
            children, PropagationFlags.None, AccessControlType.Allow));
        directory.Create(security);
        VerifyDirectory(directory, rights == FileSystemRights.Modify ? service : null);
    }

    private static void VerifyDirectory(DirectoryInfo directory, SecurityIdentifier? writer)
    {
        RejectReparse(directory);
        var permissions = directory.GetAccessControl();
        if (!permissions.AreAccessRulesProtected)
            throw new StoragePolicyException("INHERITED_DACL");
        VerifyPermissions(permissions, owner: null, writer);
    }

    private static void VerifyPermissions(FileSystemSecurity permissions, SecurityIdentifier? owner, SecurityIdentifier? writer)
    {
        var actual = permissions.GetOwner(typeof(SecurityIdentifier));
        if (!Administrators.Equals(actual) && !System.Equals(actual) && !(owner?.Equals(actual) ?? false))
            throw new StoragePolicyException("UNAUTHORIZED_OWNER");

        foreach (FileSystemAccessRule rule in permissions.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow && (rule.FileSystemRights & CanChange) != 0
                && !Administrators.Equals(rule.IdentityReference) && !System.Equals(rule.IdentityReference)
                && !(writer?.Equals(rule.IdentityReference) ?? false))
                throw new StoragePolicyException("UNAUTHORIZED_WRITER");
        }
    }

    private static void RejectReparse(FileSystemInfo entry)
    {
        entry.Refresh();
        var attributes = entry.Attributes;
        if (attributes == (FileAttributes)(-1))
            throw new StoragePolicyException("PATH_NOT_FOUND");
        if ((attributes & FileAttributes.ReparsePoint) != 0)
            throw new StoragePolicyException("REPARSE_PATH");
    }
    private sealed class StoragePolicyException(string code) : UnauthorizedAccessException
    {
        public string Code { get; } = code;
    }
}
