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

        var service = (SecurityIdentifier)new NTAccount(@"NT SERVICE", StatusPipeClient.ServiceName)
            .Translate(typeof(SecurityIdentifier));
        var operators = (SecurityIdentifier)new NTAccount(Environment.MachineName, LocalMaintenanceContract.OperatorsGroup)
            .Translate(typeof(SecurityIdentifier));
        try
        {
            RejectReparse(new DirectoryInfo(Path.GetDirectoryName(Root)!));
            CreateProtectedDirectory(Root, service, FileSystemRights.ReadAndExecute);
            CreateProtectedDirectory(ConfigDirectory, service, FileSystemRights.ReadAndExecute);
            CreateProtectedDirectory(DataDirectory, service, FileSystemRights.Modify);
            PrepareControlPath(operators);
            InstalledServiceConfiguration.Apply(operators);
            return 0;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or Win32Exception or InvalidOperationException)
        {
            Console.Error.WriteLine("Device Connect service settings or storage permissions need administrator review.");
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
            using var stream = file.Open(FileMode.CreateNew, FileAccess.Write, FileShare.None);
            stream.Flush(flushToDisk: true);
        }
        RejectReparse(file);
        VerifyPermissions(file.GetAccessControl(), owner: null, writer: null);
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
            throw new UnauthorizedAccessException("Journal directory is inheriting access.");
        VerifyPermissions(permissions, owner: null, writer);
    }

    private static void VerifyPermissions(FileSystemSecurity permissions, SecurityIdentifier? owner, SecurityIdentifier? writer)
    {
        var actual = permissions.GetOwner(typeof(SecurityIdentifier));
        if (!Administrators.Equals(actual) && !System.Equals(actual) && !(owner?.Equals(actual) ?? false))
            throw new UnauthorizedAccessException("The file system object has an unauthorized owner.");

        foreach (FileSystemAccessRule rule in permissions.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType == AccessControlType.Allow && (rule.FileSystemRights & CanChange) != 0
                && !Administrators.Equals(rule.IdentityReference) && !System.Equals(rule.IdentityReference)
                && !(writer?.Equals(rule.IdentityReference) ?? false))
                throw new UnauthorizedAccessException("The object allows write access outside the service boundary.");
        }
    }

    private static void RejectReparse(FileSystemInfo entry)
    {
        if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
            throw new UnauthorizedAccessException("The file system path refers to a reparse point.");
    }
}
