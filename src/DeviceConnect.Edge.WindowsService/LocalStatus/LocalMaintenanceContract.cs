namespace DeviceConnect.Edge.LocalStatus;

public static class LocalMaintenanceContract
{
    public const string OperatorsGroup = "DeviceConnect Service Operators";
    public const string EnrollmentPipeName = "DeviceConnect.Edge.Enrollment.v1";
    public const string ControlFileName = "lifecycle.lck";

    public static string StorageRoot { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "DeviceConnectEdge");

    public static string ControlDirectory { get; } = Path.Combine(StorageRoot, "control");
    public static string ProvisioningDirectory { get; } = Path.Combine(StorageRoot, "provisioning");
    public static string PendingEnrollmentCutover { get; } = Path.Combine(ProvisioningDirectory, "pending-enrollment-cutover.zip");
    public static string PendingAssignment { get; } = Path.Combine(ProvisioningDirectory, "pending.zip");
    public static string AssignmentAuthority { get; } = Path.Combine(StorageRoot, "config", "assignment-authority.cer");
    public static string ProvisioningLock { get; } = Path.Combine(ControlDirectory, "provisioning.lck");
    public static string EffectiveAssignment { get; } = Path.Combine(StorageRoot, "data", "effective-assignment.zip");
    public static string LegacyAssignment { get; } = Path.Combine(StorageRoot, "config", "assignment.json");
    public static string CoordinationPath { get; } = Path.Combine(ControlDirectory, ControlFileName);
}
