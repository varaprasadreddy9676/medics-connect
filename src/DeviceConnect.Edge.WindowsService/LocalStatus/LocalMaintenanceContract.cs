namespace DeviceConnect.Edge.LocalStatus;

public static class LocalMaintenanceContract
{
    public const string OperatorsGroup = "DeviceConnect Service Operators";
    public const string ControlFileName = "lifecycle.lck";

    public static string StorageRoot { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "DeviceConnectEdge");

    public static string ControlDirectory { get; } = Path.Combine(StorageRoot, "control");
    public static string CoordinationPath { get; } = Path.Combine(ControlDirectory, ControlFileName);
}
