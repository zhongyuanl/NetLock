namespace NetLockWin.Core;

public static class NetLockConstants
{
    public const string BrandName = "NetLock";
    public const string AppVersion = "0.3.22";
    public const string ServiceVersion = "1.4.6";
    public const string ServiceName = "NetLockService";
    public const string ServiceDisplayName = "NetLock Guard Service";
    public const string StartupRegistryValueName = "NetLock";
    public const string AppExecutableName = "NetLock.exe";

    // Dedicated WFP provider & sublayer GUIDs — strictly isolated from Windows Defender rules (Red Line #2).
    public static readonly Guid WfpProviderGuid = new("8C4F3E10-9B2A-4D17-A3E8-71C2F4901B01");
    public static readonly Guid WfpSublayerGuid = new("8C4F3E10-9B2A-4D17-A3E8-71C2F4901B02");
    public const string WfpProviderName = "NetLock Guard Provider";
    public const string WfpSublayerName = "NetLock Isolation Sublayer";

    public static readonly int[] DefaultWatchProxyPorts = { 7890, 7897, 6152, 1080, 10808 };
    public static readonly string[] DefaultLockedDns = { "223.5.5.5", "1.1.1.1" };
}
