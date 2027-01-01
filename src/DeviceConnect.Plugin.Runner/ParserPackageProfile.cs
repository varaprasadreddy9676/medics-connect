using DeviceConnect.Plugin.Sdk;

namespace DeviceConnect.Plugin.Runner;

internal sealed record ParserPackageProfile(string PluginId, string EntryPoint, string Capability,
    PackageContract Contract, PackageLimits Limits)
{
    internal static ParserPackageProfile ReferenceLine { get; } = new("dc.parser.sim-line",
        "bin/DeviceConnect.Plugin.SampleParser", "parse", new PackageContract(ParserWire.ContractId, 1, 0, "1.0.0", "2.0.0"),
        new PackageLimits(ParserWire.MaxPayloadBytes, 2000, ParserWire.MaxConcurrency, 256));

    internal static ParserPackageProfile ReferenceCapture { get; } = new("dc.parser.sim-capture",
        "bin/DeviceConnect.Plugin.CaptureParser", "parse-capture",
        new PackageContract("dc.parser.capture.v2", 2, 0, "2.0.0", "3.0.0"), new PackageLimits(4096, 2000, 4, 256));

    internal bool Supports(PackageManifest manifest)
    {
        if (manifest.Contract is not { } wire || wire.Id != Contract.Id || wire.Major != Contract.Major ||
            wire.Minor != Contract.Minor || manifest.Capabilities is not [var capability] ||
            capability != Capability || !ParserWire.IsVersion(wire.MinHost) ||
            !ParserWire.IsVersion(wire.MaxHostExclusive))
            return false;

        if (Contract.Major == 2 && (manifest.Id != PluginId || manifest.EntryPoint != EntryPoint ||
            System.Version.Parse(manifest.Version).Major != 2))
            return false;

        var host = System.Version.Parse(Contract.MinHost);
        return System.Version.Parse(wire.MinHost) <= host &&
            System.Version.Parse(wire.MaxHostExclusive) > host;
    }
}
