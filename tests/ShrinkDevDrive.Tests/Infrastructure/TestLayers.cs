namespace ShrinkDevDrive.Tests.Infrastructure;

public static class TestLayers
{
    public const string TraitName = "Layer";
    public const string Unit = "Unit";
    public const string Integration = "Integration";
    public const string ElevatedE2E = "ElevatedE2E";
    public const string ElevatedDevDrive = "ElevatedDevDrive";
}

/// <summary>
/// Serializes elevated real-VHDX E2E tests so concurrent Attach/Initialize/Format/Detach calls
/// never race on Windows Storage / MountMgr / VDS PnP arrival.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class ElevatedVhdxSequentialCollection
{
    public const string Name = "ElevatedVhdxSequential";
}
