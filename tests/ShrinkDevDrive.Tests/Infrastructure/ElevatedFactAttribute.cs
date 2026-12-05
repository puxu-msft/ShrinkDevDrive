using ShrinkDevDrive.Core.Native;
using ShrinkDevDrive.Core.Volume;

namespace ShrinkDevDrive.Tests.Infrastructure;

/// <summary>
/// xUnit Fact that explicitly reports as Skipped (never a silent pass) when the process
/// does not hold Administrator privileges.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public class ElevatedFactAttribute : FactAttribute
{
    public ElevatedFactAttribute()
    {
        if (!PrivilegeManager.IsAdministrator())
        {
            Skip = "Skipped: requires Administrator privileges (run in an elevated PowerShell or GitHub Actions windows-latest runner).";
        }
    }
}

/// <summary>
/// xUnit Fact that explicitly reports as Skipped unless running as Administrator on a Windows OS
/// where Dev Drive (ReFS developer volumes) is supported and enabled.
/// </summary>
[AttributeUsage(AttributeTargets.Method, AllowMultiple = false)]
public sealed class ElevatedDevDriveFactAttribute : ElevatedFactAttribute
{
    private static readonly Lazy<(bool Supported, string Reason)> DevDriveProbe = new(ProbeDevDriveSupport);

    public ElevatedDevDriveFactAttribute()
    {
        if (!string.IsNullOrEmpty(Skip))
        {
            return;
        }

        var (supported, reason) = DevDriveProbe.Value;
        if (!supported)
        {
            Skip = $"Skipped: {reason}";
        }
    }

    private static (bool Supported, string Reason) ProbeDevDriveSupport()
    {
        try
        {
            var status = new VolumeService().QueryDevDriveStatus();
            if (status.SystemDevDriveEnabled)
            {
                return (true, string.Empty);
            }

            return (false, $"Windows Dev Drive is not enabled or unsupported on {Environment.OSVersion} (fsutil output: '{status.RawQueryOutput}').");
        }
        catch (Exception ex)
        {
            return (false, $"Could not probe Dev Drive support on {Environment.OSVersion}: {ex.Message}");
        }
    }
}
