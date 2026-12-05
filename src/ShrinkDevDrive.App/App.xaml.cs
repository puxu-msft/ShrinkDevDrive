using System.Windows;

namespace ShrinkDevDrive.App;

public partial class App : Application
{
    public static int? SmokeExitAfterReadyMs { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        for (var i = 0; i < e.Args.Length - 1; i++)
        {
            if (e.Args[i].Equals("--smoke-exit-after-ready-ms", StringComparison.OrdinalIgnoreCase)
                && int.TryParse(e.Args[i + 1], out var ms) && ms >= 0)
            {
                SmokeExitAfterReadyMs = ms;
                break;
            }
        }
    }
}
