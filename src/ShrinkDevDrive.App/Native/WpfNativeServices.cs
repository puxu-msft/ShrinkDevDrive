using System.Diagnostics;
using System.IO;
using System.Windows;
using Microsoft.Win32;
using ShrinkDevDrive.App.Bridge;

namespace ShrinkDevDrive.App.Native;

public sealed class WpfNativeServices(Window ownerWindow) : IAppNativeServices
{
    public Task<string?> PickVhdxFileAsync(string? initialDirectory = null)
    {
        return ownerWindow.Dispatcher.InvokeAsync(() =>
        {
            var dlg = new OpenFileDialog
            {
                Title = "选择虚拟磁盘文件 (.vhdx)",
                Filter = "Virtual Hard Disk (*.vhdx)|*.vhdx|All Virtual Disks (*.vhdx;*.vhd)|*.vhdx;*.vhd",
                CheckFileExists = true,
                Multiselect = false
            };

            if (!string.IsNullOrWhiteSpace(initialDirectory) && Directory.Exists(initialDirectory))
            {
                dlg.InitialDirectory = initialDirectory;
            }

            return dlg.ShowDialog(ownerWindow) == true ? dlg.FileName : null;
        }).Task;
    }

    public Task<string?> PickDirectoryAsync(string? initialDirectory = null)
    {
        return ownerWindow.Dispatcher.InvokeAsync(() =>
        {
            var dlg = new OpenFolderDialog
            {
                Title = "选择目录",
                Multiselect = false
            };

            if (!string.IsNullOrWhiteSpace(initialDirectory) && Directory.Exists(initialDirectory))
            {
                dlg.InitialDirectory = initialDirectory;
            }

            return dlg.ShowDialog(ownerWindow) == true ? dlg.FolderName : null;
        }).Task;
    }

    public void RevealInExplorer(string path)
    {
        var safePath = AppBridgeDispatcher.ValidateRevealPath(path);
        var psi = new ProcessStartInfo
        {
            FileName = "explorer.exe",
            UseShellExecute = false
        };

        if (Directory.Exists(safePath))
        {
            psi.ArgumentList.Add(safePath);
        }
        else
        {
            psi.ArgumentList.Add($"/select,{safePath}");
        }

        Process.Start(psi);
    }

    public string GetSystemTheme() => DwmThemeHelper.GetWindowsSystemTheme();

    public void ApplyTitleBarTheme(string theme)
    {
        var isDark = theme.Equals("dark", StringComparison.OrdinalIgnoreCase);
        ownerWindow.Dispatcher.InvokeAsync(() => DwmThemeHelper.ApplyWindowTitleBarTheme(ownerWindow, isDark));
    }
}
