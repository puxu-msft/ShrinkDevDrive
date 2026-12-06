using System.ComponentModel;
using System.IO;
using System.Windows;
using System.Windows.Media;
using Microsoft.Web.WebView2.Core;
using Microsoft.Win32;
using ShrinkDevDrive.App.Bridge;
using ShrinkDevDrive.App.Native;

namespace ShrinkDevDrive.App;

public partial class MainWindow : Window
{
    private const string VirtualHostName = "app.shrinkdevdrive.local";
    private const string VirtualOrigin = $"https://{VirtualHostName}/";

    private readonly AppBridgeDispatcher _bridge;
    private bool _webViewReady;

    public MainWindow()
    {
        InitializeComponent();

        var nativeServices = new WpfNativeServices(this);
        _bridge = new AppBridgeDispatcher(
            postMessageJson: PostWebMessageThreadSafe,
            nativeServices: nativeServices);

        SourceInitialized += (_, _) => ApplySystemTheme(DwmThemeHelper.GetWindowsSystemTheme());
        Loaded += MainWindow_Loaded;
        Closing += MainWindow_Closing;
        DragLeave += (_, _) => DropOverlay.Visibility = Visibility.Collapsed;
        SystemEvents.UserPreferenceChanged += SystemEvents_UserPreferenceChanged;
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        try
        {
            var userDataDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "ShrinkDevDrive",
                "WebView2UserData");
            Directory.CreateDirectory(userDataDir);

            var env = await CoreWebView2Environment.CreateAsync(userDataFolder: userDataDir);
            await WebView.EnsureCoreWebView2Async(env);

            var core = WebView.CoreWebView2;
            core.Settings.AreHostObjectsAllowed = false;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.IsBuiltInErrorPageEnabled = false;
            core.Settings.IsWebMessageEnabled = true;
#if !DEBUG
            core.Settings.AreDevToolsEnabled = false;
            core.Settings.AreDefaultContextMenusEnabled = false;
#endif

            // Security guardrail: strictly block any navigation outside the offline virtual host.
            core.NavigationStarting += (_, navArgs) =>
            {
                if (!navArgs.Uri.StartsWith(VirtualOrigin, StringComparison.OrdinalIgnoreCase))
                {
                    navArgs.Cancel = true;
                }
            };

            core.NewWindowRequested += (_, newWinArgs) =>
            {
                newWinArgs.Handled = true;
            };

            core.WebMessageReceived += (_, msgArgs) =>
            {
                var raw = msgArgs.WebMessageAsJson;
                _ = Task.Run(() => _bridge.HandleRawMessageAsync(raw));
            };

            core.NavigationCompleted += async (_, navDone) =>
            {
                if (!navDone.IsSuccess) return;
                _webViewReady = true;
                _bridge.EmitHostEvent("themeChanged", new { theme = DwmThemeHelper.GetWindowsSystemTheme() });

                if (App.SmokeExitAfterReadyMs is { } exitDelayMs)
                {
                    await Task.Delay(exitDelayMs);
                    Close();
                }
            };

            var wwwroot = ResolveWwwRootDirectory();
            if (wwwroot is null || !File.Exists(Path.Combine(wwwroot, "index.html")))
            {
                MessageBox.Show(
                    this,
                    "未找到内嵌 Web UI 静态资源 (wwwroot\\index.html)。请先构建 src\\ShrinkDevDrive.Web 或重新构建解决方案。",
                    "ShrinkDevDrive",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
                Close();
                return;
            }

            core.SetVirtualHostNameToFolderMapping(
                VirtualHostName,
                wwwroot,
                CoreWebView2HostResourceAccessKind.Allow);

            core.Navigate($"{VirtualOrigin}index.html");
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                this,
                $"WebView2 初始化失败：{ex.Message}\n\n请确认系统已安装 Microsoft Edge WebView2 Runtime。",
                "ShrinkDevDrive 启动失败",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            Application.Current.Shutdown(1);
        }
    }

    private void Window_PreviewDragOver(object sender, DragEventArgs e)
    {
        if (TryExtractDroppedVhdxPath(e.Data, out _))
        {
            e.Effects = DragDropEffects.Copy;
            DropOverlay.Visibility = Visibility.Visible;
            e.Handled = true;
        }
        else
        {
            e.Effects = DragDropEffects.None;
            DropOverlay.Visibility = Visibility.Collapsed;
        }
    }

    private void Window_PreviewDrop(object sender, DragEventArgs e)
    {
        DropOverlay.Visibility = Visibility.Collapsed;
        if (TryExtractDroppedVhdxPath(e.Data, out var vhdxPath) && vhdxPath is not null)
        {
            _bridge.EmitHostEvent("fileDropped", new { path = vhdxPath });
            e.Handled = true;
        }
    }

    private void MainWindow_Closing(object? sender, CancelEventArgs e)
    {
        if (App.SmokeExitAfterReadyMs is null && _bridge.HasActiveMutatingOperations)
        {
            var confirm = MessageBox.Show(
                this,
                "当前有正在执行的虚拟磁盘任务。关闭窗口将向后台任务发送取消信号并触发安全回滚。\n\n确定要退出 ShrinkDevDrive 吗？",
                "确认退出",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning,
                MessageBoxResult.No);

            if (confirm != MessageBoxResult.Yes)
            {
                e.Cancel = true;
                return;
            }
        }

        if (_bridge.HasActiveOperations)
        {
            _bridge.CancelAllOperations();
        }

        SystemEvents.UserPreferenceChanged -= SystemEvents_UserPreferenceChanged;
        _bridge.Dispose();
    }

    private void SystemEvents_UserPreferenceChanged(object? sender, UserPreferenceChangedEventArgs e)
    {
        if (e.Category == UserPreferenceCategory.General)
        {
            var theme = DwmThemeHelper.GetWindowsSystemTheme();
            Dispatcher.InvokeAsync(() =>
            {
                ApplySystemTheme(theme);
                if (_webViewReady)
                {
                    _bridge.EmitHostEvent("themeChanged", new { theme });
                }
            });
        }
    }

    private void ApplySystemTheme(string theme)
    {
        var isDark = theme.Equals("dark", StringComparison.OrdinalIgnoreCase);
        Background = new SolidColorBrush(isDark ? Color.FromRgb(0x20, 0x20, 0x20) : Color.FromRgb(0xF3, 0xF3, 0xF3));
        DwmThemeHelper.ApplyWindowTitleBarTheme(this, isDark);
    }

    private void PostWebMessageThreadSafe(string json)
    {
        if (Dispatcher.HasShutdownStarted) return;
        Dispatcher.InvokeAsync(() =>
        {
            if (WebView.CoreWebView2 is not null)
            {
                WebView.CoreWebView2.PostWebMessageAsJson(json);
            }
        });
    }

    private static bool TryExtractDroppedVhdxPath(IDataObject data, out string? vhdxPath)
    {
        vhdxPath = null;
        if (!data.GetDataPresent(DataFormats.FileDrop)) return false;
        if (data.GetData(DataFormats.FileDrop) is not string[] files || files.Length == 0) return false;

        var candidate = files.FirstOrDefault(f => f.EndsWith(".vhdx", StringComparison.OrdinalIgnoreCase) && File.Exists(f));
        if (candidate is null) return false;

        vhdxPath = Path.GetFullPath(candidate);
        return true;
    }

    private static string? ResolveWwwRootDirectory()
    {
        var localWwwRoot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
        if (Directory.Exists(localWwwRoot)) return localWwwRoot;

        // Dev fallback when launching from bin\Debug directly while dist exists in sibling project.
        var devDist = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "ShrinkDevDrive.Web", "dist"));
        if (Directory.Exists(devDist)) return devDist;

        return null;
    }
}
