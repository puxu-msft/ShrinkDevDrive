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

    /// <summary>
    /// SR-28: Strictly allows only the exact packaged top-level app document URI (https://app.shrinkdevdrive.local/ or /index.html).
    /// </summary>
    public static bool IsAllowedTopLevelNavigation(string? candidateUri)
    {
        if (string.IsNullOrWhiteSpace(candidateUri))
        {
            return false;
        }
        if (!Uri.TryCreate(candidateUri.Trim(), UriKind.Absolute, out var uri))
        {
            return false;
        }
        return string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)
            && string.Equals(uri.Host, VirtualHostName, StringComparison.OrdinalIgnoreCase)
            && uri.IsDefaultPort
            && string.IsNullOrEmpty(uri.Query)
            && string.IsNullOrEmpty(uri.Fragment)
            && (string.Equals(uri.AbsolutePath, "/", StringComparison.Ordinal)
                || string.Equals(uri.AbsolutePath, "/index.html", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// SR-28: Rejects ALL sub-frame navigations unconditionally — including same-origin iframes!
    /// </summary>
    public static bool IsAllowedSubFrameNavigation(string? candidateUri)
    {
        _ = candidateUri;
        return false;
    }

    /// <summary>
    /// SR-28: Validates that a WebView2 WebMessage originated strictly from the exact trusted top-level app document.
    /// </summary>
    public static bool IsTrustedWebMessageSource(string? sourceUri) =>
        IsAllowedTopLevelNavigation(sourceUri);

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
            core.Settings.AreBrowserAcceleratorKeysEnabled = false;
            core.Settings.IsSwipeNavigationEnabled = false;
            core.Settings.IsPinchZoomEnabled = false;
            core.Settings.IsGeneralAutofillEnabled = false;
            core.Settings.IsPasswordAutosaveEnabled = false;
#if !DEBUG
            core.Settings.AreDevToolsEnabled = false;
            core.Settings.AreDefaultContextMenusEnabled = false;
#endif

            // SR-28: Strictly allow ONLY the exact packaged top-level document and unconditionally block ALL sub-frames (including same-origin iframes)!
            core.NavigationStarting += (_, navArgs) =>
            {
                if (!IsAllowedTopLevelNavigation(navArgs.Uri))
                {
                    navArgs.Cancel = true;
                }
            };

            core.FrameNavigationStarting += (_, frameNavArgs) =>
            {
                if (!IsAllowedSubFrameNavigation(frameNavArgs.Uri))
                {
                    frameNavArgs.Cancel = true;
                }
            };

            core.FrameCreated += (_, frameCreatedArgs) =>
            {
                frameCreatedArgs.Frame.NavigationStarting += (_, subNavArgs) =>
                {
                    subNavArgs.Cancel = true;
                };
            };

            core.NewWindowRequested += (_, newWinArgs) =>
            {
                newWinArgs.Handled = true;
            };

            // SR-28: Validate msgArgs.Source matches the exact trusted offline app document URI on EVERY message!
            core.WebMessageReceived += (_, msgArgs) =>
            {
                if (!IsTrustedWebMessageSource(msgArgs.Source))
                {
                    return;
                }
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
                CoreWebView2HostResourceAccessKind.DenyCors);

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
        if (App.SmokeExitAfterReadyMs is null && (_bridge.HasActiveMutatingOperations || _bridge.HasUnsettledOrRunningWorkers))
        {
            // SR-18: Honest closing prompt — never promise safe rollback before worker confirms terminal state AND exits!
            var confirm = MessageBox.Show(
                this,
                "当前有正在执行或尚未确认终态的虚拟磁盘写入/卸载任务。\n\n关闭窗口将立即拒绝新的写入请求，向后台任务发送取消信号并等待确认终态与子进程退出；若无法确认终态或后台进程仍在运行，相关事务日志/检查点与恢复状态将被保留，请下次启动后前往「恢复中心」核验。\n\n确定要退出 ShrinkDevDrive 吗？",
                "确认退出",
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning,
                MessageBoxResult.No);

            if (confirm != MessageBoxResult.Yes)
            {
                e.Cancel = true;
                return;
            }

            // SR-24: Close admission gate FIRST so no queued mutating request can slip in during shutdown!
            _bridge.BeginShutdown();
            _bridge.CancelAllOperations();
            var waitResult = _bridge.WaitForActiveOperationsWithStatusAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult();
            if (!waitResult.AllSettled || waitResult.AnyUnknownOrStillRunning)
            {
                MessageBox.Show(
                    this,
                    "后台操作在等待窗口内尚未确认终态或底层工作进程尚未退出（状态未知）。目标盘租约锁、撤销日志与检查点已保持锁定并保留，请勿在未核验前直接覆盖原盘，下次启动后请打开「恢复中心」检查并处理。",
                    "后台状态未知（已保持租约并保留恢复记录）",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
            }
        }
        else if (_bridge.HasActiveOperations)
        {
            _bridge.BeginShutdown();
            _bridge.CancelAllOperations();
            _ = _bridge.WaitForActiveOperationsWithStatusAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult();
        }
        else
        {
            _bridge.BeginShutdown();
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

    internal static string? ResolveWwwRootDirectory()
    {
        var localWwwRoot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
        if (Directory.Exists(localWwwRoot)) return localWwwRoot;

#if DEBUG
        // Dev-only fallback when launching from bin\Debug directly while dist exists in sibling project (SR-28: forbidden in Release!).
        var devDist = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "ShrinkDevDrive.Web", "dist"));
        if (Directory.Exists(devDist)) return devDist;
#endif

        return null;
    }
}
