using System.Runtime.InteropServices;

namespace ShrinkDevDrive.Core.Native;

public static class RstrtmgrNative
{
    public const string DllName = "rstrtmgr.dll";
    public const int CchRmSessionKey = 32;
    public const int CchRmMaxAppName = 255;
    public const int CchRmMaxSvcName = 63;

    [StructLayout(LayoutKind.Sequential)]
    public struct FileTime
    {
        public uint DwLowDateTime;
        public uint DwHighDateTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RmUniqueProcess
    {
        public int DwProcessId;
        public FileTime ProcessStartTime;
    }

    public enum RmAppType
    {
        RmUnknownApp = 0,
        RmMainWindow = 1,
        RmOtherWindow = 2,
        RmService = 3,
        RmExplorer = 4,
        RmConsole = 5,
        RmCritical = 1000
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct RmProcessInfo
    {
        public RmUniqueProcess Process;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CchRmMaxAppName + 1)]
        public string StrAppName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = CchRmMaxSvcName + 1)]
        public string StrServiceShortName;
        public RmAppType ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)]
        public bool BRestartable;
    }

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int RmStartSession(
        out uint pSessionHandle,
        int dwSessionFlags,
        [Out] char[] strSessionKey);

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int RmRegisterResources(
        uint dwSessionHandle,
        uint nFiles,
        string[]? rgsFileNames,
        uint nApplications,
        nint rgApplications,
        uint nServices,
        string[]? rgsServiceNames);

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int RmGetList(
        uint dwSessionHandle,
        out uint pnProcInfoNeeded,
        ref uint pnProcInfo,
        [In, Out] RmProcessInfo[]? rgAffectedApps,
        out uint lpdwRebootReasons);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern int RmEndSession(uint dwSessionHandle);
}
