using System.Runtime.InteropServices;

namespace ShrinkDevDrive.Core.Native;

public static class AdvApi32Native
{
    public const string DllName = "advapi32.dll";

    public const uint TokenAdjustPrivileges = 0x0020;
    public const uint TokenQuery = 0x0008;
    public const uint SePrivilegeEnabledByDefault = 0x00000001;
    public const uint SePrivilegeEnabled = 0x00000002;
    public const uint SePrivilegeRemoved = 0x00000004;

    public const int TokenInformationClassUser = 1;
    public const int TokenInformationClassPrivileges = 3;
    public const uint SddlRevision1 = 1;

    // Minimal whitelist privileges required for virtual disk, volume, and high-fidelity migration operations
    public const string SeManageVolumePrivilege = "SeManageVolumePrivilege";
    public const string SeBackupPrivilege = "SeBackupPrivilege";
    public const string SeRestorePrivilege = "SeRestorePrivilege";
    public const string SeSecurityPrivilege = "SeSecurityPrivilege";
    public const string SeTakeOwnershipPrivilege = "SeTakeOwnershipPrivilege";
    public const string SeCreateSymbolicLinkPrivilege = "SeCreateSymbolicLinkPrivilege";
    public const string SeChangeNotifyPrivilege = "SeChangeNotifyPrivilege";
    public const string SeIncreaseWorkingSetPrivilege = "SeIncreaseWorkingSetPrivilege";

    // High-risk privileges explicitly excluded and permanently stripped via SE_PRIVILEGE_REMOVED
    public const string SeDebugPrivilege = "SeDebugPrivilege";
    public const string SeLoadDriverPrivilege = "SeLoadDriverPrivilege";
    public const string SeShutdownPrivilege = "SeShutdownPrivilege";
    public const string SeRemoteShutdownPrivilege = "SeRemoteShutdownPrivilege";
    public const string SeImpersonatePrivilege = "SeImpersonatePrivilege";
    public const string SeAssignPrimaryTokenPrivilege = "SeAssignPrimaryTokenPrivilege";
    public const string SeTcbPrivilege = "SeTcbPrivilege";
    public const string SeCreateTokenPrivilege = "SeCreateTokenPrivilege";
    public const string SeSystemEnvironmentPrivilege = "SeSystemEnvironmentPrivilege";
    public const string SeProfileSingleProcessPrivilege = "SeProfileSingleProcessPrivilege";

    // SE_OBJECT_TYPE
    public const int SeFileObject = 1;

    // SECURITY_INFORMATION
    public const uint OwnerSecurityInformation = 0x00000001;
    public const uint GroupSecurityInformation = 0x00000002;
    public const uint DaclSecurityInformation = 0x00000004;
    public const uint SaclSecurityInformation = 0x00000008;
    public const uint ProtectedDaclSecurityInformation = 0x80000000;
    public const uint UnprotectedDaclSecurityInformation = 0x20000000;

    [StructLayout(LayoutKind.Sequential)]
    public struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct LuidAndAttributes
    {
        public Luid Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public LuidAndAttributes Privileges;
    }

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool OpenProcessToken(
        nint processHandle,
        uint desiredAccess,
        out nint tokenHandle);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool LookupPrivilegeValueW(
        string? lpSystemName,
        string lpName,
        out Luid lpLuid);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool LookupPrivilegeNameW(
        string? lpSystemName,
        ref Luid lpLuid,
        [Out] char[] lpName,
        ref uint cchName);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetTokenInformation(
        nint tokenHandle,
        int tokenInformationClass,
        nint tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool AdjustTokenPrivileges(
        nint tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        ref TokenPrivileges newState,
        uint bufferLength,
        nint previousState,
        nint returnLength);

    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseHandle(nint hObject);

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint GetNamedSecurityInfoW(
        string pObjectName,
        int objectType,
        uint securityInfo,
        out nint ppsidOwner,
        out nint ppsidGroup,
        out nint ppDacl,
        out nint ppSacl,
        out nint ppSecurityDescriptor);

    [DllImport(DllName, CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern uint SetNamedSecurityInfoW(
        string pObjectName,
        int objectType,
        uint securityInfo,
        nint psidOwner,
        nint psidGroup,
        nint pDacl,
        nint pSacl);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool GetSecurityDescriptorControl(
        nint pSecurityDescriptor,
        out ushort pControl,
        out uint lpdwRevision);

    public const ushort SeDaclProtected = 0x1000;

    // Service Control Manager (SCM) constants & APIs for PID -> Windows Service attribution
    public const uint ScManagerEnumerateService = 0x0004;
    public const int ScEnumProcessInfo = 0;
    public const uint ServiceWin32 = 0x00000030;
    public const uint ServiceActive = 0x00000001;

    [StructLayout(LayoutKind.Sequential)]
    public struct ServiceStatusProcess
    {
        public uint DwServiceType;
        public uint DwCurrentState;
        public uint DwControlsAccepted;
        public uint DwWin32ExitCode;
        public uint DwServiceSpecificExitCode;
        public uint DwCheckPoint;
        public uint DwWaitHint;
        public uint DwProcessId;
        public uint DwServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct EnumServiceStatusProcess
    {
        public nint LpServiceName;
        public nint LpDisplayName;
        public ServiceStatusProcess ServiceStatusProcess;
    }

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    public static extern nint OpenSCManagerW(
        string? lpMachineName,
        string? lpDatabaseName,
        uint dwDesiredAccess);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool EnumServicesStatusExW(
        nint hSCManager,
        int infoLevel,
        uint dwServiceType,
        uint dwServiceState,
        nint lpServices,
        uint cbBufSize,
        out uint pcbBytesNeeded,
        out uint lpServicesReturned,
        ref uint lpResumeHandle,
        string? pszGroupName);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool CloseServiceHandle(nint hSCObject);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ConvertSidToStringSidW(
        nint pSid,
        out nint ptrSid);

    [DllImport(DllName, CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string stringSecurityDescriptor,
        uint stringSDRevision,
        out nint securityDescriptor,
        out uint securityDescriptorSize);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ImpersonateNamedPipeClient(
        Microsoft.Win32.SafeHandles.SafePipeHandle hNamedPipe);

    [DllImport(DllName, SetLastError = true, ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool RevertToSelf();
}
