using System.Runtime.InteropServices;

namespace ShrinkDevDrive.Core.Native;

public static class NtDllNative
{
    public const string DllName = "ntdll.dll";

    public const int SystemExtendedHandleInformation = 64;
    public const int ObjectNameInformation = 1;
    public const int ObjectTypeInformation = 2;
    public const int ProcessBasicInformationClass = 0;

    public const int StatusSuccess = 0;
    public const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);
    public const int StatusBufferTooSmall = unchecked((int)0xC0000023);
    public const int StatusBufferOverflow = unchecked((int)0x80000005);

    public const uint DuplicateSameAccess = 0x00000002;

    [StructLayout(LayoutKind.Sequential)]
    public struct UnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public nint Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct SystemHandleTableEntryInfoEx
    {
        public nint Object;
        public nuint UniqueProcessId;
        public nuint HandleValue;
        public uint GrantedAccess;
        public ushort CreatorBackTraceIndex;
        public ushort ObjectTypeIndex;
        public uint HandleAttributes;
        public uint Reserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct ProcessBasicInformation
    {
        public nint ExitStatus;
        public nint PebBaseAddress;
        public nuint AffinityMask;
        public nint BasePriority;
        public nuint UniqueProcessId;
        public nuint InheritedFromUniqueProcessId;
    }

    [DllImport(DllName, ExactSpelling = true)]
    public static extern int NtQuerySystemInformation(
        int systemInformationClass,
        nint systemInformation,
        uint systemInformationLength,
        out uint returnLength);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern int NtDuplicateObject(
        nint sourceProcessHandle,
        nint sourceHandle,
        nint targetProcessHandle,
        out nint targetHandle,
        uint desiredAccess,
        uint handleAttributes,
        uint options);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern int NtQueryObject(
        nint handle,
        int objectInformationClass,
        nint objectInformation,
        uint objectInformationLength,
        out uint returnLength);

    [DllImport(DllName, ExactSpelling = true)]
    public static extern int NtQueryInformationProcess(
        nint processHandle,
        int processInformationClass,
        out ProcessBasicInformation processInformation,
        uint processInformationLength,
        out uint returnLength);
}
