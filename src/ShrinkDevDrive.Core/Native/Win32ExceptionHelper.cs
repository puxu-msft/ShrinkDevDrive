using System.ComponentModel;
using System.Runtime.InteropServices;

namespace ShrinkDevDrive.Core.Native;

public sealed class ElevationRequiredException : UnauthorizedAccessException
{
    public ElevationRequiredException(string message) : base(message) { }
}

public static class Win32ExceptionHelper
{
    public const int ErrorSuccess = 0;
    public const int ErrorFileNotFound = 2;
    public const int ErrorPathNotFound = 3;
    public const int ErrorAccessDenied = 5;
    public const int ErrorHandleEof = 38;
    public const int ErrorNotSupported = 50;
    public const int ErrorAlreadyExists = 183;
    public const int ErrorMoreData = 234;
    public const int ErrorNoMoreItems = 259;
    public const int ErrorInsufficientBuffer = 122;
    public const int ErrorNotAllAssigned = 1300;
    public const int ErrorPrivilegeNotHeld = 1314;
    public const int ErrorNotAReparsePoint = 4390;

    public static Win32Exception Create(int errorCode, string operation, string? target = null)
    {
        var baseMessage = new Win32Exception(errorCode).Message;
        var detail = string.IsNullOrEmpty(target)
            ? $"{operation} failed with Win32 error {errorCode} (0x{errorCode:X8}): {baseMessage}"
            : $"{operation} ('{target}') failed with Win32 error {errorCode} (0x{errorCode:X8}): {baseMessage}";
        return new Win32Exception(errorCode, detail);
    }

    public static void ThrowIfFailed(uint errorCode, string operation, string? target = null)
    {
        if (errorCode != ErrorSuccess)
        {
            throw Create(unchecked((int)errorCode), operation, target);
        }
    }

    public static void ThrowLastWin32Error(string operation, string? target = null)
    {
        throw Create(Marshal.GetLastWin32Error(), operation, target);
    }
}
