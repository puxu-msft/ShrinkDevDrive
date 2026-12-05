namespace ShrinkDevDrive.Cli;

public static class ExitCodes
{
    public const int Success = 0;
    public const int ExecutionFailed = 1;
    public const int InvalidArgumentsOrPrecheckBlocked = 2;
    public const int ElevationRequired = 3;
    public const int VolumeLocked = 4;
    public const int CancelledByUser = 5;
    public const int PausedWithCheckpoint = 6;
}
