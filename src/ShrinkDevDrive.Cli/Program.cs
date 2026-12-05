using ShrinkDevDrive.Cli;

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cts.Cancel();
};

return await CliApplication.CreateDefault().InvokeAsync(args, cts.Token);
