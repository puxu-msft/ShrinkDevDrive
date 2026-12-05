namespace ShrinkDevDrive.Core.Discovery;

public interface IVhdxDiscoveryService
{
    VhdxDiscoveryReport Discover(CancellationToken cancellationToken = default);
}
