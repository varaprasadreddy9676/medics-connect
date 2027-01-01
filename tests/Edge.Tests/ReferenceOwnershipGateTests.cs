using System.Security.Cryptography;
using System.Text;
using DeviceConnect.Edge.Core;
using Xunit;

namespace DeviceConnect.Edge.Tests;

public sealed class ReferenceOwnershipGateTests : IDisposable
{
    private static readonly byte[] Frame = Encoding.ASCII.GetBytes("DC1|MID=SIM-0001|CTX=|R=15.0|L=16.00\n");
    private readonly string root = Directory.CreateTempSubdirectory("dc-ownership-frame-").FullName;
    private readonly byte[] key = RandomNumberGenerator.GetBytes(32);
    private readonly LaneIdentity lane = new(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), 1,
        Guid.NewGuid(), new string('1', 64));

    [Fact]
    public async Task ReceivePermitMustStillBeValidWhenAFrameWouldBecomeDurable()
    {
        using var journal = OpenJournal();
        using var wire = new MemoryStream(Frame.ToArray());
        int guardChecks = 0;

        await ReferenceDeviceSession.RunAsync(wire, journal, TimeSpan.FromSeconds(2), null, CancellationToken.None,
            Guid.NewGuid(), () => ++guardChecks == 1, _ => throw new InvalidOperationException("No ACK is authorized."));

        Assert.Equal(0, journal.GetStatus().PendingCount);
        Assert.Equal(Frame, wire.ToArray());
    }

    [Fact]
    public async Task RefusedAcknowledgementKeepsTheDurableRawForAnAuthorizedRetry()
    {
        using var journal = OpenJournal();
        using var wire = new MemoryStream(Frame.ToArray());
        var epoch = Guid.NewGuid();
        Guid? offeredRaw = null;

        await ReferenceDeviceSession.RunAsync(wire, journal, TimeSpan.FromSeconds(2), null, CancellationToken.None,
            epoch, () => true, raw =>
            {
                offeredRaw = raw;
                Assert.Equal(raw.ToString("D"), journal.ReadPending()?.RawId);
                return false;
            });

        Assert.NotNull(offeredRaw);
        Assert.Equal(epoch.ToString("D"), journal.ReadPending()?.ConnectionEpoch);
        Assert.Equal(1, journal.GetStatus().PendingCount);
        Assert.Equal(Frame, wire.ToArray());
    }

    private EdgeJournal OpenJournal() => new(Path.Combine(root, "reference.sqlite"), lane, key, minimumFreeBytes: 0);

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(key);
        Directory.Delete(root, recursive: true);
    }
}
