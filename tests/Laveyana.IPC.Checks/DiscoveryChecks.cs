using Laveyana.IPC.Discovery;
using Laveyana.IPC.Transport;

internal static class DiscoveryChecks
{
    internal static async Task RunAsync()
    {
        string directory = Path.Combine(Path.GetTempPath(), "laveyana.ipc.check." + Guid.NewGuid().ToString("N"));
        var clock = new TestClock();
        try
        {
            var publisher = new LocalEndpointCatalog(directory, clock);
            var reader = new LocalEndpointCatalog(directory, clock);
            var endpoint = new IpcEndpoint("com.laveyana.test", Guid.NewGuid());
            await using var lease = await publisher.RegisterAsync(endpoint, TimeSpan.FromSeconds(10));
            Check((await reader.DiscoverAsync()).Single().Endpoint == endpoint, "Catalog visibility");
            Check((await reader.DiscoverAsync("com.laveyana.other")).Count == 0, "Catalog component filter");
            clock.Advance(TimeSpan.FromSeconds(8));
            await lease.RenewAsync();
            clock.Advance(TimeSpan.FromSeconds(5));
            Check((await reader.DiscoverAsync()).Single().Endpoint == endpoint, "Renewed lease must remain visible");
            Check(Directory.GetFiles(directory, "*.ipc").Length == 1, "Previous publication not removed");
            clock.Advance(TimeSpan.FromSeconds(6));
            Check((await reader.DiscoverAsync()).Count == 0, "Expired lease was advertised");
            Check(await reader.RemoveExpiredAsync() == 1, "Expired record not removed");
            await lease.RenewAsync();
            Check((await reader.DiscoverAsync()).Count == 1, "Renewal after cleanup failed");

            string malformed = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".ipc");
            await File.WriteAllBytesAsync(malformed, new byte[257]);
            Check((await reader.DiscoverAsync()).Count == 1, "Oversized record accepted");
            Check(await reader.RemoveExpiredAsync() == 0 && File.Exists(malformed), "Malformed record must not be deleted");
            File.Delete(malformed);

            using var cancelled = new CancellationTokenSource();
            cancelled.Cancel();
            try
            {
                await lease.RenewAsync(cancelled.Token);
                throw new Exception("Cancelled renewal succeeded");
            }
            catch (OperationCanceledException) { }
            Check((await reader.DiscoverAsync()).Count == 1, "Cancelled renewal removed live record");
            await lease.DisposeAsync();
            Check((await reader.DiscoverAsync()).Count == 0, "Disposed lease remains advertised");
            try
            {
                await lease.RenewAsync();
                throw new Exception("Disposed lease renewed");
            }
            catch (ObjectDisposedException) { }
            Console.WriteLine("Local discovery lease and cleanup checks passed.");
        }
        finally
        {
            if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true);
        }
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    private sealed class TestClock : TimeProvider
    {
        private DateTimeOffset _now = DateTimeOffset.UtcNow;
        public override DateTimeOffset GetUtcNow() => _now;
        internal void Advance(TimeSpan duration) => _now += duration;
    }
}
