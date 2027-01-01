using Microsoft.Data.Sqlite;

namespace DeviceConnect.Consumer.Sample;

internal sealed class ReceiptReporter(ConsumerJournal journal, CloudConsumerClient cloud) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken shutdown)
    {
        while (!shutdown.IsCancellationRequested)
        {
            try
            {
                if (journal.TakeReceipt() is not { } receipt)
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(300), shutdown);
                    continue;
                }

                var report = await cloud.ReportAsync(receipt, shutdown);
                journal.FinishReceipt(receipt, report);
                if (report.PermanentRefusal)
                {
                    Console.Error.WriteLine("SYNTHETIC_APPLICATION_RECEIPT_HELD");
                }
            }
            catch (Exception exception) when (exception is SqliteException or InvalidDataException)
            {
                Console.Error.WriteLine("SYNTHETIC_APPLICATION_RECEIPT_STORE_UNAVAILABLE");
                await Task.Delay(TimeSpan.FromSeconds(2), shutdown);
            }
        }
    }
}
