using Microsoft.Data.Sqlite;

namespace DeviceConnect.Consumer.Sample;

internal sealed class DirectCaptureReceiptReporter(DirectCaptureJournal journal, CloudConsumerClient cloud) : BackgroundService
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

                var outcome = await cloud.ReportCaptureReceiptAsync(receipt.EventId, receipt.ReceiptId, receipt.Proof, shutdown);
                if (outcome.Acceptance is { } accepted)
                    journal.AcknowledgeReceipt(receipt, accepted);
                else
                    journal.FinishReceipt(receipt, outcome.Report);
            }
            catch (Exception error) when (error is SqliteException or InvalidDataException)
            {
                Console.Error.WriteLine("DIRECT_CAPTURE_RECEIPT_STORE_UNAVAILABLE");
                await Task.Delay(TimeSpan.FromSeconds(2), shutdown);
            }
        }
    }
}
