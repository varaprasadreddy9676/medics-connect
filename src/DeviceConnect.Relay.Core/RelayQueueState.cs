namespace DeviceConnect.Relay.Core;

public enum RelayQueueState { Settled, Pending, AwaitingApplication, ReconciliationRequired }

public sealed partial class RelayInbox
{
    public RelayQueueState ReadQueueState()
    {
        using var db = Open();
        using var query = Command(db, null, """
            SELECT EXISTS(SELECT 1 FROM relay_inbox_event WHERE state IN ($uncertain,$exhausted)),
                EXISTS(SELECT 1 FROM relay_inbox_event WHERE state=$transport),
                EXISTS(SELECT 1 FROM relay_inbox_event
                    WHERE state IN ($durable,$ready,$claimed,$intent) OR
                    (application_evidence IS NOT NULL AND application_notification IS NULL))
            """, ("$uncertain", RelayEventState.Uncertain), ("$exhausted", RelayEventState.RetryExhausted),
            ("$transport", RelayEventState.TransportAccepted), ("$durable", RelayEventState.InboxDurable),
            ("$ready", RelayEventState.Ready), ("$claimed", RelayEventState.Claimed), ("$intent", RelayEventState.SendIntentRecorded));
        using var row = query.ExecuteReader();
        if (!row.Read())
            throw new InvalidOperationException("The relay queue status could not be read.");
        return row.GetBoolean(0) ? RelayQueueState.ReconciliationRequired
            : row.GetBoolean(1) ? RelayQueueState.AwaitingApplication
            : row.GetBoolean(2) ? RelayQueueState.Pending
            : RelayQueueState.Settled;
    }
}
