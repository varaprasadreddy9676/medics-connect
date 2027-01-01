using System.Security.Cryptography;
using System.Text.Json;
using DeviceConnect.Contracts;
using Microsoft.Data.Sqlite;

namespace DeviceConnect.Edge.Ownership;

public enum RecoveryFailureClass
{
    PassiveTransportDisconnected,
    IsolatedParserStopped,
    IdempotentReceiptUnavailable,
    OwnershipUncertain,
    StoragePressure,
    CredentialExpired,
    ConsumerCommitUncertain
}

public enum RecoveryAction
{
    ReconnectPassiveTransport,
    RestartApprovedIsolatedParser,
    RetryExactReceipt
}

public sealed record RecoveryRule(RecoveryFailureClass Failure, RecoveryAction Action, int MaxAttempts, int WindowSeconds,
    int BaseDelaySeconds, int MaxDelaySeconds, int AttemptTimeoutSeconds);

public sealed record AutonomousRecoveryPolicy(string SchemaVersion, Guid PolicyId, int Version, OwnershipScope Scope,
    DateTimeOffset ValidFromUtc, DateTimeOffset ExpiresAtUtc, RecoveryRule[] Rules);

public sealed class VerifiedRecoveryPolicy
{
    private readonly RecoveryRule[] rules;
    public Guid PolicyId { get; }
    public int Version { get; }
    public OwnershipScope Scope { get; }
    public DateTimeOffset ExpiresAtUtc { get; }
    internal string Digest { get; }

    private VerifiedRecoveryPolicy(AutonomousRecoveryPolicy policy, string digest, DateTimeOffset trustExpiry)
    {
        rules = policy.Rules.ToArray();
        Scope = policy.Scope;
        PolicyId = policy.PolicyId;
        Version = policy.Version;
        Digest = digest;
        ExpiresAtUtc = policy.ExpiresAtUtc < trustExpiry ? policy.ExpiresAtUtc : trustExpiry;
    }

    public static VerifiedRecoveryPolicy Verify(SignedOwnershipDocument input, OwnershipAuthority trust,
        OwnershipScope expectedScope, DateTimeOffset now)
    {
        if (input.Content.Length is < 1 or > 16_384 || input.DetachedCms.Length is < 256 or > 32_768)
            throw new OwnershipRefusedException("RECOVERY_POLICY_INVALID");

        var snapshot = new SignedOwnershipDocument(input.Content.ToArray(), input.DetachedCms.ToArray());
        var policy = trust.Verify<AutonomousRecoveryPolicy>(snapshot, OwnershipAuthorityRole.RecoveryPolicy, now);
        if (policy.SchemaVersion != "2.0" || policy.PolicyId == Guid.Empty || policy.Version < 1 ||
            policy.Scope != expectedScope || !expectedScope.IsValid() ||
            policy.ValidFromUtc.Offset != TimeSpan.Zero || policy.ExpiresAtUtc.Offset != TimeSpan.Zero ||
            policy.ValidFromUtc > now || policy.ExpiresAtUtc <= now ||
            policy.ExpiresAtUtc - policy.ValidFromUtc > TimeSpan.FromDays(7) ||
            policy.Rules is not { Length: > 0 and <= 3 } || policy.Rules.Any(rule => rule is null || !ValidRule(rule)) ||
            policy.Rules.Select(rule => rule.Failure).Distinct().Count() != policy.Rules.Length)
            throw new OwnershipRefusedException("RECOVERY_POLICY_INVALID");

        return new VerifiedRecoveryPolicy(policy, WireJson.Sha256(snapshot.Content), trust.TrustExpiresAtUtc);
    }

    internal RecoveryRule? Rule(RecoveryFailureClass failure) => rules.SingleOrDefault(rule => rule.Failure == failure);

    private static bool ValidRule(RecoveryRule rule) =>
        rule is { MaxAttempts: >= 1 and <= 8, WindowSeconds: >= 10 and <= 3600,
            BaseDelaySeconds: >= 1 and <= 60, MaxDelaySeconds: >= 1 and <= 300,
            AttemptTimeoutSeconds: >= 1 and <= 120 } &&
        rule.MaxDelaySeconds >= rule.BaseDelaySeconds && rule.AttemptTimeoutSeconds < rule.WindowSeconds &&
        (rule.Failure, rule.Action) is
            (RecoveryFailureClass.PassiveTransportDisconnected, RecoveryAction.ReconnectPassiveTransport) or
            (RecoveryFailureClass.IsolatedParserStopped, RecoveryAction.RestartApprovedIsolatedParser) or
            (RecoveryFailureClass.IdempotentReceiptUnavailable, RecoveryAction.RetryExactReceipt);
}

public sealed record RecoveryAttempt(Guid IncidentId, Guid AttemptId, OwnershipScope Scope,
    RecoveryFailureClass Failure, RecoveryAction Action, int AttemptNumber, DateTimeOffset StartedAtUtc,
    DateTimeOffset DeadlineUtc, string PolicyDigest);

public sealed record RecoveryDecision(RecoveryAttempt? Attempt, string Code, DateTimeOffset? DueAtUtc);

public enum RecoveryProbeState { Healthy, StillFailing, Uncertain }

/// <summary>Created by the host's exact scoped probe after an approved typed attempt.</summary>
public sealed record RecoveryProbe(Guid EvidenceId, OwnershipScope Scope, DateTimeOffset ObservedAtUtc,
    RecoveryProbeState State);

public sealed class RecoveryBudget
{
    private readonly string connectionString;
    private readonly TimeProvider clock;

    public RecoveryBudget(string databasePath, TimeProvider clock)
    {
        if (!Path.IsPathFullyQualified(databasePath))
            throw new ArgumentException("An absolute protected recovery budget database path is required.", nameof(databasePath));
        this.clock = clock;
        connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath, Mode = SqliteOpenMode.ReadWriteCreate, Pooling = false, DefaultTimeout = 5
        }.ToString();
        using var connection = OwnershipSqlite.Open(connectionString);
        using var schema = connection.CreateCommand();
        schema.CommandText = """
            CREATE TABLE IF NOT EXISTS recovery_budget (
                scope TEXT NOT NULL, failure INTEGER NOT NULL, state BLOB NOT NULL,
                PRIMARY KEY (scope, failure)
            );
            CREATE TABLE IF NOT EXISTS recovery_budget_event (
                id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, attempt_id TEXT,
                code TEXT NOT NULL, evidence_id TEXT, observed_at TEXT NOT NULL
            );
            """;
        schema.ExecuteNonQuery();
    }

    public RecoveryDecision Claim(VerifiedRecoveryPolicy policy, RecoveryFailureClass failure)
    {
        var rule = policy.Rule(failure);
        if (rule is null)
            return new(null, "RECOVERY_INTERVENTION_REQUIRED", null);

        var now = clock.GetUtcNow().ToUniversalTime();
        using var connection = OwnershipSqlite.Open(connectionString);
        using var transaction = connection.BeginTransaction(deferred: false);
        var state = Read(transaction, policy.Scope, failure);
        if (state is null)
            state = new BudgetState(Guid.NewGuid(), policy.Version, policy.Digest, now, now, now, 0, null, "OPEN");

        if (now < state.LastObservedUtc)
            return Hold("RECOVERY_CLOCK_ROLLBACK");
        if (state.PolicyVersion > policy.Version ||
            (state.PolicyDigest != policy.Digest && (state.Status != "RECOVERED" || state.PolicyVersion == policy.Version)))
            return new(null, "RECOVERY_POLICY_CHANGED_REVIEW_REQUIRED", null);
        if (state.Status == "RECOVERED")
            state = new BudgetState(Guid.NewGuid(), policy.Version, policy.Digest, now, now, now, 0, null, "OPEN");
        if (state.Status == "HELD")
            return new(null, "RECOVERY_INTERVENTION_REQUIRED", null);
        if (now >= policy.ExpiresAtUtc || now >= state.OpenedAtUtc.AddSeconds(rule.WindowSeconds))
            return Hold("RECOVERY_WINDOW_EXPIRED");
        if (state.ActiveAttempt is { } previous)
        {
            if (now < previous.DeadlineUtc)
                return new(null, "RECOVERY_ATTEMPT_IN_FLIGHT", previous.DeadlineUtc);

            Audit(transaction, state.IncidentId, previous.AttemptId, "RECOVERY_ATTEMPT_EXPIRED", null, now);
            state = state with { ActiveAttempt = null };
        }

        if (state.Attempts >= rule.MaxAttempts)
            return Hold("RECOVERY_ATTEMPTS_EXHAUSTED");
        if (now < state.DueAtUtc)
            return new(null, "RECOVERY_RETRY_SCHEDULED", state.DueAtUtc);

        var deadline = new[] { policy.ExpiresAtUtc, now.AddSeconds(rule.AttemptTimeoutSeconds),
            state.OpenedAtUtc.AddSeconds(rule.WindowSeconds) }.Min();
        var next = new RecoveryAttempt(state.IncidentId, Guid.NewGuid(), policy.Scope, failure, rule.Action,
            state.Attempts + 1, now, deadline, policy.Digest);
        int seconds = Math.Min(rule.MaxDelaySeconds, rule.BaseDelaySeconds * (1 << Math.Min(7, state.Attempts)));
        var jitter = RandomNumberGenerator.GetInt32(0, Math.Max(1, seconds * 250));
        var due = now.AddMilliseconds(Math.Max(1000, seconds * 1000 - jitter));
        Save(transaction, policy.Scope, failure, state with { LastObservedUtc = now, DueAtUtc = due,
            Attempts = next.AttemptNumber, ActiveAttempt = next });
        Audit(transaction, state.IncidentId, next.AttemptId, "RECOVERY_ATTEMPT_AUTHORIZED", null, now);
        transaction.Commit();
        return new(next, "RECOVERY_ATTEMPT_AUTHORIZED", null);

        RecoveryDecision Hold(string code)
        {
            Save(transaction, policy.Scope, failure, state with { Status = "HELD", ActiveAttempt = null });
            Audit(transaction, state.IncidentId, state.ActiveAttempt?.AttemptId, code, null, now);
            transaction.Commit();
            return new(null, code, null);
        }
    }

    public bool Complete(VerifiedRecoveryPolicy policy, RecoveryAttempt attempt, RecoveryProbe probe)
    {
        if (attempt.Scope != policy.Scope || attempt.PolicyDigest != policy.Digest || probe.Scope != policy.Scope ||
            probe.EvidenceId == Guid.Empty || probe.State is not
                (RecoveryProbeState.Healthy or RecoveryProbeState.StillFailing or RecoveryProbeState.Uncertain))
            return false;

        var now = clock.GetUtcNow().ToUniversalTime();
        using var connection = OwnershipSqlite.Open(connectionString);
        using var transaction = connection.BeginTransaction(deferred: false);
        var state = Read(transaction, policy.Scope, attempt.Failure);
        if (state is null || state.ActiveAttempt != attempt || now >= attempt.DeadlineUtc || now >= policy.ExpiresAtUtc ||
            now < state.LastObservedUtc || probe.ObservedAtUtc.Offset != TimeSpan.Zero ||
            probe.ObservedAtUtc < attempt.StartedAtUtc || probe.ObservedAtUtc > now)
            return false;

        var status = probe.State switch
        {
            RecoveryProbeState.Healthy => "RECOVERED",
            RecoveryProbeState.Uncertain => "HELD",
            _ => "OPEN"
        };
        Save(transaction, policy.Scope, attempt.Failure, state with { Status = status,
            LastObservedUtc = now, ActiveAttempt = null });
        string code = status == "RECOVERED" ? "RECOVERY_HEALTH_VERIFIED" :
            status == "HELD" ? "RECOVERY_EVIDENCE_UNCERTAIN" : "RECOVERY_PROBE_STILL_FAILING";
        Audit(transaction, state.IncidentId, attempt.AttemptId, code, probe.EvidenceId, now);
        transaction.Commit();
        return true;
    }

    private static BudgetState? Read(SqliteTransaction transaction, OwnershipScope scope, RecoveryFailureClass failure)
    {
        using var command = BudgetCommand(transaction, scope, failure, """
            SELECT state FROM recovery_budget WHERE scope = $scope AND failure = $failure
            """);
        if (command.ExecuteScalar() is not byte[] bytes)
            return null;
        return JsonSerializer.Deserialize<BudgetState>(bytes, WireJson.Options)
            ?? throw new OwnershipRefusedException("RECOVERY_BUDGET_INVALID");
    }

    private static void Save(SqliteTransaction transaction, OwnershipScope scope, RecoveryFailureClass failure, BudgetState state)
    {
        using var command = BudgetCommand(transaction, scope, failure, """
            INSERT INTO recovery_budget(scope, failure, state) VALUES ($scope, $failure, $state)
            ON CONFLICT(scope, failure) DO UPDATE SET state = excluded.state
            """);
        command.Parameters.AddWithValue("$state", JsonSerializer.SerializeToUtf8Bytes(state, WireJson.Options));
        command.ExecuteNonQuery();
    }

    private static SqliteCommand BudgetCommand(SqliteTransaction transaction, OwnershipScope scope,
        RecoveryFailureClass failure, string sql)
    {
        var command = transaction.Connection!.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        command.Parameters.AddWithValue("$scope", WireJson.Sha256(JsonSerializer.SerializeToUtf8Bytes(scope, WireJson.Options)));
        command.Parameters.AddWithValue("$failure", (int)failure);
        return command;
    }

    private static void Audit(SqliteTransaction transaction, Guid incident, Guid? attempt, string code, Guid? evidence,
        DateTimeOffset now)
    {
        using var command = transaction.Connection!.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = "INSERT INTO recovery_budget_event VALUES ($id,$incident,$attempt,$code,$evidence,$now)";
        command.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("D"));
        command.Parameters.AddWithValue("$incident", incident.ToString("D"));
        command.Parameters.AddWithValue("$attempt", (object?)attempt?.ToString("D") ?? DBNull.Value);
        command.Parameters.AddWithValue("$code", code);
        command.Parameters.AddWithValue("$evidence", (object?)evidence?.ToString("D") ?? DBNull.Value);
        command.Parameters.AddWithValue("$now", WireJson.Utc(now));
        command.ExecuteNonQuery();
    }

    private sealed record BudgetState(Guid IncidentId, int PolicyVersion, string PolicyDigest, DateTimeOffset OpenedAtUtc,
        DateTimeOffset LastObservedUtc, DateTimeOffset DueAtUtc, int Attempts, RecoveryAttempt? ActiveAttempt, string Status);
}
