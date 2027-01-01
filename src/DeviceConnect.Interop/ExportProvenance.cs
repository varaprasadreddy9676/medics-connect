using System.Globalization;
using DeviceConnect.Contracts;

namespace DeviceConnect.Interop;

internal static class ExportProvenance
{
    public static (string Key, string Value)[] Fields(CanonicalCaptureV2 capture, ExportApproval approval)
    {
        var context = capture.Context;
        var source = capture.Source;
        var decision = capture.Decision;
        List<(string, string)> fields =
        [
            ("approval-id", approval.ApprovalId),
            ("result-id", capture.ResultId.ToString("D")),
            ("result-revision", Int(capture.Revision)),
            ("context-id", context.ContextId.ToString("D")),
            ("context-issuer", context.Identifier.Issuer),
            ("context-issuance-id", context.IssuanceId.ToString("D")),
            ("context-revision", Int(context.Revision)),
            ("context-source-revision", context.SourceRevision),
            ("context-source-sha256", context.SourceEvidenceSha256),
            ("raw-id", source.RawId.ToString("D")),
            ("receipt-id", source.ReceiptId.ToString("D")),
            ("original-message-id", source.MessageId),
            ("original-source-status", source.Status),
            ("acquisition-mode", source.Mode),
            ("device-id", source.DeviceId.ToString("D")),
            ("device-session-id", source.DeviceSessionId.ToString("D")),
            ("gateway-id", source.GatewayId.ToString("D")),
            ("assignment-id", source.AssignmentId.ToString("D")),
            ("assignment-generation", source.AssignmentGeneration),
            ("acquisition-sequence", source.AcquisitionSequence),
            ("payload-sha256", source.PayloadSha256),
            ("profile-lock-sha256", source.ProfileLockSha256),
            ("parse-attempt-id", source.ParseAttemptId.ToString("D")),
            ("parser-package-version", source.ParserPackageVersion),
            ("parser-manifest-sha256", source.ParserManifestSha256),
            ("parser-package-sha256", source.ParserPackageSha256),
            ("mapping-version", source.MappingVersion),
            ("candidate-sha256", source.CandidateSha256),
            ("device-capture-provenance", source.DeviceAssertedCapture.Provenance),
            ("gateway-received-at-utc", source.GatewayReceivedAtUtc),
            ("cloud-received-at-utc", source.CloudReceivedAtUtc),
            ("evaluation-id", decision.EvaluationId.ToString("D")),
            ("evidence-sha256", decision.EvidenceSha256),
            ("policy-id", decision.PolicyId.ToString("D")),
            ("policy-version", Int(decision.PolicyVersion)),
            ("evaluator-id", decision.EvaluatorId.ToString("D")),
            ("decision-reason-code", decision.ReasonCode),
            ("evaluated-at-utc", decision.EvaluatedAtUtc)
        ];
        if (source.CommandId is { } command)
            fields.Add(("command-id", command.ToString("D")));
        if (source.DeviceAssertedCapture.ValueUtc is { } asserted)
        {
            fields.Add(("device-capture-time-utc", asserted));
            fields.Add(("device-capture-precision", source.DeviceAssertedCapture.Precision!));
        }
        return fields.ToArray();
    }

    private static string Int(int value) => value.ToString(CultureInfo.InvariantCulture);
}
