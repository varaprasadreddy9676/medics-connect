using DeviceConnect.Edge.LocalStatus;
using Grpc.Core;
using StatusService = DeviceConnect.Edge.LocalStatus.LocalStatus;

namespace DeviceConnect.Edge.WindowsService;

internal sealed class ServiceStatusEndpoint(WindowsEdgeWorker worker) : StatusService.LocalStatusBase
{
    public override Task<StatusSnapshot> GetSnapshot(SnapshotRequest request, ServerCallContext context) =>
        Task.FromResult(request.HasCaptureCheckpointAssignmentSha256
            ? worker.GetCaptureCheckpoint(request.CaptureCheckpointAssignmentSha256, context.CancellationToken)
            : worker.GetSnapshot());
}
