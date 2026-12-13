using Laveyana.IPC;

var id = Guid.NewGuid();
var request = new IpcRequest(id, "laveyana.common.ping", 1, ReadOnlyMemory<byte>.Empty);
var response = new IpcResponse(id, IpcStatus.Rejected, ReadOnlyMemory<byte>.Empty);
if (request.RequestId != response.RequestId) throw new Exception("Request correlation mismatch");
if (default(IpcStatus) == IpcStatus.Succeeded) throw new Exception("Unsafe response default");
if (!typeof(IAsyncDisposable).IsAssignableFrom(typeof(IAuthenticatedConnection))) throw new Exception("Connection lifetime contract missing");
Console.WriteLine("IPC contract shape checks passed. No transport is tested.");
