using System;
using System.Collections.Concurrent;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace CyberGuard.Notifications
{
    /// <summary>
    /// Named Pipe server that runs inside the Windows Service (Session 0).
    /// Broadcasts AlertMessage to all connected Desktop clients.
    /// Receives AlertResponse actions back from the Desktop.
    /// </summary>
    public class AlertServer : IDisposable
    {
        private const string PipeName = "CyberGuardAlerts";
        private const int MaxConnections = 5;

        private readonly ILogger<AlertServer>? _logger;
        private readonly AlertDeduplicator _deduplicator = new();
        private readonly ConcurrentDictionary<string, TaskCompletionSource<AlertAction>> _pendingResponses = new();
        private readonly ConcurrentQueue<AlertMessage> _broadcastQueue = new();
        private readonly CancellationTokenSource _cts = new();
        private bool _disposed;

        public AlertServer(ILogger<AlertServer>? logger = null)
        {
            _logger = logger;
        }

        public void Start()
        {
            for (int i = 0; i < MaxConnections; i++)
            {
                _ = ListenLoopAsync(_cts.Token);
            }
            _logger?.LogInformation("[AlertServer] Named Pipe server started on \\\\.\\pipe\\{PipeName}", PipeName);
        }

        /// <summary>
        /// Broadcast an alert to all connected Desktop clients.
        /// Returns the user's chosen action (or Block if no response within 30s).
        /// </summary>
        public async Task<AlertAction> BroadcastAlertAsync(AlertMessage alert, CancellationToken ct = default)
        {
            if (_deduplicator.IsDuplicate(alert))
            {
                _logger?.LogDebug("[AlertServer] Duplicate alert suppressed: {ThreatName}", alert.ThreatName);
                return AlertAction.Block; // Auto-block duplicates
            }

            var tcs = new TaskCompletionSource<AlertAction>(TaskCreationOptions.RunContinuationsAsynchronously);
            _pendingResponses[alert.Id] = tcs;
            _broadcastQueue.Enqueue(alert);

            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeout.Token);
                linked.Token.Register(() => tcs.TrySetResult(AlertAction.Block));
                return await tcs.Task;
            }
            finally
            {
                _pendingResponses.TryRemove(alert.Id, out _);
            }
        }

        private async Task ListenLoopAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                NamedPipeServerStream? pipe = null;
                try
                {
                    pipe = new NamedPipeServerStream(
                        PipeName,
                        PipeDirection.InOut,
                        MaxConnections,
                        PipeTransmissionMode.Message,
                        PipeOptions.Asynchronous);

                    await pipe.WaitForConnectionAsync(ct);
                    _ = HandleClientAsync(pipe, ct);
                }
                catch (OperationCanceledException) { break; }
                catch (Exception ex)
                {
                    _logger?.LogDebug("[AlertServer] Pipe accept error: {Msg}", ex.Message);
                    pipe?.Dispose();
                    await Task.Delay(1000, ct).ConfigureAwait(false);
                }
            }
        }

        private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
        {
            try
            {
                using (pipe)
                {
                    var writer = new StreamWriter(pipe, Encoding.UTF8) { AutoFlush = true };
                    var reader = new StreamReader(pipe, Encoding.UTF8);

                    // Send pending queued alerts to this new client
                    while (_broadcastQueue.TryDequeue(out var queued))
                    {
                        var json = JsonSerializer.Serialize(queued);
                        await writer.WriteLineAsync(json);
                    }

                    // Read responses from client
                    while (pipe.IsConnected && !ct.IsCancellationRequested)
                    {
                        var line = await reader.ReadLineAsync(ct);
                        if (line == null) break;

                        try
                        {
                            var response = JsonSerializer.Deserialize<AlertResponse>(line);
                            if (response != null && _pendingResponses.TryGetValue(response.AlertId, out var tcs))
                            {
                                _logger?.LogInformation("[AlertServer] User action received: {Action} for alert {Id}",
                                    response.Action, response.AlertId);
                                tcs.TrySetResult(response.Action);
                            }
                        }
                        catch (JsonException) { /* ignore malformed */ }
                    }
                }
            }
            catch (Exception ex)
            {
                _logger?.LogDebug("[AlertServer] Client handler error: {Msg}", ex.Message);
            }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            _cts.Cancel();
            _cts.Dispose();
        }
    }
}
