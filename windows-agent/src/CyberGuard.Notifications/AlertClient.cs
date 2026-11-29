using System;
using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace CyberGuard.Notifications
{
    /// <summary>
    /// Named Pipe client that runs in the Desktop (WPF) app.
    /// Receives AlertMessages from the Service and sends back AlertResponses.
    /// </summary>
    public class AlertClient : IDisposable
    {
        private const string PipeName = "CyberGuardAlerts";

        public event EventHandler<AlertMessage>? AlertReceived;

        private readonly CancellationTokenSource _cts = new();
        private NamedPipeClientStream? _pipe;
        private StreamWriter? _writer;
        private bool _disposed;

        public void Start()
        {
            _ = ConnectLoopAsync(_cts.Token);
        }

        /// <summary>
        /// Send a user response (Block / Allow / AllowOnce) back to the Service.
        /// </summary>
        public async Task SendResponseAsync(AlertResponse response)
        {
            if (_writer == null || _pipe?.IsConnected != true) return;
            try
            {
                var json = JsonSerializer.Serialize(response);
                await _writer.WriteLineAsync(json);
            }
            catch { /* pipe may have dropped */ }
        }

        private async Task ConnectLoopAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    _pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
                    await _pipe.ConnectAsync(5000, ct);

                    _writer = new StreamWriter(_pipe, Encoding.UTF8) { AutoFlush = true };
                    var reader = new StreamReader(_pipe, Encoding.UTF8);

                    // Read incoming alerts
                    while (_pipe.IsConnected && !ct.IsCancellationRequested)
                    {
                        var line = await reader.ReadLineAsync(ct);
                        if (line == null) break;

                        try
                        {
                            var alert = JsonSerializer.Deserialize<AlertMessage>(line);
                            if (alert != null)
                                AlertReceived?.Invoke(this, alert);
                        }
                        catch (JsonException) { /* skip malformed */ }
                    }
                }
                catch (OperationCanceledException) { break; }
                catch (Exception)
                {
                    // Service not running yet — retry
                    _pipe?.Dispose();
                    _pipe = null;
                    _writer = null;
                    await Task.Delay(5000, ct).ConfigureAwait(false);
                }
            }
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            _cts.Cancel();
            _pipe?.Dispose();
            _cts.Dispose();
        }
    }
}
