using System;
using System.Text.Json.Serialization;

namespace CyberGuard.Notifications
{
    /// <summary>
    /// Serializable alert payload sent from Windows Service (Session 0) → Desktop app via Named Pipe.
    /// </summary>
    public class AlertMessage
    {
        public string Id { get; set; } = Guid.NewGuid().ToString();
        public string FilePath { get; set; } = string.Empty;
        public string FileName { get; set; } = string.Empty;
        public string ThreatName { get; set; } = string.Empty;
        public string Engine { get; set; } = string.Empty;
        public string Sha256 { get; set; } = string.Empty;
        public string Details { get; set; } = string.Empty;
        public AlertSeverity Severity { get; set; } = AlertSeverity.Medium;
        public int RiskScore { get; set; } = 50;
        public string AlertType { get; set; } = "MALWARE";
        public DateTime Timestamp { get; set; } = DateTime.UtcNow;
        public AlertAction UserResponse { get; set; } = AlertAction.None;
        public bool AutoQuarantined { get; set; } = false;
    }

    public enum AlertSeverity
    {
        Low = 0,
        Medium = 1,
        High = 2,
        Critical = 3
    }

    public enum AlertAction
    {
        None = 0,
        Block = 1,
        Allow = 2,
        AllowOnce = 3,
        Dismissed = 4
    }

    /// <summary>
    /// Response sent back from Desktop → Service after user picks an action.
    /// </summary>
    public class AlertResponse
    {
        public string AlertId { get; set; } = string.Empty;
        public AlertAction Action { get; set; } = AlertAction.None;
        public DateTime ResponseTime { get; set; } = DateTime.UtcNow;
    }
}
