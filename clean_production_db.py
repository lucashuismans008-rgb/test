import sqlite3
import os

db_path = "cyberguard.db"
if not os.path.exists(db_path):
    print("Database not found.")
    exit(1)

con = sqlite3.connect(db_path)
cur = con.cursor()

# Delete demo endpoints and associated telemetry
cur.execute("DELETE FROM endpoint_processes")
cur.execute("DELETE FROM endpoint_alerts")
cur.execute("DELETE FROM startup_entries")
cur.execute("DELETE FROM file_integrity_records")
cur.execute("DELETE FROM endpoint_timeline_events")
cur.execute("DELETE FROM usb_device_events")
cur.execute("DELETE FROM agent_commands")
cur.execute("DELETE FROM endpoints")

# Delete demo incidents, timelines, hunts, correlations, and anomalies
cur.execute("DELETE FROM incident_timeline")
cur.execute("DELETE FROM playbook_executions")
cur.execute("DELETE FROM correlated_incidents")
cur.execute("DELETE FROM hunting_correlations")
cur.execute("DELETE FROM threat_hunts")
cur.execute("DELETE FROM incidents")
cur.execute("DELETE FROM notifications")
cur.execute("DELETE FROM log_events")
cur.execute("DELETE FROM network_anomaly_events")
cur.execute("DELETE FROM zero_trust_sessions")
cur.execute("DELETE FROM zero_trust_devices")
cur.execute("DELETE FROM attack_paths")
cur.execute("DELETE FROM attack_path_nodes")
cur.execute("DELETE FROM scan_findings")
cur.execute("DELETE FROM scans")
cur.execute("DELETE FROM asset_change_logs")
cur.execute("DELETE FROM vulnerabilities")

# Preserve primary organization (#1) and accounts
cur.execute("DELETE FROM organizations WHERE id != 1")
cur.execute("DELETE FROM users WHERE organization_id != 1")

con.commit()
print("Production database cleaned successfully.")

tables = ["endpoints", "incidents", "endpoint_alerts", "threat_hunts", "correlated_incidents", "network_anomaly_events"]
for t in tables:
    count = cur.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
    print(f"{t}: {count}")

con.close()
