# CYBERGUARD EXTERNAL DEVELOPER API GUIDE

The CyberGuard Developer API enables external applications, SIEM aggregators, automated SOAR playbooks, and third-party SaaS services to programmatically interact with CyberGuard SOC telemetry.

---

## 1. Authentication

All external API endpoints require authentication via Bearer Token using an API Key generated from the Developer Portal:

```http
Authorization: Bearer cg_live_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```
*(Alternatively, you may pass the key via the `X-API-Key: cg_live_...` header).*

### Key Features:
- **Format:** `cg_live_<random_base64_string>`
- **Storage:** Plaintext keys are shown only once upon generation. CyberGuard hashes the key with SHA-256 before persisting.
- **Prefix Identification:** The first 12 characters (`cg_live_a1b2...`) are retained for auditing.
- **Revocation:** Owners and Administrators can revoke an API key at any time from the Developer Portal. Once revoked, requests fail immediately with HTTP 401.

---

## 2. Rate Limiting & Quotas

Each API Key has an assigned rate limit (default: **120 requests per minute**).
When an API key exceeds its quota:
- Status Code: `HTTP 429 Too Many Requests`
- Header: `Retry-After: 60`
- Response Body:
  ```json
  {
    "detail": "Rate limit exceeded: 120 requests per minute."
  }
  ```

---

## 3. Scopes & Permissions

Each API key must be provisioned with granular scopes. Requests to endpoints without the required scope return `HTTP 403 Forbidden`.

| Scope | Description |
| :--- | :--- |
| `read:overview` | High-level SOC metrics, endpoint count, active threats |
| `read:devices` | Enrolled Windows workstations, Defender/Firewall health |
| `read:incidents` | Security incidents, forensic findings, timelines |
| `read:events` | Detection telemetry, EDR process alerts, ransomware logs |
| `read:threat_intel`| Threat intelligence indicators, malicious IPs, IOCs |
| `read:reports` | Compliance reports (CIS, NIST CSF, ISO 27001) |

---

## 4. REST API Endpoint Reference

Base URL: `https://<YOUR_BACKEND_DOMAIN>/api/v1/public`

### 4.1. Security Overview
```http
GET /api/v1/public/overview
```
**Required Scope:** `read:overview`  
**Sample Response:**
```json
{
  "platform": "CyberGuard Enterprise SOC",
  "organization_id": 1,
  "timestamp": "2026-11-27T22:30:00.000Z",
  "metrics": {
    "total_endpoints": 5,
    "online_endpoints": 4,
    "offline_endpoints": 1,
    "active_incidents": 2,
    "active_alerts": 1,
    "security_status": "MONITORED"
  }
}
```

### 4.2. Connected Devices & Endpoints
```http
GET /api/v1/public/device-status
```
**Required Scope:** `read:devices`  
**Sample Response:**
```json
{
  "organization_id": 1,
  "count": 1,
  "devices": [
    {
      "id": 12,
      "device_id": "c94511d7-21a4-4a09-9fc6-578f1883195f",
      "hostname": "WORKSTATION-CORP",
      "status": "ONLINE",
      "is_isolated": false,
      "os_name": "Windows",
      "os_version": "10.0.22631",
      "ip_address": "192.168.1.104",
      "defender_status": "Active",
      "firewall_status": "Enabled",
      "process_count": 112,
      "agent_version": "2.0.0",
      "last_seen": "2026-11-27T22:30:15.000Z",
      "risk_score": 12.5
    }
  ]
}
```

### 4.3. Incident Response Center
```http
GET /api/v1/public/incidents?status=OPEN&limit=50
```
**Required Scope:** `read:incidents`  
**Sample Response:**
```json
{
  "organization_id": 1,
  "count": 1,
  "incidents": [
    {
      "id": 3,
      "incident_code": "INC-84912",
      "title": "Suspected Ransomware Extension Modification",
      "description": "Mass file renaming detected on WORKSTATION-CORP",
      "severity": "CRITICAL",
      "status": "OPEN",
      "detection_source": "Windows Protection Agent",
      "affected_assets": ["WORKSTATION-CORP"],
      "created_at": "2026-11-27T21:40:00.000Z"
    }
  ]
}
```

---

## 5. Code Examples

### Python (using `requests`)
```python
import requests

API_KEY = "cg_live_YOUR_KEY"
BASE_URL = "https://cyberguard-backend.onrender.com/api/v1/public"

headers = {
    "Authorization": f"Bearer {API_KEY}",
    "Accept": "application/json"
}

resp = requests.get(f"{BASE_URL}/device-status", headers=headers)
if resp.status_code == 200:
    for device in resp.json()["devices"]:
        print(f"[{device['status']}] {device['hostname']} (Defender: {device['defender_status']})")
```

### cURL
```bash
curl -X GET "https://cyberguard-backend.onrender.com/api/v1/public/overview" \
  -H "Authorization: Bearer cg_live_YOUR_KEY" \
  -H "Content-Type: application/json"
```

### JavaScript / Node.js
```javascript
const API_KEY = "cg_live_YOUR_KEY";
const url = "https://cyberguard-backend.onrender.com/api/v1/public/incidents";

async function checkIncidents() {
  const res = await fetch(url, {
    headers: { "Authorization": `Bearer ${API_KEY}` }
  });
  const data = await res.json();
  console.log(`Active Incidents: ${data.count}`);
}
```
