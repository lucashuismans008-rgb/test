# CyberGuard Enterprise SOC – Known Issues & External Operational Dependencies

This document provides transparent tracking of operational requirements, external service limits, and environment constraints.

---

## 1. External Service Credentials Required for Full Live Enrichment

The following capabilities operate gracefully with built-in offline fallbacks until external API keys are configured:

| Capability | Integration Provider | Default Behavior Without Key | Required Action to Enable Live |
|---|---|---|---|
| **File Hash Scoring** | VirusTotal v3 | Flagged as "UNCONFIGURED" with local SHA-256 calculation | Add `VIRUSTOTAL_API_KEY` in Settings -> Integrations |
| **IP Reputation Scoring** | AbuseIPDB | Returns "UNCONFIGURED" with internal subnet classification | Add `ABUSEIPDB_API_KEY` in Settings -> Integrations |
| **AI SOC Analyst** | Google Gemini / OpenAI | Operates fully on CyberGuard's zero-dependency NIST/MITRE heuristic engine | Set `AI_PROVIDER=gemini` and `AI_API_KEY=...` |

---

## 2. Windows Agent Host Constraints

1. **Administrator Rights for Containment Actions:**
   - Network isolation (`netsh advfirewall`) and process termination require the Windows Agent to run as Administrator (`Run as Administrator` or as a registered Windows Service).
   - If executed under standard user permissions, telemetry collection functions normally, but firewall isolation actions log an execution permission failure.

2. **PowerShell Script Execution Policy:**
   - On locked-down enterprise endpoints, PowerShell execution policy may block raw script downloads. Use the `-ExecutionPolicy Bypass` argument or compile the agent to `.exe` using PyInstaller.

---

## 3. Git Operations On Local Host

- Git binary is not currently in the Windows PATH of this local machine. Source code changes are staged cleanly in the workspace and ready for version control commit via GitHub CLI or standard Git tools.
