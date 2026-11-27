# CyberGuard SOAR Execution & Playbook Guide

## Overview

The CyberGuard Security Orchestration, Automation, and Response (SOAR) engine automates triage and containment workflows under strict human-in-the-loop governance.

---

## 1. Operating Mode & Safety Architecture

- **Default Execution Mode:** `RECOMMENDATION_ONLY`
- **Approval Requirement:** Any modifying, disruptive, or containment action is placed into a `PENDING_APPROVAL` state. An administrator or SOC owner must review evidence and explicitly approve the execution via `POST /api/v1/soar/executions/{id}/approve`.
- **Role Enforcement:** Only users with `Owner` or `Administrator` roles can approve containment actions. Security Analysts can generate recommendations and review executions but cannot approve containment.

---

## 2. Supported Automated Actions

| Action Identifier | Description | Target Entity | Rollback Supported |
|:---|:---|:---|:---:|
| `ISOLATE_ENDPOINT` | Issues signed isolation command to Windows agent; sets firewall outbound containment rules while preserving SOC management channel. | Hostname (e.g., `WIN-SEC-WORKSTATION-01`) | **Yes** (`RELEASE_ENDPOINT`) |
| `RELEASE_ENDPOINT` | Revokes isolation; removes Windows Firewall containment rules from endpoint. | Hostname | **No** |
| `ESCALATE_ALERT` | Creates a high-priority incident escalation alert in the EDR alert queue. | Target string / hostname | **No** |
| `SEND_NOTIFICATION` | Dispatches critical alert notification to the SOC Notification Center and triggers outbound webhooks (Slack, Teams, custom SIEM) if configured. | User / asset narrative | **No** |
| `ENRICH_IOC` | Queries threat intelligence database and triggers live AbuseIPDB / VirusTotal reputation lookup. | IP address / File hash | **No** |

---

## 3. Explicit Unsupported Action Handling

When an execution references an action not currently automated (such as `BLOCK_IP` on a perimeter firewall or `TERMINATE_PROCESS` in memory without kernel driver), the engine logs:

```
NOT IMPLEMENTED: Action type '<action>' is not a supported automated action in this CyberGuard deployment.
Supported actions: ISOLATE_ENDPOINT, RELEASE_ENDPOINT, ESCALATE_ALERT, SEND_NOTIFICATION, ENRICH_IOC.
```

The system records the approval in the audit trail without fabricating execution success.

---

## 4. Playbook Workflow Lifecycle

```
[Threat Detected / Alert]
          │
          ▼
POST /soar/recommend ──► [Auto-Classify & Map Playbook]
                               │
                               ▼
                   [PlaybookExecution: PENDING_APPROVAL]
                               │
                ┌──────────────┴──────────────┐
                ▼                             ▼
       [Analyst Rejects]             [Admin Approves]
                │                             │
                ▼                             ▼
       Status: REJECTED              [Action Dispatched]
                                              │
                                              ▼
                                      Status: EXECUTED
                                              │
                                              ▼
                                     [Rollback (Optional)]
                                              │
                                              ▼
                                     Status: ROLLED_BACK
```
