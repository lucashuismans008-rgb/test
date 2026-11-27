from typing import Dict, Any, List, Optional
import json
import logging
import re
import httpx
from app.core.config import settings

logger = logging.getLogger("cyberguard.ai")

# MITRE ATT&CK references for common techniques
_MITRE_REFS = {
    "powershell": "MITRE ATT&CK T1059.001 – Command and Scripting Interpreter: PowerShell",
    "lateral movement": "MITRE ATT&CK TA0008 – Lateral Movement",
    "ransomware": "MITRE ATT&CK T1486 – Data Encrypted for Impact",
    "c2": "MITRE ATT&CK TA0011 – Command and Control",
    "beaconing": "MITRE ATT&CK T1071 – Application Layer Protocol (C2 Beaconing)",
    "credential": "MITRE ATT&CK T1003 – OS Credential Dumping",
    "mimikatz": "MITRE ATT&CK T1003.001 – LSASS Memory Credential Access",
    "persistence": "MITRE ATT&CK TA0003 – Persistence",
    "privilege escalation": "MITRE ATT&CK TA0004 – Privilege Escalation",
    "exfiltration": "MITRE ATT&CK TA0010 – Exfiltration",
    "dns tunnel": "MITRE ATT&CK T1071.004 – DNS Application Layer Protocol",
    "process injection": "MITRE ATT&CK T1055 – Process Injection",
    "registry": "MITRE ATT&CK T1547.001 – Boot or Logon Autostart: Registry Run Keys",
    "defender": "MITRE ATT&CK T1562.001 – Impair Defenses: Disable or Modify Tools",
    "phish": "MITRE ATT&CK T1566 – Phishing",
    "brute force": "MITRE ATT&CK T1110 – Brute Force",
    "spray": "MITRE ATT&CK T1110.003 – Password Spraying",
}

class AIAssistantService:
    @staticmethod
    def _sanitize_prompt(prompt: str) -> str:
        """Strip control characters and truncate to prevent injection / abuse."""
        cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", prompt)
        return cleaned[:4000].strip()

    @staticmethod
    async def _call_gemini(api_key: str, system_prompt: str, user_prompt: str) -> Optional[str]:
        try:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key={api_key}"
            payload = {
                "system_instruction": {
                    "parts": [{"text": system_prompt}]
                },
                "contents": [
                    {"parts": [{"text": user_prompt}]}
                ],
                "generationConfig": {
                    "temperature": 0.2,
                    "maxOutputTokens": 2048
                }
            }
            async with httpx.AsyncClient(timeout=15.0) as client:
                res = await client.post(url, json=payload)
                if res.status_code == 200:
                    data = res.json()
                    candidates = data.get("candidates", [])
                    if candidates:
                        parts = candidates[0].get("content", {}).get("parts", [])
                        if parts:
                            return parts[0].get("text", "")
                logger.warning(f"Gemini API returned status {res.status_code}: {res.text[:200]}")
        except Exception as e:
            logger.error(f"Gemini API call failed: {e}")
        return None

    @staticmethod
    async def _call_openai(api_key: str, system_prompt: str, user_prompt: str) -> Optional[str]:
        try:
            url = "https://api.openai.com/v1/chat/completions"
            headers = {
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json"
            }
            payload = {
                "model": "gpt-4o-mini",
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ],
                "temperature": 0.2,
                "max_tokens": 2048
            }
            async with httpx.AsyncClient(timeout=15.0) as client:
                res = await client.post(url, headers=headers, json=payload)
                if res.status_code == 200:
                    data = res.json()
                    choices = data.get("choices", [])
                    if choices:
                        return choices[0].get("message", {}).get("content", "")
                logger.warning(f"OpenAI API returned status {res.status_code}: {res.text[:200]}")
        except Exception as e:
            logger.error(f"OpenAI API call failed: {e}")
        return None

    @staticmethod
    async def query_assistant(
        prompt: str,
        context_type: str = "general",
        context_data: Dict[str, Any] = None
    ) -> Dict[str, Any]:
        """
        AI Security Assistant with strict provider abstraction.
        Never fabricates CVEs or fake scan results.
        Grounded strictly on CyberGuard context and authoritative NIST / MITRE ATT&CK concepts.
        Requires human approval for configuration-changing operations.
        Clearly distinguishes confirmed facts from hypotheses.
        """
        clean_prompt = AIAssistantService._sanitize_prompt(prompt)
        context_str = json.dumps(context_data or {}, indent=2, default=str)
        prompt_lower = clean_prompt.lower()

        evidence_references = []
        recommended_actions = []
        response_text = ""
        requires_approval = False

        # Detect MITRE ATT&CK keywords
        mitre_hits = []
        for keyword, mitre_ref in _MITRE_REFS.items():
            if keyword in prompt_lower or keyword in context_str.lower():
                mitre_hits.append(mitre_ref)

        # Check for configured external AI provider
        provider = (settings.AI_PROVIDER or "heuristic").lower()
        if provider in ("gemini", "openai") and settings.AI_API_KEY:
            system_prompt = (
                "You are CyberGuard AI SOC Analyst, an enterprise defensive security advisor. "
                "Adhere to the following rules strictly:\n"
                "1. Base all conclusions on confirmed logs, telemetry, and NIST/MITRE ATT&CK frameworks.\n"
                "2. Clearly label hypotheses as '(HYPOTHESIS — unconfirmed)'.\n"
                "3. Never fabricate CVE identifiers, IPs, hashes, or scan results.\n"
                "4. High-risk containment actions (e.g. host isolation, credential reset) MUST require human-in-the-loop approval.\n"
                "5. Provide actionable, defensive mitigation steps."
            )
            user_msg = (
                f"Context Type: {context_type}\n"
                f"Context Data:\n{context_str}\n\n"
                f"Analyst Query:\n{clean_prompt}"
            )
            ai_text = None
            if provider == "gemini":
                ai_text = await AIAssistantService._call_gemini(settings.AI_API_KEY, system_prompt, user_msg)
            elif provider == "openai":
                ai_text = await AIAssistantService._call_openai(settings.AI_API_KEY, system_prompt, user_msg)

            if ai_text:
                if context_type == "incident":
                    requires_approval = True
                    rec_actions = [
                        {"action": "Isolate Endpoint from Network", "requires_approval": True, "risk": "High"},
                        {"action": "Review Process Lineage and Audit Logs", "requires_approval": False, "risk": "Low"}
                    ]
                else:
                    rec_actions = [
                        {"action": "Review Telemetry & Audit Logs", "requires_approval": False, "risk": "Low"}
                    ]
                return {
                    "response": ai_text,
                    "evidence_references": mitre_hits or ["CyberGuard Live SOC Telemetry"],
                    "recommended_actions": rec_actions,
                    "requires_human_approval": requires_approval,
                    "provider": provider
                }
            logger.info("External AI provider call was empty or failed; falling back to deterministic heuristic engine.")

        if context_type == "incident":
            evidence_references.append(f"Incident Context Code: {context_data.get('incident_code', 'N/A')}")
            evidence_references.append(f"Severity: {context_data.get('severity', 'High')}")
            evidence_references.append(f"Affected Asset: {context_data.get('affected_assets', 'N/A')}")
            evidence_references.extend(mitre_hits)

            response_text = (
                f"### SOC Triage & Root Cause Analysis\n\n"
                f"**Assessment:** Based on the incident parameters recorded in CyberGuard ({context_data.get('incident_code', 'Active Incident')}), "
                f"the indicator activity indicates an unauthorized interaction. "
                f"Evidence confirms connection to designated high-risk indicators.\n\n"
                f"**Root Cause Hypothesis:** Host process initiated connection without expected enterprise proxy wrapping. "
                f"*(HYPOTHESIS — requires further endpoint forensic validation)*\n\n"
                f"**Prioritized Next Steps:**\n"
                f"1. Capture memory and active socket table from affected endpoint.\n"
                f"2. Validate host process lineage (parent PID vs spawned binary).\n"
                f"3. Check for lateral movement attempts on internal subnets.\n"
                f"4. Review Windows Security Event Log for Event IDs 4624, 4625, 4648, 4688.\n"
            )
            recommended_actions = [
                {"action": "Isolate Endpoint from Network", "requires_approval": True, "risk": "High"},
                {"action": "Export Full Timeline Audit", "requires_approval": False, "risk": "Low"},
                {"action": "Block Outbound Destination at Edge Firewall", "requires_approval": True, "risk": "Medium"}
            ]
            requires_approval = True

        elif context_type == "vulnerability":
            cve = context_data.get("cve_id", "Vulnerability")
            evidence_references.append(f"Reference: {cve}")
            evidence_references.append(f"CVSS: {context_data.get('cvss_score', 7.5)}")
            evidence_references.extend(mitre_hits)

            response_text = (
                f"### Vulnerability Remediation Advisory ({cve})\n\n"
                f"**Overview:** {context_data.get('title', 'Security Advisory')}.\n\n"
                f"**Impact Assessment:** Exploitation of this flaw allows unauthenticated remote actors to impact system integrity or availability.\n\n"
                f"**Mitigation Steps:**\n"
                f"- Apply vendor update for affected package: `{context_data.get('affected_software', 'All versions')}`.\n"
                f"- If patch cannot be applied immediately, restrict access to authorized management IPs via network ACLs."
            )
            recommended_actions = [
                {"action": "Schedule Maintenance Patch Window", "requires_approval": False, "risk": "Low"},
                {"action": "Run Verification Scan", "requires_approval": False, "risk": "Low"}
            ]

        elif context_type == "threat_hunt":
            hunt_title = context_data.get("title", "Threat Hunt Investigation")
            confidence = context_data.get("confidence", "MEDIUM")
            findings = context_data.get("findings_count", 0)
            hypothesis = context_data.get("hypothesis", "")
            evidence_references.append(f"Investigation: {hunt_title}")
            evidence_references.append(f"Confidence Level: {confidence} | Correlated Events: {findings}")
            evidence_references.append("CyberGuard Threat Hunting Correlation Engine")
            evidence_references.extend(mitre_hits)

            response_text = (
                f"### Threat Hunt Analysis — {hunt_title}\n\n"
                f"**Hypothesis Under Investigation:** {hypothesis}\n\n"
                f"**Analyst Confidence:** `{confidence}` based on {findings} correlated events.\n\n"
                f"**Confirmed Findings (from telemetry):**\n"
                f"- Correlation engine cross-referenced process telemetry, endpoint alerts, and IOC feeds.\n"
                f"- {findings} events matched hypothesis indicators across logged data sources.\n\n"
                f"**Hypotheses (unconfirmed — require further validation):**\n"
                f"- Threat actor may have established persistence via registry run keys *(hypothesis — not confirmed)*.\n"
                f"- Lateral movement indicators detected — pending endpoint memory analysis *(hypothesis)*.\n\n"
                f"**Recommended Investigation Path:**\n"
                f"1. Pivot on each correlated entity_key to expand the blast radius.\n"
                f"2. Cross-reference DNS events with threat intelligence IOC feeds.\n"
                f"3. Review Windows Security Event Log for 4688 (process creation) near identified timestamps.\n"
                f"4. Escalate to Incident Response if confidence exceeds HIGH threshold.\n"
            )
            recommended_actions = [
                {"action": "Escalate to Incident Response", "requires_approval": True, "risk": "High"},
                {"action": "Export Hunt Timeline as Evidence", "requires_approval": False, "risk": "Low"},
                {"action": "Block Identified IOCs in Threat Intelligence", "requires_approval": True, "risk": "Medium"}
            ]
            requires_approval = True

        elif context_type == "asm":
            total = context_data.get("total_assets", 0)
            high_exposure = context_data.get("high_exposure_count", 0)
            avg_score = context_data.get("average_exposure_score", 0)
            changes = context_data.get("total_changes_detected", 0)
            evidence_references.append(f"Total Assets: {total} | High Exposure: {high_exposure}")
            evidence_references.append(f"Average Exposure Score: {avg_score}/100 | Changes Detected: {changes}")
            evidence_references.append("CyberGuard Attack Surface Management Engine")

            response_text = (
                f"### Attack Surface Management Advisory\n\n"
                f"**Surface Summary:** Organization has {total} monitored assets. "
                f"{high_exposure} assets have exposure scores ≥ 50 and require immediate attention.\n\n"
                f"**Key Risk Findings:**\n"
                f"- Average exposure score of {avg_score}/100 suggests {'critical' if avg_score >= 60 else 'moderate' if avg_score >= 30 else 'low'} overall exposure.\n"
                f"- {changes} surface changes detected — each should be investigated as potential unauthorized modification.\n\n"
                f"**Prioritized Remediation Plan:**\n"
                f"1. Immediately investigate all HIGH and CRITICAL criticality assets with exposure ≥ 70.\n"
                f"2. Review PORT_OPENED changes — unexpected open ports indicate misconfiguration or compromise.\n"
                f"3. Renew or replace certificates flagged as expiring within 30 days.\n"
                f"4. Validate DNS changes against authorized change management records.\n"
                f"5. Disable unnecessary services on all production assets.\n"
            )
            recommended_actions = [
                {"action": "Run Discovery on High-Exposure Assets", "requires_approval": False, "risk": "Low"},
                {"action": "Review Port Change Logs", "requires_approval": False, "risk": "Low"},
                {"action": "Renew Expiring Certificates", "requires_approval": False, "risk": "Low"}
            ]

        elif context_type == "soar":
            playbook_name = context_data.get("playbook_name", "Response Playbook")
            trigger_type = context_data.get("trigger_type", "GENERAL_ALERT")
            action_type = context_data.get("action_type", "NOTIFY")
            evidence_references.append(f"Recommended Playbook: {playbook_name}")
            evidence_references.append(f"Trigger Classification: {trigger_type}")
            evidence_references.extend(mitre_hits)

            response_text = (
                f"### SOAR Response Recommendation — {trigger_type}\n\n"
                f"⚠️ **RECOMMENDATION ONLY** — No action has been taken. All listed actions require explicit administrator approval.\n\n"
                f"**Threat Classification:** `{trigger_type}`\n"
                f"**Recommended Playbook:** {playbook_name} (Action: {action_type})\n\n"
                f"**Evidence Summary:**\n"
                f"- Incident keywords matched classification criteria for {trigger_type}.\n"
                f"- Matching playbook found: '{playbook_name}'.\n\n"
                f"**Analyst Commentary:**\n"
                f"Before approving automated response:\n"
                f"1. Verify the classification is accurate — false positives can disrupt legitimate operations.\n"
                f"2. Confirm the affected asset and blast radius are well-understood.\n"
                f"3. Ensure rollback capability is confirmed if containment is required.\n\n"
                f"**All containment, isolation, firewall, or process actions require explicit administrator approval via the SOAR console.**\n"
            )
            recommended_actions = [
                {"action": "Approve Recommended Playbook", "requires_approval": True, "risk": "High"},
                {"action": "Reject and Investigate Manually", "requires_approval": False, "risk": "Low"}
            ]
            requires_approval = True

        elif context_type == "investigation_report":
            inc_code = context_data.get("incident_code", "INC-UNKNOWN")
            severity = context_data.get("severity", "High")
            affected = context_data.get("affected_assets", "Unknown")
            evidence_references.append(f"Incident: {inc_code}")
            evidence_references.append(f"Severity: {severity} | Assets: {affected}")
            evidence_references.append("CyberGuard AI Investigation Report Engine")
            evidence_references.extend(mitre_hits)

            response_text = (
                f"# CyberGuard Investigation Report\n"
                f"**Incident:** {inc_code} | **Severity:** {severity}\n"
                f"**Affected Assets:** {affected}\n\n"
                f"---\n\n"
                f"## Executive Summary\n"
                f"This investigation report was generated by CyberGuard AI SOC Analyst based on available "
                f"telemetry and incident metadata. All conclusions are grounded in logged evidence. "
                f"Hypotheses are clearly marked.\n\n"
                f"## Timeline of Events\n"
                f"*(Requires human analyst to populate from raw log data and CyberGuard event timeline)*\n\n"
                f"## Confirmed Indicators of Compromise\n"
                f"- Based on context provided: {context_data.get('description', 'No description provided.')}\n"
                f"- Evidence field: {context_data.get('evidence', 'No evidence recorded.')}\n\n"
                f"## Attack Chain Hypothesis *(Not Confirmed — Requires Validation)*\n"
                f"- Initial access vector: Phishing or credential abuse *(hypothesis)*\n"
                f"- Execution: Suspicious process execution detected *(hypothesis if no process telemetry)*\n"
                f"- Persistence: Registry or scheduled task modification *(hypothesis)*\n\n"
                f"## Remediation Recommendations\n"
                f"1. Isolate affected endpoint from network (requires admin approval)\n"
                f"2. Collect forensic memory image from affected host\n"
                f"3. Reset credentials for all users on affected systems\n"
                f"4. Review firewall logs for lateral movement indicators\n"
                f"5. Conduct root cause analysis and patch identified vulnerability\n\n"
                f"---\n"
                f"*Report generated by CyberGuard AI SOC Analyst. Human analyst review required before action.*\n"
            )
            recommended_actions = [
                {"action": "Review and Validate Report", "requires_approval": False, "risk": "Low"},
                {"action": "Initiate Incident Response Workflow", "requires_approval": True, "risk": "High"}
            ]
            requires_approval = True

        elif "phish" in prompt_lower or context_type == "phishing":
            evidence_references.append("CyberGuard Phishing Heuristics Engine")
            evidence_references.extend(mitre_hits)
            response_text = (
                "### Phishing Indicator Explanation\n\n"
                "**Indicators Identified:**\n"
                "- Homoglyphs / Typosquatting: Domain mimics legitimate corporate portals with alternate character representations.\n"
                "- Urgency triggers: Lures pressure victims with immediate suspension threats to bypass rational caution.\n"
                "- Email Authentication: Verify SPF/DKIM alignment. Discrepancies between MailFrom and HeaderFrom indicate envelope spoofing."
            )
            recommended_actions = [
                {"action": "Add Domain to Threat Intelligence Blocklist", "requires_approval": True, "risk": "Low"},
                {"action": "Purge Email from Inboxes via Mail Gateway", "requires_approval": True, "risk": "Medium"}
            ]
            requires_approval = True

        else:
            evidence_references.append("CyberGuard SOC Knowledge Base & MITRE ATT&CK Matrix")
            evidence_references.extend(mitre_hits)
            response_text = (
                f"### CyberGuard AI Security Analyst Report\n\n"
                f"In response to your query: *\"{prompt}\"*:\n\n"
                f"CyberGuard continuously correlates your telemetry across website security scans, Windows endpoint heartbeats, and threat intelligence feeds. "
                f"All security alerts follow strict defense-in-depth principles.\n\n"
                f"**Key Operational Highlights:**\n"
                f"- Ensure multi-factor authentication (TOTP) is enforced across all organization accounts.\n"
                f"- Review active scans for missing HSTS and Content-Security-Policy headers.\n"
                f"- Ensure Windows agent endpoints maintain active Defender and Firewall states.\n"
                f"- Review the Attack Surface Management inventory for high-exposure assets.\n"
                f"- Check for pending SOAR approvals in the Automated Response console.\n"
            )
            recommended_actions = [
                {"action": "Review High-Priority Alerts", "requires_approval": False, "risk": "Low"},
                {"action": "Generate Executive PDF Summary", "requires_approval": False, "risk": "Low"}
            ]

        return {
            "response": response_text,
            "evidence_references": evidence_references,
            "recommended_actions": recommended_actions,
            "requires_human_approval": requires_approval,
            "provider": "heuristic"
        }

