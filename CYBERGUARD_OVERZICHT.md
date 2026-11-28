# CyberGuard – Compleet Systeemonderzoek & Documentatie

> **CyberGuard** is een modern, alles-in-één **Autonomous Cyber Security & SOC Platform** (Security Operations Center). Het combineert geavanceerde **Windows Endpoint Detection & Response (EDR)**, **Network Intrusion Detection (NIDS)**, **Attack Surface Management (ASM)**, **Threat Intelligence**, **SOAR Playbooks** en **AI-gestuurde security triage** in één geïntegreerde interface.

---

## Inhoudsopgave

1. [Wat is CyberGuard?](#1-wat-is-cyberguard)
2. [Systeemarchitectuur](#2-systeemarchitectuur)
3. [Windows Endpoint Detection & Response (EDR)](#3-windows-endpoint-detection--response-edr)
   - [Real-time Procesbewaking & Gedragsanalyse](#real-time-procesbewaking--gedragsanalyse)
   - [Autonomous Ransomware Shield](#autonomous-ransomware-shield)
   - [Live Interactive Forensic Terminal](#live-interactive-forensic-terminal)
   - [YARA Scanning Engine](#yara-scanning-engine)
   - [MITRE ATT&CK Matrix & Heatmap](#mitre-attck-matrix--heatmap)
   - [Sysmon & Windows Event Log Collector](#sysmon--windows-event-log-collector)
   - [Memory Forensics & Process Injection](#memory-forensics--process-injection)
   - [Windows Defender Cloud Orchestrator](#windows-defender-cloud-orchestrator)
   - [Automated Response Playbooks](#automated-response-playbooks)
   - [Software Vulnerability & Patch Auditor](#software-vulnerability--patch-auditor)
   - [Quarantine Vault & File Integrity (FIM)](#quarantine-vault--file-integrity-fim)
   - [USB Device Security & Policy](#usb-device-security--policy)
4. [Overige SOC & Security Modules](#4-overige-soc--security-modules)
   - [Network Intrusion Detection (NIDS) & Defense](#network-intrusion-detection-nids--defense)
   - [Attack Surface Management (ASM) & Scanners](#attack-surface-management-asm--scanners)
   - [Threat Intelligence & IOC Enrichment](#threat-intelligence--ioc-enrichment)
   - [Malware Lab & Phishing Detector](#malware-lab--phishing-detector)
   - [AI Security Assistant (SOC Copilot)](#ai-security-assistant-soc-copilot)
   - [Unified Incident Management & Correlatie](#unified-incident-management--correlatie)
5. [Beveiliging, Authenticatie & Developer API](#5-beveiliging-authenticatie--developer-api)
6. [Live Productie-omgeving & Toegang](#6-live-productie-omgeving--toegang)

---

## 1. Wat is CyberGuard?

CyberGuard is ontworpen voor security analisten, IT-beheerders en SOC-teams om volledige zichtbaarheid en autonome bescherming te bieden over endpoints, netwerken en cloudomgevingen. 

In tegenstelling tot traditionele antivirussoftware die alleen kijkt naar bekende bestandsdefinities, gebruikt CyberGuard **gedragsmatige detectie**, **heuristieken**, **real-time netwerkcorrelatie** en **autonome tegenmaatregelen** (zoals automatische netwerkisolatie, procesbeëindiging en bestandsquarantaine).

---

## 2. Systeemarchitectuur

CyberGuard is opgebouwd uit drie samenwerkende lagen:

```mermaid
graph TD
    subgraph Workstations & Servers
        A[Windows Agent Service] -->|Heartbeat / Telemetrie| B(FastAPI Backend)
        B -->|Signed HMAC-SHA256 Commands| A
    end

    subgraph CyberGuard Cloud Core
        B --> C[(PostgreSQL Database)]
        B --> D[Autonomous EDR Engine]
        B --> E[SOAR Playbook Engine]
        B --> F[Threat Intel & CVE Feeds]
        B --> G[WebSocket Real-Time Alerts]
    end

    subgraph SOC Dashboard
        H[React / Vite Frontend] <-->|REST API + WebSockets| B
    end
```

- **Frontend (Web Dashboard)**: Gebouwd met React 18, TypeScript, TailwindCSS, Vite en Lucide Icons. Gehost op **Vercel**.
- **Backend (SOC Core Engine)**: Gebouwd met FastAPI (Python 3.12), SQLAlchemy 2.0 (asyncpg / aiosqlite), Pydantic v2 en Argon2 password hashing. Gehost op **Render**.
- **Windows Companion Agent**: Een lichte, geharde Windows service / daemon in Python (`windows-agent/agent.py`) die rechtstreeks met Windows API's, WMI, Event Logs en het Windows Registry communiceert zonder zware dependencies.

---

## 3. Windows Endpoint Detection & Response (EDR)

De EDR-module vormt het hart van de endpointbeveiliging en omvat 19 specifieke beschermings- en forensische lagen:

### Real-time Procesbewaking & Gedragsanalyse
- Bewaakt continu alle actieve processen op het endpoint.
- Houdt ouder-kind relaties (PPID $\rightarrow$ PID) en commandline-argumenten bij.
- Berekent direct SHA-256 hashes van draaiende binaries en verifieert digitale handtekeningen (Authenticode).
- Detecteert verdachte processen (bijvoorbeeld processen gestart vanuit `\Temp` of `\AppData`, obfuscated PowerShell, of processen die masquerading toepassen).

### Autonomous Ransomware Shield
- **Gedragsdetectie**: Monitort massale bestandswijzigingen, snelle bestandsherschrijvingen en verdachte extensiewijzigingen.
- **Canary & Honeypot Files**: Plaatst onzichtbare valstrikbestanden in kritieke mappen. Zodra ransomware deze bestanden tracht te versleutelen, grijpt de agent direct in.
- **Shadow Copy & Recovery Protection**: Blokkeert en detecteert pogingen om Volume Shadow Copies te wissen (`vssadmin delete shadows`, `bcdedit`).
- **Autonome Host-Isolatie**: Bij een ransomware-uitbraak isoleert de agent het apparaat binnen milliseconden via Windows Firewall om laterale verspreiding te stoppen, terwijl de veilige communicatie naar het SOC intact blijft.

### Live Interactive Forensic Terminal
- Biedt SOC-analisten een veilige, op afstand bedienbare PowerShell-terminal rechtstreeks via de browser.
- Alle verzonden commando's worden cryptografisch gesigneerd met HMAC-SHA256 om replay-aanvallen te voorkomen.
- **Command Blocklist**: Destructieve commando's (`format C:`, `del /s`, `shutdown`, `reg delete HKLM`) worden automatisch geblokkeerd en gelogd.
- Volledige audittrail per commando (gebruiker, tijdstempel, status, uitvoer).

### YARA Scanning Engine
- Mogelijkheid om op aanvraag of gepland bestanden en mappen te scannen op geavanceerde malware signatures.
- Bevat ingebouwde regels voor onder andere:
  - **LockBit Ransomware**
  - **Cobalt Strike Beacons**
  - **Mimikatz Credential Dumper**
  - **Webshells (PHP/ASPX)**
  - **Obfuscated PowerShell scripts**
- Ondersteunt het invoeren van eigen (custom) YARA-regels via de webinterface.

### MITRE ATT&CK Matrix & Heatmap
- Automatische koppeling van alle EDR-detecties aan het wereldwijde **MITRE ATT&CK Framework**.
- Real-time heatmap over 12 tactieken (van *Initial Access* tot *Impact*).
- Zichtbaarheid van toptechnieken die binnen de organisatie worden waargenomen.

### Sysmon & Windows Event Log Collector
- Diepe inspectie van Windows Security en Microsoft-Windows-Sysmon operationele logs.
- Registreert en categoriseert:
  - Event ID 1: Procescreatie & commandline parameters
  - Event ID 3: Netwerkverbindingen
  - Event ID 7: Image / DLL loads
  - Event ID 11: Bestandcreatie
  - Event ID 4625: Mislukte inlogpogingen (brute force)
  - Event ID 4672: Toewijzing van beheerdersrechten
  - Event ID 7045: Installatie van nieuwe Windows services (persistentie)

### Memory Forensics & Process Injection
- Inspecteert het virtuele geheugen van actieve processen via geheugenkaarten.
- Identificeert verdachte **RWX** (Read-Write-Execute) geheugengebieden die niet gekoppeld zijn aan een bestand op schijf.
- Detecteert technieken zoals *Process Hollowing*, *DLL Injection* en *Reflective PE Loading*.

### Windows Defender Cloud Orchestrator
- Centrale controle over Microsoft Defender op alle aangesloten endpoints.
- Op afstand uitvoeren van:
  - Snelle scan (*Quick Scan*)
  - Volledige scan (*Full Scan*)
  - Antivirus- en spyware-definities bijwerken (*Update Definitions*)
  - Real-time Defender gezondheids- en tamper protection status opvragen

### Automated Response Playbooks
- No-code builder voor autonome responsregels: **Als [Trigger] En [Conditie] $\rightarrow$ Voer Uit [Actie]**.
- Ondersteunde triggers: `RANSOMWARE_BURST`, `UNVERIFIED_TEMP_EXEC`, `MALICIOUS_IP_OUTBOUND`, `UNAUTHORIZED_USB`, `FIM_TAMPERING`, `PROCESS_INJECTION`.
- Ondersteunde acties: `ISOLATE_HOST`, `TERMINATE_PROCESS`, `QUARANTINE_FILE`, `BLOCK_IP`, `NOTIFY_SOC`.

### Software Vulnerability & Patch Auditor
- Haalt via het Windows Register (`HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall`) de complete inventarisatie van geïnstalleerde applicaties op.
- Koppelt softwareversies aan bekende **CVE-kwetsbaarheden** en berekent een risicoscore per applicatie.

### Quarantine Vault & File Integrity (FIM)
- **Quarantine Vault**: Verdachte bestanden worden direct geneutraliseerd met behulp van XOR-obfuscation (`.cgq` formaat). Bestanden kunnen vanuit de webinterface veilig hersteld of definitief geshredderd worden.
- **File Integrity Monitoring (FIM)**: Bewaakt kritieke systeembestanden (zoals `hosts`, `kernel32.dll` en drivers). Wijzigingen in SHA-256 hashes triggeren onmiddellijk een alarm.

### USB Device Security & Policy
- Real-time detectie van aangesloten USB-massaopslagapparaten (Device ID, fabrikant, serienummer).
- Instelbare policies: `ALLOW_ALL`, `BLOCK_STORAGE`, of `READ_ONLY`.

---

## 4. Overige SOC & Security Modules

Buiten endpointbeveiliging biedt CyberGuard een compleet scala aan enterprise security tools:

### Network Intrusion Detection (NIDS) & Defense
- Analyseert netwerkverkeer op anomalieën: port scans, C2-beaconing, DNS-tunneling en verbindingen met verdachte poorten.
- Mogelijkheid om kwaadaardige IP-adressen met één klik (of autonoom) op de Windows Firewall van endpoints te blokkeren.

### Attack Surface Management (ASM) & Scanners
- Beheer en scan publiek toegankelijke assets (websites, IP-adressen, domeinen).
- Controleert open poorten, SSL/TLS-certificaatgeldigheid, DNS-configuraties en webkwetsbaarheden.

### Threat Intelligence & IOC Enrichment
- Direct opzoeken van reputatiescores voor IP-adressen, domeinen en SHA-256 hashes.
- Integratie met dreigingsfeeds en automatische correlatie met telemetrie van endpoints.

### Malware Lab & Phishing Detector
- **Malware Lab**: Upload en analyseer verdachte bestanden op entropy, PE headers, imports en verdachte strings.
- **Phishing Detector**: Analyseert e-mails, headers en verdachte URLs met behulp van heuristische algoritmes en risicoscores.

### AI Security Assistant (SOC Copilot)
- Een intelligente AI-assistent geïntegreerd in het dashboard.
- Helpt analisten met het samenvatten van incidenten, het analyseren van verdachte PowerShell-commando's en het voorstellen van mitigerende stappen.

### Unified Incident Management & Correlatie
- Knoopt signalen van verschillende modules (EDR, NIDS, Threat Intel) automatisch aan elkaar tot één **Correlated Incident**.
- Berekent betrouwbaarheidsscores en biedt een tijdlijn van de aanvalsroute (*Attack Path*).

---

## 5. Beveiliging, Authenticatie & Developer API

CyberGuard is gebouwd volgens strikte **Zero Trust** en beveiligingsstandaarden:

- **Authenticatie**: JWT Access Tokens met configurable vervaltijd, gecombineerd met sterke Argon2 password hashing.
- **Multi-Factor Authenticatie (MFA/TOTP)**: Ondersteuning voor Google Authenticator / Microsoft Authenticator met QR-code setup.
- **HMAC-SHA256 Command Signing**: Elk commando vanuit het backend naar een Windows endpoint is cryptografisch ondertekend met nonce-verificatie tegen replay-aanvallen.
- **Enrollment Tokens**: Nieuwe endpoints kunnen veilig worden uitgerold met tijdelijke, eenmalige tokens via een 1-regelig PowerShell commando:
  ```powershell
  irm https://raw.githubusercontent.com/lucashuismans008-rgb/test/main/windows-agent/install-agent.ps1 | iex
  ```
- **Outbound Webhooks**: Real-time pushmeldingen naar externe systemen (bijv. Slack, Teams, SIEM) met HMAC handtekeningen.
- **Developer API**: Beveiligde REST API keys met configureerbare scopes (`read:devices`, `read:incidents`, etc.) en ingebouwde rate limiting.

---

## 6. Live Productie-omgeving & Toegang

| Onderdeel | URL / Locatie | Status |
|---|---|---|
| **Frontend Web Dashboard** | [https://cyberguardd-iota.vercel.app](https://cyberguardd-iota.vercel.app) | 🟢 Actief (Vercel) |
| **Backend REST API & Docs** | [https://cyberguard-api-tlur.onrender.com/docs](https://cyberguard-api-tlur.onrender.com/docs) | 🟢 Actief (Render) |
| **API Health Check** | [https://cyberguard-api-tlur.onrender.com/health](https://cyberguard-api-tlur.onrender.com/health) | 🟢 200 OK |
| **GitHub Repository** | [https://github.com/lucashuismans008-rgb/test](https://github.com/lucashuismans008-rgb/test) | 🟢 Gesynchroniseerd |
| **Windows Agent Broncode** | `windows-agent/agent.py` | 🟢 Versie 2.0.0 |
| **Test Suite** | `tests/test_edr_platform.py`, `tests/test_edr_advanced.py` | 🟢 19/19 Passed |

---

*Document gegenereerd op: 28 november 2026 – CyberGuard Enterprise SOC*
