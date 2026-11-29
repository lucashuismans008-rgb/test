const BASE_URL = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/+$/, "");
const API_BASE = `${BASE_URL}/api/v1`;

export const getBaseUrl = () => BASE_URL;
export const getApiBase = () => API_BASE;

function getHeaders(): HeadersInit {
  const token = localStorage.getItem("cyberguard_token");
  return {
    "Content-Type": "application/json",
    ...(token ? { Authorization: `Bearer ${token}` } : {})
  };
}

export const api = {
  // Generic HTTP methods
  async get(endpoint: string) {
    const res = await fetch(`${API_BASE}${endpoint}`, { headers: getHeaders() });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw { response: { data: err } };
    }
    const data = await res.json();
    return { data };
  },

  async post(endpoint: string, body?: any) {
    const res = await fetch(`${API_BASE}${endpoint}`, {
      method: "POST",
      headers: getHeaders(),
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw { response: { data: err } };
    }
    const data = await res.json();
    return { data };
  },

  // Auth
  async login(email: string, password: string, totp_code?: string) {
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password, totp_code })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Authentication failed");
    }
    return res.json();
  },

  async register(email: string, password: string, full_name: string, organization_name: string) {
    const res = await fetch(`${API_BASE}/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password, full_name, organization_name })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Registration failed");
    }
    return res.json();
  },

  async getMe() {
    const res = await fetch(`${API_BASE}/auth/me`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Session expired");
    return res.json();
  },

  // Dashboard
  async getDashboardStats() {
    const res = await fetch(`${API_BASE}/dashboard/stats`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to load dashboard statistics");
    return res.json();
  },

  // Scanners
  async runWebsiteScan(target: string, authorization_confirmed: boolean = true) {
    const res = await fetch(`${API_BASE}/scanners/website/scan`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ target, authorization_confirmed })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Scan execution failed");
    }
    return res.json();
  },

  async getScanHistory() {
    const res = await fetch(`${API_BASE}/scanners/website/history`, { headers: getHeaders() });
    return res.json();
  },

  async lookupIP(ip: string) {
    const res = await fetch(`${API_BASE}/scanners/ip/lookup?ip=${encodeURIComponent(ip)}`, { headers: getHeaders() });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "IP lookup failed");
    }
    return res.json();
  },

  async lookupDomain(domain: string) {
    const res = await fetch(`${API_BASE}/scanners/domain/lookup?domain=${encodeURIComponent(domain)}`, { headers: getHeaders() });
    return res.json();
  },

  async checkSSL(domain: string) {
    const res = await fetch(`${API_BASE}/scanners/ssl/check?domain=${encodeURIComponent(domain)}`, { headers: getHeaders() });
    return res.json();
  },

  async listAssets() {
    const res = await fetch(`${API_BASE}/scanners/assets`, { headers: getHeaders() });
    return res.json();
  },

  async createAsset(name: string, type: string, target: string) {
    const res = await fetch(`${API_BASE}/scanners/assets`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ name, type, target, scope_confirmed: true })
    });
    return res.json();
  },

  // Vulnerabilities
  async listVulnerabilities() {
    const res = await fetch(`${API_BASE}/vulnerabilities/`, { headers: getHeaders() });
    return res.json();
  },

  async updateVulnerabilityStatus(id: number, status: string, remediation?: string) {
    const res = await fetch(`${API_BASE}/vulnerabilities/${id}`, {
      method: "PATCH",
      headers: getHeaders(),
      body: JSON.stringify({ status, remediation })
    });
    return res.json();
  },

  // Threat Intelligence
  async listThreatIndicators(query?: string, type?: string) {
    let url = `${API_BASE}/threat-intel/`;
    const params = new URLSearchParams();
    if (query) params.append("query", query);
    if (type) params.append("indicator_type", type);
    if (params.toString()) url += `?${params.toString()}`;
    const res = await fetch(url, { headers: getHeaders() });
    return res.json();
  },

  async addThreatIndicator(data: any) {
    const res = await fetch(`${API_BASE}/threat-intel/`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify(data)
    });
    return res.json();
  },

  async getStixBundle() {
    const res = await fetch(`${API_BASE}/threat-intel/stix-export`, { headers: getHeaders() });
    return res.json();
  },

  // Malware
  async uploadMalwareSample(file: File) {
    const token = localStorage.getItem("cyberguard_token");
    const formData = new FormData();
    formData.append("file", file);
    const res = await fetch(`${API_BASE}/malware/analyze`, {
      method: "POST",
      headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: formData
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Analysis failed");
    }
    return res.json();
  },

  async listMalwareSamples() {
    const res = await fetch(`${API_BASE}/malware/samples`, { headers: getHeaders() });
    return res.json();
  },

  // Phishing
  async analyzePhishing(content: string, target_type: string = "url") {
    const res = await fetch(`${API_BASE}/phishing/analyze`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ content, target_type })
    });
    return res.json();
  },

  // Endpoints
  async listEndpoints() {
    const res = await fetch(`${API_BASE}/endpoints/`, { headers: getHeaders() });
    return res.json();
  },

  async getEndpointProcesses(endpointId: number) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/processes`, { headers: getHeaders() });
    return res.json();
  },

  // Logs
  async analyzeLogs(logs: string, format: string = "auto") {
    const res = await fetch(`${API_BASE}/logs/analyze`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ logs, format })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Log analysis failed");
    }
    return res.json();
  },

  async getLogEvents(severity?: string) {
    let url = `${API_BASE}/logs/events`;
    if (severity) url += `?severity=${severity}`;
    const res = await fetch(url, { headers: getHeaders() });
    return res.json();
  },

  // Incidents
  async listIncidents() {
    const res = await fetch(`${API_BASE}/incidents/`, { headers: getHeaders() });
    return res.json();
  },

  async getIncident(id: number) {
    const res = await fetch(`${API_BASE}/incidents/${id}`, { headers: getHeaders() });
    return res.json();
  },

  async createIncident(data: any) {
    const res = await fetch(`${API_BASE}/incidents/`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify(data)
    });
    return res.json();
  },

  async updateIncident(id: number, data: any) {
    const res = await fetch(`${API_BASE}/incidents/${id}`, {
      method: "PATCH",
      headers: getHeaders(),
      body: JSON.stringify(data)
    });
    return res.json();
  },

  // AI Security Assistant
  async queryAIAssistant(prompt: string, context_type?: string, context_id?: number) {
    const res = await fetch(`${API_BASE}/ai-assistant/query`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ prompt, context_type, context_id })
    });
    return res.json();
  },

  // Reports
  async generateReport(report_type: string) {
    const res = await fetch(`${API_BASE}/reports/generate?report_type=${encodeURIComponent(report_type)}`, {
      method: "POST",
      headers: getHeaders()
    });
    return res.json();
  },

  async listReports() {
    const res = await fetch(`${API_BASE}/reports/`, { headers: getHeaders() });
    return res.json();
  },

  // Admin
  async listUsers() {
    const res = await fetch(`${API_BASE}/admin/users`, { headers: getHeaders() });
    return res.json();
  },

  async listAuditLogs() {
    const res = await fetch(`${API_BASE}/admin/audit-logs`, { headers: getHeaders() });
    return res.json();
  },

  async getSystemHealth() {
    const res = await fetch(`${API_BASE}/admin/system-health`, { headers: getHeaders() });
    return res.json();
  },

  // Network Monitoring
  async listNetworkSubnets() {
    const res = await fetch(`${API_BASE}/network/subnets`, { headers: getHeaders() });
    return res.json();
  },

  async createNetworkSubnet(data: { name: string; subnet: string; scope_confirmed: boolean }) {
    const res = await fetch(`${API_BASE}/network/subnets`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify(data)
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to register network subnet");
    }
    return res.json();
  },

  async getNetworkEvents() {
    const res = await fetch(`${API_BASE}/network/events`, { headers: getHeaders() });
    return res.json();
  },

  async scanNetworkSubnet(subnet: string) {
    const res = await fetch(`${API_BASE}/network/scan`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ subnet })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Network discovery failed");
    }
    return res.json();
  },

  // Integrations
  async listIntegrations() {
    const res = await fetch(`${API_BASE}/integrations/`, { headers: getHeaders() });
    return res.json();
  },

  async configureIntegration(id: string, payload: { api_key?: string; webhook_url?: string }) {
    const res = await fetch(`${API_BASE}/integrations/${id}/configure`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify(payload)
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to configure integration");
    }
    return res.json();
  },

  async testIntegration(id: string) {
    const res = await fetch(`${API_BASE}/integrations/${id}/test`, {
      method: "POST",
      headers: getHeaders()
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Integration test failed");
    }
    return res.json();
  },

  // Notifications
  async listNotifications() {
    const res = await fetch(`${API_BASE}/notifications/`, { headers: getHeaders() });
    return res.json();
  },

  async markNotificationRead(id: number) {
    const res = await fetch(`${API_BASE}/notifications/${id}/read`, {
      method: "PATCH",
      headers: getHeaders()
    });
    return res.json();
  },

  async markAllNotificationsRead() {
    const res = await fetch(`${API_BASE}/notifications/mark-all-read`, {
      method: "POST",
      headers: getHeaders()
    });
    return res.json();
  },

  // Settings
  async getSettings() {
    const res = await fetch(`${API_BASE}/settings/`, { headers: getHeaders() });
    return res.json();
  },

  async updateSettings(payload: { strict_ssrf?: boolean; enforce_mfa?: boolean; alert_email?: string; regenerate_token?: boolean }) {
    const res = await fetch(`${API_BASE}/settings/`, {
      method: "PATCH",
      headers: getHeaders(),
      body: JSON.stringify(payload)
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to update settings");
    }
    return res.json();
  },

  async setupTotp() {
    const res = await fetch(`${API_BASE}/auth/totp/setup`, {
      method: "POST",
      headers: getHeaders()
    });
    return res.json();
  },

  async verifyTotp(code: string) {
    const res = await fetch(`${API_BASE}/auth/totp/verify`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ code })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Invalid TOTP verification code");
    }
    return res.json();
  },

  // ── Phase 3: Threat Hunting ──
  async listThreatHunts() {
    const res = await fetch(`${API_BASE}/threat-hunting/hunts`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to load threat hunts");
    return res.json();
  },

  async createThreatHunt(data: { title: string; hypothesis: string; target_entity?: string }) {
    const res = await fetch(`${API_BASE}/threat-hunting/hunts`, {
      method: "POST", headers: getHeaders(), body: JSON.stringify(data)
    });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Failed to create threat hunt"); }
    return res.json();
  },

  async getThreatHunt(id: number) {
    const res = await fetch(`${API_BASE}/threat-hunting/hunts/${id}`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to load hunt details");
    return res.json();
  },

  async updateThreatHunt(id: number, data: { status?: string; summary?: string }) {
    const res = await fetch(`${API_BASE}/threat-hunting/hunts/${id}`, {
      method: "PATCH", headers: getHeaders(), body: JSON.stringify(data)
    });
    if (!res.ok) throw new Error("Failed to update hunt");
    return res.json();
  },

  async runLiveCorrelation(data: { target_entity?: string; hypothesis?: string }) {
    const res = await fetch(`${API_BASE}/threat-hunting/correlate`, {
      method: "POST", headers: getHeaders(), body: JSON.stringify(data)
    });
    if (!res.ok) throw new Error("Correlation sweep failed");
    return res.json();
  },

  // ── Phase 3: Attack Surface Management ──
  async getAsmInventory() {
    const res = await fetch(`${API_BASE}/asm/inventory`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to load ASM inventory");
    return res.json();
  },

  async registerAsmAsset(data: { name: string; target: string; type: string; criticality: string; scope_confirmed: boolean }) {
    const res = await fetch(`${API_BASE}/asm/assets`, {
      method: "POST", headers: getHeaders(), body: JSON.stringify(data)
    });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Failed to register asset"); }
    return res.json();
  },

  async runAssetDiscovery(id: number) {
    const res = await fetch(`${API_BASE}/asm/discover/${id}`, {
      method: "POST", headers: getHeaders()
    });
    if (!res.ok) throw new Error("Asset discovery failed");
    return res.json();
  },

  async getAsmChanges() {
    const res = await fetch(`${API_BASE}/asm/changes`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to load change logs");
    return res.json();
  },

  async getExposureSummary() {
    const res = await fetch(`${API_BASE}/asm/exposure-summary`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to load exposure summary");
    return res.json();
  },

  // ── Phase 3: SOAR ──
  async listPlaybooks() {
    const res = await fetch(`${API_BASE}/soar/playbooks`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to load playbooks");
    return res.json();
  },

  async createPlaybook(data: Record<string, unknown>) {
    const res = await fetch(`${API_BASE}/soar/playbooks`, {
      method: "POST", headers: getHeaders(), body: JSON.stringify(data)
    });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Failed to create playbook"); }
    return res.json();
  },

  async listExecutions() {
    const res = await fetch(`${API_BASE}/soar/executions`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to load executions");
    return res.json();
  },

  async recommendResponse(data: { incident_id?: number; description?: string }) {
    const res = await fetch(`${API_BASE}/soar/recommend`, {
      method: "POST", headers: getHeaders(), body: JSON.stringify(data)
    });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "SOAR recommendation failed"); }
    return res.json();
  },

  async approveExecution(id: number) {
    const res = await fetch(`${API_BASE}/soar/executions/${id}/approve`, {
      method: "POST", headers: getHeaders()
    });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Approval failed"); }
    return res.json();
  },

  async rejectExecution(id: number, reason?: string) {
    const res = await fetch(`${API_BASE}/soar/executions/${id}/reject`, {
      method: "POST", headers: getHeaders(), body: JSON.stringify({ reason })
    });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Rejection failed"); }
    return res.json();
  },

  async rollbackExecution(id: number) {
    const res = await fetch(`${API_BASE}/soar/executions/${id}/rollback`, {
      method: "POST", headers: getHeaders()
    });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Rollback failed"); }
    return res.json();
  },

  // ── Phase 3: Scheduler ──
  async listScheduledJobs() {
    const res = await fetch(`${API_BASE}/scheduler/jobs`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to load scheduled jobs");
    return res.json();
  },

  async runJobNow(jobName: string) {
    const res = await fetch(`${API_BASE}/scheduler/jobs/${jobName}/run-now`, {
      method: "POST", headers: getHeaders()
    });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Job execution failed"); }
    return res.json();
  },

  // ── Phase 3: EDR 2.0 ──
  async getEndpointAlerts(id: number) {
    const res = await fetch(`${API_BASE}/endpoints/${id}/alerts`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to load endpoint alerts");
    return res.json();
  },

  async getEndpointStartup(id: number) {
    const res = await fetch(`${API_BASE}/endpoints/${id}/startup`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to load startup entries");
    return res.json();
  },

  async getEndpointFim(id: number) {
    const res = await fetch(`${API_BASE}/endpoints/${id}/fim`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to load FIM records");
    return res.json();
  },

  async isolateEndpoint(id: number, isolate: boolean) {
    const res = await fetch(`${API_BASE}/endpoints/${id}/isolate`, {
      method: "POST", headers: getHeaders(), body: JSON.stringify({ isolate })
    });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Isolation action failed"); }
    return res.json();
  },

  // ── Phase 3: AI Investigation Report ──
  async generateInvestigationReport(incidentId: number) {
    const res = await fetch(`${API_BASE}/ai-assistant/investigation-report/${incidentId}`, {
      method: "POST", headers: getHeaders()
    });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Report generation failed"); }
    return res.json();
  },

  // ── Phase 4: Production Infrastructure, Monitoring & Backups ──
  async getServerMonitoring() {
    const res = await fetch(`${API_BASE}/admin/server-monitoring`, { headers: getHeaders() });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Failed to fetch infrastructure metrics"); }
    return res.json();
  },

  async listBackups() {
    const res = await fetch(`${API_BASE}/backups/`, { headers: getHeaders() });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Failed to list backups"); }
    return res.json();
  },

  async createBackup() {
    const res = await fetch(`${API_BASE}/backups/create`, { method: "POST", headers: getHeaders() });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Failed to create backup"); }
    return res.json();
  },

  async verifyBackup(backupId: number) {
    const res = await fetch(`${API_BASE}/backups/${backupId}/verify`, { method: "POST", headers: getHeaders() });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Integrity verification failed"); }
    return res.json();
  },

  async restoreBackup(backupId: number) {
    const res = await fetch(`${API_BASE}/backups/${backupId}/restore`, { method: "POST", headers: getHeaders() });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Restoration failed"); }
    return res.json();
  },

  async getSetupStatus() {
    const res = await fetch(`${API_BASE}/setup/status`);
    return res.json();
  },

  async submitSetup(payload: any) {
    const res = await fetch(`${API_BASE}/setup/configure`, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload)
    });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Setup failed"); }
    return res.json();
  },

  async changePassword(currentPassword: string, newPassword: string) {
    const res = await fetch(`${API_BASE}/auth/change-password`, {
      method: "POST", headers: getHeaders(), body: JSON.stringify({ current_password: currentPassword, new_password: newPassword })
    });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Password change failed"); }
    return res.json();
  },

  // ── Phase 5: Real-Time EDR, Ransomware & USB Monitoring ──
  async getEndpointOverviewStats() {
    const res = await fetch(`${API_BASE}/endpoints/overview-stats`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch endpoint overview statistics");
    return res.json();
  },

  async getEndpointTimeline(id: number) {
    const res = await fetch(`${API_BASE}/endpoints/${id}/timeline`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch endpoint forensic timeline");
    return res.json();
  },

  async getUsbPolicy() {
    const res = await fetch(`${API_BASE}/endpoints/usb-policies`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch USB policy");
    return res.json();
  },

  async updateUsbPolicy(payload: any) {
    const res = await fetch(`${API_BASE}/endpoints/usb-policies`, {
      method: "PUT", headers: getHeaders(), body: JSON.stringify(payload)
    });
    if (!res.ok) { const err = await res.json().catch(() => ({})); throw new Error(err.detail || "Failed to update USB policy"); }
    return res.json();
  },

  async getEndpointUsbEvents(id: number) {
    const res = await fetch(`${API_BASE}/endpoints/${id}/usb-events`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch USB activity events");
    return res.json();
  },

  // ── Phase 6/Production: Dynamic Endpoint Enrollment ──
  async generateEnrollmentToken(name?: string) {
    const res = await fetch(`${API_BASE}/endpoints/enrollment/generate`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ name: name || "Windows Workstation" })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to generate enrollment token");
    }
    return res.json();
  },

  async revokeEndpoint(id: number) {
    const res = await fetch(`${API_BASE}/endpoints/${id}/revoke`, {
      method: "POST",
      headers: getHeaders()
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to revoke endpoint");
    }
    return res.json();
  },

  // ── Phase 8: Advanced Windows EDR & Autonomous Defense ──
  async getEdrDetections(id: number) {
    const res = await fetch(`${API_BASE}/endpoints/${id}/edr-detections`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch EDR detections");
    return res.json();
  },

  async resolveEdrDetection(endpointId: number, detectionId: number, resolutionStatus: string = "RESOLVED", notes: string = "Resolved in SOC") {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/edr-detections/${detectionId}/resolve`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ resolution_status: resolutionStatus, notes })
    });
    if (!res.ok) throw new Error("Failed to resolve detection");
    return res.json();
  },

  async getNetworkConnections(id: number) {
    const res = await fetch(`${API_BASE}/endpoints/${id}/network-connections`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch network connections");
    return res.json();
  },

  async blockIp(endpointId: number, remoteIp: string, reason: string = "Analyst block action") {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/network/block-ip`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ remote_ip: remoteIp, reason })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to block IP");
    }
    return res.json();
  },

  async unblockIp(endpointId: number, remoteIp: string) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/network/unblock-ip`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ remote_ip: remoteIp })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to unblock IP");
    }
    return res.json();
  },

  async getQuarantinedFiles(id: number) {
    const res = await fetch(`${API_BASE}/endpoints/${id}/quarantine`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch quarantined files");
    return res.json();
  },

  async restoreQuarantinedFile(endpointId: number, quarantineId: number) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/quarantine/${quarantineId}/restore`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ reason: "SOC Analyst approved restore" })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to restore file");
    }
    return res.json();
  },

  async deleteQuarantinedFile(endpointId: number, quarantineId: number) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/quarantine/${quarantineId}/delete`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ reason: "SOC Analyst permanent deletion" })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to shred quarantined file");
    }
    return res.json();
  },

  async quarantineArbitraryFile(endpointId: number, filePath: string, reason: string = "SOC Manual Quarantine") {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/quarantine/isolate-file`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ file_path: filePath, reason })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to quarantine file");
    }
    return res.json();
  },

  async getFimBaselines(id: number) {
    const res = await fetch(`${API_BASE}/endpoints/${id}/fim-baselines`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch FIM baselines");
    return res.json();
  },

  async approveFimBaseline(endpointId: number, baselineId: number) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/fim-baselines/approve`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ baseline_id: baselineId })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to approve FIM baseline");
    }
    return res.json();
  },

  async getEndpointProtectionStatus(id: number) {
    const res = await fetch(`${API_BASE}/endpoints/${id}/protection-status`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch protection status");
    return res.json();
  },

  async getEdrSecurityPolicies(endpointId?: number) {
    const q = endpointId ? `?endpoint_id=${endpointId}` : "";
    const res = await fetch(`${API_BASE}/endpoints/security-policies${q}`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch EDR security policies");
    return res.json();
  },

  async updateEdrSecurityPolicies(payload: any, endpointId?: number) {
    const q = endpointId ? `?endpoint_id=${endpointId}` : "";
    const res = await fetch(`${API_BASE}/endpoints/security-policies${q}`, {
      method: "PUT",
      headers: getHeaders(),
      body: JSON.stringify(payload)
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to update EDR security policies");
    }
    return res.json();
  },

  async terminateProcess(endpointId: number, pid: number, processName?: string, reason?: string) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/terminate-process`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ pid, process_name: processName, reason: reason || "Terminated by SOC Analyst" })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to terminate process");
    }
    return res.json();
  },

  async lookupThreatIntel(endpointId: number, queryType: string, value: string) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/threat-intel/lookup`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ query_type: queryType, value })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Threat intel lookup failed");
    }
    return res.json();
  },

  // ── Phase 7: Developer API & Portal ──
  async listApiKeys() {
    const res = await fetch(`${API_BASE}/developer/keys`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to list API keys");
    return res.json();
  },

  async createApiKey(payload: { name: string; scopes?: string[]; rate_limit_per_minute?: number; expires_in_days?: number }) {
    const res = await fetch(`${API_BASE}/developer/keys`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify(payload)
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to create API key");
    }
    return res.json();
  },

  async revokeApiKey(keyId: number) {
    const res = await fetch(`${API_BASE}/developer/keys/${keyId}`, {
      method: "DELETE",
      headers: getHeaders()
    });
    if (!res.ok) throw new Error("Failed to revoke API key");
    return res.json();
  },

  async getApiUsageStats() {
    const res = await fetch(`${API_BASE}/developer/usage`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch API usage statistics");
    return res.json();
  },

  async getApiUsageLogs(limit: number = 50) {
    const res = await fetch(`${API_BASE}/developer/logs?limit=${limit}`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch API usage logs");
    return res.json();
  },

  // ── Phase 7: Webhooks Engine ──
  async listWebhooks() {
    const res = await fetch(`${API_BASE}/webhooks/`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to list webhooks");
    return res.json();
  },

  async createWebhook(payload: { name: string; target_url: string; subscribed_events?: string[] }) {
    const res = await fetch(`${API_BASE}/webhooks/`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify(payload)
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || "Failed to create webhook");
    }
    return res.json();
  },

  async updateWebhook(webhookId: number, payload: any) {
    const res = await fetch(`${API_BASE}/webhooks/${webhookId}`, {
      method: "PATCH",
      headers: getHeaders(),
      body: JSON.stringify(payload)
    });
    if (!res.ok) throw new Error("Failed to update webhook");
    return res.json();
  },

  async deleteWebhook(webhookId: number) {
    const res = await fetch(`${API_BASE}/webhooks/${webhookId}`, {
      method: "DELETE",
      headers: getHeaders()
    });
    if (!res.ok) throw new Error("Failed to delete webhook");
    return res.json();
  },

  async testWebhook(webhookId: number) {
    const res = await fetch(`${API_BASE}/webhooks/${webhookId}/test`, {
      method: "POST",
      headers: getHeaders()
    });
    if (!res.ok) throw new Error("Failed to send webhook test ping");
    return res.json();
  },

  async getWebhookDeliveries(webhookId: number, limit: number = 30) {
    const res = await fetch(`${API_BASE}/webhooks/${webhookId}/deliveries?limit=${limit}`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch webhook deliveries");
    return res.json();
  },


  // ============================================================
  // EDR Advanced 8-Module API Methods
  // ============================================================

  // 1. Forensic Terminal
  async execTerminalCommand(endpointId: number, command: string) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/terminal/exec`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ command, shell: "powershell", timeout_seconds: 30 }),
    });
    if (!res.ok) throw new Error("Failed to dispatch terminal command");
    return res.json();
  },

  async getTerminalLogs(endpointId: number, limit: number = 100) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/terminal/logs?limit=${limit}`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch terminal logs");
    return res.json();
  },

  // 2. YARA Scanning
  async runYaraScan(endpointId: number, targetPath: string, ruleName: string, ruleContent?: string) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/yara-scans/run`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ target_path: targetPath, rule_name: ruleName, rule_content: ruleContent || null }),
    });
    if (!res.ok) throw new Error("Failed to dispatch YARA scan");
    return res.json();
  },

  async getYaraScans(endpointId: number) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/yara-scans`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch YARA scans");
    return res.json();
  },

  // 3. MITRE ATT&CK Heatmap
  async getMitreHeatmap() {
    const res = await fetch(`${API_BASE}/endpoints/mitre-heatmap`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch MITRE heatmap");
    return res.json();
  },

  // 4. Sysmon Events
  async getSysmonEvents(endpointId: number, limit: number = 200) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/sysmon-events?limit=${limit}`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch sysmon events");
    return res.json();
  },

  // 5. Memory Forensics
  async getMemoryFindings(endpointId: number) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/memory-findings`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch memory findings");
    return res.json();
  },

  async triggerMemoryScan(endpointId: number, pid?: number) {
    const url = pid
      ? `${API_BASE}/endpoints/${endpointId}/memory-scan?pid=${pid}`
      : `${API_BASE}/endpoints/${endpointId}/memory-scan`;
    const res = await fetch(url, { method: "POST", headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to trigger memory scan");
    return res.json();
  },

  // 6. Windows Defender Orchestrator
  async defenderAction(endpointId: number, action: string) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/defender/action`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ action }),
    });
    if (!res.ok) throw new Error("Failed to dispatch Defender action");
    return res.json();
  },

  async getDefenderStatus(endpointId: number) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/defender/status`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch Defender status");
    return res.json();
  },

  // 7. Playbook Builder (EDR Advanced — routes /endpoints/playbooks)
  async listEdrPlaybooks() {
    const res = await fetch(`${API_BASE}/endpoints/playbooks`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to list EDR playbooks");
    return res.json();
  },

  async createEdrPlaybook(payload: { name: string; description?: string; trigger_type: string; condition_config?: Record<string, any>; action_type: string }) {
    const res = await fetch(`${API_BASE}/endpoints/playbooks`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error("Failed to create EDR playbook");
    return res.json();
  },

  async updateEdrPlaybook(id: number, payload: Partial<{ name: string; description: string; trigger_type: string; condition_config: Record<string, any>; action_type: string; is_active: boolean }>) {
    const res = await fetch(`${API_BASE}/endpoints/playbooks/${id}`, {
      method: "PUT",
      headers: getHeaders(),
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error("Failed to update EDR playbook");
    return res.json();
  },

  async deleteEdrPlaybook(id: number) {
    const res = await fetch(`${API_BASE}/endpoints/playbooks/${id}`, { method: "DELETE", headers: getHeaders() });
    if (!res.ok && res.status !== 204) throw new Error("Failed to delete EDR playbook");
    return true;
  },

  async toggleEdrPlaybook(id: number) {
    const res = await fetch(`${API_BASE}/endpoints/playbooks/${id}/toggle`, { method: "POST", headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to toggle EDR playbook");
    return res.json();
  },

  // 8. Software CVE Audit
  async getInstalledSoftware(endpointId: number) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/installed-software`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch installed software");
    return res.json();
  },

  async triggerSoftwareAudit(endpointId: number) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/software-audit`, { method: "POST", headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to trigger software audit");
    return res.json();
  },

  // ── Phase 10: Antivirus & Endpoint Total Protection ──
  async getAntivirusStatus(endpointId: number) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/antivirus/status`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch Antivirus status");
    return res.json();
  },

  async triggerAntivirusScan(endpointId: number, scanType: string, targetPath?: string) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/antivirus/scan`, {
      method: "POST",
      headers: getHeaders(),
      body: JSON.stringify({ scan_type: scanType, target_path: targetPath || "" }),
    });
    if (!res.ok) throw new Error("Failed to dispatch Antivirus scan");
    return res.json();
  },

  async updateAntivirusSignatures(endpointId: number) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/antivirus/update-signatures`, {
      method: "POST",
      headers: getHeaders(),
    });
    if (!res.ok) throw new Error("Failed to dispatch signature update");
    return res.json();
  },

  async getHoneypotCanaryStatus(endpointId: number) {
    const res = await fetch(`${API_BASE}/endpoints/${endpointId}/antivirus/canaries`, { headers: getHeaders() });
    if (!res.ok) throw new Error("Failed to fetch Honeypot Canary status");
    return res.json();
  },
};
