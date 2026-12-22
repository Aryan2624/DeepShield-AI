
import axios from "axios";

const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000";

const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 10000,
  headers: {
    "Content-Type": "application/json",
  },
});

// ============================================
// BACKEND HEALTH
// ============================================

export async function getHealthStatus() {
  const response = await api.get("/api/health");
  return response.data;
}

// ============================================
// URL SCANNER
// ============================================

export async function analyzeUrl(url) {
  const response = await api.post("/api/url/analyze", {
    url,
  });

  return response.data;
}

// ============================================
// PHISHING MESSAGE SCANNER
// ============================================

export async function analyzePhishingMessage(
  message,
  subject = ""
) {
  const response = await api.post("/api/phishing/analyze", {
    subject: subject || null,
    message,
  });

  return response.data;
}

// ============================================
// UNIFIED RISK ANALYTICS
// ============================================

export async function getRiskAnalytics(days = 7) {
  const response = await api.get("/api/risk/analytics", {
    params: { days },
  });

  return response.data;
}

// ============================================
// SECURITY ALERTS
// ============================================

export async function getRiskAlerts({
  limit = 10,
  offset = 0,
  severity,
  status,
} = {}) {
  const params = { limit, offset };

  if (severity) params.severity = severity;
  if (status) params.status = status;

  const response = await api.get("/api/risk/alerts", {
    params,
  });

  return response.data;
}

// ============================================
// INDIVIDUAL SECURITY ALERT
// ============================================

export async function getRiskAlert(alertId) {
  const response = await api.get(
    `/api/risk/alerts/${alertId}`
  );

  return response.data;
}

// ============================================
// UPDATE SECURITY ALERT STATUS
// ============================================

export async function updateAlertStatus(alertId, status) {
  const response = await api.patch(
    `/api/risk/alerts/${alertId}/status`,
    { status }
  );

  return response.data;
}

// ============================================
// INCIDENT REPORTS
// ============================================

// Record an analyst action against an incident
export async function createIncidentAction(
  alertId,
  actionType,
  notes,
  actor = null
) {
  const response = await api.post(
    `/api/risk/alerts/${alertId}/actions`,
    {
      action_type: actionType,
      notes,
      actor,
    }
  );

  return response.data;
}

// Retrieve incident action history
export async function getIncidentActions(alertId) {
  const response = await api.get(
    `/api/risk/alerts/${alertId}/actions`
  );

  return response.data;
}

// ============================================
// NETWORK INTRUSION DETECTION SYSTEM (NIDS)
// ============================================

// Get NIDS monitoring status
export async function getNidsStatus() {
  const response = await api.get("/api/nids/status");
  return response.data;
}

// Get currently active network flows
export async function getNidsFlows() {
  const response = await api.get("/api/nids/flows");
  return response.data;
}

// Get NIDS detection alerts
export async function getNidsAlerts() {
  const response = await api.get("/api/nids/alerts");
  return response.data;
}

// Start live packet monitoring
export async function startNids() {
  const response = await api.post("/api/nids/start");
  return response.data;
}

// Stop live packet monitoring
export async function stopNids() {
  const response = await api.post("/api/nids/stop");
  return response.data;
}

// ============================================
// DEFAULT AXIOS INSTANCE
// ============================================

export default api;
