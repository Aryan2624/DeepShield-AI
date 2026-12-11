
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

// Backend health
export async function getHealthStatus() {
  const response = await api.get("/api/health");
  return response.data;
}

// URL Scanner
export async function analyzeUrl(url) {
  const response = await api.post("/api/url/analyze", {
    url,
  });

  return response.data;
}

// Phishing Scanner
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

// Risk Analytics
export async function getRiskAnalytics(days = 7) {
  const response = await api.get("/api/risk/analytics", {
    params: { days },
  });

  return response.data;
}

// Security Alerts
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

// Individual Security Alert
export async function getRiskAlert(alertId) {
  const response = await api.get(`/api/risk/alerts/${alertId}`);
  return response.data;
}

// Update Security Alert Status
export async function updateAlertStatus(alertId, status) {
  const response = await api.patch(
    `/api/risk/alerts/${alertId}/status`,
    { status }
  );

  return response.data;
}

export default api;
