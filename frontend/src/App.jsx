
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  FiArrowLeft,
  FiRefreshCw,
  FiSearch,
  FiShield,
  FiAlertTriangle,
  FiClock,
  FiCheckCircle,
  FiActivity,
  FiFileText,
  FiPlus,
} from "react-icons/fi";

import {
  getRiskAlerts,
  getRiskAlert,
  updateAlertStatus,
  createIncidentAction,
  getIncidentActions,
} from "../services/api";

const panel =
  "rounded-xl border border-[#303342] bg-[#0d0e19] p-4";

const actionTypes = [
  "INVESTIGATION",
  "CONTAINMENT",
  "ERADICATION",
  "RECOVERY",
  "NOTE",
];

const statuses = ["OPEN", "ACKNOWLEDGED", "RESOLVED"];

function getError(error) {
  return (
    error?.response?.data?.detail ||
    error?.message ||
    "Something went wrong."
  );
}

function unwrapList(response) {
  if (Array.isArray(response?.data)) return response.data;
  if (Array.isArray(response?.data?.items)) return response.data.items;
  if (Array.isArray(response?.data?.actions)) return response.data.actions;
  if (Array.isArray(response?.items)) return response.items;
  if (Array.isArray(response?.actions)) return response.actions;
  return [];
}

function displayTime(value) {
  if (!value) return "Not available";

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? String(value)
    : date.toLocaleString();
}

function Badge({ value }) {
  const text = String(value || "UNKNOWN").toUpperCase();

  const styles = {
    CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/30",
    HIGH: "bg-orange-500/15 text-orange-300 border-orange-500/30",
    MEDIUM: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    LOW: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    OPEN: "bg-rose-500/15 text-rose-300 border-rose-500/30",
    ACKNOWLEDGED: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    RESOLVED: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  };

  return (
    <span
      className={`inline-flex rounded-full border px-2 py-1 text-[10px] ${
        styles[text] || "border-slate-600 text-slate-300"
      }`}
    >
      {text}
    </span>
  );
}

function Metric({ title, value, icon: Icon, color }) {
  return (
    <div className={panel}>
      <div className="flex items-center justify-between">
        <p className="text-xs text-slate-400">{title}</p>
        <Icon className={`text-lg ${color}`} />
      </div>

      <p className="mt-3 text-2xl font-semibold text-white">
        {value}
      </p>
    </div>
  );
}

function getDetectors(alert) {
  return (
    alert?.detectors_triggered ||
    alert?.detector_sources ||
    []
  );
}

function getRecommendations(alert) {
  const detectors = getDetectors(alert).map((item) =>
    String(item).toLowerCase()
  );

  const reasons = (alert?.reasons || [])
    .join(" ")
    .toLowerCase();

  const findings = Array.isArray(alert?.findings)
    ? alert.findings.map((item) => JSON.stringify(item)).join(" ").toLowerCase()
    : "";

  const text = [...detectors, reasons, findings].join(" ");

  const recommendations = [];

  if (
    text.includes("brute") ||
    text.includes("login") ||
    text.includes("authentication")
  ) {
    recommendations.push(
      "Review authentication logs and investigate repeated failed login attempts."
    );
    recommendations.push(
      "Consider temporarily restricting the affected account or source IP after verification."
    );
  }

  if (
    text.includes("url") ||
    text.includes("phishing") ||
    text.includes("malicious")
  ) {
    recommendations.push(
      "Inspect the suspicious URL or message and verify its destination before interacting with it."
    );
    recommendations.push(
      "Consider blocking confirmed malicious domains through your security controls."
    );
  }

  if (
    text.includes("network") ||
    text.includes("intrusion") ||
    text.includes("nids")
  ) {
    recommendations.push(
      "Review the associated network flow, source, destination and protocol information."
    );
    recommendations.push(
      "Check whether similar traffic appears elsewhere in the monitored network."
    );
  }

  if (
    text.includes("anomaly") ||
    text.includes("unusual")
  ) {
    recommendations.push(
      "Compare the observed activity with the normal baseline and investigate the deviation."
    );
    recommendations.push(
      "Treat an anomaly as an investigation lead, not proof of a malicious attack."
    );
  }

  if (!recommendations.length) {
    recommendations.push(
      "Review the alert evidence, detector findings and related activity before taking action."
    );
    recommendations.push(
      "Document your investigation and record the reason for any status change."
    );
  }

  return [...new Set(recommendations)];
}

export default function IncidentReports({ onBack }) {
  const [alerts, setAlerts] = useState([]);
  const [total, setTotal] = useState(0);

  const [loading, setLoading] = useState(true);
  const [detailLoading, setDetailLoading] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);

  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");

  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");

  const [selectedId, setSelectedId] = useState(null);
  const [selected, setSelected] = useState(null);
  const [history, setHistory] = useState([]);

  const [actionType, setActionType] = useState("INVESTIGATION");
  const [actor, setActor] = useState("");
  const [notes, setNotes] = useState("");

  const [page, setPage] = useState(0);
  const pageSize = 20;

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const response = await getRiskAlerts({
        limit: pageSize,
        offset: page * pageSize,
        severity: severityFilter || undefined,
        status: statusFilter || undefined,
      });

      if (!response?.success) {
        throw new Error("Unable to retrieve incident records.");
      }

      setAlerts(response.data?.items || []);
      setTotal(response.data?.total || 0);
    } catch (err) {
      setError(getError(err));
      setAlerts([]);
      setTotal(0);
    } finally {
      setLoading(false);
    }
  }, [page, severityFilter, statusFilter]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const openIncident = async (alert) => {
    if (alert?.id == null) return;

    setSelectedId(alert.id);
    setSelected(null);
    setHistory([]);
    setError("");
    setSuccess("");
    setDetailLoading(true);

    try {
      const [detailResponse, historyResponse] =
        await Promise.all([
          getRiskAlert(alert.id),
          getIncidentActions(alert.id),
        ]);

      if (!detailResponse?.success) {
        throw new Error("Unable to retrieve incident details.");
      }

      setSelected(detailResponse.data);
      setHistory(unwrapList(historyResponse));
    } catch (err) {
      setError(getError(err));
    } finally {
      setDetailLoading(false);
    }
  };

  const refreshSelected = async () => {
    if (selectedId == null) return;

    const [detailResponse, historyResponse] =
      await Promise.all([
        getRiskAlert(selectedId),
        getIncidentActions(selectedId),
      ]);

    if (detailResponse?.success) {
      setSelected(detailResponse.data);
    }

    setHistory(unwrapList(historyResponse));
  };

  const submitAction = async (event) => {
    event.preventDefault();

    if (selectedId == null) {
      setError("Select an incident first.");
      return;
    }

    if (!notes.trim()) {
      setError("Please enter investigation notes.");
      return;
    }

    setActionLoading(true);
    setError("");
    setSuccess("");

    try {
      const response = await createIncidentAction(
        selectedId,
        actionType,
        notes.trim(),
        actor.trim() || null
      );

      if (!response?.success) {
        throw new Error(
          response?.message || "The action was not confirmed."
        );
      }

      setNotes("");
      setSuccess("Incident action recorded successfully.");

      await refreshSelected();
    } catch (err) {
      setError(getError(err));
    } finally {
      setActionLoading(false);
    }
  };

  const changeStatus = async (nextStatus) => {
    if (selectedId == null) return;

    setActionLoading(true);
    setError("");
    setSuccess("");

    try {
      const response = await updateAlertStatus(
        selectedId,
        nextStatus
      );

      if (!response?.success) {
        throw new Error("The status update was not confirmed.");
      }

      setSuccess("Incident status updated.");

      await loadAlerts();
      await refreshSelected();
    } catch (err) {
      setError(getError(err));
    } finally {
      setActionLoading(false);
    }
  };

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();

    if (!term) return alerts;

    return alerts.filter((alert) => {
      const searchable = [
        alert.id,
        alert.event_id,
        alert.severity,
        alert.status,
        alert.risk_score,
        ...getDetectors(alert),
        ...(alert.reasons || []),
      ]
        .join(" ")
        .toLowerCase();

      return searchable.includes(term);
    });
  }, [alerts, search]);

  const counts = useMemo(() => {
    return {
      total: total,
      open: alerts.filter((a) => a.status === "OPEN").length,
      acknowledged: alerts.filter(
        (a) => a.status === "ACKNOWLEDGED"
      ).length,
      resolved: alerts.filter(
        (a) => a.status === "RESOLVED"
      ).length,
    };
  }, [alerts, total]);

  const detail = selected || {};
  const recommendations = getRecommendations(detail);

  const findings = Array.isArray(detail.findings)
    ? detail.findings
    : [];

  const reasons = Array.isArray(detail.reasons)
    ? detail.reasons
    : [];

  const detectors = getDetectors(detail);

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="min-h-screen bg-[#080812] px-4 py-5 text-[#e8e9f2] lg:px-7">
      <div className="mx-auto max-w-[1600px]">

        {/* HEADER */}
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            {onBack && (
              <button
                onClick={onBack}
                className="rounded-lg border border-[#343544] p-2 text-slate-300 hover:bg-white/5"
                aria-label="Back to dashboard"
              >
                <FiArrowLeft />
              </button>
            )}

            <div>
              <h1 className="text-xl font-semibold">
                Incident Reports
              </h1>

              <p className="mt-1 text-xs text-slate-500">
                Track incident investigations, response actions and remediation records.
              </p>
            </div>
          </div>

          <button
            onClick={loadAlerts}
            disabled={loading}
            className="rounded-lg border border-[#3b3d50] px-3 py-2 text-xs hover:bg-white/5 disabled:opacity-50"
          >
            <FiRefreshCw
              className={`mr-2 inline ${loading ? "animate-spin" : ""}`}
            />
            Refresh
          </button>
        </div>

        {/* FEEDBACK */}
        {error && (
          <div className="mb-4 rounded-lg border border-rose-500/30 bg-rose-500/5 p-3 text-xs text-rose-300">
            {error}
          </div>
        )}

        {success && (
          <div className="mb-4 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3 text-xs text-emerald-300">
            {success}
          </div>
        )}

        {/* METRICS */}
        <section className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Metric
            title="Total matching alerts"
            value={counts.total}
            icon={FiFileText}
            color="text-blue-400"
          />

          <Metric
            title="Open on current page"
            value={counts.open}
            icon={FiAlertTriangle}
            color="text-rose-400"
          />

          <Metric
            title="Acknowledged on current page"
            value={counts.acknowledged}
            icon={FiActivity}
            color="text-amber-400"
          />

          <Metric
            title="Resolved on current page"
            value={counts.resolved}
            icon={FiCheckCircle}
            color="text-emerald-400"
          />
        </section>

        {/* FILTERS */}
        <section className={`${panel} mb-4`}>
          <div className="grid gap-3 md:grid-cols-[1fr_180px_180px]">

            <div className="flex items-center gap-2 rounded-lg border border-[#303342] bg-[#080812] px-3">
              <FiSearch className="text-slate-500" />

              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search incident ID, detector or reason..."
                className="w-full bg-transparent py-2.5 text-xs text-white outline-none placeholder:text-slate-600"
              />
            </div>

            <select
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value);
                setPage(0);
              }}
              className="rounded-lg border border-[#303342] bg-[#080812] px-3 py-2 text-xs text-slate-300 outline-none"
            >
              <option value="">All severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>

            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setPage(0);
              }}
              className="rounded-lg border border-[#303342] bg-[#080812] px-3 py-2 text-xs text-slate-300 outline-none"
            >
              <option value="">All statuses</option>
              <option value="OPEN">Open</option>
              <option value="ACKNOWLEDGED">Acknowledged</option>
              <option value="RESOLVED">Resolved</option>
            </select>
          </div>
        </section>

        {/* INCIDENT LIST AND DETAILS */}
        <section className="grid gap-4 xl:grid-cols-[minmax(340px,0.9fr)_minmax(500px,1.5fr)]">

          {/* INCIDENT LIST */}
          <div className={panel}>
            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-sm font-semibold">
                Recorded incidents
              </h2>

              <span className="text-[10px] text-slate-500">
                {total} total
              </span>
            </div>

            {loading ? (
              <p className="py-10 text-center text-xs text-slate-500">
                Loading incidents...
              </p>
            ) : filtered.length === 0 ? (
              <div className="py-12 text-center">
                <FiShield className="mx-auto mb-3 text-2xl text-slate-600" />

                <p className="text-sm text-slate-400">
                  No incidents found
                </p>

                <p className="mt-1 text-xs text-slate-600">
                  Try changing your filters or search.
                </p>
              </div>
            ) : (
              <div className="space-y-2">
                {filtered.map((alert) => (
                  <button
                    key={alert.id}
                    onClick={() => openIncident(alert)}
                    className={`w-full rounded-lg border p-3 text-left transition ${
                      selectedId === alert.id
                        ? "border-blue-500/60 bg-blue-500/10"
                        : "border-[#292b3b] bg-[#080812] hover:border-[#45495f]"
                    }`}
                  >
                    <div className="mb-2 flex items-center justify-between gap-2">
                      <span className="truncate text-xs font-semibold text-slate-200">
                        {alert.event_id || `Incident #${alert.id}`}
                      </span>

                      <Badge value={alert.severity} />
                    </div>

                    <div className="mb-2 flex flex-wrap items-center gap-2">
                      <Badge value={alert.status} />

                      <span className="text-[10px] text-slate-500">
                        Risk: {alert.risk_score ?? "—"}/100
                      </span>
                    </div>

                    <p className="truncate text-[10px] text-slate-500">
                      Detectors: {getDetectors(alert).join(", ") || "Not available"}
                    </p>

                    <p className="mt-2 text-[10px] text-slate-600">
                      <FiClock className="mr-1 inline" />
                      {displayTime(alert.timestamp || alert.created_at)}
                    </p>
                  </button>
                ))}
              </div>
            )}

            {/* PAGINATION */}
            <div className="mt-4 flex items-center justify-between border-t border-[#292b3b] pt-3">
              <span className="text-[10px] text-slate-500">
                Page {page + 1} of {totalPages}
              </span>

              <div className="flex gap-2">
                <button
                  disabled={page === 0 || loading}
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  className="rounded border border-[#343544] px-3 py-1.5 text-[10px] disabled:opacity-40"
                >
                  Previous
                </button>

                <button
                  disabled={page + 1 >= totalPages || loading}
                  onClick={() => setPage((p) => p + 1)}
                  className="rounded border border-[#343544] px-3 py-1.5 text-[10px] disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            </div>
          </div>

          {/* INCIDENT DETAILS */}
          <div className="space-y-4">

            {!selectedId ? (
              <div className={`${panel} flex min-h-[400px] flex-col items-center justify-center text-center`}>
                <FiShield className="mb-3 text-4xl text-slate-600" />

                <h3 className="text-sm font-semibold text-slate-300">
                  Select an incident
                </h3>

                <p className="mt-2 max-w-sm text-xs text-slate-500">
                  Select an incident from the list to inspect its evidence, response history and remediation guidance.
                </p>
              </div>
            ) : detailLoading ? (
              <div className={`${panel} py-20 text-center text-xs text-slate-500`}>
                Loading incident details...
              </div>
            ) : (
              <>
                {/* SUMMARY */}
                <div className={panel}>
                  <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <h2 className="text-sm font-semibold">
                        Incident #{selectedId}
                      </h2>

                      <p className="mt-1 text-[10px] text-slate-500">
                        {detail.event_id || "Event ID not available"}
                      </p>
                    </div>

                    <div className="flex flex-wrap gap-2">
                      <Badge value={detail.severity} />
                      <Badge value={detail.status} />
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    {[
                      ["Risk score", detail.risk_score ?? "—"],
                      ["Threat detected", detail.threat_detected ? "Yes" : "No"],
                      ["Detectors", detectors.length],
                      ["Actions", history.length],
                    ].map(([label, value]) => (
                      <div
                        key={label}
                        className="rounded-lg border border-[#292b3b] bg-[#080812] p-3"
                      >
                        <p className="text-[10px] text-slate-500">
                          {label}
                        </p>

                        <p className="mt-1 text-sm font-semibold text-slate-200">
                          {value}
                        </p>
                      </div>
                    ))}
                  </div>

                  <div className="mt-4 grid gap-2 text-[10px] text-slate-500 sm:grid-cols-2">
                    <p>
                      Created: {displayTime(detail.created_at || detail.timestamp)}
                    </p>

                    <p>
                      Updated: {displayTime(detail.updated_at)}
                    </p>
                  </div>
                </div>

                {/* DETECTOR INFORMATION */}
                <div className={panel}>
                  <h3 className="mb-3 text-sm font-semibold">
                    Detection information
                  </h3>

                  <p className="mb-2 text-[10px] text-slate-500">
                    Triggered detectors
                  </p>

                  <div className="mb-4 flex flex-wrap gap-2">
                    {detectors.length ? (
                      detectors.map((detector, index) => (
                        <span
                          key={`${detector}-${index}`}
                          className="rounded-md border border-blue-500/20 bg-blue-500/10 px-2 py-1 text-[10px] text-blue-300"
                        >
                          {detector}
                        </span>
                      ))
                    ) : (
                      <span className="text-xs text-slate-500">
                        No detector information available.
                      </span>
                    )}
                  </div>

                  <p className="mb-2 text-[10px] text-slate-500">
                    Detection reasons
                  </p>

                  {reasons.length ? (
                    <ul className="space-y-2">
                      {reasons.map((reason, index) => (
                        <li
                          key={index}
                          className="rounded-lg border border-[#292b3b] bg-[#080812] p-3 text-xs text-slate-300"
                        >
                          {String(reason)}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-xs text-slate-500">
                      No detection reasons available.
                    </p>
                  )}

                  <p className="mb-2 mt-4 text-[10px] text-slate-500">
                    Findings
                  </p>

                  {findings.length ? (
                    <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-[#292b3b] bg-[#080812] p-3 text-[10px] leading-5 text-slate-400">
                      {JSON.stringify(findings, null, 2)}
                    </pre>
                  ) : (
                    <p className="text-xs text-slate-500">
                      No structured findings available.
                    </p>
                  )}
                </div>

                {/* REMEDIATION GUIDANCE */}
                <div className={panel}>
                  <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold">
                    <FiShield className="text-blue-400" />
                    Suggested response guidance
                  </h3>

                  <div className="space-y-2">
                    {recommendations.map((recommendation, index) => (
                      <div
                        key={index}
                        className="flex gap-2 rounded-lg border border-[#292b3b] bg-[#080812] p-3"
                      >
                        <span className="text-xs text-blue-400">
                          {index + 1}.
                        </span>

                        <p className="text-xs leading-5 text-slate-300">
                          {recommendation}
                        </p>
                      </div>
                    ))}
                  </div>

                  <p className="mt-3 text-[10px] text-slate-600">
                    Guidance is based on detector names and available alert text. It is not an automated remediation engine.
                  </p>
                </div>

                {/* STATUS MANAGEMENT */}
                <div className={panel}>
                  <h3 className="mb-3 text-sm font-semibold">
                    Incident status
                  </h3>

                  <div className="flex flex-wrap gap-2">
                    {statuses.map((status) => (
                      <button
                        key={status}
                        disabled={
                          actionLoading ||
                          detail.status === status
                        }
                        onClick={() => changeStatus(status)}
                        className={`rounded-lg border px-3 py-2 text-[10px] disabled:opacity-40 ${
                          detail.status === status
                            ? "border-blue-500/50 bg-blue-500/10 text-blue-300"
                            : "border-[#343544] text-slate-300 hover:bg-white/5"
                        }`}
                      >
                        {status}
                      </button>
                    ))}
                  </div>
                </div>

                {/* ADD ACTION */}
                <div className={panel}>
                  <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold">
                    <FiPlus className="text-blue-400" />
                    Record response action
                  </h3>

                  <form onSubmit={submitAction} className="space-y-3">
                    <div>
                      <label className="mb-1 block text-[10px] text-slate-400">
                        Action type
                      </label>

                      <select
                        value={actionType}
                        onChange={(e) => setActionType(e.target.value)}
                        className="w-full rounded-lg border border-[#343544] bg-[#080812] px-3 py-2.5 text-xs text-white outline-none"
                      >
                        {actionTypes.map((type) => (
                          <option key={type} value={type}>
                            {type}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div>
                      <label className="mb-1 block text-[10px] text-slate-400">
                        Analyst / Actor (optional)
                      </label>

                      <input
                        value={actor}
                        onChange={(e) => setActor(e.target.value)}
                        maxLength={120}
                        placeholder="Enter analyst name"
                        className="w-full rounded-lg border border-[#343544] bg-[#080812] px-3 py-2.5 text-xs text-white outline-none placeholder:text-slate-600"
                      />
                    </div>

                    <div>
                      <label className="mb-1 block text-[10px] text-slate-400">
                        Investigation notes
                      </label>

                      <textarea
                        value={notes}
                        onChange={(e) => setNotes(e.target.value)}
                        maxLength={5000}
                        required
                        rows={4}
                        placeholder="Describe what was investigated or what response action was performed..."
                        className="w-full resize-y rounded-lg border border-[#343544] bg-[#080812] px-3 py-3 text-xs text-white outline-none placeholder:text-slate-600"
                      />

                      <p className="mt-1 text-right text-[10px] text-slate-600">
                        {notes.length}/5000
                      </p>
                    </div>

                    <button
                      type="submit"
                      disabled={actionLoading || !notes.trim()}
                      className="w-full rounded-lg border border-blue-500/30 bg-blue-500/15 px-4 py-3 text-xs font-semibold text-blue-300 hover:bg-blue-500/20 disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      {actionLoading
                        ? "Saving..."
                        : "Save incident action"}
                    </button>
                  </form>
                </div>

                {/* ACTION HISTORY */}
                <div className={panel}>
                  <div className="mb-4 flex items-center justify-between">
                    <h3 className="text-sm font-semibold">
                      Incident response history
                    </h3>

                    <span className="text-[10px] text-slate-500">
                      {history.length} records
                    </span>
                  </div>

                  {!history.length ? (
                    <div className="py-8 text-center">
                      <FiClock className="mx-auto mb-2 text-2xl text-slate-600" />

                      <p className="text-xs text-slate-500">
                        No response actions recorded yet.
                      </p>
                    </div>
                  ) : (
                    <div className="space-y-3">
                      {history.map((action, index) => (
                        <div
                          key={action.id ?? index}
                          className="relative rounded-lg border border-[#292b3b] bg-[#080812] p-3"
                        >
                          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                            <span className="text-xs font-semibold text-blue-300">
                              {action.action_type || "ACTION"}
                            </span>

                            <span className="text-[10px] text-slate-500">
                              {displayTime(
                                action.created_at || action.timestamp
                              )}
                            </span>
                          </div>

                          <p className="whitespace-pre-wrap break-words text-xs leading-5 text-slate-300">
                            {action.notes || "No notes recorded."}
                          </p>

                          {action.actor && (
                            <p className="mt-2 text-[10px] text-slate-500">
                              Actor: {action.actor}
                            </p>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        </section>

        <footer className="mt-6 border-t border-[#252637] pt-4 text-center text-[9px] tracking-wide text-slate-600">
          DEEPSHIELD AI · SECURITY OPERATIONS CENTER
        </footer>
      </div>
    </div>
  );
}
