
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
  FiX,
  FiUser,
} from "react-icons/fi";

import {
  getRiskAlerts,
  getRiskAlert,
  updateAlertStatus,
  createIncidentAction,
  getIncidentActions,
} from "../services/api";

// ============================================
// STYLES
// ============================================

const panel =
  "rounded-xl border border-[#303342] bg-[#0d0e19] p-4";

const statuses = ["OPEN", "ACKNOWLEDGED", "RESOLVED"];

const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];

const actionTypes = [
  "INVESTIGATION",
  "CONTAINMENT",
  "ERADICATION",
  "RECOVERY",
  "NOTE",
];

// ============================================
// HELPERS
// ============================================

function getError(error) {
  return (
    error?.response?.data?.detail ||
    error?.message ||
    "Something went wrong."
  );
}

function formatTime(value) {
  if (!value) return "Not available";

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? String(value)
    : date.toLocaleString();
}

function Badge({ value }) {
  const v = String(value || "UNKNOWN").toUpperCase();

  const styles = {
    CRITICAL: "bg-rose-500/15 text-rose-300 border-rose-500/30",
    HIGH: "bg-orange-500/15 text-orange-300 border-orange-500/30",
    MEDIUM: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    LOW: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    OPEN: "bg-rose-500/15 text-rose-300 border-rose-500/30",
    ACKNOWLEDGED:
      "bg-amber-500/15 text-amber-300 border-amber-500/30",
    RESOLVED:
      "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  };

  return (
    <span
      className={`inline-flex rounded-full border px-2 py-1 text-[9px] ${styles[v] || "border-slate-600 text-slate-300"}`}
    >
      {v}
    </span>
  );
}

// ============================================
// REMEDIATION GUIDANCE
// ============================================

function getRemediation(detectors = [], findings = [], reasons = []) {
  const sources = [
    ...detectors,
    ...findings.map((item) =>
      typeof item === "string"
        ? item
        : JSON.stringify(item)
    ),
    ...reasons.map((item) =>
      typeof item === "string"
        ? item
        : JSON.stringify(item)
    ),
  ]
    .join(" ")
    .toLowerCase();

  const recommendations = [];

  if (sources.includes("url")) {
    recommendations.push(
      "Review the flagged URL and its associated domain reputation.",
      "Check whether the URL redirects to suspicious or malicious destinations.",
      "Consider blocking the URL through approved security controls if malicious activity is confirmed."
    );
  }

  if (sources.includes("phishing")) {
    recommendations.push(
      "Inspect the suspicious message, sender and embedded links.",
      "Verify the sender through an independent communication channel.",
      "If the message is confirmed malicious, follow the organization's phishing response procedure."
    );
  }

  if (
    sources.includes("nids") ||
    sources.includes("network") ||
    sources.includes("anomaly")
  ) {
    recommendations.push(
      "Investigate the associated network flow and its source and destination.",
      "Compare the observed activity with normal network behaviour.",
      "If malicious activity is confirmed, consider isolating the affected system according to the incident response policy."
    );
  }

  if (sources.includes("ueba")) {
    recommendations.push(
      "Review the affected user's recent activity and historical behaviour.",
      "Verify whether the unusual activity is authorized.",
      "Escalate confirmed account compromise through the organization's identity security process."
    );
  }

  if (!recommendations.length) {
    recommendations.push(
      "Review the recorded detection evidence and risk reasons.",
      "Validate the event before taking containment or remediation action.",
      "Document the investigation outcome and follow the organization's incident response procedure."
    );
  }

  return [...new Set(recommendations)];
}

// ============================================
// MAIN COMPONENT
// ============================================

export default function IncidentReports({ onBack }) {
  const [alerts, setAlerts] = useState([]);
  const [total, setTotal] = useState(0);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");

  const [selectedId, setSelectedId] = useState(null);
  const [selected, setSelected] = useState(null);

  const [actions, setActions] = useState([]);
  const [detailLoading, setDetailLoading] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const [statusLoading, setStatusLoading] = useState(false);

  const [actionType, setActionType] = useState("INVESTIGATION");
  const [notes, setNotes] = useState("");
  const [actor, setActor] = useState("");

  const [page, setPage] = useState(0);

  const pageSize = 50;

  // ============================================
  // LOAD INCIDENTS
  // ============================================

  const loadIncidents = useCallback(async () => {
    setLoading(true);
    setError("");

    try {
      const response = await getRiskAlerts({
        limit: pageSize,
        offset: page * pageSize,
        severity: severity || undefined,
        status: status || undefined,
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
  }, [page, severity, status]);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  // ============================================
  // LOAD INCIDENT DETAILS AND HISTORY
  // ============================================

  const openIncident = async (alert) => {
    if (alert?.id == null) return;

    setSelectedId(alert.id);
    setSelected(null);
    setActions([]);
    setDetailLoading(true);
    setError("");

    try {
      const [detailResponse, actionResponse] =
        await Promise.all([
          getRiskAlert(alert.id),
          getIncidentActions(alert.id),
        ]);

      if (!detailResponse?.success) {
        throw new Error("Unable to load incident details.");
      }

      setSelected(detailResponse.data);

      if (actionResponse?.success) {
        setActions(actionResponse.data || []);
      } else {
        setActions([]);
      }
    } catch (err) {
      setError(getError(err));
    } finally {
      setDetailLoading(false);
    }
  };

  // ============================================
  // RECORD ANALYST ACTION
  // ============================================

  const submitAction = async (event) => {
    event.preventDefault();

    if (!selectedId || !notes.trim()) return;

    setActionLoading(true);
    setError("");

    try {
      const response = await createIncidentAction(
        selectedId,
        actionType,
        notes.trim(),
        actor.trim() || null
      );

      if (!response?.success) {
        throw new Error("The action was not confirmed by the API.");
      }

      setNotes("");

      const historyResponse = await getIncidentActions(selectedId);

      if (historyResponse?.success) {
        setActions(historyResponse.data || []);
      }
    } catch (err) {
      setError(getError(err));
    } finally {
      setActionLoading(false);
    }
  };

  // ============================================
  // UPDATE INCIDENT STATUS
  // ============================================

  const changeStatus = async (nextStatus) => {
    if (!selectedId || !selected) return;

    setStatusLoading(true);
    setError("");

    try {
      const response = await updateAlertStatus(
        selectedId,
        nextStatus
      );

      if (!response?.success) {
        throw new Error("Status update was not confirmed.");
      }

      const detailResponse = await getRiskAlert(selectedId);

      if (detailResponse?.success) {
        setSelected(detailResponse.data);
      }

      await loadIncidents();
    } catch (err) {
      setError(getError(err));
    } finally {
      setStatusLoading(false);
    }
  };

  // ============================================
  // SEARCH AND FILTER
  // ============================================

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();

    if (!term) return alerts;

    return alerts.filter((item) =>
      [
        item.id,
        item.event_id,
        item.severity,
        item.status,
        item.risk_score,
        ...(item.detectors_triggered || []),
        ...(item.reasons || []),
      ]
        .join(" ")
        .toLowerCase()
        .includes(term)
    );
  }, [alerts, search]);

  // ============================================
  // SUMMARY
  // ============================================

  const summary = useMemo(() => {
    return {
      open: alerts.filter((a) => a.status === "OPEN").length,
      acknowledged: alerts.filter(
        (a) => a.status === "ACKNOWLEDGED"
      ).length,
      resolved: alerts.filter(
        (a) => a.status === "RESOLVED"
      ).length,
      critical: alerts.filter(
        (a) => a.severity === "CRITICAL"
      ).length,
    };
  }, [alerts]);

  // ============================================
  // SELECTED INCIDENT DATA
  // ============================================

  const detail = selected || {};

  const detectors =
    detail.detectors_triggered ||
    detail.detector_sources ||
    [];

  const findings = Array.isArray(detail.findings)
    ? detail.findings
    : [];

  const reasons = Array.isArray(detail.reasons)
    ? detail.reasons
    : [];

  const remediation = getRemediation(
    detectors,
    findings,
    reasons
  );

  // ============================================
  // UI
  // ============================================

  return (
    <div className="min-h-screen bg-[#080812] px-4 py-5 text-[#e8e9f2] lg:px-7">
      <div className="mx-auto max-w-[1600px]">

        {/* HEADER */}

        <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
          <div>
            <button
              onClick={onBack}
              className="mb-3 inline-flex items-center gap-2 rounded-lg border border-[#3b3d50] px-3 py-2 text-xs text-slate-300 transition hover:bg-white/10"
            >
              <FiArrowLeft />
              Back to Dashboard
            </button>

            <h1 className="text-xl font-semibold">
              Incident Reports
            </h1>

            <p className="mt-1 text-xs text-slate-500">
              Investigate security incidents, document response
              actions and track resolution history.
            </p>
          </div>

          <button
            onClick={loadIncidents}
            disabled={loading}
            className="rounded-lg border border-[#3b3d50] px-3 py-2 text-xs transition hover:bg-white/5 disabled:opacity-50"
          >
            <FiRefreshCw
              className={`mr-2 inline ${loading ? "animate-spin" : ""}`}
            />
            Refresh incidents
          </button>
        </div>

        {/* ERROR */}

        {error && (
          <div className="mb-4 flex items-center justify-between gap-3 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
            <span>{error}</span>

            <button
              onClick={() => setError("")}
              aria-label="Dismiss error"
            >
              <FiX />
            </button>
          </div>
        )}

        {/* SUMMARY CARDS */}

        <section className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">

          <SummaryCard
            label="Open incidents"
            value={summary.open}
            icon={<FiAlertTriangle />}
            color="text-rose-400"
          />

          <SummaryCard
            label="Acknowledged"
            value={summary.acknowledged}
            icon={<FiActivity />}
            color="text-amber-400"
          />

          <SummaryCard
            label="Resolved"
            value={summary.resolved}
            icon={<FiCheckCircle />}
            color="text-emerald-400"
          />

          <SummaryCard
            label="Critical severity"
            value={summary.critical}
            icon={<FiShield />}
            color="text-rose-400"
          />

        </section>

        <div className="mb-4 text-[10px] text-slate-500">
          Showing {alerts.length} incidents on this page ·{" "}
          {total.toLocaleString()} matching records in total
        </div>

        {/* MAIN CONTENT */}

        <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1.1fr)_minmax(380px,0.9fr)]">

          {/* INCIDENT LIST */}

          <section className={panel}>

            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-sm font-semibold">
                Security Incidents
              </h2>

              <FiFileText className="text-blue-400" />
            </div>

            {/* FILTERS */}

            <div className="mb-4 flex flex-wrap gap-2">

              <div className="flex min-w-[160px] flex-1 items-center gap-2 rounded-lg border border-[#303342] bg-[#090a14] px-3">
                <FiSearch className="text-slate-500" />

                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search incidents..."
                  className="w-full bg-transparent py-2.5 text-xs outline-none placeholder:text-slate-600"
                />
              </div>

              <select
                value={severity}
                onChange={(e) => {
                  setSeverity(e.target.value);
                  setPage(0);
                }}
                className="rounded-lg border border-[#303342] bg-[#090a14] px-3 py-2 text-xs"
              >
                <option value="">All severities</option>

                {severities.map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>

              <select
                value={status}
                onChange={(e) => {
                  setStatus(e.target.value);
                  setPage(0);
                }}
                className="rounded-lg border border-[#303342] bg-[#090a14] px-3 py-2 text-xs"
              >
                <option value="">All statuses</option>

                {statuses.map((item) => (
                  <option key={item} value={item}>
                    {item}
                  </option>
                ))}
              </select>

            </div>

            {/* INCIDENT RECORDS */}

            {loading ? (
              <div className="py-16 text-center text-xs text-slate-500">
                Loading incident records...
              </div>
            ) : filtered.length === 0 ? (
              <div className="py-16 text-center">
                <FiShield className="mx-auto mb-3 text-3xl text-slate-600" />

                <p className="text-sm text-slate-400">
                  No incidents found.
                </p>

                <p className="mt-1 text-xs text-slate-600">
                  Try adjusting your filters.
                </p>
              </div>
            ) : (
              <div className="space-y-2">

                {filtered.map((item) => (
                  <button
                    key={item.id}
                    onClick={() => openIncident(item)}
                    className={`w-full rounded-lg border p-3 text-left transition ${
                      selectedId === item.id
                        ? "border-blue-500/50 bg-blue-500/10"
                        : "border-[#292b3b] bg-[#090a14] hover:border-[#454961]"
                    }`}
                  >

                    <div className="flex flex-wrap items-center justify-between gap-2">

                      <div className="min-w-0">
                        <p className="truncate text-xs font-semibold">
                          {item.event_id || `Alert #${item.id}`}
                        </p>

                        <p className="mt-1 text-[10px] text-slate-500">
                          Incident ID: {item.id}
                        </p>
                      </div>

                      <Badge value={item.severity} />

                    </div>

                    <div className="mt-3 flex flex-wrap items-center justify-between gap-2">

                      <div className="flex flex-wrap gap-2">
                        <Badge value={item.status} />

                        <span className="text-[10px] text-slate-500">
                          Risk: {item.risk_score ?? "—"}/100
                        </span>
                      </div>

                      <span className="text-[10px] text-slate-500">
                        {formatTime(
                          item.timestamp || item.created_at
                        )}
                      </span>

                    </div>

                    <div className="mt-2 text-[10px] text-slate-500">
                      Detectors:{" "}
                      {(item.detectors_triggered || []).join(", ") ||
                        "Not available"}
                    </div>

                  </button>
                ))}

              </div>
            )}

            {/* PAGINATION */}

            <div className="mt-4 flex items-center justify-between border-t border-[#292b3a] pt-3">

              <span className="text-[10px] text-slate-500">
                Page {page + 1}
              </span>

              <div className="flex gap-2">

                <button
                  disabled={page === 0 || loading}
                  onClick={() =>
                    setPage((p) => Math.max(0, p - 1))
                  }
                  className="rounded border border-[#3b3d50] px-3 py-1.5 text-xs disabled:opacity-30"
                >
                  Previous
                </button>

                <button
                  disabled={(page + 1) * pageSize >= total || loading}
                  onClick={() => setPage((p) => p + 1)}
                  className="rounded border border-[#3b3d50] px-3 py-1.5 text-xs disabled:opacity-30"
                >
                  Next
                </button>

              </div>
            </div>

          </section>

          {/* INVESTIGATION DETAILS */}

          <section className={panel}>

            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-sm font-semibold">
                Incident Investigation
              </h2>

              <FiActivity className="text-blue-400" />
            </div>

            {!selectedId ? (
              <div className="flex min-h-[400px] flex-col items-center justify-center text-center">
                <FiAlertTriangle className="mb-3 text-3xl text-slate-600" />

                <p className="text-sm text-slate-400">
                  Select an incident
                </p>

                <p className="mt-1 max-w-xs text-xs text-slate-600">
                  Choose an incident from the list to inspect its
                  evidence, remediation guidance and action history.
                </p>
              </div>
            ) : detailLoading ? (
              <div className="py-16 text-center text-xs text-slate-500">
                Loading incident details...
              </div>
            ) : selected ? (

              <div className="space-y-5">

                {/* INCIDENT IDENTITY */}

                <div className="rounded-lg border border-[#303342] bg-[#090a14] p-3">

                  <p className="text-[10px] text-slate-500">
                    INCIDENT IDENTIFIER
                  </p>

                  <p className="mt-1 break-all text-sm font-semibold">
                    {detail.event_id || `Alert #${detail.id}`}
                  </p>

                  <div className="mt-3 flex flex-wrap gap-2">
                    <Badge value={detail.severity} />
                    <Badge value={detail.status} />
                  </div>

                </div>

                {/* RISK DETAILS */}

                <div className="grid grid-cols-2 gap-2">

                  <div className="rounded-lg border border-[#303342] p-3">
                    <p className="text-[10px] text-slate-500">
                      Risk score
                    </p>

                    <p className="mt-1 text-2xl font-semibold">
                      {detail.risk_score ?? "—"}
                      <span className="text-xs text-slate-500">
                        {" "}/ 100
                      </span>
                    </p>
                  </div>

                  <div className="rounded-lg border border-[#303342] p-3">
                    <p className="text-[10px] text-slate-500">
                      Threat detected
                    </p>

                    <p className="mt-2 text-sm font-semibold">
                      {detail.threat_detected == null
                        ? "Not supplied"
                        : detail.threat_detected
                          ? "Yes"
                          : "No"}
                    </p>
                  </div>

                </div>

                {/* DETECTION SOURCES */}

                <div>
                  <h3 className="mb-2 text-xs font-semibold">
                    Detection sources
                  </h3>

                  <div className="flex flex-wrap gap-2">

                    {detectors.length ? (
                      detectors.map((item, index) => (
                        <span
                          key={`${item}-${index}`}
                          className="rounded-md border border-blue-500/20 bg-blue-500/10 px-2 py-1 text-[10px] text-blue-300"
                        >
                          {String(item)}
                        </span>
                      ))
                    ) : (
                      <p className="text-xs text-slate-500">
                        No detector information recorded.
                      </p>
                    )}

                  </div>
                </div>

                {/* EVIDENCE */}

                <div>
                  <h3 className="mb-2 text-xs font-semibold">
                    Detection evidence
                  </h3>

                  {findings.length ? (
                    <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-[#303342] bg-[#090a14] p-3 text-[10px] text-slate-300">
                      {JSON.stringify(findings, null, 2)}
                    </pre>
                  ) : (
                    <p className="text-xs text-slate-500">
                      No detailed findings recorded.
                    </p>
                  )}
                </div>

                {/* RISK REASONS */}

                <div>
                  <h3 className="mb-2 text-xs font-semibold">
                    Risk assessment reasons
                  </h3>

                  {reasons.length ? (
                    <ul className="space-y-2">
                      {reasons.map((reason, index) => (
                        <li
                          key={index}
                          className="rounded-md border border-[#303342] bg-[#090a14] p-2 text-xs text-slate-300"
                        >
                          {typeof reason === "string"
                            ? reason
                            : JSON.stringify(reason)}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-xs text-slate-500">
                      No risk reasons recorded.
                    </p>
                  )}
                </div>

                {/* REMEDIATION */}

                <div className="rounded-lg border border-blue-500/20 bg-blue-500/5 p-3">

                  <h3 className="mb-2 flex items-center gap-2 text-xs font-semibold text-blue-300">
                    <FiShield />
                    Recommended remediation
                  </h3>

                  <p className="mb-3 text-[10px] text-slate-500">
                    Suggested investigation and response guidance.
                    These actions have not been executed automatically.
                  </p>

                  <ul className="space-y-2">
                    {remediation.map((item, index) => (
                      <li
                        key={index}
                        className="flex gap-2 text-xs text-slate-300"
                      >
                        <span className="text-blue-400">
                          {index + 1}.
                        </span>

                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>

                </div>

                {/* INCIDENT STATUS */}

                <div className="border-t border-[#303342] pt-4">

                  <h3 className="mb-3 text-xs font-semibold">
                    Incident status
                  </h3>

                  <div className="flex flex-wrap gap-2">

                    {statuses.map((nextStatus) => (
                      <button
                        key={nextStatus}
                        disabled={
                          statusLoading ||
                          detail.status === nextStatus
                        }
                        onClick={() => changeStatus(nextStatus)}
                        className="rounded-lg border border-[#3b3d50] px-3 py-2 text-[10px] transition hover:bg-white/5 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        {nextStatus === "RESOLVED" && (
                          <FiCheckCircle className="mr-1 inline" />
                        )}

                        {statusLoading
                          ? "Updating..."
                          : nextStatus}
                      </button>
                    ))}

                  </div>

                </div>

                {/* RECORD ACTION */}

                <div className="border-t border-[#303342] pt-4">

                  <h3 className="mb-3 flex items-center gap-2 text-xs font-semibold">
                    <FiPlus className="text-blue-400" />
                    Record analyst action
                  </h3>

                  <form
                    onSubmit={submitAction}
                    className="space-y-3"
                  >

                    <div>
                      <label className="mb-1 block text-[10px] text-slate-400">
                        Action type
                      </label>

                      <select
                        value={actionType}
                        onChange={(e) =>
                          setActionType(e.target.value)
                        }
                        className="w-full rounded-lg border border-[#303342] bg-[#090a14] px-3 py-2.5 text-xs outline-none"
                      >
                        {actionTypes.map((item) => (
                          <option key={item} value={item}>
                            {item}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div>
                      <label className="mb-1 block text-[10px] text-slate-400">
                        Analyst name (optional)
                      </label>

                      <input
                        value={actor}
                        onChange={(e) =>
                          setActor(e.target.value)
                        }
                        maxLength={120}
                        placeholder="Enter analyst name"
                        className="w-full rounded-lg border border-[#303342] bg-[#090a14] px-3 py-2.5 text-xs outline-none placeholder:text-slate-600"
                      />
                    </div>

                    <div>
                      <label className="mb-1 block text-[10px] text-slate-400">
                        Action notes
                      </label>

                      <textarea
                        value={notes}
                        onChange={(e) =>
                          setNotes(e.target.value)
                        }
                        required
                        minLength={1}
                        maxLength={5000}
                        rows={4}
                        placeholder="Describe the investigation or action actually performed..."
                        className="w-full resize-y rounded-lg border border-[#303342] bg-[#090a14] px-3 py-2.5 text-xs outline-none placeholder:text-slate-600"
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={actionLoading || !notes.trim()}
                      className="w-full rounded-lg border border-blue-500/30 bg-blue-600/15 px-4 py-2.5 text-xs font-medium text-blue-300 transition hover:bg-blue-600/25 disabled:cursor-not-allowed disabled:opacity-40"
                    >
                      {actionLoading
                        ? "Recording action..."
                        : "Save incident action"}
                    </button>

                  </form>

                </div>

                {/* ACTION HISTORY */}

                <div className="border-t border-[#303342] pt-4">

                  <h3 className="mb-3 flex items-center gap-2 text-xs font-semibold">
                    <FiClock className="text-blue-400" />
                    Incident action history
                  </h3>

                  {actions.length === 0 ? (
                    <div className="rounded-lg border border-dashed border-[#343544] p-5 text-center">
                      <FiClock className="mx-auto mb-2 text-xl text-slate-600" />

                      <p className="text-xs text-slate-400">
                        No actions recorded yet.
                      </p>

                      <p className="mt-1 text-[10px] text-slate-600">
                        Recorded analyst actions will appear here.
                      </p>
                    </div>
                  ) : (
                    <div className="space-y-3">

                      {actions.map((item) => (
                        <div
                          key={item.id}
                          className="relative rounded-lg border border-[#303342] bg-[#090a14] p-3"
                        >

                          <div className="flex flex-wrap items-center justify-between gap-2">

                            <span className="text-[10px] font-semibold text-blue-300">
                              {item.action_type}
                            </span>

                            <span className="text-[9px] text-slate-500">
                              {formatTime(item.created_at)}
                            </span>

                          </div>

                          <p className="mt-2 whitespace-pre-wrap break-words text-xs text-slate-300">
                            {item.notes}
                          </p>

                          <p className="mt-2 flex items-center gap-1 text-[10px] text-slate-500">
                            <FiUser />
                            {item.actor || "Analyst not specified"}
                          </p>

                        </div>
                      ))}

                    </div>
                  )}

                </div>

              </div>

            ) : (
              <div className="py-12 text-center text-xs text-slate-500">
                Incident details are unavailable.
              </div>
            )}

          </section>

        </div>

        {/* FOOTER */}

        <footer className="mt-6 border-t border-[#252637] pt-4 text-center text-[9px] tracking-wide text-slate-600">
          DEEPSHIELD AI · INCIDENT MANAGEMENT
        </footer>

      </div>
    </div>
  );
}

// ============================================
// SUMMARY CARD
// ============================================

function SummaryCard({ label, value, icon, color }) {
  return (
    <div className={`${panel} flex min-h-[90px] items-center gap-3`}>
      <span
        className={`grid h-10 w-10 shrink-0 place-items-center rounded-full bg-[#171a2a] text-lg ${color}`}
      >
        {icon}
      </span>

      <div className="min-w-0">
        <p className="text-[10px] text-slate-500">
          {label}
        </p>

        <p className="mt-1 text-2xl font-semibold">
          {value}
        </p>
      </div>
    </div>
  );
}
