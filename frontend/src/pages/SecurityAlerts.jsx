
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  FiArrowLeft,
  FiRefreshCw,
  FiSearch,
  FiShield,
  FiAlertTriangle,
  FiClock,
  FiCheckCircle,
  FiActivity,
  FiPlus,
  FiMessageSquare,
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

const severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
const statuses = ["OPEN", "ACKNOWLEDGED", "RESOLVED"];

function Badge({ value }) {
  const v = String(value || "UNKNOWN").toUpperCase();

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
      className={`inline-flex rounded-full border px-2 py-1 text-[10px] font-semibold ${
        styles[v] || "border-slate-600 text-slate-300"
      }`}
    >
      {v}
    </span>
  );
}

function displayTime(value) {
  if (!value) return "Not available";

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? String(value)
    : date.toLocaleString();
}

function getError(error) {
  return (
    error?.response?.data?.detail ||
    error?.message ||
    "Request failed."
  );
}

function extractItems(response) {
  const data = response?.data;

  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.alerts)) return data.alerts;
  if (Array.isArray(data?.results)) return data.results;

  return [];
}

function extractActions(response) {
  const data = response?.data;

  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.items)) return data.items;
  if (Array.isArray(data?.actions)) return data.actions;

  return [];
}

export default function SecurityAlerts({ onBack }) {
  const [alerts, setAlerts] = useState([]);
  const [total, setTotal] = useState(0);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");

  const [page, setPage] = useState(0);
  const pageSize = 20;

  const [selectedId, setSelectedId] = useState(null);
  const [selected, setSelected] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);

  const [actions, setActions] = useState([]);
  const [actionsLoading, setActionsLoading] = useState(false);

  const [actionType, setActionType] = useState("INVESTIGATION_NOTE");
  const [actionNotes, setActionNotes] = useState("");
  const [actionLoading, setActionLoading] = useState(false);
  const [actionError, setActionError] = useState("");
  const [actionSuccess, setActionSuccess] = useState("");

  const requestRef = useRef(0);
  const detailRequestRef = useRef(0);

  const loadAlerts = useCallback(async () => {
    const requestId = ++requestRef.current;

    setLoading(true);
    setError("");

    try {
      const response = await getRiskAlerts({
        limit: pageSize,
        offset: page * pageSize,
        severity: severity || undefined,
        status: status || undefined,
      });

      if (response?.success === false) {
        throw new Error(response.message || "Unable to load alerts.");
      }

      if (requestId !== requestRef.current) return;

      const items = extractItems(response);

      setAlerts(items);
      setTotal(
        Number(
          response?.data?.total ??
          response?.data?.count ??
          items.length
        )
      );
    } catch (err) {
      if (requestId !== requestRef.current) return;

      setError(getError(err));
      setAlerts([]);
      setTotal(0);
    } finally {
      if (requestId === requestRef.current) {
        setLoading(false);
      }
    }
  }, [page, severity, status]);

  useEffect(() => {
    loadAlerts();

    return () => {
      requestRef.current += 1;
    };
  }, [loadAlerts]);

  const openDetail = async (alert) => {
    const id = alert?.id ?? alert?.alert_id;

    if (id === undefined || id === null) return;

    const requestId = ++detailRequestRef.current;

    setSelectedId(id);
    setSelected(null);
    setActions([]);
    setDetailLoading(true);
    setActionError("");
    setActionSuccess("");

    try {
      const response = await getRiskAlert(id);

      if (requestId !== detailRequestRef.current) return;

      if (response?.success === false) {
        throw new Error(response.message || "Unable to load alert details.");
      }

      setSelected(response?.data ?? response);
    } catch (err) {
      if (requestId !== detailRequestRef.current) return;
      setActionError(getError(err));
    } finally {
      if (requestId === detailRequestRef.current) {
        setDetailLoading(false);
      }
    }

    setActionsLoading(true);

    try {
      const response = await getIncidentActions(id);

      if (requestId !== detailRequestRef.current) return;

      if (response?.success === false) {
        throw new Error(response.message || "Unable to load incident actions.");
      }

      setActions(extractActions(response));
    } catch (err) {
      if (requestId === detailRequestRef.current) {
        setActionError(getError(err));
      }
    } finally {
      if (requestId === detailRequestRef.current) {
        setActionsLoading(false);
      }
    }
  };

  const changeStatus = async (nextStatus) => {
    if (selectedId === null) return;

    setActionLoading(true);
    setActionError("");
    setActionSuccess("");

    try {
      const response = await updateAlertStatus(
        selectedId,
        nextStatus
      );

      if (response?.success === false) {
        throw new Error(response.message || "Status update failed.");
      }

      setActionSuccess(`Alert status updated to ${nextStatus}.`);

      await loadAlerts();

      const detailResponse = await getRiskAlert(selectedId);
      setSelected(detailResponse?.data ?? detailResponse);
    } catch (err) {
      setActionError(getError(err));
    } finally {
      setActionLoading(false);
    }
  };

  const submitIncidentAction = async () => {
    if (selectedId === null) return;

    if (!actionNotes.trim()) {
      setActionError("Please enter investigation notes.");
      return;
    }

    setActionLoading(true);
    setActionError("");
    setActionSuccess("");

    try {
      const response = await createIncidentAction(
        selectedId,
        actionType,
        actionNotes.trim()
      );

      if (response?.success === false) {
        throw new Error(response.message || "Unable to save incident action.");
      }

      setActionNotes("");
      setActionSuccess("Investigation action recorded successfully.");

      const actionResponse = await getIncidentActions(selectedId);
      setActions(extractActions(actionResponse));
    } catch (err) {
      setActionError(getError(err));
    } finally {
      setActionLoading(false);
    }
  };

  const filtered = useMemo(() => {
    const query = search.trim().toLowerCase();

    if (!query) return alerts;

    return alerts.filter((alert) => {
      const searchable = [
        alert.id,
        alert.alert_id,
        alert.event_id,
        alert.severity,
        alert.status,
        alert.risk_score,
        ...(alert.detectors_triggered || []),
        ...(alert.reasons || []),
      ]
        .flat()
        .join(" ")
        .toLowerCase();

      return searchable.includes(query);
    });
  }, [alerts, search]);

  const detail = selected?.alert ?? selected?.data ?? selected;

  const findings = Array.isArray(detail?.findings)
    ? detail.findings
    : [];

  const reasons = Array.isArray(detail?.reasons)
    ? detail.reasons
    : [];

  const detectors = Array.isArray(detail?.detectors_triggered)
    ? detail.detectors_triggered
    : [];

  const pageCount = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="min-h-screen bg-[#080914] p-4 text-slate-200 md:p-6">
      <div className="mx-auto max-w-[1600px]">

        {/* Header */}
        <div className="mb-6 flex flex-wrap items-center justify-between gap-4">
          <div>
            <button
              onClick={onBack}
              className="mb-3 flex items-center gap-2 text-sm text-slate-400 hover:text-white"
            >
              <FiArrowLeft /> Back to Dashboard
            </button>

            <h1 className="flex items-center gap-3 text-2xl font-bold text-white">
              <FiShield className="text-cyan-400" />
              Security Alert Management
            </h1>

            <p className="mt-1 text-sm text-slate-400">
              Investigate, manage and document detected security events.
            </p>
          </div>

          <button
            onClick={loadAlerts}
            disabled={loading}
            className="flex items-center gap-2 rounded-lg border border-[#303342] bg-[#141625] px-4 py-2 text-sm hover:bg-[#202338] disabled:opacity-50"
          >
            <FiRefreshCw className={loading ? "animate-spin" : ""} />
            Refresh Alerts
          </button>
        </div>

        {/* Summary */}
        <div className="mb-5 grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div className={panel}>
            <div className="flex items-center justify-between">
              <p className="text-sm text-slate-400">Alerts Returned</p>
              <FiAlertTriangle className="text-orange-400" />
            </div>
            <p className="mt-3 text-3xl font-bold text-white">
              {alerts.length}
            </p>
          </div>

          <div className={panel}>
            <div className="flex items-center justify-between">
              <p className="text-sm text-slate-400">Total Matching Records</p>
              <FiActivity className="text-cyan-400" />
            </div>
            <p className="mt-3 text-3xl font-bold text-white">
              {total}
            </p>
          </div>

          <div className={panel}>
            <div className="flex items-center justify-between">
              <p className="text-sm text-slate-400">Current Page</p>
              <FiClock className="text-purple-400" />
            </div>
            <p className="mt-3 text-3xl font-bold text-white">
              {page + 1} / {pageCount}
            </p>
          </div>
        </div>

        {/* Filters */}
        <div className={`${panel} mb-5`}>
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div className="relative">
              <FiSearch className="absolute left-3 top-3.5 text-slate-500" />
              <input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search alerts on this page..."
                className="w-full rounded-lg border border-[#303342] bg-[#080914] py-3 pl-10 pr-3 text-sm outline-none focus:border-cyan-500"
              />
            </div>

            <select
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value);
                setPage(0);
              }}
              className="rounded-lg border border-[#303342] bg-[#080914] px-3 py-3 text-sm outline-none"
            >
              <option value="">All Severities</option>
              {severities.map((item) => (
                <option key={item} value={item}>{item}</option>
              ))}
            </select>

            <select
              value={status}
              onChange={(e) => {
                setStatus(e.target.value);
                setPage(0);
              }}
              className="rounded-lg border border-[#303342] bg-[#080914] px-3 py-3 text-sm outline-none"
            >
              <option value="">All Statuses</option>
              {statuses.map((item) => (
                <option key={item} value={item}>{item}</option>
              ))}
            </select>
          </div>
        </div>

        {error && (
          <div className="mb-4 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-300">
            {error}
          </div>
        )}

        {/* Main content */}
        <div className="grid grid-cols-1 gap-5 xl:grid-cols-[1.2fr_0.8fr]">

          {/* Alert table */}
          <div className={panel}>
            <h2 className="mb-4 text-lg font-semibold text-white">
              Detected Security Alerts
            </h2>

            {loading ? (
              <div className="py-12 text-center text-slate-400">
                Loading security alerts...
              </div>
            ) : filtered.length === 0 ? (
              <div className="py-12 text-center text-slate-400">
                No matching alerts found.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[650px] text-left text-sm">
                  <thead className="border-b border-[#303342] text-xs text-slate-500">
                    <tr>
                      <th className="px-3 py-3">Alert ID</th>
                      <th className="px-3 py-3">Risk</th>
                      <th className="px-3 py-3">Severity</th>
                      <th className="px-3 py-3">Status</th>
                      <th className="px-3 py-3">Timestamp</th>
                    </tr>
                  </thead>

                  <tbody>
                    {filtered.map((alert) => {
                      const id = alert.id ?? alert.alert_id;

                      return (
                        <tr
                          key={id}
                          onClick={() => openDetail(alert)}
                          className={`cursor-pointer border-b border-[#252738] transition hover:bg-[#191b2b] ${
                            selectedId === id ? "bg-[#191b2b]" : ""
                          }`}
                        >
                          <td className="px-3 py-4 font-mono text-xs text-cyan-300">
                            {alert.event_id || `#${id}`}
                          </td>

                          <td className="px-3 py-4 font-semibold">
                            {Number(alert.risk_score ?? 0).toFixed(1)}
                          </td>

                          <td className="px-3 py-4">
                            <Badge value={alert.severity} />
                          </td>

                          <td className="px-3 py-4">
                            <Badge value={alert.status} />
                          </td>

                          <td className="px-3 py-4 text-xs text-slate-400">
                            {displayTime(alert.timestamp || alert.created_at)}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            {/* Pagination */}
            <div className="mt-5 flex items-center justify-between border-t border-[#303342] pt-4">
              <span className="text-xs text-slate-500">
                Page {page + 1} of {pageCount}
              </span>

              <div className="flex gap-2">
                <button
                  disabled={page === 0 || loading}
                  onClick={() => setPage((p) => Math.max(0, p - 1))}
                  className="rounded-lg border border-[#303342] px-3 py-2 text-xs disabled:opacity-30"
                >
                  Previous
                </button>

                <button
                  disabled={page + 1 >= pageCount || loading}
                  onClick={() => setPage((p) => p + 1)}
                  className="rounded-lg border border-[#303342] px-3 py-2 text-xs disabled:opacity-30"
                >
                  Next
                </button>
              </div>
            </div>
          </div>

          {/* Investigation panel */}
          <div className={panel}>
            <h2 className="mb-4 flex items-center gap-2 text-lg font-semibold text-white">
              <FiShield className="text-cyan-400" />
              Incident Investigation
            </h2>

            {!selectedId ? (
              <div className="flex min-h-[250px] flex-col items-center justify-center text-center text-slate-500">
                <FiAlertTriangle className="mb-3 text-3xl" />
                <p>Select an alert to investigate.</p>
              </div>
            ) : detailLoading ? (
              <div className="py-12 text-center text-slate-400">
                Loading alert details...
              </div>
            ) : !detail ? (
              <div className="py-12 text-center text-slate-400">
                Alert details could not be loaded.
              </div>
            ) : (
              <div className="space-y-5">

                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs text-cyan-300">
                    {detail.event_id || `Alert #${selectedId}`}
                  </span>
                  <Badge value={detail.severity} />
                </div>

                <div className="grid grid-cols-2 gap-3">
                  <div className="rounded-lg bg-[#151726] p-3">
                    <p className="text-xs text-slate-500">Risk Score</p>
                    <p className="mt-1 text-2xl font-bold text-white">
                      {Number(detail.risk_score ?? 0).toFixed(1)}
                      <span className="text-sm text-slate-500">/100</span>
                    </p>
                  </div>

                  <div className="rounded-lg bg-[#151726] p-3">
                    <p className="text-xs text-slate-500">Alert Status</p>
                    <div className="mt-2">
                      <Badge value={detail.status} />
                    </div>
                  </div>
                </div>

                <div>
                  <h3 className="mb-2 text-sm font-semibold text-white">
                    Threat Assessment
                  </h3>
                  <p className="text-sm text-slate-400">
                    Threat detected:{" "}
                    <span className={detail.threat_detected ? "text-rose-300" : "text-emerald-300"}>
                      {detail.threat_detected ? "Yes" : "No"}
                    </span>
                  </p>
                </div>

                <div>
                  <h3 className="mb-2 text-sm font-semibold text-white">
                    Detection Sources
                  </h3>
                  <div className="flex flex-wrap gap-2">
                    {detectors.length ? (
                      detectors.map((detector, index) => (
                        <span
                          key={`${detector}-${index}`}
                          className="rounded-md border border-cyan-500/20 bg-cyan-500/10 px-2 py-1 text-xs text-cyan-300"
                        >
                          {String(detector)}
                        </span>
                      ))
                    ) : (
                      <span className="text-xs text-slate-500">
                        No detector information available.
                      </span>
                    )}
                  </div>
                </div>

                <div>
                  <h3 className="mb-2 text-sm font-semibold text-white">
                    Risk Reasons
                  </h3>
                  {reasons.length ? (
                    <ul className="space-y-2">
                      {reasons.map((reason, index) => (
                        <li
                          key={index}
                          className="rounded-lg bg-[#151726] p-3 text-xs text-slate-300"
                        >
                          {typeof reason === "string"
                            ? reason
                            : JSON.stringify(reason)}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="text-xs text-slate-500">
                      No risk reasons available.
                    </p>
                  )}
                </div>

                <div>
                  <h3 className="mb-2 text-sm font-semibold text-white">
                    Detection Evidence
                  </h3>

                  <pre className="max-h-64 overflow-auto rounded-lg bg-[#080914] p-3 text-xs text-slate-400">
                    {JSON.stringify(
                      findings.length ? findings : detail.findings ?? {},
                      null,
                      2
                    )}
                  </pre>
                </div>

                <div className="text-xs text-slate-500">
                  <p>Created: {displayTime(detail.created_at || detail.timestamp)}</p>
                  <p className="mt-1">Updated: {displayTime(detail.updated_at)}</p>
                  <p className="mt-1">
                    Corroboration bonus: {detail.corroboration_bonus ?? 0}
                  </p>
                </div>

                {/* Status management */}
                <div className="border-t border-[#303342] pt-4">
                  <h3 className="mb-3 text-sm font-semibold text-white">
                    Manage Alert Status
                  </h3>

                  <div className="flex flex-wrap gap-2">
                    {statuses.map((item) => (
                      <button
                        key={item}
                        disabled={
                          actionLoading ||
                          String(detail.status).toUpperCase() === item
                        }
                        onClick={() => changeStatus(item)}
                        className="rounded-lg border border-[#303342] px-3 py-2 text-xs hover:border-cyan-500 disabled:cursor-not-allowed disabled:opacity-40"
                      >
                        {item}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Incident action history */}
                <div className="border-t border-[#303342] pt-4">
                  <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-white">
                    <FiMessageSquare className="text-cyan-400" />
                    Investigation Action History
                  </h3>

                  {actionsLoading ? (
                    <p className="text-xs text-slate-500">
                      Loading investigation history...
                    </p>
                  ) : actions.length === 0 ? (
                    <p className="text-xs text-slate-500">
                      No investigation actions recorded yet.
                    </p>
                  ) : (
                    <div className="space-y-3">
                      {actions.map((action, index) => (
                        <div
                          key={action.id ?? index}
                          className="rounded-lg border border-[#303342] bg-[#111321] p-3"
                        >
                          <div className="flex flex-wrap justify-between gap-2">
                            <span className="text-xs font-semibold text-cyan-300">
                              {action.action_type || action.type || "Investigation Action"}
                            </span>
                            <span className="text-[10px] text-slate-500">
                              {displayTime(action.timestamp || action.created_at)}
                            </span>
                          </div>

                          <p className="mt-2 whitespace-pre-wrap text-xs text-slate-300">
                            {action.notes || action.description || "No notes provided."}
                          </p>

                          {action.actor && (
                            <p className="mt-2 text-[10px] text-slate-500">
                              Analyst: {action.actor}
                            </p>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Add investigation action */}
                <div className="border-t border-[#303342] pt-4">
                  <h3 className="mb-3 text-sm font-semibold text-white">
                    Record Investigation Action
                  </h3>

                  <select
                    value={actionType}
                    onChange={(e) => setActionType(e.target.value)}
                    className="mb-3 w-full rounded-lg border border-[#303342] bg-[#080914] px-3 py-2 text-sm outline-none"
                  >
                    <option value="INVESTIGATION_NOTE">Investigation Note</option>
                    <option value="ESCALATED">Escalated</option>
                    <option value="FALSE_POSITIVE">False Positive</option>
                    <option value="CONTAINMENT">Containment</option>
                    <option value="REMEDIATION">Remediation</option>
                  </select>

                  <textarea
                    value={actionNotes}
                    onChange={(e) => setActionNotes(e.target.value)}
                    rows={4}
                    placeholder="Enter investigation notes and actions taken..."
                    className="w-full resize-y rounded-lg border border-[#303342] bg-[#080914] p-3 text-sm outline-none focus:border-cyan-500"
                  />

                  <button
                    onClick={submitIncidentAction}
                    disabled={actionLoading || !actionNotes.trim()}
                    className="mt-3 flex items-center gap-2 rounded-lg bg-cyan-600 px-4 py-2 text-sm font-semibold text-white hover:bg-cyan-500 disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    <FiPlus />
                    Save Investigation Action
                  </button>
                </div>

                {actionError && (
                  <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
                    {actionError}
                  </div>
                )}

                {actionSuccess && (
                  <div className="flex items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300">
                    <FiCheckCircle />
                    {actionSuccess}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
