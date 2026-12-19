
import { useCallback, useEffect, useMemo, useState } from "react";
import { FiArrowLeft, FiRefreshCw, FiSearch, FiShield, FiAlertTriangle, FiClock, FiCheckCircle, FiActivity } from "react-icons/fi";
import { getRiskAlerts, getRiskAlert, updateAlertStatus } from "../services/api";

const panel = "rounded-xl border border-[#303342] bg-[#0d0e19] p-4";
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
  return <span className={`inline-flex rounded-full border px-2 py-1 text-[10px] ${styles[v] || "border-slate-600 text-slate-300"}`}>{v}</span>;
}

function displayTime(value) {
  if (!value) return "Not available";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? String(value) : date.toLocaleString();
}

function getError(error) {
  return error?.response?.data?.detail || error?.message || "Request failed.";
}

export default function SecurityAlerts({ onBack }) {
  const [alerts, setAlerts] = useState([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [selectedId, setSelectedId] = useState(null);
  const [selected, setSelected] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [actionLoading, setActionLoading] = useState(false);
  const [page, setPage] = useState(0);
  const pageSize = 20;

  const loadAlerts = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await getRiskAlerts({
        limit: pageSize,
        offset: page * pageSize,
        severity: severity || undefined,
        status: status || undefined,
      });
      if (!response?.success) throw new Error("The API did not return a successful response.");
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
    loadAlerts();
  }, [loadAlerts]);

  const openDetail = async (alert) => {
    const id = alert.id;
    if (id == null) return;
    setSelectedId(id);
    setSelected(null);
    setDetailLoading(true);
    try {
      const response = await getRiskAlert(id);
      if (!response?.success) throw new Error("Unable to retrieve alert details.");
      setSelected(response.data);
    } catch (err) {
      setError(getError(err));
    } finally {
      setDetailLoading(false);
    }
  };

  const changeStatus = async (nextStatus) => {
    if (selectedId == null) return;
    setActionLoading(true);
    setError("");
    try {
      const response = await updateAlertStatus(selectedId, nextStatus);
      if (!response?.success) throw new Error("The status update was not confirmed.");
      await loadAlerts();
      const detail = await getRiskAlert(selectedId);
      if (detail?.success) setSelected(detail.data);
    } catch (err) {
      setError(getError(err));
    } finally {
      setActionLoading(false);
    }
  };

  const filtered = useMemo(() => {
    const term = search.trim().toLowerCase();
    if (!term) return alerts;
    return alerts.filter((alert) => [
      alert.id,
      alert.event_id,
      alert.severity,
      alert.status,
      alert.risk_score,
      ...(alert.detectors_triggered || alert.detector_sources || []),
      ...(alert.reasons || []),
    ].join(" ").toLowerCase().includes(term));
  }, [alerts, search]);

  const detail = selected || {};
  const findings = Array.isArray(detail.findings) ? detail.findings : [];
  const reasons = Array.isArray(detail.reasons) ? detail.reasons : [];
  const detectors = detail.detectors_triggered || detail.detector_sources || [];

  return (
    <div className="min-h-screen bg-[#080812] px-4 py-5 text-[#e8e9f2] lg:px-7">
      <div className="mx-auto max-w-[1500px]">
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
  <div>
    <button
      onClick={onBack}
      className="mb-3 inline-flex items-center gap-2 rounded-lg border border-[#3b3d50] px-3 py-2 text-xs text-slate-300 transition hover:bg-white/10 hover:text-white"
    >
      <FiArrowLeft />
      Back to Dashboard
    </button>

    <h1 className="text-xl font-semibold">Security Alerts</h1>
    <p className="mt-1 text-xs text-slate-500">
      Investigate, prioritize and manage recorded security events.
    </p>
  </div>
          <button onClick={loadAlerts} disabled={loading} className="rounded-lg border border-[#3b3d50] px-3 py-2 text-xs hover:bg-white/5 disabled:opacity-50">
            <FiRefreshCw className={`mr-2 inline ${loading ? "animate-spin" : ""}`} />
            Refresh alerts
          </button>
        </div>

        {error && <div className="mb-4 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">{error}</div>}

        <div className="mb-4 grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div className={panel}><p className="text-xs text-slate-500">Alerts returned</p><p className="mt-2 text-2xl font-semibold">{alerts.length}</p></div>
          <div className={panel}><p className="text-xs text-slate-500">Total matching records</p><p className="mt-2 text-2xl font-semibold">{total.toLocaleString()}</p></div>
          <div className={panel}><p className="text-xs text-slate-500">Current page</p><p className="mt-2 text-2xl font-semibold">{page + 1}</p></div>
        </div>

        <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1.2fr)_minmax(360px,0.8fr)]">
          <section className={panel}>
            <div className="mb-4 flex flex-wrap gap-2">
              <div className="flex min-w-[180px] flex-1 items-center gap-2 rounded-lg border border-[#303342] bg-[#090a14] px-3">
                <FiSearch className="text-slate-500" />
                <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search this page..." className="w-full bg-transparent py-2.5 text-xs outline-none placeholder:text-slate-600" />
              </div>
              <select value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(0); }} className="rounded-lg border border-[#303342] bg-[#090a14] px-3 py-2 text-xs">
                <option value="">All severities</option>
                {severities.map((v) => <option key={v} value={v}>{v}</option>)}
              </select>
              <select value={status} onChange={(e) => { setStatus(e.target.value); setPage(0); }} className="rounded-lg border border-[#303342] bg-[#090a14] px-3 py-2 text-xs">
                <option value="">All statuses</option>
                {statuses.map((v) => <option key={v} value={v}>{v}</option>)}
              </select>
            </div>

            {loading ? (
              <p className="py-12 text-center text-xs text-slate-500">Loading security alerts...</p>
            ) : filtered.length === 0 ? (
              <div className="py-12 text-center">
                <FiShield className="mx-auto mb-3 text-2xl text-slate-600" />
                <p className="text-sm text-slate-400">No matching alerts found.</p>
                <p className="mt-1 text-xs text-slate-600">Try changing the filters or search term.</p>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[620px] text-left text-xs">
                  <thead className="text-[10px] uppercase text-slate-500">
                    <tr className="border-b border-[#292b3a]">
                      <th className="px-2 py-3">Alert</th>
                      <th className="px-2 py-3">Risk</th>
                      <th className="px-2 py-3">Severity</th>
                      <th className="px-2 py-3">Status</th>
                      <th className="px-2 py-3">Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map((alert) => (
                      <tr key={alert.id} onClick={() => openDetail(alert)} className={`cursor-pointer border-b border-[#202231] hover:bg-white/[0.03] ${selectedId === alert.id ? "bg-blue-500/10" : ""}`}>
                        <td className="max-w-[180px] px-2 py-3">
                          <p className="truncate font-medium">{alert.event_id || `Alert #${alert.id}`}</p>
                          <p className="mt-1 text-[10px] text-slate-500">ID: {alert.id}</p>
                        </td>
                        <td className="px-2 py-3 font-semibold">{alert.risk_score ?? "—"}/100</td>
                        <td className="px-2 py-3"><Badge value={alert.severity} /></td>
                        <td className="px-2 py-3"><Badge value={alert.status} /></td>
                        <td className="whitespace-nowrap px-2 py-3 text-slate-400">{displayTime(alert.timestamp || alert.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <div className="mt-4 flex items-center justify-between border-t border-[#292b3a] pt-3">
              <span className="text-[10px] text-slate-500">Showing page {page + 1} · {pageSize} records per page</span>
              <div className="flex gap-2">
                <button disabled={page === 0 || loading} onClick={() => setPage((p) => Math.max(0, p - 1))} className="rounded border border-[#3b3d50] px-3 py-1.5 text-xs disabled:opacity-30">Previous</button>
                <button disabled={(page + 1) * pageSize >= total || loading} onClick={() => setPage((p) => p + 1)} className="rounded border border-[#3b3d50] px-3 py-1.5 text-xs disabled:opacity-30">Next</button>
              </div>
            </div>
          </section>

          <section className={panel}>
            <div className="mb-4 flex items-center justify-between">
              <h2 className="text-sm font-semibold">Incident Investigation</h2>
              <FiActivity className="text-blue-400" />
            </div>

            {!selectedId ? (
              <div className="flex min-h-[350px] flex-col items-center justify-center text-center">
                <FiAlertTriangle className="mb-3 text-3xl text-slate-600" />
                <p className="text-sm text-slate-400">Select an alert to investigate</p>
                <p className="mt-1 max-w-xs text-xs text-slate-600">Choose an event from the alert table to inspect its stored evidence and risk assessment.</p>
              </div>
            ) : detailLoading ? (
              <p className="py-16 text-center text-xs text-slate-500">Loading alert details...</p>
            ) : selected ? (
              <div className="space-y-4">
                <div className="rounded-lg border border-[#303342] bg-[#090a14] p-3">
                  <p className="text-[10px] text-slate-500">EVENT IDENTIFIER</p>
                  <p className="mt-1 break-all text-sm font-semibold">{detail.event_id || `Alert #${detail.id || selectedId}`}</p>
                  <div className="mt-3 flex flex-wrap gap-2"><Badge value={detail.severity} /><Badge value={detail.status} /></div>
                </div>

                <div className="grid grid-cols-2 gap-2">
                  <div className="rounded-lg border border-[#303342] p-3"><p className="text-[10px] text-slate-500">Risk score</p><p className="mt-1 text-2xl font-semibold">{detail.risk_score ?? "—"}<span className="text-xs text-slate-500"> / 100</span></p></div>
                  <div className="rounded-lg border border-[#303342] p-3"><p className="text-[10px] text-slate-500">Threat detected</p><p className="mt-2 text-sm font-semibold">{detail.threat_detected == null ? "Not supplied" : detail.threat_detected ? "Yes" : "No"}</p></div>
                </div>

                <div>
                  <h3 className="mb-2 text-xs font-semibold text-slate-300">Detection sources</h3>
                  <div className="flex flex-wrap gap-2">{detectors.length ? detectors.map((item, index) => <span key={`${item}-${index}`} className="rounded-md border border-blue-500/20 bg-blue-500/10 px-2 py-1 text-[10px] text-blue-300">{String(item)}</span>) : <p className="text-xs text-slate-500">No detector source data recorded.</p>}</div>
                </div>

                <div>
                  <h3 className="mb-2 text-xs font-semibold text-slate-300">Risk reasons</h3>
                  {reasons.length ? <ul className="space-y-2">{reasons.map((reason, index) => <li key={index} className="rounded-md border border-[#303342] bg-[#090a14] p-2 text-xs text-slate-300">{typeof reason === "string" ? reason : JSON.stringify(reason)}</li>)}</ul> : <p className="text-xs text-slate-500">No reason details recorded.</p>}
                </div>

                <div>
                  <h3 className="mb-2 text-xs font-semibold text-slate-300">Findings</h3>
                  {findings.length ? <pre className="max-h-56 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-[#303342] bg-[#090a14] p-3 text-[10px] text-slate-300">{JSON.stringify(findings, null, 2)}</pre> : <p className="text-xs text-slate-500">No detailed findings recorded.</p>}
                </div>

                <div className="space-y-1 text-[10px] text-slate-500">
                  <p><FiClock className="mr-1 inline" />Created: {displayTime(detail.created_at)}</p>
                  <p>Last updated: {displayTime(detail.updated_at)}</p>
                  {detail.corroboration_bonus != null && <p>Corroboration bonus: {detail.corroboration_bonus}</p>}
                </div>

                <div className="border-t border-[#303342] pt-4">
                  <h3 className="mb-2 text-xs font-semibold">Incident status</h3>
                  <div className="flex flex-wrap gap-2">
                    {statuses.map((nextStatus) => (
                      <button key={nextStatus} disabled={actionLoading || detail.status === nextStatus} onClick={() => changeStatus(nextStatus)} className="rounded-lg border border-[#3b3d50] px-3 py-2 text-[10px] hover:bg-white/5 disabled:cursor-not-allowed disabled:opacity-40">
                        {nextStatus === "RESOLVED" && <FiCheckCircle className="mr-1 inline" />}
                        {actionLoading ? "Updating..." : nextStatus}
                      </button>
                    ))}
                  </div>
                  <p className="mt-2 text-[10px] text-slate-600">Status changes are sent to the backend alert API.</p>
                </div>
              </div>
            ) : (
              <p className="py-12 text-center text-xs text-slate-500">Alert details are unavailable.</p>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
