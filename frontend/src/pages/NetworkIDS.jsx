
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  FiActivity,
  FiAlertTriangle,
  FiRefreshCw,
  FiPlay,
  FiSquare,
  FiShield,
  FiWifi,
  FiDatabase,
  FiClock,
  FiArrowLeft,
  FiSearch,
  FiChevronDown,
  FiChevronRight,
  FiX,
} from "react-icons/fi";

import {
  getNidsStatus,
  getNidsFlows,
  getNidsAlerts,
  startNids,
  stopNids,
} from "../services/api";

const panel = "rounded-xl border border-slate-800 bg-[#0d1422] p-5";

function unwrap(response, fallback) {
  return response?.success ? response.data : fallback;
}

function protocolName(protocol) {
  const value = String(protocol).toUpperCase();

  if (value === "6" || value === "TCP") return "TCP";
  if (value === "17" || value === "UDP") return "UDP";
  if (value === "1" || value === "ICMP") return "ICMP";

  return value || "OTHER";
}

function formatBytes(bytes) {
  const value = Number(bytes ?? 0);

  if (value < 1024) return `${value.toFixed(0)} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(2)} KB`;
  if (value < 1024 * 1024 * 1024)
    return `${(value / (1024 * 1024)).toFixed(2)} MB`;

  return `${(value / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatDuration(seconds) {
  const value = Number(seconds ?? 0);

  if (value < 1) return `${(value * 1000).toFixed(0)} ms`;
  if (value < 60) return `${value.toFixed(2)} sec`;

  const minutes = Math.floor(value / 60);
  const remainingSeconds = Math.floor(value % 60);

  return `${minutes}m ${remainingSeconds}s`;
}

function formatTime(value) {
  if (!value) return "N/A";

  const date = new Date(value);

  return Number.isNaN(date.getTime())
    ? "N/A"
    : date.toLocaleString();
}

function flowKey(flow, index) {
  return [
    flow.src_ip,
    flow.src_port,
    flow.dst_ip,
    flow.dst_port,
    flow.protocol,
    flow.first_seen,
    index,
  ].join("-");
}

function Metric({ title, value, icon: Icon, color }) {
  return (
    <div className={panel}>
      <div className="flex items-center justify-between">
        <p className="text-sm text-slate-400">{title}</p>
        <Icon className={`text-xl ${color}`} />
      </div>

      <p className="mt-4 text-3xl font-semibold text-white">
        {value}
      </p>
    </div>
  );
}

function EmptyState({ message }) {
  return (
    <div className="rounded-lg border border-dashed border-slate-800 bg-[#080e19] px-4 py-12 text-center">
      <FiActivity className="mx-auto text-3xl text-slate-600" />
      <p className="mt-3 text-sm text-slate-400">{message}</p>
    </div>
  );
}

function DetailItem({ label, value }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-[#080e19] p-3">
      <p className="text-xs text-slate-500">{label}</p>
      <p className="mt-1 break-all text-sm font-medium text-slate-200">
        {value ?? "N/A"}
      </p>
    </div>
  );
}

function FlowDetails({ flow }) {
  const fields = [
    ["First Seen", formatTime(flow.first_seen)],
    ["Last Seen", formatTime(flow.last_seen)],
    ["Duration", formatDuration(flow.duration_seconds)],
    ["Total Packets", flow.packet_count],
    ["Total Bytes", formatBytes(flow.byte_count)],
    ["Average Packet Size", `${Number(flow.average_packet_size ?? 0).toFixed(2)} bytes`],
    ["Packets / Second", Number(flow.packets_per_second ?? 0).toFixed(3)],
    ["Bytes / Second", formatBytes(flow.bytes_per_second)],
    ["Forward Packets", flow.forward_packet_count],
    ["Reverse Packets", flow.reverse_packet_count],
    ["Forward Bytes", formatBytes(flow.forward_byte_count)],
    ["Reverse Bytes", formatBytes(flow.reverse_byte_count)],
    ["Forward / Reverse Byte Ratio", flow.forward_reverse_byte_ratio],
    ["Forward / Reverse Packet Ratio", flow.forward_reverse_packet_ratio],
    ["SYN", flow.syn_count],
    ["SYN-ACK", flow.syn_ack_count],
    ["ACK", flow.ack_count],
    ["FIN", flow.fin_count],
    ["RST", flow.rst_count],
    ["PSH", flow.psh_count],
    ["URG", flow.urg_count],
    ["ECE", flow.ece_count],
    ["CWR", flow.cwr_count],
  ];

  return (
    <div className="border-t border-slate-800 bg-[#0a1220] p-4">
      <div className="mb-3 flex items-center justify-between">
        <h4 className="text-sm font-semibold text-cyan-300">
          Flow Investigation Details
        </h4>
        <span className="text-xs text-slate-500">
          Backend flow metadata
        </span>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4">
        {fields.map(([label, value]) => (
          <DetailItem key={label} label={label} value={value} />
        ))}
      </div>
    </div>
  );
}

function AlertCard({ alert, index }) {
  const [expanded, setExpanded] = useState(false);

  return (
    <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#080e19]">
      <button
        type="button"
        onClick={() => setExpanded((previous) => !previous)}
        className="flex w-full items-center justify-between gap-3 p-4 text-left hover:bg-slate-800/40"
      >
        <div className="flex items-center gap-3">
          <FiAlertTriangle className="shrink-0 text-rose-400" />
          <div>
            <p className="text-sm font-medium text-slate-200">
              {alert.alert_type || alert.category || `NIDS Alert ${index + 1}`}
            </p>
            <p className="mt-1 text-xs text-slate-500">
              {alert.severity || "Severity not provided"} ·{" "}
              {alert.source || "NIDS"}
            </p>
          </div>
        </div>

        {expanded ? (
          <FiChevronDown className="shrink-0 text-slate-400" />
        ) : (
          <FiChevronRight className="shrink-0 text-slate-400" />
        )}
      </button>

      {expanded && (
        <div className="border-t border-slate-800 p-4">
          <pre className="max-h-72 overflow-auto whitespace-pre-wrap break-words text-xs leading-5 text-slate-400">
            {JSON.stringify(alert, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
}

export default function NetworkIDS({ onBack }) {
  const [status, setStatus] = useState(null);
  const [flows, setFlows] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [error, setError] = useState("");
  const [lastUpdated, setLastUpdated] = useState(null);

  const [search, setSearch] = useState("");
  const [protocolFilter, setProtocolFilter] = useState("ALL");
  const [sortBy, setSortBy] = useState("packet_count");
  const [sortDirection, setSortDirection] = useState("desc");
  const [expandedFlow, setExpandedFlow] = useState(null);

  const requestInProgress = useRef(false);

  const loadData = useCallback(async (showLoading = false) => {
    if (requestInProgress.current) return;

    requestInProgress.current = true;

    if (showLoading) setLoading(true);

    try {
      const [statusResponse, flowResponse, alertResponse] =
        await Promise.all([
          getNidsStatus(),
          getNidsFlows(),
          getNidsAlerts(),
        ]);

      if (!statusResponse?.success) {
        throw new Error("Unable to retrieve NIDS status.");
      }

      if (!flowResponse?.success) {
        throw new Error("Unable to retrieve network flows.");
      }

      if (!alertResponse?.success) {
        throw new Error("Unable to retrieve NIDS alerts.");
      }

      setStatus(unwrap(statusResponse, null));
      setFlows(unwrap(flowResponse, []) || []);
      setAlerts(unwrap(alertResponse, []) || []);
      setError("");
      setLastUpdated(new Date());
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err.message ||
          "Unable to retrieve NIDS information."
      );
    } finally {
      requestInProgress.current = false;
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData(true);

    const interval = window.setInterval(() => {
      loadData(false);
    }, 5000);

    return () => window.clearInterval(interval);
  }, [loadData]);

  const handleAction = async (action) => {
    setActionLoading(true);
    setError("");

    try {
      const response =
        action === "start"
          ? await startNids()
          : await stopNids();

      if (response?.success === false) {
        throw new Error(
          response.message || `Unable to ${action} NIDS monitoring.`
        );
      }

      await loadData(true);
    } catch (err) {
      setError(
        err?.response?.data?.detail ||
          err.message ||
          `Unable to ${action} NIDS monitoring.`
      );
    } finally {
      setActionLoading(false);
    }
  };

  const running = status?.running === true;
  const activeFlows = status?.active_flows ?? flows.length;
  const totalAlerts = status?.total_alerts ?? alerts.length;

  const protocols = useMemo(
    () => [...new Set(flows.map((flow) => protocolName(flow.protocol)))].sort(),
    [flows]
  );

  const filteredFlows = useMemo(() => {
    const query = search.trim().toLowerCase();

    const result = flows.filter((flow) => {
      const matchesProtocol =
        protocolFilter === "ALL" ||
        protocolName(flow.protocol) === protocolFilter;

      const searchable = [
        flow.src_ip,
        flow.src_port,
        flow.dst_ip,
        flow.dst_port,
        protocolName(flow.protocol),
      ]
        .join(" ")
        .toLowerCase();

      return matchesProtocol && (!query || searchable.includes(query));
    });

    result.sort((a, b) => {
      const first = Number(a[sortBy] ?? 0);
      const second = Number(b[sortBy] ?? 0);

      return sortDirection === "asc"
        ? first - second
        : second - first;
    });

    return result;
  }, [flows, search, protocolFilter, sortBy, sortDirection]);

  const toggleSort = (field) => {
    if (sortBy === field) {
      setSortDirection((previous) =>
        previous === "asc" ? "desc" : "asc"
      );
    } else {
      setSortBy(field);
      setSortDirection("desc");
    }
  };

  return (
    <main className="min-h-screen bg-[#080d17] p-4 text-white md:p-7">
      {/* PAGE HEADER */}
      <div className="mb-7 flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="mb-2 flex items-center gap-2 text-xs text-cyan-400">
            <FiShield />
            DEEPSHIELD AI / NETWORK SECURITY
          </div>

          <h1 className="text-2xl font-semibold">
            Network Intrusion Detection
          </h1>

          <p className="mt-2 text-sm text-slate-500">
            Monitor network traffic, investigate flows and inspect intrusion detection events.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          {onBack && (
            <button
              onClick={onBack}
              className="flex items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-sm text-slate-300 hover:bg-slate-800"
            >
              <FiArrowLeft />
              Dashboard
            </button>
          )}

          <button
            onClick={() => loadData(true)}
            disabled={loading || actionLoading}
            className="flex items-center gap-2 rounded-lg border border-slate-700 px-4 py-2 text-sm hover:bg-slate-800 disabled:opacity-50"
          >
            <FiRefreshCw className={loading ? "animate-spin" : ""} />
            Refresh
          </button>
        </div>
      </div>

      {/* ERROR */}
      {error && (
        <div className="mb-5 rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 text-sm text-rose-300">
          {error}
        </div>
      )}

      {/* MONITORING CONTROL */}
      <section className={`${panel} mb-5`}>
        <div className="flex flex-col justify-between gap-5 md:flex-row md:items-center">
          <div className="flex items-center gap-4">
            <div
              className={`grid h-14 w-14 place-items-center rounded-xl ${
                running
                  ? "bg-emerald-500/10 text-emerald-400"
                  : "bg-slate-800 text-slate-400"
              }`}
            >
              <FiWifi className="text-2xl" />
            </div>

            <div>
              <p className="text-xs uppercase tracking-wider text-slate-500">
                Monitoring Status
              </p>

              <h2
                className={`mt-1 text-xl font-semibold ${
                  running ? "text-emerald-400" : "text-slate-300"
                }`}
              >
                {loading && !status
                  ? "Checking..."
                  : running
                    ? "Monitoring Running"
                    : "Monitoring Stopped"}
              </h2>

              <p className="mt-1 text-xs text-slate-500">
                {running
                  ? "Backend reports that NIDS monitoring is running."
                  : "Network packet monitoring is currently stopped."}
              </p>
            </div>
          </div>

          <div className="flex gap-3">
            <button
              onClick={() => handleAction("start")}
              disabled={running || actionLoading}
              className="flex items-center gap-2 rounded-lg bg-emerald-600 px-5 py-3 text-sm font-medium text-white hover:bg-emerald-500 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <FiPlay />
              Start Monitoring
            </button>

            <button
              onClick={() => handleAction("stop")}
              disabled={!running || actionLoading}
              className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-5 py-3 text-sm font-medium text-rose-300 hover:bg-rose-500/20 disabled:cursor-not-allowed disabled:opacity-40"
            >
              <FiSquare />
              Stop Monitoring
            </button>
          </div>
        </div>
      </section>

      {/* METRICS */}
      <section className="mb-5 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Metric
          title="Monitoring"
          value={running ? "Running" : "Stopped"}
          icon={FiActivity}
          color={running ? "text-emerald-400" : "text-slate-500"}
        />

        <Metric
          title="Active Network Flows"
          value={activeFlows}
          icon={FiWifi}
          color="text-cyan-400"
        />

        <Metric
          title="NIDS Alerts"
          value={totalAlerts}
          icon={FiAlertTriangle}
          color="text-rose-400"
        />

        <Metric
          title="Retrieved Flow Records"
          value={flows.length}
          icon={FiDatabase}
          color="text-blue-400"
        />
      </section>

      {/* NETWORK FLOW INVESTIGATION */}
      <section className={`${panel} mb-5`}>
        <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="font-semibold">Network Flow Investigation</h3>
            <p className="mt-1 text-xs text-slate-500">
              Search, filter, sort and inspect captured network flows.
            </p>
          </div>

          <span className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-400">
            {filteredFlows.length} of {flows.length} flows
          </span>
        </div>

        {/* SEARCH AND FILTERS */}
        <div className="mb-5 flex flex-col gap-3 md:flex-row">
          <div className="relative flex-1">
            <FiSearch className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500" />

            <input
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search source IP, destination IP or port..."
              className="w-full rounded-lg border border-slate-700 bg-[#080e19] py-3 pl-10 pr-10 text-sm text-white outline-none placeholder:text-slate-600 focus:border-cyan-500"
            />

            {search && (
              <button
                onClick={() => setSearch("")}
                className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-white"
                aria-label="Clear search"
              >
                <FiX />
              </button>
            )}
          </div>

          <select
            value={protocolFilter}
            onChange={(event) => setProtocolFilter(event.target.value)}
            className="rounded-lg border border-slate-700 bg-[#080e19] px-4 py-3 text-sm text-slate-300 outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Protocols</option>
            {protocols.map((protocol) => (
              <option key={protocol} value={protocol}>
                {protocol}
              </option>
            ))}
          </select>

          <button
            onClick={() => {
              setSearch("");
              setProtocolFilter("ALL");
              setSortBy("packet_count");
              setSortDirection("desc");
            }}
            className="flex items-center justify-center gap-2 rounded-lg border border-slate-700 px-4 py-3 text-sm text-slate-300 hover:bg-slate-800"
          >
            <FiX />
            Clear Filters
          </button>
        </div>

        {/* FLOW TABLE */}
        {loading && flows.length === 0 ? (
          <EmptyState message="Loading network flow records..." />
        ) : filteredFlows.length === 0 ? (
          <EmptyState message="No network flows match your search or protocol filter." />
        ) : (
          <div className="overflow-x-auto rounded-lg border border-slate-800">
            <table className="w-full min-w-[950px] text-left text-sm">
              <thead className="bg-[#080e19] text-xs uppercase tracking-wider text-slate-500">
                <tr>
                  <th className="px-4 py-4">Flow</th>
                  <th className="px-4 py-4">Source</th>
                  <th className="px-4 py-4">Destination</th>
                  <th className="px-4 py-4">Protocol</th>

                  <th className="px-4 py-4">
                    <button
                      onClick={() => toggleSort("packet_count")}
                      className="flex items-center gap-2 hover:text-cyan-300"
                    >
                      Packets <FiActivity />
                    </button>
                  </th>

                  <th className="px-4 py-4">
                    <button
                      onClick={() => toggleSort("byte_count")}
                      className="flex items-center gap-2 hover:text-cyan-300"
                    >
                      Traffic <FiActivity />
                    </button>
                  </th>

                  <th className="px-4 py-4">
                    <button
                      onClick={() => toggleSort("duration_seconds")}
                      className="flex items-center gap-2 hover:text-cyan-300"
                    >
                      Duration <FiActivity />
                    </button>
                  </th>

                  <th className="px-4 py-4">Details</th>
                </tr>
              </thead>

              <tbody className="divide-y divide-slate-800">
                {filteredFlows.map((flow, index) => {
                  const key = flowKey(flow, index);
                  const expanded = expandedFlow === key;
                  const protocol = protocolName(flow.protocol);

                  return (
                    <tbody key={key} className="contents">
                      <tr
                        className={`transition hover:bg-slate-800/40 ${
                          expanded ? "bg-slate-800/30" : ""
                        }`}
                      >
                        <td className="px-4 py-4 text-slate-400">
                          #{index + 1}
                        </td>

                        <td className="px-4 py-4">
                          <p className="font-medium text-slate-200">
                            {flow.src_ip}
                          </p>
                          <p className="mt-1 text-xs text-slate-500">
                            Port {flow.src_port}
                          </p>
                        </td>

                        <td className="px-4 py-4">
                          <p className="font-medium text-slate-200">
                            {flow.dst_ip}
                          </p>
                          <p className="mt-1 text-xs text-slate-500">
                            Port {flow.dst_port}
                          </p>
                        </td>

                        <td className="px-4 py-4">
                          <span
                            className={`rounded-md px-2.5 py-1 text-xs font-semibold ${
                              protocol === "TCP"
                                ? "bg-blue-500/10 text-blue-400"
                                : protocol === "UDP"
                                  ? "bg-violet-500/10 text-violet-400"
                                  : "bg-slate-700 text-slate-300"
                            }`}
                          >
                            {protocol}
                          </span>
                        </td>

                        <td className="px-4 py-4 font-medium text-slate-300">
                          {Number(flow.packet_count ?? 0).toLocaleString()}
                        </td>

                        <td className="px-4 py-4 text-slate-300">
                          {formatBytes(flow.byte_count)}
                        </td>

                        <td className="px-4 py-4 text-slate-400">
                          {formatDuration(flow.duration_seconds)}
                        </td>

                        <td className="px-4 py-4">
                          <button
                            onClick={() =>
                              setExpandedFlow(expanded ? null : key)
                            }
                            className="flex items-center gap-2 rounded-md border border-slate-700 px-3 py-2 text-xs text-cyan-300 hover:bg-cyan-500/10"
                          >
                            {expanded ? "Close" : "Inspect"}
                            {expanded ? (
                              <FiChevronDown />
                            ) : (
                              <FiChevronRight />
                            )}
                          </button>
                        </td>
                      </tr>

                      {expanded && (
                        <tr>
                          <td colSpan={8} className="p-0">
                            <FlowDetails flow={flow} />
                          </td>
                        </tr>
                      )}
                    </tbody>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <p className="mt-3 text-xs text-slate-600">
          Flow information is supplied by the NIDS backend. Traffic volume and packet counts are observed values, not threat scores.
        </p>
      </section>

      {/* INTRUSION ALERTS */}
      <section className={`${panel} mb-5`}>
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h3 className="font-semibold">Intrusion Detection Alerts</h3>
            <p className="mt-1 text-xs text-slate-500">
              Detection records returned by the NIDS backend.
            </p>
          </div>

          <FiAlertTriangle className="text-rose-400" />
        </div>

        {alerts.length === 0 ? (
          <EmptyState message="No NIDS alerts returned by the backend. Normal traffic does not necessarily trigger an intrusion alert." />
        ) : (
          <div className="space-y-3">
            {alerts.map((alert, index) => (
              <AlertCard
                key={alert.id ?? alert.event_id ?? index}
                alert={alert}
                index={index}
              />
            ))}
          </div>
        )}
      </section>

      {/* UPDATE INFORMATION */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-600">
        <span className="flex items-center gap-2">
          <FiClock />
          Last updated:{" "}
          {lastUpdated
            ? lastUpdated.toLocaleTimeString()
            : "Not available"}
        </span>

        <span>Automatic refresh: 5 seconds</span>
      </div>
    </main>
  );
}
