
import { useCallback, useEffect, useState } from "react";
import {
  FiShield,
  FiActivity,
  FiAlertTriangle,
  FiBell,
  FiDatabase,
  FiRefreshCw,
  FiSearch,
  FiUser,
  FiMenu,
  FiSun,
  FiMoon,
} from "react-icons/fi";

import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  Radar,
  RadarChart,
  PolarGrid,
  PolarAngleAxis,
  PolarRadiusAxis,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import {
  getHealthStatus,
  getRiskAnalytics,
  getRiskAlerts,
} from "./services/api";

import UrlScanner from "./pages/UrlScanner";
import PhishingScanner from "./pages/PhishingScanner";
import SecurityAlerts from "./pages/SecurityAlerts";

const panel =
  "rounded-[14px] border border-[#303342] bg-[#0d0e19] p-3.5";

const severity = [
  { name: "CRITICAL", color: "#e11d48" },
  { name: "HIGH", color: "#f97316" },
  { name: "MEDIUM", color: "#eab308" },
  { name: "LOW", color: "#10b981" },
];

const fmt = (n) => Number(n ?? 0).toLocaleString("en-US");

const tip = {
  background: "#111827",
  border: "1px solid #34394a",
  borderRadius: 8,
  color: "#e5e7eb",
  fontSize: 11,
};

export default function App() {
  const [page, setPage] = useState("Dashboard");
  const [period, setPeriod] = useState(7);
  const [stats, setStats] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [total, setTotal] = useState(0);
  const [api, setApi] = useState("checking");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [search, setSearch] = useState("");
  const [mobile, setMobile] = useState(false);

  const [theme, setTheme] = useState(() => {
    try {
      const savedTheme = localStorage.getItem("deepshield-theme");
      return savedTheme === "light" ? "light" : "dark";
    } catch {
      return "dark";
    }
  });

  useEffect(() => {
    try {
      localStorage.setItem("deepshield-theme", theme);
    } catch {
      // Theme still works for the current session if storage is unavailable.
    }
  }, [theme]);

  const toggleTheme = () => {
    setTheme((current) =>
      current === "dark" ? "light" : "dark"
    );
  };

  const load = useCallback(async () => {
    setBusy(true);
    setErr("");

    try {
      const [h, s, a] = await Promise.all([
        getHealthStatus(),
        getRiskAnalytics(period),
        getRiskAlerts({ limit: 20, offset: 0 }),
      ]);

      setApi(
        h?.success && h?.data?.status === "healthy"
          ? "online"
          : "offline"
      );

      setStats(s?.success ? s.data : null);
      setAlerts(a?.success ? a.data?.items ?? [] : []);
      setTotal(a?.success ? a.data?.total ?? 0 : 0);
    } catch (e) {
      setApi("offline");
      setErr(
        e?.response?.data?.detail ||
          "Unable to connect to backend."
      );
      setStats(null);
      setAlerts([]);
      setTotal(0);
    } finally {
      setBusy(false);
    }
  }, [period]);

  useEffect(() => {
    load();
  }, [load]);

  const sev = severity.map((x) => ({
    ...x,
    value: stats?.severity_distribution?.[x.name] ?? 0,
  }));

  const detectors = Object.entries(
    stats?.detector_distribution ?? {}
  ).map(([name, value]) => ({ name, value }));

  const trend = stats?.daily_trend ?? [];
  const status = stats?.status_distribution ?? {};

  const nav = [
    "Dashboard",
    "Summary",
    "Alert",
    "Activities",
    "Data",
    "Settings",
  ];

  if (page === "URL Scanner") {
    return (
      <div data-theme={theme}>
        <Scanner
          title={page}
          back={() => setPage("Dashboard")}
          theme={theme}
          toggleTheme={toggleTheme}
        >
          <UrlScanner />
        </Scanner>
      </div>
    );
  }

  if (page === "Phishing Scanner") {
    return (
      <div data-theme={theme}>
        <Scanner
          title={page}
          back={() => setPage("Dashboard")}
          theme={theme}
          toggleTheme={toggleTheme}
        >
          <PhishingScanner />
        </Scanner>
      </div>
    );
  }

  if (page === "Alert") {
    return (
      <div data-theme={theme}>
        <SecurityAlerts onBack={() => setPage("Dashboard")} />
      </div>
    );
  }

  return (
    <div
      data-theme={theme}
      className="min-h-screen bg-[#080812] text-[#e8e9f2]"
    >
      <header className="sticky top-0 z-40 flex h-[58px] items-center border-b border-[#343544] bg-[#080812]/95 px-4 backdrop-blur lg:px-7">
        <button
          className="mr-3 lg:hidden"
          onClick={() => setMobile(!mobile)}
          aria-label="Open navigation"
        >
          <FiMenu />
        </button>

        <button
          onClick={() => setPage("Dashboard")}
          className="flex min-w-[150px] items-center gap-2"
        >
          <span className="grid h-8 w-8 place-items-center rounded-lg border border-slate-300">
            <FiShield className="text-xl" />
          </span>
          <b className="text-[15px]">DeepShield AI</b>
        </button>

        <nav className="ml-8 hidden h-full items-center gap-7 lg:flex">
          {nav.map((n) => (
            <button
              key={n}
              onClick={() => setPage(n)}
              className={`relative h-full text-xs ${
                page === n
                  ? "text-white"
                  : "text-slate-400 hover:text-white"
              }`}
            >
              {n}
              {page === n && (
                <i className="absolute inset-x-0 bottom-0 h-0.5 bg-blue-500" />
              )}
            </button>
          ))}

          <button
            onClick={() => setPage("URL Scanner")}
            className="text-xs text-slate-400 hover:text-white"
          >
            URL Scanner
          </button>

          <button
            onClick={() => setPage("Phishing Scanner")}
            className="text-xs text-slate-400 hover:text-white"
          >
            Phishing Scanner
          </button>
        </nav>

        <div className="ml-auto flex items-center gap-3">
          <div className="hidden items-center gap-2 md:flex">
            <FiSearch className="text-slate-500" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search alerts..."
              className="w-28 bg-transparent text-xs outline-none placeholder:text-slate-600"
            />
          </div>

          <button
            onClick={toggleTheme}
            title={
              theme === "dark"
                ? "Switch to light mode"
                : "Switch to dark mode"
            }
            aria-label={
              theme === "dark"
                ? "Switch to light mode"
                : "Switch to dark mode"
            }
            className="grid h-9 w-9 place-items-center rounded-full border border-[#343544] text-base transition-colors hover:border-blue-500 hover:text-blue-400"
          >
            {theme === "dark" ? <FiSun /> : <FiMoon />}
          </button>

          <FiBell className="text-slate-400" />

          <span className="hidden border-l border-[#343544] pl-4 text-xs sm:flex sm:items-center sm:gap-2">
            Admin <FiUser />
          </span>
        </div>
      </header>

      {mobile && (
        <div
          className="fixed inset-0 z-30 bg-black/70 lg:hidden"
          onClick={() => setMobile(false)}
        >
          <div
            className="w-64 bg-[#0d0e19] p-5"
            onClick={(e) => e.stopPropagation()}
          >
            {[...nav, "URL Scanner", "Phishing Scanner"].map(
              (n) => (
                <button
                  key={n}
                  onClick={() => {
                    setPage(n);
                    setMobile(false);
                  }}
                  className="block w-full py-3 text-left text-sm"
                >
                  {n}
                </button>
              )
            )}
          </div>
        </div>
      )}

      <main className="mx-auto max-w-[1800px] px-4 pb-8 pt-4 lg:px-7">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="text-[19px] font-medium">
              Threat Intelligence Dashboard
            </h1>
            <p className="mt-1 text-[11px] text-slate-500">
              Security event monitoring, risk analytics and incident visibility
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`rounded-full border px-3 py-1.5 text-[10px] ${
                api === "online"
                  ? "border-emerald-500/30 text-emerald-400"
                  : "border-rose-500/30 text-rose-400"
              }`}
            >
              ●{" "}
              {api === "online"
                ? "API Online"
                : api === "checking"
                  ? "Connecting"
                  : "API Offline"}
            </span>

            <button
              onClick={load}
              disabled={busy}
              className="rounded-full border border-[#3b3d50] px-3 py-1.5 text-[10px]"
            >
              <FiRefreshCw
                className={`inline ${busy ? "animate-spin" : ""}`}
              />{" "}
              Refresh
            </button>

            <div className="flex rounded-full border border-[#343544] p-0.5">
              {[
                [1, "24h"],
                [7, "7 days"],
                [30, "30 days"],
              ].map(([v, l]) => (
                <button
                  key={v}
                  onClick={() => setPeriod(v)}
                  className={`rounded-full px-3 py-1 text-[10px] ${
                    period === v
                      ? "bg-[#24345c] text-white"
                      : "text-slate-400"
                  }`}
                >
                  {l}
                </button>
              ))}
            </div>
          </div>
        </div>

        {err && (
          <p className="mb-3 rounded-lg border border-rose-500/30 bg-rose-500/5 p-2 text-xs text-rose-300">
            {err}
          </p>
        )}

        <section className="mb-3 grid grid-cols-2 gap-2.5 md:grid-cols-3 xl:grid-cols-5">
          <Kpi
            icon={<FiShield />}
            label="Total Threats"
            value={fmt(stats?.all_time_alerts)}
            note="Recorded security alerts"
            color="blue"
          />

          <Kpi
            icon={<FiAlertTriangle />}
            label="Critical Alerts"
            value={fmt(stats?.severity_distribution?.CRITICAL)}
            note="Critical severity"
            color="red"
          />

          <Kpi
            icon={<FiActivity />}
            label="Alerts in Period"
            value={fmt(stats?.alerts_in_period)}
            note={`Last ${period} day(s)`}
            color="violet"
          />

          <Kpi
            icon={<FiBell />}
            label="Open Alerts"
            value={fmt(status.OPEN)}
            note="Awaiting investigation"
            color="amber"
          />

          <Kpi
            icon={<FiDatabase />}
            label="Average Risk Score"
            value={
              stats?.average_risk_score == null
                ? "—"
                : Number(stats.average_risk_score).toFixed(1)
            }
            note="Policy score average / 100"
            color="cyan"
          />
        </section>

        <section className="grid grid-cols-1 gap-3 xl:grid-cols-[255px_minmax(420px,1.8fr)_minmax(350px,1.75fr)]">
          <div className="flex flex-col gap-3">
            <Panel
              title="Threat Distribution by Severity"
              cls="min-h-[282px]"
            >
              <div className="relative h-[230px] pt-2">
                <ResponsiveContainer>
                  <RadarChart data={sev}>
                    <PolarGrid stroke="#303346" />
                    <PolarAngleAxis
                      dataKey="name"
                      tick={{ fill: "#9ca3af", fontSize: 9 }}
                    />
                    <PolarRadiusAxis
                      tick={false}
                      axisLine={false}
                      domain={[0, "auto"]}
                    />
                    <Radar
                      dataKey="value"
                      stroke="#e34b5f"
                      fill="#e34b5f"
                      fillOpacity={0.22}
                      strokeWidth={2}
                    />
                    <Tooltip contentStyle={tip} />
                  </RadarChart>
                </ResponsiveContainer>

                <div className="absolute bottom-1 left-0 right-0 text-center text-[9px] text-slate-500">
                  Severity counts · selected period
                </div>
              </div>
            </Panel>

            <Panel title="Detection Accuracy" cls="min-h-[245px]">
              <div className="flex h-[175px] items-center justify-center">
                <div className="text-center">
                  <div className="text-3xl font-semibold text-slate-300">
                    N/A
                  </div>
                  <p className="mt-1 text-[10px] text-slate-500">
                    Not measured
                  </p>
                </div>
              </div>

              <div className="flex flex-wrap justify-center gap-3 text-[9px] text-slate-500">
                <span>● Confirmed threats</span>
                <span>● False positives</span>
                <span>● Blocked automatically</span>
              </div>

              <p className="mt-2 text-[9px] text-slate-600">
                Requires labelled validation data; not inferred from alert counts.
              </p>
            </Panel>

            <Panel title="Detector Sources" cls="min-h-[245px]">
              <div className="flex h-[175px] items-center gap-2">
                <div className="relative h-[155px] w-[155px] shrink-0">
                  <ResponsiveContainer>
                    <PieChart>
                      <Pie
                        data={detectors}
                        dataKey="value"
                        innerRadius={43}
                        outerRadius={65}
                        paddingAngle={3}
                        stroke="none"
                      >
                        {detectors.map((x, i) => (
                          <Cell
                            key={x.name}
                            fill={
                              [
                                "#4778ed",
                                "#a855f7",
                                "#eab308",
                                "#06b6d4",
                              ][i % 4]
                            }
                          />
                        ))}
                      </Pie>
                      <Tooltip contentStyle={tip} />
                    </PieChart>
                  </ResponsiveContainer>
                </div>

                <div className="min-w-0 flex-1 space-y-2">
                  {detectors.length ? (
                    detectors.map((x) => (
                      <div
                        key={x.name}
                        className="flex justify-between gap-2 text-[10px]"
                      >
                        <span className="truncate">{x.name}</span>
                        <b>{fmt(x.value)}</b>
                      </div>
                    ))
                  ) : (
                    <small className="text-slate-500">
                      No detector breakdown available.
                    </small>
                  )}
                </div>
              </div>

              <p className="text-[9px] text-slate-600">
                Detector trigger counts, not model accuracy.
              </p>
            </Panel>

            <Panel title="Alert Status" cls="min-h-[180px]">
              <div className="space-y-3 pt-2">
                {[
                  ["Open", status.OPEN, "#e11d48"],
                  ["Acknowledged", status.ACKNOWLEDGED, "#eab308"],
                  ["Resolved", status.RESOLVED, "#10b981"],
                ].map(([n, v, c]) => (
                  <div key={n}>
                    <div className="mb-1 flex justify-between text-[10px]">
                      <span>{n}</span>
                      <b>{fmt(v)}</b>
                    </div>

                    <div className="h-1.5 rounded-full bg-[#252738]">
                      <div
                        className="h-1.5 rounded-full"
                        style={{
                          width: `${
                            total
                              ? Math.min(100, (v / total) * 100)
                              : 0
                          }%`,
                          background: c,
                        }}
                      />
                    </div>
                  </div>
                ))}
              </div>
            </Panel>
          </div>

          <div className="flex min-w-0 flex-col gap-3">
            <Panel title="Threat Map" cls="min-h-[390px]">
              <div className="mb-2 grid grid-cols-2 gap-2">
                <div className="rounded-lg border border-[#292b3b] bg-[#111321] p-2">
                  <p className="mb-2 text-[9px] text-slate-400">
                    Recent attack events
                  </p>

                  {alerts.slice(0, 4).map((a, i) => (
                    <div
                      key={a.id ?? i}
                      className="flex items-center justify-between gap-2 border-t border-[#252738] py-1.5 text-[9px]"
                    >
                      <span className="truncate text-slate-300">
                        {a.event_id || `Alert #${a.id}`}
                      </span>
                      <span className="shrink-0 text-slate-500">
                        {a.severity || "—"}
                      </span>
                    </div>
                  ))}

                  {!alerts.length && (
                    <p className="text-[9px] text-slate-600">
                      No event records available.
                    </p>
                  )}
                </div>

                <div className="rounded-lg border border-[#292b3b] bg-[#111321] p-2">
                  <p className="mb-2 text-[9px] text-slate-400">
                    Affected organizations
                  </p>
                  <p className="py-3 text-center text-[10px] text-slate-500">
                    Organization attribution unavailable
                  </p>
                  <p className="text-[9px] text-slate-600">
                    No organization field in current API.
                  </p>
                </div>
              </div>

              <div className="relative mt-2 flex h-[220px] items-center justify-center overflow-hidden rounded-xl bg-[#090d1b]">
                <MapArt />
                <span className="absolute bottom-2 left-2 rounded-md border border-[#33374a] bg-[#101322]/90 px-3 py-2 text-[9px] text-slate-400">
                  Geographic attack data not connected
                </span>
              </div>

              <div className="mt-3 flex justify-center gap-5 text-[10px] text-slate-400">
                <span>● Critical</span>
                <span className="text-amber-400">● High</span>
                <span className="text-blue-400">● Other alerts</span>
              </div>
            </Panel>

            <Panel title="Recent Security Alerts" cls="min-h-[260px]">
              <div className="mb-2 flex justify-between text-[9px] text-slate-500">
                <span>Latest stored events</span>
                <span className="text-blue-400">Live database</span>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full min-w-[510px] text-left text-[10px]">
                  <thead className="text-slate-500">
                    <tr className="border-b border-[#292b3a]">
                      {[
                        "Time",
                        "Event",
                        "Detector",
                        "Risk",
                        "Severity",
                      ].map((x) => (
                        <th key={x} className="px-2 py-2">
                          {x}
                        </th>
                      ))}
                    </tr>
                  </thead>

                  <tbody>
                    {alerts.slice(0, 5).map((a, i) => (
                      <tr
                        key={a.id ?? i}
                        className="border-b border-[#202231]"
                      >
                        <td className="px-2 py-3 text-slate-400">
                          {time(a.timestamp || a.created_at)}
                        </td>
                        <td className="max-w-[135px] truncate px-2 py-3">
                          {a.event_id || `Alert #${a.id}`}
                        </td>
                        <td className="px-2 py-3 text-slate-400">
                          {(a.detectors_triggered ?? []).join(", ") || "—"}
                        </td>
                        <td className="px-2 py-3">
                          {a.risk_score ?? "—"}
                        </td>
                        <td className="px-2 py-3">
                          <Badge value={a.severity} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>

                {!alerts.length && (
                  <div className="py-12 text-center text-[11px] text-slate-500">
                    No security alerts recorded yet.
                  </div>
                )}
              </div>
            </Panel>
          </div>

          <div className="flex min-w-0 flex-col gap-3">
            <Panel title="Threat Trends Over Time" cls="min-h-[225px]">
              <div className="h-[175px] pt-2">
                <ResponsiveContainer>
                  <AreaChart data={trend}>
                    <defs>
                      <linearGradient
                        id="riskfill"
                        x1="0"
                        y1="0"
                        x2="0"
                        y2="1"
                      >
                        <stop
                          offset="0%"
                          stopColor="#e43c54"
                          stopOpacity={0.3}
                        />
                        <stop
                          offset="100%"
                          stopColor="#e43c54"
                          stopOpacity={0}
                        />
                      </linearGradient>
                    </defs>

                    <CartesianGrid
                      stroke="#292b3a"
                      strokeDasharray="3 3"
                      vertical={false}
                    />
                    <XAxis
                      dataKey="date"
                      tick={{ fill: "#777b8e", fontSize: 9 }}
                      tickFormatter={(v) => String(v).slice(5)}
                      axisLine={false}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fill: "#777b8e", fontSize: 9 }}
                      axisLine={false}
                      width={25}
                    />
                    <Tooltip contentStyle={tip} />
                    <Area
                      type="monotone"
                      dataKey="alerts"
                      stroke="#ed5265"
                      strokeWidth={2}
                      fill="url(#riskfill)"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </Panel>

            <Panel title="Breakdown of Threats by Type" cls="min-h-[230px]">
              <div className="h-[175px] pt-2">
                <ResponsiveContainer>
                  <BarChart
                    data={detectors}
                    margin={{
                      top: 8,
                      right: 4,
                      left: -20,
                      bottom: 2,
                    }}
                  >
                    <CartesianGrid
                      stroke="#292b3a"
                      strokeDasharray="3 3"
                      vertical={false}
                    />
                    <XAxis
                      dataKey="name"
                      tick={{ fill: "#8c8fa0", fontSize: 9 }}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fill: "#777b8e", fontSize: 9 }}
                    />
                    <Tooltip contentStyle={tip} />
                    <Bar dataKey="value" radius={[4, 4, 0, 0]}>
                      {detectors.map((x, i) => (
                        <Cell
                          key={x.name}
                          fill={i === 0 ? "#e34b5f" : "#4778ed"}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>

              {!detectors.length && (
                <p className="text-center text-[10px] text-slate-600">
                  No detector data available.
                </p>
              )}
            </Panel>

            <Panel title="Affected Systems & Severity" cls="min-h-[220px]">
              <div className="grid grid-cols-2 gap-3 pt-3 sm:grid-cols-4 xl:grid-cols-2 2xl:grid-cols-4">
                {[
                  ["Total Alerts", stats?.all_time_alerts ?? 0, "#4778ed"],
                  [
                    "Critical",
                    stats?.severity_distribution?.CRITICAL ?? 0,
                    "#e43c54",
                  ],
                  ["Open", status.OPEN ?? 0, "#f59e0b"],
                  ["Resolved", status.RESOLVED ?? 0, "#10b981"],
                ].map(([n, v, c]) => (
                  <div key={n} className="flex flex-col items-center">
                    <div
                      className="relative grid h-[78px] w-[78px] place-items-center rounded-full"
                      style={{
                        background: `conic-gradient(${c} ${
                          total
                            ? Math.min(
                                100,
                                (v / Math.max(total, 1)) * 100
                              )
                            : 0
                        }%, #252738 0)`,
                      }}
                    >
                      <div className="absolute inset-[7px] grid place-items-center rounded-full bg-[#0d0e19] text-base font-semibold">
                        {fmt(v)}
                      </div>
                    </div>
                    <span className="mt-2 text-[10px] text-slate-400">
                      {n}
                    </span>
                  </div>
                ))}
              </div>
            </Panel>
          </div>
        </section>

        <section className="mt-3 grid gap-3 lg:grid-cols-3">
          <Panel title="Risk Overview">
            <div className="mt-3 flex items-end justify-between">
              <div>
                <b className="text-3xl">
                  {stats?.average_risk_score == null
                    ? "—"
                    : Number(stats.average_risk_score).toFixed(1)}
                  <small className="text-sm text-slate-500"> /100</small>
                </b>
                <p className="text-[10px] text-slate-500">
                  Average recorded risk score
                </p>
              </div>
              <FiShield className="text-3xl text-blue-400" />
            </div>

            <div className="mt-4 h-2 rounded-full bg-[#242638]">
              <div
                className="h-2 rounded-full bg-gradient-to-r from-emerald-500 via-amber-400 to-rose-500"
                style={{
                  width: `${Math.max(
                    0,
                    Math.min(100, stats?.average_risk_score ?? 0)
                  )}%`,
                }}
              />
            </div>
          </Panel>

          <Panel title="Detection Activity">
            <div className="mt-3 grid grid-cols-2 gap-3">
              {detectors.slice(0, 4).map((d) => (
                <div
                  key={d.name}
                  className="rounded-lg border border-[#282a3b] bg-[#10111e] p-3"
                >
                  <p className="text-[10px] text-slate-500">{d.name}</p>
                  <b className="mt-1 block text-xl">{fmt(d.value)}</b>
                </div>
              ))}

              {!detectors.length && (
                <p className="col-span-2 py-4 text-xs text-slate-500">
                  No detector activity to display.
                </p>
              )}
            </div>
          </Panel>

          <Panel title="System Health">
            <div className="mt-4 flex items-center gap-2">
              <i
                className={`h-2 w-2 rounded-full ${
                  api === "online" ? "bg-emerald-400" : "bg-rose-500"
                }`}
              />
              <span className="text-sm">
                {api === "online"
                  ? "API service connected"
                  : "API service unavailable"}
              </span>
            </div>

            <p className="mt-2 text-[10px] text-slate-500">
              {api === "online"
                ? "Backend health endpoint reports healthy."
                : "Start FastAPI and refresh."}
            </p>
          </Panel>
        </section>

        <footer className="mt-5 border-t border-[#252637] pt-4 text-center text-[9px] tracking-wide text-slate-600">
          DEEPSHIELD AI · SECURITY OPERATIONS CENTER
        </footer>
      </main>
    </div>
  );
}

function time(v) {
  if (!v) return "—";

  const d = new Date(v);

  return isNaN(d)
    ? String(v)
    : d.toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      });
}

function Kpi({ icon, label, value, note, color }) {
  const c = {
    blue: "text-blue-300 bg-blue-500/15",
    red: "text-rose-300 bg-rose-500/15",
    violet: "text-violet-300 bg-violet-500/15",
    amber: "text-amber-300 bg-amber-500/15",
    cyan: "text-cyan-300 bg-cyan-500/15",
  };

  return (
    <div
      className={`${panel} flex min-h-[82px] items-center gap-3 px-3 py-3 sm:px-4`}
    >
      <span
        className={`grid h-10 w-10 shrink-0 place-items-center rounded-full text-lg ${c[color]}`}
      >
        {icon}
      </span>

      <div className="min-w-0">
        <p className="truncate text-[10px] text-slate-400">{label}</p>
        <b className="mt-0.5 block text-[22px] leading-6">{value}</b>
        <p className="mt-1 truncate text-[9px] text-slate-600">{note}</p>
      </div>
    </div>
  );
}

function Panel({ title, children, cls = "" }) {
  return (
    <section className={`${panel} min-w-0 ${cls}`}>
      <h2 className="border-l-2 border-blue-500 pl-2 text-[12px] font-medium text-slate-100">
        {title}
      </h2>
      {children}
    </section>
  );
}

function Badge({ value }) {
  const v = String(value ?? "UNKNOWN").toUpperCase();

  const c =
    v === "CRITICAL"
      ? "bg-rose-500/15 text-rose-300"
      : v === "HIGH"
        ? "bg-orange-500/15 text-orange-300"
        : v === "MEDIUM"
          ? "bg-amber-500/15 text-amber-300"
          : v === "LOW"
            ? "bg-emerald-500/15 text-emerald-300"
            : "bg-slate-700/50 text-slate-300";

  return (
    <span className={`rounded-full px-2 py-1 text-[9px] ${c}`}>
      {v}
    </span>
  );
}

function MapArt() {
  return (
    <svg
      viewBox="0 0 800 390"
      className="h-full w-full opacity-80"
      aria-label="Illustrative world map"
    >
      <defs>
        <pattern
          id="mapdots"
          width="5"
          height="5"
          patternUnits="userSpaceOnUse"
        >
          <circle
            cx="1.5"
            cy="1.5"
            r="1.1"
            fill="#526a9c"
          />
        </pattern>
      </defs>

      <g fill="url(#mapdots)" stroke="#35476f">
        <path d="M80 92l32-28 58-12 38 15 25 4 16 24-19 19-31 5-13 24-24 11-7 30-24 12-20-15-15-30-24-8-18-25z" />
        <path d="M220 190l27 7 19 31-5 37-18 42-18 26-18-21 2-37-16-29 7-32z" />
        <path d="M350 83l34-21 49 1 29 15 35-3 29 17 34-4 30 14 40-5 42 19 25 31-22 20-42-7-28 16-42-5-27 22-28-7-21-24-29-3-20-23-29 4-20-22-29-2-18-20-34 3-18-18z" />
        <path d="M400 190l42-8 42 16 20 37-15 47-30 43-25 25-29-19-12-45-18-33 7-37z" />
        <path d="M625 246l39-18 44 11 28 25-15 31-42 13-41-19-22-23z" />
      </g>

      <g
        fill="none"
        stroke="#d5a33a"
        strokeWidth="1.5"
        opacity="0.6"
      >
        <path d="M130 135Q350 20 520 150" />
        <path d="M130 135Q470 65 680 170" />
      </g>

      <g fill="#e34b5f">
        <circle cx="130" cy="135" r="5" />
        <circle cx="520" cy="150" r="5" />
        <circle cx="680" cy="170" r="5" />
      </g>
    </svg>
  );
}

function Scanner({ title, back, children, theme, toggleTheme }) {
  return (
    <div className="min-h-screen bg-[#080812] text-white">
      <header className="flex h-14 items-center justify-between border-b border-[#343544] px-5">
        <button
          onClick={back}
          className="flex items-center gap-2 text-sm"
        >
          <FiShield /> DeepShield AI
        </button>

        <span className="text-xs text-slate-400">{title}</span>

        <div className="flex items-center gap-3">
          <button
            onClick={toggleTheme}
            title={
              theme === "dark"
                ? "Switch to light mode"
                : "Switch to dark mode"
            }
            aria-label={
              theme === "dark"
                ? "Switch to light mode"
                : "Switch to dark mode"
            }
            className="grid h-9 w-9 place-items-center rounded-full border border-[#343544] hover:border-blue-500 hover:text-blue-400"
          >
            {theme === "dark" ? <FiSun /> : <FiMoon />}
          </button>

          <button
            onClick={back}
            className="text-xs text-blue-300"
          >
            Dashboard
          </button>
        </div>
      </header>

      <div className="mx-auto max-w-7xl">{children}</div>
    </div>
  );
}
