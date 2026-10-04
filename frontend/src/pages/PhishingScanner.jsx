import { useState } from "react";

import {
  FiAlertTriangle,
  FiCheckCircle,
  FiClock,
  FiFileText,
  FiInfo,
  FiMail,
  FiShield,
  FiTrash2,
  FiZap,
} from "react-icons/fi";

import { analyzePhishingMessage } from "../services/api";

const riskBadgeClasses = {
  SAFE:
    "border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
  LOW:
    "border-sky-500/30 bg-sky-500/10 text-sky-400",
  MEDIUM:
    "border-yellow-500/30 bg-yellow-500/10 text-yellow-300",
  HIGH:
    "border-orange-500/30 bg-orange-500/10 text-orange-400",
  CRITICAL:
    "border-red-500/30 bg-red-500/10 text-red-400",
};

const riskPanelClasses = {
  SAFE:
    "border-emerald-500/20 bg-emerald-500/[0.04]",
  LOW:
    "border-sky-500/20 bg-sky-500/[0.04]",
  MEDIUM:
    "border-yellow-500/20 bg-yellow-500/[0.04]",
  HIGH:
    "border-orange-500/20 bg-orange-500/[0.04]",
  CRITICAL:
    "border-red-500/20 bg-red-500/[0.04]",
};

export default function PhishingScanner() {
  const [subject, setSubject] = useState("");
  const [message, setMessage] = useState("");

  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");

  const handleAnalyze = async (event) => {
    event.preventDefault();

    const cleanSubject = subject.trim();
    const cleanMessage = message.trim();

    if (!cleanMessage) {
      setResult(null);
      setError("Enter a message before starting the analysis.");
      return;
    }

    try {
      setLoading(true);
      setError("");
      setResult(null);

      const data = await analyzePhishingMessage(
        cleanMessage,
        cleanSubject
      );

      setResult(data);
    } catch (err) {
      console.error("Phishing analysis error:", err);

      const messageFromApi =
        err?.response?.data?.detail ||
        "Unable to analyze this message. Make sure the DeepShield backend is running.";

      setError(messageFromApi);
    } finally {
      setLoading(false);
    }
  };

  const handleClear = () => {
    setSubject("");
    setMessage("");
    setResult(null);
    setError("");
  };

  const statusIsThreat =
    result?.status === "THREAT";

  const riskLevel =
    result?.risk_level || "SAFE";

  const safeThreatScore = Math.max(
    0,
    Math.min(
      100,
      Number(result?.threat_score) || 0
    )
  );

  return (
    <div className="space-y-6">

      {/* Header */}
      <div>
        <div className="flex items-center gap-3">

          <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-cyan-500/20 bg-cyan-500/10">
            <FiMail className="text-xl text-cyan-400" />
          </div>

          <div>
            <h1 className="text-2xl font-bold text-white">
              Phishing Message Scanner
            </h1>

            <p className="mt-1 text-sm text-slate-400">
              Analyze suspicious emails and messages using DeepShield AI.
            </p>
          </div>

        </div>
      </div>

      {/* Scanner + information */}
      <div className="grid gap-6 xl:grid-cols-3">

        {/* Message input */}
        <div className="xl:col-span-2">

          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 shadow-xl">

            {/* Scanner header */}
            <div className="flex items-center justify-between border-b border-slate-800 px-6 py-4">

              <div className="flex items-center gap-2">
                <FiFileText className="text-cyan-400" />

                <h2 className="font-semibold text-white">
                  Message Analysis
                </h2>
              </div>

              <span
                className={`flex items-center gap-2 rounded-full border px-3 py-1 text-xs font-medium ${
                  loading
                    ? "border-cyan-500/20 bg-cyan-500/10 text-cyan-400"
                    : result
                      ? "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
                      : "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
                }`}
              >
                {loading ? (
                  <>
                    <FiClock />
                    Analyzing
                  </>
                ) : result ? (
                  <>
                    <FiCheckCircle />
                    Analysis Ready
                  </>
                ) : (
                  <>
                    <FiShield />
                    AI Backend Ready
                  </>
                )}
              </span>

            </div>

            <form
              onSubmit={handleAnalyze}
              className="space-y-5 p-6"
            >

              {/* Subject */}
              <div>
                <label className="mb-2 block text-sm font-medium text-slate-300">
                  Subject

                  <span className="ml-2 text-xs text-slate-500">
                    Optional
                  </span>
                </label>

                <input
                  type="text"
                  value={subject}
                  onChange={(event) =>
                    setSubject(event.target.value)
                  }
                  maxLength={500}
                  placeholder="Enter email subject..."
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 text-sm text-white outline-none transition placeholder:text-slate-600 focus:border-cyan-500/50 focus:ring-2 focus:ring-cyan-500/10"
                />
              </div>

              {/* Message */}
              <div>

                <div className="mb-2 flex items-center justify-between">
                  <label className="text-sm font-medium text-slate-300">
                    Message Content
                  </label>

                  <span className="text-xs text-slate-500">
                    {message.length.toLocaleString()} characters
                  </span>
                </div>

                <textarea
                  value={message}
                  onChange={(event) => {
                    setMessage(event.target.value);
                    setError("");
                  }}
                  rows={14}
                  maxLength={100000}
                  placeholder="Paste the suspicious email or message here..."
                  className="w-full resize-y rounded-xl border border-slate-700 bg-slate-950 px-4 py-3 text-sm leading-6 text-white outline-none transition placeholder:text-slate-600 focus:border-cyan-500/50 focus:ring-2 focus:ring-cyan-500/10"
                />

              </div>

              {/* Error */}
              {error && (
                <div className="flex items-start gap-3 rounded-xl border border-red-500/20 bg-red-500/10 px-4 py-3 text-sm text-red-300">

                  <FiAlertTriangle className="mt-0.5 shrink-0" />

                  <div>
                    <p className="font-medium">
                      Analysis failed
                    </p>

                    <p className="mt-1 text-red-400/80">
                      {error}
                    </p>
                  </div>

                </div>
              )}

              {/* Information */}
              <div className="flex items-start gap-2 rounded-xl border border-slate-800 bg-slate-950/40 px-4 py-3 text-xs leading-5 text-slate-500">

                <FiInfo className="mt-0.5 shrink-0 text-cyan-400" />

                <span>
                  DeepShield analyzes the supplied message using the trained
                  calibrated phishing detector. The threat score is a model
                  security score and should not be treated as an absolute
                  guarantee of real-world safety.
                </span>

              </div>

              {/* Buttons */}
              <div className="flex flex-col gap-3 sm:flex-row">

                <button
                  type="submit"
                  disabled={loading}
                  className="flex flex-1 items-center justify-center gap-2 rounded-xl bg-cyan-500 px-5 py-3 text-sm font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  <FiZap />

                  {loading
                    ? "Analyzing Message..."
                    : "Analyze Message"}
                </button>

                <button
                  type="button"
                  onClick={handleClear}
                  disabled={loading}
                  className="flex items-center justify-center gap-2 rounded-xl border border-slate-700 bg-slate-800/50 px-5 py-3 text-sm font-medium text-slate-300 transition hover:border-slate-600 hover:bg-slate-800 hover:text-white disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <FiTrash2 />
                  Clear
                </button>

              </div>

            </form>

          </div>
        </div>

        {/* Right panel */}
        <div className="space-y-6">

          {/* Scanner status */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 shadow-xl">

            <div className="mb-4 flex items-center gap-2">
              <FiShield className="text-cyan-400" />

              <h2 className="font-semibold text-white">
                Scanner Status
              </h2>
            </div>

            <div
              className={`flex items-center gap-3 rounded-xl border p-4 ${
                loading
                  ? "border-cyan-500/20 bg-cyan-500/10"
                  : "border-emerald-500/20 bg-emerald-500/10"
              }`}
            >

              <div
                className={`flex h-9 w-9 items-center justify-center rounded-full ${
                  loading
                    ? "bg-cyan-500/10"
                    : "bg-emerald-500/10"
                }`}
              >
                {loading ? (
                  <FiClock className="text-cyan-400" />
                ) : (
                  <FiCheckCircle className="text-emerald-400" />
                )}
              </div>

              <div>
                <p
                  className={`text-sm font-medium ${
                    loading
                      ? "text-cyan-300"
                      : "text-emerald-300"
                  }`}
                >
                  {loading
                    ? "Analysis in progress"
                    : "AI Detection Ready"}
                </p>

                <p className="mt-1 text-xs text-slate-500">
                  {loading
                    ? "DeepShield is analyzing the message."
                    : "Calibrated phishing detection model is connected."}
                </p>
              </div>

            </div>
          </div>

          {/* Pipeline */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 shadow-xl">

            <div className="mb-5 flex items-center gap-2">
              <FiZap className="text-cyan-400" />

              <h2 className="font-semibold text-white">
                AI Analysis Pipeline
              </h2>
            </div>

            <div className="space-y-4">

              <PipelineStep
                number="01"
                title="Message Preprocessing"
                description="Prepare subject and message content for analysis."
                completed={Boolean(result)}
              />

              <PipelineStep
                number="02"
                title="TF-IDF Feature Extraction"
                description="Convert message text into word n-gram ML features."
                completed={Boolean(result)}
              />

              <PipelineStep
                number="03"
                title="Calibrated Linear SVM"
                description={
                  result?.models?.classifier ||
                  "Linear SVM analyzes message threat patterns."
                }
                completed={Boolean(result)}
              />

              <PipelineStep
                number="04"
                title="Risk Assessment"
                description="Generate threat score, risk level and security guidance."
                completed={Boolean(result)}
              />

            </div>
          </div>

          {/* Model information */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 shadow-xl">

            <div className="mb-4 flex items-center gap-2">
              <FiCheckCircle className="text-cyan-400" />

              <h2 className="font-semibold text-white">
                Detection Model
              </h2>
            </div>

            <div className="space-y-3 text-sm">

              <InfoRow
                label="Detector"
                value={
                  result?.detector ||
                  "DeepShield Phishing Detector v2"
                }
              />

              <InfoRow
                label="Features"
                value={
                  result?.models?.vectorizer ||
                  "TF-IDF word n-grams (1,2)"
                }
              />

              <InfoRow
                label="Classifier"
                value={
                  result?.models?.classifier ||
                  "Linear SVM"
                }
              />

              <InfoRow
                label="Calibration"
                value={
                  result?.models?.calibration ||
                  "Sigmoid calibration"
                }
              />

            </div>
          </div>

        </div>
      </div>

      {/* Result */}
      {result && (
        <div className="space-y-6">

          {/* Main result */}
          <div
            className={`rounded-2xl border p-6 ${
              riskPanelClasses[riskLevel] ||
              riskPanelClasses.SAFE
            }`}
          >

            <div className="flex flex-col gap-5 lg:flex-row lg:items-center lg:justify-between">

              <div className="flex items-start gap-4">

                <div
                  className={`flex h-12 w-12 shrink-0 items-center justify-center rounded-xl ${
                    statusIsThreat
                      ? "bg-red-500/10 text-red-400"
                      : "bg-emerald-500/10 text-emerald-400"
                  }`}
                >
                  {statusIsThreat ? (
                    <FiAlertTriangle className="text-2xl" />
                  ) : (
                    <FiCheckCircle className="text-2xl" />
                  )}
                </div>

                <div>
                  <p className="text-xs font-medium uppercase tracking-[0.18em] text-slate-500">
                    Analysis Result
                  </p>

                  <h2
                    className={`mt-1 text-2xl font-semibold ${
                      statusIsThreat
                        ? "text-red-400"
                        : "text-emerald-400"
                    }`}
                  >
                    {result.status}
                  </h2>

                  <p className="mt-2 text-sm text-slate-400">
                    DeepShield Phishing Detector v2
                  </p>
                </div>

              </div>

              <div
                className={`inline-flex w-fit items-center rounded-full border px-4 py-2 text-sm font-semibold ${
                  riskBadgeClasses[riskLevel] ||
                  riskBadgeClasses.SAFE
                }`}
              >
                {riskLevel} RISK
              </div>

            </div>

          </div>

          {/* Metrics */}
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">

            <MetricCard
              title="Threat Score"
              value={`${safeThreatScore.toFixed(2)}/100`}
              description={`Decision threshold: ${result.decision_threshold}/100`}
            />

            <MetricCard
              title="Risk Score"
              value={`${result.risk_score}/100`}
              description="DeepShield security risk score"
            />

            <MetricCard
              title="Classification"
              value={result.status}
              description="LEGITIMATE vs THREAT"
            />

            <MetricCard
              title="Detector"
              value="V2"
              description="Calibrated phishing pipeline"
            />

          </div>

          {/* Threat score */}
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 shadow-xl">

            <div className="mb-3 flex items-center justify-between">
              <div>
                <p className="text-sm font-semibold text-slate-200">
                  Threat Score
                </p>

                <p className="mt-1 text-xs text-slate-500">
                  Calibrated model score used by the DeepShield decision threshold.
                </p>
              </div>

              <span className="text-lg font-bold text-white">
                {safeThreatScore.toFixed(2)}%
              </span>
            </div>

            <div className="h-3 overflow-hidden rounded-full bg-slate-800">
              <div
                className={`h-full rounded-full transition-all duration-500 ${
                  statusIsThreat
                    ? "bg-red-500"
                    : "bg-emerald-500"
                }`}
                style={{
                  width: `${safeThreatScore}%`,
                }}
              />
            </div>

            <div className="mt-2 flex justify-between text-[11px] text-slate-600">
              <span>0</span>
              <span>Decision threshold: {result.decision_threshold}</span>
              <span>100</span>
            </div>

          </div>

          <div className="grid gap-6 xl:grid-cols-2">

            {/* Security signals */}
            <Panel title="Security Signals" icon={<FiAlertTriangle />}>

              <div className="space-y-3">

                {result.security_signals?.map(
                  (signal, index) => (
                    <div
                      key={`${signal}-${index}`}
                      className="flex items-start gap-3 rounded-xl border border-slate-800 bg-slate-950/50 p-4"
                    >

                      <div className="mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-cyan-500/10 text-xs font-semibold text-cyan-400">
                        {index + 1}
                      </div>

                      <p className="text-sm leading-6 text-slate-300">
                        {signal}
                      </p>

                    </div>
                  )
                )}

              </div>
            </Panel>

            {/* Recommended action */}
            <Panel title="Recommended Action" icon={<FiZap />}>

              <div
                className={`rounded-xl border p-5 ${
                  statusIsThreat
                    ? "border-red-500/20 bg-red-500/[0.06]"
                    : "border-emerald-500/20 bg-emerald-500/[0.06]"
                }`}
              >
                <p className="text-sm leading-7 text-slate-300">
                  {result.recommended_action}
                </p>
              </div>

            </Panel>

          </div>

        </div>
      )}

    </div>
  );
}

function PipelineStep({
  number,
  title,
  description,
  completed = false,
}) {
  return (
    <div className="flex gap-3">

      <div
        className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-xs font-bold ${
          completed
            ? "bg-emerald-500/10 text-emerald-400"
            : "bg-slate-800 text-slate-500"
        }`}
      >
        {number}
      </div>

      <div>
        <p className="text-sm font-medium text-slate-200">
          {title}
        </p>

        <p className="mt-1 text-xs leading-5 text-slate-500">
          {description}
        </p>
      </div>

    </div>
  );
}

function InfoRow({
  label,
  value,
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3">

      <p className="text-[10px] uppercase tracking-[0.14em] text-slate-600">
        {label}
      </p>

      <p className="mt-1 text-xs leading-5 text-slate-300">
        {value}
      </p>

    </div>
  );
}

function MetricCard({
  title,
  value,
  description,
}) {
  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">

      <p className="text-xs font-medium uppercase tracking-[0.14em] text-slate-500">
        {title}
      </p>

      <p className="mt-3 break-words text-xl font-semibold text-white">
        {value}
      </p>

      <p className="mt-2 text-xs text-slate-500">
        {description}
      </p>

    </div>
  );
}

function Panel({
  title,
  icon,
  children,
}) {
  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5 shadow-xl">

      <div className="mb-5 flex items-center gap-2 text-sm font-semibold text-slate-200">

        <span className="text-cyan-400">
          {icon}
        </span>

        {title}

      </div>

      {children}

    </section>
  );
}
