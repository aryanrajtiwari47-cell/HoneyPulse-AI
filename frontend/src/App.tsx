import { useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Activity,
  Check,
  Copy,
  Cpu,
  Dna,
  Download,
  Filter,
  Flame,
  Layers,
  Lock,
  Moon,
  Play,
  Radar,
  Search,
  Shield,
  ShieldAlert,
  Sparkles,
  Sun,
  TrendingDown,
  Zap,
} from "lucide-react";
import { AnimatedCounter } from "./components/AnimatedCounter";
import { PipelineTraceBanner } from "./components/PipelineTraceBanner";
import { RiskGauge } from "./components/RiskGauge";
import { TerminalReplay } from "./components/TerminalReplay";
import {
  FALLBACK_METRICS,
  FALLBACK_THREATS,
  SESSION_COMMANDS,
  buildFallbackReplay,
} from "./data/fallbackData";
import type {
  PipelineMetrics,
  ReplayResponse,
  ScenarioType,
  ThreatIntelReport,
} from "./types";

type TabId = "workbench" | "dna" | "roi";

const API_BASE = "/api";

export default function App() {
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const [apiMode, setApiMode] = useState<"live" | "demo">("demo");
  const [metrics, setMetrics] = useState<PipelineMetrics>(FALLBACK_METRICS);
  const [threats, setThreats] = useState<ThreatIntelReport[]>(FALLBACK_THREATS);
  const [selectedId, setSelectedId] = useState<string>(FALLBACK_THREATS[0].session_id);
  const [activeTab, setActiveTab] = useState<TabId>("workbench");

  const [searchQuery, setSearchQuery] = useState("");
  const [dnaFilter, setDnaFilter] = useState<string>("ALL");

  const [scenario, setScenario] = useState<ScenarioType>("Mirai-ARM7");
  const [replayIp, setReplayIp] = useState("192.168.56.99");
  const [replaying, setReplaying] = useState(false);
  const [replayError, setReplayError] = useState<string | null>(null);
  const [liveTrace, setLiveTrace] = useState<ThreatIntelReport | null>(null);

  const [mlThreshold, setMlThreshold] = useState(0.5);
  const [dailySessions, setDailySessions] = useState(25000);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [showStix, setShowStix] = useState(false);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", theme === "dark");
  }, [theme]);

  useEffect(() => {
    let active = true;
    async function loadFromApi() {
      try {
        const [mRes, tRes] = await Promise.all([
          fetch(`${API_BASE}/metrics`),
          fetch(`${API_BASE}/threats`),
        ]);
        if (!mRes.ok || !tRes.ok) throw new Error("API unavailable");
        const [mData, tData]: [PipelineMetrics, ThreatIntelReport[]] = await Promise.all([
          mRes.json(),
          tRes.json(),
        ]);
        if (!active) return;
        if (!Array.isArray(tData)) throw new Error("Invalid threats payload");
        setMetrics(mData);
        if (tData.length > 0) {
          setThreats(tData);
          setSelectedId(tData[0].session_id);
        }
        setApiMode("live");
      } catch {
        if (!active) return;
        setApiMode("demo");
      }
    }
    loadFromApi();
    return () => {
      active = false;
    };
  }, []);

  const dnaOptions = useMemo(() => {
    const unique = Array.from(new Set(threats.map((t) => t.behavioral_dna)));
    return ["ALL", ...unique];
  }, [threats]);

  const filteredThreats = useMemo(() => {
    return threats.filter((t) => {
      const matchesDna = dnaFilter === "ALL" || t.behavioral_dna === dnaFilter;
      const q = searchQuery.trim().toLowerCase();
      const matchesQuery =
        !q ||
        t.session_id.toLowerCase().includes(q) ||
        t.src_ip.toLowerCase().includes(q) ||
        t.behavioral_dna.toLowerCase().includes(q) ||
        t.iocs.targeted_sensor.toLowerCase().includes(q);
      return matchesDna && matchesQuery;
    });
  }, [threats, dnaFilter, searchQuery]);

  const activeThreat = useMemo(() => {
    return (
      threats.find((t) => t.session_id === selectedId) ??
      filteredThreats[0] ??
      threats[0]
    );
  }, [threats, filteredThreats, selectedId]);

  const dnaClusters = useMemo(() => {
    const map = new Map<
      string,
      { name: string; fingerprint: string; ips: Set<string>; count: number; maxRisk: number }
    >();
    for (const t of threats) {
      const existing = map.get(t.behavioral_dna);
      if (existing) {
        existing.ips.add(t.src_ip);
        existing.count += 1;
        existing.maxRisk = Math.max(existing.maxRisk, t.ml_risk_score);
      } else {
        map.set(t.behavioral_dna, {
          name: t.behavioral_dna,
          fingerprint: t.dna_fingerprint,
          ips: new Set([t.src_ip]),
          count: 1,
          maxRisk: t.ml_risk_score,
        });
      }
    }
    return Array.from(map.values());
  }, [threats]);

  const roiStats = useMemo(() => {
    const filterRatio = metrics.noise_filtered_pct / 100;
    const pureTokensPerDay = dailySessions * 700;
    const hybridTokensPerDay = Math.round(dailySessions * (1 - filterRatio) * 700);
    const savedTokensPerMonth = (pureTokensPerDay - hybridTokensPerDay) * 30;
    const pureMonthlyUsd = (pureTokensPerDay * 30 * 0.15) / 1_000_000;
    const hybridMonthlyUsd = (hybridTokensPerDay * 30 * 0.15) / 1_000_000;
    return {
      pureTokensPerDay,
      hybridTokensPerDay,
      savedTokensPerMonth,
      pureMonthlyUsd,
      hybridMonthlyUsd,
      savedMonthlyUsd: pureMonthlyUsd - hybridMonthlyUsd,
    };
  }, [dailySessions, metrics.noise_filtered_pct]);

  async function handleReplay() {
    setReplayError(null);
    const trimmed = replayIp.trim();
    const ipv4Regex =
      /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
    if (!ipv4Regex.test(trimmed)) {
      setReplayError("Enter a valid IPv4 address (e.g. 192.168.56.99)");
      return;
    }

    setReplaying(true);
    try {
      if (apiMode === "live") {
        const res = await fetch(
          `${API_BASE}/replay?src_ip=${encodeURIComponent(trimmed)}`,
          { method: "POST" }
        );
        if (!res.ok) {
          const err = await res.json().catch(() => ({ detail: "Replay failed" }));
          throw new Error(err.detail || "Replay failed");
        }
        const data: ReplayResponse = await res.json();
        setMetrics(data.metrics);
        setThreats((prev) => [data.live_report, ...prev]);
        setSelectedId(data.live_report.session_id);
        setLiveTrace(data.live_report);
      } else {
        await new Promise((r) => setTimeout(r, 420));
        const report = buildFallbackReplay(scenario, trimmed);
        setMetrics((prev) => ({
          ...prev,
          total_sessions: prev.total_sessions + 1,
          escalated_to_llm: prev.escalated_to_llm + 1,
        }));
        setThreats((prev) => [report, ...prev]);
        setSelectedId(report.session_id);
        setLiveTrace(report);
      }
      setActiveTab("workbench");
    } catch (err) {
      setReplayError(err instanceof Error ? err.message : "Replay failed");
    } finally {
      setReplaying(false);
    }
  }

  function handleCopy(key: string, text: string) {
    if (!navigator.clipboard?.writeText) return;
    navigator.clipboard
      .writeText(text)
      .then(() => {
        setCopiedKey(key);
        setTimeout(() => setCopiedKey(null), 1600);
      })
      .catch(() => {});
  }

  function handleDownloadStix(report: ThreatIntelReport) {
    const blob = new Blob([JSON.stringify(report.stix_bundle, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    const safeSessionId = report.session_id.replace(/[^a-zA-Z0-9_-]/g, "_");
    a.href = url;
    a.download = `${safeSessionId}-stix21.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const activeCommands =
    SESSION_COMMANDS[activeThreat?.session_id ?? ""] ?? [
      "enable",
      "cd /tmp",
      ...(activeThreat?.iocs.payload_urls.map((u) => `wget ${u} -O /tmp/.bin`) ?? [
        "uname -a && cat /etc/passwd",
      ]),
      "chmod +x /tmp/.bin && /tmp/.bin",
    ];

  return (
    <div className="min-h-screen text-slate-900 transition-colors duration-200 dark:text-slate-100">
      {/* Top SOC Command Header */}
      <header className="sticky top-0 z-30 border-b border-slate-200/90 bg-white/85 backdrop-blur-xl dark:border-slate-800/80 dark:bg-[#060911]/85">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-200 bg-gradient-to-br from-cyan-50 to-sky-100 shadow-sm dark:border-cyan-500/30 dark:from-cyan-500/20 dark:to-slate-900 dark:shadow-inner dark:shadow-cyan-500/10">
              <Shield className="h-5 w-5 text-cyan-600 dark:text-cyan-400" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-base font-bold tracking-tight text-slate-900 dark:text-white sm:text-lg">
                  HoneyPulse AI
                </h1>
                <span className="rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-[10px] font-semibold text-slate-600 dark:border-slate-700/80 dark:bg-slate-900 dark:text-slate-400">
                  CODEFORT 2027 · PS-4
                </span>
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Hybrid ML Triage Gate + Schema-Locked Threat Intelligence
              </p>
            </div>
          </div>

          {/* Live Replay Bar + Connection Status + Theme Toggle */}
          <div className="flex flex-wrap items-center gap-2.5">
            <div className="flex items-center gap-1.5 rounded-full border border-slate-200 bg-slate-100/90 px-3 py-1 text-xs dark:border-slate-800 dark:bg-slate-900/90">
              <span
                className={`h-2 w-2 rounded-full ${
                  apiMode === "live"
                    ? "bg-emerald-500 shadow-[0_0_8px_#10b981] dark:bg-emerald-400 dark:shadow-[0_0_8px_#34d399]"
                    : "bg-cyan-500 shadow-[0_0_8px_#06b6d4] dark:bg-cyan-400 dark:shadow-[0_0_8px_#22d3ee]"
                } animate-pulse`}
              />
              <span className="font-mono text-[11px] font-medium text-slate-700 dark:text-slate-300">
                {apiMode === "live" ? "FASTAPI LIVE" : "INTERACTIVE DEMO"}
              </span>
            </div>

            <div className="flex items-center gap-1.5 rounded-xl border border-slate-200 bg-slate-100/80 p-1 dark:border-slate-800 dark:bg-slate-900/80">
              <select
                value={scenario}
                onChange={(e) => setScenario(e.target.value as ScenarioType)}
                className="rounded-lg bg-transparent px-2 py-1 text-xs font-medium text-slate-800 outline-none dark:text-slate-200"
                aria-label="Attack scenario"
              >
                <option value="Mirai-ARM7" className="bg-white text-slate-900 dark:bg-slate-900 dark:text-slate-100">
                  Mirai-ARM7
                </option>
                <option value="Mozi-Botnet" className="bg-white text-slate-900 dark:bg-slate-900 dark:text-slate-100">
                  Mozi-Botnet
                </option>
                <option value="IoT-Recon" className="bg-white text-slate-900 dark:bg-slate-900 dark:text-slate-100">
                  IoT-Recon
                </option>
              </select>

              <input
                type="text"
                value={replayIp}
                onChange={(e) => setReplayIp(e.target.value)}
                placeholder="192.168.56.99"
                className="w-28 rounded-lg border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-900 outline-none focus:border-cyan-500 dark:border-slate-800 dark:bg-[#060911] dark:text-slate-200 dark:focus:border-cyan-500/60"
                aria-label="Attacker source IP"
              />

              <button
                onClick={handleReplay}
                disabled={replaying}
                className="inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 px-3 py-1.5 text-xs font-semibold text-white shadow-sm shadow-cyan-600/20 transition hover:brightness-110 active:scale-[0.98] disabled:opacity-60 dark:from-cyan-500 dark:to-blue-600"
              >
                <Zap className="h-3.5 w-3.5" />
                {replaying ? "Triaging..." : "Launch Attack"}
              </button>
            </div>

            {/* Theme Switch Button */}
            <button
              onClick={() => setTheme((prev) => (prev === "light" ? "dark" : "light"))}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 shadow-sm transition hover:bg-slate-50 active:scale-[0.97] dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
              aria-label="Toggle color theme"
              title={theme === "light" ? "Switch to dark theme" : "Switch to light theme"}
            >
              {theme === "light" ? (
                <>
                  <Moon className="h-3.5 w-3.5 text-slate-600" />
                  <span>Dark</span>
                </>
              ) : (
                <>
                  <Sun className="h-3.5 w-3.5 text-amber-400" />
                  <span>Light</span>
                </>
              )}
            </button>
          </div>
        </div>

        {replayError && (
          <div className="border-t border-red-200 bg-red-50 px-6 py-1.5 text-xs font-medium text-red-700 dark:border-red-500/30 dark:bg-red-950/50 dark:text-red-300">
            {replayError}
          </div>
        )}
      </header>

      <main className="mx-auto max-w-7xl space-y-6 px-4 py-6 sm:px-6">
        <PipelineTraceBanner report={liveTrace} onDismiss={() => setLiveTrace(null)} />

        {/* KPI Row */}
        <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.35, delay: 0.02 }}
            className="rounded-2xl border border-slate-200/90 bg-white/95 p-4 shadow-sm shadow-slate-200/50 backdrop-blur dark:border-slate-800/80 dark:bg-[#0b1120]/85 dark:shadow-none"
          >
            <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
              <span>Brute-Force Noise Filtered</span>
              <Filter className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
            </div>
            <div className="mt-2 font-mono text-2xl font-bold text-slate-900 dark:text-white">
              <AnimatedCounter value={metrics.noise_filtered_pct} decimals={1} suffix="%" />
            </div>
            <div className="mt-1 text-xs font-medium text-emerald-600 dark:text-emerald-400">
              {metrics.noise_dropped} / {metrics.total_sessions} sessions dropped pre-LLM
            </div>
          </motion.div>

          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.35, delay: 0.08 }}
            className="rounded-2xl border border-slate-200/90 bg-white/95 p-4 shadow-sm shadow-slate-200/50 backdrop-blur dark:border-slate-800/80 dark:bg-[#0b1120]/85 dark:shadow-none"
          >
            <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
              <span>ML Gate Latency</span>
              <Cpu className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
            </div>
            <div className="mt-2 font-mono text-2xl font-bold text-slate-900 dark:text-white">
              <AnimatedCounter value={metrics.ml_latency_ms} decimals={1} suffix=" ms" />
            </div>
            <div className="mt-1 text-xs font-medium text-cyan-700 dark:text-cyan-400">
              {metrics.avg_ms_per_session.toFixed(3)} ms / session average
            </div>
          </motion.div>

          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.35, delay: 0.14 }}
            className="rounded-2xl border border-slate-200/90 bg-white/95 p-4 shadow-sm shadow-slate-200/50 backdrop-blur dark:border-slate-800/80 dark:bg-[#0b1120]/85 dark:shadow-none"
          >
            <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
              <span>LLM Token Cost Saved</span>
              <TrendingDown className="h-4 w-4 text-amber-600 dark:text-amber-400" />
            </div>
            <div className="mt-2 font-mono text-2xl font-bold text-slate-900 dark:text-white">
              <AnimatedCounter value={metrics.token_cost_saved_pct} decimals={1} suffix="%" />
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              {metrics.hybrid_tokens_est.toLocaleString()} vs{" "}
              {metrics.pure_llm_tokens_est.toLocaleString()} tokens
            </div>
          </motion.div>

          <motion.div
            initial={{ opacity: 0, y: 12 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.35, delay: 0.2 }}
            className="rounded-2xl border border-slate-200/90 bg-white/95 p-4 shadow-sm shadow-slate-200/50 backdrop-blur dark:border-slate-800/80 dark:bg-[#0b1120]/85 dark:shadow-none"
          >
            <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
              <span>Behavioral DNA Clusters</span>
              <Dna className="h-4 w-4 text-violet-600 dark:text-violet-400" />
            </div>
            <div className="mt-2 font-mono text-2xl font-bold text-slate-900 dark:text-white">
              <AnimatedCounter value={metrics.unique_dna_clusters} />
            </div>
            <div className="mt-1 text-xs font-medium text-violet-700 dark:text-violet-300">
              {metrics.escalated_to_llm} critical sessions escalated
            </div>
          </motion.div>
        </section>

        {/* Prominent Judge-Friendly Navigation Dock */}
        <section aria-label="Primary sections" className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-mono text-[11px] font-semibold uppercase tracking-widest text-slate-500 dark:text-slate-400">
              Interactive Views · Click to Switch
            </span>
            <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
              <Lock className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
              <span>Pydantic Schema Pass: </span>
              <span className="font-mono font-semibold text-emerald-600 dark:text-emerald-400">
                {metrics.pydantic_schema_pass_pct ?? 100}%
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            {(
              [
                {
                  id: "workbench",
                  step: "01",
                  label: "Threat Workbench",
                  subtitle: "Incident queue, risk gauge & terminal replay",
                  icon: ShieldAlert,
                },
                {
                  id: "dna",
                  step: "02",
                  label: "ML Funnel & DNA",
                  subtitle: "Noise compression & IP-agnostic clustering",
                  icon: Radar,
                },
                {
                  id: "roi",
                  step: "03",
                  label: "Cost & ROI Simulator",
                  subtitle: "Scale slider & monthly LLM savings",
                  icon: Activity,
                },
              ] as const
            ).map(({ id, step, label, subtitle, icon: Icon }) => {
              const isActive = activeTab === id;
              return (
                <button
                  key={id}
                  onClick={() => setActiveTab(id)}
                  className={`group relative flex items-center gap-3.5 overflow-hidden rounded-2xl border p-3.5 text-left transition-all duration-200 ${
                    isActive
                      ? "border-cyan-500 bg-gradient-to-r from-cyan-600 to-blue-600 text-white shadow-lg shadow-cyan-600/25 ring-2 ring-cyan-400/40 dark:border-cyan-400/70 dark:shadow-cyan-500/20"
                      : "border-slate-200/90 bg-white/95 text-slate-800 shadow-sm hover:-translate-y-0.5 hover:border-cyan-400 hover:shadow-md dark:border-slate-700/80 dark:bg-[#0d1526] dark:text-slate-100 dark:hover:border-cyan-500/60"
                  }`}
                >
                  {isActive && (
                    <motion.span
                      layoutId="activeTabGlow"
                      transition={{ type: "spring", stiffness: 380, damping: 30 }}
                      className="pointer-events-none absolute inset-0 bg-gradient-to-r from-white/10 to-transparent"
                    />
                  )}
                  <div
                    className={`relative z-10 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl transition ${
                      isActive
                        ? "bg-white/20 text-white"
                        : "bg-cyan-50 text-cyan-700 group-hover:bg-cyan-100 dark:bg-cyan-500/15 dark:text-cyan-300 dark:group-hover:bg-cyan-500/25"
                    }`}
                  >
                    <Icon className="h-5 w-5" />
                  </div>
                  <div className="relative z-10 min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span
                        className={`font-mono text-[10px] font-bold ${
                          isActive ? "text-cyan-100" : "text-cyan-600 dark:text-cyan-400"
                        }`}
                      >
                        {step}
                      </span>
                      <span className="truncate text-sm font-bold tracking-tight">
                        {label}
                      </span>
                    </div>
                    <p
                      className={`mt-0.5 truncate text-[11px] ${
                        isActive ? "text-cyan-50/90" : "text-slate-500 dark:text-slate-400"
                      }`}
                    >
                      {subtitle}
                    </p>
                  </div>
                </button>
              );
            })}
          </div>
        </section>

        {/* Tab Content */}
        <AnimatePresence mode="wait">
          {activeTab === "workbench" && activeThreat && (
            <motion.section
              key="workbench"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -8 }}
              transition={{ duration: 0.25 }}
              className="grid grid-cols-1 gap-5 lg:grid-cols-12"
            >
              {/* Left Rail: Escalated Incident Queue */}
              <div className="space-y-3 lg:col-span-4">
                <div className="rounded-2xl border border-slate-200/90 bg-white/95 p-3.5 shadow-sm shadow-slate-200/50 dark:border-slate-800/80 dark:bg-[#0b1120]/90 dark:shadow-none">
                  <div className="mb-3 flex items-center justify-between">
                    <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-700 dark:text-slate-300">
                      Escalated Queue ({filteredThreats.length})
                    </h2>
                    <span className="rounded border border-red-200 bg-red-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-red-700 dark:border-transparent dark:bg-red-500/15 dark:text-red-400">
                      POST-COMPROMISE
                    </span>
                  </div>

                  <div className="space-y-2">
                    <div className="relative">
                      <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-400 dark:text-slate-500" />
                      <input
                        type="text"
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                        placeholder="Filter IP, session, sensor..."
                        className="w-full rounded-lg border border-slate-200 bg-slate-50 py-1.5 pl-8 pr-3 text-xs text-slate-900 outline-none focus:border-cyan-500 dark:border-slate-800 dark:bg-[#060911] dark:text-slate-200 dark:focus:border-cyan-500/50"
                      />
                    </div>

                    <select
                      value={dnaFilter}
                      onChange={(e) => setDnaFilter(e.target.value)}
                      className="w-full rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-800 outline-none focus:border-cyan-500 dark:border-slate-800 dark:bg-[#060911] dark:text-slate-300 dark:focus:border-cyan-500/50"
                    >
                      {dnaOptions.map((opt) => (
                        <option key={opt} value={opt}>
                          {opt === "ALL" ? "All Behavioral DNA Families" : opt}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="mt-3 max-h-[540px] space-y-2 overflow-y-auto pr-1">
                    {filteredThreats.map((item) => {
                      const selected = item.session_id === activeThreat.session_id;
                      return (
                        <motion.button
                          key={item.session_id}
                          layout
                          onClick={() => setSelectedId(item.session_id)}
                          className={`w-full rounded-xl border p-3 text-left transition ${
                            selected
                              ? "border-cyan-500 bg-cyan-50/70 shadow-sm dark:border-cyan-500/50 dark:bg-cyan-950/25 dark:shadow-md dark:shadow-cyan-950/30"
                              : "border-slate-200 bg-slate-50/70 hover:border-slate-300 dark:border-slate-800/80 dark:bg-[#070b14] dark:hover:border-slate-700"
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono text-xs font-semibold text-slate-900 dark:text-white">
                              {item.src_ip}
                            </span>
                            <span className="rounded border border-red-200 bg-red-50 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-red-700 dark:border-transparent dark:bg-red-500/15 dark:text-red-400">
                              {(item.ml_risk_score * 100).toFixed(0)}%
                            </span>
                          </div>
                          <div className="mt-1 flex items-center justify-between text-[11px] text-slate-600 dark:text-slate-400">
                            <span className="truncate">{item.behavioral_dna}</span>
                            <span className="font-mono text-[10px] text-slate-500">
                              {item.session_id}
                            </span>
                          </div>
                          <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                            <div
                              className="h-full rounded-full bg-gradient-to-r from-amber-500 to-red-500"
                              style={{ width: `${Math.round(item.ml_risk_score * 100)}%` }}
                            />
                          </div>
                        </motion.button>
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* Right Pane: Incident Dossier */}
              <div className="space-y-4 lg:col-span-8">
                <motion.div
                  key={activeThreat.session_id}
                  initial={{ opacity: 0, y: 6 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.25 }}
                  className="space-y-4 rounded-2xl border border-slate-200/90 bg-white/95 p-5 shadow-sm shadow-slate-200/50 dark:border-slate-800/80 dark:bg-[#0b1120]/90 dark:shadow-none"
                >
                  {/* Dossier Header */}
                  <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4 dark:border-slate-800/80">
                    <div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-lg font-bold text-slate-900 dark:text-white">
                          {activeThreat.src_ip}
                        </span>
                        <span className="rounded-md border border-cyan-200 bg-cyan-50 px-2 py-0.5 font-mono text-xs font-medium text-cyan-800 dark:border-cyan-500/30 dark:bg-cyan-500/10 dark:text-cyan-300">
                          {activeThreat.behavioral_dna}
                        </span>
                        <span className="rounded-md border border-slate-200 bg-slate-100 px-2 py-0.5 font-mono text-[11px] text-slate-600 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-400">
                          DNA #{activeThreat.dna_fingerprint.slice(0, 8)}
                        </span>
                      </div>
                      <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
                        Session <span className="font-mono font-medium text-slate-700 dark:text-slate-300">{activeThreat.session_id}</span> · Sensor{" "}
                        <span className="font-mono font-medium text-slate-700 dark:text-slate-300">{activeThreat.iocs.targeted_sensor}</span> · Engine{" "}
                        <span className="font-mono font-medium text-cyan-700 dark:text-cyan-300">{activeThreat.engine_used}</span>
                      </p>
                    </div>

                    <div className="flex flex-wrap gap-1.5">
                      {activeThreat.mitre_techniques.map((m) => (
                        <span
                          key={m.technique_id}
                          title={`${m.tactic}: ${m.name}`}
                          className="rounded-lg border border-amber-200 bg-amber-50 px-2.5 py-1 font-mono text-[11px] font-medium text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300"
                        >
                          {m.technique_id} · {m.name}
                        </span>
                      ))}
                    </div>
                  </div>

                  {/* Gauge + AI Summary & Decoy */}
                  <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                    <RiskGauge
                      score={activeThreat.ml_risk_score}
                      severity={activeThreat.severity}
                      locked={activeThreat.ml_override_locked}
                    />

                    <div className="space-y-3 md:col-span-2">
                      <div className="rounded-xl border border-slate-200 bg-slate-50/90 p-3.5 dark:border-slate-800 dark:bg-[#070b14]">
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-cyan-700 dark:text-cyan-400">
                          <Sparkles className="h-3.5 w-3.5" />
                          Threat Summary
                        </div>
                        <p className="mt-1.5 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
                          {activeThreat.attack_summary}
                        </p>
                      </div>

                      <div className="rounded-xl border border-emerald-200 bg-emerald-50/70 p-3.5 dark:border-emerald-500/25 dark:bg-emerald-950/15">
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
                          <Flame className="h-3.5 w-3.5" />
                          Adaptive Cowrie Decoy Hint
                        </div>
                        <p className="mt-1.5 text-xs leading-relaxed text-emerald-900 dark:text-emerald-100/90">
                          {activeThreat.adaptive_decoy_hint}
                        </p>
                      </div>
                    </div>
                  </div>

                  {/* Terminal Replay */}
                  <TerminalReplay
                    sessionId={activeThreat.session_id}
                    sensor={activeThreat.iocs.targeted_sensor}
                    commands={activeCommands}
                    credentials={activeThreat.iocs.credentials_tried}
                  />

                  {/* Defense Pack */}
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <div className="rounded-xl border border-slate-200 bg-slate-50/90 p-3.5 dark:border-slate-800 dark:bg-[#070b14]">
                      <div className="flex items-center justify-between">
                        <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                          Instant Firewall Block (iptables)
                        </span>
                        <button
                          onClick={() => handleCopy("iptables", activeThreat.iptables_rule)}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 transition hover:border-cyan-500 hover:text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-cyan-500/50 dark:hover:text-white"
                        >
                          {copiedKey === "iptables" ? (
                            <>
                              <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" /> Copied
                            </>
                          ) : (
                            <>
                              <Copy className="h-3 w-3" /> Copy
                            </>
                          )}
                        </button>
                      </div>
                      <pre className="mt-2 overflow-x-auto font-mono text-xs font-medium text-red-700 dark:text-red-300">
                        {activeThreat.iptables_rule}
                      </pre>
                    </div>

                    <div className="rounded-xl border border-slate-200 bg-slate-50/90 p-3.5 dark:border-slate-800 dark:bg-[#070b14]">
                      <div className="flex items-center justify-between">
                        <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                          STIX 2.1 Bundle & Fail2ban
                        </span>
                        <div className="flex items-center gap-1.5">
                          <button
                            onClick={() => setShowStix((v) => !v)}
                            className="rounded-md border border-slate-300 bg-white px-2 py-1 text-[11px] font-medium text-slate-700 transition hover:border-cyan-500 hover:text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-cyan-500/50 dark:hover:text-white"
                          >
                            {showStix ? "Hide JSON" : "Inspect STIX"}
                          </button>
                          <button
                            onClick={() => handleDownloadStix(activeThreat)}
                            className="inline-flex items-center gap-1 rounded-md border border-cyan-300 bg-cyan-50 px-2 py-1 text-[11px] font-semibold text-cyan-800 transition hover:bg-cyan-100 dark:border-cyan-500/40 dark:bg-cyan-500/15 dark:text-cyan-300 dark:hover:bg-cyan-500/25"
                          >
                            <Download className="h-3 w-3" /> STIX
                          </button>
                        </div>
                      </div>
                      <p className="mt-2 font-mono text-xs text-slate-700 dark:text-slate-300">
                        {activeThreat.fail2ban_hint}
                      </p>
                    </div>
                  </div>

                  <AnimatePresence>
                    {showStix && (
                      <motion.pre
                        initial={{ opacity: 0, height: 0 }}
                        animate={{ opacity: 1, height: "auto" }}
                        exit={{ opacity: 0, height: 0 }}
                        className="max-h-60 overflow-auto rounded-xl border border-slate-300 bg-slate-900 p-3.5 font-mono text-[11px] text-cyan-200 dark:border-slate-800 dark:bg-[#050810]"
                      >
                        {JSON.stringify(activeThreat.stix_bundle, null, 2)}
                      </motion.pre>
                    )}
                  </AnimatePresence>
                </motion.div>
              </div>
            </motion.section>
          )}

          {activeTab === "dna" && (
            <motion.section
              key="dna"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -8 }}
              transition={{ duration: 0.25 }}
              className="grid grid-cols-1 gap-5 lg:grid-cols-12"
            >
              {/* Animated Triage Funnel */}
              <div className="space-y-4 rounded-2xl border border-slate-200/90 bg-white/95 p-5 shadow-sm shadow-slate-200/50 dark:border-slate-800/80 dark:bg-[#0b1120]/90 dark:shadow-none lg:col-span-5">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                    Cost-Control Triage Funnel
                  </h2>
                  <Layers className="h-4 w-4 text-cyan-600 dark:text-cyan-400" />
                </div>

                <div className="space-y-3 pt-2">
                  {[
                    {
                      label: "1. Raw Cowrie Sessions",
                      count: metrics.total_sessions,
                      pct: 100,
                      color: "from-slate-500 to-slate-400",
                    },
                    {
                      label: `2. ML Gate Sensitivity (${mlThreshold.toFixed(2)})`,
                      count: Math.max(
                        1,
                        Math.round(metrics.total_sessions * (1 - mlThreshold * 0.85))
                      ),
                      pct: Math.round((1 - mlThreshold * 0.85) * 100),
                      color: "from-amber-500 to-orange-500",
                    },
                    {
                      label: "3. Escalated to Schema-Locked LLM",
                      count: metrics.escalated_to_llm,
                      pct: Math.max(
                        6,
                        Math.round((metrics.escalated_to_llm / metrics.total_sessions) * 100)
                      ),
                      color: "from-cyan-500 to-red-500",
                    },
                  ].map((stage) => (
                    <div key={stage.label} className="space-y-1.5">
                      <div className="flex justify-between text-xs">
                        <span className="text-slate-600 dark:text-slate-300">{stage.label}</span>
                        <span className="font-mono font-semibold text-slate-900 dark:text-white">
                          {stage.count}
                        </span>
                      </div>
                      <div className="h-3 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-900">
                        <motion.div
                          initial={{ width: 0 }}
                          animate={{ width: `${stage.pct}%` }}
                          transition={{ duration: 0.6, ease: [0.22, 1, 0.36, 1] }}
                          className={`h-full rounded-full bg-gradient-to-r ${stage.color}`}
                        />
                      </div>
                    </div>
                  ))}
                </div>

                <div className="rounded-xl border border-slate-200 bg-slate-50/90 p-3.5 dark:border-slate-800 dark:bg-[#070b14]">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-slate-700 dark:text-slate-300">
                      Simulate ML Gate Threshold
                    </span>
                    <span className="font-mono font-semibold text-cyan-700 dark:text-cyan-400">
                      {mlThreshold.toFixed(2)}
                    </span>
                  </div>
                  <input
                    type="range"
                    min={0.25}
                    max={0.85}
                    step={0.05}
                    value={mlThreshold}
                    onChange={(e) => setMlThreshold(Number(e.target.value))}
                    className="mt-2 w-full accent-cyan-600 dark:accent-cyan-400"
                  />
                </div>
              </div>

              {/* IP-Agnostic DNA Cluster Cards */}
              <div className="space-y-4 rounded-2xl border border-slate-200/90 bg-white/95 p-5 shadow-sm shadow-slate-200/50 dark:border-slate-800/80 dark:bg-[#0b1120]/90 dark:shadow-none lg:col-span-7">
                <div className="flex items-center justify-between">
                  <div>
                    <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                      IP-Agnostic Behavioral DNA Clusters
                    </h2>
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      TF-IDF + KMeans groups rotating botnet IPs by shared command structure
                    </p>
                  </div>
                  <Dna className="h-4 w-4 text-violet-600 dark:text-violet-400" />
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {dnaClusters.map((c, idx) => (
                    <motion.div
                      key={c.name}
                      initial={{ opacity: 0, scale: 0.96 }}
                      animate={{ opacity: 1, scale: 1 }}
                      transition={{ delay: idx * 0.08 }}
                      className="rounded-xl border border-slate-200 bg-slate-50/90 p-4 dark:border-slate-800 dark:bg-[#070b14]"
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-xs font-semibold text-cyan-800 dark:text-cyan-300">
                          {c.name}
                        </span>
                        <span className="rounded border border-red-200 bg-red-50 px-2 py-0.5 font-mono text-[10px] font-semibold text-red-700 dark:border-transparent dark:bg-red-500/15 dark:text-red-400">
                          max {(c.maxRisk * 100).toFixed(0)}%
                        </span>
                      </div>
                      <div className="mt-2 font-mono text-[11px] text-slate-500">
                        SHA-256: {c.fingerprint}
                      </div>
                      <div className="mt-3 flex flex-wrap gap-1.5">
                        {Array.from(c.ips).map((ip) => (
                          <span
                            key={ip}
                            className="rounded-md border border-slate-200 bg-white px-2 py-0.5 font-mono text-[10px] text-slate-700 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300"
                          >
                            {ip}
                          </span>
                        ))}
                      </div>
                    </motion.div>
                  ))}
                </div>
              </div>
            </motion.section>
          )}

          {activeTab === "roi" && (
            <motion.section
              key="roi"
              initial={{ opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0, y: -8 }}
              transition={{ duration: 0.25 }}
              className="space-y-5 rounded-2xl border border-slate-200/90 bg-white/95 p-5 shadow-sm shadow-slate-200/50 dark:border-slate-800/80 dark:bg-[#0b1120]/90 dark:shadow-none"
            >
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                    SOC Scale & LLM Cost Savings Simulator
                  </h2>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Compare sending every Cowrie session to an LLM vs. HoneyPulse ML pre-filtering
                  </p>
                </div>

                <div className="flex items-center gap-3 rounded-xl border border-slate-200 bg-slate-50 px-4 py-2 dark:border-slate-800 dark:bg-[#070b14]">
                  <Play className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" />
                  <span className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    Daily Sessions:
                  </span>
                  <span className="font-mono text-sm font-bold text-cyan-700 dark:text-cyan-300">
                    {dailySessions.toLocaleString()}
                  </span>
                </div>
              </div>

              <input
                type="range"
                min={1000}
                max={100000}
                step={1000}
                value={dailySessions}
                onChange={(e) => setDailySessions(Number(e.target.value))}
                className="w-full accent-cyan-600 dark:accent-cyan-400"
              />

              <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
                <div className="rounded-xl border border-red-200 bg-red-50/70 p-4 dark:border-red-500/25 dark:bg-red-950/15">
                  <div className="text-xs font-medium text-red-700 dark:text-red-300">
                    Pure LLM (No ML Gate)
                  </div>
                  <div className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-white">
                    <AnimatedCounter value={roiStats.pureMonthlyUsd} decimals={2} prefix="$" suffix="/mo" />
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                    {roiStats.pureTokensPerDay.toLocaleString()} tokens/day
                  </div>
                </div>

                <div className="rounded-xl border border-cyan-200 bg-cyan-50/70 p-4 dark:border-cyan-500/25 dark:bg-cyan-950/15">
                  <div className="text-xs font-medium text-cyan-800 dark:text-cyan-300">
                    HoneyPulse Hybrid Gate
                  </div>
                  <div className="mt-1 font-mono text-2xl font-bold text-slate-900 dark:text-white">
                    <AnimatedCounter value={roiStats.hybridMonthlyUsd} decimals={2} prefix="$" suffix="/mo" />
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-600 dark:text-slate-400">
                    {roiStats.hybridTokensPerDay.toLocaleString()} tokens/day
                  </div>
                </div>

                <div className="rounded-xl border border-emerald-200 bg-emerald-50/80 p-4 dark:border-emerald-500/30 dark:bg-emerald-950/20">
                  <div className="text-xs font-medium text-emerald-700 dark:text-emerald-300">
                    Monthly Savings
                  </div>
                  <div className="mt-1 font-mono text-2xl font-bold text-emerald-700 dark:text-emerald-400">
                    <AnimatedCounter value={roiStats.savedMonthlyUsd} decimals={2} prefix="$" suffix="/mo" />
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-emerald-700/80 dark:text-emerald-300/80">
                    {(roiStats.savedTokensPerMonth / 1_000_000).toFixed(1)}M tokens saved/mo
                  </div>
                </div>
              </div>
            </motion.section>
          )}
        </AnimatePresence>
      </main>
    </div>
  );
}
