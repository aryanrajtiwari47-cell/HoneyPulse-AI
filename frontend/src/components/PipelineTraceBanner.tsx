import { AnimatePresence, motion } from "framer-motion";
import { CheckCircle2, Cpu, ShieldAlert, Sparkles, X } from "lucide-react";
import type { ThreatIntelReport } from "../types";

interface PipelineTraceBannerProps {
  report: ThreatIntelReport | null;
  onDismiss: () => void;
}

export function PipelineTraceBanner({ report, onDismiss }: PipelineTraceBannerProps) {
  return (
    <AnimatePresence>
      {report && (
        <motion.div
          initial={{ opacity: 0, y: -12, scale: 0.98 }}
          animate={{ opacity: 1, y: 0, scale: 1 }}
          exit={{ opacity: 0, y: -12, scale: 0.98 }}
          transition={{ duration: 0.3, ease: [0.22, 1, 0.36, 1] }}
          className="relative overflow-hidden rounded-xl border border-cyan-200 bg-gradient-to-r from-cyan-50 via-white to-red-50 p-3.5 shadow-sm dark:border-cyan-500/35 dark:from-cyan-950/60 dark:via-slate-900/90 dark:to-red-950/40 dark:shadow-lg dark:shadow-cyan-950/30"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-cyan-200 bg-cyan-100/80 px-2.5 py-1 font-mono font-semibold text-cyan-800 dark:border-transparent dark:bg-cyan-500/15 dark:text-cyan-300">
                <Sparkles className="h-3.5 w-3.5" />
                LIVE REPLAY TRACE
              </span>

              <div className="flex flex-wrap items-center gap-2 font-mono text-slate-700 dark:text-slate-200">
                <span className="inline-flex items-center gap-1 font-semibold text-emerald-700 dark:text-emerald-400">
                  <CheckCircle2 className="h-3.5 w-3.5" /> 1. ETL Parsed
                </span>
                <span className="text-slate-400 dark:text-slate-600">→</span>
                <span className="inline-flex items-center gap-1 font-semibold text-amber-700 dark:text-amber-300">
                  <Cpu className="h-3.5 w-3.5" /> 2. ML Gate:{" "}
                  {(report.ml_risk_score * 100).toFixed(0)}/100
                </span>
                <span className="text-slate-400 dark:text-slate-600">→</span>
                <span className="inline-flex items-center gap-1 font-semibold text-red-700 dark:text-red-400">
                  <ShieldAlert className="h-3.5 w-3.5" /> 3. Escalated ({report.session_id})
                </span>
              </div>
            </div>

            <button
              onClick={onDismiss}
              className="rounded-lg p-1 text-slate-500 transition hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-white"
              aria-label="Dismiss replay trace"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
