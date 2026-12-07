import { motion } from "framer-motion";
import { Lock } from "lucide-react";

interface RiskGaugeProps {
  score: number;
  severity: string;
  locked: boolean;
}

export function RiskGauge({ score, severity, locked }: RiskGaugeProps) {
  const clamped = Math.max(0, Math.min(1, score));
  const radius = 58;
  const circumference = Math.PI * radius;
  const offset = circumference * (1 - clamped);

  const color =
    clamped >= 0.72
      ? "#ef4444"
      : clamped >= 0.5
        ? "#f59e0b"
        : "#10b981";

  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-slate-200 bg-slate-50/90 p-4 dark:border-slate-800/80 dark:bg-[#0b1120]/90">
      <div className="relative flex items-center justify-center">
        <svg width="150" height="90" viewBox="0 0 150 90" className="overflow-visible">
          <path
            d="M 17 78 A 58 58 0 0 1 133 78"
            fill="none"
            className="stroke-slate-200 dark:stroke-slate-800"
            strokeWidth="11"
            strokeLinecap="round"
          />
          <motion.path
            d="M 17 78 A 58 58 0 0 1 133 78"
            fill="none"
            stroke={color}
            strokeWidth="11"
            strokeLinecap="round"
            strokeDasharray={circumference}
            initial={{ strokeDashoffset: circumference }}
            animate={{ strokeDashoffset: offset }}
            transition={{ duration: 0.8, ease: [0.22, 1, 0.36, 1] }}
            style={{ filter: `drop-shadow(0 0 8px ${color}55)` }}
          />
        </svg>
        <div className="absolute bottom-1 text-center">
          <div className="font-mono text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            {(clamped * 100).toFixed(0)}
            <span className="text-xs font-normal text-slate-500 dark:text-slate-400">/100</span>
          </div>
          <div className="text-[10px] font-semibold uppercase tracking-widest text-slate-500 dark:text-slate-400">
            ML Risk Score
          </div>
        </div>
      </div>

      <div className="mt-3 flex flex-wrap items-center justify-center gap-1.5">
        <span
          className={`rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${
            severity === "CRITICAL"
              ? "border-red-200 bg-red-50 text-red-700 dark:border-red-500/30 dark:bg-red-500/15 dark:text-red-400"
              : "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300"
          }`}
        >
          {severity}
        </span>
        {locked && (
          <span className="inline-flex items-center gap-1 rounded-full border border-cyan-200 bg-cyan-50 px-2.5 py-0.5 font-mono text-[11px] font-medium text-cyan-800 dark:border-cyan-500/30 dark:bg-cyan-500/10 dark:text-cyan-300">
            <Lock className="h-3 w-3" />
            ML Override Locked
          </span>
        )}
      </div>
    </div>
  );
}
