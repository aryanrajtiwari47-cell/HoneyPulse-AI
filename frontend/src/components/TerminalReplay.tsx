import { motion } from "framer-motion";
import { Terminal } from "lucide-react";

interface TerminalReplayProps {
  sessionId: string;
  sensor: string;
  commands: string[];
  credentials: string[];
}

const DANGER_TOKENS = /(wget|curl|chmod|\/tmp\/|\/var\/tmp|mirai|mozi|busybox|\/etc\/rc\.local|\/etc\/passwd)/gi;
const DANGER_TOKEN_TEST = /^(wget|curl|chmod|\/tmp\/|\/var\/tmp|mirai|mozi|busybox|\/etc\/rc\.local|\/etc\/passwd)$/i;

function highlightCommand(cmd: string) {
  const parts = cmd.split(DANGER_TOKENS);
  return parts.map((part, idx) =>
    DANGER_TOKEN_TEST.test(part) ? (
      <span key={idx} className="rounded bg-red-500/20 px-1 font-semibold text-red-300">
        {part}
      </span>
    ) : (
      <span key={idx}>{part}</span>
    )
  );
}

export function TerminalReplay({
  sessionId,
  sensor,
  commands,
  credentials,
}: TerminalReplayProps) {
  return (
    <div className="overflow-hidden rounded-xl border border-slate-300 bg-slate-900 shadow-sm dark:border-slate-800/90 dark:bg-[#050810]">
      <div className="flex items-center justify-between border-b border-slate-800 bg-slate-950/70 px-3.5 py-2">
        <div className="flex items-center gap-2">
          <div className="flex gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full bg-red-500/85" />
            <span className="h-2.5 w-2.5 rounded-full bg-amber-400/85" />
            <span className="h-2.5 w-2.5 rounded-full bg-emerald-500/85" />
          </div>
          <Terminal className="ml-1 h-3.5 w-3.5 text-cyan-400" />
          <span className="font-mono text-xs text-slate-300">
            cowrie-pty · {sensor} ({sessionId})
          </span>
        </div>
        {credentials.length > 0 && (
          <span className="rounded border border-amber-500/30 bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] text-amber-300">
            auth: {credentials[0]}
          </span>
        )}
      </div>

      <div className="space-y-1.5 p-3.5 font-mono text-xs leading-relaxed">
        {commands.map((cmd, idx) => (
          <motion.div
            key={`${sessionId}-${idx}`}
            initial={{ opacity: 0, x: -6 }}
            animate={{ opacity: 1, x: 0 }}
            transition={{ delay: idx * 0.06, duration: 0.25 }}
            className="flex items-start gap-2 text-slate-200"
          >
            <span className="select-none text-cyan-400">root@{sensor}:~#</span>
            <span className="break-all">{highlightCommand(cmd)}</span>
          </motion.div>
        ))}
      </div>
    </div>
  );
}
