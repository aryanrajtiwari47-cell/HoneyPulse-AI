export interface PipelineMetrics {
  total_sessions: number;
  noise_dropped: number;
  escalated_to_llm: number;
  noise_filtered_pct: number;
  ml_latency_ms: number;
  avg_ms_per_session: number;
  pure_llm_tokens_est: number;
  hybrid_tokens_est: number;
  token_cost_saved_pct: number;
  unique_dna_clusters: number;
  pydantic_schema_pass_pct: number | null;
}

export interface MitreTechnique {
  technique_id: string;
  name: string;
  tactic: string;
}

export interface ExtractedIOCs {
  attacker_ip: string;
  credentials_tried: string[];
  payload_urls: string[];
  targeted_sensor: string;
}

export interface ThreatIntelReport {
  session_id: string;
  src_ip: string;
  severity: "CRITICAL" | "HIGH" | "NOISE_DROPPED" | string;
  ml_risk_score: number;
  ml_override_locked: boolean;
  behavioral_dna: string;
  dna_fingerprint: string;
  attack_summary: string;
  mitre_techniques: MitreTechnique[];
  iocs: ExtractedIOCs;
  iptables_rule: string;
  fail2ban_hint: string;
  adaptive_decoy_hint: string;
  stix_bundle: Record<string, unknown>;
  engine_used: string;
}

export interface ReplayResponse {
  metrics: PipelineMetrics;
  live_report: ThreatIntelReport;
}

export type ScenarioType = "Mirai-ARM7" | "Mozi-Botnet" | "IoT-Recon";
