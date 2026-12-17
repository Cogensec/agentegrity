/**
 * TypeScript types mirroring the Agentegrity JSON Schemas at
 * schemas/exporter/*.json. These are the canonical wire shapes for
 * the SessionExporter protocol and the `@agentegrity/client` HTTP API.
 */

/**
 * Event types the SDKs send, as listed in the schema's `event_type.examples`.
 * The schema accepts any snake_case type, so consumers should handle the
 * ones they know and accept the rest.
 */
export const KNOWN_EVENT_TYPES = [
  "pre_tool_use",
  "post_tool_use",
  "post_tool_use_failure",
  "user_prompt_submit",
  "stop",
  "subagent_start",
  "subagent_stop",
  // A stop without a matching start (T-ORPHAN-LIFECYCLE mitigation).
  "subagent_orphan",
  "pre_compact",
  "task_started",
  "topology_declared",
  "topology_change",
  "peer_message",
  "shared_memory_write",
  "broadcast",
  "credential_declared",
  "capture_failure",
  // The hook switching enforcement mode on a signed policy from Pro.
  "policy_change",
] as const;

/** A known type, or `<channel>_overflow`, sent once when a capped buffer fills. */
export type EventType = (typeof KNOWN_EVENT_TYPES)[number] | `${string}_overflow`;

export interface AgentProfile {
  agent_id: string;
  name: string;
  agent_type: string;
  capabilities: string[];
  deployment_context: string;
  risk_tier: string;
  framework?: string | null;
  model_provider?: string | null;
  model_id?: string | null;
  metadata?: Record<string, unknown>;
  created_at?: string;
  [extra: string]: unknown;
}

export interface LayerResult {
  layer_name: string;
  score: number;
  passed: boolean;
  action: string;
  details?: Record<string, unknown>;
  latency_ms?: number;
}

export interface IntegrityScore {
  composite: number;
  properties: Record<string, number>;
  layer_results: LayerResult[];
  action?: string;
  [extra: string]: unknown;
}

export interface FrameworkEvent {
  event_type: EventType;
  timestamp: string;
  adapter_name: string;
  data: Record<string, unknown>;
  evaluation_result?: IntegrityScore | null;
}

/**
 * Who signed a session's attestation chain, reported apart from hash linkage.
 * TypeScript keeps no chain, so its sessions report `"none"`; the other values
 * come from Python sessions (see the session summary reference).
 */
export type ChainSignatures =
  | "none"
  | "unsigned"
  | "partially_signed"
  | "invalid"
  | "unverifiable"
  | "signed"
  | "trusted"
  | "untrusted";

/** A sink a session sends to: its kind and, when it has one, the destination origin. */
export interface ExporterDescription {
  type: string;
  target?: string;
}

export interface SessionSummary {
  adapter: string;
  agent_id: string | null;
  evaluations: number;
  events: number;
  attestation_records: number;
  /** Whether the records are hash-linked; `null` when there is no chain. */
  chain_hash_linked: boolean | null;
  chain_signatures?: ChainSignatures;
  enforce_mode: boolean;
  /** Sinks this session sends to. Empty means nothing left the process. Never holds credentials. */
  exporters?: ExporterDescription[];
  [extra: string]: unknown;
}

export interface SessionStartPayload {
  session_id: string;
  adapter_name: string;
  profile: AgentProfile;
}

export interface EventPayload {
  session_id: string;
  event: FrameworkEvent;
}

export interface SessionEndPayload {
  session_id: string;
  summary: SessionSummary;
}

/**
 * SessionExporter — TypeScript mirror of the Python `SessionExporter`
 * Protocol. Implement any subset of the three hooks; missing hooks are
 * skipped. Errors thrown from any hook are caught and logged — a broken
 * exporter must never break the instrumented agent.
 */
export interface SessionExporter {
  /** How this sink appears in the session summary's `exporters`. Never include credentials. */
  describe?(): ExporterDescription;
  on_session_start?(
    session_id: string,
    adapter_name: string,
    profile: AgentProfile,
  ): void | Promise<void>;
  on_event?(session_id: string, event: FrameworkEvent): void | Promise<void>;
  on_session_end?(
    session_id: string,
    summary: SessionSummary,
  ): void | Promise<void>;
}
