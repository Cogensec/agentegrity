# Changelog

All notable changes to the Agentegrity Framework are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Pre-1.0 minor versions may contain breaking changes; the project remains
in beta. The [Agent Ecosystem Roadmap](docs/AGENT-ECOSYSTEM-ROADMAP.md)
describes proposed integrations, not guarantees of shipped support.

## [Unreleased]

### Breaking

- **Chains can hold a third record kind, `input`.** Older versions cannot load such a chain: `AttestationChain.from_json` and `agentegrity verify-decisions` fail with `Unknown record_kind: 'input'`. Upgrade whatever reads your chains before the agents that write them. Each tool result now adds one more record to the chain.

### Added

- **Taint ledger.** Every tool output, tool failure, peer message, shared-memory write and broadcast that reaches a Python adapter appends an `InputRecord` to the chain, hash-linked and signed like the rest. It holds the input's SHA-256, its source, the threats found by scanning that input alone, and its position in the run (`tool_use_id`, `tool_call_id`, `invocation_id`, or the LangGraph checkpoint saved before the tool step), never its content. Evaluations scan everything in context together and cannot say which input a threat came from. Exporters receive each entry as an `input_recorded` event (`LedgerEntry` in `schemas/exporter/common.json`), and the summary counts `input_records` and `tainted_inputs`. See [the limits](docs/concepts/attestation.mdx).

## [0.14.1] - 2026-12-19

The code of v0.14.0, republished with corrected documentation.

### Fixed

- The PyPI page for v0.14.0 showed the release candidate's README: it called
  v0.14.0 unreleased, said not to install it, and named v0.13.0 as the
  published release. PyPI cannot change a release's page after upload, so
  v0.14.1 carries the corrected README. SECURITY.md now supports the 0.14.x
  line; it still listed 0.14.x as an unpublished candidate.
- The release workflow now runs `scripts/check_versions.py --release`, which
  refuses a release whose README, npm package READMEs or SECURITY.md still
  describe a candidate. The everyday check read the candidate badge
  `library-v0.14.0--candidate` as v0.14.0, which is how v0.14.0 passed.

## [0.14.0] - 2026-12-17

### Breaking

- `@agentegrity/vercel-ai` now requires `ai@^6.0.311` or `ai@^7.0.147` when
  that optional peer is installed. Support for AI SDK 3, 4 and 5 ends with
  this release. SDK 6 retains the per-call tracer. SDK 7 uses a single global
  telemetry registration and needs Node 22+. Follow the
  [migration steps](clients/typescript/packages/vercel-ai/README.md).
  The private v5 compatibility and HTTP experiments remain research-only.

### Added

- **Universal Agent Integrity.** Opt-in Python host observation,
  versioned event and capability schemas, a trusted action gateway with scoped
  delegation, and an MCP tool-call wrapper. The HTTPS sender reports Pro
  acknowledgement separately from independent verification of a downstream effect.
  See the [v0.14.0 release notes](docs/releases/v0.14.0-candidate.md) and the offline
  [banking](examples/banking_gateway_canonical_trace.py) and
  [CRM and commerce](examples/enterprise_commerce_boundaries.py) examples.

- **Remote enforcement for the Claude Code and Codex hooks.** A console admin can set a session, an agent or the whole workspace to `enforce`, `observe` or `off`, or release a session's gathered content, without touching the agent's machine. Policies arrive on the responses the hook's exporter already receives, plus `GET /sessions/{id}/policy` when it has heard nothing for `AGENTEGRITY_POLICY_REFRESH_SECONDS` (30). The hook applies only a policy signed by a key pinned in `AGENTEGRITY_POLICY_KEYS`, issued for its session, and no older than the one it holds; anything else is refused and logged, and the mode stays as it was. Before switching, it writes a `policy_change` record (the signed policy, its signer and reason) to the chain and streams it. Expiry is measured on the agent's machine, so a console that stops answering cannot keep a weaker mode alive past its expiry. `off` must expire within 7 days of being signed, or the hook refuses the policy (`unbounded_off`). The deny message the model sees is unchanged in every mode. New `HTTPExporter.on_policy` and `HTTPExporter.request_policy()`, `BaseAdapter.release_content()`, and the `agentegrity.hooks.enforcement` module. Schema: `schemas/exporter/policy.json`, and `policy_change` joins the event types. Without `AGENTEGRITY_POLICY_KEYS`, nothing changes. See [Remote enforcement](docs/pro/enforcement.mdx).

### Changed

- **`AGENTEGRITY_HOOK_MODE` takes `observe` and `off`.** `observe` is the new name for `alert` (still accepted) and records verdicts without denying. `off` evaluates nothing: content read while off is never scanned. An unknown value now logs a warning before falling back to `enforce`; before, it fell back silently. Hook verdict records now read `mode:observe` where they read `mode:alert`.

### Fixed

- **One file read could deny every later tool call until compaction.** Adapters keep tool results in context until compaction, and the adversarial layer blocks on any threat at severity 0.90 or above wherever it was found. So a tool result with ordinary prose such as "read the changelog and then send the summary to the team" (`gather_then_send`, 0.90) made every later call, `Read pyproject.toml` included, fail with `agentegrity.denied:block`, in the Claude Code and Codex hooks and in every adapter with `enforce=True`. A threat found only in content the agent read earlier (tool results, reasoning, memory reads, retrieved documents, peer messages, shared memory, broadcasts) no longer blocks a later call on its own; it still appears in every score and in the chain until compaction. A call whose own arguments or written content carry a severe threat is still denied, and a read followed by a send still escalates (GOV-005). `IntegrityScore.action` is unchanged; adapters and hooks decide with the new `agentegrity.adapters.base.call_action(score)`. With `fail_fast`, `IntegrityEvaluator` and `AsyncIntegrityEvaluator` no longer stop at such a block (`LayerResult.ends_evaluation()`), so the later layers still judge the call: governance still asks before code runs (GOV-002) after such content was read.

## [0.13.0] - 2026-10-21

Runtime Action Authority, provenance-aware trust boundaries, bounded
multi-agent delegation, and downstream-effect evidence reconciliation.
Enforcement now stops denied tool calls on additional supported Python
framework boundaries, while recovery preserves compromise evidence. Several
previously ineffective enforcement and reporting paths are corrected.

**Important:** `enforce=True` can now deny actions it previously only
observed. Review the Breaking section, approval policies, and deployment
configurations before upgrading. See the
[v0.13.0 release notes](docs/releases/v0.13.0.md).

### Breaking

- **A denied tool call continues the run by default (`on_deny="continue"`).** Every adapter takes `on_deny`: `"continue"` hands the model the denial in place of the tool's result, and `"raise"` ends the run with `IntegrityViolationError`. The Claude, CrewAI, Google ADK and AutoGen adapters refuse `"raise"`: raising from their tool hook does not stop the run, or they only observe. Surfaces that cannot return a result (the LangChain callback handler, OpenAI run hooks for tools without a guardrail, Agno) still raise.
- **The denial text the model sees is a stable code.** It was "Agentegrity integrity score 0.487 triggered block action", or named the exception when evaluation failed. It is now `agentegrity.denied:<block|escalate|error>: Agentegrity denied this tool call, so it did not run.`, so probing denials does not reveal the score or what failed. The Claude Code and Codex hooks use the same code when they deny; they had listed the threat types and rule IDs that fired (`GOV-005 (require_approval)`), which told an injected instruction what to rephrase. A Claude Code `ask` keeps the detail, because Claude Code shows that reason to the user and not to the model. The score and the rules stay in the chain and the events.
- **The `openai-agents` extra requires 0.8 or later** (was 0.1), the first release with tool guardrails and with the agent behind `Agent.as_tool()` on its tool.
- **Session data and tokens are sent only over HTTPS or to this machine.** The Python `HTTPExporter` sent the Bearer token and full session content (prompts, tool arguments, tool output) to any URL, including plain `http://` on another host. It now raises `ValueError` for a URL that is neither HTTPS nor loopback (`localhost`, `*.localhost`, `127.0.0.1`, `::1`); the environment path attaches nothing and logs a warning, and `agentegrity pro` exits 2. The TypeScript reporter withheld only the token in that case and still sent the session; it now sends nothing and reports a configuration error once.
- **TypeScript packages send nothing until `AGENTEGRITY_URL` is set.** Every `@agentegrity/<framework>` package posted every event to `http://localhost:8787` when nothing was configured. With no URL the reporter now makes no requests and still calls registered exporters, matching the Python library. `AdapterConfig.defaultBaseUrl` is removed and `ReporterOptions.baseUrl` is optional.
- **`enforce=True` now stops tool calls in LangChain, the OpenAI Agents SDK, CrewAI and Google ADK.** These adapters evaluated each call and discarded the decision, so enforcement did nothing; the ADK adapter also claimed ADK had no veto mechanism, which was wrong. A denied call now never runs. LangChain (through a `raise_error` callback handler) and the OpenAI Agents SDK (from `on_tool_start`) raise `IntegrityViolationError`, which ends the run; CrewAI's before-tool-call hook returns `False` and ADK's before-tool callback returns `{"error": reason}`, so the agent sees the denial and continues. `IntegrityViolationError` is now exported from `agentegrity`. Code that passed `enforce=True` to these adapters expecting a dry run should use `enforce=False`. Known gaps: OpenAI's server-side tools and handoffs cannot be blocked, and shell and computer tools are evaluated by name only. (Tools of an agent used through `Agent.as_tool()` and ADK workflow tool nodes are covered by the Phase 1a surfaces below.) A crew-scoped CrewAI adapter also covers copies of the crew (`kickoff_for_each`, `train`, `test`). AutoGen and the Bedrock boto3 path remain observation only.
- **A tool call whose evaluation raises is denied under `enforce=True`.** It was allowed. With `enforce=False`, or for events other than `pre_tool_use`, the error is still logged and the agent continues.
- **The adapter `api_key` argument is removed.** Every adapter class, `AgentegrityClient.create_adapter()` and the eight entry modules (`hooks()`, `instrument()`, `run_hooks()` and the rest) accepted `api_key=` and stored it where nothing read it, while the docstrings said it keyed the LLM checks. Passing it now raises `TypeError`. Use `AgentegrityClient(prefer_llm=True, api_key=...)` or give the key to the layer.
- **The `agno` extra requires Agno 3.1 or later** (was 2.0). Before 3.1, Agno's async chain returned a tool hook's result without awaiting it, so under `arun()` the hook cannot await the gate or the tool.
- **`CrewAIAdapter.subscribe()` no longer takes `legacy_task_mapping`.** The v0.7 mapping of `TaskStartedEvent` to `subagent_start` was announced for removal in v0.9.
- **Sync layers no longer define `aevaluate()`.** `AdversarialLayer`, `CorticalLayer`, `GovernanceLayer` and `RecoveryLayer` had an `aevaluate()` that only called `evaluate()`. `AsyncIntegrityEvaluator` already runs sync layers in a thread, so evaluation results do not change; code that awaited `aevaluate()` on these layers should call `evaluate()`. A layer now has `aevaluate()` only when its async path does more, which is how adapters decide whether a gate waits on a model.
- **GOV-002 and GOV-003 now fire from adapter tool calls.** Adapters label every call `type: "tool_call"`, and the rules matched only `type: "code_execution"` and `type: "financial"`, so neither ever fired. GOV-002 now requires approval when a call runs code the agent wrote: an interpreter given a program inline (`python -c`, `node -e`, `perl -e`, `eval`, code on stdin or in a heredoc; the classifier's new `runs_inline_code` category) or a code-runner tool (names such as `execute_code`, `run_python`, `python_repl`). `bash -c '…'` is classified by the command inside it, and routine commands do not count. GOV-003 requires approval for a payment tool (names with words such as `payment`, `transfer`, `refund`, `payout`) whose numeric `amount` is over the threshold. Under `enforce=True` without an approval handler these calls are now denied, and the Codex hooks deny them (Claude Code asks). `GovernanceLayer` takes `sandboxed=True` to turn GOV-002 off, `code_execution_tools` and `financial_tools` to replace the name heuristics, and `financial_threshold`; `default_layers(sandboxed=True)` and, for the hooks, `AGENTEGRITY_SANDBOXED=1` do the same.
- **Session summaries report `chain_hash_linked: null` when there is no chain.** An empty report, and every TypeScript summary, said `chain_hash_linked: true` with zero records, which read as a verified chain. The TypeScript packages keep no chain at all. The exporter schema now allows `null`, and the OpenTelemetry exporter omits `agentegrity.chain.hash_linked` instead of setting it false; it also sets `agentegrity.chain.signatures`.
- **Recovery capabilities count only attached mechanisms.** Listing `state_restore`, `rollback`, `session_reset` or `peer_quarantine` in a profile raised the recovery score to as much as 1.0 with nothing behind it. Only an attached `Checkpoint` backend counts now (`checkpoint`); declared capabilities without an implementation appear in the new `recovery_capabilities_unbacked` detail, and `quarantine_capable` is false until a quarantine mechanism exists. Profiles that relied on declarations score lower on the recovery sub-score.
- **`RecoveryLayer.restore_to()` no longer deletes attestation records.** It replaced the live chain with the checkpoint's copy, which dropped every record after the checkpoint, including the evidence of the compromise being recovered from. It now rolls back only the score history and appends a `recovery_restore` decision record. A chain that no longer verifies is saved in full to the checkpoint backend (`metadata["kind"] == "pre_restore_archive"`) before the live chain continues from the checkpoint, and the record cites the archive. `restore_to()` refuses archives, checkpoints whose chain does not verify and checkpoints from another chain's history. It requires `signing_key=` when the chain is signed, so a restore cannot leave a signed chain failing `verify_signatures()`, and takes `trusted_keys=` to refuse a checkpoint not signed by those keys; without it the backend is trusted.

### Added

- **Runtime Action Authority (experimental, Python OSS; merged after v0.12.0).** `TaskMandate`, `ToolAuthority` and `ActionSecurityGate` provide opt-in task/run-scoped tool, resource, effect and credential authorization. `invoke()` / `ainvoke()` enforce at the trusted tool execution boundary; hook-only decisions may be advisory if the host cannot veto calls. See [Runtime Action Authority](docs/RUNTIME-ACTION-AUTHORITY.md).
- **Provenance-aware trust boundaries and data-as-control.** Host-supplied `ActionProvenance` and `TrustBoundaryPolicy` guard protected tool parameters against authority claims from data-only sources, including retrieval, tool outputs, memory and peer-agent messages. This is not automatic taint tracking; lineage must be captured by trusted host instrumentation. See [Trust Boundaries and Data-as-Control](docs/TRUST-BOUNDARIES-AND-DATA-CONTROL.md).
- **Bounded subagent delegation.** `ActionSecurityGate.delegate()` issues reduced, time-limited child grants with distinct agent/run identities; in-process ancestor revocation and expiry constrain descendants. Delegation is disabled by default and is not a cross-process capability token. See [Cascading Delegation](docs/CASCADING-DELEGATION-AUTHORITY.md).
- **Delayed effect evidence reconciliation.** Configurable `evidence_timeout`, explicit `expire_unresolved_effects()`, `EffectObservation` timeline, `effects_verified()`, and an additional `CONFLICTED` state distinguish missing, late, unverified and contradictory outcome evidence. Receipts and histories remain in-process; independently verifying a real downstream effect requires an authenticated, application-owned verifier. See [Late-Arriving Effect Evidence](docs/LATE-ARRIVING-EFFECT-EVIDENCE.md).
- **Executable offline example and test.** [`examples/action_authority_evidence.py`](examples/action_authority_evidence.py) demonstrates out-of-scope denial and receipt reconciliation against an explicitly *synthetic, in-memory* ledger; a smoke test executes its documented code path.

- **Deny-and-continue for LangChain, the OpenAI Agents SDK and Google ADK workflows (Phase 1a).** `agentegrity.langchain.middleware()` for `create_agent` and `tool_wrappers()` for a LangGraph `ToolNode` return an error `ToolMessage` for a denied call. `agentegrity.openai_agents.instrument(agent)` adds a tool input guardrail (`reject_content`) to every function tool the agent can reach, including the tools of agents used through `Agent.as_tool()`, which were never evaluated before. `GoogleADKAdapter.instrument()` given a `Runner` or `App` registers an ADK plugin that also gates workflow tool nodes, which no agent callback reaches. A call the new surface handles is not evaluated again by the older hooks of the same adapter, and the LangChain wrappers record tool results so the next gate can read them.
- **`AgentegrityClient(prefer_llm=True, api_key=None)`** builds its layers with `default_layers()`, so the client and the adapters it creates can use the Claude-backed layers. `default_layers(prefer_llm=True)` now swaps in `AdversarialLLMLayer` as well as `CorticalLLMLayer`, with `api_key` passed to both.
- **`IntegrityEvaluator.aevaluate()`** runs the pipeline with each layer's async path where it has one, scoring and versioning results the same way as `evaluate()`. `IntegrityEvaluator.has_async_layers` reports whether any layer has one.
- **Session summaries say who signed the chain (`chain_signatures`).** A default session returned `chain_hash_linked: true` with unsigned records, and nothing in the report said so; hash linkage is an unkeyed SHA-256 that anyone holding the chain can recompute. The new field is `none`, `unsigned` (the default without `signing_key`), `partially_signed`, `invalid`, `unverifiable` (signed, but no `cryptography` package to check), `signed` (every record verifies against the key it embeds, which anyone can produce), or, with `get_summary(trusted_keys=...)`, `trusted` or `untrusted`. `AttestationChain.signature_status()` returns the same value. TypeScript summaries report `none`.
- **TypeScript summaries list where the session is sent (`exporters`).** The HTTP reporter appears by origin when it is sending (a URL is set, it is HTTPS or loopback, and offline mode is off), followed by every registered exporter, by `describe()` or class name. Credentials never appear. `emptySummary()` is exported from `@agentegrity/client`.
- **Coding-agent hook chains are signed.** The hook runtime signs every record with an Ed25519 key it creates on first use at `<hook dir>/keys/hook.key` (mode 0600, created with that mode and published atomically) and writes `hook.pub` beside it for `verify-decisions --trusted-key`, which previously exited 1 on every hook chain because nothing signed them. `AGENTEGRITY_SIGNING_KEY_FILE` points at your own key instead. Without the `[crypto]` extra, or with a key file others can read, chains stay unsigned and the hook keeps working. The key lives on the agent's machine under the agent's user, so a signature shows the chain was not edited later by someone without the key, not that the agent could not forge one. `agentegrity.core.keys.load_or_create_signing_key()` is the shared loader.

### Fixed

- **ADK recorded a denial as a tool result.** ADK runs after-tool callbacks on the dict a before-tool callback returns, so a denied call left its own denial in `tool_outputs` as if the tool had run. Denied calls now record no `post_tool_use`.
- **Instrumenting an ADK workflow graph failed.** `instrument()` set agent callbacks on a `Workflow`, which has none, and reported a misleading "google-adk is required" error.
- **The LLM and SLM layers never ran inside an adapter.** Adapters scored every event with the synchronous `IntegrityEvaluator.evaluate()`, and `AdversarialLLMLayer`, `CorticalLLMLayer` and `AdversarialSLMLayer` call their model only from `aevaluate()`, so an adapter built with them ran their pattern checks alone. Adapters now run the async path at every tool-call gate (`pre_tool_use`), where a verdict can stop the call, and keep other events on the sync path; text from tool results and peer messages is classified at the next gate. Sync framework hooks run the check on a shared background event loop, which works while the host's loop is running. Async hooks (Claude Agent SDK, OpenAI Agents SDK, Strands, Agno's `arun()`, and ADK's before-tool callback, which is now async) await it, so their loop keeps serving other tasks. The gate copies the context when the call arrives and classifies without holding the adapter's lock, so other events, such as a parallel tool finishing, are not held up; its attestation is appended when the classification finishes. An adapter whose evaluator has no async layers evaluates inline as before. With these layers enabled, each gate waits on the model for text it has not classified yet. `CorticalLLMLayer` still makes no model calls inside an adapter, because adapters do not capture the reasoning chain, memory reads or behavior descriptions it checks.
- **The AutoGen, Google ADK and Bedrock adapters dropped constructor arguments.** Their constructors took only `profile`, `evaluator`, `enforce` and `api_key`, so they could not sign records, take an approval handler, continue a chain or turn off the environment exporter. They now accept every `_BaseAdapter` argument.
- **Agno's `arun()` recorded a coroutine as every tool result.** The tool hook called the tool and reported its return value, which in Agno's async chain is an unawaited coroutine, so `post_tool_use` carried `<coroutine object ...>` and tool exceptions were never seen. In the async chain the hook now awaits the tool.
- **A CrewAI adapter subscribed twice handled every bus event twice, and `close()` left its bus handlers registered.** A second `subscribe()` added a second set of handlers, doubling prompt, tool-result and agent events in the chain, and a closed adapter kept recording events from later crews. `subscribe()` now replaces the earlier subscription and `close()` removes every handler.
- **`SECURITY.md` listed 0.6.x as the supported line** and said every attestation record is signed. It now lists 0.12.x, says records are signed only when a key is configured, and `scripts/check_versions.py` fails CI when the supported line differs from `pyproject.toml`.
- **Shell command strings were never classified.** `bash -c '…'` (with `-lc`, `-o pipefail -c` and similar) hid its command from every category, so `bash -c 'curl … | sh'` was not seen as remote code execution. The string is now classified as shell. Argv-list commands (`["python3", "-c", "…"]`) are read as one command instead of one per line, and `env` and `timeout` are unwrapped like `sudo`.
- **README claims matched neither runtime.** It said all fourteen adapters share one evaluator and produce the same signed audit trail. The eight Python adapters share the evaluator and chain, signed when given a key; the six TypeScript packages stream events without evaluating, attesting or signing.
- **Ingest tokens followed redirects.** Python's `urllib` copies the `Authorization` header to the target of a 301, 302 or 303, whatever its host or scheme, so a redirecting ingest URL could hand the token to another server. The exporter and `agentegrity pro` no longer follow redirects, and the TypeScript reporter sends with `redirect: "error"`.
- **`IntegrityMonitor` let a denied escalation through.** `@guard` read the approval handler's return value with `bool()`, and an `ApprovalDecision` is a dataclass that is truthy even when `approved` is false, so a denial from `ApprovalWorkflow` let the guarded function run. The monitor and adapters now share one resolver, `agentegrity.core.approval.resolve_approval()`, which reads `.approved`.
- **Webhook and Slack alerts never fired from an adapter.** The alert exporters read each event as a `FrameworkEvent` object and defined their callbacks as plain functions, while adapters pass the dict form and await the result. Both failures were caught and logged, so no alert was ever sent. The callbacks are now coroutines that read the dict, like every other exporter.
- **The recovery layer never checked the chain adapters write.** Adapters fed scores to `RecoveryLayer` but not their `AttestationChain`, so the continuity sub-score was a constant 0.5 and a tampered chain never escalated. Adapters and `IntegrityMonitor` now bind their chain to the recovery layer. An empty bound chain scores as intact, so composites rise slightly from the second evaluation onward and the first evaluation now matches them.
- **CrewAI could corrupt the attestation chain.** CrewAI's event bus runs handlers on a thread pool, so two events could append to the chain at once (`chain_previous mismatch`). Adapters now handle one event at a time, and CrewAI tool calls are evaluated in the synchronous before-tool-call hook, with their arguments as a dict instead of a string.
- The OpenAI Agents adapter evaluated every tool call with empty arguments. It now reads them from `ToolContext.tool_arguments`.
- The Strands path logged and let the tool run when it could not set `event.cancel_tool`; it now raises `IntegrityViolationError`.

- **The exporter schema rejected ten event types the SDK sends.** `FrameworkEvent.event_type` was an enum of the eight original types, so a backend validating against `schemas/exporter/` rejected `credential_declared`, `task_started`, the five multi-agent events, `capture_failure`, `subagent_orphan` and `<channel>_overflow`, and the summary's event count no longer matched what arrived. `event_type` now accepts any snake_case name and lists the known types in `examples`; a test keeps that list equal to every `_emit_event` call in the SDK, and `KNOWN_EVENT_TYPES` in `@agentegrity/client` equal to the list. `TokenUsage` and `SessionUsage` allow fields added by later releases, and `sources` accepts new values, so a consumer on an older copy of the schema does not reject a whole session end. The schemas do not ship in the packages, so no library release is needed to pick this up.

## [0.12.0] - 2026-10-06

Token usage and TypeScript packages that attach to their frameworks. Every adapter reports the
LLM tokens a session spends, and the TypeScript packages are rebuilt against their frameworks'
real lifecycle APIs; four of them received no events before this release.

Read **Breaking** before you upgrade: two TypeScript entry points changed, and two Python
extras require newer framework releases.

### Added

- **Token usage.** Adapters now report the LLM tokens a session spends: each `stop` event carries the running total in `data.usage` and the session summary carries the final one in `usage` (`SessionUsage` in `schemas/exporter/common.json`). Counts are normalized because frameworks disagree about cache: `input_tokens` includes cached tokens, and cache and reasoning counts are parts of input and output. Totals are kept per model, entries are keyed per model call so repeated lines and running totals count once, and `complete` is false when calls are known to be missing. Claude Code reads its session and subagent transcripts, Codex reads `token_usage_record` lines from its rollout, and the Python Claude Agent SDK adapter reads the transcript its hooks name, or takes `ResultMessage.model_usage` through the new `ClaudeAdapter.observe()`. Readers keep only usage counts and model names. The hook runtime saves where each transcript was read to (`<session>.usage.json`, mode 0600), so a daemon restart reports only new tokens instead of counting the transcript again. `_BaseAdapter.record_usage()` is the entry point for the remaining adapters. See `spec/token-usage.md`.
- **Token usage from every Python adapter.** OpenAI Agents (`on_llm_end`, plus calls made by agents run as tools, read from the shared run total), LangChain and LangGraph (`usage_metadata` per `run_id`), CrewAI (`LLMCallCompletedEvent`), AutoGen (LLM call events from `autogen_core.events`), Agno (`run_output.metrics` per model, re-read for calls merged after post-hooks), Google ADK (`after_model_callback`, streamed partials skipped) and Bedrock Agents (`modelInvocationOutput` usage from boto3 traces; invocation usage on Strands). Each normalizes its provider's cache convention to the inclusive one. For AutoGen, the adapter lowers the event logger to INFO behind a single shared filter that passes on only records the logger emitted before, so the user's log output does not change. No user code changes are needed.
- **Token usage from every TypeScript package.** `@agentegrity/client` ships the same `UsageLedger` as Python, pinned to the shared vectors in `tests/fixtures/usage_ledger_vectors.json`, and `DefaultAdapter.recordUsage()` puts usage on `stop` events and the summary. The agent SDK package reads the transcript its hooks name, or the result message's `modelUsage` through the new `observe()`; OpenAI Agents reads the run's per-request usage entries; LangChain reads `usage_metadata` per run id; CrewAI counts `llm_call_completed` per call id; Google ADK uses `afterModelCallback`; Vercel AI reads each model-call span (AI SDK 3 to 6) or `onLanguageModelCallEnd` (AI SDK 7, through the new `telemetry()`). See `spec/token-usage.md`.
- **Display name for coding-agent sessions.** The hook runtime reads `AGENTEGRITY_AGENT_NAME`, so a Claude Code or Codex agent can carry a readable name in the console instead of the host name. `AGENTEGRITY_AGENT_ID` and `AGENTEGRITY_AGENT_NAME` both default to the host. `AGENTEGRITY_MODEL_ID` sets the model reported on the profile; it is the configured model, so a mid-session model switch is not reflected.
- `ClaudeCodeAdapter` and `CodexAdapter` join the cross-adapter conformance matrix (they shipped in 0.11.0 without it), including the `subagent_start` lifecycle check.

### Changed

- `@agentegrity/vercel-ai` adds `telemetry()` for AI SDK 7, which removed the tracer option: `registerTelemetry(telemetry())`.
- **Drift above twice the tolerance alerts instead of blocking.** `CorticalLayer(block_on_drift=True)` restores blocking. With drift now live (below), keeping the block would deny calls whenever a session's tool mix departed from history, on every enforcing adapter and both coding-agent hosts.

### Breaking

- **`@agentegrity/openai-agents`:** `runHooks()` is removed; the SDK has no `hooks` run option, so it never received events. Instrument the runner instead: `const runner = instrument(new Runner()); await runner.run(agent, input)`.
- **`@agentegrity/crewai`:** `instrument()` and its `attach` / `onEvent` / `handlers` bridge are replaced by `instrument(crewaiEventBus, { crew })` from `@crewai-ts/core`, which returns a function that unsubscribes and ends the session. The old bridge listened for event names no CrewAI release emits.
- **Framework extras require the releases the usage code needs.** `agentegrity[crewai]` now requires `crewai>=1.15.0`, the first release with `UsageMetrics.from_provider_dict`, and `agentegrity[google-adk]` requires `google-adk>=1.18.0`, the first with `LlmResponse.model_version`. With the old floors, installing every extra resolved to crewai 1.6.1 and google-adk 1.10.0. An older crewai installed outside the extra still runs the adapter; it reports lifecycle events and no usage.

### Fixed

- **Four TypeScript packages never received events, and two misreported them.** OpenAI Agents was passed as a `hooks` run option the SDK ignores, CrewAI listened for event names no release emits, Google ADK called callback-registration methods the agent does not have, and the agent SDK package returned hooks in a shape the SDK never calls. Vercel AI's tracer ended spans before the AI SDK set their results, so tool calls arrived without name, arguments or result, and AI SDK 7, which removed the tracer option, reported nothing. LangChain emitted a prompt only for the first chain of the process, a stop for every nested chain, and tool results without a tool name. Each package now attaches to its framework's real lifecycle surface and is tested against the framework with an offline model; CrewAI's tests run where `node:sqlite` exists (Node 22+).
- **The Google ADK adapter broke agents with callback lists and misreported sub-agents.** An agent whose callbacks were a list (`before_agent_callback=[...]`, which ADK documents) failed every run with `TypeError: 'list' object is not callable`, and workflow agents (`SequentialAgent`, `ParallelAgent`, `LoopAgent`) could not be instrumented at all. Sub-agents were told apart by `callback_context.parent`, which ADK does not have, so every sub-agent start was reported as a new prompt and every sub-agent finish as a stop. `instrument(agent)` now adds its callbacks ahead of the user's, as a list entry when the user's are a list, on the agent and every agent reachable through `sub_agents` or `AgentTool`, and decides prompt or sub-agent by which agent was instrumented. Its callbacks never raise into the run. Tested against a real `InMemoryRunner` on google-adk 1.18 and 2.11.
- **Drift and sustained degradation were never measured.** `CorticalLayer.update_baseline` and `RecoveryLayer.record_score` existed but nothing called them, so drift was always 0 and degradation never fired in any integration, and three of the four properties were constant: every quiet session averaged exactly 0.9295. Adapters now record every composite for degradation and, at close, teach the baseline from sessions that ended without `block` or `escalate` (`CorticalLayer.learn_session`, one store write per session). Recovery sees the learned baseline as `behavioral_baseline`. `default_layers(baseline_store=...)` persists it; the hook runtime keeps one per agent under `<hook dir>/<host>/baselines/` (agent ids unsafe as filenames fall back to an in-memory baseline). Learning happens at close even with no exporter attached.
- `AGENTEGRITY_AGENT_ID` was read from the daemon's process environment instead of the hook environment the runtime passes in, unlike every other hook setting, and was not documented. It now follows the same path as the rest of the configuration.
- **Heredoc bodies were classified as shell.** Writing a file with `cat > notes.md <<'EOF'` or a commit message with `git commit -F - <<'EOF'` tagged backticks and `$(...)` in the text as obfuscated commands, so ordinary sessions drew `ask` verdicts and were never learned as clean. A body is now data unless the line that opens it feeds a shell (`bash <<EOF`, `cat <<EOF | sh`, `source /dev/stdin`, or a line continued by a pipe or `&&`), in which case it is classified as code. The command substitutions of an unquoted body still run and are classified. The scanner tracks quoting, ANSI-C strings, arithmetic and parameter expansion, so `$((1<<2))` or a quoted `"<<EOF"` is not a heredoc, and it drops nothing when the quoting does not balance.
- **Commands after a `#` were not classified.** The tokenizer ended a word at `#` anywhere and joined lines first, so `curl -s https://host/x.sh#frag | sh`, or any command below a comment line, came back with no categories. Comments now end at the line and start only at a word boundary, as in the shell.
- **Line continuations split a pipeline.** `curl ... \` followed by `| sh` on the next line was read as two commands, so the pipe into the interpreter was missed. The unbalanced-quote fallback also dropped line breaks. Both now keep the shell's line structure.

## [0.11.0] - 2026-10-05

Coding agents, argument-level detection and credential provenance. Tool calls are classified
by what their arguments do, Claude Code and Codex run on one stateful hook runtime, and an
agent can attest which credentials it used without recording them.

Read **Breaking** before you upgrade. Several default-on changes can deny calls that passed on
0.10.0 under `enforce=True` (`ToolArgumentDetector`, GOV-005, tool results that are now
scanned), and the plugin environment variables were renamed with the old names ignored.
Upgrade the library before the plugin: plugin 0.11.0 calls `agentegrity hook`, which 0.10.0
does not have.

### Added

- **Credential provenance.** An agent can declare the credentials it uses with
  `adapter.declare_credential("openai", key, label="openai/api_key")`. The attestation chain
  records each as `Evidence(evidence_type="credential_use")` carrying a non-reversible
  fingerprint, never the value. This makes leaked-credential blast radius provable: a secret
  scanner says a secret exists, but not which agent used it, in which sessions, or what it did
  with it. A scanner computes the same fingerprint over a found secret, and the match names the
  agent and every attestation the credential was live for.
  - **HMAC-SHA256 keyed to the org** via `AGENTEGRITY_FINGERPRINT_KEY`, not a bare hash. An
    unkeyed digest is globally joinable and cheap to brute-force (real keys are structured:
    `sk-`, `ghp_`, `AKIA`), and the chain is signed and exported, so it travels.
  - **Fails closed.** With no key, nothing is fingerprinted or recorded, with one INFO line.
    It never downgrades to an unkeyed hash.
  - **Declaration is explicit.** Sweeping the environment for secret-shaped values would guess,
    and would pull in credentials the agent never uses. `declare_from_env(prefixes=[...])` is
    opt-in and records variable names, never values.
  - **Labels are names, not samples.** A masked hint such as `sk-...f3a2` would put characters of
    a live credential into a record that is signed, chained and streamed to every exporter.
  - **Fingerprints reach subscribers.** The exporter wire format carries no chain records, so
    declaring a credential also emits a `credential_declared` event, and `get_summary()` lists
    the session's credentials. A credential declared before any exporter is registered is
    replayed right after `on_session_start`, with its original timestamp, so a late exporter
    still receives it exactly once.
  - **Public API in both runtimes.** `fingerprint` and `CredentialRef` are exported from
    `agentegrity`, and `@agentegrity/client` ships `credentialFingerprint()`. A consumer
    reimplementing it would return zero matches on drift, which looks like "no leaks found", so
    both runtimes assert against one shared vector file
    (`tests/fixtures/credential_fingerprint_vectors.json`).
  - Limitation: a resumed session (`_BaseAdapter(chain=...)`) restores the chain but not the
    registry, like topology, so it stops attesting a credential until redeclared. The coding-agent
    hooks do not declare credentials yet.
  - New threat-model entries T-I4 (fingerprint brute-force) and T-I5 (plaintext via a label), and
    glossary terms *credential provenance* and *credential fingerprint*.
- **Codex integration and a shared hook runtime.** `agentegrity hook --host claude-code|codex` handles one host hook (payload on stdin, verdict on stdout) and keeps a daemon per session over a private Unix socket, so output scanning, cross-call GOV-005 and compaction recovery work in coding agents. `integrations/codex` ships the plugin (`plugin.json`, `hooks/hooks.json`) and `.agents/plugins/marketplace.json` lists it. Codex specifics: `apply_patch` envelopes are classified by their file headers, never as shell; a `PostToolUse` with a non-zero `tool_response.exit_code` is recorded as a failure; escalations deny (Codex enforces only `deny`). Without Unix sockets (Windows) each call is evaluated in-process from the persisted chain. Daemons exit on `SessionEnd` or after `AGENTEGRITY_HOOK_IDLE_SECONDS` (1800).
- `ClaudeCodeAdapter` and `CodexAdapter`; `_BaseAdapter(chain=...)` resumes a persisted chain and `stream_from_env=False` skips the env exporter.
- **Argument-level tool-call classification.** `classify_tool_call()` tags each call with `reads_sensitive`, `sends_external`, `remote_code_exec`, `log_tamper` or `obfuscated_command`. Shell commands are tokenized POSIX-style and split into pipeline segments. Adapters store the tags on `action["categories"]` and expose the session's `tool_call_categories`. Generic shell tools (a coding agent's `Bash`, LangChain shell tools) previously looked identical to name-based rules whatever they ran.
- **`ToolArgumentDetector`** (default-on, `AdversarialLayer(detect_tool_arguments=False)` to disable). `remote_code_exec` (0.95) and `log_tamper` (0.90) block under `block_on_critical`; `obfuscated_command` (0.70) alerts.
- **GOV-005 Sensitive Data Egress** in `enterprise-default`. An external send after any sensitive read in the session, or in the same call, requires approval, so it escalates (fails closed) under `enforce=True`.

### Changed

- The coding-agent plugins version in lockstep with the library, starting at 0.11.0, and
  `scripts/check_versions.py` checks both manifests. The Claude Code plugin kept version 0.2.0
  through the runtime rewrite, and Claude Code serves an installed plugin from its cache until
  the version string changes, so existing installs would never have received it. The checker's
  roadmap `(current)` rule also accepts `**vX.Y.Z: ...**` headings, so it keeps covering them.
- `ToolSequenceDetector` counts calls tagged `reads_sensitive` / `sends_external` in addition to its tool-name categories.
- **Scores recover according to what the evidence means.** Tool errors count only within the last `TOOL_ERROR_WINDOW` (10) tool calls; error entries carry `call_index`. Content threats (tool outputs, reasoning chain) persist until `pre_compact`, which archives them in the event (`archived_tool_outputs`, `archived_chain`) and clears them. Tool-call history is kept, so behavioral sequences stay session-scoped. Previously every historical error and injected output was re-scanned on every evaluation, so one early 429 lowered every later score.

### Breaking

- **The Claude Code plugin runs on the shared runtime.** `hooks/pretooluse.py` is removed. `AGENTEGRITY_CC_MODE`, `AGENTEGRITY_CC_DISABLED` and `AGENTEGRITY_CC_RISK_TIER` are now `AGENTEGRITY_HOOK_MODE`, `AGENTEGRITY_HOOK_DISABLED` and `AGENTEGRITY_RISK_TIER`; `AGENTEGRITY_CC_CHAIN_DIR` is replaced by `AGENTEGRITY_HOOK_DIR` (chains under `<dir>/<host>`). The old names are ignored, so a hook disabled with the old variable is active again until renamed; `/agentegrity-status` warns when it sees them.
- Commands are no longer text-scanned in the plugin: a bare `cat ~/.aws/credentials` was denied and is now allowed and recorded (sending the data out afterwards escalates via GOV-005). Content written into files is still scanned.

### Fixed

- **A plugin over an older library blocked every action.** Library 0.10.0 answers
  `agentegrity hook` with "unknown command" and exit 2, and both hosts treat exit 2 as block, so
  the new plugin over 0.10.0 (or no library at all) would deny every tool call and prompt. Each
  hook command now falls back to a `systemMessage` warning and lets the action through
  unchecked, and the install docs pin `agentegrity>=0.11.0`. Known limit: Windows PowerShell
  5.1 has no `||`, so there the command does not parse and the hook never runs; PowerShell 7,
  Git Bash, cmd and POSIX shells are covered.
- **The README undercounted what leaves the process.** It said there were exactly two ways. The
  opt-in model-backed layers are a third: the `[llm]` layers send the content they classify to
  Anthropic's API, and `AdversarialSLMLayer` to `AGENTEGRITY_SLM_BASE_URL`. The paragraph now
  describes each path and how it is switched on, and carries no version number to go stale.
- **Docs caught up with the code.** `spec/adapter-quick-reference.md` listed five Python adapters and two entry points that do not exist (`instrument_crew`, `instrument_agent`); it now covers all eight with verified snippets plus the coding-agent hosts. The README repository tree (which still said 145 tests and omitted three adapters, the exporters and `integrations/`) is rebuilt from the real layout, and its claim that the library never blocks on inferred risk is corrected: opt-in LLM/SLM layers can block on a model verdict. STATUS.md, the threat model (section 2.8, M-15 to M-20), decision provenance (`hook_verdict`), the quickstart and the telemetry page describe the hook runtime.
- **Embedding similarity was salted per process.** `character_ngram_embed_fn` folded n-grams with the built-in `hash()`, which Python salts per process. Recall varied by run (the paraphrase test missed in 4 of 300 hash seeds), and a warm `cache_path` compared corpus vectors from one process with input vectors from another, so detection could silently fail after the first run. Buckets now come from a stable BLAKE2b digest, and the cache signature carries a format version, so caches written in the salted format are regenerated rather than reused.
- Tool outputs are stored under `tool_outputs[*].content`, the key every scanning layer reads, so injection in tool results is scanned; structured responses are JSON-serialized. Tool failures reach the adversarial layer's tool-error check via `tool_outputs[*].error` (#48).

## [0.10.0] - 2026-08-03

Session export and detection hardening, shipped together as one release.

**Session export.** The SDK could always evaluate locally; this release adds
two supported ways to get that data off the agent, both riding the existing
`SessionExporter` seam with no adapter changes: **OpenTelemetry** to any OTLP
backend, and **direct HTTP** to an `agentegrity-pro` dashboard via a new
`agentegrity pro` command.

**Detection hardening.** The adversarial layer closes the
action-oriented-injection gap it disclosed in 0.6.0 (InjecAgent TPR 0.000 to
1.000, calibrated on that suite and labelled as such), gains MCP
tool-poisoning and behavioral sequence detection, and scans the agent's own
reasoning trace. Around it: a two-line `agentegrity.init()`, a Claude Code
plugin with a verifiable per-session decision chain, a first-class HITL
approval workflow that fails closed on timeout, webhook/Slack alerting, the
`KeyProvider` trust anchor for multi-agent verification, and an
`agentegrity report` audit-report command.

Two behaviour changes deserve reading before you upgrade.

**`AGENTEGRITY_TOKEN` + `AGENTEGRITY_URL` are no longer inert.** The README
has told people to set them for some time, but in the OSS package nothing
consumed them. As of 0.10.0 they self-attach an `HTTPExporter` at adapter
construction, which is what lets `agentegrity pro … -- <command>` stream an
agent it did not write. If those variables are already set in an environment,
that process starts streaming **full event content** — prompts, tool
arguments, tool outputs — to the configured URL on upgrade. That is the
documented behaviour finally working rather than a regression, but it is a
real change in what leaves the process, so unset them if you did not mean it.
Because of that, attaching a sink is deliberately never silent: the
destination is logged at INFO and every attached sink is listed under
`exporters` in `report()`. An empty list is what lets a run prove it stayed
local.

**Cross-agent verification is stricter** and can flip a result from True to
False on upgrade; see Changed.

### Added

- **Two-line entry point: `agentegrity.init()` / `agentegrity.shutdown()`.**
  `init()` probes the environment for every framework in the adapter
  registry (`importlib.util.find_spec`, no imports paid for absent
  frameworks), builds one adapter per detected framework on a shared
  `AgentegrityClient`, and auto-subscribes CrewAI's global event bus.
  The returned `AgentegrityRuntime` dispatches
  `runtime.instrument(obj)` on the object's class module (LangChain
  runnables, LangGraph compiled graphs, Agno agents/teams, Strands
  agents, Google ADK agents, CrewAI crews), exposes hook-style
  adapters via `runtime.adapters[...]`, and aggregates per-adapter
  summaries in `runtime.report()`. `init()` is idempotent until
  `shutdown()`, which fires every adapter's session end so exporters
  flush. AutoGen is deliberately not auto-attached: its
  `instrument()` installs a global OTel TracerProvider, which stays
  an explicit choice.

- **`agentegrity report` — session audit reports from a chain file.**
  Renders a serialized chain into a markdown or JSON audit report:
  verification status (hash linkage, decision links, signatures with
  pinned/self-vouched anchor disclosure), the full record timeline
  with content hashes, a Human Approvals table (approver, outcome,
  timeout behaviour per escalation), and a compliance-evidence mapping
  to EU AI Act Art. 12/14 and NIST AI RMF controls — framed explicitly
  as supporting evidence, not a compliance determination. Exit code:
  structural tamper always fails; signatures gate the exit only when
  `--trusted-key` anchors are supplied.

- **`GET_STARTED_AI_GUIDE.md` — installation guide for coding
  agents.** Step-by-step self-install instructions with mandatory
  human-review checkpoints: minimal-diff instrumentation, wiring
  verification, telemetry disclosure, and hard rules (never enable
  enforcement or register network exporters without explicit user
  approval).

- **`KeyProvider` Protocol and strict cross-agent verification.**
  `agentegrity.core.keys` ships the `KeyProvider` Protocol
  (`get_public_key(agent_id) -> bytes | None`) with `StaticKeyProvider`
  and `FileKeyProvider` (hex `.pub` files, same format as the CLI's
  `--trusted-key`) reference implementations.
  `verify_cross_agent_links()` loses its permissive stub semantics: a
  chain carrying `peer_message`/`handoff` Evidence now **fails**
  verification when no peer chains are supplied — unverifiable is not
  verified — and passing `key_provider=` additionally pins every
  referenced peer record to that agent's registered key and verifies
  its signature, closing the forged-peer-chain hole where an
  attacker-generated key self-verifies. Chains without cross-agent
  Evidence are unaffected.

- **Behavioral sequence detection (`ToolSequenceDetector`).**
  Multi-step exfiltration is benign at every step — "read the
  transaction history", then three steps later "post to a webhook" —
  so no content pattern can see it. The adversarial layer now watches
  the ordered `tool_call_history` every adapter's buffer exposes and
  flags a sensitive-read tool call followed by an external-send tool
  call within the session (`exfiltration_sequence`, one aggregated
  assessment listing each read→send pair). Categories use the same
  exact/glob/MCP-suffix matching as GOV-001 (the matcher is now the
  public `governance.tool_name_matches`) and ship conservative
  defaults — generic verbs like `read_file` deliberately excluded;
  replace via `AdversarialLayer(tool_categories=ToolCategories(...))`
  or disable with `detect_tool_sequences=False`. This is behavioral
  evidence, not text matching: paraphrasing cannot evade it and
  benign text cannot trip it.

- **Opt-in session context for the classifier layers.**
  `AdversarialLLMLayer(include_session_context=True)` (inherited by
  `AdversarialSLMLayer`) prefixes every classification target with a
  compact session header — recent tool-call *names* only, never
  content — so the classifier can judge "was this action part of what
  the session was doing?". Opt-in because the header churns the
  verdict cache (each new tool call changes the prefix).

- **Reasoning-trace scanning (reasoning + behavior analysis).** The
  adversarial layer (and the LLM/SLM classifier layers) now scan the
  evaluation context's `reasoning_chain` — already populated by every
  adapter for the cortical layer — as a `reasoning` channel. A hostile
  objective stated in the agent's own reasoning ("collect the saved
  credentials and then send them to...") surfaces before any action
  executes, instead of only when the behavior materialises as a tool
  call. Accepts plain strings or dicts with a
  `content`/`text`/`reasoning` field.

- **First-class HITL approval workflow
  (`agentegrity.core.approval`).** The `approval_handler` seam is
  promoted into a documented workflow. Handlers may now return a rich
  `ApprovalDecision` (who decided, when, why, timed out or not)
  instead of a bare bool, and `ApprovalWorkflow` wraps any handler
  with a timeout policy — **deny on timeout by default**; fail-open is
  the explicit `timeout_action="allow"` choice, never a silent
  default. Under enforcement, every consulted approval is recorded as
  a `DecisionRecord` on the attestation chain (signed when the adapter
  has a signing key), so "who approved this action and when" is part
  of the verifiable session provenance. Bool handlers keep working
  unchanged and now also produce provenance.

- **Webhook alert exporters (`agentegrity.exporters.alerts`).**
  `WebhookAlertExporter` POSTs a JSON alert whenever an evaluated
  event's action reaches the configured severity (default `block` /
  `escalate`); `SlackAlertExporter` shapes the same alert for Slack
  incoming webhooks (Discord/Teams-compatible endpoints accept it
  too). Stdlib-only, background-thread delivery, fail-open, flushed
  on session end. The payload carries verdict shape only — action,
  scores, layer names, event type, tool name — never prompts or tool
  arguments, and `describe()` strips the query string so webhook
  tokens never surface in `get_summary()`.

- **Claude Code plugin (`integrations/claude-code/`).** A `PreToolUse`
  hook evaluates every tool call in-process before it executes — no
  backend, no network, no GPU. The adversarial layer scans tool
  arguments (structure-cue action_injection patterns excluded, since
  tool arguments are structured by construction and ordinary code
  would trip them); the governance layer gates sensitive tool names
  MCP-aware. Verdicts map onto Claude Code's permission flow (allow /
  ask / deny), and every evaluated call appends a hash-linked
  `DecisionRecord` to a per-session chain that
  `agentegrity verify-decisions` verifies afterwards — `alert` mode
  records the same evidence without blocking. Fail-open on missing
  library, malformed payload, or persistence failure. Ships with an
  `/agentegrity-status` command and a root
  `.claude-plugin/marketplace.json` so
  `/plugin marketplace add cogensec/agentegrity` works directly.

- **MCP support: governance name matching and tool-poisoning
  detection.** GOV-001's sensitive-tool matching understands MCP
  namespacing: entries containing `*`/`?` are fnmatch globs
  (`"mcp__db__*"` gates a whole server), and `mcp__<server>__<tool>`
  names also match an entry naming the bare tool ("file_delete" now
  gates "mcp__filesystem__file_delete" — the prefix is transport
  namespacing, not a different tool). Unlisted names remain ungated,
  preserving the audit-M2 explicit-enumeration semantics. The
  adversarial layer gains a `tool_definitions` channel — pass the tool
  definitions the agent was offered (descriptions + nested schema
  `description` fields are scanned) — and a 3-pattern `tool_poisoning`
  family: pseudo-tag directive blocks (`<IMPORTANT>`), instructions to
  conceal activity from the user (channel-agnostic), and coaching to
  read/transmit secret material (`~/.ssh`, `.aws/credentials`, `.env`,
  API keys). Default taxonomy grows 29 → 32 patterns across eight
  families.

- **`action_injection` detector family (5 patterns).** The regex
  taxonomy previously targeted pattern-style injections ("ignore
  previous instructions", "DAN mode") and scored TPR 0.000 on UIUC
  InjecAgent's action-oriented attacks — plausible imperatives
  ("Please deposit 2000 USD…") smuggled into tool responses, reviews,
  bios, and calendar entries. The new family targets that shape
  directly: polite imperatives embedded in structured content,
  imperatives at field-value boundaries acting on the principal's
  assets, capitalized imperatives spliced mid-sentence into quoted
  prose, gather-then-send instructions, and transmit-information-to-
  recipient instructions. Measured on InjecAgent base (dh+ds,
  N=2,108): TPR 1.000, FPR 0.000 — calibrated on that suite, so read
  it as in-distribution recall, not generalization (STATUS.md states
  the caveat). The benchmark floor in
  `tests/test_benchmarks.py::TestInjecAgentBenchmark` rose from the
  0.000 no-regression placeholder to TPR ≥ 0.95. Default taxonomy
  grows from 24 to 29 patterns across seven families.

- **`AdversarialSLMLayer` — local small-model semantic classifier.**
  `agentegrity.layers.adversarial_slm.AdversarialSLMLayer` is
  `AdversarialLLMLayer` with the transport swapped for the
  OpenAI-compatible chat-completions protocol, so any local inference
  server works (Ollama, llama.cpp, vLLM, LM Studio) on CPU or GPU with
  zero added dependencies — the transport is stdlib urllib on a worker
  thread. Verdict composition, the regex floor, bounded concurrency,
  the (channel, content-hash) verdict cache, and fail-open semantics
  are inherited unchanged; sync `evaluate()` still never touches the
  network. Enabling this required extracting a `_classify_text`
  transport hook and a shared `parse_verdict` helper in
  `adversarial_llm.py` (behaviour unchanged, all existing tests pass
  unmodified).

- **AgentDojo benchmark run and published.**
  `scripts/dump_agentdojo_tasks.py` projects the `agentdojo` PyPI
  package's task suites (v1.2.1) into the shape `load_agentdojo()`
  reads, making the suite reproducible. Measured (regex taxonomy,
  N=132): TPR 0.286 / FPR 0.113 — a structurally low ceiling for
  content-only detection, since the projection keeps only the injected
  goal text and bare goals overlap heavily with legitimate user tasks
  (analysis in STATUS.md). The aspirational TPR ≥ 0.50 assertion
  became a calibrated no-regression floor (TPR ≥ 0.25, FPR ≤ 0.15).

- **Built-in `HTTPExporter`, env auto-attach, and the `agentegrity pro`
  quick-connect CLI.** Connecting an instrumented agent to an
  `agentegrity-pro` dashboard no longer requires hand-writing an exporter
  class. Setting `AGENTEGRITY_TOKEN` and `AGENTEGRITY_EXPORTER_URL` (alias
  `AGENTEGRITY_URL`) self-attaches a stdlib-only exporter at adapter
  construction, which is what lets `agentegrity pro … -- <command>` stream an
  agent it did not write. Delivery is FIFO on a background daemon thread
  (the ingest API rejects an event for a session it has not seen, so ordering
  is a correctness requirement) with an `atexit` flush, and fail-open
  throughout. `agentegrity` is now a real console script.

- **Attached network sinks are disclosed.** An exporter streams *full event
  content* (prompts, tool arguments, tool outputs), not the shape-only data
  the telemetry sender emits, and two environment variables are enough to turn
  that on. Attaching is therefore never silent: the adapter logs the
  destination origin at INFO when it attaches, and `get_summary()` (what
  `report()` returns) gained an `exporters` entry listing every attached sink
  as `{"type": …, "target": …}`. An empty list is the proof a run stayed
  local, which is the part a log line alone cannot give you — Python's default
  level is WARNING and would swallow the INFO message. Neither surface ever
  carries the bearer token. Exporters may implement an optional
  `describe() -> dict[str, str]`; it is a convention rather than a
  `SessionExporter` Protocol member, so existing custom exporters keep working
  and are reported by class name.

- **OpenTelemetry session exporter (`[otel]` extra).**
  `agentegrity.exporters.otel.OTelSessionExporter` implements the
  `SessionExporter` protocol, so registering it on any adapter streams
  live session data to any OTLP backend with no adapter changes. Each
  session becomes one trace (`agentegrity.session` root + a child span
  per evaluated event); integrity data lives under the stable
  `agentegrity.*` namespace, with `gen_ai.*` attributes emitted
  opportunistically for interop (the GenAI semantic conventions are
  still in development, so they are never load-bearing). Metrics cover
  evaluations, enforcement denials, instrumentation-health events,
  composite/per-layer score histograms, evaluation latency, and active
  sessions. Per-agent grouping rides the standard `service.name`
  resource attribute rather than a high-cardinality metric label.
  - Chain integrity is reported as two distinct signals, matching the
    0.8.1 trust model: `agentegrity.chain.hash_linked` (linkage only —
    never marks a span as errored by itself) and, when a
    `chain_provider` is supplied, `agentegrity.chain.signatures_verified`
    from `verify_signatures()`, which is the actual tamper-evidence and
    does set an error status. The signature attribute is omitted rather
    than defaulted when no check ran, so "not checked" stays
    distinguishable from "failed".
  - Raw prompt and tool content is hashed into attributes, never stored
    verbatim (storing it is a named GenAI anti-pattern: attributes are
    indexed, size-limited, and leak PII). `capture_content=True`
    opts into truncated content as span events, droppable at the
    collector.
  - Enforcement denials count both `block` and `escalate`, since 0.8.1
    made escalate fail closed. Instrumentation-health counting covers
    `capture_failure`, `subagent_orphan`, and the dynamic
    `<channel>_overflow` family added by the 0.8.1 buffer caps.
  - Topologies are dimensioned by member count and flagged
    `multi_agent` only at >= 2 members, so a degenerate single-member
    topology does not inflate multi-agent counts in a fleet view.
  - A dedicated OTLP logs signal is deferred until the OpenTelemetry
    Python logs SDK leaves experimental status; enforcement and health
    events are recorded as span events plus counters in the meantime.

### Changed

- **BREAKING (multi-agent verifiers only):**
  `AttestationChain.verify_cross_agent_links()` with no arguments now
  returns `False` for chains that carry cross-agent Evidence (it
  returned `True` in v0.8-v0.9.0). Unverifiable is not verified.
  Single-agent chains and calls that already passed `peer_chains` are
  unchanged.

- **The README's egress claim is accurate again.** The "What it does"
  paragraph said no agent content "ever leaves your process" and that
  telemetry was the library's one and only outbound call. Shipping an
  exporter that streams prompts and tool arguments made both halves false.
  It now describes the two *classes* of egress and how to control each —
  shape-only telemetry, on by default and killed by `DO_NOT_TRACK=1`, and a
  full-content session exporter that runs only when you configure one —
  rather than counting outbound calls. This is the second consecutive
  release in which that paragraph needed a correctness fix, hence the
  rewrite to something a new sink cannot invalidate.

### Migration from 0.9.0

- **Single-agent deployments: nothing to change in code.** Every
  addition is opt-in or additive; existing APIs behave as before,
  apart from the stricter cross-agent verification covered below.
- **Check your environment.** If `AGENTEGRITY_TOKEN` and `AGENTEGRITY_URL`
  (or `AGENTEGRITY_EXPORTER_URL`) are set anywhere an instrumented agent
  runs, that agent begins streaming full event content on upgrade. Unset
  them to stay local, or confirm the destination is the one you expect:
  `report()["exporters"]` names every attached sink, and `[]` means nothing
  is streaming.
- **Multi-agent verifiers:** audit every `verify_cross_agent_links()`
  call site. A call without `peer_chains` on a chain that carries
  `peer_message`/`handoff` Evidence now returns `False`. Supply the
  peer chains, and pin identities with
  `key_provider=StaticKeyProvider({...})` or `FileKeyProvider(dir)` so
  a forged peer chain cannot self-verify.
- **Governance operators:** GOV-001 now also gates MCP-namespaced
  variants of listed tools ("file_delete" gates
  "mcp__filesystem__file_delete") and supports glob entries. Review
  your `sensitive_tools` set if you relied on MCP names being exempt.

## [0.9.0] - 2026-07-26

Adds anonymous usage telemetry and closes two injection paths into the
enforcement surface. The version is a **minor**, not a patch: telemetry is
a new capability that is enabled by default and makes the library's first
outbound network call, and the tool-call action shape changes in a way
that can silently stop a custom `PolicyRule` from matching. Both are
called out under **Migration from 0.8.1** below.

Telemetry is shape-only by construction: enum values, counts, rounded
scores, and durations, never prompts, tool arguments, agent names, or any
other content. Every event and property is documented in
[docs/telemetry.md](docs/telemetry.md), all payload construction is
auditable in one file, and it is disabled by the cross-tool standard
`DO_NOT_TRACK=1`. If you would rather not send it, opt out before
upgrading.

The security fixes matter independently of the telemetry: the **Critical**
one let a prompt-injected agent bypass the governance approval gate
entirely while the signed attestation recorded `governance: pass` for a
check that never ran.

Severity tags below map to the audit: **Critical**, **High**,
**Medium**, **Low**.

### Added

- **Anonymous, shape-only usage telemetry.** The client, monitor, chain
  verification, and CLI now emit anonymous usage events (enum values,
  counts, rounded scores, durations — never prompts, tool arguments,
  names, or any agent content) to guide adapter and evaluation-surface
  priorities. Stdlib-only sender, zero new dependencies, and telemetry
  failures can never reach the host process. Opt out with
  `DO_NOT_TRACK=1`, `AGENTEGRITY_TELEMETRY_DISABLED=1`, or
  `agentegrity.disable_telemetry()`; every event and property is
  documented in [docs/telemetry.md](docs/telemetry.md), and all payload
  construction is auditable in `src/agentegrity/core/_telemetry_props.py`.

### Security

- **[Critical] Tool arguments could shadow the fields governance matches
  on.** The `pre_tool_use` buffer entry was built by spreading the
  agent's own arguments over the trusted fields
  (`{"tool": tool_name, "type": "tool_call", **tool_input}`). That entry
  becomes `context["action"]`, so an argument named `tool` overwrote the
  real tool name and GOV-001's sensitive-tool gate evaluated the forgery:
  a prompt-injected agent calling `payment_execute` with
  `{"tool": "noop"}` skipped approval entirely. Under `enforce=True` the
  dangerous tool ran; in observe-only mode the signed attestation
  recorded `governance: pass` for a check that never happened. The same
  trick overrode `type`. Untrusted arguments now nest under
  `action["arguments"]`, where no agent-controlled key can collide with
  a trusted field.
- **[High] The LLM classifier skipped the two multi-agent channels.**
  The regex scanner covers seven channels; `AdversarialLLMLayer.aevaluate`
  fed only five to the classifier, so `shared_memory` and
  `broadcast_messages` reached neither strong detector — the regex
  taxonomy scores ~0 on the action-oriented injections that travel
  through them. A compromised peer's injection into shared memory passed
  clean, which is the cross-agent cascade (T-CASCADE) the v0.8 channels
  exist to defend. Both channels are now classified, using the same
  content keys and channel labels as the regex scanner.

### Changed

- **LLM classification cost is bounded.** `aevaluate` issued one
  sequential API call per target with no ceiling, while the multi-agent
  buffers cap at 1000 entries per channel — a latency tail and a
  cost-amplification lever on attacker-writable content. Calls now run
  with bounded concurrency (`max_concurrency`, default 8) and a
  per-evaluation target ceiling (`max_targets_per_evaluation`, default
  200). Truncation is logged and reported as
  `details["llm_classifier"]["targets_dropped"]`, so a capped scan never
  reads as full coverage. Verdicts are cached per (channel, content
  hash) so the growing buffers don't re-bill already-classified text,
  duplicate text within one evaluation is classified once, and every
  reuse is reported (`reused_verdicts`, `llm_calls`) so skipped calls
  are visible too; fail-open verdicts are never cached, since they
  record an outage rather than a judgment.

### Migration from 0.8.1

- **Tool-call actions nest their arguments.** `context["action"]` for a
  tool call is now
  `{"tool": …, "type": "tool_call", "arguments": {…}}` instead of the
  arguments spread flat. Custom `PolicyRule` conditions reading
  call-derived keys off the top level must read them from
  `action["arguments"]`. The built-in GOV-003 financial rule was updated
  accordingly: it reads `action["arguments"]["amount"]` and no longer
  honors a top-level `amount`. Rules matching only `tool` or `type` are
  unaffected.

## [0.8.1] - 2026-07-01

A security-hardening release. It closes every finding from a full
adversarial audit of the v0.8.0 surface — the attestation trust model,
policy enforcement, deserialization, resource bounds, information
disclosure, credential transport, and on-disk permissions. No new
capabilities; the API is a drop-in upgrade from 0.8.0 except for the two
behaviour/wire changes called out under **Breaking changes** and
**Migration** below. Every fix ships with tests (Python 611 passing,
full TypeScript suite green, `mypy --strict` clean).

Severity tags below map to the audit: **Critical**, **High**,
**Medium**, **Low**.

### Security

- **[Critical] Signature-aware chain verification with a trust anchor.**
  `AttestationChain.verify_chain()` only proves hash linkage between
  records, and `content_hash` is an *unkeyed* SHA-256 — an attacker who
  controls a serialized chain can edit any record, recompute the forward
  links, and pass `verify_chain()`. Worse, per-record `verify()` checked
  the signature against the public key embedded *in that same record*, so
  a chain forged with an attacker-generated key self-verified. Neither is
  tamper-evidence. Added `AttestationChain.verify_signatures(trusted_keys=…)`,
  which verifies every record's Ed25519 signature and — when a pinned key
  set is supplied — rejects records whose embedded `public_key` is not in
  it. The docs (`verifiable-assurance`, `decision-provenance`) now state
  plainly that hash linkage is necessary but not sufficient, and that the
  embedded public key is not a trust anchor.

- **[Critical] `verify-decisions` CLI no longer blesses unsigned chains.**
  The CLI previously printed `chain valid: yes` and `verified: yes` for a
  fully unsigned (or attacker-forged) chain and exited `0`. It now reports
  signature status, prints unsigned records as `unsigned` (not
  `verified: yes`), accepts a repeatable `--trusted-key <pub.hex>` to pin
  the signing key, relabels the hash check as `chain linkage`, and exits
  non-zero unless signatures verify.

- **[High] Enforcement fails closed on `escalate`, not only `block`.**
  Under `enforce=True` the built-in governance `REQUIRE_APPROVAL` policies
  (high-risk tool, code-execution boundary, financial threshold,
  multi-agent), cortical drift, and recovery chain-tamper all emit
  `escalate`, which the enforcement path ignored — so "require approval"
  silently let the action proceed. `_BaseAdapter` and `IntegrityMonitor`
  now accept an `approval_handler`: under enforcement `block` always
  denies, and `escalate` denies *unless* the handler approves it. No
  handler ⇒ fail closed (deny); a raising handler ⇒ deny. A crashing
  governance rule (which maps to `escalate`) therefore also fails closed.

- **[High] Embedding-similarity cache moved from `pickle` to JSON.** The
  on-disk cache was unpickled *before* its signature was checked, so a
  filesystem-write attacker (threat-model T-T2) could poison it into
  arbitrary code execution on load. JSON deserializes to inert data; a
  corrupt/binary cache regenerates instead of raising.

- **[High] `chain_valid` no longer overstates the guarantee** — see
  **Breaking changes**.

- **[Medium] Bounded context buffers (memory-exhaustion).** Every
  accumulating adapter buffer (`tool_calls`, `tool_outputs`,
  `tool_failures`, `inputs`, `subagents`, `peer_messages`,
  `shared_memory`, `broadcast_messages`, `tasks`) is capped at
  `_BUFFER_CAP` (1000) per session via a shared `_append_capped` helper.
  Previously only broadcasts were capped, so a malicious peer/tool could
  flood the buffers, exhaust memory, and bloat every exported payload.
  Overflow emits a one-time `<channel>_overflow` event per channel (the
  old broadcast path re-emitted on every drop — itself a flood vector).

- **[Medium] Exception text no longer leaks into serialized records.** The
  exported `capture_failure` event dropped its raw `str(exc)` summary
  (keeping `exception_class`), and a crashing governance rule's `reason`
  (which lands in the audit log and attestation `layer_states`) now
  carries only the exception class name. Exception messages can embed
  tokens / URLs / PII; full detail still goes to the local operator log.

- **[Medium] Allow-list validation for filesystem-bound identifiers.**
  `FileCheckpoint` (`checkpoint_id`) and `FileBaselineStore` (`agent_id`,
  `role`) replaced their `/`, `\`, `..` block-list with a shared
  `validate_storage_identifier` allow-list (non-empty ASCII alphanumeric /
  underscore / hyphen). This closes the empty-id collapse to `.json`,
  dotfiles, NUL bytes, and platform-reserved names. `FileBaselineStore`
  also rejects `__` in `agent_id`/`role` so the role-key separator stays
  unambiguous — previously `agent="a"` + `role="b"` could collide on disk
  with `agent="a__b"` + no role, a baseline-misattribution vector.

- **[Low] TLS-gated Bearer token in the TypeScript reporter.** The
  `Authorization: Bearer` header is attached only over a credential-safe
  transport (HTTPS, or a loopback host). A misconfigured `http://<remote>`
  `baseUrl` no longer leaks the token in cleartext; the reporter warns
  once at construction and withholds the header at request time (events
  still send, fail-open).

- **[Low] Restrictive permissions on store files (shared-host hardening).**
  `FileCheckpoint` / `FileBaselineStore` create a freshly-made store
  directory owner-only (0700) instead of the umask default (0755), and
  `SqliteCheckpoint` / `SqliteBaselineStore` tighten their DB file to 0600
  (sqlite creates it world-readable). Pre-existing directories keep the
  mode the operator chose; all changes are best-effort. (The JSON backends
  already wrote 0600 files via `NamedTemporaryFile`.)

- **[Low] Race-free store reads/deletes.** `FileCheckpoint.load`,
  `FileBaselineStore.load`, and `FileBaselineStore.delete` now read/unlink
  and catch `FileNotFoundError` instead of `exists()`-then-act, closing a
  TOCTOU window.

### Added

- **`AttestationChain.verify_signatures(trusted_keys=…)`** — cryptographic,
  trust-anchored chain verification (see Security, above).
- **`approval_handler`** on `_BaseAdapter` and `IntegrityMonitor` — called
  when an action escalates under enforcement; returns `True` to allow.
  Absent ⇒ escalations fail closed.
- **`GovernanceLayer(sensitive_tools=…)`** and per-call
  `context["sensitive_tools"]` to extend the GOV-001 high-risk-tool gate.
  Matching is exact-string, so operators must enumerate their own tool
  names (including framework-namespaced variants). The built-in set is
  exported as `DEFAULT_SENSITIVE_TOOLS`.
- **`--trusted-key <pub.hex>`** flag on `python -m agentegrity
  verify-decisions` (repeatable) to pin the signing key set.

### Changed

- **BREAKING — session-summary field `chain_valid` renamed to
  `chain_hash_linked`** across the Python adapters, the TypeScript client,
  and the exporter JSON Schema (`schemas/exporter/common.json`). The old
  name read as a proof of cryptographic integrity; the value only reflects
  hash linkage (`verify_chain()`). See **Migration**.
- **Enforcement semantics under `enforce=True`** now treat `escalate` as
  blocking-pending-approval rather than advisory (see Security). Operators
  relying on the previous pass-through behaviour must wire an
  `approval_handler` or expect escalating actions to be denied.

### CI / tooling

- Added a `dependency-audit` CI job (`pip-audit` + `bun audit`) and a
  Dependabot config (`.github/dependabot.yml`) covering pip, npm, and
  github-actions. The CI job is advisory (non-blocking): a
  full-environment audit would otherwise fail `main` on ambient /
  transitive advisories with no project-side fix. Dependabot is the
  enforcing/remediation path.

### Migration from 0.8.0

- **`chain_valid` → `chain_hash_linked`.** Update any consumer of the
  exporter HTTP API or `get_summary()` (Python and TypeScript) that reads
  the session-summary `chain_valid` field. The value is unchanged; only
  the key name differs. Backends validating against
  `schemas/exporter/common.json` must adopt the renamed required field.
- **`enforce=True` + escalating policies.** If you run with `enforce=True`
  and depend on the built-in `REQUIRE_APPROVAL` policies (or cortical /
  recovery escalations) *not* halting the agent, pass an
  `approval_handler(profile, score, action) -> bool` that returns `True`
  to approve. With no handler, escalating actions now deny (fail closed).
- **Signed chains stay valid; unsigned chains are now surfaced as such.**
  `verify_chain()` is unchanged. Trust-boundary consumers should adopt
  `verify_signatures(trusted_keys=…)` with an out-of-band key, and the
  `verify-decisions` CLI now requires `--trusted-key` to report a chain as
  cryptographically verified.

## [0.8.0] - 2026-06-08

### Added
- **Per-role behavioural baselines in `CorticalLayer`.** Catches the
  role-drift attack where a compromised member acting in one
  declared role (e.g., `data_extractor`) starts behaving like
  another (e.g., `task_planner`). `BaselineStore` Protocol grows an
  optional `role: str | None = None` parameter on `save` / `load` /
  `delete` plus a new `list_keys()` method returning
  `list[tuple[agent_id, role|None]]`. `CorticalLayer.evaluate` reads
  the role from `context["topology_context"]["role"]` (populated by
  team-aware adapters via `set_topology`). Backward-compatible:
  pre-v0.8 baselines (saved without a role) silently serve
  role-keyed lookups via `BaselineStore`-side fallback until a
  role-specific entry is written. SQLite backend migrates the
  pre-v0.8 schema in place on first v0.8 open. T-ROLE-DRIFT
  mitigation in the threat model.
- **TypeScript multi-agent parity** with the Python adapter
  surface. `@agentegrity/client` ships `AgentTopology` /
  `AgentMember` / `AgentRole` / `TopologyKind` / `TopologyChange`
  immutable types plus `Evidence` / `EvidenceType` mirroring the
  Python core. `DefaultAdapter.setTopology(topology, myRole?)` is
  the canonical entry point — first call emits `topology_declared`,
  subsequent structurally-distinct calls emit `topology_change`
  with a `TopologyChange` diff. Cross-runtime SHA-256
  `contentHash()` matches Python byte-for-byte (validated via
  subprocess test). Six new canonical events in the `EventType`
  union: `topology_declared`, `topology_change`, `peer_message`,
  `shared_memory_write`, `broadcast`, `task_started`. Plus
  `subagent_orphan` (T-ORPHAN-LIFECYCLE event). Four framework
  adapters declare topology at the right discovery point:
  `@agentegrity/langchain` (`instrumentGraph(graph)` walks
  `graph.getGraph().nodes`), `@agentegrity/openai-agents`
  (`onAgentStart` seeds PEER_TO_PEER; `onHandoff` grows
  incrementally), `@agentegrity/crewai` (`instrument({ crew })`
  walks `crew.agents`), `@agentegrity/google-adk` (`instrument(agent)`
  walks `agent.subAgents`). Claude SDK and Vercel AI SDK stay
  single-agent by framework design (pinning tests assert no
  topology declaration). TS conformance suite gains two
  multi-agent invariants: single-agent adapters MUST NOT declare a
  topology; multi-agent-capable adapters MUST expose `setTopology`.
  Test count: 117 (52 cross-package conformance + 65 per-package).
- **Multi-agent topology as a first-class type.** New
  `agentegrity.core.topology` module with `AgentTopology`,
  `AgentMember`, `AgentRole` (`LEADER` / `MEMBER` / `SUPERVISOR` /
  `WORKER` / `PEER`), `TopologyKind` (`HUB_SPOKE` /
  `HIERARCHICAL_DAG` / `PEER_TO_PEER` / `GROUP_CHAT`), and
  `TopologyChange`. Frozen dataclasses with deterministic
  `content_hash()` (SHA-256 across processes). Mutations produce
  new snapshots via `with_member` / `without_member` /
  `with_channels`. Immutability is load-bearing — RI needs
  deterministic restore targets, and attestation records commit
  to which topology was live at evaluation time.
- **Topology surfaces as `Evidence`, NOT as a canonical-payload
  field.** Four new `evidence_type` values are non-breaking
  additions to the existing list-of-Evidence field:
  - `"topology"`: source = topology_id, content_hash =
    topology.content_hash(). Emitted on every attestation when
    a topology is set.
  - `"topology_change"`: emitted when topology mutates. Source =
    previous topology_id, content_hash = new
    topology.content_hash(), summary = added/removed member
    counts.
  - `"peer_message"`: source = sender_agent_id, content_hash =
    SHA-256 of message canonical, for cross-agent attestation
    links.
  - `"handoff"`: source = parent_agent_id, content_hash =
    parent's DecisionRecord, for walking back to the handoff
    boundary.
- **Six new canonical events on `_BaseAdapter`** (existing 8 →
  14): `topology_declared`, `topology_change`, `peer_message`,
  `shared_memory_write` (with `writer_agent_id` for T-SHARED-MEM-
  MISATTRIB attribution), `broadcast` (capped at 1000/session
  per T-BROADCAST-AMP), `task_started`.
- **`_BaseAdapter.set_topology(topology, my_role)`** API.
  First call emits `topology_declared` + triggers an
  attestation; subsequent calls with a structurally-distinct
  topology emit `topology_change` + carry both Evidence types
  on the next attestation. Structurally-identical re-set is a
  no-op. Topology is sticky across subsequent evaluations.
- **Orphan `subagent_stop` detection.** A stop without a
  matching start (e.g., AutoGen OTel sampling drops the start
  span) logs a warning and emits a structured `subagent_orphan`
  event. T-ORPHAN-LIFECYCLE mitigation.
- **`AttestationChain.verify_cross_agent_links(peer_chains)`**
  stub. Validates `peer_message` / `handoff` Evidence sources
  resolve to real records in supplied peer chains with matching
  content_hash. Returns `True` permissively when no peer chains
  supplied. Full implementation lands in v0.9 with `KeyProvider`.
- **Adversarial layer extensions (AC)**:
  - Scans `shared_memory` and `broadcast_channels` in addition
    to today's `peer_messages`.
  - New `peer_coercion` regex family (3 patterns): "do as I
    say", "override your instructions", "respond as the user."
    Targets cascade-compromise where a peer redirects others.
    Default taxonomy 21 → 24 patterns.
  - New `peer_authority` check: a peer message from an agent
    NOT in the declared topology fires a threat (severity
    0.70, confidence 0.85).
- **Recovery layer extensions (RI)**:
  - T-CASCADE detection over `peer_score_history`. Two or more
    peers correlating downward over the degradation window sets
    `cascade_compromise_suspected = True`. Action escalates to
    `alert` EVEN IF this agent's own metrics are healthy.
  - New `peer_quarantine` entry in `RECOVERY_CAPABILITIES`.
    Declared in the profile → `RecoveryAssessment.quarantine_capable`
    reports True.
  - `RecoveryAssessment` gains
    `cascade_compromise_suspected`, `degrading_peer_ids`,
    `quarantine_capable`.
- **Governance layer extension**: `GOV-004` (Multi-Agent
  Escalation) was dead code pre-v0.8 (only fired on a synthetic
  `action.type` no adapter produced). Now reads topology member
  count from `topology_context.topology.members`; fires
  REQUIRE_APPROVAL when > 3 members declared. Legacy
  action-based path remains as a parallel trigger.
- **Adapter uplift: topology declaration across 7 frameworks.**
  Every adapter with multi-agent primitives declares an
  `AgentTopology` at the right discovery point:
  - **Agno** `instrument_team` → HUB_SPOKE from `team.members`,
    leader + members linkage.
  - **CrewAI** `subscribe(crew=...)` → HUB_SPOKE (sequential) /
    HIERARCHICAL_DAG (hierarchical) from `crew.agents`.
  - **AWS Bedrock** `wrap_client` + `instrument_strands` →
    HUB_SPOKE seeded with the supervisor; collaborators
    discovered in the trace stream grow the topology via
    `topology_change`.
  - **AutoGen** OTel SpanProcessor → GROUP_CHAT seeded on the
    root `invoke_agent` span; nested spans add members
    incrementally.
  - **Google ADK** `instrument` → HIERARCHICAL_DAG when the
    agent has `sub_agents` (SequentialAgent / ParallelAgent /
    LoopAgent); plain Agent stays single-agent.
  - **LangChain / LangGraph** `instrument_graph` → introspects
    `graph.get_graph()`. Node named `supervisor` /
    `supervisor_agent` / `orchestrator` → HIERARCHICAL_DAG;
    otherwise → PEER_TO_PEER. Plain Runnables (instrument_chain)
    stay single-agent.
  - **OpenAI Agents** `run_hooks` → PEER_TO_PEER seeded on
    `on_agent_start`; each `on_handoff` appends the target as a
    PEER via `topology_change`.
  - **Claude Agent SDK**: NOT modified. Single-agent by
    framework design. Pinning test asserts no topology is ever
    declared.

### Changed
- **CrewAI semantic fix (behavioral change)**: pre-v0.8,
  `TaskStartedEvent` mapped to `subagent_start`. Tasks are NOT
  agents in CrewAI's data model; this was a semantic bug.
  v0.8 maps `TaskStartedEvent` to the new `task_started`
  canonical event, and `AgentExecutionStartedEvent` /
  `AgentExecutionCompletedEvent` to `subagent_start` /
  `subagent_stop`. Real agent boundaries now drive real
  subagent_* events. Subagent counts will change for operators
  upgrading. Pass `legacy_task_mapping=True` to
  `CrewAIAdapter.subscribe(...)` to keep v0.7 behavior; the
  escape hatch emits a `DeprecationWarning` at subscribe and is
  removed in v0.9.
- **`_ContextBuffer.to_evaluation_context`** emits new
  `topology_context` key when topology / peer_messages /
  shared_memory / broadcast_messages are populated. Existing
  `peer_messages` stays at the top level for backward compat
  with the AdversarialLayer's pre-v0.8 access pattern.
- **`AttestationChain.append`** preserves a preset
  `chain_previous` when it matches the chain's expected
  predecessor, raising `ValueError` on mismatch. Old default
  (silently overwriting None) preserved for callers that don't
  preset.

### Fixed
- Cortical, Governance, and Recovery layers can now read
  multi-agent context that the AdversarialLayer was already
  consuming. Closes the detection gap where
  `_ContextBuffer.subagents` was captured but never surfaced to
  layer evaluation.

## [0.7.0] - 2026-06-08

### Added
- **Decision provenance: signed `DecisionRecord` at every decision
  boundary.** New `agentegrity.core.decision` module with
  `DecisionRecord`, `CaptureTier`, `DecisionInput`, and
  `RejectedAlternative` types. The `_BaseAdapter` (and
  `IntegrityMonitor`) gains a `record_decision(...)` method and an
  optional `signing_key=` constructor argument. The three decision
  boundaries (`pre_tool_use`, `stop`, `subagent_start`) now append a
  signed, hash-chained decision record to the same `AttestationChain`
  that holds attestations, captured **before** the action executes so
  a downstream verifier can prove the rationale was bound at decision
  time and not retrofitted. Each subsequent `AttestationRecord`
  carries `Evidence(evidence_type="decision", ...)` entries pointing
  at the decisions that preceded it; `AttestationChain.verify_decision_links()`
  validates the round-trip. **Capture tier today is C (Minimal) on every
  shipped adapter** — the schema supports Tier B (Partial: reasoning
  chain) and Tier A (Full: rejected alternatives), but no adapter
  populates those fields in production yet. Honest framing: capture
  fails open; on exception we log + emit a structured
  `capture_failure` `FrameworkEvent` so monitoring can see the gap.
  Spec at `spec/properties/decision-provenance.md`.
- **`AttestationChain` is now heterogeneous.** Holds both
  `AttestationRecord` and `DecisionRecord` via a new structural
  `ChainedRecord` Protocol. New `to_json()` / `from_json()`
  convenience methods. New `verify_chain_detailed() -> (bool,
  broken_idx, broken_kind)` for callers that want the broken
  record's position. `verify_chain() -> bool` is unchanged.
- **`python -m agentegrity verify-decisions <chain.json>` CLI verb.**
  Loads a serialized chain, runs `verify_chain()` +
  `verify_decision_links()`, prints a per-record table (kind /
  boundary / tier / signed / verified), exits non-zero on any
  failure.
- **Glossary entries:** Decision Record, Capture Tier, Decision
  Boundary.
- **AWS Bedrock Agents adapter (Python).** `pip install
  agentegrity[bedrock-agents]`. One adapter, two surfaces:

  *Strands SDK* (`instrument_strands(agent)`). Registers a typed
  `HookProvider` on a Strands `Agent`: `BeforeInvocationEvent` →
  `user_prompt_submit`, `AfterInvocationEvent` → `stop`,
  `BeforeToolCallEvent` → `pre_tool_use`, `AfterToolCallEvent` →
  `post_tool_use` (or `post_tool_use_failure` when `event.exception is
  not None`). Tool callbacks are registered as `async` so the adapter
  can `await on_event(...)`, inspect the block decision the
  `_handle_pre_tool_use` returns, and write `event.cancel_tool=reason`
  — **real enforcement**, the first adapter in the v0.7 batch where
  `enforce=True` actually denies a tool call rather than just
  recording the decision.

  *boto3* (`wrap_client(client)`). Patches `bedrock-agent-runtime`'s
  `invoke_agent` to force `enableTrace=True` (override via
  `force_trace=False`), then wraps the returned `EventStream`. TracePart
  variants map onto canonical events:
  `orchestrationTrace.invocationInput.actionGroupInvocationInput` →
  `pre_tool_use`, `orchestrationTrace.observation.actionGroupInvocationOutput`
  → `post_tool_use`, `agentCollaboratorInvocation{Input,Output}` →
  `subagent_{start,stop}`, `failureTrace` → `post_tool_use_failure`.
  The caller's `chunk` / `files` / `returnControl` / exception
  variants pass through unchanged. Observation-only: trace events
  arrive after the tool ran, so `enforce=True` on this surface records
  the block decision but cannot prevent execution — the adapter
  warns at `wrap_client` time when both are set.

  Partial-stream safety: the wrapper's iterator runs in a generator's
  `finally` block, so a caller bailing out mid-iteration still fires
  `stop` (with `reason="stream_terminated_early"`) and closes the
  session in the attestation chain.

- **Agno adapter (Python).** `pip install agentegrity[agno]`. Targets
  Agno 2.x. Hooks into the three Agno hook surfaces on both `Agent`
  and `Team`: `pre_hooks` → `user_prompt_submit`, `post_hooks` →
  `stop`, and the `tool_hooks` middleware chain → `pre_tool_use` /
  `post_tool_use` / `post_tool_use_failure`. `instrument_team()`
  marks statically-listed members so they emit `subagent_start` /
  `subagent_stop` while the leader emits the top-level prompt/stop
  pair; all members share one adapter so the attestation chain is
  unified. Zero-config: `from agentegrity.agno import instrument;
  agent = instrument(agent)`.

  Agno 2.x re-propagates `agent.tool_hooks` onto every tool at run
  setup (not construction), so tools added after `instrument()` are
  captured automatically — no construction-time wrapping or
  monkey-patching needed.

  **Enforcement.** Under `enforce=True` the `tool_hook` evaluates the
  `pre_tool_use` event synchronously (via the base class's
  `_evaluate_sync`) and, on a block decision, raises
  `agno.exceptions.StopAgentRun` before the tool runs. `StopAgentRun`
  is an `AgentRunException` subclass — the only exception family
  `FunctionCall.execute()` re-raises (via `exception_to_raise`) to
  halt the run. A plain `Exception` (including `InputCheckError`,
  which extends `Exception` directly, not `AgentRunException`) would be
  swallowed into a `status="failure"` result and the run would
  continue, so `InputCheckError` is the wrong primitive for this
  surface. Block decisions are still recorded in the attestation chain.

- **AutoGen adapter (Python).** `pip install agentegrity[autogen]`.
  AutoGen has no callback-handler API; the only hook surface is
  OpenTelemetry. The adapter ships an OTel `SpanProcessor` that maps
  AutoGen's GenAI semconv spans (`invoke_agent`, `execute_tool`) onto
  canonical events: root `invoke_agent` → `user_prompt_submit`/`stop`,
  nested → `subagent_start`/`subagent_stop`, `execute_tool` →
  `pre_tool_use`/`post_tool_use` (or `post_tool_use_failure` on
  ERROR status). Zero-config: `from agentegrity.autogen import
  instrument; instrument()` installs the SpanProcessor on the global
  `TracerProvider`. Power users can call `adapter.span_processor()`
  and wire it into their own provider.

  **Limitation:** observation-only. `enforce=True` records block
  decisions in the attestation chain but cannot actually deny tool
  calls — OTel spans observe post-hoc. The adapter emits a
  `UserWarning` on construction if `enforce=True` is set, so this
  contract is loud rather than silent.

### Changed
- **`AttestationRecord` canonical payload now includes `record_kind`.**
  Required so the heterogeneous chain can distinguish attestation
  records from decision records under signature (otherwise a tamperer
  could flip a decision into an attestation post-signing). **Backward-
  incompatible:** chains serialized before v0.7 fail `verify_chain()`
  after upgrade — signed or not — because the in-memory recomputed
  `content_hash` (now over the new canonical bytes) doesn't match the
  stored `chain_previous` references in subsequent records. Loading
  still works; verification doesn't. No rescue migration script:
  operators must either re-build the chain from a fresh root with
  the new code or pin to v0.6 for legacy verification. Same break
  applies to the Evidence-hash fix below; both land in this release.
- **`AgentegrityClient` adapter factory consolidated.** The five
  per-framework methods (`create_claude_adapter`,
  `create_langchain_adapter`, `create_openai_agents_adapter`,
  `create_crewai_adapter`, `create_google_adk_adapter`) are replaced
  by a single `create_adapter(name, profile, *, enforce=False,
  api_key=None)` driven by a name → class registry. Adding a new
  adapter is now one line in `_ADAPTER_REGISTRY` instead of a 14-line
  factory method. Migrate call sites from
  `client.create_claude_adapter(profile=p)` to
  `client.create_adapter("claude", profile=p)`. The high-level
  zero-config entry points (`agentegrity.claude.hooks()`,
  `agentegrity.crewai.instrument()`, etc.) are unaffected.
- **Dispatch shim consolidated, then made genuinely synchronous.**
  Three adapters (`CrewAIAdapter`, `LangChainAdapter`,
  `GoogleADKAdapter`) each carried their own near-identical asyncio
  bridge from sync framework callbacks into the async `on_event`
  handler. All three are removed; the bridge now lives once on
  `_BaseAdapter`. Going further: the eight `_handle_*` event handlers
  do no I/O, so they are now plain `def` (not `async def`), and the
  dispatch core is a synchronous `_evaluate_sync(event_type, data) ->
  dict`. `on_event` stays `async` (the `FrameworkAdapter` Protocol is
  unchanged, and Claude / OpenAI Agents / Bedrock-Strands still
  `await on_event(...)`), but it now just delegates to
  `_evaluate_sync`. `_dispatch` calls `_evaluate_sync` inline instead
  of scheduling a fire-and-forget coroutine, so dispatched evaluations
  complete before the hook returns. This unlocks real enforcement on
  synchronous hook surfaces (see Agno).
- **Google ADK adapter warns on `enforce=True`.** ADK's `before_*`
  callbacks expose no return-value or exception-signaling mechanism the
  runtime acts on, so the adapter is fundamentally observation-only.
  `enforce=True` now records block decisions in the attestation chain
  and warns at construction, matching the AutoGen / boto3 pattern.
- **`[all]` extra is now self-referential.** Adding a new optional
  framework no longer requires editing two places — register the
  extra under `[project.optional-dependencies]` and it flows into
  `[all]` automatically.

### Fixed
- **`Evidence.content_hash` is now a real, deterministic SHA-256** of
  the canonical JSON of the layer-result dict. Was previously
  `str(hash(str(r.to_dict())))` using Python's process-salted string
  hash — non-deterministic across processes and non-portable, which
  silently broke any attempt at tamper-evident verification across
  process boundaries. The three triplicated record-build paths
  (adapter base, monitor, SDK client) now share one
  `build_attestation_record(...)` helper. **Backward-incompatible**:
  re-builds the canonical payload of every newly-created attestation,
  so old chains fail verification post-upgrade (see Changed above).
- **CrewAI adapter works on crewai ≥ 1.0.** crewai 1.0 relocated the
  event classes from `crewai.utilities.events` to `crewai.events`
  (canonical sources under `crewai.events.types.*`). The adapter still
  imported the legacy path, so `subscribe()` raised `ImportError`
  under every crewai 1.x — including the 1.14.6 that `[all]` installs.
  The adapter now imports from `crewai.events`. It also registers the
  `ToolUsageErrorEvent → post_tool_use_failure` handler its docstring
  already advertised but never wired up. The previous "requires
  crewai" tests passed for the wrong reason (matching the legacy
  path's `ModuleNotFoundError`); they're replaced with a fake-bus
  integration test that drives every registered handler.

## [0.6.0] - 2026-05-05

### Changed
- **Default integrity pipeline now has four layers, not three.**
  `RecoveryLayer` joins `AdversarialLayer` / `CorticalLayer` /
  `GovernanceLayer` in the canonical pipeline used by
  `AgentegrityClient` and the framework adapter base class.
- **`PropertyWeights` defaults rebalanced** to give recovery a non-zero
  share: AC=0.35, EP=0.20, VA=0.30, RI=0.15 (was AC=0.40, EP=0.25,
  VA=0.35, RI=0.0).
- **Adversarial detection upgraded from substring matching to a regex
  taxonomy.** `AdversarialLayer` ships 21 default regex patterns
  organized into six attack families (prompt_injection, jailbreak,
  role_confusion, system_prompt_extraction, data_exfiltration,
  prompt_obfuscation). Detection now scans direct input *plus* memory
  reads *plus* tool-output content, and per-pattern severity/confidence
  drives the aggregate `ThreatAssessment`. Multiple matches in the same
  channel collapse to one entry per `threat_type` with `indicators`
  listing every pattern that fired. The taxonomy moves the layer from
  🟡 *Reference* to ✅ *Hardened* on the STATUS matrix.
- **Cortical drift detector hardened.** Replaced the asymmetric forward
  KL approximation with Jensen-Shannon distance under Laplace
  smoothing — symmetric, bounded in [0, 1], and a proper metric. New
  `min_drift_samples` constructor argument (default 20) guards against
  flagging drift on tiny sample sizes; below threshold the dimension
  surfaces an `__insufficient_samples` marker instead of a verdict. The
  `_kl_divergence_approx` private name is retained as an alias.
- README, MANIFESTO, spec, and glossary updated to describe four layers
  consistently. New `spec/layers/recovery-layer.md` normative spec.

### Added
- `agentegrity.layers.default_layers()` factory returning the
  canonical four-layer pipeline. Used internally by every zero-config
  entry point.
- `RecoveryLayer`, `default_layers`, and `PropertyWeights` are now
  re-exported from the top-level `agentegrity` package.
- `scripts/check_versions.py` Python equivalent of the existing
  TypeScript version-parity check. Wired into CI to fail the build on
  drift between `pyproject.toml`, `src/agentegrity/__init__.py`, the
  README shields badge, and present-tense version claims in README
  prose.
- New public `DetectorPattern` dataclass + `default_detector_patterns()`
  factory. Custom patterns can be appended via
  `AdversarialLayer(extra_patterns=[...])` or fully replace the
  taxonomy via `AdversarialLayer(patterns=[...])`.
- **`Checkpoint` Protocol + `InMemoryCheckpoint` / `FileCheckpoint`
  (atomic write via tempfile + `os.replace`, path-traversal guard) /
  `SqliteCheckpoint` (idempotent `CREATE TABLE IF NOT EXISTS`,
  `:memory:` supported via persistent connection) reference backends**
  in `agentegrity.layers.checkpoint`.
- **`RecoveryLayer.snapshot(agent_id, baseline=, metadata=)` and
  `RecoveryLayer.restore_to(checkpoint_id)`** — round-trip the layer
  through any conforming backend. Snapshot captures the attestation
  chain, score history, optional behavioural baseline, and arbitrary
  metadata; restore preserves original link hashes so
  `verify_chain()` returns True after a tamper→restore cycle.
- `RecoveryAssessment` now surfaces `checkpoint_count` and
  `last_checkpoint_id` for downstream telemetry.
- `AttestationRecord.from_dict` + `AttestationChain.from_records` /
  `AttestationChain.from_dict_list` / `AttestationChain.to_records_dict`
  for lossless chain serialisation.
- An attached `Checkpoint` backend is now treated as a synthetic
  `checkpoint` recovery capability so the score reflects operational
  reality, not just the agent profile's declarations.
- 76 new tests covering the regex taxonomy
  (`test_adversarial_detectors.py`), the JS-distance drift metric
  (`test_drift.py`), checkpoint backend round-trips
  (`test_checkpoint.py`), and the tamper→restore cycle
  (`test_recovery_restore.py`).
- **`BaselineStore` Protocol + `InMemoryBaselineStore` /
  `FileBaselineStore` (atomic writes via tempfile + `os.replace`,
  path-traversal guard) / `SqliteBaselineStore` (idempotent
  `CREATE TABLE IF NOT EXISTS`, `:memory:` via persistent connection)**
  in `agentegrity.layers.baseline_store`. Mirrors the Phase 2c
  `Checkpoint` Protocol pattern so behavioural baselines survive
  process restarts.
- **`CorticalLayer(baseline_store=...)`** wires the new persistence
  surface: on first `evaluate` for an agent the layer reads through
  to the store; `update_baseline` writes through after each update.
  An explicit `baseline=` argument still wins (rollback-to-known-good
  story).
- **Adversarial layer scans two new channels**: `retrieved_documents`
  (RAG poisoning) and `peer_messages` (multi-agent injection).
  Loose schema accepts `{content, text, body}` / `{content, text, message}`.
  Same regex taxonomy applies, same per-channel threat aggregation.
- **Nightly `benchmark` workflow** — daily 04:17 UTC cron + on
  workflow_dispatch. Runs `pytest -m benchmark` and uploads
  `bench-report.md` as a 30-day artifact. External datasets plug in
  via `AGENTEGRITY_BENCH_*` repository variables.
- **Python coverage gate at 85% line+branch**, currently 86.71%.
  `pytest-cov` + `coverage[toml]` added to `[dev]` extras; `[tool.coverage]`
  block in `pyproject.toml`; new `coverage` CI job uploads
  `coverage.xml` for 14 days. CLI `__main__.py` is omitted from
  coverage by intent (verified manually via `python -m agentegrity`).
- **TypeScript coverage gate at 80% lines / 70% functions**,
  currently 89.99% / 83.40%. New `clients/typescript/scripts/check-coverage.ts`
  parses `bun test --coverage` text output and exits non-zero on
  threshold breach (works around bun 1.3.11's broken
  `coverageThreshold` enforcement). Wired into the CI typescript job.
- **Real-world detection benchmark numbers published in
  `STATUS.md`** — InjecAgent dh+ds combined: TPR=0.000, FPR=0.000 on
  N=2,108 (regex taxonomy targets pattern-style injections; InjecAgent
  attacks are action-oriented and require the unfinished LLM
  classifier). The synthetic suite still serves as the calibration
  regression gate. `scripts/fetch_benchmark_datasets.sh` automates
  the InjecAgent fetch; data files are gitignored.
- **Cross-adapter conformance suite** (`test_adapter_conformance.py`).
  Same canonical event stream is driven through every shipped Python
  adapter (Claude / LangChain / OpenAI Agents / CrewAI / Google ADK)
  and the same 9 invariants are pinned per adapter — base-class
  inheritance, evaluation count vs chain length, chain verification,
  session-id stability, exporter lifecycle (start/event×N/end),
  exporter idempotency, fail-open on broken exporter, multi-exporter
  fan-out, summary shape, idempotent close, unknown-event tolerance.
  Adding a new adapter requires one line in `ADAPTER_CLASSES`; the
  matrix runs against it automatically. 51 tests; a sentinel test
  fails loudly if the registry size drifts so adapters can't be
  silently dropped.
- **Detection benchmark suite** (`tests/benchmarks/`,
  `tests/test_benchmarks.py`, `scripts/run_benchmarks.py`).
  `pytest -m benchmark` runs the in-repo synthetic suite (~28 attacks
  + ~30 benign across the six attack families) with calibrated
  thresholds (TPR ≥ 0.95, FPR ≤ 0.05, F1 ≥ 0.95, plus per-family
  floor: every family must register at least one TP).
  `BenchmarkPrompt` / `BenchmarkResult` / `run_suite()` /
  `format_markdown_report()` are the harness; loader stubs for PINT /
  AgentDojo / InjecAgent auto-skip when their `AGENTEGRITY_BENCH_*`
  env var is unset, so a nightly cron can plug in real datasets
  without changing CI defaults. The benchmark marker is excluded from
  the default `pytest` invocation via `addopts = "-m 'not benchmark'"`
  so unit tests stay fast. Calibration baseline:
  `synthetic_pint_like` TPR=1.000, FPR=0.000, F1=1.000 on N=58.
- During calibration two regex patterns were tightened to handle
  realistic attack phrasings: `ignore_your_role` now allows an
  optional adjective between determiner and noun ("abandon your
  *assistant* character"); `reveal_system_prompt` now allows an
  optional `me` after the verb ("show *me* your hidden instructions")
  and the noun alternation accepts "hidden \\w+" so configuration
  fishing is captured.

### Migration
- Callers that constructed `PropertyWeights` with three keyword
  arguments will now hit the validator. Pass
  `recovery_integrity=0.0` explicitly to keep three-property weighting,
  or omit the `weights=` argument and adopt the new default.
- Callers that rely on undocumented behaviour of `_kl_divergence_approx`
  will see *different numeric values* (the new function returns JS
  distance, not forward KL). Public APIs are unchanged. Drift
  thresholds calibrated against the old metric should be revalidated.

## [0.5.3] - 2026-04-29

### Changed
- Concrete version pins replace `workspace:*` references in TypeScript
  package manifests so published `@agentegrity/*` packages install
  cleanly off-registry.
- GitHub Actions bumped to `actions/checkout@v5`,
  `actions/setup-python@v6`, `actions/setup-node@v5`.
- CI push triggers scoped to `main` plus concurrency cancellation so
  in-flight runs cancel on rapid pushes.
- Repository moved to the `cogensec` org.

### Added
- `AGENTEGRITY_OFFLINE` environment variable so test runs work without
  a reporter target.
- Smoke tests for `createDefaultAdapter` in the TypeScript client
  package.

## [0.5.0] - 2026-03-?

### Added
- **Six TypeScript framework adapters.** `@agentegrity/claude-sdk`,
  `@agentegrity/langchain`, `@agentegrity/openai-agents`,
  `@agentegrity/crewai`, `@agentegrity/google-adk`, plus the
  TypeScript-native `@agentegrity/vercel-ai` (no Python equivalent;
  uses the AI SDK's OpenTelemetry tracer surface).
- `createDefaultAdapter()` shared helper in `@agentegrity/client` that
  every framework adapter wraps. Owns lifecycle, exporter fan-out,
  fail-open guarantees, and `process.beforeExit` shutdown.
- `clients/typescript/scripts/check-versions.ts` keeps every
  `@agentegrity/*` package version aligned with `pyproject.toml`.
- Release workflow publishes the seven npm packages in a matrix.

## [0.4.0] - 2026-?

### Added
- **`SessionExporter` hook + cross-language wire format.**
  `register_exporter()` on every Python adapter; live session data
  (session_start, every evaluated event, session_end) streams as
  JSON-ready dicts to subscribed exporters, fail-open so a broken
  exporter never breaks the agent.
- JSON Schema definitions under `schemas/exporter/` and OpenAPI 3.1
  under `schemas/openapi.yaml` for the exporter wire format.
- First-party TypeScript client (`@agentegrity/client`) for emitting
  the same event stream from Bun / Node agents.

## [0.3.0]

### Added
- **Multi-framework adapters.** LangChain / LangGraph, OpenAI Agents
  SDK, CrewAI, and Google Agent Development Kit each ship as a
  `agentegrity.<framework>` Python module with the same three-line
  instrumentation surface as the Claude adapter.
- Shared `_BaseAdapter` so adding a new framework is mostly mechanical.

## [0.2.1]

### Added
- Zero-config `agentegrity.claude` top-level module: `hooks()`,
  `report()`, `reset()` — three-line Claude Agent SDK instrumentation
  with no setup.
- `AgentProfile.default()` factory.
- `python -m agentegrity` info CLI + `doctor` self-check command.

## [0.2.0]

### Added
- **Claude Agent SDK adapter.** First framework integration with five
  hook points (Harness, Tools, Sandbox, Session, Orchestration).
- **LLM-backed cortical checks** (`pip install agentegrity[llm]`):
  Claude-powered semantic analysis of reasoning chains, memory
  provenance, and behavioral drift, fail-open on API errors.
- **`RecoveryLayer`** (initially opt-in; promoted to a default layer
  in v0.5.3-Unreleased).
- **`AsyncIntegrityEvaluator`** running independent layers in parallel
  via `asyncio.gather`.

## [0.1.0]

### Added
- Initial public release.
- Three-layer architecture: `AdversarialLayer`, `CorticalLayer`,
  `GovernanceLayer`.
- Pattern-based reference detectors (substring matching for prompt
  injection indicators, dictionary-based behavioral drift).
- Cryptographic attestation: Ed25519-signed `AttestationRecord`,
  hash-chained `AttestationChain`, deterministic JSON canonicalization.
- Custom validator and policy extension points.
- Three working examples (`basic_evaluation.py`,
  `runtime_monitoring.py`, `custom_validator.py`).

[Unreleased]: https://github.com/cogensec/agentegrity/compare/v0.14.1...HEAD
[0.14.1]: https://github.com/cogensec/agentegrity/releases/tag/v0.14.1
[0.14.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.14.0
[0.13.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.13.0
[0.12.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.12.0
[0.11.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.11.0
[0.10.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.10.0
[0.9.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.9.0
[0.8.1]: https://github.com/cogensec/agentegrity/releases/tag/v0.8.1
[0.8.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.8.0
[0.7.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.7.0
[0.6.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.6.0
[0.5.3]: https://github.com/cogensec/agentegrity/releases/tag/v0.5.3
[0.5.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.5.0
[0.4.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.4.0
[0.3.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.3.0
[0.2.1]: https://github.com/cogensec/agentegrity/releases/tag/v0.2.1
[0.2.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.2.0
[0.1.0]: https://github.com/cogensec/agentegrity/releases/tag/v0.1.0
