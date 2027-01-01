"""
LangChain / LangGraph adapter for agentegrity.

Covers **both** LangChain agents and LangGraph compiled graphs. LangGraph
propagates events through LangChain's callback surface
(``langchain_core.callbacks.BaseCallbackHandler``), so a single callback
handler catches tool + chain + llm events from either framework.

Event mapping:
    on_chain_start (top-level)   -> user_prompt_submit
    on_tool_start / on_tool_end  -> pre_tool_use / post_tool_use
    on_tool_error                -> post_tool_use_failure
    on_chain_start (sub-chain)   -> subagent_start  (graph nodes)
    on_chain_end (top-level)     -> stop
    on_llm_end                   -> token usage (usage_metadata, per run_id)

Enforcement has two surfaces:

* ``middleware()`` for ``create_agent`` and ``tool_wrappers()`` for a LangGraph
  ``ToolNode`` wrap every tool call. A denied call returns a ``ToolMessage``
  with ``status="error"`` and the denial code instead of running, so the model
  sees the denial and the run continues (``on_deny="raise"`` ends it with
  :class:`IntegrityViolationError` instead). They need ``langchain>=1.0`` and
  ``langgraph-prebuilt>=1.0.2``.
* The callback handler (``instrument_chain``, ``instrument_graph``) is the only
  surface for plain runnables. Callbacks cannot return a result in place of the
  tool, so ``on_tool_start`` raises :class:`IntegrityViolationError` and the run
  ends. A call the same adapter's middleware or tool wrappers are running is
  left to them (matched by tool call id), so it is evaluated and recorded once.

The middleware gates the call it receives, so put it last in ``middleware=[...]``:
a middleware after it could change the call after it was evaluated. The wrappers
record tool results but not prompts or the end of the run; use the same adapter's
``instrument_graph()`` on the agent for those.

Usage (LangChain):
    from agentegrity.langchain import instrument_chain, report
    chain = instrument_chain(my_chain)
    chain.invoke({"input": "..."})
    print(report())

Usage (LangGraph):
    from agentegrity.langchain import instrument_graph, report
    graph = instrument_graph(my_compiled_graph)
    graph.invoke(state)
    print(report())
"""

from __future__ import annotations

import logging
from typing import Any
from uuid import UUID

from agentegrity.adapters.base import _BaseAdapter
from agentegrity.core.usage import TokenUsage

logger = logging.getLogger("agentegrity.adapters.langchain")
SOURCE = "provider_response"


class LangChainAdapter(_BaseAdapter):
    """Instruments a LangChain chain or LangGraph graph with agentegrity."""

    _name = "langchain"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # Model named at chat-model start, for responses that do not name it.
        self._start_models: dict[UUID, str] = {}
        # Tool call ids a wrapper is executing right now, and the callback runs
        # that belong to them. The wrapper gates and records those calls, so the
        # callback handler skips them; every other call it still gates.
        self._wrapped_calls: set[str] = set()
        self._wrapped_runs: set[UUID] = set()

    def middleware(self) -> Any:
        """Return a ``create_agent`` middleware that gates every tool call.

        A denied call returns an error ``ToolMessage`` carrying the denial code,
        and the agent continues; with ``on_deny="raise"`` it raises instead.
        """
        try:
            from langchain.agents.middleware import AgentMiddleware
        except ImportError:
            raise ImportError(
                "middleware() needs langchain 1.0 or later (create_agent). "
                "Install it with: pip install 'langchain>=1.0'"
            ) from None
        wrappers = self.tool_wrappers()

        class AgentegrityMiddleware(AgentMiddleware):  # type: ignore[misc, unused-ignore]
            """Gates each tool call through the adapter before it runs."""

            def wrap_tool_call(self, request: Any, handler: Any) -> Any:
                return wrappers["wrap_tool_call"](request, handler)

            async def awrap_tool_call(self, request: Any, handler: Any) -> Any:
                return await wrappers["awrap_tool_call"](request, handler)

        return AgentegrityMiddleware()

    def tool_wrappers(self) -> dict[str, Any]:
        """Return ``wrap_tool_call`` and ``awrap_tool_call`` for a LangGraph ``ToolNode``.

        Use as ``ToolNode(tools, **adapter.tool_wrappers())``. A denied call
        returns an error ``ToolMessage`` carrying the denial code instead of
        running; with ``on_deny="raise"`` it raises instead.
        """
        try:
            from langchain_core.messages import ToolMessage
        except ImportError:
            raise ImportError(
                "langchain-core is required for the LangChain adapter. "
                "Install it with: pip install agentegrity[langchain]"
            ) from None
        adapter = self

        def _denied(request: Any, reason: str) -> Any:
            call = request.tool_call
            return ToolMessage(content=adapter._continue_or_raise(reason),
                               tool_call_id=call.get("id") or "", name=call.get("name"),
                               status="error")

        def _start(request: Any) -> str | None:
            call_id = request.tool_call.get("id")
            if not isinstance(call_id, str) or not call_id:
                return None
            adapter._wrapped_calls.add(call_id)
            return call_id

        def _position(request: Any) -> dict[str, Any]:
            """The call id, and the LangGraph checkpoint saved just before this tool step."""
            position: dict[str, Any] = {"tool_call_id": request.tool_call.get("id")}
            config = getattr(getattr(request, "runtime", None), "config", None) or {}
            configurable = config.get("configurable") or {}
            # Inside a step LangGraph clears checkpoint_id and keeps the ids in
            # checkpoint_map, by namespace. The step's own namespace is the last segment.
            namespace = str(configurable.get("checkpoint_ns") or "").rpartition("|")[0]
            position["checkpoint_id"] = (
                configurable.get("checkpoint_map") or {}).get(namespace)
            position["checkpoint_ns"] = namespace
            return {key: value for key, value in position.items() if value}

        def _finish(request: Any, call_id: str | None, result: Any, error: Any) -> None:
            """Record the tool's result, which the gate on the next call reads."""
            adapter._wrapped_calls.discard(call_id or "")
            name = request.tool_call.get("name", "")
            if error is not None:
                adapter._dispatch("post_tool_use_failure",
                                  {"tool_name": name, "error": str(error), **_position(request)})
            elif isinstance(result, ToolMessage):
                adapter._dispatch("post_tool_use",
                                  {"tool_name": name, "tool_response": str(result.content),
                                   **_position(request)})

        def wrap_tool_call(request: Any, execute: Any) -> Any:
            call = request.tool_call
            reason = adapter._tool_call_denial(call.get("name", ""), call.get("args"))
            if reason is not None:
                return _denied(request, reason)
            call_id = _start(request)
            try:
                result = execute(request)
            except Exception as exc:
                _finish(request, call_id, None, exc)
                raise
            _finish(request, call_id, result, None)
            return result

        async def awrap_tool_call(request: Any, execute: Any) -> Any:
            call = request.tool_call
            reason = await adapter._atool_call_denial(call.get("name", ""), call.get("args"))
            if reason is not None:
                return _denied(request, reason)
            call_id = _start(request)
            try:
                result = await execute(request)
            except Exception as exc:
                _finish(request, call_id, None, exc)
                raise
            _finish(request, call_id, result, None)
            return result

        return {"wrap_tool_call": wrap_tool_call, "awrap_tool_call": awrap_tool_call}

    def _record_llm_result(self, response: Any, run_id: UUID) -> None:
        """Count each generation's ``usage_metadata``, keyed by run so a repeat counts once."""
        start_model = self._start_models.pop(run_id, None)
        recorded = False
        for i, generations in enumerate(getattr(response, "generations", None) or []):
            for j, generation in enumerate(generations):
                message = getattr(generation, "message", None)
                usage = getattr(message, "usage_metadata", None)
                if not isinstance(usage, dict):
                    continue
                metadata = getattr(message, "response_metadata", None) or {}
                model = metadata.get("model_name") or metadata.get("model") or start_model
                self.record_usage(f"langchain:{run_id}:{i}:{j}", model, _metadata_usage(usage),
                                  source=SOURCE)
                recorded = True
        llm_output = getattr(response, "llm_output", None) or {}
        legacy = llm_output.get("token_usage")
        if not recorded and isinstance(legacy, dict):
            model = llm_output.get("model_name") or start_model
            self.record_usage(f"langchain:{run_id}", model, TokenUsage(
                input_tokens=_int(legacy.get("prompt_tokens")),
                output_tokens=_int(legacy.get("completion_tokens")),
            ), source=SOURCE)

    def create_callback_handler(self) -> Any:
        """Return a ``BaseCallbackHandler`` subclass instance bound to this adapter.

        Import ``BaseCallbackHandler`` at call time so the adapter module
        can be imported without ``langchain-core`` installed.
        """
        try:
            from langchain_core.callbacks import (
                BaseCallbackHandler,
            )
        except ImportError:
            raise ImportError(
                "langchain-core is required for the LangChain adapter. "
                "Install it with: pip install agentegrity[langchain]"
            ) from None

        adapter = self

        class _AgentegrityCallbackHandler(BaseCallbackHandler):  # type: ignore[misc, unused-ignore]
            """LangChain callback handler forwarding to the adapter."""

            # LangChain logs and swallows callback errors unless this is set.
            # Only on_tool_start raises on purpose; the other callbacks
            # catch their own failures.
            raise_error = True

            def on_chain_start(
                self,
                serialized: dict[str, Any] | None,
                inputs: dict[str, Any],
                *,
                run_id: UUID,
                parent_run_id: UUID | None = None,
                **kwargs: Any,
            ) -> None:
                if parent_run_id is None:
                    prompt = ""
                    if isinstance(inputs, dict):
                        prompt = str(
                            inputs.get("input")
                            or inputs.get("question")
                            or inputs.get("messages")
                            or inputs
                        )
                    adapter._dispatch("user_prompt_submit", {"prompt": prompt})
                else:
                    name = (serialized or {}).get("name", "chain") if serialized else "chain"
                    adapter._dispatch(
                        "subagent_start",
                        {"agent_id": str(run_id), "name": name},
                    )

            def on_chain_end(
                self,
                outputs: dict[str, Any],
                *,
                run_id: UUID,
                parent_run_id: UUID | None = None,
                **kwargs: Any,
            ) -> None:
                if parent_run_id is None:
                    adapter._dispatch("stop", {"outputs": outputs})

            def on_chat_model_start(
                self,
                serialized: dict[str, Any] | None,
                messages: Any,
                *,
                run_id: UUID,
                metadata: dict[str, Any] | None = None,
                **kwargs: Any,
            ) -> None:
                model = (metadata or {}).get("ls_model_name")
                if isinstance(model, str) and model:
                    adapter._start_models[run_id] = model

            def on_llm_end(
                self,
                response: Any,
                *,
                run_id: UUID,
                parent_run_id: UUID | None = None,
                **kwargs: Any,
            ) -> None:
                try:
                    adapter._record_llm_result(response, run_id)
                except Exception as exc:
                    logger.warning("usage capture failed: %s", exc)

            def on_tool_start(
                self,
                serialized: dict[str, Any] | None,
                input_str: str,
                *,
                run_id: UUID,
                parent_run_id: UUID | None = None,
                **kwargs: Any,
            ) -> None:
                if kwargs.get("tool_call_id") in adapter._wrapped_calls:
                    # The wrapper already gated this call and records its result.
                    adapter._wrapped_runs.add(run_id)
                    return
                tool_name = (serialized or {}).get("name", "tool") if serialized else "tool"
                inputs = kwargs.get("inputs")
                tool_input = dict(inputs) if isinstance(inputs, dict) else {"input": input_str}
                adapter._enforce_tool_call(tool_name, tool_input)

            def on_tool_end(
                self,
                output: Any,
                *,
                run_id: UUID,
                parent_run_id: UUID | None = None,
                **kwargs: Any,
            ) -> None:
                if run_id in adapter._wrapped_runs:
                    adapter._wrapped_runs.discard(run_id)
                    return
                adapter._dispatch(
                    "post_tool_use",
                    {"tool_name": kwargs.get("name", ""), "tool_response": str(output),
                     "tool_call_id": getattr(output, "tool_call_id", None)},
                )

            def on_tool_error(
                self,
                error: BaseException,
                *,
                run_id: UUID,
                parent_run_id: UUID | None = None,
                **kwargs: Any,
            ) -> None:
                if run_id in adapter._wrapped_runs:
                    adapter._wrapped_runs.discard(run_id)
                    return
                adapter._dispatch(
                    "post_tool_use_failure",
                    {"tool_name": kwargs.get("name", ""), "error": str(error)},
                )

        return _AgentegrityCallbackHandler()

    def instrument_chain(self, chain: Any) -> Any:
        """Attach the agentegrity callback handler to a LangChain runnable.

        Uses ``Runnable.with_config(callbacks=[handler])`` which is the
        standard LangChain Expression Language (LCEL) instrumentation
        point. Returns the wrapped runnable — the original is unchanged.
        """
        handler = self.create_callback_handler()
        if hasattr(chain, "with_config"):
            return chain.with_config({"callbacks": [handler]})
        # Legacy chains: set .callbacks attribute directly
        existing = list(getattr(chain, "callbacks", None) or [])
        existing.append(handler)
        try:
            chain.callbacks = existing
        except Exception:
            pass
        return chain

    def instrument_graph(self, graph: Any) -> Any:
        """Attach the agentegrity callback handler to a LangGraph compiled graph.

        LangGraph graphs use the same ``Runnable.with_config`` interface,
        so the callback handler wiring is identical to
        ``instrument_chain``.

        v0.8: also introspects the compiled graph via ``graph.get_graph()``
        to declare an :class:`AgentTopology` so the layers see the
        multi-agent structure. Heuristic for kind: if a node named
        ``"supervisor"`` exists, kind = HIERARCHICAL_DAG with supervisor +
        workers; otherwise kind = PEER_TO_PEER with all nodes as peers
        (covers the swarm pattern). If graph introspection fails (graph
        is uncompiled, lacks ``get_graph``, or raises), falls back to
        single-agent — no topology declaration.
        """
        result = self.instrument_chain(graph)
        try:
            self._maybe_declare_graph_topology(graph)
        except Exception as exc:
            logger.warning(
                "langchain instrument_graph could not introspect topology: %s",
                exc,
            )
        return result

    def _maybe_declare_graph_topology(self, graph: Any) -> None:
        """Introspect a LangGraph compiled graph and declare topology.

        LangGraph compiled graphs expose ``get_graph()`` returning a
        ``Graph`` with ``nodes`` (dict). We walk node keys, skip the
        builtin ``__start__`` / ``__end__`` sentinels, and produce
        either a HIERARCHICAL_DAG (supervisor + workers) or
        PEER_TO_PEER (swarm) topology.
        """
        get_graph = getattr(graph, "get_graph", None)
        if not callable(get_graph):
            return
        graph_obj = get_graph()
        nodes = getattr(graph_obj, "nodes", None)
        if not nodes:
            return

        node_keys = [
            k for k in nodes
            if k not in ("__start__", "__end__") and not k.startswith("__")
        ]
        if not node_keys:
            return

        from agentegrity.core.topology import (
            AgentMember,
            AgentRole,
            AgentTopology,
            TopologyKind,
        )

        supervisor_key = None
        for k in node_keys:
            if k.lower() in ("supervisor", "supervisor_agent", "orchestrator"):
                supervisor_key = k
                break

        if supervisor_key is not None:
            kind = TopologyKind.HIERARCHICAL_DAG
            members = [AgentMember(
                agent_id=supervisor_key,
                name=supervisor_key,
                role=AgentRole.SUPERVISOR,
                capabilities=("tool_use",),
            )]
            for k in node_keys:
                if k == supervisor_key:
                    continue
                members.append(AgentMember(
                    agent_id=k,
                    name=k,
                    role=AgentRole.WORKER,
                    parent_id=supervisor_key,
                    capabilities=("tool_use",),
                ))
            my_role = AgentRole.SUPERVISOR
        else:
            kind = TopologyKind.PEER_TO_PEER
            members = [AgentMember(
                agent_id=k,
                name=k,
                role=AgentRole.PEER,
                capabilities=("tool_use",),
            ) for k in node_keys]
            my_role = AgentRole.PEER

        topology = AgentTopology(
            kind=kind,
            members=tuple(members),
            comm_channels=frozenset({"peer_messages"}),
        )
        self.set_topology(topology, my_role=my_role)


def _metadata_usage(usage: dict[str, Any]) -> TokenUsage:
    """Normalize ``usage_metadata``, whose input count already includes the cache.

    Provider packages add keys beyond the base schema: Anthropic splits cache
    writes into ``ephemeral_5m_input_tokens`` / ``ephemeral_1h_input_tokens``
    (leaving ``cache_creation`` at 0), and OpenAI prefixes keys by service
    tier (``priority_cache_read``, ``flex_reasoning``).
    """
    inputs = usage.get("input_token_details")
    outputs = usage.get("output_token_details")
    cache_read = cache_write = reasoning = None
    if isinstance(inputs, dict):
        cache_read = sum(_int(v) for k, v in inputs.items() if k.endswith("cache_read"))
        creation = sum(_int(v) for k, v in inputs.items() if k.endswith("cache_creation"))
        split = sum(_int(v) for k, v in inputs.items() if k.startswith("ephemeral_"))
        cache_write = max(creation, split)
    if isinstance(outputs, dict):
        reasoning = sum(_int(v) for k, v in outputs.items() if k.endswith("reasoning"))
    return TokenUsage(
        input_tokens=_int(usage.get("input_tokens")),
        output_tokens=_int(usage.get("output_tokens")),
        cache_read_tokens=cache_read,
        cache_write_tokens=cache_write,
        reasoning_tokens=reasoning,
    )


def _int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0
