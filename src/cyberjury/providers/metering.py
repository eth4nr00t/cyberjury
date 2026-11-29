"""Model call context and token accounting across a review run."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from threading import Lock
from time import perf_counter

from cyberjury.canonical import canonical_sha256
from cyberjury.providers.base import CompletionResult, Provider, ProviderAccessError, ProviderCallError, ResponseSchema
from cyberjury.record import error_message

MODEL_CALLS_SCHEMA = "cyberjury.model-calls/v1"

type ParseUpdate = Callable[[str], None]
type ExchangeUpdate = Callable[[dict[str, object]], None]


@dataclass(kw_only=True)
class _ModelCallContext:
    role: str
    trigger: str
    unit_id: str
    candidate_id: str
    record_parse: ParseUpdate | None = None
    record_exchange: ExchangeUpdate | None = None


_CURRENT_CALL: ContextVar[_ModelCallContext | None] = ContextVar("model_call_context", default=None)
_CURRENT_UNIT: ContextVar[str] = ContextVar("model_call_unit", default="")


@contextmanager
def model_call_scope(*, unit_id: str) -> Iterator[None]:
    """Bind one review unit or issue link item around its model calls."""
    token = _CURRENT_UNIT.set(unit_id)
    try:
        yield
    finally:
        _CURRENT_UNIT.reset(token)


@contextmanager
def model_call_context(
    *,
    role: str,
    trigger: str,
    candidate_id: str = "",
) -> Iterator[None]:
    """Publish one role context until provider response validation completes."""
    context = _ModelCallContext(
        role=role,
        trigger=trigger,
        unit_id=_CURRENT_UNIT.get(),
        candidate_id=candidate_id,
    )
    token = _CURRENT_CALL.set(context)
    try:
        yield
    finally:
        _CURRENT_CALL.reset(token)


def record_model_parse(failure_reason: str = "") -> None:
    """Complete the current metered record with its validation result."""
    context = _CURRENT_CALL.get()
    if context is not None and context.record_parse is not None:
        context.record_parse(failure_reason)


def record_model_exchange(exchange: dict[str, object]) -> None:
    """Attach what the engine did with the current call's reply to its metered record."""
    context = _CURRENT_CALL.get()
    if context is not None and context.record_exchange is not None:
        context.record_exchange(exchange)


@dataclass(kw_only=True)
class UsageMeter:
    """Per-call model records for one run, with token totals derived from them."""

    calls: list[dict[str, object]] = field(default_factory=list)
    _lock: Lock = field(default_factory=Lock, repr=False)
    _unit_calls: dict[str, list[int]] = field(default_factory=dict, repr=False)

    def call_snapshot(self, start: int = 0) -> list[dict[str, object]]:
        """Return per-request records in completion order, from the given record index on."""
        with self._lock:
            return [dict(record) for record in self.calls[start:]]

    def call_count(self) -> int:
        """Return how many calls the meter has recorded."""
        with self._lock:
            return len(self.calls)

    def unit_call_snapshot(self, unit_id: str) -> list[dict[str, object]]:
        """Return the records of one review or link item's calls in completion order."""
        with self._lock:
            return [dict(self.calls[index]) for index in self._unit_calls.get(unit_id, ())]

    def document(self) -> dict[str, object]:
        """Return the hashed model-calls artifact of every recorded call and the usage totals derived from them."""
        records = self.call_snapshot()
        calls = [{"sequence": index, **record} for index, record in enumerate(records, 1)]
        semantic: dict[str, object] = {"calls": calls, "usage": usage_from_calls(records)}
        return {"schema": MODEL_CALLS_SCHEMA, **semantic, "content_sha256": canonical_sha256(semantic)}

    def record_call(self, record: dict[str, object]) -> tuple[ParseUpdate, ExchangeUpdate]:
        """Append one call record and return its validation and exchange updaters."""
        with self._lock:
            index = len(self.calls)
            self.calls.append(record)
            self._unit_calls.setdefault(str(record.get("unit_id", "")), []).append(index)

        def update(failure_reason: str) -> None:
            with self._lock:
                self.calls[index].update(
                    status="failed" if failure_reason else "ok",
                    failure_reason=error_message(failure_reason) if failure_reason else "",
                )

        def exchange(value: dict[str, object]) -> None:
            with self._lock:
                exchange_record = dict(value)
                if isinstance(reason := exchange_record.get("stop_reason"), str) and reason:
                    exchange_record["stop_reason"] = error_message(reason)
                self.calls[index]["exchange"] = exchange_record

        return update, exchange


class MeteringProvider(Provider):
    """A provider wrapper that records each call's usage into the shared meter."""

    def __init__(self, inner: Provider, meter: UsageMeter) -> None:
        """Wrap one provider and share its usage totals with the run meter."""
        self._inner = inner
        self._meter = meter

    def complete(
        self,
        *,
        system: str,
        prompt: str,
        model: str,
        max_tokens: int,
        response_schema: ResponseSchema,
        cache_prefix: str = "",
        cache_segments: tuple[str, ...] = (),
    ) -> CompletionResult:
        """Delegate one completion and record its call, including a failed one, in the shared meter."""
        started = perf_counter()
        context = _CURRENT_CALL.get()
        record: dict[str, object] = {
            "role": context.role if context is not None else "",
            "trigger": context.trigger if context is not None else "provider_request",
            "unit_id": context.unit_id if context is not None else "",
            "candidate_id": context.candidate_id if context is not None else "",
            "attempts": 1,
            "model": model,
            "prompt_chars": len(system) + len(prompt),
        }
        try:
            result = self._inner.complete(
                system=system,
                prompt=prompt,
                model=model,
                max_tokens=max_tokens,
                response_schema=response_schema,
                cache_prefix=cache_prefix,
                cache_segments=cache_segments,
            )
        except Exception as exc:
            record.update(
                attempts=exc.attempts if isinstance(exc, (ProviderAccessError, ProviderCallError)) else 1,
                status="failed",
                failure_reason=error_message(f"{type(exc).__name__}: {exc}"),
            )
            self._record(record, started, context)
            raise
        record.update(
            attempts=result.attempts,
            input_tokens=result.usage.input_tokens,
            cache_read_tokens=result.usage.cache_read_tokens,
            cache_write_tokens=result.usage.cache_write_tokens,
            output_tokens=result.usage.output_tokens,
            status="unvalidated",
            failure_reason="",
        )
        self._record(record, started, context)
        return result

    def _record(self, record: dict[str, object], started: float, context: _ModelCallContext | None) -> None:
        record["duration_seconds"] = round(perf_counter() - started, 3)
        parse_update, exchange_update = self._meter.record_call(record)
        if context is not None:
            context.record_parse = parse_update
            context.record_exchange = exchange_update


def usage_from_calls(calls: list[dict[str, object]]) -> dict[str, int]:
    """Return the token totals of the completed calls among the given call records."""
    metered = [call for call in calls if "input_tokens" in call]
    usage = {
        "model_requests": len(metered),
        "uncached_input_tokens": sum(call["input_tokens"] for call in metered),
        "cache_read_tokens": sum(call["cache_read_tokens"] for call in metered),
        "cache_write_tokens": sum(call["cache_write_tokens"] for call in metered),
        "output_tokens": sum(call["output_tokens"] for call in metered),
    }
    usage["total_input_tokens"] = (
        usage["uncached_input_tokens"] + usage["cache_read_tokens"] + usage["cache_write_tokens"]
    )
    return usage


def validate_model_calls_document(value: object) -> dict[str, object]:
    """Validate one model call artifact read from disk and return it unchanged."""
    if not isinstance(value, dict) or set(value) != {"schema", "calls", "usage", "content_sha256"}:
        raise ValueError("model calls artifact has an invalid shape")
    if value["schema"] != MODEL_CALLS_SCHEMA:
        raise ValueError("model calls artifact schema is unsupported")
    calls = value["calls"]
    if not isinstance(calls, list) or not all(
        isinstance(call, dict) and {"role", "trigger", "status"} <= set(call) for call in calls
    ):
        raise ValueError("model calls artifact calls are invalid")
    if [call.get("sequence") for call in calls] != list(range(1, len(calls) + 1)):
        raise ValueError("model calls artifact sequence is invalid")
    semantic = {"calls": calls, "usage": value["usage"]}
    if value["content_sha256"] != canonical_sha256(semantic):
        raise ValueError("model calls artifact hash does not match its content")
    if value["usage"] != usage_from_calls(calls):
        raise ValueError("model calls artifact usage does not equal its call records")
    return value
