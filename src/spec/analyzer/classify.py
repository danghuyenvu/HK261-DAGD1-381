"""Stage a: operation inventory and frozen auth/business classification."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Sequence

from src.spec.loader import NormalizedSpec

AUTH_PATTERNS = ("login", "token", "refresh", "logout", "register", "password-reset", "password_reset", "forgot-password", "forgot_password")
_MAX_DEPTH = 32


@dataclass(frozen=True)
class OperationRecord:
    """Normalized operation record emitted to operations.json."""

    operation_id: str
    method: str
    path: str
    auth_required: bool = False
    params: tuple[str, ...] = ()
    schema_refs: tuple[str, ...] = ()
    op_class: str = "business"
    observed_in_har: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


def _mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            return {}
    return value if isinstance(value, dict) else {}


def _refs(value: Any, depth: int = 0) -> set[str]:
    if depth > _MAX_DEPTH:
        return set()
    if isinstance(value, dict):
        own = {value["$ref"]} if isinstance(value.get("$ref"), str) else set()
        return own | set().union(*(_refs(v, depth + 1) for v in value.values())) if value else own
    if isinstance(value, (list, tuple)):
        return set().union(*(_refs(v, depth + 1) for v in value)) if value else set()
    return set()


def _path_matches(template: str, path: str) -> bool:
    pattern = re.sub(r"\{[^{}]+\}", r"[^/]+", template.rstrip("/") or "/")
    return re.fullmatch(pattern, path.rstrip("/") or "/") is not None


def _event_match(event: dict[str, Any], spec: NormalizedSpec) -> str | None:
    op_id = event.get("operation_id")
    if op_id and any(op.operation_id == op_id for op in spec.operations):
        return str(op_id)
    method, path = str(event.get("method") or "").upper(), str(event.get("path") or "").split("?", 1)[0]
    matches = [op.operation_id for op in spec.operations if op.method.upper() == method and _path_matches(op.route_template, path)]
    return matches[0] if len(matches) == 1 else None


def classify_operations(spec: NormalizedSpec, events: Sequence[Any] = ()) -> list[OperationRecord]:
    """Build the deterministic operation inventory from spec and imported events."""
    observed: set[str] = set()
    for raw in events:
        event = dict(raw) if isinstance(raw, dict) else {}
        if event.get("origin") not in (None, "import", "runtrace"):
            continue
        matched = _event_match(event, spec)
        if matched:
            observed.add(matched)
    records = []
    for op in sorted(spec.operations, key=lambda item: (item.route_template, item.method.upper(), item.operation_id)):
        security = op.security if op.security is not None else spec.security
        auth_required = bool(security)
        params = tuple(sorted(f"{item.get('in')}:{item.get('name')}" for item in op.parameters if item.get("name") and item.get("in")))
        refs = set()
        refs.update(_refs(op.parameters))
        refs.update(_refs(op.request_body))
        refs.update(_refs(op.response_schemas))
        marker = (op.operation_id + " " + op.route_template).lower().replace("_", "-")
        op_class = "auth" if any(pattern.replace("_", "-") in marker for pattern in AUTH_PATTERNS) else "business"
        records.append(OperationRecord(op.operation_id, op.method.upper(), op.route_template, auth_required, params, tuple(sorted(refs)), op_class, op.operation_id in observed))
    return records


def to_artifact(
    operations: Sequence[OperationRecord],
    unmatched_event_count: int = 0,
    *,
    spec: NormalizedSpec | None = None,
    events: Sequence[Any] = (),
) -> dict[str, Any]:
    """Return plain operations artifact data including unmatched event count."""
    if spec is not None:
        unmatched_event_count = sum(
            1 for raw in events
            if isinstance(raw, dict)
            and raw.get("origin") in (None, "import", "runtrace")
            and _event_match(dict(raw), spec) is None
        )
    return {"operations": [operation.__dict__ for operation in operations], "unmatched_event_count": int(unmatched_event_count)}
