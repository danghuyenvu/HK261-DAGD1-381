"""Shared ingestion contract, format detection, hash-before-redact, and store import."""

from __future__ import annotations

import base64
import json
import hashlib
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from src.common.redaction import redact_payload
from src.proxy.normalizer import NormalizationError, normalize_request


class IngestError(ValueError):
    """Raised when an imported capture is malformed, oversized, or contains lab labels."""


@dataclass(frozen=True)
class ImportedExchange:
    """Common intermediate record produced by all capture format adapters."""

    method: str
    url: str
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: bytes | str | None = None
    response_status: int | None = None
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: bytes | str | None = None
    timestamp: str | None = None
    source_file: str | None = None
    ordinal: int | None = None


@dataclass(frozen=True)
class IngestReport:
    """Summary of an ingestion run including HAR coverage and rejected entries."""

    total_entries: int = 0
    imported_count: int = 0
    rejected_count: int = 0
    unattributed_count: int = 0
    operations_observed: tuple[str, ...] = ()
    actors_observed: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()
    operation_counts: dict[str, int] = field(default_factory=dict)
    actor_counts: dict[str, int] = field(default_factory=dict)


def detect_format(path: Path) -> str:
    """Detect a HAR capture; other formats are not supported."""
    from src.ingest.har import detect_format as _detect_format

    return _detect_format(path)


def ingest_file(
    path: Path,
    *,
    store: Any,
    inventory: Any,
    spec: Any = None,
    run_id: str,
    file_actor: str | None = None,
) -> IngestReport:
    """Parse, validate, hash-before-redact, attribute actor, and store imported events."""
    from src.ingest.har import MAX_FILE_BYTES, _read_file, parse_har

    if not run_id:
        raise ValueError("run_id is required when importing a capture")
    source = Path(path)
    try:
        raw = _read_file(source, MAX_FILE_BYTES)
        exchanges = parse_har(source, max_bytes=MAX_FILE_BYTES)
    except IngestError:
        raise
    except OSError as exc:
        raise IngestError(f"could not read HAR file: {exc.__class__.__name__}") from exc

    file_hash = hashlib.sha256(raw).hexdigest()
    file_path = str(source.resolve())
    event_rows: list[dict[str, Any]] = []
    response_rows: list[dict[str, Any]] = []
    errors: list[str] = []
    operation_counts: dict[str, int] = {}
    actor_counts: dict[str, int] = {}
    rejected_count = unattributed_count = 0

    for exchange in exchanges:
        try:
            parsed = urlsplit(exchange.url)
            if not parsed.hostname:
                raise NormalizationError("non_canonical")
            port = parsed.port
            host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
            if port is not None:
                host = f"{host}:{port}"
            normalized = normalize_request(
                method=exchange.method,
                scheme=parsed.scheme,
                host=host,
                path=parsed.path or "/",
                query=parsed.query,
                headers=exchange.request_headers,
                body=exchange.request_body,
                origin="import",
                run_id=run_id,
            )
        except (NormalizationError, ValueError):
            rejected_count += 1
            errors.append(f"entry {exchange.ordinal}: request rejected by normalizer")
            continue

        request_body = _body_value(exchange.request_body, normalized.headers_lower)
        response_headers = {str(key).lower(): str(value) for key, value in exchange.response_headers.items()}
        response_body = _body_value(exchange.response_body, response_headers)
        operation_id = _match_operation(
            normalized.gateway_request.method,
            normalized.gateway_request.path,
            getattr(spec, "operations", ()) if spec is not None else (),
        ) if spec is not None else None
        undocumented = bool(spec is not None and operation_id is None)

        resolved_actor = inventory.resolve_actor(headers=exchange.request_headers)
        has_authorization = any(str(name).lower() == "authorization" for name in exchange.request_headers)
        if resolved_actor not in {None, "unknown", "anonymous"}:
            actor = str(resolved_actor)
        elif has_authorization:
            # An unknown credential must not be relabelled by a file fallback.
            actor = "unknown"
        elif file_actor:
            actor = file_actor
        else:
            actor = "anonymous" if resolved_actor == "anonymous" else "unknown"
        if actor == "unknown":
            unattributed_count += 1
        actor_counts[actor] = actor_counts.get(actor, 0) + 1
        if operation_id is not None:
            operation_counts[operation_id] = operation_counts.get(operation_id, 0) + 1

        raw_request_body = _raw_bytes(exchange.request_body)
        raw_response_body = _raw_bytes(exchange.response_body)
        event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"ingest:{run_id}:{file_hash}:{exchange.ordinal}"))
        query = _redact_query(normalized.query)
        request_headers = redact_payload(normalized.headers_lower)
        event = {
            "event_id": event_id,
            "run_id": run_id,
            "ts": exchange.timestamp,
            "origin": "import",
            "actor": actor,
            "operation_id": operation_id,
            "method": normalized.gateway_request.method,
            "host": normalized.gateway_request.host,
            "path": normalized.gateway_request.path,
            "query": query,
            "gateway_verdict": "imported",
            "status": None,
            "valid_request": None,
            "request_redacted": {"headers": request_headers, "body": redact_payload(request_body)},
            "response_redacted": None,
            "raw_body_hash": normalized.raw_body_hash,
            "request_fingerprint": normalized.request_fingerprint,
            "response_hash": hashlib.sha256(raw_response_body).hexdigest() if exchange.response_status is not None else None,
            "case_id": None,
            "undocumented": undocumented,
            "source_file": file_path,
            "metadata": {
                "content_length": len(raw_request_body),
                "content_type": normalized.headers_lower.get("content-type"),
            },
        }
        event_rows.append(event)
        if exchange.response_status is not None:
            response_rows.append({
                "event_id": event_id,
                "ts": exchange.timestamp,
                "status": exchange.response_status,
                "response_redacted": redact_payload(response_body),
                "response_hash": hashlib.sha256(raw_response_body).hexdigest(),
                "metadata": {
                    "headers": redact_payload(response_headers),
                    "content_type": response_headers.get("content-type"),
                },
            })

        _bind_login_token(inventory, exchange, request_body, response_body)

    imported_count = 0
    responses_inserted = 0
    batch_size = 500
    for start in range(0, len(event_rows), batch_size):
        imported_count += store.append_events(event_rows[start:start + batch_size])
    for start in range(0, len(response_rows), batch_size):
        responses_inserted += store.append_responses(response_rows[start:start + batch_size])

    return IngestReport(
        total_entries=len(exchanges),
        imported_count=imported_count,
        rejected_count=rejected_count,
        unattributed_count=unattributed_count,
        operations_observed=tuple(sorted(operation_counts)),
        actors_observed=tuple(sorted(actor_counts)),
        errors=tuple(errors),
        operation_counts=dict(sorted(operation_counts.items())),
        actor_counts=dict(sorted(actor_counts.items())),
    )


def _raw_bytes(body: bytes | str | None) -> bytes:
    if body is None:
        return b""
    return body if isinstance(body, bytes) else body.encode("utf-8")


def _body_value(body: bytes | str | None, headers: dict[str, str]) -> Any:
    if body is None:
        return None
    raw = _raw_bytes(body)
    try:
        value: Any = raw.decode("utf-8")
    except UnicodeDecodeError:
        return {"encoding": "base64", "data": base64.b64encode(raw).decode("ascii")}
    content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if content_type == "application/json" or content_type.endswith("+json"):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            pass
    return value


def _redact_query(query: str) -> str:
    sensitive = ("authorization", "password", "passwd", "secret", "token", "api_key", "client_secret")
    return urlencode([
        (key, "[REDACTED]" if any(word in key.lower().replace("-", "_") for word in sensitive) else value)
        for key, value in parse_qsl(query, keep_blank_values=True)
    ], doseq=True)


def _segments(path: str) -> list[str]:
    return path.strip("/").split("/") if path.strip("/") else []


def _match_operation(method: str, path: str, operations: Any) -> str | None:
    matches: list[tuple[int, int, str]] = []
    actual = _segments(path)
    for order, operation in enumerate(operations or ()):
        op_method = getattr(operation, "method", None)
        template = getattr(operation, "route_template", None)
        op_id = getattr(operation, "operation_id", None)
        if isinstance(operation, dict):
            op_method = operation.get("method", op_method)
            template = operation.get("route_template", template)
            op_id = operation.get("operation_id", op_id)
        if not all(isinstance(item, str) for item in (op_method, template, op_id)):
            continue
        if op_method.upper() != method.upper():
            continue
        expected = _segments(template)
        if len(expected) != len(actual):
            continue
        literal_count = 0
        for left, right in zip(expected, actual):
            if left.startswith("{") and left.endswith("}"):
                if not right:
                    break
            elif left == right:
                literal_count += 1
            else:
                break
        else:
            matches.append((literal_count, -order, op_id))
    return max(matches)[2] if matches else None


def _bind_login_token(inventory: Any, exchange: ImportedExchange, request_body: Any, response_body: Any) -> None:
    status = exchange.response_status
    if status is None or not 200 <= status < 300 or not isinstance(response_body, dict):
        return
    tokens = [response_body.get(key) for key in ("token", "access_token")]
    tokens = [token for token in tokens if isinstance(token, str) and token]
    if not tokens:
        return
    actors = getattr(inventory, "actors", {})
    identifiers = {
        str(identifier): label
        for label, actor in actors.items()
        for identifier in getattr(actor, "identifiers", ())
    }
    candidates: list[Any] = []
    if isinstance(request_body, dict):
        candidates.append(request_body.get("username"))
    candidates.extend((response_body.get("user_id"), response_body.get("username")))
    actor_label = next((identifiers.get(str(value)) for value in candidates if value is not None and str(value) in identifiers), None)
    if actor_label is not None:
        for token in tokens:
            inventory.bind_token(token, actor_label)
