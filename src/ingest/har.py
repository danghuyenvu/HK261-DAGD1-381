"""HAR 1.2 adapter producing ImportedExchange records."""

from __future__ import annotations

import json
import base64
import binascii
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit, urlunsplit

from src.ingest.base import ImportedExchange, IngestError

MAX_FILE_BYTES = 50_000_000
MAX_ENTRIES = 100_000
MAX_BODY_BYTES = 2_000_000
MAX_HEADER_BYTES = 131_072
MAX_URL_CHARS = 16_384


def _read_file(path: Path, max_bytes: int) -> bytes:
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    try:
        if path.stat().st_size > max_bytes:
            raise IngestError(f"HAR exceeds the {max_bytes}-byte file limit")
        data = path.read_bytes()
    except OSError as exc:
        raise IngestError(f"could not read HAR file: {exc.__class__.__name__}") from exc
    if len(data) > max_bytes:
        raise IngestError(f"HAR exceeds the {max_bytes}-byte file limit")
    return data


def _sniff(data: bytes) -> str:
    marker = data.lstrip(b"\xef\xbb\xbf\x00\t\r\n ")[:1]
    if marker in {b"{", b"[", b"<"}:
        return "har"
    raise IngestError("unknown capture format; expected HAR JSON or XML")


def detect_format(path: str | Path) -> str:
    """Sniff content rather than the suffix; return ``har`` for JSON or XML."""
    source = Path(path)
    return _sniff(_read_file(source, MAX_FILE_BYTES))


def parse_har(
    path: Path,
    *,
    max_bytes: int = 50 * 1024 * 1024,
) -> list[ImportedExchange]:
    """Parse a HAR JSON file defensively into ImportedExchange records."""
    source = Path(path)
    data = _read_file(source, max_bytes)
    return _parse_har_bytes(data, source)


def _parse_har_bytes(data: bytes, source: Path) -> list[ImportedExchange]:
    source_format = _sniff(data)
    if source_format == "har" and data.lstrip(b"\xef\xbb\xbf\x00\t\r\n ").startswith(b"<"):
        from src.proxy.har_xml import HarXmlError, parse_xml_har

        try:
            document = parse_xml_har(source, max_bytes=MAX_FILE_BYTES, max_entries=MAX_ENTRIES)
        except (HarXmlError, OSError) as exc:
            raise IngestError(f"invalid XML HAR: {exc.__class__.__name__}") from exc
    else:
        try:
            document = json.loads(data.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IngestError(f"invalid JSON HAR: {exc.__class__.__name__}") from exc
    if not isinstance(document, dict) or not isinstance(document.get("log"), dict):
        raise IngestError("HAR must contain a top-level log object")
    entries = document["log"].get("entries")
    if not isinstance(entries, list):
        raise IngestError("HAR log must contain an entries array")
    if len(entries) > MAX_ENTRIES:
        raise IngestError(f"HAR exceeds the {MAX_ENTRIES}-entry limit")

    exchanges: list[ImportedExchange] = []
    for ordinal, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise IngestError(f"HAR entry {ordinal} must be an object")
        request = entry.get("request")
        if not isinstance(request, dict):
            raise IngestError(f"HAR entry {ordinal} has no request object")
        response = entry.get("response")
        if response is not None and not isinstance(response, dict):
            raise IngestError(f"HAR entry {ordinal} response must be an object")
        method = request.get("method")
        url = request.get("url")
        if not isinstance(method, str) or not method.strip():
            raise IngestError(f"HAR entry {ordinal} has no request method")
        if not isinstance(url, str) or len(url) > MAX_URL_CHARS:
            raise IngestError(f"HAR entry {ordinal} has an invalid or oversized URL")
        try:
            parsed_url = urlsplit(url)
            _ = parsed_url.port
        except ValueError as exc:
            raise IngestError(f"HAR entry {ordinal} has an invalid URL") from exc
        if parsed_url.scheme.lower() not in {"http", "https"} or not parsed_url.hostname:
            raise IngestError(f"HAR entry {ordinal} URL must be absolute HTTP or HTTPS")
        if parsed_url.fragment or parsed_url.username is not None or parsed_url.password is not None:
            raise IngestError(f"HAR entry {ordinal} URL contains unsupported components")
        if not parsed_url.query and request.get("queryString") is not None:
            query_pairs = request["queryString"]
            if not isinstance(query_pairs, list) or any(
                not isinstance(pair, dict) or not isinstance(pair.get("name"), str)
                for pair in query_pairs
            ):
                raise IngestError(f"HAR entry {ordinal} has invalid query parameters")
            query = urlencode([(pair["name"], str(pair.get("value", ""))) for pair in query_pairs])
            url = urlunsplit((parsed_url.scheme, parsed_url.netloc, parsed_url.path, query, ""))

        request_headers = _header_map(request.get("headers"), ordinal, "request")
        response_headers = _header_map(response.get("headers") if response else None, ordinal, "response")
        response_content = response.get("content") if response else None
        request_content = request.get("postData")
        if isinstance(request_content, dict) and request_content.get("mimeType") and "content-type" not in request_headers:
            request_headers["content-type"] = str(request_content["mimeType"])
        if isinstance(response_content, dict) and response_content.get("mimeType") and "content-type" not in response_headers:
            response_headers["content-type"] = str(response_content["mimeType"])
        request_cookies = _cookie_header(request.get("cookies"), ordinal, "request")
        response_cookies = _cookie_header(response.get("cookies") if response else None, ordinal, "response")
        if request_cookies and "cookie" not in request_headers:
            request_headers["cookie"] = request_cookies
        if response_cookies and "set-cookie" not in response_headers:
            response_headers["set-cookie"] = response_cookies
        request_body = _body(request_content, ordinal, "request")
        response_body = _body(response_content, ordinal, "response", allow_absent=True)
        response_status = None
        if response is not None:
            try:
                response_status = int(response.get("status")) if response.get("status") is not None else None
            except (TypeError, ValueError) as exc:
                raise IngestError(f"HAR entry {ordinal} has an invalid response status") from exc
        timestamp = entry.get("startedDateTime")
        exchanges.append(ImportedExchange(
            method=method,
            url=url,
            request_headers=request_headers,
            request_body=request_body,
            response_status=response_status,
            response_headers=response_headers,
            response_body=response_body,
            timestamp=timestamp if isinstance(timestamp, str) else None,
            source_file=str(source.resolve()),
            ordinal=ordinal,
        ))
    return exchanges


def _header_map(value: Any, ordinal: int, section: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, list):
        raise IngestError(f"HAR entry {ordinal} {section} headers must be an array")
    result: dict[str, str] = {}
    total_size = 0
    for header in value:
        if not isinstance(header, dict) or not isinstance(header.get("name"), str):
            raise IngestError(f"HAR entry {ordinal} has an invalid {section} header")
        name = header["name"].strip()
        value_text = str(header.get("value", ""))
        lower_name = name.lower()
        total_size += len(name.encode("utf-8")) + len(value_text.encode("utf-8"))
        if total_size > MAX_HEADER_BYTES:
            raise IngestError(f"HAR entry {ordinal} headers exceed the per-entry limit")
        if lower_name.startswith(("x-lab-", "x-runtrace-")):
            raise IngestError(f"HAR entry {ordinal} contains a reserved {section} header")
        if not name or any(ord(char) < 0x21 or ord(char) == 0x7f for char in name):
            raise IngestError(f"HAR entry {ordinal} has an invalid {section} header name")
        if lower_name in result:
            result[lower_name] += ", " + value_text
        else:
            result[lower_name] = value_text
    return result


def _cookie_header(value: Any, ordinal: int, section: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, list):
        raise IngestError(f"HAR entry {ordinal} {section} cookies must be an array")
    output: list[str] = []
    for cookie in value:
        if not isinstance(cookie, dict) or not isinstance(cookie.get("name"), str):
            raise IngestError(f"HAR entry {ordinal} has an invalid {section} cookie")
        output.append(f"{cookie['name']}={cookie.get('value', '')}")
    return "; ".join(output)


def _body(value: Any, ordinal: int, section: str, *, allow_absent: bool = False) -> bytes | None:
    if value is None and allow_absent:
        return None
    if value is None:
        return None
    if not isinstance(value, dict):
        raise IngestError(f"HAR entry {ordinal} {section} body must be an object")
    text = value.get("text", "")
    if not isinstance(text, (str, int, float)):
        raise IngestError(f"HAR entry {ordinal} {section} body text must be a scalar")
    text = str(text)
    if str(value.get("encoding", "")).lower() == "base64":
        try:
            raw = base64.b64decode(text, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise IngestError(f"HAR entry {ordinal} {section} body has invalid base64") from exc
    else:
        raw = text.encode("utf-8")
    if not text and value.get("params"):
        params = value["params"]
        if not isinstance(params, list) or any(not isinstance(item, dict) or not isinstance(item.get("name"), str) for item in params):
            raise IngestError(f"HAR entry {ordinal} has invalid {section} form parameters")
        raw = urlencode([(item["name"], str(item.get("value", ""))) for item in params]).encode("utf-8")
    if len(raw) > MAX_BODY_BYTES:
        raise IngestError(f"HAR entry {ordinal} body exceeds the {MAX_BODY_BYTES}-byte limit")
    return raw
