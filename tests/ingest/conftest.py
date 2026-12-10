from __future__ import annotations

import json

import pytest

from src.inventory.loader import ActorConfig, Inventory
from src.store.store import Store


@pytest.fixture
def ingest_store(tmp_path):
    with Store(tmp_path / "ingest.db") as store:
        store.create_run(run_id="ingest-run", target="test")
        store.create_run(run_id="other-run", target="test")
        store.create_run(run_id="roundtrip-run", target="test")
        yield store


@pytest.fixture
def inventory():
    return Inventory(
        target_id="test",
        actors={
            "alice": ActorConfig(label="alice", identifiers=("u-100", "alice@example.test")),
            "bob": ActorConfig(label="bob", identifiers=("u-200", "bob@example.test")),
            "anonymous": ActorConfig(label="anonymous"),
        },
    )


def entry(
    *,
    url="https://api.example.test/tickets/1001",
    method="GET",
    headers=None,
    body=None,
    response=None,
    response_status=200,
    timestamp="2026-01-02T03:04:05Z",
):
    request = {"method": method, "url": url, "headers": headers or []}
    if body is not None:
        request["postData"] = {
            "mimeType": "application/json",
            "text": body if isinstance(body, str) else json.dumps(body, separators=(",", ":")),
        }
    result = {
        "startedDateTime": timestamp,
        "request": request,
        "response": {
            "status": response_status,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "content": {
                "mimeType": "application/json",
                "text": json.dumps(response if response is not None else {"ok": True}, separators=(",", ":")),
            },
        },
    }
    return result


def write_har(path, *entries):
    path.write_text(json.dumps({"log": {"version": "1.2", "entries": list(entries)}}), encoding="utf-8")
    return path
