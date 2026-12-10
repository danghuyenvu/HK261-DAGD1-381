from __future__ import annotations

import base64
import hashlib
import json
from types import SimpleNamespace

from src.ingest import ingest_file
from src.proxy.har_export import export_har
from src.spec.loader import NormalizedOperation
from conftest import entry, write_har


def _jwt(subject):
    payload = base64.urlsafe_b64encode(json.dumps({"sub": subject}).encode()).decode().rstrip("=")
    return f"eyJhbGciOiJub25lIn0.{payload}.signature"


def _operations(*items):
    return SimpleNamespace(operations=tuple(
        NormalizedOperation(operation_id=op_id, method=method, route_template=path)
        for op_id, method, path in items
    ))


def _json_event(events, path):
    return next(event for event in events if event["path"] == path)


def test_ingest_hashes_unredacted_bytes_then_redacts_request_and_response(ingest_store, inventory, tmp_path):
    request_text = '{"username":"alice@example.test","password":"pw-secret","access_token":"body-token"}'
    response_text = '{"access_token":"response-token","profile":{"ok":true}}'
    item = entry(
        url="https://api.example.test/login",
        method="POST",
        headers=[{"name": "Content-Type", "value": "application/json"},
                 {"name": "Authorization", "value": "Bearer request-token"}],
        body=request_text,
        response=json.loads(response_text),
    )
    item["response"]["content"]["text"] = response_text
    path = write_har(tmp_path / "secrets.har", item)

    report = ingest_file(path, store=ingest_store, inventory=inventory, run_id="ingest-run")
    event = next(ingest_store.get_events(run_id="ingest-run"))

    assert report.imported_count == 1
    assert event["raw_body_hash"] == hashlib.sha256(request_text.encode()).hexdigest()
    assert event["response_hash"] == hashlib.sha256(response_text.encode()).hexdigest()
    assert event["request_redacted"]["body"]["password"] == "[REDACTED]"
    assert event["request_redacted"]["body"]["access_token"] == "[REDACTED]"
    assert event["request_redacted"]["headers"]["authorization"] == "[REDACTED]"
    assert event["response_redacted"]["access_token"] == "[REDACTED]"
    for secret in ("pw-secret", "body-token", "response-token", "request-token"):
        assert secret not in json.dumps(event)


def test_ingest_is_idempotent_per_file_and_run_scoped(ingest_store, inventory, tmp_path):
    path = write_har(tmp_path / "same.json", entry())
    second_path = write_har(tmp_path / "different.json", entry(url="https://api.example.test/other"))
    first = ingest_file(path, store=ingest_store, inventory=inventory, run_id="ingest-run")
    second = ingest_file(path, store=ingest_store, inventory=inventory, run_id="ingest-run")
    another_run = ingest_file(path, store=ingest_store, inventory=inventory, run_id="other-run")
    another_file = ingest_file(second_path, store=ingest_store, inventory=inventory, run_id="other-run")

    assert first.imported_count == 1
    assert second.imported_count == 0
    assert another_run.imported_count == 1
    assert another_file.imported_count == 1
    a = next(ingest_store.get_events(run_id="ingest-run"))
    other_events = list(ingest_store.get_events(run_id="other-run"))
    assert a["event_id"] != other_events[0]["event_id"]
    assert other_events[0]["event_id"] != other_events[1]["event_id"]


def test_ingest_never_stores_ground_truth_extensions(ingest_store, inventory, tmp_path):
    item = entry()
    item.update({
        "_caseId": "case-private",
        "_workflowId": "workflow-private",
        "_sequenceId": "sequence-private",
        "_stepIndex": 11,
        "_operationId": "operation-private",
    })
    path = write_har(tmp_path / "extensions.json", item)
    ingest_file(path, store=ingest_store, inventory=inventory, run_id="ingest-run")
    event = next(ingest_store.get_events(run_id="ingest-run"))

    assert event["case_id"] is None
    assert event["workflow_id"] is None
    assert event["sequence_id"] is None
    assert event["step_idx"] is None
    assert event["operation_id"] is None
    stored_text = json.dumps(event, sort_keys=True)
    for label in ("case-private", "workflow-private", "sequence-private", "operation-private"):
        assert label not in stored_text


def test_ingest_attributes_jwt_anonymous_unknown_and_file_actor(ingest_store, inventory, tmp_path):
    path = write_har(
        tmp_path / "actors.json",
        entry(url="https://api.example.test/a", headers=[{"name": "Authorization", "value": f"Bearer {_jwt('u-100')}"}]),
        entry(url="https://api.example.test/b"),
        entry(url="https://api.example.test/c", headers=[{"name": "Authorization", "value": "Bearer bad-token"}]),
    )
    report = ingest_file(path, store=ingest_store, inventory=inventory, run_id="ingest-run")
    events = list(ingest_store.get_events(run_id="ingest-run"))

    assert [event["actor"] for event in events] == ["alice", "anonymous", "unknown"]
    assert report.unattributed_count == 1
    assert report.actor_counts == {"alice": 1, "anonymous": 1, "unknown": 1}

    fallback_path = write_har(tmp_path / "single-actor.json", entry(url="https://api.example.test/fallback"))
    fallback = ingest_file(
        fallback_path, store=ingest_store, inventory=inventory,
        run_id="other-run", file_actor="bob",
    )
    fallback_event = next(ingest_store.get_events(run_id="other-run"))
    assert fallback_event["actor"] == "bob"
    assert fallback.unattributed_count == 0


def test_ingest_binds_login_response_token_for_only_later_exchanges(ingest_store, inventory, tmp_path):
    path = write_har(
        tmp_path / "login-flow.har",
        entry(
            url="https://api.example.test/login",
            method="POST",
            headers=[{"name": "Content-Type", "value": "application/json"}],
            body={"username": "alice@example.test", "password": "never-store"},
            response={"token": "opaque-login-token", "user_id": "u-100"},
        ),
        entry(
            url="https://api.example.test/tickets/1001",
            headers=[{"name": "Authorization", "value": "Bearer opaque-login-token"}],
        ),
    )

    report = ingest_file(path, store=ingest_store, inventory=inventory, run_id="ingest-run")
    events = list(ingest_store.get_events(run_id="ingest-run"))
    assert [event["actor"] for event in events] == ["anonymous", "alice"]
    assert "opaque-login-token" not in json.dumps(events)
    assert "opaque-login-token" not in repr(inventory)
    assert report.unattributed_count == 0


def test_ingest_matches_operations_and_reports_normalization_rejections(ingest_store, inventory, tmp_path):
    path = write_har(
        tmp_path / "routes.json",
        entry(url="https://api.example.test/tickets/1001"),
        entry(url="https://api.example.test/private/unknown"),
        entry(url="https://api.example.test/a/../b"),
        entry(url="https://api.example.test/%2e%2e/b"),
    )
    spec = _operations(
        ("get_ticket", "GET", "/tickets/{ticket_id}"),
        ("list_tickets", "GET", "/tickets/all"),
    )
    report = ingest_file(path, store=ingest_store, inventory=inventory, spec=spec, run_id="ingest-run")
    events = list(ingest_store.get_events(run_id="ingest-run"))

    assert [event["operation_id"] for event in events] == ["get_ticket", None]
    assert [event["undocumented"] for event in events] == [0, 1]
    assert report.total_entries == 4
    assert report.imported_count == 2
    assert report.rejected_count == 2
    assert report.operations_observed == ("get_ticket",)
    assert report.operation_counts == {"get_ticket": 1}
    assert report.errors == (
        "entry 2: request rejected by normalizer",
        "entry 3: request rejected by normalizer",
    )


def test_ingest_report_exact_counts_and_sorted_observations(ingest_store, inventory, tmp_path):
    path = write_har(
        tmp_path / "report.json",
        entry(url="https://api.example.test/tickets/1", headers=[{"name": "Authorization", "value": f"Bearer {_jwt('u-100')}"}]),
        entry(url="https://api.example.test/tickets/2", headers=[{"name": "Authorization", "value": f"Bearer {_jwt('u-200')}"}]),
        entry(url="https://api.example.test/unknown", headers=[{"name": "Authorization", "value": "Bearer invalid"}]),
    )
    spec = _operations(("get_ticket", "GET", "/tickets/{id}"))
    report = ingest_file(path, store=ingest_store, inventory=inventory, spec=spec, run_id="ingest-run")

    assert report.total_entries == 3
    assert report.imported_count == 3
    assert report.rejected_count == 0
    assert report.unattributed_count == 1
    assert report.operations_observed == ("get_ticket",)
    assert report.actors_observed == ("alice", "bob", "unknown")
    assert report.operation_counts == {"get_ticket": 2}
    assert report.actor_counts == {"alice": 1, "bob": 1, "unknown": 1}
    assert report.errors == ()


def test_ingest_har_export_round_trip_preserves_paths_methods_and_body_hashes(ingest_store, inventory, tmp_path):
    body_a = b'{"title":"one"}'
    body_b = b'{"title":"two"}'
    ingest_store.append_event(
        event_id="source-a", run_id="ingest-run", method="POST", host="api.example.test",
        path="/tickets", gateway_verdict="forwarded",
        request_redacted={"headers": {"content-type": "application/json"}, "body": json.loads(body_a)},
        raw_body_hash=hashlib.sha256(body_a).hexdigest(), metadata={"content_length": len(body_a), "content_type": "application/json"},
    )
    ingest_store.append_event(
        event_id="source-b", run_id="ingest-run", method="PATCH", host="api.example.test",
        path="/tickets/1001", gateway_verdict="forwarded",
        request_redacted={"headers": {"content-type": "application/json"}, "body": json.loads(body_b)},
        raw_body_hash=hashlib.sha256(body_b).hexdigest(), metadata={"content_length": len(body_b), "content_type": "application/json"},
    )
    har_path = export_har(ingest_store, run_id="ingest-run", path=tmp_path / "roundtrip.har")

    report = ingest_file(har_path, store=ingest_store, inventory=inventory, run_id="roundtrip-run")
    source = list(ingest_store.get_events(run_id="ingest-run"))
    copied = list(ingest_store.get_events(run_id="roundtrip-run"))
    assert report.total_entries == report.imported_count == 2
    assert [(event["method"], event["path"], event["raw_body_hash"]) for event in copied] == [
        (event["method"], event["path"], event["raw_body_hash"]) for event in source
    ]
