from __future__ import annotations

import json

from src.spec.analyzer.artifacts import dump_artifact
from src.spec.analyzer.classify import classify_operations, to_artifact as operations_artifact
from src.spec.analyzer.deps import build_dependency_graph, to_artifact as deps_artifact
from src.spec.analyzer.fields import classify_fields
from src.spec.loader import NormalizedOperation, NormalizedSpec, load_spec


ROOT = "lab-apps/custom_1/docs"


def test_lab_operation_counts_and_auth_classification():
    for path in (f"{ROOT}/tenantdesk/openapi_tenantdesk.json", f"{ROOT}/shopflow/openapi_shopflow.json"):
        spec = load_spec(path)
        rows = classify_operations(spec)
        assert len(rows) == len(spec.operations)
        auth = [row for row in rows if row.op_class == "auth"]
        assert auth
        assert all(row.op_class in {"auth", "business"} for row in rows)
        assert dump_artifact(operations_artifact(rows)) == dump_artifact(operations_artifact(classify_operations(spec)))


def test_operation_observation_and_unmatched_count():
    spec = load_spec(f"{ROOT}/tenantdesk/openapi_tenantdesk.json")
    op = spec.operations[0]
    events = [
        {"origin": "import", "operation_id": op.operation_id},
        {"origin": "import", "method": "GET", "path": "/no/such/route"},
    ]
    records = classify_operations(spec, events)
    assert next(row for row in records if row.operation_id == op.operation_id).observed_in_har
    assert operations_artifact(records, spec=spec, events=events)["unmatched_event_count"] == 1


def test_har_edge_is_actor_scoped_and_redactions_are_ignored():
    spec = load_spec(f"{ROOT}/tenantdesk/openapi_tenantdesk.json")
    producer, consumer = spec.operations[:2]
    events = [
        {"origin": "import", "actor": "a", "operation_id": producer.operation_id, "response_redacted": {"ticket": {"id": "ticket-1234"}}},
        {"origin": "import", "actor": "b", "operation_id": consumer.operation_id, "path": "/tickets/ticket-1234", "request_redacted": {}},
        {"origin": "import", "actor": "a", "operation_id": consumer.operation_id, "path": "/tickets/ticket-1234", "request_redacted": {}},
    ]
    edges = build_dependency_graph(spec, events)
    har = [edge for edge in edges if edge.tier == "har"]
    # Only the same-actor pair can contribute an observation.
    assert all(edge.observation_count >= 1 for edge in har)
    redacted = [{"origin": "import", "actor": "a", "operation_id": producer.operation_id, "response_redacted": {"id": "<redacted>"}},
                {"origin": "import", "actor": "a", "operation_id": consumer.operation_id, "path": "/tickets/<redacted>"}]
    assert not any(edge.tier == "har" for edge in build_dependency_graph(spec, redacted))
    assert dump_artifact(deps_artifact(edges)) == dump_artifact(deps_artifact(build_dependency_graph(spec, events)))


def test_field_records_are_deterministic_and_find_ownership_signals():
    spec = load_spec(f"{ROOT}/tenantdesk/openapi_tenantdesk.json")
    first = classify_fields(spec)
    assert dump_artifact(first) == dump_artifact(classify_fields(spec))
    assert any(row["classification"] in {"ownership_bearing", "server_controlled"} and row["field_name"].rsplit(".", 1)[-1] in {"role", "tenant_id", "owner_id"} for row in first["fields"])


def test_response_only_fields_are_not_marked_user_writable():
    spec = load_spec(f"{ROOT}/shopflow/openapi_shopflow.json")
    result = classify_fields(spec)
    response_only = {row["field_name"] for row in result["fields"] if row["classification"] == "server_controlled" and "response_only" in row["signals"]}
    assert response_only
    assert not any(row["classification"] == "user_writable" and row["field_name"] in response_only for row in result["fields"])


def test_undeclared_har_response_field_is_signaled():
    spec = load_spec(f"{ROOT}/tenantdesk/openapi_tenantdesk.json")
    result = classify_fields(spec, [{"origin": "import", "actor": "a", "response_redacted": json.dumps({"experimental_flag": True})}])
    assert any(row["field_name"] == "experimental_flag" and "har_undeclared" in row["signals"] for row in result["fields"])


def test_openapi_link_and_recursive_schema_are_finite():
    producer = NormalizedOperation(
        "create_ticket", "POST", "/tickets", responses={"201": {"links": {
            "getTicket": {"operationId": "get_ticket", "parameters": {"ticket_id": "$response.body#/id"}}
        }}}, response_schemas={"201": {"application/json": {"type": "object", "properties": {"id": {"type": "string"}}}}}
    )
    consumer = NormalizedOperation(
        "get_ticket", "GET", "/tickets/{ticket_id}",
        parameters=({"name": "ticket_id", "in": "path", "schema": {"type": "string"}},),
        response_schemas={"200": {"application/json": {"type": "object", "properties": {"child": {"$ref": "#/components/schemas/Node"}}}}},
    )
    spec = NormalizedSpec("synthetic", "3.0.0", {}, (), None, {"Node": {"type": "object", "properties": {"child": {"$ref": "#/components/schemas/Node"}}}}, {}, (producer, consumer))
    edges = build_dependency_graph(spec)
    assert any(edge.basis == "openapi_link" and edge.producer_field == "id" for edge in edges)
    assert len(classify_fields(spec)["fields"]) < 20
    har_events = [
        {"origin": "import", "actor": "same", "operation_id": "create_ticket", "response_redacted": {"id": "ticket-1234"}},
        {"origin": "import", "actor": "same", "operation_id": "get_ticket", "path": "/tickets/ticket-1234"},
    ]
    combined = build_dependency_graph(spec, har_events)
    observed = next(edge for edge in combined if edge.producer_op == "create_ticket" and edge.consumer_op == "get_ticket" and edge.consumer_param == "ticket_id")
    assert observed.tier == "har" and observed.metadata["spec_basis"] == "openapi_link"
