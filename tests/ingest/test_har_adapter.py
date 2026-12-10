from __future__ import annotations

import json

import pytest

from src.ingest import IngestError, detect_format, parse_har
from conftest import entry, write_har


def test_har_adapter_rejects_oversize_entry_limit_and_malformed_json(tmp_path, monkeypatch):
    path = tmp_path / "capture.anything"
    write_har(path, entry())
    with pytest.raises(IngestError, match="file limit"):
        parse_har(path, max_bytes=4)

    monkeypatch.setattr("src.ingest.har.MAX_ENTRIES", 1)
    write_har(path, entry(), entry(url="https://api.example.test/other"))
    with pytest.raises(IngestError, match="entry limit"):
        parse_har(path)

    path.write_text("{ broken", encoding="utf-8")
    assert detect_format(path) == "har"
    with pytest.raises(IngestError, match="invalid JSON"):
        parse_har(path)


def test_har_adapter_detects_content_not_extension_and_rejects_unknown(tmp_path):
    path = tmp_path / "capture.xml"
    write_har(path, entry())
    assert detect_format(path) == "har"
    path.write_text("plain text", encoding="utf-8")
    with pytest.raises(IngestError, match="unknown capture format"):
        detect_format(path)


def test_har_adapter_parses_xml_and_enforces_body_limit(tmp_path, monkeypatch):
    xml = """<log><version>1.2</version><entries><entry><request><method>POST</method>
    <url>https://api.example.test/items</url><postData><mimeType>text/plain</mimeType>
    <text>abcdef</text></postData></request><response><status>200</status></response>
    </entry></entries></log>"""
    path = tmp_path / "capture.json"
    path.write_text(xml, encoding="utf-8")
    assert detect_format(path) == "har"
    monkeypatch.setattr("src.ingest.har.MAX_BODY_BYTES", 5)
    with pytest.raises(IngestError, match="body exceeds"):
        parse_har(path)


@pytest.mark.parametrize("section", ["request", "response"])
@pytest.mark.parametrize("prefix", ["x-lab-", "x-runtrace-"])
def test_har_adapter_rejects_reserved_headers_in_whole_file(ingest_store, inventory, tmp_path, section, prefix):
    first = entry()
    bad = entry(url="https://api.example.test/other")
    bad[section]["headers"].append({"name": prefix + "case-id", "value": "case-secret"})
    path = write_har(tmp_path / "reserved.har", first, bad)

    with pytest.raises(IngestError, match="reserved"):
        from src.ingest import ingest_file
        ingest_file(path, store=ingest_store, inventory=inventory, run_id="ingest-run")

    assert list(ingest_store.get_events(run_id="ingest-run")) == []


def test_har_adapter_assigns_entry_ordinals_and_drops_untrusted_extensions(tmp_path):
    first = entry()
    first.update({
        "_caseId": "case-secret",
        "_workflowId": "workflow-secret",
        "_sequenceId": "sequence-secret",
        "_stepIndex": 91,
        "_operationId": "operation-secret",
    })
    path = write_har(tmp_path / "labels.json", first, entry(url="https://api.example.test/other"))
    exchanges = parse_har(path)
    assert [item.ordinal for item in exchanges] == [0, 1]
    assert not any(hasattr(item, key) for item in exchanges for key in (
        "case_id", "workflow_id", "sequence_id", "step_idx", "operation_id"
    ))
