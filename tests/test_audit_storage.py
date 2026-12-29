"""Audit persistence, correlation and failure reporting using temporary local logs."""
from concurrent.futures import ThreadPoolExecutor
import json

import pytest

from sovereign_mcp import AuditLog


def emit(log, identifier="local"):
    return log.log_verification("demo", True, "gate", 1.0, "returned", request_id=identifier)


@pytest.mark.parametrize("change", ["empty", "deleted", "missing head", "empty head", "wrong type"])
def test_empty_or_malformed_history_is_not_a_fresh_chain(tmp_path, change):
    path = tmp_path / "trail.jsonl"
    log = AuditLog(path)
    assert emit(log)
    anchor = tmp_path / "trail.jsonl.head"
    if change == "empty":
        path.write_text("")
    elif change == "deleted":
        path.unlink()
    elif change == "missing head":
        anchor.unlink()
    elif change == "empty head":
        anchor.write_text("{}")
    else:
        path.write_text("[]\n")
    assert not log.verify_chain()[0]
    reopened = AuditLog(path)
    assert not reopened.healthy
    assert not reopened.verify_chain()[0]
    assert not emit(reopened)
    assert not emit(log)


def test_failed_anchor_never_claims_an_append_succeeded(tmp_path, monkeypatch):
    path = tmp_path / "trail.jsonl"
    log = AuditLog(path)
    assert emit(log)

    def fail(*args):
        raise OSError("fixture")

    monkeypatch.setattr(log, "_write_head_anchor", fail)
    assert not emit(log)
    assert not log.healthy
    assert log.entry_count == 1
    assert not log.verify_chain()[0]
    assert not AuditLog(path).healthy
    assert log.log_incident("demo", "layer", "LOW", "fixture") is None


def test_two_writers_share_one_history_and_keep_request_ids(tmp_path):
    path = tmp_path / "trail.jsonl"
    logs = [AuditLog(path), AuditLog(path)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda n: emit(logs[n % 2], str(n)), range(12)))
    assert all(results)
    reopened = AuditLog(path)
    assert reopened.healthy and reopened.entry_count == 12
    assert reopened.verify_chain() == (True, None)
    records = [json.loads(line) for line in path.read_text().splitlines()]
    assert {row["request_id"] for row in records} == set(map(str, range(12)))


def test_same_writer_remembers_when_both_files_disappear(tmp_path):
    path = tmp_path / "trail.jsonl"
    log = AuditLog(path)
    assert emit(log)
    path.unlink()
    (tmp_path / "trail.jsonl.head").unlink()
    assert not log.verify_chain()[0]
    assert not emit(log)
