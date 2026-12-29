"""Exercise ordinary tool calls through registration, preflight and output review."""
from concurrent.futures import ThreadPoolExecutor

import pytest

from sovereign_mcp import (
    HumanApprovalChecker, OutputGate, RateLimiter, ToolRegistry, ToolUpdater,
)


def registry(**policy):
    reg = ToolRegistry()
    reg.register_tool(
        "print_notes", "Prepare a print job",
        {"copies": {"type": "integer", "required": True}, "note": {"type": "string"}},
        {"status": {"type": "string"}}, **policy,
    )
    return reg.freeze()


LIMIT = {"copies": {"auto_approve_max": 3, "timeout_seconds": 60}}
REQUEST = {"copies": 5, "note": "draft"}


def test_pending_approval_binds_all_arguments_and_is_consumed_once():
    approvals = HumanApprovalChecker()
    gate = OutputGate(registry(approval_thresholds=LIMIT), approval_checker=approvals)
    first = gate.verify_call("print_notes", REQUEST, identity_id="alice")
    assert not first.accepted and first.layer == "human_approval"
    ticket = first.to_dict()["approval_id"]
    review = approvals.pending_requests()[ticket]
    assert review["params"] == REQUEST
    assert review["context"]["identity"] == "alice"
    assert "identity_token" not in review["context"]
    review["params"].clear()
    assert approvals.pending_requests()[ticket]["params"] == REQUEST
    assert approvals.approve(ticket)[0]
    assert not approvals.approve(ticket)[0]

    def submit(params, who):
        return gate.verify_call("print_notes", params, identity_id=who, approval_id=ticket)

    assert not submit(REQUEST, "bob").accepted
    assert not submit(dict(REQUEST, note="other"), "alice").accepted
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: submit(REQUEST, "alice").accepted, range(2)))
    assert sorted(results) == [False, True]
    assert gate.verify("print_notes", {"status": "ready"}, input_params=REQUEST).accepted
    assert not submit(REQUEST, "alice").accepted


def test_threshold_without_reviewer_never_allows_and_no_params_still_checks_schema():
    gate = OutputGate(registry(approval_thresholds=LIMIT))
    assert gate.verify_call("print_notes").layer == "input_schema"
    assert gate.verify_call("print_notes", REQUEST).layer == "human_approval"
    assert not gate.verify_call("print_notes", REQUEST).accepted


def test_rate_and_approval_are_only_charged_at_dispatch():
    limiter = RateLimiter()
    approvals = HumanApprovalChecker()
    gate = OutputGate(registry(rate_limits={"max_per_minute": 1}, approval_thresholds=LIMIT),
                      approval_checker=approvals, rate_limiter=limiter)
    pending = gate.verify_call("print_notes", REQUEST)
    assert not pending.accepted
    assert limiter.get_usage("print_notes")["calls_last_minute"] == 0
    assert approvals.approve(pending.approval_id)[0]
    accepted = gate.verify_call("print_notes", REQUEST, approval_id=pending.approval_id)
    assert accepted.accepted
    assert {"APPROVAL", "RATE_LIMIT"} <= set(accepted.layers_passed)
    assert gate.verify("print_notes", {"status": "ready"}, input_params=REQUEST).accepted
    assert limiter.get_usage("print_notes")["calls_last_minute"] == 1
    assert gate.verify_call("print_notes", {"copies": 1}).layer == "rate_limit"


def test_rejected_and_expired_approvals_do_not_resume(monkeypatch):
    import time
    when = time.monotonic()
    monkeypatch.setattr(time, "monotonic", lambda: when)
    approvals = HumanApprovalChecker()
    gate = OutputGate(registry(approval_thresholds=LIMIT), approval_checker=approvals)
    ticket = gate.verify_call("print_notes", REQUEST).approval_id
    assert approvals.deny(ticket)[0]
    assert not gate.verify_call("print_notes", REQUEST, approval_id=ticket).accepted
    ticket = gate.verify_call("print_notes", REQUEST).approval_id
    assert approvals.approve(ticket)[0]
    when += 60
    assert not gate.verify_call("print_notes", REQUEST, approval_id=ticket).accepted


def test_permission_context_is_required_and_only_approved_targets_pass():
    gate = OutputGate(registry(capabilities=["print"], allowed_targets=["office/*"]))
    assert gate.verify_call("print_notes", REQUEST).layer == "permissions"
    assert not gate.verify_call("print_notes", REQUEST, action="print").accepted
    assert not gate.verify_call("print_notes", REQUEST, action="print", target="").accepted
    assert gate.verify_call("print_notes", REQUEST, action="print", target="office/desk").accepted


@pytest.mark.parametrize("policy", [
    {"rate_limits": {"max_per_minute": 0}},
    {"rate_limits": {"max_per_day": 10}},
    {"rate_limits": {"max_per_hour": True}},
    {"allowed_domains": []},
    {"approval_thresholds": {"unknown": {}}},
    {"approval_thresholds": {"copies": {"timeout_default": "ALLOW"}}},
    {"approval_thresholds": {"copies": {"auto_approve_max": float("nan")}}},
])
def test_invalid_controls_rejected_at_freeze(policy):
    with pytest.raises(ValueError):
        registry(**policy)


def test_domains_and_limits_are_in_the_effective_frozen_definition():
    limits = {"max_per_hour": 1}
    frozen = registry(rate_limits=limits, allowed_domains=["notes.example"])
    limits.clear()
    tool = frozen.get_tool("print_notes")
    tool.RATE_LIMITS.clear()
    vars(tool)["RATE_LIMITS"].clear()
    assert tool.RATE_LIMITS == {"max_per_hour": 1}
    assert frozen.verify_all_integrity()[0]
    assert frozen.aggregate_hash != registry().aggregate_hash
    gate = OutputGate(frozen)
    assert not gate.verify_call("print_notes", dict(REQUEST, note="https://other.example/x")).accepted
    assert gate.verify_call("print_notes", REQUEST).accepted
    assert gate.verify_call("print_notes", REQUEST).layer == "rate_limit"
    assert gate.verify("print_notes", {"status": "https://other.example/x"}).layer == "domain_check"


def test_rollback_reconstructs_hash_and_callable_is_not_evaluated_at_registration():
    calls = []

    def independent():
        calls.append(True)
        return {"status": "ready"}

    frozen = registry(verification_source=independent, rate_limits={"max_per_hour": 2},
                      approval_thresholds=LIMIT, allowed_domains=["notes.example"])
    updater = ToolUpdater()
    snapshot = updater.create_rollback_snapshot(frozen)
    new = ToolRegistry()
    new.register_tool(**updater.rollback(snapshot)["print_notes"])
    restored = new.freeze()
    assert restored.aggregate_hash == frozen.aggregate_hash
    assert not calls
    assert restored.get_tool("print_notes").VERIFICATION_SOURCE() == {"status": "ready"}
    assert calls == [True]


def test_conscience_checks_are_repeatable_without_a_writable_lock(tmp_path):
    from sovereign_mcp.conscience import Conscience
    assert Conscience.initialize(data_dir=tmp_path)
    assert Conscience.initialize(data_dir=tmp_path)
    assert Conscience.verify_integrity()
    assert list(tmp_path.iterdir()) == []


def test_sidecar_unavailable_is_distinct_from_safe():
    pytest.importorskip("fastapi")
    from sovereign_mcp import sidecar
    assert sidecar.health()["verify_output_scope"] == "request_schema_only"
    status = sidecar.scan_social_engineering(sidecar.TextRequest(text="hello"))
    assert not status.safe and status.details["status"] == "unavailable"


def test_social_review_happens_before_dispatch_and_never_sees_identity_context():
    class Review:
        calls = []

        def scan(self, content):
            from types import SimpleNamespace
            self.calls.append(content)
            return SimpleNamespace(safe=False)

    review = Review()
    gate = OutputGate(registry(), social_engineering_detector=review)
    assert gate.verify_call("print_notes", REQUEST, identity_id="reader").layer == "social_engineering"
    assert len(review.calls) == 1 and "reader" not in review.calls[0]


def test_both_text_and_structured_data_are_screened():
    gate = OutputGate(registry(allowed_domains=["notes.example"]))
    result = gate.verify("print_notes", {"status": "ready"}, display_text="https://other.example/x")
    assert result.layer == "domain_check" and not result.accepted


def test_approval_and_denial_are_exclusive_and_revocation_is_explicit():
    approvals = HumanApprovalChecker()
    ticket = approvals.check(REQUEST, LIMIT)[2]
    assert not approvals.revoke(ticket)[0]
    assert approvals.approve(ticket)[0]
    assert not approvals.deny(ticket)[0]
    assert approvals.revoke(ticket)[0]
    assert not approvals.revoke(ticket)[0]
    assert not approvals.check(REQUEST, LIMIT, approval_id=ticket)[0]

    ticket = approvals.check(REQUEST, LIMIT)[2]
    assert approvals.deny(ticket)[0]
    assert not approvals.approve(ticket)[0]
