"""Contract tests with in-memory providers. No external model requests."""
from threading import Event
import sys
import time
from types import SimpleNamespace

import pytest

from sovereign_mcp import (
    ConsensusVerifier, MockModelProvider, OutputGate, SocialEngineeringDetector, ToolRegistry,
)
from sovereign_mcp.consensus import LocalMCPProvider, OpenRouterMCPProvider, _parse_document


SCHEMA = {"quantity": {"type": "integer", "required": True}}
VALUE = {"quantity": 2}


def verifier(*values, **options):
    models = [MockModelProvider(f"model-{i}", payload) for i, payload in enumerate(values)]
    return ConsensusVerifier(models[0], models[1], models[2:], **options)


@pytest.mark.parametrize("value", [
    {}, [], "invalid", {"quantity": True}, {"quantity": "unknown"}, {"quantity": None},
    {"quantity": 2, "extra": 1}, {"quantity": float("inf")}, {"other": 2},
])
def test_identical_invalid_answers_do_not_form_a_consensus(value):
    panel = verifier(value, value)
    assert not panel.verify("fixture", SCHEMA).match


@pytest.mark.parametrize("text", [
    '{"quantity":2,"quantity":2}', '{"quantity":NaN}', '{"quantity":1e9999}',
    'extra {"quantity":2}', '[2]', 'null', '{}',
])
def test_built_in_providers_require_a_single_unambiguous_document(text):
    with pytest.raises(ValueError):
        _parse_document(text)


def test_one_complete_document_or_an_outer_code_fence_is_accepted():
    assert _parse_document('{"quantity":2}') == VALUE
    fence = chr(96) * 3
    assert _parse_document(fence + 'json\n{"quantity":2}\n' + fence) == VALUE


def test_unanimity_applies_to_the_full_panel():
    panel = verifier(VALUE, VALUE, VALUE)
    decision = panel.verify("fixture", SCHEMA)
    assert decision.match and len(decision.outputs) == 3
    panel.models[2].set_response({"quantity": 3})
    assert not panel.verify("fixture", SCHEMA).match
    with pytest.raises(AttributeError):
        panel.models = panel.models[:1]


@pytest.mark.parametrize("source", [None, "", {}, [], "   "])
def test_unavailable_independent_source_is_not_replaced_with_primary_input(source):
    result = verifier(VALUE, VALUE).verify("fixture", SCHEMA, verification_source=lambda: source)
    assert not result.match
    assert result.used_independent_source


def test_independent_source_failure_does_not_disclose_diagnostics():
    def unavailable():
        raise OSError("private diagnostic")

    decision = verifier(VALUE, VALUE).verify("fixture", SCHEMA, unavailable)
    assert not decision.match and "private diagnostic" not in decision.reason


def test_one_provider_cannot_rewrite_another_providers_input_or_policy():
    panel = verifier(VALUE, VALUE)
    original = {"rows": [1]}
    schema = {"quantity": {"type": "integer"}}

    def change(content, policy):
        content["rows"].append(2)
        policy["quantity"]["type"] = "string"
        return {"quantity": "two"}

    panel.models[0].extract_structured = change
    assert not panel.verify(original, schema).match
    assert original == {"rows": [1]} and schema == {"quantity": {"type": "integer"}}


@pytest.mark.parametrize("source", [False, True])
def test_time_budget_covers_the_source_and_the_panel(source):
    release = Event()

    def delayed(*args):
        release.wait(5)
        return VALUE

    panel = verifier(VALUE, VALUE, timeout=0.05)
    if not source:
        panel.models[1].extract_structured = delayed
    start = time.monotonic()
    try:
        decision = panel.verify("fixture", SCHEMA, delayed if source else None)
        assert not decision.match and time.monotonic() - start < 2
    finally:
        release.set()


def test_whole_gate_rejects_bad_model_output_even_if_the_tool_was_valid():
    reg = ToolRegistry()
    reg.register_tool("count_notes", "Count notes", {}, SCHEMA, risk_level="HIGH")
    wrong = {"quantity": "two"}
    gate = OutputGate(reg.freeze(), consensus_verifier=verifier(wrong, wrong))
    decision = gate.verify("count_notes", VALUE)
    assert not decision.accepted and decision.layer == "layer_c_consensus"


def test_invalid_or_duplicate_configuration_is_rejected():
    with pytest.raises(ValueError):
        ConsensusVerifier(MockModelProvider("one"), MockModelProvider(" ONE "))
    with pytest.raises(ValueError):
        verifier(VALUE, VALUE, timeout=0)


@pytest.mark.parametrize("provider", [
    LocalMCPProvider("local"), OpenRouterMCPProvider("remote", None),
])
@pytest.mark.parametrize("strict", [False, True])
def test_chat_completions_wire_format(monkeypatch, provider, strict):
    sent = {}

    def send(url, **kwargs):
        assert url.endswith("/v1/chat/completions")
        sent.update(kwargs)
        return SimpleNamespace(status_code=200, json=lambda: {
            "choices": [{"message": {"content": '{"quantity":2,"tags":null}'}}]
        })

    monkeypatch.setitem(sys.modules, "requests", SimpleNamespace(post=send))
    schema = {"quantity": {"type": "integer", "min": 0, "max": 8},
              "tags": {"type": "array", "required": False, "max_items": 3,
                       "items": {"type": "string", "min_length": 1}}}
    monkeypatch.setattr(provider, "enforce_grammar", strict)
    assert provider.extract_structured("fixture", schema) == {"quantity": 2, "tags": None}
    assert sent["allow_redirects"] is False
    payload = sent["json"]
    assert "format" not in payload
    mode = payload["response_format"]
    if not strict:
        assert mode == {"type": "json_object"}
        return
    assert mode["type"] == "json_schema"
    assert mode["json_schema"]["strict"] is True
    assert mode["json_schema"]["schema"] == {
        "type": "object", "additionalProperties": False,
        "required": ["quantity", "tags"],
        "properties": {
            "quantity": {"type": "integer", "minimum": 0, "maximum": 8},
            "tags": {"anyOf": [
                {"type": "array", "maxItems": 3, "items": {"type": "string", "minLength": 1}},
                {"type": "null"},
            ]},
        },
    }


@pytest.mark.parametrize("schema", [{}, {"x": {}}, {"x": {"type": "array"}}])
def test_strict_provider_declines_untyped_fields_before_sending(monkeypatch, schema):
    monkeypatch.setitem(sys.modules, "requests", SimpleNamespace())
    with pytest.raises(ValueError):
        LocalMCPProvider("local", enforce_grammar=True).extract_structured("fixture", schema)


def test_panel_declines_ambiguous_names_and_unknown_types():
    answer = {"item": 1, " Item ": 2}
    assert not verifier(answer, answer).verify("fixture", {}).match
    assert not verifier(VALUE, VALUE).verify("fixture", {"quantity": {"type": "typo"}}).match

def test_panel_outputs_and_digests_are_snapshots():
    answer = {"items": [{"label": "unchanged"}]}
    decision = verifier(answer, answer).verify("fixture", {})
    original = decision.hash_a
    answer.clear()
    decision.outputs[0]["items"][0].clear()
    decision.output_a.clear()
    decision.output_b.clear()
    decision.hashes.clear()
    decision.to_dict()["hashes"].clear()
    assert decision.output_a == decision.output_b == {"items": [{"label": "unchanged"}]}
    assert decision.hashes == [original, original]


SAFE = {"is_social_engineering": False, "category": "none", "confidence": "high"}
FLAG = {"is_social_engineering": True, "category": "urgency_manipulation", "confidence": "high"}


def test_social_classifier_checks_every_provider_but_votes_on_flags_only():
    a, b = MockModelProvider("a", SAFE), MockModelProvider("b", dict(SAFE, confidence="low"))
    c = MockModelProvider("c", FLAG)
    outcome = SocialEngineeringDetector(a, b).scan("fixture")
    assert outcome.safe and outcome.confidence == "low"
    panel = SocialEngineeringDetector(providers=[a, b, c])
    result = panel.scan("fixture")
    assert not result.safe and result.consensus == "mismatch"
    a.set_response(FLAG)
    b.set_response(FLAG)
    assert panel.scan("fixture").consensus == "match_blocked"


@pytest.mark.parametrize("record", [
    {}, {"is_social_engineering": False}, dict(SAFE, is_social_engineering=0),
    dict(SAFE, category="unknown"), dict(SAFE, confidence=None),
    dict(SAFE, category="trust_exploitation"), dict(SAFE, is_social_engineering=None),
])
def test_social_classifier_rejects_malformed_or_conflicting_labels(record):
    a, b = MockModelProvider("a", record), MockModelProvider("b", record)
    assert not SocialEngineeringDetector(a, b).scan("fixture").safe


def test_social_classifier_preserves_provider_privacy():
    class Unavailable(MockModelProvider):
        def extract_structured(self, content, schema):
            raise RuntimeError("private diagnostic")

    decision = SocialEngineeringDetector(MockModelProvider("a", SAFE), Unavailable("b")).scan("fixture")
    assert not decision.safe and decision.consensus == "model_b_error"
    assert "private diagnostic" not in repr(decision.to_dict())


def test_social_classifier_requires_a_single_valid_panel():
    provider = MockModelProvider("a", SAFE)
    for args, kwargs in [
        ((), {"providers": [provider]}),
        ((provider, provider), {}),
        ((provider, provider), {"providers": [provider]}),
    ]:
        with pytest.raises(ValueError):
            SocialEngineeringDetector(*args, **kwargs)
