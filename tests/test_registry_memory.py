"""Registry page behavior with real backends and simulated backend failures."""

import pytest

from sovereign_mcp import OutputGate, ToolRegistry
from sovereign_mcp import hardware_protection as memory


def staged():
    registry = ToolRegistry()
    for name in ("item", "order"):
        registry.register_tool(name, "A description for " + name,
                               {"id": {"type": "integer", "required": True}},
                               {"ready": {"type": "boolean"}})
    return registry


def test_required_registry_protects_the_exact_definition_and_preserves_identity(monkeypatch):
    if not memory.is_available():
        pytest.skip("This platform has no supported backend")
    captured = []
    real_freeze = memory.freeze

    def track(data):
        captured.append(data)
        return real_freeze(data)

    monkeypatch.setattr(memory, "freeze", track)
    frozen = staged().freeze(require_memory_protection=True)
    assert frozen.memory_protected and frozen.memory_backend == memory.BACKEND
    assert captured == [frozen.get_tool(n).CANONICAL_JSON.encode("utf-8") for n in frozen.tool_names]
    assert frozen.verify_all_integrity()[0]
    gate = OutputGate(frozen)
    assert gate.memory_protected and gate.memory_backend == memory.BACKEND
    assert gate.verify_call("item", {"id": 8}).accepted
    assert gate.verify("item", {"ready": True}, input_params={"id": 8}).accepted
    with pytest.raises(TypeError):
        frozen.memory_backend = "other"

    monkeypatch.setattr(memory, "is_available", lambda: False)
    fallback = staged().freeze()
    assert fallback.memory_backend == "python_only"
    assert not fallback.memory_protected
    assert fallback.aggregate_hash == frozen.aggregate_hash
    assert fallback.verify_all_integrity()[0]


def test_strict_failure_is_atomic_and_retryable(monkeypatch):
    registry = staged()
    with monkeypatch.context() as override:
        override.setattr(memory, "is_available", lambda: False)
        with pytest.raises(RuntimeError, match="Required registry"):
            registry.freeze(require_memory_protection=True)
    assert not registry.is_frozen
    frozen = registry.freeze()
    assert frozen.tool_names == ("item", "order")
    assert frozen.verify_all_integrity()[0]


@pytest.mark.parametrize("value", [1, "false", None])
def test_require_memory_protection_is_explicit(value):
    with pytest.raises(TypeError):
        staged().freeze(require_memory_protection=value)


def test_partial_allocation_never_publishes_a_partially_protected_catalogue(monkeypatch):
    class Buffer:
        def __init__(self, data):
            self.data = data

    def allocate(data):
        if b"order" in data:
            raise OSError("allocation unavailable")
        return Buffer(data)

    monkeypatch.setattr(memory, "is_available", lambda: True)
    monkeypatch.setattr(memory, "freeze", allocate)
    registry = staged()
    with pytest.raises(RuntimeError):
        registry.freeze(require_memory_protection=True)
    assert not registry.is_frozen
    fallback = registry.freeze()
    assert not fallback.memory_protected and fallback.memory_backend == "python_only"


@pytest.mark.parametrize("mode", ["unprotected", "unavailable", "wrong_data"])
def test_failed_backend_check_refuses_preflight_and_postflight(monkeypatch, mode):
    state = {"ok": True}

    class Buffer:
        def __init__(self, data):
            self.original = data

        @property
        def data(self):
            if not state["ok"] and mode == "wrong_data":
                return b"different fixture"
            return self.original

    def status(page):
        if not state["ok"] and mode == "unavailable":
            raise RuntimeError("private diagnostic")
        return state["ok"] or mode != "unprotected"

    monkeypatch.setattr(memory, "is_available", lambda: True)
    monkeypatch.setattr(memory, "freeze", Buffer)
    monkeypatch.setattr(memory, "is_protected", status)
    monkeypatch.setattr(memory, "BACKEND", "test_backend")
    frozen = staged().freeze(require_memory_protection=True)
    gate = OutputGate(frozen)
    assert gate.memory_protected
    state["ok"] = False
    assert not gate.memory_protected
    assert frozen.memory_backend == "test_backend"
    assert not frozen.verify_all_integrity()[0]
    for result in (gate.verify_call("item", {"id": 1}),
                   gate.verify("order", {"ready": True}, input_params={"id": 1})):
        assert not result.accepted and result.layer == "integrity_check"
        assert "private diagnostic" not in result.reason
