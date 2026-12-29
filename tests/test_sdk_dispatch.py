"""Exercise dispatch with a harmless in-memory SDK tool on both SDK lines."""
import pytest

pytest.importorskip("mcp")

import anyio

from sovereign_mcp import HumanApprovalChecker, IdentityChecker, OutputGate, ToolRegistry
from sovereign_mcp.integrations.mcp_sdk import invoke_tool, sovereign_server


def example(*, output_schema=None, call_context=None, identities=None, **controls):
    registry = ToolRegistry()
    registry.register_tool("record", "Record a number",
                           {"count": {"type": "integer", "required": True}},
                           output_schema or {}, **controls)
    approvals = HumanApprovalChecker()
    gate = OutputGate(registry.freeze(), identity_checker=identities, approval_checker=approvals)
    server = sovereign_server("example", gate=gate, call_context=call_context)
    executed = []

    @server.tool()
    def record(count: int) -> str:
        """Record a number in memory."""
        executed.append(count)
        return "ready"

    def call():
        return anyio.run(lambda: invoke_tool(server, "record", {"count": 5}))

    return call, executed, approvals


def test_output_refusal_warns_that_the_tool_already_ran():
    call, ran, _ = example(output_schema={"missing": {"type": "integer", "required": True}})
    blocked, text = call()
    assert blocked and ran == [5]
    assert "output was withheld" in text and "not executed" not in text


def test_server_side_context_and_one_time_approval():
    decisions = {}
    seen = []

    async def resolve(name, args):
        seen.append((name, args["count"]))
        return dict(decisions)

    call, ran, approvals = example(
        call_context=resolve,
        approval_thresholds={"count": {"auto_approve_max": 1}},
        rate_limits={"max_per_hour": 1},
    )
    blocked, text = call()
    assert blocked and "not executed" in text and ran == []
    ticket, = approvals.pending_requests()
    assert approvals.approve(ticket)[0]
    decisions["approval_id"] = ticket
    assert not call()[0] and ran == [5]
    assert call()[0] and ran == [5]
    assert seen == [("record", 5)] * 3


def test_identity_and_permissions_come_from_server_context():
    import uuid
    marker = uuid.uuid4().hex
    identities = IdentityChecker()
    identities.register_identity("reader", marker, allowed_tools=["record"])
    identities.freeze()
    fields = {}
    call, ran, _ = example(
        call_context=lambda name, args: fields, identities=identities,
        capabilities=["append"], allowed_targets=["notes/*"],
    )
    assert call()[0] and not ran
    fields.update(identity_id="reader", identity_token=marker)
    assert call()[0] and not ran
    fields.update(action="append", target="notes/team")
    assert not call()[0] and ran == [5]


def test_broken_context_resolver_never_dispatches():
    def unavailable(name, arguments):
        raise RuntimeError("internal detail")

    call, ran, _ = example(call_context=unavailable)
    blocked, text = call()
    assert blocked and not ran and "internal detail" not in text


def test_required_memory_protection_checks_custom_gates_and_modes(monkeypatch):
    from sovereign_mcp import hardware_protection as memory

    monkeypatch.setattr(memory, "is_available", lambda: False)
    registry = ToolRegistry()
    registry.register_tool("read", "Read", {}, {})
    gate = OutputGate(registry.freeze())
    with pytest.raises(ValueError, match="protected registry"):
        sovereign_server("fixture", gate=gate, require_memory_protection=True)
    with pytest.raises(ValueError, match="enforcing gate"):
        sovereign_server("fixture", on_decline="log", require_memory_protection=True)
    with pytest.raises(TypeError, match="boolean"):
        sovereign_server("fixture", require_memory_protection="yes")


def test_required_memory_protection_is_used_during_lazy_discovery(monkeypatch):
    from sovereign_mcp import hardware_protection as memory

    server = sovereign_server("fixture", require_memory_protection=True)
    ran = []

    @server.tool()
    def read(item: int) -> str:
        """Read a fixture value."""
        ran.append(item)
        return "ready"

    with monkeypatch.context() as override:
        override.setattr(memory, "is_available", lambda: False)
        with pytest.raises(RuntimeError, match="Required registry"):
            anyio.run(lambda: invoke_tool(server, "read", {"item": 1}))
        assert ran == []
    if memory.is_available():
        blocked, _ = anyio.run(lambda: invoke_tool(server, "read", {"item": 1}))
        assert not blocked and ran == [1]
