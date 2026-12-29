"""
FrozenNamespace — Immutable Metaclass for Security-Critical Data.
=================================================================
Provides a Python metaclass that prevents modification of class attributes
after class creation. This is the architectural root of trust for the
entire MCP Security Architecture.

Extracted from SovereignShield CoreSafety and extended for MCP tool
definition freezing.

Security Properties:
    - Class attributes cannot be modified via __setattr__
    - Class attributes cannot be deleted via __delattr__
    - Instance creation is blocked (class-level only)
    - The constraint is enforced by the Python runtime, not by policy

Patent: Sovereign Shield Patent 3 (Immutable Runtime Constraints)
         Sovereign Shield Patent 18 (Deterministic Validation)
         Sovereign Shield Patent 20 (MCP Security Architecture)
"""

import hashlib
import json
import copy
import logging
import math
from types import MappingProxyType

logger = logging.getLogger(__name__)


class FrozenNamespace(type):
    """
    Metaclass that prevents modification of class attributes at runtime.

    Any attempt to set, modify, or delete a class attribute on a class
    using this metaclass will raise a TypeError. This ensures that security
    constants defined at class creation time remain immutable throughout
    the lifetime of the process.

    Exception: attributes starting with '_mutable_' can be modified.
    This is used for internal state that must change (e.g., hash seals
    that are set once during initialization).

    SECURITY: __getattribute__ returns deep copies of mutable containers
    (dict, list) to prevent external mutation of frozen data via reference.
    """

    def __getattribute__(cls, key):
        value = super().__getattribute__(key)
        if key == "__dict__":
            # A mapping proxy alone still exposes mutable nested containers.
            return MappingProxyType({
                k: copy.deepcopy(v) if isinstance(v, (dict, list, set)) else v
                for k, v in value.items()
            })
        if isinstance(value, (dict, list, set)):
            return copy.deepcopy(value)
        return value

    def __setattr__(cls, key, value):
        # Allow one-time writes to mutable slots (e.g., _mutable_hash)
        if key.startswith("_mutable_"):
            # Allow only if current value is None (one-time set)
            current = cls.__dict__.get(key)
            if current is None:
                super().__setattr__(key, value)
                return
            raise TypeError(
                f"IMMUTABILITY VIOLATION: Mutable slot '{key}' already set. "
                f"Cannot overwrite."
            )
        raise TypeError(
            f"IMMUTABILITY VIOLATION: Cannot modify protected attribute '{key}' "
            f"on {cls.__name__}"
        )

    def __delattr__(cls, key):
        raise TypeError(
            f"IMMUTABILITY VIOLATION: Cannot delete protected attribute '{key}' "
            f"on {cls.__name__}"
        )

    def __call__(cls, *args, **kwargs):
        raise TypeError(
            f"IMMUTABILITY VIOLATION: Cannot instantiate {cls.__name__}. "
            f"FrozenNamespace classes are used at the class level only."
        )


def _source_description(source):
    if not callable(source):
        return source
    # Describe the callback without serializing source code, environment or
    # credentials. The registry separately retains the callable identity.
    return {"callback": getattr(source, "__qualname__", type(source).__qualname__),
            "module": getattr(source, "__module__", type(source).__module__)}


def _validate_controls(schema, rates, thresholds):
    if not isinstance(rates, dict) or set(rates) - {"max_per_minute", "max_per_hour"}:
        raise ValueError("Expected max_per_minute and/or max_per_hour")
    if any(type(n) is not int or n <= 0 for n in rates.values()):
        raise ValueError("Rate limits must be positive integers")
    if not isinstance(thresholds, dict):
        raise ValueError("Approval thresholds must map input names to conditions")
    for field, config in thresholds.items():
        if field not in schema or not isinstance(config, dict):
            raise ValueError("Approval thresholds must refer to an input field")
        if set(config) - {"auto_approve_max", "timeout_seconds", "timeout_default"}:
            raise ValueError("Unknown approval threshold option")
        if config.get("timeout_default", "DECLINE") != "DECLINE":
            raise ValueError("Expired approvals must decline")
        for key in ("auto_approve_max", "timeout_seconds"):
            if key in config:
                n = config[key]
                if type(n) not in (int, float) or not math.isfinite(n):
                    raise ValueError("Approval limits must be finite numbers")
                if key == "timeout_seconds" and n <= 0:
                    raise ValueError("Approval timeout must be positive")


def _canonical_definition(fields):
    data = {k.lower(): v for k, v in fields.items()}
    data["name"] = data.pop("tool_name")
    data["verification_source"] = _source_description(data["verification_source"])
    if not data["allowed_domains"]:
        data.pop("allowed_domains")
    if not data["rate_limits"]:
        # Preserve the digest of definitions with no rate policy.
        data.pop("rate_limits")
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)


def effective_definition(tool):
    """Serialize the live fields used at enforcement time."""
    return _canonical_definition({key: getattr(tool, key) for key in (
        "TOOL_NAME", "DESCRIPTION", "INPUT_SCHEMA", "OUTPUT_SCHEMA", "CAPABILITIES",
        "ALLOWED_TARGETS", "RISK_LEVEL", "VERIFICATION_SOURCE", "VALUE_CONSTRAINTS",
        "APPROVAL_THRESHOLDS", "RATE_LIMITS", "ALLOWED_DOMAINS",
    )})


def freeze_tool_definition(name, description, input_schema, output_schema,
                           capabilities=None, allowed_targets=None,
                           risk_level="HIGH", verification_source=None,
                           value_constraints=None, approval_thresholds=None, rate_limits=None,
                           allowed_domains=None):
    """
    Create a frozen tool definition as a FrozenNamespace class.

    All fields are deep-copied and frozen. The SHA-256 hash is computed
    over the canonical JSON representation of all fields.

    Args:
        name: Tool name (string identifier).
        description: Tool description (what it does).
        input_schema: Dict defining input parameters, types, constraints.
        output_schema: Dict defining expected output format.
        capabilities: List of declared capabilities (e.g., ["read_file"]).
        allowed_targets: List of allowed target resources.
        risk_level: "LOW", "MEDIUM", or "HIGH" (default: "HIGH").
        verification_source: Independent verification source for Model B.
        value_constraints: Dict of frozen numeric limits per action parameter.
        approval_thresholds: Dict of human-in-the-loop thresholds.
        rate_limits: Optional max_per_minute and max_per_hour integer limits.

    Returns:
        A FrozenNamespace class with all fields frozen and hash-sealed.

    Raises:
        ValueError: If required fields are missing or invalid.
    """
    if not name or not isinstance(name, str):
        raise ValueError("Tool name must be a non-empty string.")
    if not isinstance(input_schema, dict):
        raise ValueError("Input schema must be a dict.")
    # An EMPTY input schema is permitted and means "this tool takes no
    # parameters" - `list_tables()` in mcp-server-sqlite is exactly that, and
    # zero-argument tools are common. It is the strict reading, not a loose
    # one: SchemaValidator.validate_input rejects every supplied parameter as
    # unknown, so a no-argument tool called with arguments is declined.
    if not isinstance(output_schema, dict):
        raise ValueError("Output schema must be a dict.")
    # An EMPTY output schema is permitted and means "this tool declares no
    # output contract" - the MCP spec makes outputSchema optional and most
    # real servers omit it. Layer A is then skipped for that tool rather than
    # reported as passed; see OutputGate. A missing schema is not a passing
    # schema, and recording it as one would be false assurance.
    if risk_level not in ("LOW", "MEDIUM", "HIGH"):
        raise ValueError(f"Risk level must be LOW, MEDIUM, or HIGH. Got: {risk_level}")

    # Deep copy all mutable inputs to prevent reference sharing
    frozen_input_schema = copy.deepcopy(input_schema)
    frozen_output_schema = copy.deepcopy(output_schema)
    frozen_capabilities = tuple(capabilities) if capabilities else ()
    frozen_targets = tuple(allowed_targets) if allowed_targets else ()
    frozen_value_constraints = copy.deepcopy(value_constraints) if value_constraints else {}
    frozen_approval_thresholds = copy.deepcopy(approval_thresholds) if approval_thresholds is not None else {}
    frozen_rates = copy.deepcopy(rate_limits) if rate_limits is not None else {}
    _validate_controls(frozen_input_schema, frozen_rates, frozen_approval_thresholds)
    if allowed_domains is not None and (
            not isinstance(allowed_domains, (list, tuple)) or not allowed_domains
            or any(not isinstance(domain, str) or not domain.strip() for domain in allowed_domains)):
        raise ValueError("Supply a nonempty list of domain patterns or None")
    if not callable(verification_source):
        verification_source = copy.deepcopy(verification_source)

    # Create the frozen class dynamically
    attrs = {
        "TOOL_NAME": name,
        "DESCRIPTION": description,
        "INPUT_SCHEMA": frozen_input_schema,
        "OUTPUT_SCHEMA": frozen_output_schema,
        "CAPABILITIES": frozen_capabilities,
        "ALLOWED_TARGETS": frozen_targets,
        "RISK_LEVEL": risk_level,
        "VERIFICATION_SOURCE": verification_source,
        "VALUE_CONSTRAINTS": frozen_value_constraints,
        "APPROVAL_THRESHOLDS": frozen_approval_thresholds,
        "RATE_LIMITS": frozen_rates,
        "ALLOWED_DOMAINS": tuple(allowed_domains or ()),
    }
    canonical_json = _canonical_definition(attrs)
    definition_hash = compute_hash(canonical_json)
    attrs["DEFINITION_HASH"] = definition_hash
    attrs["CANONICAL_JSON"] = canonical_json
    if callable(verification_source):
        attrs["VERIFICATION_SOURCE"] = staticmethod(verification_source)

    frozen_class = FrozenNamespace(f"FrozenTool_{name}", (), attrs)

    logger.info(
        f"[FrozenNamespace] Tool '{name}' frozen. "
        f"Hash: {definition_hash[:16]}... Risk: {risk_level}"
    )

    return frozen_class


def compute_hash(data):
    """
    Compute SHA-256 hash of arbitrary data.

    Args:
        data: String or bytes to hash.

    Returns:
        Hex digest string.
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()
