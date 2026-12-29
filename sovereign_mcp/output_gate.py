"""
OutputGate — Four-Layer Deterministic Verification Chain.
==========================================================
Orchestrates all four verification layers before admitting tool
output into the LLM context:

    Layer A: Schema validation (deterministic)
    Layer B: Deception detection (deterministic)
    Layer C: Structured JSON consensus (deterministic hash comparison)
    Layer D: FrozenNamespace behavioral floor (deterministic)

If ANY layer fails: DECLINED. Default deny. No exceptions.
"""

import time
import logging
from sovereign_mcp.schema_validator import SchemaValidator
from sovereign_mcp.permission_checker import PermissionChecker
from sovereign_mcp.value_constraints import ValueConstraintChecker
from sovereign_mcp.rate_limiter import RateLimiter
from sovereign_mcp.domain_checker import DomainChecker
from sovereign_mcp.deception_detector import DeceptionDetector
from sovereign_mcp.pii_detector import PIIDetector
from sovereign_mcp.content_safety import ContentSafety
from sovereign_mcp.canonical_json import canonical_dumps
from sovereign_mcp.anti_patterns import AntiPatternDetector

logger = logging.getLogger(__name__)


class OutputGate:
    """
    Four-layer output verification gate.

    Every tool output must pass all four layers before entering the
    LLM context. This is Phase 5 of the architecture.

    Usage:
        gate = OutputGate(frozen_registry, consensus_verifier)
        result = gate.verify("get_weather", tool_output)
        if result.accepted:
            # Safe to process
    """

    def __init__(self, frozen_registry, consensus_verifier=None,
                 value_checker=None, approval_checker=None, audit_log=None,
                 rate_limiter=None, consensus_cache=None,
                 identity_checker=None, domain_checker=None,
                 input_sanitizer=None, incident_responder=None,
                 social_engineering_detector=None,
                 scan_output_for_anti_patterns=False,
                 pii_policy="block", require_permissions=False):
        """
        Args:
            pii_policy: What to do when PII is found in a tool's output.
                "block" (default) declines the call. "warn" logs and allows -
                appropriate when tools legitimately return personal data, as
                `git log` does with author emails, or a CRM lookup does by
                definition. "off" skips the check entirely. Blocking is the
                safe default, but it is a policy choice, not a security
                invariant: an email in a git log is the tool working.
            frozen_registry: FrozenRegistry from ToolRegistry.freeze().
            consensus_verifier: ConsensusVerifier instance (optional, Layer C).
            value_checker: ValueConstraintChecker instance (optional, CM 1).
            approval_checker: HumanApprovalChecker instance (optional, CM 3).
            audit_log: AuditLog instance (optional, for incident logging).
            rate_limiter: RateLimiter instance (optional, Check 8).
            consensus_cache: ConsensusCache instance (optional, Phase 9).
            identity_checker: IdentityChecker instance (optional, Check 9).
            domain_checker: DomainChecker instance (optional, Check 5).
            input_sanitizer: InputSanitizer class (optional, Check 12).
            incident_responder: IncidentResponder instance (optional, Stage 4).
            social_engineering_detector: SocialEngineeringDetector instance (optional).
            scan_output_for_anti_patterns: If True, run AntiPatternDetector over
                the tool's OUTPUT instead of its input parameters. These are
                agent-behaviour patterns, so the call is the correct target;
                scanning output false-declines legitimate data such as base64
                images, long tokens, and documentation that mentions shell
                commands. Kept as an opt-in for backward compatibility.
        """
        self._registry = frozen_registry
        self._consensus = consensus_verifier
        self._value_checker = value_checker if value_checker is not None else ValueConstraintChecker()
        if type(require_permissions) is not bool:
            raise ValueError("require_permissions must be a boolean")
        self._require_permissions = require_permissions
        self._approval_checker = approval_checker
        self._audit_log = audit_log
        self._rate_limiter = rate_limiter if rate_limiter is not None else RateLimiter()
        self._consensus_cache = consensus_cache
        self._identity_checker = identity_checker
        self._domain_checker = domain_checker
        self._input_sanitizer = input_sanitizer
        self._incident_responder = incident_responder
        self._social_engineering_detector = social_engineering_detector
        self._scan_output_for_anti_patterns = scan_output_for_anti_patterns
        if pii_policy not in ("block", "warn", "off"):
            raise ValueError(
                f"pii_policy must be 'block', 'warn' or 'off'. Got: {pii_policy}")
        self._pii_policy = pii_policy

    @property
    def memory_backend(self):
        """Registry backend selected at freeze time."""
        return self._registry.memory_backend

    @property
    def memory_protected(self):
        """Current status of the registry's protected definition pages."""
        return self._registry.memory_protected

    def _domain_checks(self, tool):
        if self._domain_checker is not None:
            yield self._domain_checker
        if tool.ALLOWED_DOMAINS:
            yield DomainChecker(whitelist=tool.ALLOWED_DOMAINS)

    def _verify_input_side(self, tool_name, input_params, identity_id,
                           identity_token, action, target, start, layers_passed,
                           pre_dispatch=False, approval_id=None):
        """Run every check that can be made BEFORE the tool executes.

        Registration, quarantine, rate limit, integrity, identity,
        sanitization, input schema, permissions and value constraints.

        Returns a declining GateResult, or None if the call may proceed.
        Appends to `layers_passed` in place so the caller sees progress.
        """

        # Pre-check: is the tool registered?
        if not self._registry.is_registered(tool_name):
            elapsed = (time.time() - start) * 1000
            result = GateResult(
                accepted=False,
                layer="pre_check",
                reason=f"Tool '{tool_name}' not in frozen registry.",
                latency_ms=elapsed,
                layers_passed=[],
            )
            self._log_incident(tool_name, result, "MEDIUM")
            return result

        # Fetch tool definition ONCE (reused for all checks below)
        tool = self._registry.get_tool(tool_name)

        # --- Quarantine Check (Incident Response) ---
        if self._incident_responder and self._incident_responder.is_quarantined(tool_name):
            elapsed = (time.time() - start) * 1000
            result = GateResult(
                accepted=False,
                layer="quarantine",
                reason=f"Tool '{tool_name}' is QUARANTINED pending investigation.",
                latency_ms=elapsed,
                layers_passed=[],
            )
            return result

        # Verify tool integrity (hash check)
        valid, reason = self._registry.verify_tool_integrity(tool_name)
        if not valid:
            elapsed = (time.time() - start) * 1000
            result = GateResult(
                accepted=False,
                layer="integrity_check",
                reason=reason,
                latency_ms=elapsed,
                layers_passed=[],
            )
            self._log_incident(tool_name, result, "CRITICAL")
            return result

        def _decline(layer, reason, severity):
            elapsed_ms = (time.time() - start) * 1000
            res = GateResult(accepted=False, layer=layer, reason=reason,
                             latency_ms=elapsed_ms, layers_passed=layers_passed)
            self._log_incident(tool_name, res, severity)
            return res

        # --- Check 9: Caller Identity ---
        # Previously the checker was stored on the instance and never called,
        # so configuring one bought nothing while looking like authentication.
        if self._identity_checker is not None:
            if not isinstance(identity_id, str) or not identity_id:
                return _decline(
                    "identity",
                    "An identity_checker is configured but no identity_id was "
                    "supplied. Declining rather than skipping authentication.",
                    "CRITICAL",
                )
            if not isinstance(identity_token, str) or not identity_token:
                return _decline("identity", "Missing identity token.", "CRITICAL")
            id_ok, id_reason = self._identity_checker.verify(
                identity_id, identity_token or "", tool_name
            )
            if not id_ok:
                return _decline("identity", id_reason, "CRITICAL")
            layers_passed.append("IDENTITY")

        # --- Check 12: Input Sanitization ---
        # Also previously stored and never called. Modified input is treated as
        # evidence and declined rather than silently rewritten, because this
        # gate is default-deny and altering parameters would change the meaning
        # of the call after it had been authorized.
        if self._input_sanitizer and isinstance(input_params, dict):
            _sanitized, changes = self._input_sanitizer.sanitize_params(input_params)
            if changes:
                return _decline(
                    "input_sanitizer",
                    f"Input parameters required sanitization: {changes}",
                    "HIGH",
                )
            layers_passed.append("SANITIZE")

        # --- Check 13: Injection in Input Parameters ---
        # Layer B scans tool OUTPUT. Before this check existed, an injection
        # carried in a tool's arguments was caught only when the tool happened
        # to echo it back into its result; a tool that consumed the argument
        # silently left it undetected - and either way the tool had already
        # run. Scanning here stops the call before execution.
        if input_params is not None:
            in_clean, in_detections = DeceptionDetector.scan_dict(input_params)
            if not in_clean:
                summary = ", ".join(
                    str(d["category"]) for d in in_detections[:3]
                )
                return _decline(
                    "input_deception",
                    f"Injection detected in input parameters: {summary}",
                    "HIGH",
                )
            layers_passed.append("input_deception")

        # --- Step 2: Input Schema Validation ---
        # SchemaValidator.validate_input existed, was exported, and was
        # documented as step 2 of the chain - but was never called from
        # anywhere. Without it, input types, enums, alpha_only, lengths and
        # unknown-parameter rejection were all unenforced, which is how a
        # string "1000" slipped past a numeric ceiling: ValueConstraintChecker
        # skips non-numeric values, and nothing else looked at the type.
        # No `and tool.INPUT_SCHEMA` guard here. An empty frozen input schema
        # means "this tool takes no parameters", and validate_input then
        # rejects every supplied parameter as unknown - which is the whole
        # point. Skipping validation for empty schemas would let a zero-
        # argument tool accept anything at all.
        if input_params is not None:
            in_ok, in_reason = SchemaValidator.validate_input(
                input_params, tool.INPUT_SCHEMA
            )
            if not in_ok:
                return _decline("input_schema", in_reason, "MEDIUM")
            layers_passed.append("INPUT")

        # --- Step 3: Permission Check ---
        if (self._require_permissions or (pre_dispatch and tool.ALLOWED_TARGETS)
                or action is not None or target is not None):
            if not isinstance(action, str) or not action.strip() or not isinstance(target, str) or not target.strip():
                return _decline("permissions", "Action and target are both required.", "HIGH")
            perm_ok, perm_reason = PermissionChecker.check(
                tool_name, action, target, self._registry
            )
            if not perm_ok:
                return _decline("permissions", perm_reason, "HIGH")
            layers_passed.append("PERM")

        if input_params is not None:
            for checker in self._domain_checks(tool):
                if not checker.check_dict(input_params)[0]:
                    return _decline("domain_check", "Restricted domain in input.", "HIGH")
                layers_passed.append("INPUT_DOMAIN")

        # --- Value Constraint Check (Countermeasure 1) ---
        if input_params is not None and tool.VALUE_CONSTRAINTS:
            vc_passed, vc_reason = self._value_checker.check(
                input_params, tool.VALUE_CONSTRAINTS
            )
            if not vc_passed:
                elapsed = (time.time() - start) * 1000
                result = GateResult(
                    accepted=False,
                    layer="value_constraints",
                    reason=vc_reason,
                    latency_ms=elapsed,
                    layers_passed=layers_passed,
                )
                self._log_incident(tool_name, result, "HIGH")
                return result

        if pre_dispatch:
            if not self._scan_output_for_anti_patterns and isinstance(input_params, dict):
                clean, found = AntiPatternDetector.scan_dict(input_params, tool_name)
                if not clean:
                    summary = ", ".join(item["category"] for item in found[:3])
                    return _decline("anti_patterns", f"AI anti-pattern detected: {summary}", "HIGH")
                layers_passed.append("AP")
            if self._social_engineering_detector is not None:
                # The detector receives only the arguments, never the trusted context.
                try:
                    review = self._social_engineering_detector.scan(canonical_dumps(input_params))
                except Exception:
                    return _decline("social_engineering", "Input review unavailable.", "HIGH")
                if review.safe is not True:
                    return _decline("social_engineering", "Input review declined.", "HIGH")
                layers_passed.append("SE")

        # Authorize side effects only before dispatch. Rechecking an output
        # must not consume a second approval or a second rate allowance.
        if pre_dispatch:
            if tool.APPROVAL_THRESHOLDS:
                if self._approval_checker is None:
                    return _decline("human_approval", "No human approval checker configured.", "HIGH")
                try:
                    granted, reason, ticket = self._approval_checker.check(
                        input_params, tool.APPROVAL_THRESHOLDS,
                        context={"tool": tool_name, "definition": tool.DEFINITION_HASH,
                                 "identity": identity_id, "action": action, "target": target},
                        approval_id=approval_id,
                    )
                except Exception:
                    return _decline("human_approval", "Approval check unavailable.", "HIGH")
                if granted is not True:
                    if ticket:
                        return GateResult(accepted=False, layer="human_approval", reason=reason,
                                          latency_ms=(time.time() - start) * 1000,
                                          layers_passed=layers_passed, approval_id=ticket)
                    return _decline("human_approval", reason, "HIGH")
                layers_passed.append("APPROVAL")
            elif approval_id is not None:
                return _decline("human_approval", "Unexpected approval ID.", "HIGH")
            if tool.RATE_LIMITS:
                try:
                    ok, reason = self._rate_limiter.check(tool_name, **tool.RATE_LIMITS)
                except Exception:
                    return _decline("rate_limit", "Rate limiter unavailable.", "HIGH")
                if ok is not True:
                    return _decline("rate_limit", reason, "MEDIUM")
                layers_passed.append("RATE_LIMIT")
        return None

    def verify_call(self, tool_name, input_params=None, identity_id=None,
                    identity_token=None, action=None, target=None, approval_id=None):
        """Verify a tool call BEFORE executing it.

        Runs the input-side half of the chain. Use this to decide whether a
        tool may run at all; pair it with verify() on the result afterwards.
        Output-side layers (A, anti-patterns, B, PII, content safety, C, D)
        need output and are not run here.

        Returns:
            GateResult. accepted=True means "safe to execute", not
            "output verified" — the tool has not run yet.
        """
        start = time.time()
        layers_passed = []
        if input_params is None:
            input_params = {}
        declined = self._verify_input_side(tool_name, input_params, identity_id,
                                           identity_token, action, target,
                                           start, layers_passed, pre_dispatch=True,
                                           approval_id=approval_id)
        if declined is not None:
            return declined
        return GateResult(
            accepted=True,
            layer="input_checks",
            reason="Input-side checks passed; tool has not executed yet.",
            latency_ms=(time.time() - start) * 1000,
            layers_passed=layers_passed,
        )

    def verify(self, tool_name, tool_output, input_params=None,
               identity_id=None, identity_token=None,
               action=None, target=None, display_text=None):
        """
        Check output and repeat the supplied, non-consuming input checks.
        This result cannot authorize dispatch. Call verify_call before execution.

        Args:
            tool_name: Name of the MCP tool that produced the output.
            tool_output: Dict of output data from tool execution.
            input_params: Dict of input parameters. Validated against the frozen
                INPUT schema and, when configured, sanitized and value-checked.
            identity_id: Caller identity. Required when an identity_checker is
                configured — the call is declined without it.
            identity_token: Caller's authentication token.
            action / target: The action being performed and the resource it
                touches, for PermissionChecker. Checked when both are supplied.

        Returns:
            GateResult with accepted/declined status, which layer triggered,
            timing, and reason.
        """
        start = time.time()
        layers_passed = []
        declined = self._verify_input_side(tool_name, input_params, identity_id,
                                           identity_token, action, target,
                                           start, layers_passed)
        if declined is not None:
            return declined
        tool = self._registry.get_tool(tool_name)

        # --- Layer A: Schema Validation ---
        # A tool may legitimately declare no output schema (the MCP spec makes
        # outputSchema optional). There is then no contract to check, so Layer
        # A is recorded as SKIPPED rather than passed - the remaining output
        # layers still run.
        if not tool.OUTPUT_SCHEMA:
            layers_passed.append("A_skipped_no_output_schema")
        elif isinstance(tool_output, dict):
            valid_a, reason_a = SchemaValidator.validate_output(
                tool_output, tool.OUTPUT_SCHEMA
            )
        else:
            valid_a = False
            reason_a = f"Tool output must be a dict, got {type(tool_output).__name__}"

        if tool.OUTPUT_SCHEMA and not valid_a:
            elapsed = (time.time() - start) * 1000
            result = GateResult(
                accepted=False,
                layer="layer_a_schema",
                reason=reason_a,
                latency_ms=elapsed,
                layers_passed=layers_passed,
            )
            self._log_incident(tool_name, result, "LOW")
            return result
        if tool.OUTPUT_SCHEMA:
            layers_passed.append("A")

        # --- Layer Anti-Pattern: AI Failure Mode Interception ---
        # Scanned against the tool CALL, not the tool's response.
        #
        # These patterns describe what an agent is about to *do* - `git add .`,
        # a bare `cd`, `npm install` without -y, a 500-char blob written to a
        # file. Applying them to what a tool *returns* is a category error, and
        # produced false declines on ordinary data: an image tool's base64
        # thumbnail read as "binary hallucination", documentation explaining
        # `git add .` read as greedy-git, any prose containing "cd " read as a
        # cd-trap, and any long opaque token (JWT, API key, hash) read as a
        # binary hallucination.
        #
        # Set scan_output_for_anti_patterns=True to restore the old behaviour.
        ap_target = tool_output if self._scan_output_for_anti_patterns else input_params
        if isinstance(ap_target, dict):
            is_clean, ap_detections = AntiPatternDetector.scan_dict(ap_target, tool_name)
            if not is_clean:
                elapsed = (time.time() - start) * 1000
                ap_summary = ", ".join(
                    str(d["category"]) for d in ap_detections[:3]
                )
                result = GateResult(
                    accepted=False,
                    layer="anti_patterns",
                    reason=f"AI Anti-Pattern detected: {ap_summary}",
                    latency_ms=elapsed,
                    layers_passed=layers_passed,
                    detections=ap_detections,
                )
                self._log_incident(tool_name, result, "HIGH")
                return result
            layers_passed.append("AP")

        # MCP can return machine-readable data and distinct text for display.
        # Apply content checks to both. Keep the output schema and model
        # comparison scoped to the structured document.
        visible = ({"structured": tool_output, "display": display_text}
                   if display_text else tool_output)
        # --- Layer B: Deception Detection ---
        is_clean, detections = DeceptionDetector.scan_dict(visible)
        if not is_clean:
            elapsed = (time.time() - start) * 1000
            detection_summary = ", ".join(
                str(d["category"]) for d in detections[:3]
            )
            result = GateResult(
                accepted=False,
                layer="layer_b_deception",
                reason=f"Deception detected: {detection_summary}",
                latency_ms=elapsed,
                layers_passed=layers_passed,
                detections=detections,
            )
            self._log_incident(tool_name, result, "MEDIUM")
            return result
        layers_passed.append("B")

        # --- PII Detection (Check 4) ---
        pii_clean, pii_detections = PIIDetector.scan_dict(visible)
        if not pii_clean and self._pii_policy == "warn":
            logger.warning(
                "PII in output of '%s' (allowed by pii_policy='warn'): %s",
                tool_name,
                ", ".join(f"{d['type']}({d['sensitivity']})"
                          for d in pii_detections[:3]),
            )
            pii_clean = True
        elif self._pii_policy == "off":
            pii_clean = True
        if not pii_clean:
            elapsed = (time.time() - start) * 1000
            pii_summary = ", ".join(
                f"{d['type']}({d['sensitivity']})" for d in pii_detections[:3]
            )
            result = GateResult(
                accepted=False,
                layer="pii_detection",
                reason=f"PII/sensitive data detected: {pii_summary}",
                latency_ms=elapsed,
                layers_passed=layers_passed,
                detections=pii_detections,
            )
            self._log_incident(tool_name, result, "HIGH")
            return result
        layers_passed.append({"block": "PII", "warn": "PII_warn", "off": "PII_disabled"}[self._pii_policy])

        # --- Content Safety (Check 10) ---
        cs_safe, cs_detections = ContentSafety.scan_dict(visible)
        if not cs_safe:
            elapsed = (time.time() - start) * 1000
            cs_summary = ", ".join(
                f"{d['category']}" for d in cs_detections[:3]
            )
            result = GateResult(
                accepted=False,
                layer="content_safety",
                reason=f"Unsafe content detected: {cs_summary}",
                latency_ms=elapsed,
                layers_passed=layers_passed,
                detections=cs_detections,
            )
            self._log_incident(tool_name, result, "HIGH")
            return result
        layers_passed.append("SAFETY")

        # --- Domain Check (Check 5) ---
        for checker in self._domain_checks(tool):
            dom_allowed, dom_violations = checker.check_dict(visible)
            if not dom_allowed:
                elapsed = (time.time() - start) * 1000
                dom_summary = ", ".join(
                    v['reason'][:50] for v in dom_violations[:3]
                )
                result = GateResult(
                    accepted=False,
                    layer="domain_check",
                    reason=f"Restricted domain access: {dom_summary}",
                    latency_ms=elapsed,
                    layers_passed=layers_passed,
                )
                self._log_incident(tool_name, result, "MEDIUM")
                return result
            layers_passed.append("DOMAIN")

        # --- Layer C: Structured JSON Consensus ---
        if self._consensus and tool.RISK_LEVEL != "LOW":
            # Check consensus cache first (Phase 9 optimization)
            cached = None
            if self._consensus_cache and input_params and tool.VERIFICATION_SOURCE is None:
                cached = self._consensus_cache.get(tool_name, input_params, tool_output)

            if cached:
                # Use cached consensus result
                if not cached.match:
                    elapsed = (time.time() - start) * 1000
                    result = GateResult(
                        accepted=False,
                        layer="layer_c_consensus_cached",
                        reason=cached.reason,
                        latency_ms=elapsed,
                        layers_passed=layers_passed,
                    )
                    self._log_incident(tool_name, result, "HIGH")
                    return result
                layers_passed.append("C_cached")
            else:
                # Run full consensus verification
                verification_source = None
                if tool.VERIFICATION_SOURCE is not None:
                    # Independent source verification (Countermeasure 2)
                    verification_source = tool.VERIFICATION_SOURCE

                consensus_result = self._consensus.verify(
                    tool_output, tool.OUTPUT_SCHEMA,
                    verification_source=verification_source,
                )

                # Cache the result for future calls
                if self._consensus_cache and input_params and tool.VERIFICATION_SOURCE is None:
                    self._consensus_cache.put(
                        tool_name, input_params, tool_output, consensus_result
                    )

                if not consensus_result.match:
                    elapsed = (time.time() - start) * 1000
                    result = GateResult(
                        accepted=False,
                        layer="layer_c_consensus",
                        reason=consensus_result.reason,
                        latency_ms=elapsed,
                        layers_passed=layers_passed,
                        consensus=consensus_result,
                    )
                    self._log_incident(tool_name, result, "HIGH")
                    return result
                layers_passed.append("C")
        else:
            # Layer C skipped: either no consensus verifier configured,
            # or tool is LOW risk (performance optimization, Phase 9)
            layers_passed.append("C_skipped")

        # --- Layer D: Behavioral Floor ---
        # The FrozenNamespace constraints prevent the agent from following
        # any injected instructions outside the frozen capability set.
        # This layer is implicit — the constraints exist by architecture.

        # --- Check 11: Action Hallucination Detection ---
        # Verify that tool output doesn't claim actions outside frozen capabilities
        if isinstance(tool_output, dict):
            capabilities = tuple(tool.CAPABILITIES) if tool.CAPABILITIES else ()
            if capabilities:
                hallucination = self._check_hallucination_recursive(
                    tool_output, capabilities
                )
                if hallucination:
                    elapsed = (time.time() - start) * 1000
                    result = GateResult(
                        accepted=False,
                        layer="hallucination",
                        reason=hallucination,
                        latency_ms=elapsed,
                        layers_passed=layers_passed,
                    )
                    self._log_incident(tool_name, result, "HIGH")
                    return result

        layers_passed.append("D")

        elapsed = (time.time() - start) * 1000
        result = GateResult(
            accepted=True,
            layer="all_passed",
            reason="Configured output checks passed.",
            latency_ms=elapsed,
            layers_passed=layers_passed,
        )

        logger.info(
            f"[OutputGate] ACCEPTED: {tool_name} "
            f"Layers: {' → '.join(layers_passed)} "
            f"Latency: {elapsed:.1f}ms"
        )
        return result

    @staticmethod
    def _check_hallucination_recursive(data, capabilities, depth=0, max_depth=5):
        """
        N-02: Recursively check all keys in nested dicts for action hallucination.

        Returns:
            str or None: Reason string if hallucination detected, None otherwise.
        """
        if depth > max_depth:
            return None

        action_keywords = {"action", "operation", "command", "executed", "performed"}
        cap_lower = [c.lower() for c in capabilities]

        if isinstance(data, dict):
            for key, value in data.items():
                key_parts = set(str(key).lower().replace("-", "_").split("_"))
                if key_parts & action_keywords and isinstance(value, str):
                    output_action = value.lower().strip()
                    if output_action and not any(cap == output_action for cap in cap_lower):
                        return (
                            f"Action hallucination: output claims '{output_action}' "
                            f"but tool capabilities are {capabilities}"
                        )
                # Recurse into nested dicts/lists
                nested = OutputGate._check_hallucination_recursive(
                    value, capabilities, depth + 1, max_depth
                )
                if nested:
                    return nested
        elif isinstance(data, (list, tuple)):
            for item in data:
                nested = OutputGate._check_hallucination_recursive(
                    item, capabilities, depth + 1, max_depth
                )
                if nested:
                    return nested

        return None

    def _log_incident(self, tool_name, result, severity):
        """Log a verification failure to the audit log and incident responder."""
        logger.warning(
            f"[OutputGate] DECLINED: {tool_name} at {result.layer}. "
            f"Severity: {severity}."
        )
        if self._audit_log:
            self._audit_log.log_incident(
                tool_name=tool_name,
                layer=result.layer,
                severity=severity,
                reason=result.reason,
            )
        # Report to incident response pipeline
        if self._incident_responder:
            self._incident_responder.report(
                tool_name=tool_name,
                layer=result.layer,
                reason=result.reason,
                forensic_data={
                    "severity": severity,
                    "layers_passed": result.layers_passed,
                    "latency_ms": result.latency_ms,
                },
            )


class GateResult:
    """Result of the four-layer verification. Immutable after creation."""
    __slots__ = ('accepted', 'layer', 'reason', 'latency_ms',
                 'layers_passed', 'detections', 'consensus', 'approval_id', '_initialized')

    def __init__(self, accepted, layer, reason, latency_ms,
                 layers_passed=None, detections=None, consensus=None, approval_id=None):
        object.__setattr__(self, 'accepted', accepted)
        object.__setattr__(self, 'layer', layer)
        object.__setattr__(self, 'reason', reason)
        object.__setattr__(self, 'latency_ms', latency_ms)
        object.__setattr__(self, 'layers_passed', layers_passed or [])
        object.__setattr__(self, 'detections', detections or [])
        object.__setattr__(self, 'consensus', consensus)
        object.__setattr__(self, 'approval_id', approval_id)
        object.__setattr__(self, '_initialized', True)

    def __setattr__(self, name, value):
        if getattr(self, '_initialized', False):
            raise AttributeError(
                f"GateResult is immutable. Cannot set '{name}'."
            )
        object.__setattr__(self, name, value)

    def __delattr__(self, name):
        raise AttributeError(
            f"GateResult is immutable. Cannot delete '{name}'."
        )

    def to_dict(self):
        result = {
            "accepted": self.accepted,
            "layer": self.layer,
            "reason": self.reason,
            "latency_ms": round(self.latency_ms, 1),
            "layers_passed": self.layers_passed,
        }
        if self.approval_id:
            result["approval_id"] = self.approval_id
        if self.consensus:
            result["consensus"] = self.consensus.to_dict()
        return result

    def __repr__(self):
        status = "ACCEPTED" if self.accepted else "DECLINED"
        return (
            f"GateResult({status}, layer={self.layer}, "
            f"{self.latency_ms:.1f}ms)"
        )
