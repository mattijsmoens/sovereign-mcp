"""
HumanApproval — Human-in-the-Loop Threshold (Countermeasure 3).
================================================================
Above a frozen value threshold, require human approval before execution.
Below the threshold, automatic execution with all verification layers.

The threshold is frozen in FrozenNamespace. The agent cannot raise its
own approval limit. The timeout defaults to DECLINE, not APPROVE.
If the operator is unavailable, nothing happens. Fail-safe.
"""

import time
import json
from dataclasses import dataclass
import math
import uuid
import logging
import threading

logger = logging.getLogger(__name__)


class HumanApprovalChecker:
    """
    Check if an action requires human approval based on frozen thresholds.

    Flow:
        1. Check parameter values against auto_approve_max
        2. If within threshold → auto-approved (still runs all 4 layers)
        3. If above threshold → PAUSED, returns pending result
        4. Caller must obtain human approval and call approve/deny
        5. If timeout expires → auto-DECLINED (fail-safe)
    """

    def __init__(self):
        self.__pending = {}  # request_id -> PendingApproval
        self._lock = threading.Lock()

    def check(self, params, approval_thresholds, *, context=None, approval_id=None):
        """Pause for human review or consume permission for this exact request.

        The trusted caller supplies the approval ID after a human decision.
        Never take one from the model's arguments.
        """
        self._sweep_expired()
        if not isinstance(params, dict):
            return False, "Approval checks need input parameters.", None
        if not approval_thresholds:
            return (False, "Unexpected approval ID.", None) if approval_id is not None else (
                True, "No approval thresholds defined.", None)

        reasons, timeouts = [], []
        for field, conditions in approval_thresholds.items():
            value = params.get(field)
            if type(value) not in (int, float) or not math.isfinite(value):
                return False, f"Approval field '{field}' is not a valid finite number.", None
            limit = conditions.get("auto_approve_max")
            if limit is None or value > limit:
                reasons.append(field)
                timeouts.append(conditions.get("timeout_seconds", 300))

        if not reasons:
            return (False, "Unexpected approval ID.", None) if approval_id is not None else (
                True, "All values within auto-approve thresholds.", None)

        try:
            request = json.dumps({"params": params, "thresholds": approval_thresholds,
                                  "context": context, "fields": reasons},
                                 sort_keys=True, allow_nan=False, separators=(",", ":"))
        except (ValueError, TypeError, RecursionError):
            return False, "Approval requires a JSON request.", None

        with self._lock:
            now = time.monotonic()
            if approval_id is not None:
                pending = self.__pending.get(approval_id) if isinstance(approval_id, str) else None
                if not pending or pending.expires_at <= now or not pending.approved:
                    return False, "Approval missing, unresolved, expired or consumed.", None
                if pending.request != request:
                    return False, "Approval is bound to another request.", None
                del self.__pending[approval_id]
                return True, "Human approval consumed.", None

            pending_id = "approval_" + uuid.uuid4().hex
            self.__pending[pending_id] = PendingApproval(request, now + min(timeouts))
        return False, "Human approval required before execution.", pending_id

    def pending_requests(self):
        """Return copies to a trusted reviewer. Tool parameters may contain sensitive data."""
        self._sweep_expired()
        with self._lock:
            return {key: json.loads(item.request) for key, item in self.__pending.items()
                    if not item.approved}

    def approve(self, pending_id):
        """Approve once. A matching call must still consume the grant before expiry."""
        with self._lock:
            pending = self.__pending.get(pending_id)
            if not pending or pending.approved:
                return False, "Request missing or already approved."
            if time.monotonic() >= pending.expires_at:
                del self.__pending[pending_id]
                return False, "Approval timeout. Auto-declined."
            pending.approved = True
            return True, "Approved by human operator."

    def deny(self, pending_id):
        """Decide a pending request once, even if another reviewer approves."""
        with self._lock:
            pending = self.__pending.get(pending_id)
            if not pending or pending.approved:
                return False, "Request missing or already approved."
            del self.__pending[pending_id]
            if time.monotonic() >= pending.expires_at:
                return False, "Approval timeout. Auto-declined."
            return True, "Denied by human operator."

    def revoke(self, pending_id):
        """Cancel an approved grant before the matching call consumes it."""
        with self._lock:
            pending = self.__pending.get(pending_id)
            if not pending or not pending.approved:
                return False, "No unconsumed grant."
            del self.__pending[pending_id]
            if time.monotonic() >= pending.expires_at:
                return False, "Grant expired."
            return True, "Grant revoked."

    def check_timeout(self, pending_id):
        """Return (expired or resolved, reason, already resolved)."""
        with self._lock:
            pending = self.__pending.get(pending_id)
            if not pending:
                return True, "Request already resolved.", True
            remaining = pending.expires_at - time.monotonic()
            if remaining <= 0:
                del self.__pending[pending_id]
                return True, "Timeout expired. Auto-DECLINED.", False
            if pending.approved:
                return True, "Request approved.", True
            return False, f"Still pending. {remaining:.0f}s remaining.", False

    def _sweep_expired(self):
        now = time.monotonic()
        with self._lock:
            expired = [key for key, item in self.__pending.items() if item.expires_at <= now]
            for key in expired:
                del self.__pending[key]


@dataclass
class PendingApproval:
    """Canonical JSON prevents changes to a request after it was submitted."""
    request: str
    expires_at: float
    approved: bool = False
