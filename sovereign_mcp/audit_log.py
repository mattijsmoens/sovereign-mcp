"""
AuditLog — Hash-Chained Tamper-Evident Logging.
=================================================
Records passed to this logger are linked by a SHA-256 chain and a local
head file. Protect both files. This is not a signature or a remote witness.

Part of Phase 7: Incident Response Pipeline.
"""

from contextlib import contextmanager
import tempfile
import hashlib
import hmac
import json
import time
import uuid
import os
import threading
import logging

logger = logging.getLogger(__name__)


class AuditLog:
    """
    Append-only, hash-chained audit log.

    Each entry is chained to the previous via SHA-256 hash.
    The log can be verified for tampering at any time.
    Thread-safe via lock.
    """

    def __init__(self, log_file=None):
        """
        Args:
            log_file: Optional file path for persistent storage.
                      If None, log is in-memory only.
        """
        self._entries = []
        self._last_hash = "0" * 64  # Genesis hash
        self._lock = threading.RLock()
        self._log_file = os.fsdecode(log_file) if log_file is not None else None
        if log_file is not None and not self._log_file.strip():
            raise ValueError("A persistent audit needs a file name.")
        self._snapshot = None
        self._healthy = True

        if log_file:
            os.makedirs(os.path.dirname(log_file) or ".", exist_ok=True)
            # Resume the existing chain. Without this, a restarted process
            # began again from the genesis hash, so every entry written after
            # a restart claimed previous_hash = 000...0 and silently broke
            # chain continuity - and verify_chain() on a fresh AuditLog had no
            # entries to check, so it reported an untouched (True, None) over
            # a log it had never read.
            self._load_existing()

    @contextmanager
    def _exclusive(self):
        """Serialize cooperating writers across processes on a local filesystem."""
        if not self._log_file:
            yield
            return
        lock_path = self._log_file + ".lock"
        with open(lock_path, "a+b") as lock:
            if os.name == "nt":
                import msvcrt
                if not lock.tell():
                    lock.write(b"\0")
                    lock.flush()
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            else:
                import fcntl
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                if os.name == "nt":
                    lock.seek(0)
                    msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(lock.fileno(), fcntl.LOCK_UN)

    def _snapshot_key(self):
        try:
            state = os.stat(self._log_file)
            return state.st_ino, state.st_size, state.st_mtime_ns
        except FileNotFoundError:
            return None

    def _sync(self):
        """Validate first, then adopt the latest committed chain under the file lock."""
        key = self._snapshot_key()
        if self._snapshot == key and self._entries:
            return not self._check_head_anchor(self._entries)
        entries = self._read_entries_from_disk()
        if entries is None or not self._validate(entries, True)[0]:
            return False
        # A writer that has seen a longer history must never silently rewind.
        if len(entries) < len(self._entries):
            return False
        if self._entries and entries[len(self._entries) - 1]["entry_hash"] != self._last_hash:
            return False
        self._entries = entries
        self._last_hash = entries[-1]["entry_hash"] if entries else "0" * 64
        self._snapshot = key
        return True

    def _load_existing(self):
        try:
            with self._exclusive():
                self._healthy = self._sync()
        except (OSError, ValueError, TypeError, RecursionError):
            self._healthy = False
        if not self._healthy:
            logger.error("Audit log unavailable or incomplete. Preserving existing files.")

    @property
    def healthy(self):
        return self._healthy

    def log_incident(self, tool_name, layer, severity, reason,
                     tool_output=None, input_params=None):
        """
        Log a verification incident.

        Args:
            tool_name: Name of the tool involved.
            layer: Which verification layer caught it.
            severity: CRITICAL, HIGH, MEDIUM, or LOW.
            reason: Human-readable reason for the incident.
            tool_output: Optional captured tool output.
            input_params: Optional captured input parameters.

        Returns:
            str: Unique incident ID (UUID).
        """
        incident_id = str(uuid.uuid4())
        now = time.time()
        entry = {
            "incident_id": incident_id,
            "timestamp": now,
            "timestamp_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "tool_name": tool_name,
            "layer": layer,
            "severity": severity,
            "reason": reason,
            "type": "incident",
        }

        if tool_output is not None:
            # Truncate before serialization to avoid invalid JSON from mid-string cuts
            output_str = json.dumps(tool_output, default=str)
            if len(output_str) > 10000:
                entry["tool_output"] = output_str[:9990] + '..."'
                entry["tool_output_truncated"] = True
            else:
                entry["tool_output"] = output_str

        if input_params is not None:
            params_str = json.dumps(input_params, default=str)
            if len(params_str) > 5000:
                entry["input_params"] = params_str[:4990] + '..."'
                entry["input_params_truncated"] = True
            else:
                entry["input_params"] = params_str

        return incident_id if self._append(entry) else None

    def log_verification(self, tool_name, accepted, layer, latency_ms, reason="", *,
                         request_id=None):
        """
        Log a verification result (both accepts and declines).

        Args:
            tool_name: Tool name.
            accepted: Whether the verification passed.
            layer: Final layer reached.
            latency_ms: Total verification latency.
            reason: Optional reason string. Avoid sensitive details.
            request_id: Optional application-generated correlation ID.

        Returns True only after a successful append.
        """
        now = time.time()
        entry = {
            "timestamp": now,
            "timestamp_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "tool_name": tool_name,
            "accepted": accepted,
            "layer": layer,
            "latency_ms": round(latency_ms, 1),
            "reason": reason,
            "type": "verification",
        }
        if request_id is not None:
            if not isinstance(request_id, str) or not request_id.strip():
                raise ValueError("request_id must be a nonempty string")
            entry["request_id"] = request_id
        return self._append(entry)

    def _append(self, entry):
        with self._lock:
            if not self._healthy:
                return False
            try:
                with self._exclusive():
                    if self._log_file and not self._sync():
                        raise ValueError("Invalid persisted chain")
                    entry["previous_hash"] = self._last_hash
                    data = json.dumps(entry, sort_keys=True, separators=(",", ":"), allow_nan=False)
                    entry["entry_hash"] = hashlib.sha256(data.encode("utf-8")).hexdigest()
                    if self._log_file:
                        encoded = json.dumps(entry, sort_keys=True, separators=(",", ":"))
                        fd = os.open(self._log_file, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
                        with os.fdopen(fd, "a", encoding="utf-8") as handle:
                            handle.write(encoded + "\n")
                            handle.flush()
                            os.fsync(handle.fileno())
                        self._write_head_anchor(len(self._entries) + 1, entry["entry_hash"])
                        self._snapshot = self._snapshot_key()
                    self._entries.append(entry)
                    self._last_hash = entry["entry_hash"]
                    return True
            except (OSError, ValueError, TypeError, RecursionError):
                # If anchor replacement failed after the data write, retain that
                # evidence and refuse more writes until the operator reconciles it.
                self._healthy = False
                logger.error("Audit append failed. Check log storage and head file.")
                return False

    def verify_chain(self, from_disk=True):
        """Return (intact, first invalid index). Check persistent storage by default."""
        with self._lock:
            if not from_disk or not self._log_file:
                return self._validate(self._entries, False)
            try:
                with self._exclusive():
                    entries = self._read_entries_from_disk()
                    if entries is None:
                        return False, 0
                    valid, index = self._validate(entries, True)
                    if not valid:
                        return False, index
                    if len(entries) < len(self._entries):
                        return False, len(entries)
                    if self._entries and entries[len(self._entries) - 1]["entry_hash"] != self._last_hash:
                        return False, len(self._entries) - 1
                    return True, None
            except (OSError, ValueError, TypeError, RecursionError):
                return False, 0

    def _validate(self, entries, check_head):
        previous = "0" * 64
        for index, row in enumerate(entries):
            if not isinstance(row, dict) or row.get("previous_hash") != previous:
                return False, index
            data = dict(row)
            recorded = data.pop("entry_hash", None)
            encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False)
            computed = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
            if (not isinstance(recorded, str) or not recorded.isascii()
                    or not hmac.compare_digest(computed, recorded)):
                return False, index
            previous = recorded
        if check_head and self._check_head_anchor(entries):
            return False, len(entries)
        return True, None

    @property
    def _head_file(self):
        return self._log_file + ".head" if self._log_file else None

    def _write_head_anchor(self, count, head_hash):
        """
        Record how long the chain is and what its head is.

        A hash chain alone cannot detect TRUNCATION: deleting entries from the
        end leaves a shorter chain that is still internally consistent, so
        verify_chain() reports it as intact. The anchor gives verification an
        expected length and head to compare against.

        This is not a complete defence. An attacker with write access to both
        files can truncate the log and rewrite the anchor to match. Keeping the
        anchor on separate storage, or shipping entries to an append-only sink,
        is what makes truncation genuinely infeasible.
        """
        temp = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", delete=False,
                                             dir=os.path.dirname(os.path.abspath(self._head_file))) as f:
                temp = f.name
                json.dump({"count": count, "head_hash": head_hash}, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp, self._head_file)
            temp = None
        finally:
            if temp is not None:
                os.unlink(temp)

    @staticmethod
    def _unique(pairs):
        row = {}
        for key, value in pairs:
            if key in row:
                raise ValueError("Duplicate audit field")
            row[key] = value
        return row

    def _check_head_anchor(self, entries):
        """A missing or invalid anchor cannot vouch for a populated log."""
        try:
            with open(self._head_file, encoding="utf-8") as handle:
                anchor = json.load(handle, object_pairs_hook=self._unique)
        except FileNotFoundError:
            return "missing anchor" if entries else None
        except (OSError, ValueError, RecursionError):
            return "unreadable anchor"
        if not isinstance(anchor, dict) or type(anchor.get("count")) is not int:
            return "invalid anchor"
        if not entries or len(entries) != anchor["count"]:
            return "unexpected length"
        if entries[-1].get("entry_hash") != anchor.get("head_hash"):
            return "unexpected head"
        return None

    def _read_entries_from_disk(self):
        try:
            with open(self._log_file, encoding="utf-8") as handle:
                rows = []
                for line in handle:
                    if not line.endswith("\n"):
                        return None
                    rows.append(json.loads(line, object_pairs_hook=self._unique))
                return rows
        except FileNotFoundError:
            return []
        except (OSError, ValueError, RecursionError):
            return None

    def get_incidents(self, severity=None, tool_name=None, limit=100):
        """
        Query incidents with optional filters.

        Args:
            severity: Filter by severity (CRITICAL, HIGH, MEDIUM, LOW).
            tool_name: Filter by tool name.
            limit: Max results to return.

        Returns:
            List of incident entries (most recent first).
        """
        results = []
        for entry in reversed(self._entries):
            if entry.get("type") != "incident":
                continue
            if severity and entry.get("severity") != severity:
                continue
            if tool_name and entry.get("tool_name") != tool_name:
                continue
            results.append(dict(entry))  # Return copy to protect hash chain
            if len(results) >= limit:
                break
        return results

    @property
    def entry_count(self):
        return len(self._entries)

    @property
    def last_hash(self):
        return self._last_hash
