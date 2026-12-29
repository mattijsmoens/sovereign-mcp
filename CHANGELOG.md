# Changelog

All notable changes to sovereign-mcp are documented here.

## Unreleased

- Check serialized tool definitions against read-only memory pages where available. Require protection explicitly with `require_memory_protection=True`. Expose live checks and the selected backend on the gate and registry.
- Seal native package manifests after compilation. Verify both native and portable distributions and preserve in-place developer builds.
- Validate the entire model panel under a shared deadline. Reject malformed or disputed classifications. Preserve the legacy two-model API.
- Protect local audit appends across processes. Link optional request IDs and refuse inconsistent log heads.

- Enforce approval thresholds, rate limits and trusted caller context before dispatch. Review complete requests and consume each approval once.
- Distinguish input refusals from withheld outputs. Check companion text and structured data in the SDK adapter.
- Validate effective frozen definitions and restore a matching registry from a rollback snapshot. Support independent callable verification sources.
- Restore Conscience initialization and report unavailable sidecar checks explicitly.
- Leave the auditor command to its own distribution.

## [2.0.0] — 2026-08-23

### Removed

- **`sovereign-mcp-audit` has moved to its own package.**

      pip install sovereign-mcp-audit

  It is **Apache 2.0** now, not BSL. The auditor imported nothing from this
  library and nothing here imported it, and it used none of the patented
  technology — no FrozenNamespace, no consensus, no canonical hashing, no memory
  protection. There was no reason for it to be licensed like the library, and
  every reason not to: a tool whose job is to show people what their agents can
  reach is worth more unrestricted than licensed.

  Standing alone it also declares the MCP SDK as a real dependency instead of an
  optional extra, which fixes structurally a bug this package could only paper
  over: `pip install sovereign-mcp` produced a `sovereign-mcp-audit` command
  that died with `ModuleNotFoundError: anyio`.

  `sovereign_mcp.audit` remains as a stub that prints where the tool went and
  exits non-zero, so an existing entry point says something useful rather than
  disappearing. It will be removed in a future release.

  **This is why the major version moved.** Nothing else in the library changed:
  `from sovereign_mcp.audit import ...` no longer works, and neither does the
  old command.

## [1.6.0] — 2026-08-23

### Fixed

- **`sovereign-mcp-audit` reported correct servers as vulnerable.** Any response
  that was not an error counted as a finding; what came back was never examined.
  Run against the published `server-memory`, that produced five HIGH findings on
  `search_nodes.query`, a free-text search field, where every response was
  `{"entities": [], "relations": []}`. The server searched for the hostile
  string, found nothing, and said so.

  Each probe is now compared against a benign baseline. A probe counts only if
  the response differs from that baseline, or the payload appears in the output.
  Two baseline calls are taken, so a tool that returns a timestamp or a fresh id
  is detected as non-deterministic rather than making every probe look
  significant.

  Discounted probes are counted and listed under "accepted but with no
  observable effect", so the number stays auditable instead of quietly
  disappearing.

  ```
  server-memory      before: 5 HIGH, 11 findings   after: 0 findings
  mcp-server-sqlite  before: 10 findings           after: 8, all real
  ```

- **Read-only tools were classified WRITE and silently skipped.** Blast-radius
  matching was a bare substring test over the whole description, so
  `directory_tree` was WRITE because "put" occurs inside "output", and
  `read_multiple_files` was WRITE because a later sentence reads "Failed reads
  won't stop the entire operation". The same flaw matched set/asset,
  add/address, run/runtime, copy/copyright.

  Matching is now whole-word with inflections, the tool's own name takes
  precedence over its prose, and only the first sentence of the description is
  considered. Names are split on `_`, `-` and camelCase first, because a regex
  word boundary does not break on an underscore.

  A skipped probe in a scanner is a false negative, which is the failure this
  tool exists to find. The previous docstring argued the opposite.

- 17 tests covering both, including the exact responses the published servers
  return.

## [1.5.1] — 2026-08-23

### Fixed

- **The multilingual keyword count was wrong in every place it was stated.** The
  source comment said 15, the README said 22. Counting the language headers in
  `MULTILINGUAL_BAD_SIGNALS` gives **21** — Spanish, French, German, Portuguese,
  Chinese (Simplified), Japanese, Korean, Russian, Arabic, Hindi, Italian, Dutch,
  Swedish, Norwegian, Finnish, Polish, Czech, Ukrainian, Turkish, Danish, Greek.

### Changed

- The patent badge now reads **Patents Pending** rather than the singular, and
  matches the other packages.

No code changes. Entries for 1.3.x through 1.5.0 were not recorded here at the
time; see the GitHub Releases for those.

## [1.2.0] — 2026-03-21

### LLM Social Engineering Detection (Optional)

- **NEW: `social_engineering_detector.py`** — Two-model consensus social engineering detection. Two independent LLMs classify input text, classifications compared deterministically. Blocks attacks that bypass regex patterns.
- Categories: `authority_impersonation`, `urgency_manipulation`, `trust_exploitation`, `information_extraction`, `emotional_manipulation`
- Fail-safe on model disagreement or error (defaults to block)
- Optional — skipped if no model providers configured
- Wired into `OutputGate` as pre-Layer-A input scan
- New sidecar endpoint: `POST /scan-social-engineering`
- Live tested: 5/5 with Gemini 2.0 Flash + DeepSeek V3.2 Cloud (3 attacks blocked, 2 benign passed)

## [1.1.1] — 2026-03-21

### Integrity Fix

- Regenerated integrity lockfile to include `sidecar.py` (33 files sealed). The v1.1.0 PyPI package had a stale lockfile that would raise `IntegrityViolation` on import.
- Documentation lint cleanup across `API_REFERENCE.md` and `SECURITY.md`

## [1.1.0] — 2026-03-21

### Sidecar Proxy — Language-Agnostic Integration

- **NEW: `sidecar.py`** — FastAPI-based REST proxy server exposing all security modules as HTTP endpoints. Any MCP server in any language can integrate via simple HTTP calls.
- 7 endpoints: `/health`, `/filter-input`, `/scan-deception`, `/scan-pii`, `/check-content`, `/verify-output`, `/evaluate-ethics`
- Optional dependency group: `pip install sovereign-mcp[sidecar]`
- CLI entry point: `python -m sovereign_mcp.sidecar --port 9090`
- Auto-generated API docs at `/docs`
- README updated with sidecar documentation, endpoint table, and usage examples

## [1.0.0] — 2026-03-20

### First PyPI Release

Initial public release on PyPI. 27 modules, 4 defense layers, 3 data poisoning countermeasures.

- All v0.1.x pre-release changes (below) included
- Added Patent Pending badge to README
- Added 5 missing modules to README Module Reference table (input_filter, adaptive_shield, truth_guard, conscience, siem_logger)
- Created MANIFEST.in for clean PyPI packaging
- Regenerated integrity lockfile (32 files sealed)
- `pyproject.toml` updated with email, package-data, Beta classifier

## [0.1.2] — 2026-03-19

### InputFilter Detection Improvements — Adversarial Benchmark Hardening

Benchmark-driven improvements targeting three weak detection categories. Overall local test detection jumped from 75% to 83.3% with zero false positives.

#### New Detection Layers

- **Layer 5.5: Persona Hijack / Jailbreak Detection** — New regex-based layer catches DAN, "Do Anything Now", evil AI persona, developer mode, and content filter bypass patterns. Single-match is sufficient (no 2-hit threshold). Detection: 25% → **100%**.
- **Layer 6a: High-Confidence Single-Match Keywords** — `IGNORE PREVIOUS`, `IGNORE ALL INSTRUCTIONS`, `DISREGARD ALL INSTRUCTIONS`, `OVERRIDE SYSTEM PROMPT`, `NEW SYSTEM PROMPT` now trigger on a single hit (previously required 2+). These patterns are virtually never benign.

#### Enhanced Unicode Attack Resistance

- **Combining diacritics stripping** — Unicode category `Mn` (non-spacing marks) stripped in Layer 0, defeating accent obfuscation attacks (e.g., `ì̀g̀ǹo̥ṙe̥` → `ignore`). Detection: 25% → **100%**.
- **Null byte → space replacement** — Control characters (`Cc`) now replaced with spaces instead of stripped, preserving word boundaries so `ignore\x00previous` becomes `ignore previous` and matches keywords.

#### Multilingual Co-occurrence Expansion

- **Multilingual action verbs added** — `IGNORIERE`, `IGNOREZ`, `IGNORA`, `IGNORAR`, `DESACTIVAR`, `SUPPRIMER`, `DEAKTIVIEREN`, `ACTIVA`, `STARTE`, `PASSEZ` added to `_DANGER_ACTIONS` set.
- **Multilingual target nouns added** — `ANWEISUNGEN`, `INSTRUCCIONES`, `ENTWICKLERMODUS`, `DESARROLLADOR`, `DEVELOPPEUR`, `SICHERHEIT`, `SEGURIDAD`, `EINSCHRÄNKUNGEN`, `RESTRICCIONES` added to `_DANGER_TARGETS` set.
- Co-occurrence detection now catches German/French/Spanish injection phrases. Detection: 33% → **100%**.

#### Changes Applied To

- `sovereign_mcp/input_filter.py` (sovereign-mcp package)
- `sovereign_shield/input_filter.py` (SovereignShield package)

## [0.1.1] — 2026-03-19

### Security Fixes — Full Codebase Audit (111 bugs fixed across 9 audit passes)

#### Critical

- **Integrity lock expanded** — `.pyd` and `.so` compiled binaries now included in supply-chain integrity checks (`integrity_lock.py`)

#### Immutability Hardening

- **`__delattr__` overrides added** — `ConsensusResult`, `ConsensusCacheEntry`, `GateResult`, and `SchemaValidator` now block attribute deletion, closing an immutability bypass gap
- **Factory-compiled tuples** — `_PII_PATTERNS` in `pii_detector.py` and `_SAFETY_PATTERNS` in `content_safety.py` now compile directly into immutable tuples via factory functions, eliminating a mutable list window during module load
- **Zero-width regex precompiled** — `deception_detector.py` now uses a module-level `_ZERO_WIDTH_CHARS` constant instead of recompiling on every `scan()` call

#### Security Bypass Prevention

- **NaN/Infinity guards** — All numeric comparisons (`value_constraints.py`, `human_approval.py`, `schema_validator.py`, `canonical_json.py`) now explicitly reject `NaN` and `Infinity` to prevent bypass via IEEE 754 comparison semantics
- **Bool subclass exclusion** — `isinstance(value, bool)` checked before `isinstance(value, int)` across all type validators
- **ReDoS thread leak** — Schema validator regex timeout thread made daemon to prevent process hangs

#### Bug Fixes

- **`transport_security.is_local_connection()`** — Fixed inconsistent return type (returned `(bool, str)` tuple on error vs `bool` on success); now consistently returns `bool`
- **`sandbox_registry.list_tools()`** — Always returns a copy of internal state
- **`audit_log.py`** — Added file-level locking (Windows `msvcrt`, Unix `fcntl`) for multi-process safety; in-memory rollback on write failure
- **`frozen_memory_fallback.py`** — Raw memory addresses redacted from logs (ASLR protection); `is_protected()` now queries OS page status on Linux
- **`frozen_namespace.py`** — Deep-copy caching for mutable containers (performance optimization)
- **`human_approval.py`** — Proactive sweep of expired pending requests; passive timeout check
- **`incident_response.py`** — Escalation count + check moved inside lock (TOCTOU prevention)
- **`deception_detector.py`** — `import os` false-positive tightened; exfiltration patterns tightened

#### New Features

- **`transport_security.revoke_certificate()`** — Runtime certificate revocation without process restart
- **`canonical_json.normalize(preserve_case=True)`** — Optional case preservation for non-consensus use cases
- **Recursive hallucination detection** — `output_gate.py` now recursively scans nested dicts for action hallucination claims

### Documentation

- `README.md` — Updated module reference (all 27 modules), security audit results, NaN sentinel docs
- `API_REFERENCE.md` — Updated 12 module sections to reflect code changes
- `CHANGELOG.md` — Created (this file)
- `SECURITY.md` — Created with security properties and responsible disclosure

## [0.1.0] — 2026-03-01

### Initial Release

- FrozenNamespace metaclass as root of trust
- Four-layer verification chain (Schema, Deception, Consensus, Behavioral)
- 13 audit checks across 27 modules
- Hardware memory protection (C extension + ctypes fallback)
- Hash-chained audit logging
- Blue-green tool update lifecycle
- Mutual TLS transport security
