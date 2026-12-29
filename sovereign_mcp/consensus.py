"""Layer C compares structured responses from two or more providers.

All configured models must return valid, matching normalized data. The
comparison is deterministic. A match does not establish factual accuracy,
model independence or reproducibility of inference.
"""

import copy
from concurrent.futures import Future
import hmac
import math
import threading
import json
import time
import logging
from sovereign_mcp.canonical_json import canonical_hash, hashes_match, canonical_dumps

from sovereign_mcp.schema_validator import SchemaValidator

logger = logging.getLogger(__name__)
_SLOTS = threading.BoundedSemaphore(32)


def _unique(items):
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("Duplicate response key")
        result[key] = value
    return result


def _validate_json(value):
    """Only finite JSON data may be submitted for structured comparison."""
    if isinstance(value, dict):
        fields = set()
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("Expected text keys")
            field = key.strip().lower()
            if not field or field in fields:
                raise ValueError("Ambiguous response key")
            fields.add(field)
            _validate_json(item)
    elif isinstance(value, list):
        for item in value:
            _validate_json(item)
    elif type(value) is float:
        if not math.isfinite(value):
            raise ValueError("Expected a finite number")
    elif value is not None and type(value) not in (str, bool, int):
        raise ValueError("Expected JSON data")


def _parse_document(text):
    """Allow a single JSON document with optional outer Markdown fences."""
    text = text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if (len(lines) < 3 or lines[0].strip().lower() not in ("```", "```json")
                or lines[-1].strip() != "```"):
            raise ValueError("Invalid response wrapper")
        text = "\n".join(lines[1:-1])
    output = json.loads(text, object_pairs_hook=_unique)
    _validate_json(output)
    if not isinstance(output, dict) or not output:
        raise ValueError("Expected a nonempty structured document")
    return output


def _submit(deadline, function, *args):
    """Bound waiting and outstanding calls, including uncooperative providers."""
    remaining = deadline - time.monotonic()
    if remaining <= 0 or not _SLOTS.acquire(timeout=remaining):
        raise TimeoutError
    future = Future()

    def worker():
        try:
            if time.monotonic() >= deadline:
                raise TimeoutError
            future.set_result(function(*args))
        except BaseException as exc:
            # Do not expose provider response bodies or credentials in failures.
            future.set_exception(RuntimeError(type(exc).__name__))
        finally:
            _SLOTS.release()

    try:
        threading.Thread(target=worker, daemon=True).start()
    except Exception:
        _SLOTS.release()
        raise
    return future



class ModelProvider:
    """
    Abstract base for LLM model providers.

    Implement this for each model backend (OpenAI, Gemini, Ollama, etc.)
    model_id and temperature are read-only after init.
    """

    def __init__(self, model_id, temperature=0):
        """
        Args:
            model_id: Identifier for the model (e.g., "gpt-4", "claude-3").
            temperature: Must be 0 for consensus (frozen at registration).

        Raises:
            ValueError: If temperature is not 0.
        """
        if type(temperature) not in (int, float) or temperature != 0:
            raise ValueError(
                f"ModelProvider requires temperature=0 for deterministic consensus. "
                f"Got temperature={temperature} for model '{model_id}'."
            )
        self.__model_id = model_id
        self.__temperature = temperature

    @property
    def model_id(self):
        return self.__model_id

    @property
    def temperature(self):
        return self.__temperature

    def extract_structured(self, content, schema):
        """
        Extract structured JSON from content according to schema.

        Args:
            content: Raw content to process (tool output or verification source).
            schema: Frozen output schema dict defining fields, types, constraints.

        Returns:
            dict: Structured JSON matching the schema.

        Raises:
            NotImplementedError: Subclasses must implement.
        """
        raise NotImplementedError("Subclasses must implement extract_structured()")


class MockModelProvider(ModelProvider):
    """
    Mock provider for testing. Returns a fixed response.
    """

    def __init__(self, model_id="mock", response=None):
        super().__init__(model_id, temperature=0)
        self._response = response or {}

    def set_response(self, response):
        """Set the response this mock will return."""
        self._response = response

    def extract_structured(self, content, schema):
        return self._response


def _response_format(schema, strict):
    """Translate the field map into a closed object for Chat Completions."""
    if not strict:
        return {"type": "json_object"}
    if not isinstance(schema, dict) or not schema:
        raise ValueError("Strict mode requires a nonempty field schema")

    def translate(spec):
        if not isinstance(spec, dict):
            raise ValueError("Expected a field definition")
        kind = spec.get("type")
        if kind not in ("string", "boolean", "integer", "number", "array"):
            raise ValueError("Use typed primitive fields or typed arrays in strict mode")
        result = {"type": kind}
        if kind == "array":
            result["items"] = translate(spec.get("items"))
        # Provider support varies. Local checks (including alpha_only and
        # Python patterns) remain authoritative regardless of generation mode.
        for key, wire_key in (
            ("min", "minimum"), ("max", "maximum"), ("enum", "enum"),
            ("min_length", "minLength"), ("max_length", "maxLength"),
            ("max_items", "maxItems"),
        ):
            if key in spec:
                result[wire_key] = copy.deepcopy(spec[key])
        # Strict providers require all properties. Optional fields can be null.
        if spec.get("required", True) is False:
            return {"anyOf": [result, {"type": "null"}]}
        return result

    properties = {name: translate(spec) for name, spec in schema.items()}
    document = {"type": "object", "properties": properties,
                "required": list(properties), "additionalProperties": False}
    return {"type": "json_schema", "json_schema": {
        "name": "extraction", "strict": True, "schema": document,
    }}


class OpenRouterMCPProvider(ModelProvider):
    """OpenRouter provider for structured consensus."""

    def __init__(self, model_id, api_key, enforce_grammar=False):
        super().__init__(model_id, temperature=0)
        self.api_key = api_key
        self.enforce_grammar = enforce_grammar

    def extract_structured(self, content, schema, system_prompt=None):
        # Imported lazily so the core package stays stdlib-only. Only the
        # HTTP-backed providers need `requests`.
        import requests

        url = "https://openrouter.ai/api/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json"
        }

        if not system_prompt:
            prompt = f"Return ONLY valid JSON matching this schema:\n{json.dumps(schema, indent=2)}\n\nData:\n{content}"
        else:
            prompt = f"{system_prompt}\n\nData:\n{content}\n\nReturn ONLY valid JSON matching this schema:\n{json.dumps(schema, indent=2)}"

        payload = {
            "model": self.model_id,
            "temperature": 0,
            "messages": [{"role": "user", "content": prompt}]
        }

        payload["response_format"] = _response_format(schema, self.enforce_grammar)
        response = requests.post(url, headers=headers, json=payload, timeout=30,
                                 allow_redirects=False)
        if response.status_code != 200:
            raise RuntimeError(f"OpenRouter HTTP {response.status_code}")

        data = response.json()
        return _parse_document(data["choices"][0]["message"]["content"])


class LocalMCPProvider(ModelProvider):
    """Provider for a configured OpenAI-compatible endpoint, local by default."""

    def __init__(self, model_id, base_url="http://localhost:11434/v1", enforce_grammar=False):
        super().__init__(model_id, temperature=0)
        self.base_url = base_url
        self.enforce_grammar = enforce_grammar

    def extract_structured(self, content, schema, system_prompt=None):
        # Imported lazily so the core package stays stdlib-only.
        import requests

        url = f"{self.base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}

        if not system_prompt:
            prompt = f"Return ONLY valid JSON matching this schema:\n{json.dumps(schema, indent=2)}\n\nData:\n{content}"
        else:
            prompt = f"{system_prompt}\n\nData:\n{content}\n\nReturn ONLY valid JSON matching this schema:\n{json.dumps(schema, indent=2)}"

        payload = {
            "model": self.model_id,
            "temperature": 0,
            "messages": [{"role": "user", "content": prompt}]
        }

        payload["response_format"] = _response_format(schema, self.enforce_grammar)
        response = requests.post(url, headers=headers, json=payload, timeout=30,
                                 allow_redirects=False)
        if response.status_code != 200:
            raise RuntimeError(f"Local provider HTTP {response.status_code}")

        data = response.json()
        return _parse_document(data["choices"][0]["message"]["content"])


class ConsensusVerifier:
    """
    Require all configured models to agree on a valid structured result.

    Usage:
        verifier = ConsensusVerifier(
            model_a=OpenAIProvider("gpt-4"),
            model_b=OllamaProvider("llama3"),
        )
        result = verifier.verify(tool_output, frozen_schema)
    """

    def __init__(self, model_a, model_b=None, consensus_models=None, *, timeout=30.0):
        """
        Args:
            model_a: Primary model provider (ModelProvider subclass).
            model_b: Verifier model provider (ModelProvider subclass).
            consensus_models: Additional providers. Every provider must agree.
            timeout: Total wait for the source and all model responses, in seconds.

        Raises:
            ValueError: If models are not diverse, or if temperature != 0.
        """
        if (type(timeout) not in (int, float) or not math.isfinite(timeout)
                or timeout <= 0 or timeout > threading.TIMEOUT_MAX):
            raise ValueError("Consensus timeout must be a positive finite duration")
        self.timeout = float(timeout)
        providers = [model_a]
        if model_b is not None:
            providers.append(model_b)
        if consensus_models is not None:
            providers.extend(consensus_models)
        if len(providers) < 2:
            raise ValueError("Consensus requires at least two models.")
        self._providers = tuple(providers)
        model_ids = [getattr(m, "model_id", None) for m in providers]
        if any(not isinstance(n, str) or not n.strip() for n in model_ids):
            raise ValueError("Each model needs a nonempty identifier")
        if len(set(n.strip().casefold() for n in model_ids)) != len(providers):
            raise ValueError("Consensus requires different models.")
        if len({id(m) for m in providers}) != len(providers):
            raise ValueError("Consensus requires distinct provider instances.")
        self._model_ids = tuple(model_ids)
        if not all(callable(getattr(m, "extract_structured", None)) for m in providers):
            raise ValueError("Each model must support structured extraction")
        for m in self.models:
            if type(m.temperature) not in (int, float) or m.temperature != 0:
                raise ValueError(
                    "CONSENSUS INTEGRITY VIOLATION: All models must use temperature=0. "
                    f"Model {m.model_id} has temperature={m.temperature}. "
                    "Temperature > 0 causes random output = false rejections."
                )

        self._model_a = self.models[0]
        self._model_b = self.models[1]

        logger.info("[Consensus] Initialized with %d models", len(providers))

    @property
    def models(self):
        return self._providers

    def verify(self, tool_output, frozen_schema, verification_source=None):
        """
        Require a valid structured response and unanimous agreement from the full panel.

        Args:
            tool_output: Raw output from the MCP tool.
            frozen_schema: Frozen output schema from registry.
            verification_source: Optional independent data source for the
                verifier models (Countermeasure 2). If None, every model reads
                the same tool_output. Accepts either:

                  * a CALLABLE - invoked with no arguments; its return value is
                    the independent data the verifier models read. This is the
                    form that actually delivers the countermeasure, because the
                    verifiers see data retrieved separately from the tool.

                  * any other value (typically a URL string) - passed to the
                    provider verbatim. NOTE: nothing here fetches it. The
                    provider is then responsible for retrieval, and if it does
                    not perform any, the verifier models receive the URL itself
                    as their content rather than independent data - which does
                    not defeat a poisoned source. Prefer the callable form.

        Returns:
            ConsensusResult with match status, hashes, timing, and model outputs.
        """
        start_time = time.monotonic()
        deadline = start_time + self.timeout
        independent = verification_source is not None

        def failed(reason):
            return ConsensusResult(match=False, reason=reason,
                                   latency_ms=(time.monotonic() - start_time) * 1000,
                                   used_independent_source=independent)

        def collect(future):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            result = future.result(timeout=remaining)
            if time.monotonic() > deadline:
                raise TimeoutError
            return result

        try:
            models = self.models
            if (len(models) < 2 or tuple(m.model_id for m in models) != self._model_ids
                    or any(type(m.temperature) not in (int, float) or m.temperature != 0
                           for m in models)):
                return failed("Model configuration error: panel changed.")
            if not isinstance(frozen_schema, dict):
                return failed("Schema error: expected field definitions.")
            schema = copy.deepcopy(frozen_schema)
            primary = copy.deepcopy(tool_output)
            verified = primary
            if independent:
                source = (collect(_submit(deadline, verification_source))
                          if callable(verification_source) else verification_source)
                if (source is None or isinstance(source, str) and not source.strip()
                        or isinstance(source, (dict, list, tuple, bytes)) and not source):
                    return failed("Verification source error: empty response.")
                verified = copy.deepcopy(source)
        except Exception:
            return failed("Verification source error: unavailable or timed out.")

        def fetch(model, content):
            # One provider cannot alter the schema or the input seen by its peers.
            result = model.extract_structured(copy.deepcopy(content), copy.deepcopy(schema))
            output = copy.deepcopy(result)
            if not isinstance(output, dict) or not output:
                raise ValueError("Empty structured response")
            _validate_json(output)
            if schema:
                if any(not isinstance(spec, dict) or
                       ("type" in spec and spec["type"] not in SchemaValidator._TYPE_MAP)
                       for spec in schema.values()):
                    raise ValueError("Invalid field definition")
                if not SchemaValidator.validate_output(output, schema)[0]:
                    raise ValueError("Output does not fit the frozen schema")
                if any(output.get(key) is None and spec.get("required", True)
                       for key, spec in schema.items()):
                    raise ValueError("Missing required value")
            return output, canonical_hash(output)

        futures, outputs, hashes = [], [], []
        try:
            for index, model in enumerate(models):
                futures.append(_submit(deadline, fetch, model, primary if index == 0 else verified))
            for index, future in enumerate(futures):
                output, digest = collect(future)
                outputs.append(output)
                hashes.append(digest)
        except Exception:
            return failed(f"Model {index + 1} error: invalid, unavailable or timed-out response.")

        # Deterministic comparison: canonical hash match
        base_hash = hashes[0]
        # Constant-time comparison to prevent timing attacks.
        # all() with a generator would short-circuit, so evaluate every
        # comparison before reducing.
        match = all([hmac.compare_digest(base_hash, h) for h in hashes[1:]])
        elapsed = (time.monotonic() - start_time) * 1000

        if match:
            logger.info(
                f"[Consensus] MATCH. Hash: {base_hash[:16]}... "
                f"Latency: {elapsed:.1f}ms"
            )
            reason = "Consensus: hashes match."
        else:
            logger.warning(
                f"[Consensus] MISMATCH. "
                f"Hashes: {[h[:16] + '...' for h in hashes]} "
                f"Latency: {elapsed:.1f}ms"
            )
            reason = (
                f"Consensus MISMATCH: Models produced different data. "
                f"Hashes: {[h[:8] for h in hashes]}"
            )

        return ConsensusResult(
            match=match,
            reason=reason,
            latency_ms=elapsed,
            used_independent_source=verification_source is not None,
            hashes=hashes,
            outputs=outputs
        )


class ConsensusResult:
    """Result of a consensus verification. Immutable after creation."""
    __slots__ = ('match', 'hash_a', 'hash_b', '_output_a', '_output_b',
                 '_hashes', '_outputs',
                 'reason', 'latency_ms', 'used_independent_source', '_initialized')

    def __init__(self, match, hash_a=None, hash_b=None, output_a=None, output_b=None,
                 reason="", latency_ms=0, used_independent_source=False,
                 hashes=None, outputs=None):
        object.__setattr__(self, 'match', match)

        if hashes is None:
            hashes = [hash_a, hash_b] if hash_b else ([hash_a] if hash_a else [])
        if outputs is None:
            outputs = [output_a, output_b] if output_b else ([output_a] if output_a else [])

        object.__setattr__(self, '_hashes', tuple(hashes))
        object.__setattr__(self, '_outputs', copy.deepcopy(tuple(outputs)))

        object.__setattr__(self, 'hash_a', hashes[0] if hashes else hash_a)
        object.__setattr__(self, 'hash_b', hashes[1] if len(hashes) > 1 else hash_b)
        object.__setattr__(self, '_output_a', self._outputs[0] if outputs else copy.deepcopy(output_a))
        object.__setattr__(self, '_output_b', self._outputs[1] if len(outputs) > 1 else copy.deepcopy(output_b))

        object.__setattr__(self, 'reason', reason)
        object.__setattr__(self, 'latency_ms', latency_ms)
        object.__setattr__(self, 'used_independent_source', used_independent_source)
        object.__setattr__(self, '_initialized', True)

    def __setattr__(self, name, value):
        if getattr(self, '_initialized', False):
            raise AttributeError(
                f"ConsensusResult is immutable. Cannot set '{name}'."
            )
        object.__setattr__(self, name, value)

    def __delattr__(self, name):
        raise AttributeError(
            f"ConsensusResult is immutable. Cannot delete '{name}'."
        )

    @property
    def hashes(self):
        return list(self._hashes)

    @property
    def outputs(self):
        return copy.deepcopy(list(self._outputs))

    @property
    def output_a(self):
        return copy.deepcopy(self._output_a)

    @property
    def output_b(self):
        return copy.deepcopy(self._output_b)

    def to_dict(self):
        return {
            "match": self.match,
            "hash_a": self.hash_a,
            "hash_b": self.hash_b,
            "hashes": self.hashes,
            "reason": self.reason,
            "latency_ms": round(self.latency_ms, 1),
            "used_independent_source": self.used_independent_source,
        }

    def __repr__(self):
        status = "MATCH" if self.match else "MISMATCH"
        return f"ConsensusResult({status}, {self.latency_ms:.1f}ms)"
