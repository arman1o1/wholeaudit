# wholeaudit Report: `httpx`

- **Model:** `subq-savant-1.4` (effort: `low`)
- **Packed Scope:** 111 files (14 skipped) | Git log: `True`
- **Usage:** 380,681 prompt tok (380,672 cached), 13,733 output tok (10,181 reasoning), TTFT 2.39s, est. cost **$0.0107**
- **Grounding:** **11/11 findings verified** (100.0% citation match rate)

## Findings

### `WA-001` [MEDIUM] Malformed Digest challenge with an empty value crashes with IndexError instead of ProtocolError (`reliability`, VERIFIED)

DigestAuth._parse_challenge() passes every parsed challenge value through `httpx._utils.unquote()`, which indexes `value[0]` unconditionally. A server can send a syntactically plausible but malformed `WWW-Authenticate: Digest realm=` header, producing an empty value; `unquote("")` then raises `IndexError: string index out of range` rather than the intended `httpx.ProtocolError`. The surrounding code only converts `KeyError` into `ProtocolError`, so callers (e.g. `client.get(..., auth=httpx.DigestAuth(...))`) see an unexpected internal error for attacker-controlled response headers.

**Recommendation:** Make `unquote()` empty-string safe (e.g. `if not value: return value` before indexing), and/or validate challenge values in `_parse_challenge()` and raise `ProtocolError` for empty realm/nonce values.

**Evidence:**
- `httpx/_utils.py:91-92` (`exact`): `return value[1:-1] if value[0] == value[-1] == '"' else value`
- `httpx/_auth.py:238-240` (`exact`): `header_dict[key] = unquote(value)`
- `httpx/_auth.py:251-253` (`exact`): `message = "Malformed Digest WWW-Authenticate header"`

### `WA-002` [MEDIUM] README and docs/index.md still claim Python 3.9+, while the package requires 3.10+ (`doc_drift`, VERIFIED)

`pyproject.toml` sets `requires-python = ">=3.10"` and the 0.29.0 changelog states the minimum supported Python is now 3.10, but both the README and the documentation landing page advertise Python 3.9+. Users on 3.9 will believe the project supports them and hit installation or syntax failures.

**Recommendation:** Update the README and docs/index.md to state Python 3.10+, ideally deriving the statement from the same source as `pyproject.toml`.

**Evidence:**
- `README.md:104-104` (`exact`): `HTTPX requires Python 3.9+.`
- `docs/index.md:148-148` (`exact`): `HTTPX requires Python 3.9+`
- `pyproject.toml:9-9` (`exact`): `requires-python = ">=3.10"`

### `WA-003` [MEDIUM] Dependency documentation lists `sniffio` but the package depends on `anyio` (`doc_drift`, VERIFIED)

The README and docs/index.md dependency sections list `sniffio` for async-library autodetection, but `pyproject.toml` declares `anyio` as a runtime dependency (and `sniffio` is no longer a direct dependency). Anyone reconstructing the environment from the docs, or auditing dependencies, gets a mismatched picture of what HTTPX actually installs.

**Recommendation:** Replace the `sniffio` entry with `anyio` in README.md and docs/index.md (and mention sniffio only if it is genuinely a direct dependency).

**Evidence:**
- `README.md:130-130` (`exact`): `* `sniffio` - Async library autodetection.`
- `docs/index.md:113-113` (`exact`): `* `sniffio` - Async library autodetection.`
- `pyproject.toml:33-33` (`exact`): `"anyio",`

### `WA-004` [MEDIUM] API reference documents removed Response.next()/anext() methods (`doc_drift`, VERIFIED)

docs/api.md lists `.next()` and `.anext()` on `Response`, but these were removed in 0.16.0 in favour of the `next_request` attribute, and `httpx.Response` no longer defines them. Code written from the API reference will fail with AttributeError.

**Recommendation:** Remove `.next()`/`.anext()` from docs/api.md and document `.next_request` (already listed at line 66) as the replacement.

**Evidence:**
- `docs/api.md:81-81` (`exact`): `* `def .next()` - **Response**`
- `docs/api.md:88-88` (`exact`): `* `def .anext()` - **Response**`
- `httpx/_models.py:538-538` (`exact`): `self.next_request: Request | None = None`

### `WA-005` [MEDIUM] API reference documents URL.authority / URL.is_ssl and a copy_with(authority=...) argument that no longer exist (`doc_drift`, VERIFIED)

docs/api.md describes `URL.authority`, `URL.is_ssl`, and `URL.copy_with([scheme], [authority], ...)`. The URL class exposes `netloc` (not `authority`), has no `is_ssl` property (removed in favour of `scheme == "https"`), and `URL.__init__` rejects an `authority` keyword (the allowed set contains `netloc`). The documented API therefore does not match the implementation.

**Recommendation:** Update docs/api.md: replace `.authority` with `.netloc`, drop `.is_ssl`, and change `copy_with` to list valid keywords such as `netloc`, `raw_path`, etc.

**Evidence:**
- `docs/api.md:119-119` (`exact`): `* `.authority` - **str**`
- `docs/api.md:126-126` (`exact`): `* `.is_ssl` - **bool**`
- `docs/api.md:129-129` (`exact`): `* `def .copy_with([scheme], [authority], [path], [query], [fragment])` - **URL**`
- `httpx/_urls.py:79-92` (`exact`): `"netloc": bytes,`

### `WA-006` [MEDIUM] Transports docs use a non-existent `httpx.Mounts` class and a syntactically invalid dict (`doc_drift`, VERIFIED)

The custom-transport example in docs/advanced/transports.md constructs `httpx.Mounts({...})`, but no `Mounts` class is exported by httpx (mounts are passed as a plain mapping to `Client(mounts=...)`). The example dictionary is also missing a comma between the `'http://'` and `'https://'` entries, so the snippet cannot run even if `Mounts` existed.

**Recommendation:** Rewrite the example to use `mounts = {...}` passed via `httpx.Client(mounts=mounts)` (or a transport swap), and add the missing comma.

**Evidence:**
- `docs/advanced/transports.md:190-194` (`exact`): `transport = httpx.Mounts({`
- `docs/advanced/transports.md:191-192` (`exact`): `'http://': HTTPSRedirect()`
- `httpx/_client.py:652-652` (`exact`): `mounts: None | (typing.Mapping[str, BaseTransport | None]) = None,`

### `WA-007` [MEDIUM] Custom transport example documents the pre-0.18 handle_request signature (`doc_drift`, VERIFIED)

docs/advanced/transports.md shows a `BaseTransport` subclass implementing `handle_request(self, method, url, headers, stream, extensions)` and returning a `(status, headers, stream, extensions)` tuple. The current Transport API is `handle_request(request: Request) -> Response`; following the documentation produces a transport that fails at runtime.

**Recommendation:** Replace the example with the current API (accept a `Request`, return a `Response`), matching the `BaseTransport.handle_request` docstring.

**Evidence:**
- `docs/advanced/transports.md:285-285` (`exact`): `def handle_request(self, method, url, headers, stream, extensions):`
- `docs/advanced/transports.md:294-294` (`exact`): `return 303, headers, stream, extensions`
- `httpx/_transports/base.py:26-26` (`exact`): `def handle_request(self, request: Request) -> Response:`

### `WA-008` [MEDIUM] Event hooks documentation contradicts the compatibility guide on mutating requests/responses (`doc_drift`, VERIFIED)

docs/advanced/event-hooks.md explicitly says hooks may modify request and response objects (and its example mutates request headers), while docs/compatibility.md says callbacks cannot mutate the original request/response. Users cannot tell which contract holds; in practice request hooks receive the live Request, so the compatibility page is the inaccurate one.

**Recommendation:** Reconcile the two pages: state clearly that request hooks may mutate the outgoing request, and describe any caveats for response hooks.

**Evidence:**
- `docs/advanced/event-hooks.md:40-40` (`exact`): `The hooks are also allowed to modify `request` and `response` objects.`
- `docs/compatibility.md:226-226` (`exact`): `In HTTPX, event hooks may access properties of requests and responses, but event hook callbacks cannot mutate the origin`

### `WA-009` [LOW] Troubleshooting guide says HTTPS proxies are unsupported, contradicting the changelog (`doc_drift`, VERIFIED)

docs/troubleshooting.md states HTTPX does not properly support HTTPS proxies 'at this time', but the 0.25.0 changelog records HTTPS proxy support as added, and the transport code passes a proxy SSL context to httpcore.HTTPProxy. The troubleshooting page steers users away from a supported configuration.

**Recommendation:** Update or remove the stale note, and document any remaining HTTPS-proxy limitations accurately.

**Evidence:**
- `docs/troubleshooting.md:63-63` (`exact`): `**Resolution**: HTTPX does not properly support HTTPS proxies at this time.`
- `CHANGELOG.md:118-118` (`exact`): `* Support HTTPS proxies. (#2845)`

### `WA-010` [LOW] Compatibility guide claims charset_normalizer autodetection, but the default is plain utf-8 (`doc_drift`, VERIFIED)

docs/compatibility.md says HTTPX guesses response encodings with `charset_normalizer`, but the client default is `default_encoding="utf-8"` and autodetection only happens if the user supplies a callable. The text-encodings guide correctly describes the utf-8 default, so the compatibility page misleads users about how decoding works.

**Recommendation:** Update docs/compatibility.md to describe the actual behaviour: utf-8 fallback unless `default_encoding` is set to a detection callable.

**Evidence:**
- `docs/compatibility.md:101-101` (`exact`): `HTTPX makes a guess at the encoding to use for decoding the response using `charset_normalizer`.`
- `httpx/_client.py:202-202` (`exact`): `default_encoding: str | typing.Callable[[bytes], str] = "utf-8",`

### `WA-011` [LOW] WSGITransport docstring demonstrates the removed `Client(app=app)` shortcut (`doc_drift`, VERIFIED)

The WSGITransport docstring shows `client = httpx.Client(app=app)`, but the `app` argument was removed from Client in 0.28.0 (the same docstring later shows the correct explicit `transport=...` style). Users copying the first snippet get a TypeError.

**Recommendation:** Remove the `Client(app=app)` snippet and keep only the explicit `httpx.WSGITransport(...)` + `transport=` form.

**Evidence:**
- `httpx/_transports/wsgi.py:49-51` (`exact`): `client = httpx.Client(app=app)`
- `CHANGELOG.md:39-39` (`exact`): `* The deprecated `app` argument has now been removed.`

