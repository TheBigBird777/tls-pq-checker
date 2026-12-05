# tls-pq-checker

Probe a TLS host and find out whether it negotiates **post-quantum hybrid
key exchange** (ML-KEM combined with a classical group such as X25519).
One file, Python standard library only — it drives your local
`openssl s_client` and reads what actually got negotiated.

## Why this matters

TLS key exchange is the part of the connection a quantum computer breaks
first, and it is vulnerable **today**: an adversary can record encrypted
traffic now and decrypt it later once a capable quantum computer exists
("harvest now, decrypt later"). The fix shipping across the internet is
*hybrid* key exchange — ML-KEM (standardized as FIPS 203) run alongside a
classical group, so the session is safe if either half holds.

On 2 December 2026 the NSA advised National Security Systems owners,
operators and vendors to "immediately accelerate the transition" to
post-quantum cryptography
([NSA](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)),
and a same-day joint statement from the Office of the National Cyber
Director, NSA and CISA urged industry and government to "expeditiously
upgrade" digital infrastructure
([joint statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)).
This tool answers the simplest
first question of that migration: *does this server already negotiate
PQ key exchange, or is it classical only?*

## Usage

```sh
python3 tls_pq_check.py <host> [port]
```

Example:

```console
$ python3 tls_pq_check.py example.com
target: example.com:443
client openssl: OpenSSL 3.5.0 ...

[probe 1: offer X25519MLKEM768:X25519, TLS 1.3] handshake: ok
  TLS version: TLSv1.3
  group: X25519MLKEM768

[probe 2: offer PQ only: X25519MLKEM768]
  handshake: ok, group: X25519MLKEM768

[offer classical: X25519:P-256]
  handshake: ok, group: X25519

peer certificate signature algorithm: ecdsa-with-SHA384
(certificates migrate separately and more slowly than key exchange; ...)

VERDICT: POST-QUANTUM READY -- server picked post-quantum hybrid group X25519MLKEM768 when it was offered alongside X25519
```

The tool makes three handshakes. Probe 1 offers the PQ hybrid
`X25519MLKEM768` alongside classical `X25519` (TLS 1.3 forced) and
reports the group the server actually picks — that is what real clients
get, because *negotiated* is not the same as *supported*. Probe 2 offers
`X25519MLKEM768` alone, which answers whether the server supports PQ at
all. A third handshake offering classical groups only is kept for
comparison. Every probe reports its negotiated group, plus the TLS
version and the peer certificate's signature algorithm.

Only the RFC 10024 group names count as current PQ: `X25519MLKEM768`,
`SecP256r1MLKEM768`, `SecP384r1MLKEM1024`. The pre-standard
`X25519Kyber768Draft00` is reported as exactly that — draft Kyber,
obsoleted by RFC 10024 — never as PQ-ready.

Verdicts:

- **POST-QUANTUM READY** — offered PQ alongside X25519, the server
  picked the ML-KEM hybrid group.
- **PQ SUPPORTED, CLASSICAL PREFERRED** — the PQ-only probe succeeded,
  but offered both, the server picked classical: PQ works, yet real
  clients still get classical key exchange today.
- **PRE-STANDARD DRAFT ONLY** — the server negotiated draft Kyber
  (`X25519Kyber768Draft00`), obsoleted by RFC 10024; not ML-KEM.
- **CLASSICAL ONLY** — the handshake works, but no PQ group.
- **UNREACHABLE/UNKNOWN** — no handshake completed; the reason is printed.

Exit status is 0 when a handshake completed, 1 when none did, 2 on
usage errors.

**Privacy:** the tool uses no credentials, and no data is sent beyond
the TLS handshakes themselves (and, if a proxy is configured, the proxy
CONNECT needed to reach the host).

## Honest limits

- **Your client openssl sets the ceiling.** ML-KEM groups exist in
  OpenSSL 3.5+. With an older client the tool cannot offer PQ groups at
  all, and it says so loudly: a CLASSICAL ONLY result from an old client
  means "not proven PQ", *not* "the server doesn't support PQ". Run it
  with OpenSSL ≥ 3.5 for a verdict about the server.
- **Older openssl doesn't print the negotiated group directly.** The
  parser falls back to the `Server Temp Key` line; when neither is
  present it reports the group as unknown instead of guessing.
- **Certificates are a separate, slower migration.** The report includes
  the peer certificate's signature algorithm (RSA, ECDSA, …) for context.
  A classical certificate signature does **not** cancel out PQ key
  exchange: key exchange is what protects recorded traffic, and it is
  migrating first, on purpose.
- TLS 1.3 only in practice: hybrid groups are a TLS 1.3 feature.
- If `https_proxy`/`http_proxy` is set in the environment, the probe is
  tunnelled through that HTTP proxy (`openssl -proxy`, host:port only;
  proxy authentication is not supported).

## Tests

```sh
python3 test_tls_pq_check.py
```

Unit tests for the output-parsing and verdict functions against canned
openssl output (PQ negotiated, classical only, failed handshake). No
pytest, no network needed.

## License

MIT — see [LICENSE](LICENSE).

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound
