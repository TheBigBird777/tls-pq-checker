#!/usr/bin/env python3
"""tls-pq-checker: probe a TLS host and report whether it negotiates
post-quantum hybrid key exchange (ML-KEM). Stdlib only; shells out to
the local `openssl s_client`.

Usage: python3 tls_pq_check.py <host> [port]
"""
import os
import re
import subprocess
import sys
import urllib.parse

# Probe 1 offers the PQ hybrid alongside X25519 (TLS 1.3 forced) and
# reports what the server actually picks -- that is what real clients get.
# Probe 2 offers the PQ hybrid alone: supported at all, or not?
PROBE1_GROUPS = "X25519MLKEM768:X25519"
PQ_ONLY_GROUP = "X25519MLKEM768"
# The only group names that count as current PQ (RFC 10024).
PQ_GROUP_NAMES = {"X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024"}
CLASSICAL_GROUPS = "X25519:P-256"
TIMEOUT = 20

# OpenSSL gained ML-KEM hybrid groups in 3.5. Older clients cannot offer
# them at all, which is NOT evidence about the server.
PQ_MIN_VERSION = (3, 5)


def parse_openssl_version(text):
    """'OpenSSL 3.5.0 8 Apr 2025' -> (3, 5, 0); None if unparseable."""
    m = re.search(r"OpenSSL\s+(\d+)\.(\d+)(?:\.(\d+))?", text)
    if not m:
        return None
    return tuple(int(x) if x is not None else 0 for x in m.groups())


def client_supports_pq(version):
    return version is not None and version[:2] >= PQ_MIN_VERSION


def parse_negotiated_group(output):
    """Best-effort extraction of the negotiated key-exchange group.

    OpenSSL 3.5 prints 'Negotiated TLS1.3 group: X25519MLKEM768'.
    Older versions only expose it via the 'Server Temp Key' line
    (e.g. 'Server Temp Key: X25519, 253 bits'). Returns None when the
    output carries neither -- callers must say the group is unknown
    rather than guess.
    """
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", output)
    if m:
        return m.group(1)
    m = re.search(r"Server Temp Key:\s*([^,\n]+)", output)
    if m:
        return m.group(1).strip()
    return None


def parse_tls_version(output):
    m = re.search(r"New, (TLSv[0-9.]+|SSLv[0-9.]+), Cipher is", output)
    if m:
        return m.group(1)
    m = re.search(r"Protocol\s*:\s*(TLSv[0-9.]+|SSLv[0-9.]+)", output)
    return m.group(1) if m else None


def handshake_succeeded(output):
    """s_client exits 0 even on failure; the 'Cipher is' line is the tell."""
    m = re.search(r"New, [^,]+, Cipher is (\S+)", output)
    return bool(m) and m.group(1) not in ("(NONE)", "0000")


def is_pq_group(group):
    return bool(group) and group.upper() in PQ_GROUP_NAMES


def is_draft_group(group):
    """Pre-standard draft Kyber groups (e.g. X25519Kyber768Draft00) were
    obsoleted by RFC 10024's ML-KEM names; they are not current PQ."""
    return bool(group) and "KYBER" in group.upper() and "DRAFT" in group.upper()


def extract_peer_cert_pem(output):
    """First PEM certificate in -showcerts output (the peer's leaf)."""
    m = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
                  output, re.S)
    return m.group(0) if m else None


def parse_cert_signature_algorithm(x509_text):
    """'Signature Algorithm: ecdsa-with-SHA384' -> 'ecdsa-with-SHA384'."""
    m = re.search(r"Signature Algorithm:\s*(\S+)", x509_text)
    return m.group(1) if m else None


def failure_reason(output):
    """Pick the most informative error line out of a failed probe."""
    # Local refusal first: a pre-3.5 openssl rejects ML-KEM group names
    # before it ever connects, which says nothing about the server.
    if re.search(r"cannot be set|SSL_CONF_cmd\(-groups", output):
        return ("local openssl does not know a requested group "
                "(no connection was made)")
    for pat in (r"alert [^\n]*", r"connect:errno=[^\n]*",
                r"[^\n]*handshake failure[^\n]*",
                r"[^\n]*wrong version number[^\n]*",
                r"[^\n]*Connection refused[^\n]*",
                r"[^\n]*no peer certificate[^\n]*"):
        m = re.search(pat, output, re.I)
        if m:
            return m.group(0).strip()
    return "handshake did not complete (no cipher negotiated)"


def verdict(probe1_group, pq_group, any_ok, pq_attempted):
    """Return (verdict_line, explanation). Pure function -- unit tested.

    probe1_group: group the server picked when offered PQ + X25519.
    pq_group: group negotiated when the PQ hybrid was offered alone.
    """
    if is_pq_group(probe1_group):
        return ("POST-QUANTUM READY",
                f"server picked post-quantum hybrid group {probe1_group} "
                "when it was offered alongside X25519")
    if is_pq_group(pq_group):
        return ("PQ SUPPORTED, CLASSICAL PREFERRED",
                f"PQ-only offer negotiated {pq_group}, but offered both, "
                f"the server picked classical {probe1_group or 'unknown'} "
                "-- real clients get classical key exchange today")
    draft = next((g for g in (probe1_group, pq_group) if is_draft_group(g)),
                 None)
    if draft:
        return ("PRE-STANDARD DRAFT ONLY",
                f"negotiated {draft}: pre-standard (draft Kyber, "
                "obsoleted by RFC 10024) -- not ML-KEM, not current PQ")
    if any_ok:
        if pq_attempted:
            return ("CLASSICAL ONLY",
                    "handshake works but the PQ-only offer of "
                    "X25519MLKEM768 was not accepted")
        return ("CLASSICAL ONLY",
                "handshake works with classical groups only; PQ groups "
                "could not be offered by this client (see NOTE above)")
    return ("UNREACHABLE/UNKNOWN", "no handshake completed")


def proxy_arg(host):
    """-proxy host:port from the environment, if one is configured.

    Lets the tool work behind an HTTP egress proxy. Only host:port is
    passed to openssl; any credentials in the proxy URL are never used
    or printed (openssl 3.0's -proxy has no auth support anyway --
    shortcut: unauthenticated proxies only). Hosts listed in no_proxy
    are contacted directly.
    """
    no_proxy = (os.environ.get("no_proxy") or os.environ.get("NO_PROXY")
                or "")
    if host in [h.strip() for h in no_proxy.split(",")]:
        return []
    raw = (os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
           or os.environ.get("http_proxy") or os.environ.get("HTTP_PROXY"))
    if not raw:
        return []
    u = urllib.parse.urlparse(raw if "://" in raw else "http://" + raw)
    if u.hostname and u.port:
        return ["-proxy", f"{u.hostname}:{u.port}"]
    return []


def run(args, timeout=TIMEOUT):
    try:
        p = subprocess.run(args, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=timeout)
        return (p.stdout + p.stderr).decode(errors="replace")
    except subprocess.TimeoutExpired:
        return ""
    except OSError as e:
        return f"failed to run {args[0]}: {e}"


def probe(host, port, groups=None, showcerts=False, tls13=False):
    cmd = ["openssl", "s_client", "-connect", f"{host}:{port}",
           "-servername", host]
    cmd += proxy_arg(host)
    if tls13:
        cmd += ["-tls1_3"]
    if groups:
        cmd += ["-groups", groups]
    if showcerts:
        cmd += ["-showcerts"]
    return run(cmd)


def cert_signature_algorithm(host, port):
    out = probe(host, port, showcerts=True)
    pem = extract_peer_cert_pem(out)
    if not pem:
        return None
    # Feed the PEM to x509 on stdin.
    try:
        p = subprocess.run(["openssl", "x509", "-noout", "-text"],
                           input=pem.encode(), capture_output=True,
                           timeout=TIMEOUT)
        text = p.stdout.decode(errors="replace")
    except (subprocess.TimeoutExpired, OSError):
        return None
    return parse_cert_signature_algorithm(text)


def main(argv):
    if len(argv) < 2 or len(argv) > 3:
        print("usage: python3 tls_pq_check.py <host> [port]")
        return 2
    host = argv[1]
    port = int(argv[2]) if len(argv) == 3 else 443

    version_text = run(["openssl", "version"])
    version = parse_openssl_version(version_text)
    pq_capable = client_supports_pq(version)
    print(f"target: {host}:{port}")
    print(f"client openssl: {version_text.strip() or 'not found'}")
    if not pq_capable:
        print("NOTE: this client's openssl is older than 3.5 and does not "
              "know ML-KEM groups, so it cannot offer post-quantum key "
              "exchange. A CLASSICAL ONLY result below means 'not proven "
              "PQ', not 'server does not support PQ'.")

    results = {}

    # A pre-3.5 client cannot even name X25519MLKEM768 (openssl refuses to
    # start), so it offers what it can; the verdict still says PQ was
    # never offered.
    probe1_groups = PROBE1_GROUPS if pq_capable else "X25519"
    probe1_out = probe(host, port, groups=probe1_groups, tls13=True)
    out = probe1_out
    ok = handshake_succeeded(out)
    results["probe1"] = (ok, parse_negotiated_group(out))
    print(f"\n[probe 1: offer {probe1_groups}, TLS 1.3"
          + ("" if pq_capable else "; PQ omitted, client openssl too old")
          + f"] handshake: {'ok' if ok else 'FAILED'}")
    if ok:
        print(f"  TLS version: {parse_tls_version(out) or 'unknown'}")
        print(f"  group: {results['probe1'][1] or 'unknown (not reported by this openssl)'}")
    else:
        print(f"  reason: {failure_reason(out)}")

    pq_group = None
    pq_attempted = pq_capable
    if pq_capable:
        out = probe(host, port, groups=PQ_ONLY_GROUP)
        ok = handshake_succeeded(out)
        pq_group = parse_negotiated_group(out) if ok else None
        results["pq"] = (ok, pq_group)
        print(f"\n[probe 2: offer PQ only: {PQ_ONLY_GROUP}]")
        print(f"  handshake: {'ok' if ok else 'FAILED'}"
              + (f", group: {pq_group or 'unknown'}" if ok else
                 f" ({failure_reason(out)})"))
    else:
        print(f"\n[probe 2: offer PQ only] skipped -- client openssl too "
              f"old to offer {PQ_ONLY_GROUP}")

    out = probe(host, port, groups=CLASSICAL_GROUPS)
    ok = handshake_succeeded(out)
    results["classical"] = (ok, parse_negotiated_group(out) if ok else None)
    print(f"\n[offer classical: {CLASSICAL_GROUPS}]")
    print(f"  handshake: {'ok' if ok else 'FAILED'}"
          + (f", group: {results['classical'][1] or 'unknown'}" if ok else
             f" ({failure_reason(out)})"))

    sigalg = cert_signature_algorithm(host, port)
    print(f"\npeer certificate signature algorithm: {sigalg or 'unknown'}")
    print("(certificates migrate separately and more slowly than key "
          "exchange; a classical certificate signature does not undo "
          "PQ key-exchange protection)")

    any_ok = any(ok for ok, _ in results.values())
    line, why = verdict(results["probe1"][1], pq_group, any_ok, pq_attempted)
    print(f"\nVERDICT: {line} -- {why}")
    if line == "UNREACHABLE/UNKNOWN":
        print(f"reason: {failure_reason(probe1_out)}")
    return 0 if any_ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
