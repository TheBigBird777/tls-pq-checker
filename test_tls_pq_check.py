#!/usr/bin/env python3
"""Unit tests for tls_pq_check's parsing/verdict logic, using canned
openssl output. Run: python3 test_tls_pq_check.py (asserts, no pytest).
"""
from tls_pq_check import (
    client_supports_pq,
    extract_peer_cert_pem,
    failure_reason,
    handshake_succeeded,
    is_draft_group,
    is_pq_group,
    parse_cert_signature_algorithm,
    parse_negotiated_group,
    parse_openssl_version,
    parse_tls_version,
    verdict,
)

# --- canned openssl outputs -------------------------------------------------

# OpenSSL 3.5 client, server negotiated a PQ hybrid group.
PQ_OUTPUT = """\
CONNECTED(00000003)
---
Server certificate
-----BEGIN CERTIFICATE-----
MIIBszCCAVmgAwIBAgIUFAKECERTFORTESTS
-----END CERTIFICATE-----
---
SSL handshake has read 3739 bytes and written 1933 bytes
Verification: OK
Negotiated TLS1.3 group: X25519MLKEM768
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Server public key is 256 bit
Secure Renegotiation IS NOT supported
"""

# OpenSSL 3.0 client: no 'Negotiated group' line, group only via Temp Key.
CLASSICAL_OUTPUT = """\
CONNECTED(00000003)
Peer signature type: ECDSA
Server Temp Key: X25519, 253 bits
SSL handshake has read 3739 bytes and written 406 bytes
Verification: OK
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Server public key is 256 bit
---
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
"""

# Server negotiated the pre-standard draft Kyber group (pre-RFC 10024).
DRAFT_OUTPUT = """\
CONNECTED(00000003)
---
SSL handshake has read 3739 bytes and written 1933 bytes
Verification: OK
Negotiated TLS1.3 group: X25519Kyber768Draft00
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Server public key is 256 bit
Secure Renegotiation IS NOT supported
"""

# Failed probe: proxy-less direct connect intercepted / host unreachable.
FAILURE_OUTPUT = """\
40C728D829720000:error:0A00010B:SSL routines:ssl3_get_record:wrong version number:../ssl/record/ssl3_record.c:354:
CONNECTED(00000003)
---
no peer certificate available
---
SSL handshake has read 5 bytes and written 312 bytes
Verification: OK
---
New, (NONE), Cipher is (NONE)
Verify return code: 0 (ok)
"""

X509_ECDSA = """\
Certificate:
    Data:
        Version: 3 (0x2)
        Signature Algorithm: ecdsa-with-SHA384
        Issuer: C = US, O = Google Trust Services, CN = WE2
"""

X509_RSA = """\
Certificate:
    Data:
        Version: 3 (0x2)
        Signature Algorithm: sha256WithRSAEncryption
        Issuer: C = US, O = DigiCert Inc, CN = DigiCert TLS RSA SHA256 2020 CA1
"""

# --- version handling -------------------------------------------------------

assert parse_openssl_version("OpenSSL 3.0.13 30 Jan 2024") == (3, 0, 13)
assert parse_openssl_version("OpenSSL 3.5.0 8 Apr 2025") == (3, 5, 0)
assert parse_openssl_version("OpenSSL 3.5 8 Apr 2025") == (3, 5, 0)
assert parse_openssl_version("LibreSSL 3.3.6") is None
assert client_supports_pq((3, 0, 13)) is False
assert client_supports_pq((3, 4, 0)) is False
assert client_supports_pq((3, 5, 0)) is True
assert client_supports_pq(None) is False

# --- group / TLS version / handshake parsing --------------------------------

assert parse_negotiated_group(PQ_OUTPUT) == "X25519MLKEM768"
assert parse_negotiated_group(CLASSICAL_OUTPUT) == "X25519"
assert parse_negotiated_group(FAILURE_OUTPUT) is None
assert parse_negotiated_group("") is None

assert parse_tls_version(PQ_OUTPUT) == "TLSv1.3"
assert parse_tls_version(CLASSICAL_OUTPUT) == "TLSv1.3"
assert parse_tls_version(FAILURE_OUTPUT) is None

assert handshake_succeeded(PQ_OUTPUT) is True
assert handshake_succeeded(CLASSICAL_OUTPUT) is True
# s_client printed 'Verify return code: 0 (ok)' but no cipher: failure.
assert handshake_succeeded(FAILURE_OUTPUT) is False
assert "wrong version number" in failure_reason(FAILURE_OUTPUT)
# Captured from OpenSSL 3.0.13 offered -groups X25519MLKEM768:X25519: the
# client refuses locally, so the reason must not read as a server failure.
OLD_CLIENT_OUTPUT = """\
Call to SSL_CONF_cmd(-groups, X25519MLKEM768:X25519) failed
40D7D58E4C7F0000:error:0A080106:SSL routines:gid_cb:passed invalid argument:../ssl/t1_lib.c:750:group 'X25519MLKEM768' cannot be set
"""
assert handshake_succeeded(OLD_CLIENT_OUTPUT) is False
assert "local openssl" in failure_reason(OLD_CLIENT_OUTPUT)

assert is_pq_group("X25519MLKEM768") is True
assert is_pq_group("SecP256r1MLKEM768") is True
assert is_pq_group("SecP384r1MLKEM1024") is True
assert is_pq_group("X25519") is False
assert is_pq_group(None) is False

# Draft Kyber is pre-standard, NOT current PQ (RFC 10024).
assert parse_negotiated_group(DRAFT_OUTPUT) == "X25519Kyber768Draft00"
assert is_pq_group("X25519Kyber768Draft00") is False
assert is_draft_group("X25519Kyber768Draft00") is True
assert is_draft_group("X25519MLKEM768") is False
assert is_draft_group("X25519") is False
assert is_draft_group(None) is False

# --- certificate parsing ------------------------------------------------------

pem = extract_peer_cert_pem(PQ_OUTPUT)
assert pem is not None and pem.startswith("-----BEGIN CERTIFICATE-----")
assert extract_peer_cert_pem(FAILURE_OUTPUT) is None
assert parse_cert_signature_algorithm(X509_ECDSA) == "ecdsa-with-SHA384"
assert parse_cert_signature_algorithm(X509_RSA) == "sha256WithRSAEncryption"
assert parse_cert_signature_algorithm("no algorithm here") is None

# --- verdict logic ------------------------------------------------------------

# Probe 1 picked the PQ hybrid when offered alongside X25519: ready.
line, _ = verdict("X25519MLKEM768", None, True, True)
assert line == "POST-QUANTUM READY"
# Probe 1 picked classical, but the PQ-only probe succeeded: the server
# supports PQ yet real clients still get classical. Not plain CLASSICAL ONLY.
line, why = verdict("X25519", "X25519MLKEM768", True, True)
assert line == "PQ SUPPORTED, CLASSICAL PREFERRED" and "classical" in why
# Draft Kyber negotiated: pre-standard, never PQ-ready.
line, why = verdict("X25519Kyber768Draft00", None, True, True)
assert line == "PRE-STANDARD DRAFT ONLY" and "RFC 10024" in why
line, why = verdict("X25519", None, True, True)
assert line == "CLASSICAL ONLY" and "PQ-only offer" in why
# Old client never got to offer PQ: verdict must not blame the server.
line, why = verdict("X25519", None, True, False)
assert line == "CLASSICAL ONLY" and "could not be offered" in why
line, _ = verdict(None, None, False, False)
assert line == "UNREACHABLE/UNKNOWN"

print("all tests passed")
