"""Offline managed-certificate fixtures for the v2.8.4 certificate tests."""
import ssl
from pathlib import Path

HOST = "vpn.example.com"
IP = "203.0.113.10"
NOT_BEFORE = ssl.cert_time_to_seconds("Jan  1 00:00:00 2020 GMT")
NOT_AFTER = ssl.cert_time_to_seconds("Dec 31 23:59:59 2099 GMT")

CERT = """-----BEGIN CERTIFICATE-----
MIIBjzCCATWgAwIBAgIUT+8dq3TYoWSkBH6NR6CfTkFgaYAwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPdnBuLmV4YW1wbGUuY29tMCAXDTIwMDEwMTAwMDAwMFoYDzIw
OTkxMjMxMjM1OTU5WjAaMRgwFgYDVQQDDA92cG4uZXhhbXBsZS5jb20wWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAASzYYDCJaOh1ylp9dG8muxgnxtlc/8Na4prRFjg
Wi8aSbU41A6uwuQgX5N4O7bSLWw0XX3Lxwg1ixk4x0sIZFTqo1cwVTAMBgNVHRMB
Af8EAjAAMA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAgBgNV
HREEGTAXgg92cG4uZXhhbXBsZS5jb22HBMsAcQowCgYIKoZIzj0EAwIDSAAwRQIh
AIKCXFQ5pEmESpz9uIDcdFW41zZzQHuSQWNMSVRFhwifAiB/qacsnk/+VzQ4aZaT
S7u432H2Aq1TUf9gzcQqDVu7qw==
-----END CERTIFICATE-----
"""

KEY = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIGAqQ/WGgXgb6/+uKkErxQ9Jj4rCuu/1fWQOGUBHBiHtoAoGCCqGSM49
AwEHoUQDQgAEs2GAwiWjodcpafXRvJrsYJ8bZXP/DWuKa0RY4FovGkm1ONQOrsLk
IF+TeDu20i1sNF19y8cINYsZOMdLCGRU6g==
-----END EC PRIVATE KEY-----
"""

OTHER_KEY = """-----BEGIN EC PRIVATE KEY-----
MHcCAQEEIMwaa/+ufRybMdemrEsOrz8kONXp0CDwI0rK5iedHmOFoAoGCCqGSM49
AwEHoUQDQgAEn24AKJDiEX+UAAmjIYTRn/LWSQo0hIm6GDTC809gF5Y2aZKTeph7
W2MiPDgJM9Te2qZACGTbc2jKjqVe2u9KHQ==
-----END EC PRIVATE KEY-----
"""


def write_pair(acme, host=HOST, *, cert=CERT, key=KEY):
    base = Path(acme) / "certificates"
    base.mkdir(parents=True, exist_ok=True)
    (base / (host + ".crt")).write_text(cert, encoding="ascii")
    (base / (host + ".key")).write_text(key, encoding="ascii")
    return base / (host + ".crt"), base / (host + ".key")
