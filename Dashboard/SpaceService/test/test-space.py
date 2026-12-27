"""End-to-end tests for the deployed OTMC SpaceService REST API.

The API is exposed by the dashboard nginx under ``/api/v1/space``:

* ``GET  /pow/challenge``
* ``POST /sign/client/space-1st-level``

Run with pytest, for example through this directory's docker-compose service::

    docker compose -f Dashboard/SpaceService/test/docker-compose.yml run --rm dash-space-test

Override the target with ``SPACE_API_BASE_URL`` when testing another deployment.
"""

from __future__ import annotations

import hashlib
import os
import re
from datetime import datetime, timedelta, timezone

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

BASE_URL = os.environ.get(
    "SPACE_API_BASE_URL",
    "https://otmc-dashboard.wator.xyz/api/v1/space",
).rstrip("/")

REQUEST_TIMEOUT = 60

GOOD_CN = "OTMC-Client_Intermediate_4_Space_1st_level_Cert"
EXPECTED_ISSUER_CN = "OTMC-Client_Intermediate_4_Client_Broker_Inter_Cert"
SIGN_PROFILE = "space-1st-level"

CHALLENGE_KEYS = {"algorithm", "challenge", "difficulty", "expiresAt", "expiresIn"}
SIGN_RESPONSE_KEYS = {
    "certificate",
    "chain",
    "serial",
    "notBefore",
    "notAfter",
    "issuerCN",
    "requestId",
}


def challenge_url() -> str:
    return f"{BASE_URL}/pow/challenge"


def sign_url() -> str:
    return f"{BASE_URL}/sign/client/space-1st-level"


def get_pow_challenge() -> dict:
    """Fetch a challenge and assert the documented response contract."""
    response = requests.get(challenge_url(), timeout=REQUEST_TIMEOUT)
    assert response.status_code == 200, response.text
    assert "no-store" in response.headers.get("Cache-Control", "")

    data = response.json()
    assert set(data) == CHALLENGE_KEYS
    assert data["algorithm"] == "sha256"
    assert isinstance(data["challenge"], str)
    assert re.fullmatch(r"[0-9a-f]{64}", data["challenge"])

    difficulty = data["difficulty"]
    assert isinstance(difficulty, int) and not isinstance(difficulty, bool)
    assert 1 <= difficulty <= 64

    expires_in = data["expiresIn"]
    assert isinstance(expires_in, int) and not isinstance(expires_in, bool)
    assert expires_in >= 1

    assert isinstance(data["expiresAt"], str)
    expires_at = datetime.fromisoformat(data["expiresAt"].replace("Z", "+00:00"))
    assert expires_at.tzinfo is not None
    assert expires_at >= datetime.now(timezone.utc) - timedelta(seconds=60)

    return data


def leading_zero_bits(data: bytes) -> int:
    bits = 0
    for byte in data:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


def solve_pow(challenge: str, difficulty: int) -> str:
    """Return a nonce whose SHA-256(challenge:nonce) has enough zero bits."""
    prefix = f"{challenge}:".encode("utf-8")
    for nonce in range(20_000_000):
        text = str(nonce)
        digest = hashlib.sha256(prefix + text.encode("utf-8")).digest()
        if leading_zero_bits(digest) >= difficulty:
            return text
    raise AssertionError(f"could not solve PoW challenge at difficulty {difficulty}")


def find_invalid_nonce(challenge: str, difficulty: int) -> str:
    """Return a syntactically valid nonce that does not satisfy the difficulty."""
    for index in range(100_000):
        nonce = f"bad-{index}"
        digest = hashlib.sha256(f"{challenge}:{nonce}".encode("utf-8")).digest()
        if leading_zero_bits(digest) < difficulty:
            return nonce
    raise AssertionError("could not find an invalid PoW nonce")


def make_csr(common_name: str = GOOD_CN) -> str:
    """Generate a fresh PEM CSR signed by a throwaway RSA key."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
        )
        .sign(private_key, hashes.SHA256())
    )
    return csr.public_bytes(serialization.Encoding.PEM).decode("ascii")


def post_sign(payload: dict, headers: dict | None = None) -> requests.Response:
    return requests.post(
        sign_url(),
        json=payload,
        headers=headers,
        timeout=REQUEST_TIMEOUT,
    )


def assert_sign_response(response: requests.Response, csr: str) -> dict:
    assert response.status_code == 200, response.text
    data = response.json()
    assert set(data) == SIGN_RESPONSE_KEYS

    assert isinstance(data["certificate"], str)
    assert data["certificate"].startswith("-----BEGIN CERTIFICATE-----")
    assert "-----END CERTIFICATE-----" in data["certificate"]

    assert isinstance(data["chain"], list) and len(data["chain"]) >= 1
    for chain_cert in data["chain"]:
        assert isinstance(chain_cert, str)
        assert chain_cert.startswith("-----BEGIN CERTIFICATE-----")
        assert "-----END CERTIFICATE-----" in chain_cert

    assert isinstance(data["serial"], str)
    assert re.fullmatch(r"[0-9A-Fa-f]+", data["serial"])
    assert isinstance(data["notBefore"], str)
    assert re.fullmatch(
        r"[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2} \d{4} GMT",
        data["notBefore"],
    )
    assert isinstance(data["notAfter"], str)
    assert re.fullmatch(
        r"[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2} \d{4} GMT",
        data["notAfter"],
    )
    assert data["issuerCN"] == EXPECTED_ISSUER_CN
    assert data["requestId"] == hashlib.sha256(csr.encode("utf-8")).hexdigest()

    cert = x509.load_pem_x509_certificate(data["certificate"].encode("ascii"))
    ca_cert = x509.load_pem_x509_certificate(data["chain"][0].encode("ascii"))

    subject_cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    assert [attr.value for attr in subject_cns] == [GOOD_CN]
    assert cert.issuer == ca_cert.subject
    assert int(data["serial"], 16) == cert.serial_number
    cert.verify_directly_issued_by(ca_cert)

    return data


def test_get_pow_challenge_returns_fresh_valid_challenges() -> None:
    first = get_pow_challenge()
    second = get_pow_challenge()
    assert second["challenge"] != first["challenge"]


def test_sign_space_first_level_certificate() -> None:
    challenge = get_pow_challenge()
    nonce = solve_pow(challenge["challenge"], challenge["difficulty"])
    csr = make_csr()

    payload = {
        "csr": csr,
        "profile": SIGN_PROFILE,
        "pow": {
            "challenge": challenge["challenge"],
            "nonce": nonce,
        },
    }
    response = post_sign(payload, headers={"Authorization": "Bearer test-token"})
    assert_sign_response(response, csr)


def test_sign_rejects_replayed_pow_challenge() -> None:
    challenge = get_pow_challenge()
    nonce = solve_pow(challenge["challenge"], challenge["difficulty"])
    csr = make_csr()
    payload = {
        "csr": csr,
        "profile": SIGN_PROFILE,
        "pow": {
            "challenge": challenge["challenge"],
            "nonce": nonce,
        },
    }

    first = post_sign(payload)
    assert_sign_response(first, csr)

    replay = post_sign(payload)
    assert replay.status_code == 400, replay.text
    assert replay.json() == {"error": "invalid or used pow challenge"}


def test_sign_invalid_nonce_does_not_consume_challenge() -> None:
    challenge = get_pow_challenge()
    csr = make_csr()

    bad = post_sign(
        {
            "csr": csr,
            "profile": SIGN_PROFILE,
            "pow": {
                "challenge": challenge["challenge"],
                "nonce": find_invalid_nonce(
                    challenge["challenge"], challenge["difficulty"]
                ),
            },
        }
    )
    assert bad.status_code == 400, bad.text
    assert bad.json() == {"error": "invalid proof of work"}

    good = post_sign(
        {
            "csr": csr,
            "profile": SIGN_PROFILE,
            "pow": {
                "challenge": challenge["challenge"],
                "nonce": solve_pow(
                    challenge["challenge"], challenge["difficulty"]
                ),
            },
        }
    )
    assert_sign_response(good, csr)


def test_sign_validates_request_fields() -> None:
    csr = make_csr()
    challenge = get_pow_challenge()

    missing_csr = post_sign({"profile": SIGN_PROFILE})
    assert missing_csr.status_code == 400, missing_csr.text
    assert missing_csr.json() == {"error": "csr is required"}

    unknown_profile = post_sign({"csr": csr, "profile": "space-2nd-level"})
    assert unknown_profile.status_code == 400, unknown_profile.text
    assert unknown_profile.json() == {"error": "unknown profile"}

    missing_pow = post_sign({"csr": csr, "profile": SIGN_PROFILE})
    assert missing_pow.status_code == 400, missing_pow.text
    assert missing_pow.json() == {"error": "pow is required"}

    bad_challenge = post_sign(
        {
            "csr": csr,
            "profile": SIGN_PROFILE,
            "pow": {"challenge": "not-a-challenge", "nonce": "1"},
        }
    )
    assert bad_challenge.status_code == 400, bad_challenge.text
    assert bad_challenge.json() == {"error": "invalid pow challenge"}

    bad_nonce_format = post_sign(
        {
            "csr": csr,
            "profile": SIGN_PROFILE,
            "pow": {"challenge": challenge["challenge"], "nonce": "bad nonce"},
        }
    )
    assert bad_nonce_format.status_code == 400, bad_nonce_format.text
    assert bad_nonce_format.json() == {"error": "invalid pow nonce"}


def test_sign_rejects_invalid_json() -> None:
    response = requests.post(
        sign_url(),
        data=b'{"csr":',
        headers={"Content-Type": "application/json"},
        timeout=REQUEST_TIMEOUT,
    )
    assert response.status_code == 400, response.text
    assert response.json() == {"error": "internal error"}
