import hashlib

import pytest
from requests.utils import parse_dict_header

from tydom.TydomClient import TydomClient

MAC = "001A25123456"
PASSWORD = "secret"
HOST = "192.168.1.10"
URI = f"/mediation/client?mac={MAC}&appli=1"
NONCE = "21f58c0e3263948ce1e52dc12837eaedf11f87508129825ec81275395fec254f"
OPAQUE = "33e672e6efb1cb1e9db49af7377ceaa447ea727a087fbad2b2a7794c53128bcf"


def _client(host=HOST):
    return TydomClient(
        mac=MAC,
        password=PASSWORD,
        polling_interval=300,
        thermostat_cool_mode_temp_default=26,
        thermostat_heat_mode_temp_default=16,
        host=host,
    )


def _parse(header):
    scheme, _, params = header.partition(" ")
    assert scheme == "Digest"
    return parse_dict_header(params)


def _md5(value):
    return hashlib.md5(value.encode()).hexdigest()


def _expected_response(realm, nonce, cnonce, nc="00000001"):
    # RFC 7616 digest with qop=auth, computed independently of requests
    ha1 = _md5(f"{MAC}:{realm}:{PASSWORD}")
    ha2 = _md5(f"GET:{URI}")
    return _md5(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")


# Regression guard: recent Tydom firmwares send realm="Protected Area" and an
# opaque value; a digest built with the old hardcoded "protected area" realm or
# without opaque makes the gateway close the connection during the handshake.
def test_digest_uses_server_realm_and_opaque():
    challenge = (
        f'Digest realm="Protected Area", qop="auth", nonce="{NONCE}", opaque="{OPAQUE}"'
    )
    auth = _parse(_client().build_digest_headers(challenge))

    assert auth["username"] == MAC
    assert auth["realm"] == "Protected Area"
    assert auth["nonce"] == NONCE
    assert auth["opaque"] == OPAQUE
    assert auth["uri"] == URI
    assert auth["nc"] == "00000001"
    assert auth["response"] == _expected_response(
        "Protected Area", NONCE, auth["cnonce"]
    )


def test_digest_without_opaque_keeps_legacy_behaviour():
    challenge = f'Digest realm="protected area", qop="auth", nonce="{NONCE}"'
    auth = _parse(_client().build_digest_headers(challenge))

    assert auth["realm"] == "protected area"
    assert "opaque" not in auth
    assert auth["response"] == _expected_response(
        "protected area", NONCE, auth["cnonce"]
    )


@pytest.mark.parametrize(
    "host,expected_realm",
    [(HOST, "protected area"), ("mediation.tydom.com", "ServiceMedia")],
)
def test_digest_falls_back_to_default_realm(host, expected_realm):
    auth = _parse(_client(host).build_digest_headers(f'Digest nonce="{NONCE}"'))

    assert auth["realm"] == expected_realm
    assert auth["qop"] == "auth"


@pytest.mark.parametrize("header", [None, 'Basic realm="x"'])
def test_non_digest_challenge_raises_attribute_error(header):
    # connect() catches AttributeError and proceeds without authentication
    with pytest.raises(AttributeError):
        _client().build_digest_headers(header)
