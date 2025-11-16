# archivo: analizadores/jwt/crypto_jwt.py
import base64
import hmac
import hashlib
import json
import time
from typing import Tuple

def base64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("utf-8")

def base64url_decode(s: str) -> bytes:
    rem = len(s) % 4
    if rem:
        s += "=" * (4 - rem)
    return base64.urlsafe_b64decode(s.encode("utf-8"))

def compute_hmac(b64_header: str, b64_payload: str, secret: str, alg: str) -> bytes:
    data = f"{b64_header}.{b64_payload}".encode("utf-8")
    key = secret.encode("utf-8")
    if alg.upper() == "HS256":
        return hmac.new(key, data, hashlib.sha256).digest()
    elif alg.upper() == "HS384":
        return hmac.new(key, data, hashlib.sha384).digest()
    else:
        raise ValueError("Algoritmo no soportado para firma: " + alg)

def verify_signature(token: str, secret: str) -> Tuple[bool, str]:
    parts = token.split(".")
    if len(parts) != 3:
        return False, "Estructura de token inválida"
    b64_header, b64_payload, b64_signature = parts
    try:
        header_b = base64url_decode(b64_header)
        header = json.loads(header_b.decode("utf-8"))
    except Exception as e:
        return False, f"Header no decodificable: {e}"
    alg = header.get("alg")
    if not alg:
        return False, "Header no contiene 'alg'"
    expected = compute_hmac(b64_header, b64_payload, secret, alg)
    actual = base64url_decode(b64_signature)
    ok = hmac.compare_digest(expected, actual)
    return ok, f"Alg: {alg}. Coincide firma: {ok}"

def generate_jwt(header: dict, payload: dict, secret: str, alg: str) -> str:
    # header and payload are dicts; enforce alg in header
    header2 = dict(header)
    header2["alg"] = alg
    header2.setdefault("typ", "JWT")
    header_json = json.dumps(header2, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    payload_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    b64_header = base64url_encode(header_json)
    b64_payload = base64url_encode(payload_json)
    sig = compute_hmac(b64_header, b64_payload, secret, alg)
    b64_sig = base64url_encode(sig)
    return f"{b64_header}.{b64_payload}.{b64_sig}"
