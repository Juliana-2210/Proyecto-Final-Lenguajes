# archivo: tests/test_jwt_cases.py
import pytest
from analizadores.jwt.crypto_jwt import generate_jwt, verify_signature
from analizadores.jwt.sintactico_jwt import parse_jwt
from analizadores.jwt.semantico_jwt import validate_semantics
import time
import json

SECRET = "mi_clave_secreta_prueba"

def test_generacion_y_verificacion_hs256():
    header = {"alg":"HS256"}
    payload = {"sub":"123456","name":"John","iat":int(time.time())}
    token = generate_jwt(header, payload, SECRET, "HS256")
    ok, msg = verify_signature(token, SECRET)
    assert ok, f"Firma no válida: {msg}"

def test_parse_and_semantic_valid():
    header = {"alg":"HS256"}
    payload = {"sub":"1","exp":int(time.time()) + 3600}
    token = generate_jwt(header, payload, SECRET, "HS256")
    parsed = parse_jwt(token)
    ok, errs = validate_semantics(parsed["header"], parsed["payload"])
    assert ok

def test_expired_token_detection():
    header = {"alg":"HS256"}
    payload = {"sub":"1","exp":int(time.time()) - 100}
    token = generate_jwt(header, payload, SECRET, "HS256")
    parsed = parse_jwt(token)
    ok, errs = validate_semantics(parsed["header"], parsed["payload"])
    assert not ok
    assert any("exp" in e for e in errs)

def test_malformed_token_fails_parse():
    bad_token = "abc.def"  # solo 2 partes
    with pytest.raises(Exception):
        parse_jwt(bad_token)
