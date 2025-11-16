# archivo: analizadores/jwt/sintactico_jwt.py
"""
Analizador sintáctico (GLC) simple para la estructura JWT:
JWT -> HEADER '.' PAYLOAD '.' SIGNATURE
HEADER -> base64url (representa JSON decodificado)
PAYLOAD -> base64url (representa JSON decodificado)
SIGNATURE -> base64url (bytes)
Este módulo ofrece una verificación sintáctica además de
un 'parse tree' simplificado.
"""

from .lexico_jwt import tokenize_jwt
import json
import base64

def parse_base64url_to_json(b64s: str):
    # Añade padding y decodifica
    rem = len(b64s) % 4
    if rem:
        b64s += "=" * (4 - rem)
    b = base64.urlsafe_b64decode(b64s.encode("utf-8"))
    try:
        return json.loads(b.decode("utf-8"))
    except Exception as e:
        raise ValueError(f"No es JSON válido después de Base64URL decode: {e}")

def parse_jwt(token: str):
    """
    Verifica la sintaxis y devuelve:
    { header: dict, payload: dict, signature_bytes: bytes }
    """
    toks = tokenize_jwt(token)
    header = parse_base64url_to_json(toks["b64_header"])
    payload = parse_base64url_to_json(toks["b64_payload"])
    # signature no es JSON; simplemente dejamos su forma en bytes
    rem = len(toks["b64_signature"]) % 4
    signature = toks["b64_signature"]
    if rem:
        signature += "=" * (4 - rem)
    signature_bytes = base64.urlsafe_b64decode(signature.encode("utf-8"))
    return {
        "header": header,
        "payload": payload,
        "signature": signature_bytes,
        "b64_header": toks["b64_header"],
        "b64_payload": toks["b64_payload"],
        "b64_signature": toks["b64_signature"]
    }
