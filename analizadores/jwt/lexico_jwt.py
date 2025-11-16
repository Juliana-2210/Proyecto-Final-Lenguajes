# archivo: analizadores/jwt/lexico_jwt.py
import re

BASE64URL_RE = re.compile(r'^[A-Za-z0-9_-]+$')

def tokenize_jwt(token: str):
    """
    Tokeniza el JWT en partes: HEADER, PAYLOAD, SIGNATURE.
    Valida caracteres permitidos (base64url).
    Retorna dict con claves o lanza ValueError.
    """
    token = token.strip()
    parts = token.split('.')
    if len(parts) != 3:
        raise ValueError("El token debe tener exactamente 3 partes separadas por '.'")
    header_b64, payload_b64, signature_b64 = parts
    for part, name in [(header_b64, "HEADER"), (payload_b64, "PAYLOAD"), (signature_b64, "SIGNATURE")]:
        if not part:
            raise ValueError(f"Parte vacía en {name}")
        if not BASE64URL_RE.match(part):
            raise ValueError(f"Parte {name} contiene caracteres inválidos para Base64URL: {part}")
    return {
        "b64_header": header_b64,
        "b64_payload": payload_b64,
        "b64_signature": signature_b64
    }
