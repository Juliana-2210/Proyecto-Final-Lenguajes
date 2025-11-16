# archivo: analizadores/jwt/semantico_jwt.py
import time

STANDARD_CLAIMS = {"iss", "sub", "aud", "exp", "nbf", "iat", "jti"}

def validate_header(header: dict):
    errors = []
    alg = header.get("alg")
    if not alg:
        errors.append("Header no contiene 'alg' (algoritmo).")
    else:
        if alg not in ("HS256", "HS384"):
            errors.append(f"Algoritmo no soportado: {alg}. Soportados: HS256, HS384.")
    typ = header.get("typ")
    if typ and typ != "JWT":
        errors.append(f"Header 'typ' debería ser 'JWT' si está presente. Valor: {typ}")
    return errors

def validate_payload(payload: dict):
    errors = []
    now = int(time.time())
    # comment: exp, nbf, iat must be numbers (unix timestamps)
    for t in ("exp", "nbf", "iat"):
        if t in payload:
            if not isinstance(payload[t], (int, float)):
                errors.append(f"Claim '{t}' debe ser numérico (timestamp). Valor: {payload[t]}")
    if "exp" in payload and isinstance(payload.get("exp"), (int, float)):
        if payload["exp"] <= now:
            errors.append("Token expirado: 'exp' <= tiempo actual.")
    if "nbf" in payload and isinstance(payload.get("nbf"), (int, float)):
        if payload["nbf"] > now:
            errors.append("Token no válido todavía: 'nbf' > tiempo actual.")
    if "iat" in payload and isinstance(payload.get("iat"), (int, float)):
        if payload["iat"] > now + 300:
            errors.append("Claim 'iat' parece en el futuro (mayor a ahora + 300s).")
    # check types for standard claims
    for c in ("iss", "sub", "aud", "jti"):
        if c in payload and not isinstance(payload[c], (str, int, float)):
            errors.append(f"Claim '{c}' debe ser string o numérico.")
    return errors

def validate_semantics(header: dict, payload: dict):
    """
    Devuelve (ok: bool, errores: list)
    """
    errs = []
    errs += validate_header(header)
    errs += validate_payload(payload)
    ok = len(errs) == 0
    return ok, errs
