# archivo: cli.py
import argparse
from analizadores.jwt.sintactico_jwt import parse_jwt
from analizadores.jwt.semantico_jwt import validate_semantics
from analizadores.jwt.crypto_jwt import verify_signature, generate_jwt
import json
import time
from pathlib import Path

TESTS_FILE = Path("jwt_testcases.json")

def main():
    parser = argparse.ArgumentParser(description="Analizador y Validador JWT - CLI")
    parser.add_argument("--token", "-t", help="JWT a analizar")
    parser.add_argument("--secret", "-s", help="Secreto para verificar firma (HMAC)")
    parser.add_argument("--generate", action="store_true", help="Generar un JWT a partir de header & payload JSON")
    parser.add_argument("--header", help="JSON del header (para --generate)")
    parser.add_argument("--payload", help="JSON del payload (para --generate)")
    parser.add_argument("--alg", default="HS256", help="Algoritmo para firmar (HS256|HS384)")
    parser.add_argument("--save", action="store_true", help="Guardar caso de prueba (local jwt_testcases.json)")
    args = parser.parse_args()

    if args.generate:
        import json as _json
        header = _json.loads(args.header) if args.header else {}
        payload = _json.loads(args.payload) if args.payload else {}
        if not args.secret:
            print("Se necesita --secret para generar JWT")
            return
        token = generate_jwt(header, payload, args.secret, args.alg)
        print("JWT generado:")
        print(token)
        if args.save:
            arr = []
            if TESTS_FILE.exists():
                arr = _json.loads(TESTS_FILE.read_text(encoding="utf-8"))
            arr.append({"token": token, "header": header, "payload": payload, "alg": args.alg, "timestamp": int(time.time())})
            TESTS_FILE.write_text(_json.dumps(arr, indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"Caso guardado en {TESTS_FILE}")
        return

    if not args.token:
        print("Usa --token para analizar un JWT o --generate para crear uno.")
        return

    print("Parseando token...")
    try:
        parsed = parse_jwt(args.token)
        print("Header:")
        print(json.dumps(parsed["header"], indent=2, ensure_ascii=False))
        print("Payload:")
        print(json.dumps(parsed["payload"], indent=2, ensure_ascii=False))
    except Exception as e:
        print("Error en parseo:", e)
        return

    ok, errs = validate_semantics(parsed["header"], parsed["payload"])
    if ok:
        print("Semántica OK")
    else:
        print("Errores semánticos:")
        for e in errs:
            print(" -", e)

    if args.secret:
        ok_sig, msg = verify_signature(args.token, args.secret)
        print("Verificación firma:", msg)
    else:
        print("No se proporcionó secreto; no se pudo verificar firma.")

if __name__ == "__main__":
    main()
