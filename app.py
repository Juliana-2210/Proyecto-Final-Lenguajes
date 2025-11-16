# archivo: app.py
from flask import Flask, request, jsonify
from analizadores.jwt.sintactico_jwt import parse_jwt
from analizadores.jwt.semantico_jwt import validate_semantics
from analizadores.jwt.crypto_jwt import verify_signature, generate_jwt
from pathlib import Path
import json, time, os

TESTS_FILE = Path("jwt_testcases.json")

app = Flask(__name__)

@app.route("/validate", methods=["POST"])
def validate_route():
    """
    POST JSON:
    { "token": "...", "secret": "optional-secret" }
    """
    data = request.get_json()
    if not data or "token" not in data:
        return jsonify({"ok": False, "error": "Se requiere 'token' en el body"}), 400
    token = data["token"]
    secret = data.get("secret")
    try:
        parsed = parse_jwt(token)
    except Exception as e:
        return jsonify({"ok": False, "phase": "sintaxis", "error": str(e)}), 400
    ok, errs = validate_semantics(parsed["header"], parsed["payload"])
    resp = {"ok": True, "header": parsed["header"], "payload": parsed["payload"], "semantic_ok": ok, "semantic_errors": errs}
    if secret:
        sig_ok, sig_msg = verify_signature(token, secret)
        resp["signature_ok"] = sig_ok
        resp["signature_msg"] = sig_msg
    return jsonify(resp), 200

@app.route("/generate", methods=["POST"])
def generate_route():
    """
    POST JSON:
    { "header": {...}, "payload": {...}, "secret": "...", "alg": "HS256" }
    """
    data = request.get_json()
    if not data:
        return jsonify({"ok": False, "error": "Se requiere JSON"}), 400
    header = data.get("header", {})
    payload = data.get("payload", {})
    secret = data.get("secret")
    alg = data.get("alg", "HS256")
    if not secret:
        return jsonify({"ok": False, "error": "Se requiere 'secret' para firmar"}), 400
    try:
        token = generate_jwt(header, payload, secret, alg)
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 400
    # opcional: guardar caso
    save = data.get("save", False)
    if save:
        arr = []
        if TESTS_FILE.exists():
            try:
                arr = json.loads(TESTS_FILE.read_text(encoding="utf-8"))
            except Exception:
                arr = []
        arr.append({"token": token, "header": header, "payload": payload, "alg": alg, "timestamp": int(time.time())})
        TESTS_FILE.write_text(json.dumps(arr, indent=2, ensure_ascii=False), encoding="utf-8")
    return jsonify({"ok": True, "token": token}), 200

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
