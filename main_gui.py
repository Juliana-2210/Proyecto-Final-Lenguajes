# archivo: main_gui.py
import tkinter as tk
from tkinter import scrolledtext, messagebox
from analizadores.jwt.sintactico_jwt import parse_jwt
from analizadores.jwt.semantico_jwt import validate_semantics
from analizadores.jwt.crypto_jwt import verify_signature, generate_jwt
import json

def on_validate():
    token = code_entry.get("1.0", "end-1c").strip()
    secret = secret_entry.get().strip()
    if not token:
        messagebox.showwarning("Aviso", "Ingresa un token JWT.")
        return
    try:
        parsed = parse_jwt(token)
    except Exception as e:
        messagebox.showerror("Error sintáctico", str(e))
        return
    header_text.config(state="normal")
    header_text.delete("1.0", "end")
    header_text.insert("1.0", json.dumps(parsed["header"], indent=2, ensure_ascii=False))
    header_text.config(state="disabled")

    payload_text.config(state="normal")
    payload_text.delete("1.0", "end")
    payload_text.insert("1.0", json.dumps(parsed["payload"], indent=2, ensure_ascii=False))
    payload_text.config(state="disabled")

    ok, errs = validate_semantics(parsed["header"], parsed["payload"])
    sem_text.config(state="normal")
    sem_text.delete("1.0", "end")
    if ok:
        sem_text.insert("1.0", "Semántica OK")
    else:
        sem_text.insert("1.0", "\n".join(errs))
    sem_text.config(state="disabled")

    if secret:
        ok_sig, msg = verify_signature(token, secret)
        sig_text.config(state="normal")
        sig_text.delete("1.0", "end")
        sig_text.insert("1.0", msg)
        sig_text.config(state="disabled")
    else:
        sig_text.config(state="normal")
        sig_text.delete("1.0", "end")
        sig_text.insert("1.0", "No se proporcionó secreto")
        sig_text.config(state="disabled")

def on_generate():
    try:
        header = json.loads(header_input.get("1.0", "end-1c").strip() or "{}")
    except Exception as e:
        messagebox.showerror("Header JSON inválido", str(e))
        return
    try:
        payload = json.loads(payload_input.get("1.0", "end-1c").strip() or "{}")
    except Exception as e:
        messagebox.showerror("Payload JSON inválido", str(e))
        return
    secret = secret_entry.get().strip()
    alg = alg_var.get()
    if not secret:
        messagebox.showwarning("Se necesita secreto", "Ingresa secret para firmar")
        return
    token = generate_jwt(header, payload, secret, alg)
    code_entry.delete("1.0", "end")
    code_entry.insert("1.0", token)
    messagebox.showinfo("JWT generado", "Token generado y puesto en área principal")

root = tk.Tk()
root.title("Analizador y Validador JWT - GUI")

tk.Label(root, text="Token / Código JWT:").grid(row=0, column=0, sticky="w")
code_entry = scrolledtext.ScrolledText(root, width=80, height=4)
code_entry.grid(row=1, column=0, columnspan=3)

tk.Label(root, text="Secreto (HMAC):").grid(row=2, column=0, sticky="w")
secret_entry = tk.Entry(root, width=40, show="*")
secret_entry.grid(row=2, column=1, sticky="w")
tk.Label(root, text="Algoritmo:").grid(row=2, column=2, sticky="w")
alg_var = tk.StringVar(value="HS256")
tk.OptionMenu(root, alg_var, "HS256", "HS384").grid(row=2, column=3, sticky="w")

validate_btn = tk.Button(root, text="Validar Token", command=on_validate)
validate_btn.grid(row=3, column=0, pady=6)
generate_btn = tk.Button(root, text="Generar JWT desde header/payload", command=on_generate)
generate_btn.grid(row=3, column=1, pady=6)

tk.Label(root, text="Header (JSON):").grid(row=4, column=0, sticky="w")
header_input = scrolledtext.ScrolledText(root, width=40, height=8)
header_input.grid(row=5, column=0)
tk.Label(root, text="Payload (JSON):").grid(row=4, column=1, sticky="w")
payload_input = scrolledtext.ScrolledText(root, width=40, height=8)
payload_input.grid(row=5, column=1)

tk.Label(root, text="Header decodificado:").grid(row=6, column=0, sticky="w")
header_text = scrolledtext.ScrolledText(root, width=40, height=8)
header_text.grid(row=7, column=0)
header_text.config(state="disabled")

tk.Label(root, text="Payload decodificado:").grid(row=6, column=1, sticky="w")
payload_text = scrolledtext.ScrolledText(root, width=40, height=8)
payload_text.grid(row=7, column=1)
payload_text.config(state="disabled")

tk.Label(root, text="Errores Semánticos:").grid(row=8, column=0, sticky="w")
sem_text = scrolledtext.ScrolledText(root, width=40, height=6)
sem_text.grid(row=9, column=0)
sem_text.config(state="disabled")

tk.Label(root, text="Resultado Verificación Firma:").grid(row=8, column=1, sticky="w")
sig_text = scrolledtext.ScrolledText(root, width=40, height=6)
sig_text.grid(row=9, column=1)
sig_text.config(state="disabled")

root.mainloop()
