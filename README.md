# Proyecto Final LF 2025 - Analizador y Validador JWT

Implementación de un analizador completo para JSON Web Tokens (JWT) aplicando teoría de lenguajes formales: análisis léxico, sintáctico, semántico, codificación/decodificación y verificación criptográfica.

## Estructura
(Ver arriba)

## Requisitos
- Python 3.10+
- pip install -r requirements.txt

## Cómo ejecutar
### CLI
```bash
python cli.py --token "<JWT>" --secret "mi_secret"
# generar:
python cli.py --generate --header '{"alg":"HS256"}' --payload '{"sub":"1"}' --secret "mi_secret" --alg HS256 --save
