import os
from dotenv import load_dotenv

# Carga las variables del archivo .env
load_dotenv()

# config.py (o app.config dentro de tu __init__.py)
class Config:
    SECRET_KEY = 'tu_llave_secreta_aqui'
    # ... tus otras configuraciones actuales ...

    # 👑 BANDERAS DE SEGURIDAD PARA COOKIES (Estándar OWASP)
    SESSION_COOKIE_SECURE = True     # Fuerza a que la cookie viaje SOLO por HTTPS cifrado
    SESSION_COOKIE_HTTPONLY = True   # Bloquea el acceso a la cookie desde JavaScript (Mitiga XSS)
    SESSION_COOKIE_SAMESITE = 'Lax'  # Previene ataques de falsificación de peticiones en sitios cruzados (CSRF)