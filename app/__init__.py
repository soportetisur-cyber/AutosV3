import os
import sqlite3
from flask import Flask
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# Inicializamos el limitador de peticiones global
limiter = Limiter(
    key_func=get_remote_address,
    default_limits=["200 per minute"],
    storage_uri="memory://"
)

def create_app():
    app = Flask(__name__)
    
    # Configuraciones base y seguridad
    app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'desarrollo_local_key')
    app.config['SESSION_COOKIE_SECURE'] = False  
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
    app.config['DB_PATH'] = os.path.join(app.root_path, '..', 'flota.db')

    limiter.init_app(app)

    with sqlite3.connect(app.config['DB_PATH']) as conn:
        # Creación de la tabla de auditoría
        conn.execute('''
            CREATE TABLE IF NOT EXISTS audit_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                usuario_id  TEXT,
                accion      TEXT NOT NULL,
                entidad     TEXT,
                entidad_id  TEXT,
                ip          TEXT,
                detalle     TEXT,
                fecha_hora  DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.commit()

    # Registro de las rutas unificadas
    from app.routes import core
    app.register_blueprint(core)

    return app