import sqlite3
import os
import uuid
from functools import wraps
from flask import session, redirect, url_for, flash, current_app
from PIL import Image
from werkzeug.security import generate_password_hash
from contextlib import contextmanager

@contextmanager
def get_db():
    db_path = current_app.config.get('DB_PATH', 'flota.db')
    
    # Aumentamos el timeout a 15 segundos para mayor resiliencia
    conn = sqlite3.connect(db_path, timeout=15)
    conn.row_factory = sqlite3.Row
    
    try:
        # Habilitar WAL MODE para alta concurrencia
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        
        yield conn
        
        # 🔥 CRÍTICO: Si todo salió bien, forzamos el guardado y soltamos el candado
        conn.commit() 
        
    except Exception as e:
        # 🔥 CRÍTICO: Si hay un error (ej. pantallazo), deshacemos la operación para NO bloquear la BD
        conn.rollback()
        raise e
        
    finally:
        # Cerramos la conexión limpiamente
        conn.close()


def procesar_y_comprimir_imagenes(lista_archivos, subcarpeta='general'):
    if not lista_archivos:
        return ""
    
    nombres_fotos = []
    # Definimos la ruta base dinámica: app/static/evidencias/{placa}
    ruta_base = os.path.join(current_app.root_path, 'static', 'evidencias', subcarpeta)
    
    # Crea la subcarpeta de la unidad automáticamente si no existe en el disco duro
    os.makedirs(ruta_base, exist_ok=True)
    
    for archivo in lista_archivos:
        if archivo and archivo.filename != "":
            extension = os.path.splitext(archivo.filename)[1].lower()
            if extension not in ['.jpg', '.jpeg', '.png', '.webp']:
                continue
                
            # Generamos un nombre único para evitar duplicados
            nombre_unico = f"img_{uuid.uuid4().hex}{extension}"
            ruta_guardado = os.path.join(ruta_base, nombre_unico)
            
            try:
                img = Image.open(archivo)
                if img.mode in ('RGBA', 'LA') and extension in ['.jpg', '.jpeg']:
                    img = img.convert('RGB')
                
                # Redimensionamos a un tamaño óptimo para pantallas (máximo 1600px)
                img.thumbnail((1600, 1600))
                # Guardamos con compresión óptima del 75%
                img.save(ruta_guardado, optimize=True, quality=75)
                
                # Guardamos la ruta relativa estructurada en la BD: "TAB-001/nombre.jpg"
                nombres_fotos.append(f"{subcarpeta}/{nombre_unico}")
            except Exception as e:
                print(f"Error procesando imagen: {e}")
                
    return ",".join(nombres_fotos)


# --- DECORADORES DE SEGURIDAD BLINDADOS ---
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'usuario_id' not in session: return redirect(url_for('core.login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get('rol') != 'admin':
            flash('Acceso denegado: Permisos insuficientes.', 'error')
            return redirect(url_for('core.index'))
        return f(*args, **kwargs)
    return decorated_function

def admin_or_supervisor_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if session.get('rol') not in ['admin', 'supervisor']:
            flash('Acceso denegado.', 'error')
            return redirect(url_for('core.registrar_salida'))
        return f(*args, **kwargs)
    return decorated_function


# --- NUEVO DECORADOR RBAC (CONTROL DE ACCESO POR ROLES GRANULAR) ---
def permiso_requerido(permiso_especifico):
    """Decorador RBAC: Verifica si el supervisor tiene la casilla activada"""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            # El admin global siempre pasa
            if session.get('rol') == 'admin':
                return f(*args, **kwargs)
            
            # Revisamos la lista de permisos del supervisor
            permisos_usuario = session.get('permisos', [])
            
            if permiso_especifico not in permisos_usuario and "all" not in permisos_usuario:
                flash(f'Seguridad: Acción denegada. Necesitas el permiso: {permiso_especifico}.', 'error')
                return redirect(url_for('core.index'))
                
            return f(*args, **kwargs)
        return decorated_function
    return decorator