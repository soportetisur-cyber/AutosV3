# init_db.py
import sqlite3
import json
from werkzeug.security import generate_password_hash

def inicializar_base_de_datos():
    print("Iniciando la creación de la base de datos...")
    
    with sqlite3.connect('flota.db') as conn:
        with open('schema.sql', 'r', encoding='utf-8') as f:
            conn.executescript(f.read())
        
        cursor = conn.cursor()
        
        # Verificar si ya existe un administrador
        cursor.execute("SELECT * FROM usuarios WHERE username = 'admin'")
        if not cursor.fetchone():
            print("Creando usuario Administrador por defecto...")
            hash_clave = generate_password_hash('admin123')
            permisos_admin = json.dumps(["all"]) 
            
            cursor.execute('''
                INSERT INTO usuarios (username, password_hash, rol, nombre_completo, activo, permisos)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', ('admin', hash_clave, 'admin', 'Administrador Global', 1, permisos_admin))
        
        conn.commit()
        print("¡Éxito! Base de datos 'flota.db' creada correctamente con el sistema RBAC.")

if __name__ == '__main__':
    inicializar_base_de_datos()