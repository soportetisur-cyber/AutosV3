import sqlite3

# Conectar a la base de datos local
conn = sqlite3.connect('flota.db')

try:
    # Agregar las dos columnas nuevas por defecto en 0 (sin permiso)
    conn.execute("ALTER TABLE usuarios ADD COLUMN permiso_usuarios INTEGER DEFAULT 0")
    conn.execute("ALTER TABLE usuarios ADD COLUMN permiso_reservas INTEGER DEFAULT 0")
    conn.commit()
    print("✅ Base de datos actualizada con éxito. ¡Permisos agregados!")
except sqlite3.OperationalError:
    print("⚠️ Las columnas ya existen, no es necesario hacer nada.")

conn.close()