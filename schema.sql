-- schema.sql
CREATE TABLE IF NOT EXISTS usuarios (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    rol TEXT NOT NULL,
    nombre_completo TEXT,
    licencia TEXT,
    fecha_nacimiento DATE,
    telefono TEXT,
    permisos TEXT DEFAULT '[]',
    activo INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS vehiculos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    placa TEXT UNIQUE NOT NULL,
    marca TEXT,
    modelo TEXT,
    anio INTEGER,
    tipo TEXT,
    odometro INTEGER DEFAULT 0,
    notas TEXT,
    estado TEXT DEFAULT 'disponible'
);

CREATE TABLE IF NOT EXISTS registros (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vehiculo_id INTEGER,
    conductor_id INTEGER,
    registrado_por INTEGER,
    tipo TEXT NOT NULL,
    destino TEXT,
    motivo TEXT,
    pasajeros TEXT,
    odometro_salida INTEGER,
    odometro_entrada INTEGER,
    km_recorridos INTEGER,
    descripcion_carga TEXT,
    fotos TEXT,
    notas TEXT,
    fecha_hora DATETIME,
    FOREIGN KEY(vehiculo_id) REFERENCES vehiculos(id),
    FOREIGN KEY(conductor_id) REFERENCES usuarios(id)
);

CREATE TABLE IF NOT EXISTS solicitudes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    usuario_id INTEGER,
    vehiculo_asignado_id INTEGER,
    vehiculo_solicitado_id INTEGER,
    fecha_uso DATE,
    motivo TEXT,
    destino TEXT,
    estado TEXT DEFAULT 'pendiente',
    FOREIGN KEY(usuario_id) REFERENCES usuarios(id),
    FOREIGN KEY(vehiculo_asignado_id) REFERENCES vehiculos(id),
    FOREIGN KEY(vehiculo_solicitado_id) REFERENCES vehiculos(id)
);