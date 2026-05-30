# routes.py — Sistema de gestión de flota
import os
import logging
import sqlite3
import json
from datetime import datetime, date, timedelta, timezone

from flask import (
    Blueprint, render_template, request, redirect,
    url_for, flash, session, current_app, jsonify
)
from werkzeug.security import generate_password_hash, check_password_hash

# ---------------------------------------------------------------------------
# Prevención de fallos si no se ha inicializado Limiter en __init__.py
# ---------------------------------------------------------------------------
try:
    from app import limiter
    _limiter_disponible = True
except ImportError:
    _limiter_disponible = False
    logging.warning(
        "[SEGURIDAD] Flask-Limiter no está instalado o importado correctamente. "
        "El endpoint /login NO tiene protección contra fuerza bruta. "
    )

    class _NoopLimiter:
        def limit(self, *args, **kwargs):
            def decorator(f):
                return f
            return decorator

    limiter = _NoopLimiter()

from app.utils import (
    get_db,
    procesar_y_comprimir_imagenes,
    login_required,
    permiso_requerido  # <-- NUEVO: Motor RBAC importado
)

# ---------------------------------------------------------------------------
# Constantes y Configuraciones
# ---------------------------------------------------------------------------
ZONA_HORARIA_MX = timezone(timedelta(hours=-6))  
HISTORIAL_POR_PAGINA = 50                           
EXTENSIONES_IMAGEN_PERMITIDAS = {'jpg', 'jpeg', 'png', 'gif', 'webp'}

TABLA_POR_TIPO = {
    'usuario': 'usuarios',
    'vehiculo': 'vehiculos',
}

core = Blueprint('core', __name__)

# ---------------------------------------------------------------------------
# Logger de auditoría
# ---------------------------------------------------------------------------
audit_logger = logging.getLogger('auditoria')

def registrar_auditoria(accion: str, entidad: str, entidad_id, detalle: str = ''):
    usuario_id = session.get('usuario_id', 'anonimo')
    username = session.get('username', 'anonimo')
    ip = request.remote_addr or request.headers.get('X-Forwarded-For', 'Desconocida')
    
    audit_logger.info(f"AUDIT | usuario={username}({usuario_id}) | ip={ip} | accion={accion} | {entidad}={entidad_id} | {detalle}")
    try:
        with get_db() as conn:
            conn.execute('''INSERT INTO audit_log (usuario_id, accion, entidad, entidad_id, ip, detalle, fecha_hora) VALUES (?, ?, ?, ?, ?, ?, ?)''', (usuario_id, accion, entidad, str(entidad_id), ip, detalle, _ahora_mx()))
    except Exception as e:
        current_app.logger.error(f"Fallo al escribir en audit_log: {e}")

def _ahora_mx() -> str:
    return datetime.now(ZONA_HORARIA_MX).strftime('%Y-%m-%d %H:%M:%S')

def _extension_permitida(nombre_archivo: str) -> bool:
    return '.' in nombre_archivo and nombre_archivo.rsplit('.', 1)[1].lower() in EXTENSIONES_IMAGEN_PERMITIDAS

def _es_imagen_valida(file_storage) -> bool:
    if not file_storage or not file_storage.filename: return False
    if not _extension_permitida(file_storage.filename): return False
    cabecera = file_storage.read(512)
    file_storage.seek(0)
    if cabecera.startswith(b'\x89PNG\r\n\x1a\n') or cabecera.startswith(b'\xff\xd8') or cabecera.startswith(b'GIF87a') or cabecera.startswith(b'GIF89a') or (cabecera.startswith(b'RIFF') and b'WEBP' in cabecera[8:12]): return True
    return False

def get_stats():
    with get_db() as conn:
        stats = {}
        hoy = date.today().isoformat()
        for estado in ['disponible', 'en_transito', 'mantenimiento', 'fuera_servicio']:
            stats[estado] = conn.execute("SELECT COUNT(*) FROM vehiculos WHERE estado = ?", (estado,)).fetchone()[0]
        stats['salidas_hoy'] = conn.execute("SELECT COUNT(*) FROM registros WHERE tipo='salida' AND DATE(fecha_hora)=?", (hoy,)).fetchone()[0]
        stats['entradas_hoy'] = conn.execute("SELECT COUNT(*) FROM registros WHERE tipo='entrada' AND DATE(fecha_hora)=?", (hoy,)).fetchone()[0]
        return stats

def _ruta_segura(carpeta_base: str, nombre_archivo: str):
    ruta_base_real = os.path.realpath(carpeta_base)
    ruta_candidata = os.path.realpath(os.path.join(carpeta_base, nombre_archivo.strip()))
    return ruta_candidata if ruta_candidata.startswith(ruta_base_real + os.sep) or ruta_candidata == ruta_base_real else None

# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------
@core.route('/login', methods=['GET', 'POST'])
@limiter.limit("5 per minute") 
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not username or not password:
            flash('Completa todos los campos.', 'error')
            return render_template('login.html')

        with get_db() as conn:
            user = conn.execute("SELECT * FROM usuarios WHERE username = ? AND activo = 1", (username,)).fetchone()

        if user and check_password_hash(user['password_hash'], password):
            session.clear()  
            
            # --- NUEVO: Desempaquetar el JSON de permisos ---
            permisos_lista = []
            if 'permisos' in user.keys() and user['permisos']:
                try:
                    permisos_lista = json.loads(user['permisos'])
                except Exception:
                    pass

            session.update({
                'usuario_id': user['id'],
                'username': user['username'],
                'rol': user['rol'],
                'nombre_completo': user['nombre_completo'],
                'permisos': permisos_lista, # Guardamos el array de checkboxes
            })
            registrar_auditoria('login', 'usuario', user['id'])
            destino = url_for('core.index') if user['rol'] in ['admin', 'supervisor'] else url_for('core.registrar_salida')
            return redirect(destino)

        flash('Usuario o contraseña incorrectos, o cuenta inactiva.', 'error')
    return render_template('login.html')

@core.route('/logout')
@login_required
def logout():
    registrar_auditoria('logout', 'usuario', session.get('usuario_id'))
    session.clear()
    return redirect(url_for('core.login'))

# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------
@core.route('/')
@login_required
def index():
    if session.get('rol') == 'usuario': return redirect(url_for('core.registrar_salida'))
    stats = get_stats()

    with get_db() as conn:
        vehiculos_dashboard = conn.execute('''SELECT v.placa, v.marca, v.modelo, v.estado, (SELECT u.nombre_completo FROM registros r JOIN usuarios u ON r.conductor_id = u.id WHERE r.vehiculo_id = v.id AND r.tipo = 'salida' ORDER BY r.fecha_hora DESC LIMIT 1) AS conductor, (SELECT r.destino FROM registros r WHERE r.vehiculo_id = v.id AND r.tipo = 'salida' ORDER BY r.fecha_hora DESC LIMIT 1) AS destino, (SELECT r.fecha_hora FROM registros r WHERE r.vehiculo_id = v.id ORDER BY r.fecha_hora DESC LIMIT 1) AS ultima_act FROM vehiculos v WHERE v.estado != 'baja' ORDER BY v.placa''').fetchall()
        actividad = conn.execute('''SELECT r.tipo, r.fecha_hora, v.placa, v.marca, u.nombre_completo, r.destino FROM registros r JOIN vehiculos v ON r.vehiculo_id = v.id JOIN usuarios u ON r.conductor_id = u.id ORDER BY r.fecha_hora DESC LIMIT 50''').fetchall()
        hace_7_dias = (datetime.now(ZONA_HORARIA_MX) - timedelta(days=6)).strftime('%Y-%m-%d')
        rows_grafica = conn.execute('''SELECT DATE(fecha_hora) AS dia, SUM(CASE WHEN tipo = 'salida' THEN 1 ELSE 0 END) AS salidas, SUM(CASE WHEN tipo = 'entrada' THEN 1 ELSE 0 END) AS entradas FROM registros WHERE DATE(fecha_hora) >= ? GROUP BY dia ORDER BY dia ASC''', (hace_7_dias,)).fetchall()

    conteo_por_dia = {r['dia']: r for r in rows_grafica}
    dias_grafica, salidas_grafica, entradas_grafica = [], [], []
    for i in range(6, -1, -1):
        fecha_calc = (datetime.now(ZONA_HORARIA_MX) - timedelta(days=i)).date()
        dias_grafica.append(fecha_calc.strftime('%d/%m'))
        fila = conteo_por_dia.get(fecha_calc.isoformat())
        salidas_grafica.append(fila['salidas'] if fila else 0)
        entradas_grafica.append(fila['entradas'] if fila else 0)

    now = datetime.now(ZONA_HORARIA_MX)
    meses = ['enero', 'febrero', 'marzo', 'abril', 'mayo', 'junio', 'julio', 'agosto', 'septiembre', 'octubre', 'noviembre', 'diciembre']
    fecha_str = f"{['lunes', 'martes', 'miércoles', 'jueves', 'viernes', 'sábado', 'domingo'][now.weekday()]}, {now.day} de {meses[now.month - 1]} de {now.year}"
    return render_template('index.html', stats=stats, fecha=fecha_str, vehiculos_dashboard=vehiculos_dashboard, actividad=actividad, datos_grafica={'labels': dias_grafica, 'salidas': salidas_grafica, 'entradas': entradas_grafica})

# ---------------------------------------------------------------------------
# Redirección de Reservas Antiguas a la vista unificada
# ---------------------------------------------------------------------------
@core.route('/reservas')
@login_required
def reservas():
    return redirect(url_for('core.calendario'))

# ---------------------------------------------------------------------------
# DASHBOARD CALENDARIO UNIFICADO (Fase 2)
# ---------------------------------------------------------------------------
@core.route('/calendario', methods=['GET', 'POST'])
@login_required
def calendario():
    hoy_str = date.today().isoformat()

    if request.method == 'POST':
        fecha_uso = request.form.get('fecha_uso', '')
        if fecha_uso < hoy_str:
            flash('Error: No se permiten registrar solicitudes para fechas pasadas.', 'error')
            return redirect(url_for('core.calendario'))

        solicitante_id = session.get('usuario_id') if session.get('rol') == 'usuario' else request.form.get('solicitante_id', session.get('usuario_id'))
        vehiculo_solicitado = request.form.get('vehiculo_solicitado_id')
        if not vehiculo_solicitado: vehiculo_solicitado = None

        with get_db() as conn:
            conn.execute('''INSERT INTO solicitudes (usuario_id, fecha_uso, motivo, destino, vehiculo_solicitado_id, estado) VALUES (?, ?, ?, ?, ?, 'pendiente')''', (solicitante_id, fecha_uso, request.form.get('motivo', ''), request.form.get('destino', ''), vehiculo_solicitado))
                         
        registrar_auditoria('crear_reserva_calendario', 'solicitud', solicitante_id, f"fecha={fecha_uso} unidad_solicitada={vehiculo_solicitado}")
        flash('✓ Reserva agendada correctamente. En espera de autorización.', 'success')
        return redirect(url_for('core.calendario'))

    with get_db() as conn:
        usuarios_lista = conn.execute("SELECT id, nombre_completo FROM usuarios WHERE activo=1 AND rol='usuario' ORDER BY nombre_completo").fetchall()
        
        # EL GANCHO: Traemos todas las unidades que trabajen (incluso si hoy andan en la calle)
        vehiculos_catalogo = conn.execute("SELECT id, placa, marca FROM vehiculos WHERE estado IN ('disponible', 'en_transito') ORDER BY placa").fetchall()

        # EL MAPA: Buscamos qué unidades ya fueron APROBADAS y en qué fechas
        aprobadas = conn.execute("SELECT vehiculo_asignado_id, fecha_uso FROM solicitudes WHERE estado = 'aprobada'").fetchall()
        bloqueos_dict = {}
        for a in aprobadas:
            vid = str(a['vehiculo_asignado_id'])
            if vid not in bloqueos_dict:
                bloqueos_dict[vid] = []
            bloqueos_dict[vid].append(a['fecha_uso'])

        if session.get('rol') in ['admin', 'supervisor']:
            lista_reservas = conn.execute('''SELECT s.*, u.nombre_completo AS solicitante, v.placa, v.marca, vs.placa AS placa_solicitada FROM solicitudes s LEFT JOIN usuarios u ON s.usuario_id = u.id LEFT JOIN vehiculos v ON s.vehiculo_asignado_id = v.id LEFT JOIN vehiculos vs ON s.vehiculo_solicitado_id = vs.id WHERE s.estado IN ('pendiente', 'aprobada') ORDER BY s.estado DESC, s.fecha_uso ASC''').fetchall()
        else:
            lista_reservas = conn.execute('''SELECT s.*, v.placa, v.marca, vs.placa AS placa_solicitada FROM solicitudes s LEFT JOIN vehiculos v ON s.vehiculo_asignado_id = v.id LEFT JOIN vehiculos vs ON s.vehiculo_solicitado_id = vs.id WHERE s.usuario_id = ? AND s.estado != 'completada' ORDER BY s.fecha_uso ASC''', (session.get('usuario_id'),)).fetchall()

    return render_template('calendario.html', usuarios_lista=usuarios_lista, vehiculos_catalogo=vehiculos_catalogo, reservas=lista_reservas, hoy_bloqueo=hoy_str, bloqueos_dict=bloqueos_dict, bloqueos_json=json.dumps(bloqueos_dict))


@core.route('/api/eventos-calendario')
@login_required
def api_eventos_calendario():
    with get_db() as conn:
        # TRANSPARENCIA TOTAL: Traemos TODAS las reservas de TODOS los usuarios sin importar el estado
        reservas = conn.execute('''
            SELECT s.id, s.fecha_uso, s.motivo, s.destino, s.estado, 
                   u.nombre_completo AS solicitante, 
                   vs.placa AS placa_solicitada,
                   va.placa AS placa_asignada
            FROM solicitudes s 
            LEFT JOIN usuarios u ON s.usuario_id = u.id 
            LEFT JOIN vehiculos vs ON s.vehiculo_solicitado_id = vs.id
            LEFT JOIN vehiculos va ON s.vehiculo_asignado_id = va.id
        ''').fetchall()

    eventos = []
    for r in reservas:
        # Asignación de Códigos de Color Semánticos
        if r['estado'] == 'pendiente': color = '#eab308' # Amarillo
        elif r['estado'] == 'aprobada': color = '#22c55e' # Verde
        elif r['estado'] == 'completada': color = '#3b82f6' # Azul (Historial finalizado)
        elif r['estado'] == 'rechazada': color = '#ef4444' # Rojo (Denegada)
        else: color = '#6b7280' # Gris por defecto

        # Mostramos la unidad Real Asignada; si aún no hay, mostramos la Sugerida
        unidad = r['placa_asignada'] if r['placa_asignada'] else (r['placa_solicitada'] if r['placa_solicitada'] else 'Cualquiera')
        
        # Etiqueta rápida: Si soy el dueño de la reserva, digo "Tú" para encontrarme rápido
        nombre_mostrar = "Tú" if r['solicitante'] == session.get('nombre_completo') else r['solicitante']

        eventos.append({
            'id': r['id'],
            'title': f"{nombre_mostrar} - {r['destino']}",
            'start': r['fecha_uso'],
            'backgroundColor': color, 'borderColor': color,
            'extendedProps': {
                'motivo': r['motivo'], 
                'destino': r['destino'], 
                'estado': r['estado'].title(), 
                'solicitante': nombre_mostrar, 
                'unidad_sugerida': unidad
            }
        })
    return jsonify(eventos)

@core.route('/calendario/actualizar/<int:id>', methods=['POST'])
@login_required
def actualizar_reserva_calendario(id):
    fecha = request.form.get('fecha_uso')
    destino = request.form.get('destino')
    motivo = request.form.get('motivo')
    
    vehiculo_solicitado = request.form.get('vehiculo_solicitado_id')
    if not vehiculo_solicitado: vehiculo_solicitado = None

    if fecha < date.today().isoformat():
        flash('Error: No se puede mover una reserva a una fecha pasada.', 'error')
        return redirect(url_for('core.calendario'))

    with get_db() as conn:
        reserva = conn.execute("SELECT usuario_id FROM solicitudes WHERE id=?", (id,)).fetchone()
        if not reserva or (session.get('rol') == 'usuario' and reserva['usuario_id'] != session.get('usuario_id')):
            flash('Seguridad: No tienes permiso para editar esta reserva.', 'error')
            return redirect(url_for('core.calendario'))

        conn.execute("UPDATE solicitudes SET fecha_uso=?, destino=?, motivo=?, vehiculo_solicitado_id=? WHERE id=?", (fecha, destino, motivo, vehiculo_solicitado, id))
    
    registrar_auditoria('actualizar_reserva_cal', 'solicitud', id)
    flash('✓ Reserva actualizada.', 'success')
    return redirect(url_for('core.calendario'))

@core.route('/calendario/eliminar/<int:id>', methods=['POST'])
@login_required
def eliminar_reserva_calendario(id):
    with get_db() as conn:
        reserva = conn.execute("SELECT usuario_id FROM solicitudes WHERE id=?", (id,)).fetchone()
        if not reserva or (session.get('rol') == 'usuario' and reserva['usuario_id'] != session.get('usuario_id')):
            flash('Seguridad: No tienes permiso para cancelar esta reserva.', 'error')
            return redirect(url_for('core.calendario'))

        conn.execute("DELETE FROM solicitudes WHERE id=?", (id,))
    
    registrar_auditoria('eliminar_reserva_cal', 'solicitud', id)
    flash('✓ Reserva cancelada y eliminada de la agenda.', 'success')
    return redirect(url_for('core.calendario'))


# --- APROBACIÓN DE RESERVAS CON RBAC ---
@core.route('/gestionar-reserva/<int:id>', methods=['POST'])
@login_required
@permiso_requerido('aprobar_reservas') 
def gestionar_reserva(id):
    accion = request.form.get('accion')
    vehiculo_id = request.form.get('vehiculo_id')

    with get_db() as conn:
        reserva = conn.execute("SELECT id, estado, fecha_uso FROM solicitudes WHERE id = ?", (id,)).fetchone()
        if not reserva: return redirect(url_for('core.calendario'))

        if accion == 'aprobar':
            if not vehiculo_id:
                flash('Error: Debes seleccionar un vehículo para aprobar.', 'error')
                return redirect(url_for('core.calendario'))
                
            # CANDADO DE DOBLE RESERVA: Verificar si el supervisor no está chocando con otra aprobada
            ocupado = conn.execute("SELECT id FROM solicitudes WHERE vehiculo_asignado_id = ? AND fecha_uso = ? AND estado = 'aprobada' AND id != ?", (vehiculo_id, reserva['fecha_uso'], id)).fetchone()
            if ocupado:
                flash('Error de logística: Esta unidad ya fue autorizada a otro conductor para esa misma fecha.', 'error')
                return redirect(url_for('core.calendario'))

            conn.execute("UPDATE solicitudes SET estado='aprobada', vehiculo_asignado_id=? WHERE id=?", (vehiculo_id, id))
        elif accion == 'rechazar':
            conn.execute("UPDATE solicitudes SET estado='rechazada' WHERE id=?", (id,))
    
    if accion == 'aprobar':
        registrar_auditoria('aprobar_reserva', 'solicitud', id, f"vehiculo_id={vehiculo_id}")
        flash('✓ Reserva aprobada y unidad asignada de forma exclusiva para esa fecha.', 'success')
    elif accion == 'rechazar':
        registrar_auditoria('rechazar_reserva', 'solicitud', id)
        flash('Reserva rechazada.', 'success')
        
    return redirect(url_for('core.calendario'))
# ---------------------------------------------------------------------------
# Registros Vehiculares
# ---------------------------------------------------------------------------
@core.route('/registrar-salida', methods=['GET', 'POST'])
@login_required
def registrar_salida():
    with get_db() as conn:
        # Cargamos los datos para mostrar la pantalla
        vehiculos = conn.execute("SELECT * FROM vehiculos WHERE estado='disponible' ORDER BY placa").fetchall()
        conductores = conn.execute("SELECT id, nombre_completo FROM usuarios WHERE activo=1 ORDER BY nombre_completo").fetchall()
        vehiculo_en_transito = conn.execute('''SELECT v.placa, v.marca, v.modelo FROM vehiculos v WHERE v.estado = 'en_transito' AND (SELECT conductor_id FROM registros WHERE vehiculo_id = v.id AND tipo = 'salida' ORDER BY fecha_hora DESC LIMIT 1) = ?''', (session.get('usuario_id'),)).fetchone() if session.get('rol') == 'usuario' else None
        reserva_activa = conn.execute('''SELECT s.id AS reserva_id, s.motivo, s.destino, v.id AS vehiculo_id, v.placa, v.marca, v.modelo, v.odometro FROM solicitudes s JOIN vehiculos v ON s.vehiculo_asignado_id = v.id WHERE s.usuario_id = ? AND s.estado = 'aprobada' ORDER BY s.fecha_uso ASC LIMIT 1''', (session.get('usuario_id'),)).fetchone() if session.get('rol') == 'usuario' else None

    # CUANDO EL USUARIO ENVÍA EL FORMULARIO
    if request.method == 'POST':
        if session.get('rol') == 'usuario' and vehiculo_en_transito:
            flash('Error: No puedes registrar una nueva salida.', 'error')
            return redirect(url_for('core.registrar_salida'))

        # Ahora sí, extraemos el 'vid' del formulario
        vid, cid, odometro, reserva_id = request.form.get('vehiculo_id'), request.form.get('conductor_id') if session.get('rol') in ['admin', 'supervisor'] else session.get('usuario_id'), request.form.get('odometro', 0), request.form.get('reserva_id')
        archivos = request.files.getlist('fotos')
        
        for archivo in archivos:
            if archivo.filename and not _es_imagen_valida(archivo):
                flash('Error: Archivo inválido detectado.', 'error')
                return redirect(url_for('core.registrar_salida'))

        # AQUÍ VA LA CORRECCIÓN: Buscamos la placa usando el 'vid'
        with get_db() as conn:
            vehiculo_row = conn.execute("SELECT placa FROM vehiculos WHERE id = ?", (vid,)).fetchone()
            placa = vehiculo_row['placa'] if vehiculo_row else 'general'

        string_fotos = procesar_y_comprimir_imagenes(archivos, subcarpeta=placa)

        with get_db() as conn:
            conn.execute('''INSERT INTO registros (vehiculo_id, conductor_id, registrado_por, tipo, destino, motivo, pasajeros, odometro_salida, descripcion_carga, fotos, notas, fecha_hora) VALUES (?, ?, ?, 'salida', ?, ?, ?, ?, ?, ?, ?, ?)''', (vid, cid, session.get('usuario_id'), request.form.get('destino', ''), request.form.get('motivo', ''), request.form.get('pasajeros', ''), odometro, request.form.get('descripcion_carga', ''), string_fotos, request.form.get('notas', ''), _ahora_mx()))
            conn.execute("UPDATE vehiculos SET estado='en_transito', odometro=? WHERE id=?", (odometro, vid))
            if reserva_id: conn.execute("UPDATE solicitudes SET estado='completada' WHERE id=?", (reserva_id,))

        registrar_auditoria('salida', 'vehiculo', vid, f"conductor={cid}")
        flash('✓ Registro de salida completado.', 'success')
        return redirect(url_for('core.index') if session.get('rol') in ['admin', 'supervisor'] else url_for('core.registrar_salida'))

    return render_template('registrar_salida.html', vehiculos=vehiculos, conductores=conductores, reserva_activa=reserva_activa, vehiculo_en_transito=vehiculo_en_transito)

@core.route('/registrar-entrada', methods=['GET', 'POST'])
@login_required
def registrar_entrada():
    with get_db() as conn:
        query_base = '''SELECT v.*, (SELECT odometro_salida FROM registros WHERE vehiculo_id = v.id AND tipo = 'salida' ORDER BY fecha_hora DESC LIMIT 1) AS odometro_salida FROM vehiculos v WHERE v.estado = 'en_transito' '''
        vehiculos = conn.execute(query_base + (" AND (SELECT conductor_id FROM registros WHERE vehiculo_id = v.id AND tipo = 'salida' ORDER BY fecha_hora DESC LIMIT 1) = ?" if session.get('rol') == 'usuario' else ""), (session.get('usuario_id'),) if session.get('rol') == 'usuario' else ()).fetchall()

    if request.method == 'POST':
        vid, odometro = request.form.get('vehiculo_id'), request.form.get('odometro', 0)
        archivos = request.files.getlist('fotos')
        for archivo in archivos:
            if archivo.filename and not _es_imagen_valida(archivo): return redirect(url_for('core.registrar_entrada'))

        # AQUÍ VA LA CORRECCIÓN DE LA ENTRADA
        with get_db() as conn:
            vehiculo_row = conn.execute("SELECT placa FROM vehiculos WHERE id = ?", (vid,)).fetchone()
            placa = vehiculo_row['placa'] if vehiculo_row else 'general'

        string_fotos = procesar_y_comprimir_imagenes(archivos, subcarpeta=placa)

        with get_db() as conn:
            salida = conn.execute("SELECT odometro_salida, conductor_id FROM registros WHERE vehiculo_id=? AND tipo='salida' ORDER BY fecha_hora DESC LIMIT 1", (vid,)).fetchone()
            km = int(odometro) - int(salida['odometro_salida'] or 0)
            conn.execute('''INSERT INTO registros (vehiculo_id, conductor_id, registrado_por, tipo, odometro_entrada, km_recorridos, fotos, notas, fecha_hora) VALUES (?, ?, ?, 'entrada', ?, ?, ?, ?, ?)''', (vid, salida['conductor_id'], session.get('usuario_id'), int(odometro), km, string_fotos, request.form.get('notas', ''), _ahora_mx()))
            conn.execute("UPDATE vehiculos SET estado='disponible', odometro=? WHERE id=?", (odometro, vid))

        registrar_auditoria('entrada', 'vehiculo', vid)
        flash('✓ Registro de entrada completado.', 'success')
        return redirect(url_for('core.index') if session.get('rol') in ['admin', 'supervisor'] else url_for('core.registrar_salida'))

    return render_template('registrar_entrada.html', vehiculos=vehiculos)

@core.route('/historial')
@login_required
def historial():
    pagina = max(1, request.args.get('pagina', 1, type=int))
    offset = (pagina - 1) * HISTORIAL_POR_PAGINA

    with get_db() as conn:
        q = '''SELECT r.*, v.placa, v.marca, v.modelo, u.nombre_completo AS conductor_nombre FROM registros r JOIN vehiculos v ON r.vehiculo_id = v.id JOIN usuarios u ON r.conductor_id = u.id ''' + ("WHERE r.conductor_id = ? " if session.get('rol') == 'usuario' else "") + "ORDER BY r.fecha_hora DESC LIMIT ? OFFSET ?"
        params = (session.get('usuario_id'), HISTORIAL_POR_PAGINA, offset) if session.get('rol') == 'usuario' else (HISTORIAL_POR_PAGINA, offset)
        registros = conn.execute(q, params).fetchall()

    return render_template('historial.html', registros=registros, pagina=pagina, por_pagina=HISTORIAL_POR_PAGINA)

@core.route('/eliminar-registro/<int:id>', methods=['POST'])
@login_required
@permiso_requerido('eliminar_registros') # 🔒 PROTECCIÓN RBAC
def eliminar_registro(id):
    with get_db() as conn:
        reg = conn.execute("SELECT fotos FROM registros WHERE id = ?", (id,)).fetchone()
        if not reg: return redirect(url_for('core.historial'))

        if reg['fotos']:
            carpeta_evidencias = os.path.join(current_app.root_path, 'static', 'evidencias')
            for nombre_foto in reg['fotos'].split(','):
                if not nombre_foto.strip(): continue
                ruta_foto = _ruta_segura(carpeta_evidencias, nombre_foto)
                if ruta_foto and os.path.exists(ruta_foto):
                    try: os.remove(ruta_foto)
                    except OSError: pass

        conn.execute("DELETE FROM registros WHERE id = ?", (id,))
        
    registrar_auditoria('eliminar_registro', 'registro', id)
    flash('✓ Registro e imágenes del servidor eliminados permanentemente.', 'success')
    return redirect(url_for('core.historial'))

# ---------------------------------------------------------------------------
# GESTIÓN FLOTA / RBAC (Fase 2)
# ---------------------------------------------------------------------------
@core.route('/gestion-flota')
@login_required
@permiso_requerido('ver_gestion') # 🔒 PROTECCIÓN RBAC
def gestion_flota():
    with get_db() as conn:
        vehiculos = conn.execute("SELECT * FROM vehiculos WHERE estado != 'baja' ORDER BY placa").fetchall()
        usuarios = conn.execute("SELECT * FROM usuarios WHERE activo = 1 ORDER BY rol, nombre_completo").fetchall()
    return render_template('gestion_flota.html', vehiculos=vehiculos, usuarios=usuarios)

@core.route('/agregar-usuario', methods=['POST'])
@login_required
@permiso_requerido('gestionar_usuarios') # 🔒 PROTECCIÓN RBAC
def agregar_usuario():
    username_nuevo = request.form.get('username', '').strip()
    password_nuevo = request.form.get('password', '')

    if not username_nuevo or not password_nuevo: return redirect(url_for('core.gestion_flota'))

    # JSON MAKER: Convertimos los checkboxes del form en un Array JSON para la BD
    permisos_json = json.dumps(request.form.getlist('permisos'))

    with get_db() as conn:
        existente = conn.execute("SELECT * FROM usuarios WHERE username = ?", (username_nuevo,)).fetchone()
        if existente:
            if existente['activo'] == 0:
                conn.execute('''UPDATE usuarios SET password_hash=?, rol=?, nombre_completo=?, licencia=?, fecha_nacimiento=?, telefono=?, permisos=?, activo=1 WHERE id=?''', (generate_password_hash(password_nuevo), request.form.get('rol'), request.form.get('nombre_completo', '').strip(), request.form.get('licencia', ''), request.form.get('fecha_nacimiento') or None, request.form.get('telefono', ''), permisos_json, existente['id']))
            else:
                flash('Error: El nombre de usuario ya se encuentra activo.', 'error')
                return redirect(url_for('core.gestion_flota'))
        else:
            try:
                conn.execute('''INSERT INTO usuarios (username, password_hash, rol, nombre_completo, licencia, fecha_nacimiento, telefono, permisos) VALUES (?, ?, ?, ?, ?, ?, ?, ?)''', (username_nuevo, generate_password_hash(password_nuevo), request.form.get('rol'), request.form.get('nombre_completo', '').strip(), request.form.get('licencia', ''), request.form.get('fecha_nacimiento') or None, request.form.get('telefono', ''), permisos_json))
            except sqlite3.IntegrityError:
                flash('Error: El nombre de usuario ya existe.', 'error')
                return redirect(url_for('core.gestion_flota'))

    registrar_auditoria('crear_usuario', 'usuario', username_nuevo)
    flash('✓ Perfil creado/reactivado exitosamente.', 'success')
    return redirect(url_for('core.gestion_flota'))

@core.route('/eliminar-usuario/<int:uid>', methods=['POST'])
@login_required
@permiso_requerido('gestionar_usuarios')
def eliminar_usuario(uid):
    if uid == session.get('usuario_id'): 
        flash('Seguridad: No puedes darte de baja a ti mismo.', 'error')
    else:
        with get_db() as conn: conn.execute("UPDATE usuarios SET activo = 0 WHERE id = ?", (uid,))
        registrar_auditoria('baja_usuario', 'usuario', uid)
        flash('✓ Usuario dado de baja.', 'success')
    return redirect(url_for('core.gestion_flota'))

@core.route('/agregar-vehiculo', methods=['POST'])
@login_required
@permiso_requerido('gestionar_vehiculos') # 🔒 PROTECCIÓN RBAC
def agregar_vehiculo():
    with get_db() as conn:
        conn.execute('''INSERT INTO vehiculos (placa, marca, modelo, anio, tipo, odometro, notas) VALUES (?, ?, ?, ?, ?, ?, ?)''', (request.form.get('placa', ''), request.form.get('marca', ''), request.form.get('modelo', ''), request.form.get('anio', 2024), request.form.get('tipo', 'Camioneta'), request.form.get('odometro', 0), request.form.get('notas', '')))
    registrar_auditoria('agregar_vehiculo', 'vehiculo', request.form.get('placa', ''))
    flash('✓ Vehículo agregado.', 'success')
    return redirect(url_for('core.gestion_flota'))

@core.route('/eliminar-vehiculo/<int:vid>', methods=['POST'])
@login_required
@permiso_requerido('gestionar_vehiculos')
def eliminar_vehiculo(vid):
    with get_db() as conn: conn.execute("UPDATE vehiculos SET estado = 'baja' WHERE id = ?", (vid,))
    registrar_auditoria('baja_vehiculo', 'vehiculo', vid)
    flash('✓ Vehículo dado de baja.', 'success')
    return redirect(url_for('core.gestion_flota'))

@core.route('/editar/<tipo>/<int:id>', methods=['GET', 'POST'])
@login_required
@permiso_requerido('editar_registros') # 🔒 PROTECCIÓN RBAC
def editar(tipo, id):
    if tipo not in TABLA_POR_TIPO: return redirect(url_for('core.gestion_flota'))
    tabla = TABLA_POR_TIPO[tipo]

    if request.method == 'POST':
        with get_db() as conn:
            if tipo == 'usuario':
                if session.get('rol') == 'supervisor':
                    target_user = conn.execute("SELECT rol FROM usuarios WHERE id = ?", (id,)).fetchone()
                    if target_user and target_user['rol'] == 'admin':
                        flash('Seguridad: No tienes permisos para modificar perfiles de Administradores.', 'error')
                        return redirect(url_for('core.gestion_flota'))

                if session.get('rol') == 'admin':
                    pwd = request.form.get('password', '')
                    permisos_json = json.dumps(request.form.getlist('permisos')) # Empaquetar JSON
                    
                    if pwd:
                        conn.execute('''UPDATE usuarios SET username=?, rol=?, nombre_completo=?, licencia=?, fecha_nacimiento=?, telefono=?, password_hash=?, permisos=? WHERE id=?''', (request.form.get('username', '').strip(), request.form.get('rol'), request.form.get('nombre_completo', '').strip(), request.form.get('licencia', ''), request.form.get('fecha_nacimiento') or None, request.form.get('telefono', ''), generate_password_hash(pwd), permisos_json, id))
                    else:
                        conn.execute('''UPDATE usuarios SET username=?, rol=?, nombre_completo=?, licencia=?, fecha_nacimiento=?, telefono=?, permisos=? WHERE id=?''', (request.form.get('username', '').strip(), request.form.get('rol'), request.form.get('nombre_completo', '').strip(), request.form.get('licencia', ''), request.form.get('fecha_nacimiento') or None, request.form.get('telefono', ''), permisos_json, id))
                
                # Un supervisor solo puede editar cosas básicas de operadores
                elif session.get('rol') == 'supervisor' and 'gestionar_usuarios' in session.get('permisos', []):
                    conn.execute("UPDATE usuarios SET licencia=?, telefono=? WHERE id=?", (request.form.get('licencia', ''), request.form.get('telefono', ''), id))

            elif tipo == 'vehiculo':
                if session.get('rol') == 'admin' or 'gestionar_vehiculos' in session.get('permisos', []):
                    conn.execute("UPDATE vehiculos SET placa=?, marca=?, modelo=?, estado=? WHERE id=?", (request.form.get('placa'), request.form.get('marca'), request.form.get('modelo'), request.form.get('estado'), id))
                else:
                    conn.execute("UPDATE vehiculos SET estado=? WHERE id=?", (request.form.get('estado'), id))

        registrar_auditoria(f'editar_{tipo}', tabla, id)
        flash('✓ Registro actualizado.', 'success')
        return redirect(url_for('core.gestion_flota'))

    with get_db() as conn:
        data = conn.execute(f"SELECT * FROM {tabla} WHERE id=?", (id,)).fetchone()
        
    if not data: return redirect(url_for('core.gestion_flota'))
    
    # Extra: Si vamos a editar un usuario, leemos su JSON de permisos y lo mandamos a la pantalla como lista pura
    permisos_actuales = []
    if tipo == 'usuario' and data['permisos']:
        try: permisos_actuales = json.loads(data['permisos'])
        except: pass

    return render_template('editar.html', tipo=tipo, data=data, permisos_actuales=permisos_actuales)