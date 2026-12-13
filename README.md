# Lizto · Consulta de Clientes por Especialista

Interfaz web ligera (FastAPI + HTML/JS) para consultar los clientes atendidos por cada especialista desde una fecha determinada usando la API interna de [app.lizto.co](https://app.lizto.co), agrupando por **cliente único**.

Configurada actualmente para la sede **CALI - Chipichape** (`location_id=8`, `register_id=8`), pero preparada para agregar más sedes fácilmente.

## Estructura
- `lizto_client.py` — Cliente de la API de Lizto:
  - Login con cookies de sesión + extracción automática de `csrf-token`, `tenant-slug` y `user-uuid`.
  - Selección de sede (`PUT /app/setCurLocation`).
  - Re-login automático cuando la sesión expira (`HTTP 419`).
  - Paginación automática del reporte `salesByStaffToCustomer`.
  - Agrupación por cliente único (`group_by_customer`) deduplicando el total de facturas con múltiples servicios.
- `app.py` — Servidor FastAPI con caché en memoria (10 min especialistas, 3 min reporte) para respetar el límite de peticiones de Lizto y exportación a CSV compatible con Excel.
- `static/index.html` — Interfaz web con filtro por especialista, rango de fechas (`Desde`/`Hasta` y atajos rápidos), tarjetas de resumen, vista **Clientes únicos** (con filas expandibles y link rápido a WhatsApp) y vista **Detalle por servicio**.
- `.env` — Credenciales locales y sede por defecto (excluido de git en `.gitignore`).

## Cómo ejecutarlo

En PowerShell, dentro de esta carpeta:

```powershell
# 1. Activar el entorno virtual (ya está creado e instalado)
.\.venv\Scripts\Activate.ps1

# 2. Iniciar la aplicación
uvicorn app:app --reload --port 8000
```

Luego abre en tu navegador: **http://localhost:8000**

## Cómo agregar más sedes después

Agrega la variable opcional `LIZTO_EXTRA_LOCATIONS` en tu archivo `.env` como un arreglo JSON:

```env
LIZTO_EXTRA_LOCATIONS=[{"id": 9, "register_id": 9, "name": "Otra Sede"}]
```

Cuando exista más de una sede configurada, el selector de **Sede** aparecerá automáticamente en la interfaz.

## Notas importantes
- **Límite de peticiones (HTTP 429):** Lizto limita `/api/v1/reports/salesByStaffToCustomer` y puede bloquear temporalmente con `429 Too Many Attempts` (`Retry-After`). La app usa caché en memoria para evitar consultas repetidas innecesarias.
- **Seguridad:** No subas `.env` a ningún repositorio. Si compartiste tu contraseña fuera de `.env`, se recomienda cambiarla y actualizar el archivo.
