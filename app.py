from __future__ import annotations

import csv
import io
import json
import os
import secrets
import threading
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Query
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from lizto_client import (
    LiztoAuthError,
    LiztoClient,
    LiztoError,
    LocationConfig,
    group_by_customer,
    load_locations,
)

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
CACHE_DIR = BASE_DIR / "data_cache"
CACHE_DIR.mkdir(exist_ok=True)

INTERNAL_API_KEY = os.getenv("LIZTO_INTERNAL_API_KEY", "").strip()
SESSION_TTL = int(os.getenv("LIZTO_SESSION_TTL", "14400"))  # 4 hours idle TTL
COLOMBIA_TZ = timezone(timedelta(hours=-5))
DAILY_INCOME_CHECK_ENABLED = os.getenv("LIZTO_DAILY_INCOME_CHECK_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")
DAILY_INCOME_CHECK_TIME = os.getenv("LIZTO_DAILY_INCOME_CHECK_TIME", "21:00").strip()
DAILY_INCOME_LOCATIONS_RAW = os.getenv("LIZTO_DAILY_INCOME_LOCATIONS", "").strip()
DAILY_INCOME_FILE = CACHE_DIR / "daily_income_latest.json"

app = FastAPI(title="Lizto · Consulta de Clientes por Especialista", version="2.0.0")
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

LOCATIONS: list[LocationConfig] = load_locations()
LOCATIONS_BY_ID: dict[int, LocationConfig] = {loc.id: loc for loc in LOCATIONS}
DEFAULT_LOCATION = LOCATIONS[0]

# Fallback client for standalone local usage when .env credentials are configured
# and no X-Lizto-Session header is sent.
_default_client = LiztoClient(
    default_location_id=DEFAULT_LOCATION.id,
    default_register_id=DEFAULT_LOCATION.register_id,
)

# Per-user in-memory session pool: token -> {client, email, user_uuid, tenant_slug, created_at, last_used}
_sessions_lock = threading.RLock()
_sessions: dict[str, dict[str, Any]] = {}

# Simple in-memory + disk TTL cache to stay well under Lizto's rate limits.
_STAFF_CACHE_TTL = 86400  # 24 hours (specialists rarely change)
_REPORT_CACHE_TTL = 300   # 5 min
_staff_cache: dict[int, tuple[float, list[dict[str, Any]]]] = {}
_report_cache: dict[tuple[str, int, int | None, str, str], tuple[float, dict[str, Any]]] = {}


class LoginPayload(BaseModel):
    email: str
    password: str
    location_id: int | None = None
    tenant_slug: str | None = None


class CreateCustomerPayload(BaseModel):
    first_name: str
    last_name: str = ""
    identification: str = ""
    cellphone: str = ""
    email: str = ""
    indicator: str = "57"
    location_id: int | None = None


class CreateReservationPayload(BaseModel):
    customer_id: int
    staff_id: int
    service_id: int
    date: str
    time: str
    duration_minutes: int = 60
    price_id: int | None = None
    price_value: float = 0
    note: str = ""
    ignore_schedule: bool = False
    selected_for_customer: bool = False
    state_id: int | None = None
    location_id: int | None = None


class ChangeReservationStaffPayload(BaseModel):
    detail_id: int
    staff_id: int = 1
    selected_for_customer: bool = False
    location_id: int | None = None


class UpdateReservationStatePayload(BaseModel):
    state_id: int
    location_id: int | None = None


class CreateDepositPayload(BaseModel):
    customer_id: int
    amount: float
    pay_method_id: int
    voucher_category_id: int | None = None
    note: str = ""
    payment_verification_code: str = ""
    location_id: int | None = None


class SubtrackStockPayload(BaseModel):
    product_id: int
    quantity: float
    annotations: str = ""
    cost: float | None = None
    code_movement_type: int = 201
    date: str | None = None
    location_id: int | None = None


class AddStockPayload(BaseModel):
    product_id: int
    quantity: float
    annotations: str = ""
    cost: float | None = None
    code_movement_type: int = 108
    date: str | None = None
    location_id: int | None = None


def _verify_internal_key(x_internal_key: str | None) -> None:
    if not INTERNAL_API_KEY:
        return
    if not x_internal_key or not secrets.compare_digest(
        x_internal_key.encode("utf-8"), INTERNAL_API_KEY.encode("utf-8")
    ):
        raise HTTPException(status_code=403, detail="API key interna inválida o faltante.")


def _cleanup_expired_sessions() -> None:
    now = time.time()
    with _sessions_lock:
        expired = [
            tok for tok, entry in _sessions.items() if (now - entry["last_used"]) > SESSION_TTL
        ]
        for tok in expired:
            _sessions.pop(tok, None)


def _resolve_session(
    x_lizto_session: str | None,
) -> tuple[LiztoClient, str]:
    """Return (LiztoClient, cache_scope) for the request."""
    _cleanup_expired_sessions()

    if x_lizto_session:
        with _sessions_lock:
            entry = _sessions.get(x_lizto_session)
            if not entry:
                raise HTTPException(
                    status_code=401,
                    detail="La sesión de Lizto expiró o no existe. Inicia sesión nuevamente.",
                )
            entry["last_used"] = time.time()
            scope = entry.get("user_uuid") or entry.get("email") or x_lizto_session[:12]
            return entry["client"], str(scope)

    # Standalone fallback (only when internal API key is not enforced and .env has creds)
    if not INTERNAL_API_KEY and _default_client.email and _default_client.password:
        return _default_client, "default"

    raise HTTPException(
        status_code=401,
        detail="Se requiere iniciar sesión en Lizto (header X-Lizto-Session).",
    )


def _staff_cache_file(location_id: int) -> Path:
    return CACHE_DIR / f"staff_{location_id}.json"


def _load_staff_from_disk(location_id: int) -> tuple[float, list[dict[str, Any]]] | None:
    path = _staff_cache_file(location_id)
    if not path.exists():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        ts = float(payload.get("ts", 0))
        items = payload.get("items") or []
        if items and (time.time() - ts) < _STAFF_CACHE_TTL:
            return ts, items
    except Exception:
        pass
    return None


def _save_staff_to_disk(location_id: int, items: list[dict[str, Any]]) -> None:
    try:
        _staff_cache_file(location_id).write_text(
            json.dumps({"ts": time.time(), "items": items}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    except Exception:
        pass


def _resolve_location(
    location_id: int | None,
    lizto_client: LiztoClient | None = None,
) -> LocationConfig:
    if lizto_client is not None:
        allowed = lizto_client.get_allowed_locations()
        if allowed:
            if location_id is None:
                return next(
                    (l for l in allowed if l.id == lizto_client.default_location_id),
                    allowed[0],
                )
            found = next((l for l in allowed if l.id == location_id), None)
            if not found:
                raise HTTPException(
                    status_code=403,
                    detail=f"Tu usuario de Lizto no tiene acceso a la sede {location_id}.",
                )
            return found

    if location_id is None:
        return DEFAULT_LOCATION
    loc = LOCATIONS_BY_ID.get(location_id)
    if not loc:
        raise HTTPException(status_code=400, detail=f"Sede no configurada: {location_id}")
    return loc


def _locations_payload(lizto_client: LiztoClient | None = None) -> dict[str, Any]:
    if lizto_client is not None:
        allowed = lizto_client.get_allowed_locations()
        if allowed:
            default_id = (
                lizto_client.default_location_id
                if any(l.id == lizto_client.default_location_id for l in allowed)
                else allowed[0].id
            )
            return {
                "default_location_id": default_id,
                "locations": [
                    {"id": loc.id, "register_id": loc.register_id, "name": loc.name}
                    for loc in allowed
                ],
                "today": date.today().isoformat(),
            }
    return {
        "default_location_id": DEFAULT_LOCATION.id,
        "locations": [
            {"id": loc.id, "register_id": loc.register_id, "name": loc.name} for loc in LOCATIONS
        ],
        "today": date.today().isoformat(),
    }


def _validate_iso_date(value: str, field_name: str) -> str:
    try:
        parsed = date.fromisoformat(value)
        return parsed.isoformat()
    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail=f"Fecha inválida en '{field_name}'. Usa formato YYYY-MM-DD."
        ) from exc


def _fetch_report_data(
    lizto_client: LiztoClient,
    cache_scope: str,
    loc: LocationConfig,
    staff_id: int | None,
    date_from: str,
    date_to: str,
    refresh: bool = False,
) -> dict[str, Any]:
    cache_key = (cache_scope, loc.id, staff_id, date_from, date_to)
    now = time.time()

    if not refresh and cache_key in _report_cache:
        ts, cached = _report_cache[cache_key]
        if now - ts < _REPORT_CACHE_TTL:
            return {**cached, "cached": True}

    cached_staff_ids: list[int] | None = None
    if staff_id is None:
        staff_items: list[dict[str, Any]] | None = None
        if loc.id in _staff_cache and (now - _staff_cache[loc.id][0]) < _STAFF_CACHE_TTL:
            staff_items = _staff_cache[loc.id][1]
        else:
            disk = _load_staff_from_disk(loc.id)
            if disk is not None:
                _staff_cache[loc.id] = disk
                staff_items = disk[1]
        if staff_items:
            cached_staff_ids = [int(s["id"]) for s in staff_items if s.get("id") is not None]

    raw = lizto_client.get_sales_by_staff(
        date_from=date_from,
        date_to=date_to,
        staff_id=staff_id,
        location_id=loc.id,
        register_id=loc.register_id,
        staff_ids=cached_staff_ids,
    )
    details = raw["details"]
    customers = group_by_customer(details)

    distinct_tx_totals: dict[Any, float] = {}
    distinct_visits: set[tuple[Any, str]] = set()
    for row in details:
        tx_id = row.get("transaction_id")
        if tx_id is not None and tx_id not in distinct_tx_totals:
            distinct_tx_totals[tx_id] = float(row.get("transaction_total") or 0)
        distinct_visits.add((row.get("customer_id"), row.get("visit_day") or ""))

    result = {
        "location": {"id": loc.id, "register_id": loc.register_id, "name": loc.name},
        "staff_id": staff_id,
        "from": date_from,
        "to": date_to,
        "summary": {
            "unique_customers": len(customers),
            "total_visits": len(distinct_visits),
            "total_items": round(sum(float(r.get("quantity_sale") or 0) for r in details), 2),
            "total_amount": round(sum(distinct_tx_totals.values()), 2),
            "raw_rows": len(details),
            "pages_fetched": raw["pages_fetched"],
            "truncated": raw["truncated"],
            "aggregated_by_staff": bool(raw.get("aggregated_by_staff")),
            "staff_queried_count": int(raw.get("staff_queried_count") or 0),
        },
        "customers": customers,
        "details": details,
        "cached": False,
    }
    _report_cache[cache_key] = (now, result)
    return result


@app.get("/")
def index() -> FileResponse:
    return FileResponse(str(STATIC_DIR / "index.html"))


@app.get("/health")
def health() -> dict[str, Any]:
    _cleanup_expired_sessions()
    with _sessions_lock:
        active_sessions = len(_sessions)
    return {
        "status": "ok",
        "version": "2.0.0",
        "active_sessions": active_sessions,
        "locations_count": len(LOCATIONS),
    }


@app.post("/api/auth/login")
def auth_login(
    payload: LoginPayload,
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)

    email = payload.email.strip()
    password = payload.password
    if not email or not password:
        raise HTTPException(status_code=400, detail="Debes ingresar correo y contraseña de Lizto.")

    user_client = LiztoClient(
        tenant_slug=payload.tenant_slug or os.getenv("LIZTO_TENANT_SLUG", "large_sas"),
        email=email,
        password=password,
        default_location_id=payload.location_id if payload.location_id is not None else DEFAULT_LOCATION.id,
        default_register_id=payload.location_id if payload.location_id is not None else DEFAULT_LOCATION.register_id,
    )

    try:
        user_client.login(location_id=payload.location_id)
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"No se pudo conectar con Lizto: {exc}") from exc

    token = secrets.token_urlsafe(32)
    now = time.time()
    with _sessions_lock:
        _sessions[token] = {
            "client": user_client,
            "email": email,
            "user_uuid": user_client._user_uuid,
            "tenant_slug": user_client.tenant_slug,
            "created_at": now,
            "last_used": now,
        }

    return {
        "session_token": token,
        "email": email,
        "user_uuid": user_client._user_uuid,
        "tenant_slug": user_client.tenant_slug,
        **_locations_payload(user_client),
    }


@app.post("/api/auth/logout")
def auth_logout(
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    if x_lizto_session:
        with _sessions_lock:
            _sessions.pop(x_lizto_session, None)
    return {"ok": True}


@app.get("/api/auth/me")
def auth_me(
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    _cleanup_expired_sessions()
    if not x_lizto_session:
        raise HTTPException(status_code=401, detail="Sin sesión activa de Lizto.")
    with _sessions_lock:
        entry = _sessions.get(x_lizto_session)
        if not entry:
            raise HTTPException(status_code=401, detail="La sesión de Lizto expiró.")
        entry["last_used"] = time.time()
        return {
            "email": entry["email"],
            "user_uuid": entry["user_uuid"],
            "tenant_slug": entry["tenant_slug"],
            **_locations_payload(entry["client"]),
        }


@app.get("/api/config")
def get_config(
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    if x_lizto_session:
        lizto_client, _ = _resolve_session(x_lizto_session)
        return _locations_payload(lizto_client)
    return _locations_payload()


@app.get("/api/staff")
def get_staff(
    location_id: int | None = Query(default=None),
    refresh: bool = Query(default=False),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(location_id, lizto_client)
    now = time.time()

    if not refresh:
        if loc.id in _staff_cache:
            ts, items = _staff_cache[loc.id]
            if now - ts < _STAFF_CACHE_TTL:
                return {"location_id": loc.id, "count": len(items), "items": items, "cached": True}
        disk = _load_staff_from_disk(loc.id)
        if disk is not None:
            ts, items = disk
            _staff_cache[loc.id] = (ts, items)
            return {"location_id": loc.id, "count": len(items), "items": items, "cached": True}

    try:
        items = lizto_client.get_staff(location_id=loc.id, register_id=loc.register_id)
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error consultando especialistas: {exc}") from exc

    _staff_cache[loc.id] = (now, items)
    _save_staff_to_disk(loc.id, items)
    return {"location_id": loc.id, "count": len(items), "items": items, "cached": False}


@app.get("/api/clients")
def get_clients(
    date_from: str = Query(..., alias="from"),
    date_to: str | None = Query(default=None, alias="to"),
    staff_id: int | None = Query(default=None),
    location_id: int | None = Query(default=None),
    refresh: bool = Query(default=False),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, cache_scope = _resolve_session(x_lizto_session)
    loc = _resolve_location(location_id, lizto_client)
    d_from = _validate_iso_date(date_from, "from")
    d_to = _validate_iso_date(date_to or date.today().isoformat(), "to")
    if d_from > d_to:
        raise HTTPException(
            status_code=400, detail="La fecha 'Desde' no puede ser posterior a la fecha 'Hasta'."
        )

    try:
        return _fetch_report_data(lizto_client, cache_scope, loc, staff_id, d_from, d_to, refresh=refresh)
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error consultando el reporte: {exc}") from exc


@app.get("/api/clients/export")
def export_clients(
    date_from: str = Query(..., alias="from"),
    date_to: str | None = Query(default=None, alias="to"),
    staff_id: int | None = Query(default=None),
    location_id: int | None = Query(default=None),
    mode: str = Query(default="grouped"),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> StreamingResponse:
    _verify_internal_key(x_internal_key)
    lizto_client, cache_scope = _resolve_session(x_lizto_session)
    loc = _resolve_location(location_id, lizto_client)
    d_from = _validate_iso_date(date_from, "from")
    d_to = _validate_iso_date(date_to or date.today().isoformat(), "to")
    if d_from > d_to:
        raise HTTPException(
            status_code=400, detail="La fecha 'Desde' no puede ser posterior a la fecha 'Hasta'."
        )

    try:
        data = _fetch_report_data(lizto_client, cache_scope, loc, staff_id, d_from, d_to, refresh=False)
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    buf = io.StringIO()
    # UTF-8 BOM so Microsoft Excel renders Spanish accents properly.
    buf.write("\ufeff")
    writer = csv.writer(buf, delimiter=";")

    if mode == "detail":
        writer.writerow(
            [
                "Fecha",
                "Especialista",
                "Cliente",
                "Identificación",
                "Celular",
                "Ciudad",
                "Servicio / Producto",
                "Categoría",
                "Tipo",
                "Cantidad",
                "Documento",
                "Total Transacción",
            ]
        )
        for r in data["details"]:
            writer.writerow(
                [
                    r["transaction_date"],
                    r["staff_name"],
                    r["customer_name"],
                    r["customer_identification"],
                    r["cellphone"],
                    r["city"],
                    r["item_name"],
                    r["category_name"],
                    r["item_type"],
                    r["quantity_sale"],
                    r["document"],
                    r["transaction_total"],
                ]
            )
        filename = f"lizto_detalle_{d_from}_{d_to}.csv"
    else:
        writer.writerow(
            [
                "Cliente",
                "Identificación",
                "Celular",
                "Teléfono",
                "Ciudad",
                "Última visita",
                "Primera visita",
                "Visitas",
                "Items",
                "Servicios / Productos",
                "Especialistas",
                "Total gastado (COP)",
            ]
        )
        for c in data["customers"]:
            writer.writerow(
                [
                    c["customer_name"],
                    c["customer_identification"],
                    c["cellphone"],
                    c["phone"],
                    c["city"],
                    c["last_visit"],
                    c["first_visit"],
                    c["visit_count"],
                    c["items_count"],
                    c["services_summary"],
                    ", ".join(c["specialists"]),
                    c["total_spent"],
                ]
            )
        filename = f"lizto_clientes_unicos_{d_from}_{d_to}.csv"

    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/api/customers/search")
def search_customers(
    q: str = Query(..., min_length=1),
    location_id: int | None = Query(default=None),
    limit: int = Query(default=15, ge=1, le=50),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(location_id, lizto_client)
    try:
        items = lizto_client.search_customers(
            search=q, location_id=loc.id, register_id=loc.register_id, limit=limit
        )
        return {"location_id": loc.id, "count": len(items), "items": items}
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error buscando clientes en Lizto: {exc}") from exc


@app.post("/api/customers")
def create_customer(
    payload: CreateCustomerPayload,
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(payload.location_id, lizto_client)
    if not payload.first_name.strip():
        raise HTTPException(status_code=400, detail="El nombre del cliente es obligatorio.")
    try:
        customer = lizto_client.create_customer(
            first_name=payload.first_name,
            last_name=payload.last_name,
            identification=payload.identification,
            cellphone=payload.cellphone,
            email=payload.email,
            indicator=payload.indicator,
            location_id=loc.id,
            register_id=loc.register_id,
        )
        return {"location_id": loc.id, "customer": customer}
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error creando cliente en Lizto: {exc}") from exc


_services_cache: dict[tuple[int, str], tuple[float, list[dict[str, Any]]]] = {}
_SERVICES_CACHE_TTL = 900  # 15 minutes


@app.get("/api/services")
def list_services(
    q: str = Query(default=""),
    location_id: int | None = Query(default=None),
    refresh: bool = Query(default=False),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(location_id, lizto_client)
    cache_key = (loc.id, q.strip().lower())
    now = time.time()
    if not refresh and cache_key in _services_cache:
        ts, cached_items = _services_cache[cache_key]
        if now - ts < _SERVICES_CACHE_TTL and cached_items:
            return {"location_id": loc.id, "count": len(cached_items), "items": cached_items, "cached": True}
    try:
        items = lizto_client.get_services(location_id=loc.id, register_id=loc.register_id, search=q)
        if items:
            _services_cache[cache_key] = (now, items)
        return {"location_id": loc.id, "count": len(items), "items": items, "cached": False}
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error cargando servicios de Lizto: {exc}") from exc


@app.get("/api/calendar/availability")
def calendar_availability(
    date_str: str = Query(..., alias="date"),
    time_str: str = Query(..., alias="time"),
    duration_minutes: int = Query(default=60, ge=15, le=480),
    location_id: int | None = Query(default=None),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(location_id, lizto_client)
    valid_date = _validate_iso_date(date_str, "date")
    try:
        staff = lizto_client.get_calendar_availability(
            date_str=valid_date,
            time_str=time_str,
            duration_minutes=duration_minutes,
            location_id=loc.id,
            register_id=loc.register_id,
        )
        return {"location_id": loc.id, "date": valid_date, "time": time_str, "staff": staff}
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error consultando disponibilidad en Lizto: {exc}") from exc


@app.get("/api/calendar/appointments")
def calendar_appointments(
    date_str: str = Query(..., alias="date"),
    location_id: int | None = Query(default=None),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(location_id, lizto_client)
    valid_date = _validate_iso_date(date_str, "date")
    try:
        items = lizto_client.get_day_appointments(
            date_str=valid_date,
            location_id=loc.id,
            register_id=loc.register_id,
        )
        return {
            "location_id": loc.id,
            "location_name": loc.name,
            "date": valid_date,
            "count": len(items),
            "items": items,
        }
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error consultando citas en Lizto: {exc}") from exc


@app.post("/api/reservations")
def create_reservation(
    payload: CreateReservationPayload,
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(payload.location_id, lizto_client)
    valid_date = _validate_iso_date(payload.date, "date")
    try:
        reservation = lizto_client.create_reservation(
            customer_id=payload.customer_id,
            staff_id=payload.staff_id,
            service_id=payload.service_id,
            date_str=valid_date,
            time_str=payload.time,
            duration_minutes=payload.duration_minutes,
            price_id=payload.price_id,
            price_value=payload.price_value,
            note=payload.note,
            ignore_schedule=payload.ignore_schedule,
            selected_for_customer=payload.selected_for_customer,
            state_id=payload.state_id,
            location_id=loc.id,
            register_id=loc.register_id,
        )
        return {"location_id": loc.id, "location_name": loc.name, "reservation": reservation}
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error creando cita en Lizto: {exc}") from exc


@app.post("/api/reservations/{reservation_id}/change-staff")
def change_reservation_staff(
    reservation_id: int,
    payload: ChangeReservationStaffPayload,
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(payload.location_id, lizto_client)
    try:
        result = lizto_client.change_reservation_staff(
            reservation_id=reservation_id,
            detail_id=payload.detail_id,
            staff_id=payload.staff_id,
            selected_for_customer=payload.selected_for_customer,
            location_id=loc.id,
            register_id=loc.register_id,
        )
        return {"location_id": loc.id, "reservation_id": reservation_id, "result": result}
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error cambiando especialista en Lizto: {exc}") from exc


@app.put("/api/reservations/{reservation_id}/state")
def update_reservation_state(
    reservation_id: int,
    payload: UpdateReservationStatePayload,
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(payload.location_id, lizto_client)
    try:
        result = lizto_client.update_reservation_state(
            reservation_id=reservation_id,
            state_id=payload.state_id,
            location_id=loc.id,
            register_id=loc.register_id,
        )
        return {"location_id": loc.id, "reservation_id": reservation_id, "state_id": payload.state_id, "result": result}
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error actualizando estado en Lizto: {exc}") from exc


@app.get("/api/billing/meta")
def billing_meta(
    location_id: int | None = Query(default=None),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(location_id, lizto_client)
    try:
        return lizto_client.get_billing_meta(location_id=loc.id, register_id=loc.register_id)
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error cargando configuración de caja: {exc}") from exc


@app.post("/api/vouchers/deposit")
def create_deposit(
    payload: CreateDepositPayload,
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(payload.location_id, lizto_client)
    if payload.amount <= 0:
        raise HTTPException(status_code=400, detail="El valor del abono debe ser mayor a 0.")
    try:
        tx = lizto_client.create_deposit_transaction(
            customer_id=payload.customer_id,
            amount=payload.amount,
            pay_method_id=payload.pay_method_id,
            voucher_category_id=payload.voucher_category_id,
            note=payload.note,
            payment_verification_code=payload.payment_verification_code,
            location_id=loc.id,
            register_id=loc.register_id,
        )
        return {"location_id": loc.id, "transaction": tx}
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error registrando abono en Lizto: {exc}") from exc


# ─── Daily Cash Register Income Validation (salesMovementCashRegister) ────────

_daily_income_lock = threading.RLock()
_daily_income_latest: dict[str, Any] | None = None
_last_scheduled_run_date: str | None = None


def _colombia_today_iso() -> str:
    return datetime.now(COLOMBIA_TZ).date().isoformat()


def _resolve_cash_register_client(x_lizto_session: str | None) -> LiztoClient:
    if x_lizto_session:
        client, _ = _resolve_session(x_lizto_session)
        return client
    if _default_client.email and _default_client.password:
        return _default_client
    raise HTTPException(
        status_code=401,
        detail="Se requiere X-Lizto-Session o configurar LIZTO_EMAIL y LIZTO_PASSWORD en el microservicio.",
    )


def _save_daily_income_snapshot(snapshot: dict[str, Any]) -> None:
    global _daily_income_latest
    with _daily_income_lock:
        _daily_income_latest = snapshot
        try:
            DAILY_INCOME_FILE.write_text(
                json.dumps(snapshot, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except Exception:
            pass


def _load_daily_income_snapshot() -> dict[str, Any] | None:
    with _daily_income_lock:
        if _daily_income_latest is not None:
            return _daily_income_latest
        if DAILY_INCOME_FILE.exists():
            try:
                return json.loads(DAILY_INCOME_FILE.read_text(encoding="utf-8"))
            except Exception:
                pass
        return None


def _run_daily_income_validation(target_date: str | None = None) -> dict[str, Any]:
    """Run cash-register income validation for configured/allowed locations using _default_client."""
    d_iso = target_date or _colombia_today_iso()
    if not _default_client.email or not _default_client.password:
        raise LiztoAuthError("Faltan LIZTO_EMAIL o LIZTO_PASSWORD para ejecutar la validación automática.")

    _default_client._ensure_session()
    allowed = _default_client.get_allowed_locations() or LOCATIONS

    if DAILY_INCOME_LOCATIONS_RAW:
        wanted_ids = set()
        for part in DAILY_INCOME_LOCATIONS_RAW.split(","):
            part = part.strip()
            if part.isdigit():
                wanted_ids.add(int(part))
        target_locs = [l for l in allowed if l.id in wanted_ids] or allowed
    else:
        target_locs = allowed

    reports = []
    for loc in target_locs:
        rep = _default_client.get_cash_register_income(
            date_from=d_iso,
            date_to=d_iso,
            location_id=loc.id,
            register_id=loc.register_id,
            only_positive=True,
        )
        reports.append(rep)
        accounts_txt = ", ".join(f"{a['name']}: ${a['total']:,.0f}" for a in rep["accounts"]) or "Sin ingresos > 0"
        print(
            f"[DailyIncome {d_iso}] {rep['location_name']} | Total: ${rep['total_income']:,.0f} | {accounts_txt}",
            flush=True,
        )

    snapshot = {
        "date": d_iso,
        "executed_at_colombia": datetime.now(COLOMBIA_TZ).strftime("%Y-%m-%d %H:%M:%S"),
        "scheduled_time": DAILY_INCOME_CHECK_TIME,
        "locations_count": len(reports),
        "reports": reports,
    }
    _save_daily_income_snapshot(snapshot)
    return snapshot


def _daily_income_scheduler_loop() -> None:
    global _last_scheduled_run_date
    try:
        hh_str, mm_str = DAILY_INCOME_CHECK_TIME.split(":")
        target_hh, target_mm = int(hh_str), int(mm_str)
    except Exception:
        target_hh, target_mm = 21, 0

    print(
        f"[DailyIncome] Scheduler activo: ejecutará todos los días a las {target_hh:02d}:{target_mm:02d} hora Colombia (UTC-5).",
        flush=True,
    )
    while True:
        try:
            now_co = datetime.now(COLOMBIA_TZ)
            today_iso = now_co.date().isoformat()
            if (
                _last_scheduled_run_date != today_iso
                and (now_co.hour, now_co.minute) >= (target_hh, target_mm)
            ):
                _last_scheduled_run_date = today_iso
                _run_daily_income_validation(today_iso)
        except Exception as exc:
            print(f"[DailyIncome] Error en validación programada: {exc}", flush=True)
        time.sleep(30)


@app.on_event("startup")
def _start_daily_income_scheduler() -> None:
    if DAILY_INCOME_CHECK_ENABLED and _default_client.email and _default_client.password:
        t = threading.Thread(target=_daily_income_scheduler_loop, daemon=True)
        t.start()


@app.get("/api/inventory/products")
def get_inventory_products(
    location_id: int | None = Query(default=None),
    include_inactive: bool = Query(default=False),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(location_id, lizto_client)
    try:
        items = lizto_client.get_inventory_products(
            location_id=loc.id,
            register_id=loc.register_id,
            include_inactive=include_inactive,
        )
        return {
            "location_id": loc.id,
            "location_name": loc.name,
            "count": len(items),
            "items": items,
        }
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error consultando inventario en Lizto: {exc}") from exc


@app.post("/api/inventory/subtrack")
def subtrack_inventory_stock(
    payload: SubtrackStockPayload,
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(payload.location_id, lizto_client)
    if payload.quantity <= 0:
        raise HTTPException(status_code=400, detail="La cantidad debe ser mayor a 0.")
    try:
        resp = lizto_client.subtrack_product_stock(
            product_id=payload.product_id,
            quantity=payload.quantity,
            annotations=payload.annotations,
            cost=payload.cost,
            code_movement_type=payload.code_movement_type,
            date_str=payload.date,
            location_id=loc.id,
            register_id=loc.register_id,
        )
        return {"ok": True, "location_id": loc.id, "lizto": resp}
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error descontando stock en Lizto: {exc}") from exc


@app.post("/api/inventory/add")
def add_inventory_stock(
    payload: AddStockPayload,
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(payload.location_id, lizto_client)
    if payload.quantity <= 0:
        raise HTTPException(status_code=400, detail="La cantidad debe ser mayor a 0.")
    try:
        resp = lizto_client.add_product_stock(
            product_id=payload.product_id,
            quantity=payload.quantity,
            annotations=payload.annotations,
            cost=payload.cost,
            code_movement_type=payload.code_movement_type,
            date_str=payload.date,
            location_id=loc.id,
            register_id=loc.register_id,
        )
        return {"ok": True, "location_id": loc.id, "lizto": resp}
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error ingresando stock en Lizto: {exc}") from exc


_income_cache: dict[tuple[int, int, str, str, bool], tuple[float, dict[str, Any]]] = {}
_income_inflight: dict[tuple[int, int, str, str, bool], dict[str, Any]] = {}
_income_cache_lock = threading.Lock()


@app.get("/api/reports/cash-register-income")
def get_cash_register_income(
    date_param: str | None = Query(default=None, alias="date"),
    date_from: str | None = Query(default=None, alias="from"),
    date_to: str | None = Query(default=None, alias="to"),
    location_id: int | None = Query(default=None),
    only_positive: bool = Query(default=True),
    refresh: bool = Query(default=False),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client = _resolve_cash_register_client(x_lizto_session)

    today_co = _colombia_today_iso()
    d_from = _validate_iso_date(date_from or date_param or today_co, "from")
    d_to = _validate_iso_date(date_to or date_param or d_from, "to")
    if d_from > d_to:
        raise HTTPException(
            status_code=400, detail="La fecha 'Desde' no puede ser posterior a la fecha 'Hasta'."
        )

    loc = _resolve_location(location_id, lizto_client)
    cache_key = (int(loc.id), int(loc.register_id), d_from, d_to, bool(only_positive))
    ttl_seconds = 180 if d_to >= today_co else 900

    wait_entry = None
    is_owner = False

    with _income_cache_lock:
        if not refresh:
            cached = _income_cache.get(cache_key)
            if cached and (time.time() - cached[0]) < ttl_seconds:
                return cached[1]
        if cache_key in _income_inflight:
            wait_entry = _income_inflight[cache_key]
        else:
            wait_entry = {"event": threading.Event(), "data": None, "error": None}
            _income_inflight[cache_key] = wait_entry
            is_owner = True

    if not is_owner:
        wait_entry["event"].wait(timeout=60)
        if wait_entry["error"] is not None:
            err = wait_entry["error"]
            if isinstance(err, HTTPException):
                raise err
            raise HTTPException(status_code=502, detail=str(err))
        if wait_entry["data"] is not None:
            return wait_entry["data"]
        raise HTTPException(status_code=504, detail="Tiempo de espera agotado consultando Lizto.")

    try:
        data = lizto_client.get_cash_register_income(
            date_from=d_from,
            date_to=d_to,
            location_id=loc.id,
            register_id=loc.register_id,
            only_positive=only_positive,
        )
        with _income_cache_lock:
            _income_cache[cache_key] = (time.time(), data)
        wait_entry["data"] = data
        return data
    except LiztoAuthError as exc:
        err = HTTPException(status_code=401, detail=str(exc))
        wait_entry["error"] = err
        raise err from exc
    except LiztoError as exc:
        err = HTTPException(status_code=502, detail=str(exc))
        wait_entry["error"] = err
        raise err from exc
    except Exception as exc:
        err = HTTPException(status_code=500, detail=f"Error consultando ingresos de caja: {exc}")
        wait_entry["error"] = err
        raise err from exc
    finally:
        wait_entry["event"].set()
        with _income_cache_lock:
            _income_inflight.pop(cache_key, None)


@app.get("/api/reports/cash-register-movements")
def get_cash_register_movements(
    date_param: str | None = Query(default=None, alias="date"),
    date_from: str | None = Query(default=None, alias="from"),
    date_to: str | None = Query(default=None, alias="to"),
    location_id: int | None = Query(default=None),
    pay_method_slug: str = Query(default="transferencia-bancolombia"),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)

    today_co = _colombia_today_iso()
    d_from = _validate_iso_date(date_from or date_param or today_co, "from")
    d_to = _validate_iso_date(date_to or date_param or d_from, "to")
    if d_from > d_to:
        raise HTTPException(
            status_code=400, detail="La fecha 'Desde' no puede ser posterior a la fecha 'Hasta'."
        )

    loc = _resolve_location(location_id, lizto_client)
    try:
        return lizto_client.get_cash_register_movements(
            date_from=d_from,
            date_to=d_to,
            location_id=loc.id,
            pay_method_slug=pay_method_slug,
        )
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error consultando movimientos de caja: {exc}") from exc


@app.get("/api/reports/cash-register-income/latest")
def get_latest_daily_income(
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    snap = _load_daily_income_snapshot()
    if not snap:
        return {
            "has_snapshot": False,
            "scheduler_enabled": DAILY_INCOME_CHECK_ENABLED,
            "scheduled_time_colombia": DAILY_INCOME_CHECK_TIME,
            "message": "Aún no se ha ejecutado una validación programada de cierre del día.",
        }
    return {"has_snapshot": True, "scheduler_enabled": DAILY_INCOME_CHECK_ENABLED, **snap}


@app.get("/api/reports/sales-by-customer")
def get_sales_by_customer_report(
    date_from: str = Query(..., alias="from"),
    date_to: str | None = Query(default=None, alias="to"),
    location_id: int | None = Query(default=None),
    min_total: float = Query(default=0),
    max_total: float | None = Query(default=None),
    service: str = Query(default=""),
    refresh: bool = Query(default=False),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    import unicodedata

    _verify_internal_key(x_internal_key)
    lizto_client, _cache_scope = _resolve_session(x_lizto_session)
    loc = _resolve_location(location_id, lizto_client)
    d_from = _validate_iso_date(date_from, "from")
    d_to = _validate_iso_date(date_to or d_from, "to")
    if d_from > d_to:
        raise HTTPException(
            status_code=400, detail="La fecha 'Desde' no puede ser posterior a la fecha 'Hasta'."
        )
    if (date.fromisoformat(d_to) - date.fromisoformat(d_from)).days > 31:
        raise HTTPException(
            status_code=400,
            detail="El rango máximo para Ventas por Cliente es de 31 días (1 mes). Consulta mes a mes o por quincenas.",
        )

    def _norm_q(s: str) -> str:
        txt = unicodedata.normalize("NFD", str(s or ""))
        return "".join(ch for ch in txt if unicodedata.category(ch) != "Mn").lower().strip()

    try:
        raw_report = _fetch_report_data(lizto_client, _cache_scope, loc, None, d_from, d_to, refresh=refresh)
        all_customers = raw_report.get("customers") or []
        svc_q_norm = _norm_q(service)

        filtered_customers: list[dict[str, Any]] = []
        total_sales_sum = 0.0
        for c in all_customers:
            visits = c.get("visits") or []
            if svc_q_norm:
                matched_visits = [
                    v for v in visits if svc_q_norm in _norm_q(v.get("item_name") or "")
                ]
                if not matched_visits:
                    continue
                seen_tx: dict[Any, float] = {}
                for v in matched_visits:
                    tx_id = v.get("transaction_id") or f"{v.get('transaction_date')}_{v.get('document')}"
                    if tx_id not in seen_tx:
                        seen_tx[tx_id] = float(v.get("transaction_total") or 0)
                total_spent = round(sum(seen_tx.values()), 2)
                active_visits = matched_visits
            else:
                total_spent = round(float(c.get("total_spent") or 0), 2)
                active_visits = visits

            if total_spent < float(min_total or 0):
                continue
            if max_total is not None and total_spent > float(max_total):
                continue

            total_sales_sum += total_spent
            items_formatted = [
                {
                    "date": v.get("transaction_date") or "",
                    "document": v.get("document") or "",
                    "item_name": v.get("item_name") or "",
                    "item_type": v.get("item_type") or "",
                    "staff_name": v.get("staff_name") or "",
                    "quantity": v.get("quantity_sale") or 1,
                    "amount": round(float(v.get("transaction_total") or 0), 2),
                }
                for v in active_visits
            ]
            filtered_customers.append(
                {
                    "customer_id": c.get("customer_id"),
                    "customer_name": c.get("customer_name") or "",
                    "customer_identification": c.get("customer_identification") or "",
                    "cellphone": c.get("cellphone") or "",
                    "cellphone_raw": c.get("cellphone_raw") or "",
                    "whatsapp_url": c.get("whatsapp_url") or "",
                    "email": "",
                    "first_visit": c.get("first_visit") or "",
                    "last_visit": c.get("last_visit") or "",
                    "transaction_count": c.get("transaction_count") or len(active_visits),
                    "items_count": len(active_visits),
                    "services": c.get("services") or [],
                    "services_summary": c.get("services_summary") or "",
                    "specialists": c.get("specialists") or [],
                    "total_spent": total_spent,
                    "items": items_formatted,
                }
            )

        filtered_customers.sort(key=lambda x: x["total_spent"], reverse=True)
        return {
            "date_from": d_from,
            "date_to": d_to,
            "location_id": loc.id,
            "location_name": loc.name,
            "total_customers": len(filtered_customers),
            "total_sales": round(total_sales_sum, 2),
            "cached": bool(raw_report.get("cached")),
            "customers": filtered_customers,
        }
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error consultando ventas por cliente: {exc}") from exc


@app.get("/api/datasheet-templates")
def get_datasheet_templates(
    search: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    try:
        items = lizto_client.get_datasheet_templates(search=search, limit=limit)
        return {"count": len(items), "items": items}
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error consultando fichas técnicas en Lizto: {exc}") from exc


@app.get("/api/customers/{customer_id}/datasheets")
def get_customer_datasheets(
    customer_id: int,
    page: int = Query(default=1, ge=1),
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    try:
        items = lizto_client.get_customer_datasheets(customer_id=customer_id, page=page)
        return {"count": len(items), "items": items}
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error consultando historial de fichas del cliente: {exc}") from exc


class SendDatasheetPayload(BaseModel):
    template_id: int
    customer_id: int
    destination: str = ""
    location_id: int | None = None
    send_by: str = "WHATSAPP"
    indicator: str = "57"
    iso2: str = "co"


@app.post("/api/datasheet-templates/send")
def send_datasheet_link(
    payload: SendDatasheetPayload,
    x_internal_key: str | None = Header(default=None, alias="X-Internal-Key"),
    x_lizto_session: str | None = Header(default=None, alias="X-Lizto-Session"),
) -> dict[str, Any]:
    _verify_internal_key(x_internal_key)
    lizto_client, _ = _resolve_session(x_lizto_session)
    loc = _resolve_location(payload.location_id, lizto_client)
    try:
        return lizto_client.send_datasheet_link(
            template_id=payload.template_id,
            customer_id=payload.customer_id,
            destination=payload.destination,
            location_id=loc.id,
            send_by=payload.send_by,
            indicator=payload.indicator,
            iso2=payload.iso2,
        )
    except LiztoAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except LiztoError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Error generando enlace de ficha técnica: {exc}") from exc
