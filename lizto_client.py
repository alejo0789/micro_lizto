from __future__ import annotations

import json
import os
import re
import threading
import time
from collections import Counter
from dataclasses import dataclass
from datetime import date, timedelta
from typing import Any
from urllib.parse import unquote

import requests
from bs4 import BeautifulSoup
from dotenv import load_dotenv

load_dotenv()


class LiztoError(Exception):
    """Base error for Lizto API client."""


class LiztoAuthError(LiztoError):
    """Raised when login or session renewal fails."""


class LiztoReportTooLargeError(LiztoError):
    """Raised when Lizto responds with REPORT_NEED_EXPORT (HTTP 400)."""


@dataclass(frozen=True)
class LocationConfig:
    id: int
    register_id: int
    name: str


def load_locations() -> list[LocationConfig]:
    """Return configured branches. Extend this list or env var later to add more."""
    default_id = int(os.getenv("LIZTO_LOCATION_ID", "8"))
    default_register_id = int(os.getenv("LIZTO_REGISTER_ID", str(default_id)))
    default_name = os.getenv("LIZTO_LOCATION_NAME", "CALI - Chipichape")

    extra_raw = os.getenv("LIZTO_EXTRA_LOCATIONS", "").strip()
    locations = [
        LocationConfig(id=default_id, register_id=default_register_id, name=default_name)
    ]
    if extra_raw:
        # Optional JSON array: [{"id": 9, "register_id": 9, "name": "BOGOTA"}]
        try:
            parsed = json.loads(extra_raw)
            for item in parsed:
                locations.append(
                    LocationConfig(
                        id=int(item["id"]),
                        register_id=int(item.get("register_id", item["id"])),
                        name=str(item["name"]),
                    )
                )
        except Exception:
            pass
    return locations


def _extract_meta_from_html(html: str) -> dict[str, str]:
    """Extract CSRF token, tenant slug, and user UUID from Lizto HTML meta tags/inputs."""
    soup = BeautifulSoup(html, "html.parser")
    result: dict[str, str] = {}

    for meta_name, key in (
        ("csrf-token", "csrf_token"),
        ("tenant-slug", "tenant_slug"),
        ("user-uuid", "user_uuid"),
    ):
        meta = soup.find("meta", attrs={"name": meta_name})
        if meta and meta.get("content"):
            result[key] = str(meta["content"]).strip()

    if "csrf_token" not in result:
        hidden = soup.find("input", attrs={"name": "_token"})
        if hidden and hidden.get("value"):
            result["csrf_token"] = str(hidden["value"]).strip()
        else:
            match = re.search(r'name="_token"\s+value="([^"]+)"', html)
            if match:
                result["csrf_token"] = match.group(1)

    return result


def _extract_csrf_from_html(html: str) -> str | None:
    return _extract_meta_from_html(html).get("csrf_token")


def _clean_digits(value: str | None) -> str:
    if not value:
        return ""
    return re.sub(r"\D+", "", str(value))


def _format_whatsapp_url(indicator: str | None, cellphone: str | None) -> str | None:
    digits = _clean_digits(cellphone)
    if not digits:
        return None
    ind = _clean_digits(indicator) or "57"
    if digits.startswith(ind) and len(digits) > 10:
        full = digits
    else:
        full = f"{ind}{digits}"
    return f"https://wa.me/{full}"


class LiztoClient:
    """Thread-safe client for Lizto's internal Laravel/Vue web API."""

    def __init__(
        self,
        base_url: str | None = None,
        tenant_slug: str | None = None,
        email: str | None = None,
        password: str | None = None,
        default_location_id: int | None = None,
        default_register_id: int | None = None,
        timeout: int = 30,
    ) -> None:
        self.base_url = (base_url or os.getenv("LIZTO_BASE_URL", "https://app.lizto.co")).rstrip("/")
        self.tenant_slug = tenant_slug or os.getenv("LIZTO_TENANT_SLUG", "large_sas")
        self.email = email or os.getenv("LIZTO_EMAIL", "")
        self.password = password or os.getenv("LIZTO_PASSWORD", "")
        self.default_location_id = int(
            default_location_id
            if default_location_id is not None
            else os.getenv("LIZTO_LOCATION_ID", "8")
        )
        self.default_register_id = int(
            default_register_id
            if default_register_id is not None
            else os.getenv("LIZTO_REGISTER_ID", str(self.default_location_id))
        )
        self.timeout = timeout

        self._session = requests.Session()
        self._session.headers.update(
            {
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/131.0.0.0 Safari/537.36"
                )
            }
        )
        self._lock = threading.RLock()
        self._csrf_token: str | None = None
        self._user_uuid: str | None = None
        self._active_location_id: int | None = None
        self._allowed_locations: list[LocationConfig] = []
        self._logged_in = False
        self._last_login_at: float = 0.0
        self._cooldown_until: dict[str, float] = {}

    def _xsrf_header(self) -> str:
        raw = self._session.cookies.get("XSRF-TOKEN", "")
        return unquote(raw) if raw else ""

    def _api_headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
            "Origin": self.base_url,
            "Referer": f"{self.base_url}/reports/salesByStaffToCustomer",
            "lizto-tenant-slug": self.tenant_slug,
        }
        if self._csrf_token:
            headers["X-CSRF-TOKEN"] = self._csrf_token
        xsrf = self._xsrf_header()
        if xsrf:
            headers["X-XSRF-TOKEN"] = xsrf
        if self._user_uuid:
            headers["lizto-user-uuid"] = self._user_uuid
        return headers

    def login(self, location_id: int | None = None, register_id: int | None = None) -> None:
        if not self.email or not self.password:
            raise LiztoAuthError("Faltan LIZTO_EMAIL o LIZTO_PASSWORD en el archivo .env")

        loc_id = location_id if location_id is not None else self.default_location_id
        reg_id = register_id if register_id is not None else self.default_register_id

        with self._lock:
            self._session.cookies.clear()
            self._csrf_token = None
            self._user_uuid = None
            self._active_location_id = None
            self._logged_in = False

            login_url = f"{self.base_url}/login"
            resp_get = self._session.get(login_url, timeout=self.timeout)
            resp_get.raise_for_status()

            csrf = _extract_csrf_from_html(resp_get.text)
            if not csrf:
                raise LiztoAuthError("No se encontró el token CSRF (_token) en la página de login.")

            payload = {
                "_token": csrf,
                "recaptcha_token": "",
                "email": self.email,
                "password": self.password,
            }
            resp_post = self._session.post(
                login_url,
                data=payload,
                headers={"Referer": login_url},
                allow_redirects=True,
                timeout=self.timeout,
            )
            resp_post.raise_for_status()

            if "/login" in resp_post.url.lower():
                raise LiztoAuthError(
                    "Login rechazado por Lizto. Verifica LIZTO_EMAIL y LIZTO_PASSWORD en .env."
                )

            post_meta = _extract_meta_from_html(resp_post.text)
            self._csrf_token = post_meta.get("csrf_token") or csrf
            if post_meta.get("tenant_slug"):
                self.tenant_slug = post_meta["tenant_slug"]
            if post_meta.get("user_uuid"):
                self._user_uuid = post_meta["user_uuid"]

            self._logged_in = True
            self._last_login_at = time.time()

            # Fallback: fetch the report shell HTML if user_uuid wasn't present on redirect page.
            if not self._user_uuid:
                resp_shell = self._session.get(
                    f"{self.base_url}/reports/salesByStaffToCustomer",
                    timeout=self.timeout,
                )
                if resp_shell.status_code == 200:
                    shell_meta = _extract_meta_from_html(resp_shell.text)
                    if shell_meta.get("csrf_token"):
                        self._csrf_token = shell_meta["csrf_token"]
                    if shell_meta.get("tenant_slug"):
                        self.tenant_slug = shell_meta["tenant_slug"]
                    if shell_meta.get("user_uuid"):
                        self._user_uuid = shell_meta["user_uuid"]

            # Discover user's allowed locations from Lizto metadata + locations API
            meta = self._sync_session_metadata(loc_id, reg_id)
            self._allowed_locations = self._discover_allowed_locations(meta)

            allowed_ids = {l.id for l in self._allowed_locations}
            if location_id is not None and location_id in allowed_ids:
                chosen = next(l for l in self._allowed_locations if l.id == location_id)
            elif self._allowed_locations:
                if loc_id in allowed_ids:
                    chosen = next(l for l in self._allowed_locations if l.id == loc_id)
                else:
                    chosen = self._allowed_locations[0]
            else:
                chosen = LocationConfig(id=loc_id, register_id=reg_id, name=f"Sede {loc_id}")

            self.default_location_id = chosen.id
            self.default_register_id = chosen.register_id

            # Ensure an active, authorized location is selected on the session.
            self.set_location(chosen.id)
            self._sync_session_metadata(chosen.id, chosen.register_id)

    def set_location(self, location_id: int) -> None:
        with self._lock:
            url = f"{self.base_url}/app/setCurLocation"
            resp = self._session.put(
                url,
                params={"location_id": location_id},
                headers=self._api_headers(),
                timeout=self.timeout,
            )
            if resp.status_code in (401, 419):
                raise LiztoAuthError("La sesión expiró al seleccionar la sede.")
            if resp.status_code == 400:
                try:
                    err_json = resp.json()
                except Exception:
                    err_json = {}
                err_code = (
                    ((err_json.get("data") or {}).get("result") or {}).get("error_code")
                    or ""
                )
                err_msg = err_json.get("message") or "Solicitud inválida (400)."
                if err_code == "REPORT_NEED_EXPORT":
                    raise LiztoReportTooLargeError(err_msg)
                raise LiztoError(err_msg)

            resp.raise_for_status()
            self._active_location_id = location_id

    def _discover_allowed_locations(self, meta: dict[str, Any]) -> list[LocationConfig]:
        """Return only the active locations the logged-in user has access to in Lizto."""
        user = (meta.get("user") or {}) if isinstance(meta, dict) else {}
        allowed_raw = user.get("allowed_locations_ids")
        allowed_ids: set[int] = set()
        if isinstance(allowed_raw, list):
            for x in allowed_raw:
                try:
                    allowed_ids.add(int(x))
                except (TypeError, ValueError):
                    pass

        discovered: list[LocationConfig] = []
        try:
            resp = self._session.get(
                f"{self.base_url}/api/v1/locations",
                params={"query": json.dumps({"_limit": 200, "_with": ["registers"]}, separators=(",", ":"))},
                headers=self._api_headers(),
                timeout=self.timeout,
            )
            if resp.status_code == 200:
                payload = resp.json()
                items = (((payload.get("data") or {}).get("result") or {}).get("items")) or []
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    try:
                        lid = int(it.get("id"))
                    except (TypeError, ValueError):
                        continue
                    if not it.get("active", True):
                        continue
                    if allowed_ids and lid not in allowed_ids:
                        continue
                    regs = it.get("registers") or []
                    reg_id = lid
                    if isinstance(regs, list) and regs:
                        main_reg = next(
                            (r for r in regs if isinstance(r, dict) and r.get("is_main") and r.get("active", True)),
                            None,
                        )
                        first_reg = next(
                            (r for r in regs if isinstance(r, dict) and r.get("active", True)),
                            regs[0] if isinstance(regs[0], dict) else None,
                        )
                        picked = main_reg or first_reg
                        if picked and picked.get("id") is not None:
                            reg_id = int(picked["id"])
                    name = str(it.get("name") or f"Sede {lid}").strip()
                    discovered.append(LocationConfig(id=lid, register_id=reg_id, name=name))
        except Exception:
            pass

        # Fallback to active location from metadata if /api/v1/locations failed
        if not discovered and isinstance(meta, dict):
            loc_obj = meta.get("location") or {}
            reg_obj = meta.get("register") or {}
            if isinstance(loc_obj, dict) and loc_obj.get("id") is not None:
                lid = int(loc_obj["id"])
                rid = int(reg_obj["id"]) if isinstance(reg_obj, dict) and reg_obj.get("id") is not None else lid
                name = str(loc_obj.get("name") or f"Sede {lid}").strip()
                discovered.append(LocationConfig(id=lid, register_id=rid, name=name))

        return discovered

    def get_allowed_locations(self) -> list[LocationConfig]:
        return list(self._allowed_locations)

    def _sync_session_metadata(self, location_id: int, register_id: int) -> dict[str, Any]:
        url = f"{self.base_url}/api/v1/lastUpdatedAt"
        resp = self._session.get(
            url,
            params={
                "location_selected": location_id,
                "register_selected": register_id,
            },
            headers=self._api_headers(),
            timeout=self.timeout,
        )
        if resp.status_code == 200:
            data = resp.json()
            outer = data.get("data") or {}
            result = outer.get("result") or outer.get("data") or outer
            if isinstance(result, dict):
                user = result.get("user") or {}
                if isinstance(user, dict) and user.get("uuid"):
                    self._user_uuid = str(user["uuid"])
                return result
        return {}

    def _ensure_session(self, location_id: int | None = None, register_id: int | None = None) -> None:
        loc_id = location_id if location_id is not None else self.default_location_id
        with self._lock:
            if not self._logged_in:
                self.login(location_id=loc_id, register_id=register_id)
            elif self._active_location_id != loc_id:
                self.set_location(loc_id)
                self._sync_session_metadata(
                    loc_id, register_id if register_id is not None else self.default_register_id
                )

    def _api_get(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> dict[str, Any]:
        loc_id = location_id if location_id is not None else self.default_location_id
        reg_id = register_id if register_id is not None else self.default_register_id
        # Refuse to forward requests while an endpoint is cooling down from 429
        # so repeated refreshes do not extend Lizto's rate-limit window.
        with self._lock:
            until = self._cooldown_until.get(path, 0.0)
        remaining = int(until - time.time())
        if remaining > 0:
            wait_txt = f"aprox. {round(remaining / 60)} min" if remaining >= 60 else f"{remaining} segundos"
            raise LiztoError(
                f"Lizto está en pausa temporal por límite de peticiones (429). Intenta de nuevo en {wait_txt}."
            )

        self._ensure_session(location_id=loc_id, register_id=reg_id)

        url = f"{self.base_url}{path}"
        for attempt in range(2):
            with self._lock:
                resp = self._session.get(
                    url,
                    params=params,
                    headers=self._api_headers(),
                    timeout=self.timeout,
                    allow_redirects=False,
                )

            if resp.status_code in (401, 419, 302) and attempt == 0:
                self.login(location_id=loc_id, register_id=reg_id)
                continue

            if resp.status_code in (401, 419):
                raise LiztoAuthError("La sesión de Lizto expiró y no se pudo renovar.")
            if resp.status_code == 429:
                retry_after = resp.headers.get("Retry-After")
                if retry_after and retry_after.isdigit():
                    secs = int(retry_after)
                    with self._lock:
                        self._cooldown_until[path] = time.time() + secs
                    if secs >= 60:
                        mins = round(secs / 60)
                        wait_txt = f"aprox. {mins} min"
                    else:
                        wait_txt = f"{secs} segundos"
                else:
                    with self._lock:
                        self._cooldown_until[path] = time.time() + 60
                    wait_txt = "unos segundos"
                raise LiztoError(
                    f"Lizto alcanzó el límite temporal de peticiones (429). Intenta de nuevo en {wait_txt}."
                )

            if resp.status_code == 400:
                try:
                    err_json = resp.json()
                except Exception:
                    err_json = {}
                err_code = (
                    ((err_json.get("data") or {}).get("result") or {}).get("error_code")
                    or ""
                )
                err_msg = err_json.get("message") or "Solicitud inválida (400)."
                if err_code == "REPORT_NEED_EXPORT":
                    raise LiztoReportTooLargeError(err_msg)
                raise LiztoError(err_msg)

            resp.raise_for_status()
            payload = resp.json()
            if not payload.get("ok", True):
                raise LiztoError(payload.get("message") or "Error devuelto por la API de Lizto.")
            return payload

        raise LiztoError("No se pudo completar la petición a Lizto.")

    def get_staff(
        self,
        location_id: int | None = None,
        register_id: int | None = None,
        search: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        loc_id = location_id if location_id is not None else self.default_location_id
        conditions: dict[str, Any] = {
            "fromLocation": [loc_id],
            "notFirstAvailable": [],
            "listSortByFullName": [],
            "active": [],
        }
        if search and search.strip():
            conditions["findStaffManyParameters"] = [search.strip()]

        query_obj = {
            "_wod": [],
            "_c": conditions,
            "_limit": limit,
            "_with": ["user", "locations"],
        }

        payload = self._api_get(
            "/api/v1/staff",
            params={"query": json.dumps(query_obj, separators=(",", ":"))},
            location_id=loc_id,
            register_id=register_id,
        )
        result = (payload.get("data") or {}).get("result") or {}
        items = result.get("items") or []

        staff_list: list[dict[str, Any]] = []
        for item in items:
            full_name = (
                item.get("full_name")
                or f"{item.get('first_name') or ''} {item.get('last_name') or ''}".strip()
            )
            staff_list.append(
                {
                    "id": item.get("id"),
                    "full_name": full_name,
                    "active": bool(item.get("active", True)),
                    "identification": item.get("identification") or "",
                    "calendar_id": item.get("calendar_id"),
                }
            )
        staff_list.sort(key=lambda s: s["full_name"].lower())
        return staff_list

    def _fetch_sales_chunk(
        self,
        date_from: str,
        date_to: str,
        staff_id: int | None,
        loc_id: int,
        reg_id: int,
        per_page: int,
        max_pages: int,
    ) -> tuple[list[dict[str, Any]], dict[str, Any], int, bool]:
        """Fetch one date chunk, splitting recursively if Lizto returns REPORT_NEED_EXPORT."""
        try:
            all_details: list[dict[str, Any]] = []
            totals: dict[str, Any] = {}
            pages_fetched = 0
            truncated = False

            for page in range(1, max_pages + 1):
                params: dict[str, Any] = {
                    "from": date_from,
                    "to": date_to,
                    "order_by": "customer",
                    "report_type": "detail",
                    "location_id": loc_id,
                    "register_id": reg_id,
                    "pagination_page": page,
                    "pagination_per_page": per_page,
                }
                if staff_id is not None:
                    params["staff_id"] = staff_id

                payload = self._api_get(
                    "/api/v1/reports/salesByStaffToCustomer",
                    params=params,
                    location_id=loc_id,
                    register_id=reg_id,
                )
                pages_fetched += 1
                result = (payload.get("data") or {}).get("result") or {}
                if result.get("queued"):
                    raise LiztoReportTooLargeError(
                        payload.get("message")
                        or "Lizto puso este reporte en cola porque el rango es muy extenso."
                    )
                page_details = result.get("details") or []
                if page == 1 and isinstance(result.get("totals"), dict):
                    totals = result["totals"]

                all_details.extend(page_details)

                if len(page_details) < per_page:
                    break
                if page == max_pages:
                    truncated = True

            return all_details, totals, pages_fetched, truncated
        except LiztoReportTooLargeError:
            d_start = date.fromisoformat(date_from)
            d_end = date.fromisoformat(date_to)
            if d_start >= d_end:
                raise LiztoError(
                    f"El día {date_from} tiene demasiados registros en Lizto para consultarlo sin filtrar. "
                    "Selecciona un especialista o exporta el reporte directamente desde Lizto."
                )
            mid = d_start + timedelta(days=(d_end - d_start).days // 2)
            left_end = mid.isoformat()
            right_start = (mid + timedelta(days=1)).isoformat()

            d1, t1, p1, tr1 = self._fetch_sales_chunk(
                date_from, left_end, staff_id, loc_id, reg_id, per_page, max_pages
            )
            d2, t2, p2, tr2 = self._fetch_sales_chunk(
                right_start, date_to, staff_id, loc_id, reg_id, per_page, max_pages
            )
            merged_totals = {
                "quantity_sale": float(t1.get("quantity_sale") or 0)
                + float(t2.get("quantity_sale") or 0)
            }
            return d1 + d2, merged_totals, p1 + p2, tr1 or tr2

    def get_sales_by_staff(
        self,
        date_from: str,
        date_to: str,
        staff_id: int | None = None,
        location_id: int | None = None,
        register_id: int | None = None,
        per_page: int = 100,
        max_pages: int = 25,
    ) -> dict[str, Any]:
        loc_id = location_id if location_id is not None else self.default_location_id
        reg_id = register_id if register_id is not None else self.default_register_id

        # Proactively split long ranges so Lizto returns inline JSON details
        # instead of queuing an async export (which has no 'details' array).
        d_start = date.fromisoformat(date_from)
        d_end = date.fromisoformat(date_to)
        max_chunk_days = 14 if staff_id is not None else 3

        all_details: list[dict[str, Any]] = []
        totals: dict[str, Any] = {"quantity_sale": 0.0}
        pages_fetched = 0
        truncated = False

        cursor = d_start
        while cursor <= d_end:
            chunk_end = min(cursor + timedelta(days=max_chunk_days - 1), d_end)
            d_chunk, t_chunk, p_chunk, tr_chunk = self._fetch_sales_chunk(
                date_from=cursor.isoformat(),
                date_to=chunk_end.isoformat(),
                staff_id=staff_id,
                loc_id=loc_id,
                reg_id=reg_id,
                per_page=per_page,
                max_pages=max_pages,
            )
            all_details.extend(d_chunk)
            totals["quantity_sale"] += float(t_chunk.get("quantity_sale") or 0)
            pages_fetched += p_chunk
            truncated = truncated or tr_chunk
            cursor = chunk_end + timedelta(days=1)

        # Deduplicate rows in case of overlapping pagination boundaries.
        seen_ids: set[Any] = set()
        normalized: list[dict[str, Any]] = []
        for row in all_details:
            rid = row.get("id")
            if rid is not None:
                if rid in seen_ids:
                    continue
                seen_ids.add(rid)
            normalized.append(self._normalize_detail(row))
        normalized.sort(key=lambda r: r["transaction_date"] or "", reverse=True)

        return {
            "details": normalized,
            "totals": totals,
            "pages_fetched": pages_fetched,
            "truncated": truncated,
        }

    @staticmethod
    def _normalize_detail(row: dict[str, Any]) -> dict[str, Any]:
        tx = row.get("transaction") or {}
        item = row.get("item") or {}
        indicator = row.get("customer_contact_cellphone_indicator") or "57"
        cellphone_raw = (row.get("customer_contact_cellphone") or "").strip()
        cellphone_display = f"+{indicator} {cellphone_raw}" if cellphone_raw else ""

        return {
            "id": row.get("id"),
            "transaction_id": row.get("transaction_id") or tx.get("id"),
            "transaction_date": row.get("transaction_date") or tx.get("date") or "",
            "visit_day": (row.get("transaction_date") or tx.get("date") or "")[:10],
            "document": row.get("related_document_full_consecutive")
            or str(tx.get("full_consecutive") or ""),
            "staff_name": (row.get("staff_name") or "").strip() or "Sin especialista",
            "customer_id": row.get("customer_id") or tx.get("customer_id"),
            "customer_name": (row.get("customer_name") or "").strip() or "Sin nombre",
            "customer_identification": (row.get("customer_identification") or "").strip(),
            "cellphone": cellphone_display,
            "cellphone_raw": cellphone_raw,
            "cellphone_indicator": indicator,
            "whatsapp_url": _format_whatsapp_url(indicator, cellphone_raw),
            "phone": (row.get("customer_contact_phone") or "").strip(),
            "city": (row.get("customer_location_city") or "").strip(),
            "commercial_name": (row.get("customer_commercial_name") or "").strip(),
            "item_name": (row.get("item_name") or item.get("name") or "").strip(),
            "category_name": (row.get("category_name") or "").strip(),
            "item_type": "Servicio"
            if item.get("is_service")
            else ("Producto" if item.get("is_product") else "Otro"),
            "quantity_sale": float(row.get("quantity_sale") or 0),
            "transaction_total": float(tx.get("total") or 0),
            "transaction_state": (tx.get("state") or "").strip(),
        }


def group_by_customer(details: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group report line items by unique customer, deduplicating transaction totals."""
    buckets: dict[str, dict[str, Any]] = {}

    for row in details:
        cust_id = row.get("customer_id")
        if cust_id is not None:
            key = f"id:{cust_id}"
        else:
            key = f"fallback:{row.get('customer_name','').lower()}:{row.get('cellphone_raw','')}"

        entry = buckets.get(key)
        if entry is None:
            entry = {
                "customer_id": cust_id,
                "customer_name": row["customer_name"],
                "customer_identification": row["customer_identification"],
                "cellphone": row["cellphone"],
                "cellphone_raw": row["cellphone_raw"],
                "whatsapp_url": row["whatsapp_url"],
                "phone": row["phone"],
                "city": row["city"],
                "commercial_name": row["commercial_name"],
                "first_visit": row["transaction_date"],
                "last_visit": row["transaction_date"],
                "visit_days": set(),
                "transactions_seen": {},
                "items_count": 0.0,
                "service_counter": Counter(),
                "specialists": set(),
                "visits": [],
            }
            buckets[key] = entry
        else:
            # Fill missing contact info from other rows of the same customer if available
            if not entry["cellphone"] and row["cellphone"]:
                entry["cellphone"] = row["cellphone"]
                entry["cellphone_raw"] = row["cellphone_raw"]
                entry["whatsapp_url"] = row["whatsapp_url"]
            if not entry["customer_identification"] and row["customer_identification"]:
                entry["customer_identification"] = row["customer_identification"]
            if not entry["city"] and row["city"]:
                entry["city"] = row["city"]

        dt = row["transaction_date"]
        if dt:
            if not entry["first_visit"] or dt < entry["first_visit"]:
                entry["first_visit"] = dt
            if not entry["last_visit"] or dt > entry["last_visit"]:
                entry["last_visit"] = dt
            entry["visit_days"].add(dt[:10])

        tx_id = row.get("transaction_id")
        if tx_id is not None and tx_id not in entry["transactions_seen"]:
            entry["transactions_seen"][tx_id] = float(row.get("transaction_total") or 0)

        qty = float(row.get("quantity_sale") or 0)
        entry["items_count"] += qty
        if row["item_name"]:
            entry["service_counter"][row["item_name"]] += qty
        if row["staff_name"]:
            entry["specialists"].add(row["staff_name"])

        entry["visits"].append(
            {
                "transaction_id": tx_id,
                "transaction_date": dt,
                "document": row["document"],
                "item_name": row["item_name"],
                "category_name": row["category_name"],
                "item_type": row["item_type"],
                "quantity_sale": qty,
                "staff_name": row["staff_name"],
                "transaction_total": float(row.get("transaction_total") or 0),
            }
        )

    customers: list[dict[str, Any]] = []
    for entry in buckets.values():
        services = [
            {"name": name, "count": int(cnt) if cnt == int(cnt) else round(cnt, 2)}
            for name, cnt in entry["service_counter"].most_common()
        ]
        visits_sorted = sorted(
            entry["visits"], key=lambda v: v["transaction_date"] or "", reverse=True
        )
        total_spent = sum(entry["transactions_seen"].values())

        customers.append(
            {
                "customer_id": entry["customer_id"],
                "customer_name": entry["customer_name"],
                "customer_identification": entry["customer_identification"],
                "cellphone": entry["cellphone"],
                "cellphone_raw": entry["cellphone_raw"],
                "whatsapp_url": entry["whatsapp_url"],
                "phone": entry["phone"],
                "city": entry["city"],
                "commercial_name": entry["commercial_name"],
                "first_visit": entry["first_visit"],
                "last_visit": entry["last_visit"],
                "visit_count": len(entry["visit_days"]),
                "transaction_count": len(entry["transactions_seen"]),
                "items_count": int(entry["items_count"])
                if entry["items_count"] == int(entry["items_count"])
                else round(entry["items_count"], 2),
                "services": services,
                "services_summary": ", ".join(
                    f"{s['name']} ({s['count']})" if s["count"] > 1 else s["name"]
                    for s in services
                ),
                "specialists": sorted(entry["specialists"]),
                "total_spent": round(total_spent, 2),
                "visits": visits_sorted,
            }
        )

    customers.sort(key=lambda c: c["last_visit"] or "", reverse=True)
    return customers
