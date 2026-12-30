from __future__ import annotations

import json
import os
import re
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from typing import Any
import unicodedata
from urllib.parse import unquote
try:
    from zoneinfo import ZoneInfo
    _CO_TZ = ZoneInfo("America/Bogota")
except Exception:
    _CO_TZ = timezone(timedelta(hours=-5))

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
        self._user_id: int | None = None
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
                soup_err = BeautifulSoup(resp_post.text, "html.parser")
                err_node = (
                    soup_err.find(class_="invalid-feedback")
                    or soup_err.find(class_="alert-danger")
                    or soup_err.find(class_="help-block")
                )
                extra = f" ({err_node.get_text(strip=True)})" if err_node and err_node.get_text(strip=True) else ""
                raise LiztoAuthError(
                    f"Inicio de sesión rechazado por Lizto{extra}. Verifica tu correo y contraseña de Lizto."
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
                if isinstance(user, dict) and user.get("id") is not None:
                    try:
                        self._user_id = int(user["id"])
                    except (TypeError, ValueError):
                        pass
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

    def _api_post(
        self,
        path: str,
        json_body: dict[str, Any] | None = None,
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> dict[str, Any]:
        loc_id = location_id if location_id is not None else self.default_location_id
        reg_id = register_id if register_id is not None else self.default_register_id
        self._ensure_session(location_id=loc_id, register_id=reg_id)

        url = f"{self.base_url}{path}"
        for attempt in range(2):
            with self._lock:
                resp = self._session.post(
                    url,
                    json=json_body or {},
                    headers={**self._api_headers(), "Content-Type": "application/json"},
                    timeout=self.timeout,
                    allow_redirects=False,
                )

            if resp.status_code in (401, 419, 302) and attempt == 0:
                self.login(location_id=loc_id, register_id=reg_id)
                continue

            if resp.status_code in (401, 419):
                raise LiztoAuthError("La sesión de Lizto expiró y no se pudo renovar.")
            if resp.status_code in (400, 422):
                try:
                    err_json = resp.json()
                except Exception:
                    err_json = {}
                errors = err_json.get("errors")
                err_msg = err_json.get("message") or f"Solicitud rechazada ({resp.status_code})."
                if isinstance(errors, dict) and errors:
                    parts = []
                    for field, msgs in errors.items():
                        txt = ", ".join(str(m) for m in msgs) if isinstance(msgs, list) else str(msgs)
                        parts.append(f"{field}: {txt}")
                    err_msg = f"{err_msg} ({'; '.join(parts)})"
                raise LiztoError(err_msg)

            resp.raise_for_status()
            payload = resp.json()
            if isinstance(payload, dict) and payload.get("ok") is False:
                raise LiztoError(payload.get("message") or "Error devuelto por la API de Lizto.")
            return payload

        raise LiztoError("No se pudo completar la petición POST a Lizto.")

    def _api_put(
        self,
        path: str,
        json_body: dict[str, Any] | None = None,
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> dict[str, Any]:
        loc_id = location_id if location_id is not None else self.default_location_id
        reg_id = register_id if register_id is not None else self.default_register_id
        self._ensure_session(location_id=loc_id, register_id=reg_id)

        url = f"{self.base_url}{path}"
        for attempt in range(2):
            with self._lock:
                resp = self._session.put(
                    url,
                    json=json_body or {},
                    headers={**self._api_headers(), "Content-Type": "application/json"},
                    timeout=self.timeout,
                    allow_redirects=False,
                )

            if resp.status_code in (401, 419, 302) and attempt == 0:
                self.login(location_id=loc_id, register_id=reg_id)
                continue

            if resp.status_code in (401, 419):
                raise LiztoAuthError("La sesión de Lizto expiró y no se pudo renovar.")
            if resp.status_code in (400, 422):
                try:
                    err_json = resp.json()
                except Exception:
                    err_json = {}
                errors = err_json.get("errors")
                err_msg = err_json.get("message") or f"Solicitud rechazada ({resp.status_code})."
                if isinstance(errors, dict) and errors:
                    parts = []
                    for field, msgs in errors.items():
                        txt = ", ".join(str(m) for m in msgs) if isinstance(msgs, list) else str(msgs)
                        parts.append(f"{field}: {txt}")
                    err_msg = f"{err_msg} ({'; '.join(parts)})"
                raise LiztoError(err_msg)

            resp.raise_for_status()
            payload = resp.json()
            if isinstance(payload, dict) and payload.get("ok") is False:
                raise LiztoError(payload.get("message") or "Error devuelto por la API de Lizto.")
            return payload

        raise LiztoError("No se pudo completar la petición PUT a Lizto.")

    def search_customers(
        self,
        search: str,
        location_id: int | None = None,
        register_id: int | None = None,
        limit: int = 15,
    ) -> list[dict[str, Any]]:
        q = (search or "").strip()
        if not q:
            return []
        query_obj = {
            "_wap": ["total_balance_vouchers", "total_balance"],
            "_with": [],
            "_c": {
                "active": [],
                "findCustomerManyParameters": [q],
            },
            "_limit": limit,
        }
        payload = self._api_get(
            "/api/v1/customers/list/select",
            params={"query": json.dumps(query_obj, separators=(",", ":"))},
            location_id=location_id,
            register_id=register_id,
        )
        items = (((payload.get("data") or {}).get("result") or {}).get("items")) or []
        results: list[dict[str, Any]] = []
        for it in items:
            if not isinstance(it, dict):
                continue
            full_name = (
                it.get("full_name")
                or f"{it.get('first_name') or ''} {it.get('last_name') or ''}".strip()
            )
            results.append(
                {
                    "id": it.get("id"),
                    "uuid": it.get("uuid"),
                    "first_name": it.get("first_name") or "",
                    "last_name": it.get("last_name") or "",
                    "full_name": full_name,
                    "identification": it.get("identification") or "",
                    "email": it.get("email") or "",
                    "cellphone": it.get("contact_cellphone") or "",
                    "indicator": it.get("contact_cellphone_indicator") or "57",
                    "total_balance_vouchers": float(it.get("total_balance_vouchers") or 0),
                }
            )
        return results

    def create_customer(
        self,
        first_name: str,
        last_name: str,
        identification: str = "",
        cellphone: str = "",
        email: str = "",
        indicator: str = "57",
        tax_id_id: int = 3,
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> dict[str, Any]:
        loc_id = location_id if location_id is not None else self.default_location_id
        clean_phone = _clean_digits(cellphone)
        if clean_phone.startswith("57") and len(clean_phone) > 10:
            clean_phone = clean_phone[2:]

        body: dict[str, Any] = {
            "user_id": self._user_id,
            "first_name": first_name.strip(),
            "last_name": (last_name or ".").strip(),
            "tax_id_id": tax_id_id,
            "identification": _clean_digits(identification) or identification.strip() or None,
            "dv": None,
            "contact_cellphone_indicator": _clean_digits(indicator) or "57",
            "contact_cellphone_ind_iso2": "co",
            "contact_cellphone": clean_phone or None,
            "email": email.strip() or None,
            "active": True,
            "kind_person_id": 2,
            "regime_id": 2,
            "location_country_id": 1,
            "location_postal_code": "000000",
            "source_location_id": loc_id,
            "customer_is_staff": False,
            "notes_display_on_booking": False,
            "loyalty_enable": True,
            "is_enterprise": False,
            "is_blocked_to_online_booking": False,
            "apply_customer_products_all_location": True,
            "tax_obligations": [],
            "related_tags": [],
            "tags_accounting": [],
            "log_notes": [],
            "customer_extra_datas": [],
            "customer_extra_enterprises": [],
            "customer_addresses": [],
        }
        # Drop None values only for optional scalar contact fields
        for opt_key in ("identification", "contact_cellphone", "email", "dv"):
            if body.get(opt_key) is None:
                body.pop(opt_key, None)

        payload = self._api_post(
            "/api/v1/customers",
            json_body=body,
            location_id=loc_id,
            register_id=register_id,
        )
        result = (payload.get("data") or {}).get("result") or payload.get("data") or {}
        if isinstance(result, dict) and isinstance(result.get("customer"), dict):
            result = result["customer"]
        if not isinstance(result, dict) or result.get("id") is None:
            # Fallback: search by identification or cellphone in case Lizto created it or it already existed
            lookup_term = _clean_digits(identification) or clean_phone or first_name.strip()
            if lookup_term:
                found_list = self.search_customers(lookup_term, location_id=loc_id, register_id=register_id, limit=5)
                if found_list:
                    return found_list[0]
            if not isinstance(result, dict):
                result = {}
        full_name = (
            result.get("full_name")
            or f"{result.get('first_name') or first_name} {result.get('last_name') or last_name}".strip()
        )
        return {
            "id": result.get("id"),
            "uuid": result.get("uuid"),
            "first_name": result.get("first_name") or first_name,
            "last_name": result.get("last_name") or last_name,
            "full_name": full_name,
            "identification": result.get("identification") or identification,
            "email": result.get("email") or email,
            "cellphone": result.get("contact_cellphone") or clean_phone,
        }

    def get_services(
        self,
        location_id: int | None = None,
        register_id: int | None = None,
        search: str = "",
    ) -> list[dict[str, Any]]:
        loc_id = location_id if location_id is not None else self.default_location_id
        query_obj = {
            "active": {"eq": True},
            "_c": {"findServiceForReservation": [search.strip(), loc_id, None, False]},
            "_orderBy": ["name"],
            "_with": ["prices"],
            "_limit": 150,
        }
        payload = self._api_get(
            "/api/v1/services",
            params={"query": json.dumps(query_obj, separators=(",", ":"))},
            location_id=loc_id,
            register_id=register_id,
        )
        items = (((payload.get("data") or {}).get("result") or {}).get("items")) or []
        services: list[dict[str, Any]] = []
        for it in items:
            if not isinstance(it, dict):
                continue
            prices = it.get("prices") or []
            def _dur_minutes(price_row: dict[str, Any]) -> int:
                try:
                    parts = str(price_row.get("duration") or "01:00:00").split(":")
                    val = int(parts[0]) * 60 + int(parts[1])
                    return val if val > 0 else 0
                except Exception:
                    return 0

            valid_prices = [p for p in prices if isinstance(p, dict) and float(p.get("retail_price") or 0) > 0]
            candidates = valid_prices or [p for p in prices if isinstance(p, dict)]

            # Prefer: 1) active + matching location, 2) active global, 3) >= 30min + matching/global, 4) longest duration
            picked = None
            for predicate in (
                lambda p: p.get("active") and p.get("location_id") == loc_id,
                lambda p: p.get("active") and p.get("location_id") is None,
                lambda p: p.get("active"),
                lambda p: _dur_minutes(p) >= 30 and p.get("location_id") == loc_id,
                lambda p: _dur_minutes(p) >= 30 and p.get("location_id") is None,
                lambda p: _dur_minutes(p) >= 30,
                lambda p: p.get("location_id") == loc_id,
            ):
                picked = next((p for p in candidates if predicate(p)), None)
                if picked is not None:
                    break
            if picked is None and candidates:
                picked = candidates[0]

            duration_str = str((picked or {}).get("duration") or "01:00:00")
            duration_min = 60
            try:
                parts = duration_str.split(":")
                duration_min = int(parts[0]) * 60 + int(parts[1])
                if duration_min <= 0:
                    duration_min = 60
            except Exception:
                duration_min = 60

            retail_price = float((picked or {}).get("retail_price") or 0)
            services.append(
                {
                    "id": it.get("id"),
                    "name": (it.get("name") or "").strip(),
                    "category_id": it.get("category_id"),
                    "price_id": (picked or {}).get("id"),
                    "price": retail_price,
                    "duration": duration_str,
                    "duration_minutes": duration_min,
                }
            )
        return services

    def get_calendar_availability(
        self,
        date_str: str,
        time_str: str,
        duration_minutes: int = 60,
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> list[dict[str, Any]]:
        loc_id = location_id if location_id is not None else self.default_location_id
        t_clean = time_str.strip()[:5]
        req_start = datetime.strptime(f"{date_str} {t_clean}", "%Y-%m-%d %H:%M")
        req_end = req_start + timedelta(minutes=max(15, int(duration_minutes or 60)))

        payload = self._api_post(
            "/api/v1/calendars/events/view",
            json_body={
                "load_location": True,
                "date": date_str,
                "start": date_str,
                "end": date_str,
                "view_type": "resourceView",
                "location_id": loc_id,
            },
            location_id=loc_id,
            register_id=register_id,
        )
        result = (payload.get("data") or {}).get("result") or payload.get("data") or {}
        if not isinstance(result, dict):
            result = {}

        # 1. Specialists working that day (including "Primero Disponible" id=1, excluding day-off staff)
        unavailable_ids: set[int] = set()
        for u in result.get("staff_not_available_day") or []:
            if isinstance(u, dict) and u.get("id") is not None:
                try:
                    unavailable_ids.add(int(u["id"]))
                except (TypeError, ValueError):
                    pass

        raw_staff = result.get("staff") or []
        working_staff: list[dict[str, Any]] = []
        cal_to_staff_id: dict[int, int] = {}
        for s in raw_staff:
            if not isinstance(s, dict):
                continue
            sid_raw = s.get("id")
            if sid_raw is None:
                continue
            sid = int(sid_raw)
            if sid in unavailable_ids or not s.get("active", True):
                continue
            full_name = (
                s.get("full_name")
                or f"{s.get('first_name') or ''} {s.get('last_name') or ''}".strip()
            )
            cal_id = s.get("calendar_id")
            if cal_id is not None:
                cal_to_staff_id[int(cal_id)] = sid
            working_staff.append(
                {
                    "id": sid,
                    "full_name": full_name,
                    "active": True,
                    "calendar_id": cal_id,
                }
            )

        # Fallback to full staff list if events/view didn't return staff
        if not working_staff:
            for s in self.get_staff(location_id=loc_id, register_id=register_id):
                if s.get("active", True) and s.get("id") not in unavailable_ids:
                    sid = int(s["id"])
                    if s.get("calendar_id") is not None:
                        cal_to_staff_id[int(s["calendar_id"])] = sid
                    working_staff.append(s)

        # 2. Parse all events (reservations by calendar_id + blocks by block_time_staff[].staff_id)
        events_by_staff: dict[int, list[dict[str, Any]]] = {}

        def _add_ev(
            sid: int,
            ev_start_hm: str,
            ev_end_hm: str,
            title: str,
            kind: str,
            reservation_id: int | None = None,
            detail_id: int | None = None,
            state_id: int | None = None,
            state_name: str = "",
        ) -> None:
            if len(ev_start_hm) < 5 or len(ev_end_hm) < 5:
                return
            if ev_start_hm == "00:00" and ev_end_hm == "00:00":
                return
            events_by_staff.setdefault(sid, []).append(
                {
                    "start": ev_start_hm[:5],
                    "end": ev_end_hm[:5],
                    "title": title,
                    "kind": kind,
                    "reservation_id": reservation_id,
                    "detail_id": detail_id,
                    "state_id": state_id,
                    "state_name": state_name,
                }
            )

        for ev in (result.get("events") or []) + (result.get("events_block_all_day") or []):
            if not isinstance(ev, dict):
                continue
            if ev.get("is_canceled") or not ev.get("active", True):
                continue
            # Ignore cancelled state (id=3)
            if ev.get("state_id") == 3:
                continue

            ev_title = str(ev.get("title") or "Ocupado").strip()
            blocks = ev.get("block_time_staff")
            if isinstance(blocks, list) and blocks:
                for blk in blocks:
                    if not isinstance(blk, dict) or blk.get("staff_id") is None:
                        continue
                    try:
                        b_sid = int(blk["staff_id"])
                    except (TypeError, ValueError):
                        continue
                    b_start = str(blk.get("time_from") or ev.get("start") or "")[:5]
                    b_end = str(blk.get("time_to") or ev.get("end") or "")[:5]
                    if blk.get("all_day"):
                        b_start, b_end = "07:00", "20:00"
                    _add_ev(b_sid, b_start, b_end, ev_title or "Bloqueo", "block")
                continue

            if ev.get("is_reservation"):
                cal_id = ev.get("calendar_id")
                if cal_id is not None:
                    mapped_sid = cal_to_staff_id.get(int(cal_id))
                    if mapped_sid is not None:
                        s_hm = str(ev.get("start") or "")[:5]
                        e_hm = str(ev.get("end") or "")[:5]
                        detail = ev.get("detail") if isinstance(ev.get("detail"), dict) else {}
                        res_obj = detail.get("reservation") if isinstance(detail.get("reservation"), dict) else {}
                        st_obj = res_obj.get("state") if isinstance(res_obj.get("state"), dict) else {}
                        raw_state_id = res_obj.get("state_id") or ev.get("state_id")
                        raw_res_id = res_obj.get("id") or detail.get("reservation_id")
                        raw_det_id = detail.get("id")
                        _add_ev(
                            mapped_sid,
                            s_hm,
                            e_hm,
                            ev_title,
                            "reservation",
                            reservation_id=int(raw_res_id) if raw_res_id is not None else None,
                            detail_id=int(raw_det_id) if raw_det_id is not None else None,
                            state_id=int(raw_state_id) if raw_state_id is not None else None,
                            state_name=str(st_obj.get("name") or ""),
                        )

        # 3. Compute overlap conflicts for each working specialist
        enriched: list[dict[str, Any]] = []
        for s in working_staff:
            sid = int(s["id"])
            staff_events = sorted(events_by_staff.get(sid) or [], key=lambda e: e["start"])
            conflicts: list[str] = []
            blocking_conflicts: list[str] = []
            movable_reservations: list[dict[str, Any]] = []
            for ev in staff_events:
                try:
                    ev_start = datetime.strptime(f"{date_str} {ev['start']}", "%Y-%m-%d %H:%M")
                    ev_end = datetime.strptime(f"{date_str} {ev['end']}", "%Y-%m-%d %H:%M")
                except ValueError:
                    continue
                if req_start < ev_end and req_end > ev_start:
                    label = "Bloqueo" if ev["kind"] == "block" else ev["title"]
                    desc = f"{ev['start']}-{ev['end']} ({label})"
                    conflicts.append(desc)
                    # state_id 2 = Cita Confirmada, 6 = Cliente Llegó -> locked
                    if (
                        ev["kind"] == "reservation"
                        and ev.get("reservation_id")
                        and ev.get("detail_id")
                        and ev.get("state_id") not in (2, 6)
                    ):
                        movable_reservations.append(
                            {
                                "reservation_id": ev["reservation_id"],
                                "detail_id": ev["detail_id"],
                                "state_id": ev.get("state_id"),
                                "state_name": ev.get("state_name") or "",
                                "start": ev["start"],
                                "end": ev["end"],
                                "title": ev["title"],
                            }
                        )
                    else:
                        blocking_conflicts.append(desc)
            enriched.append(
                {
                    **s,
                    "available": len(conflicts) == 0,
                    "conflicts": conflicts,
                    "movable_reservations": movable_reservations,
                    "can_reassign_for_specific_request": (
                        len(conflicts) > 0 and len(blocking_conflicts) == 0 and len(movable_reservations) > 0
                    ),
                    "events": staff_events,
                }
            )

        enriched.sort(key=lambda x: (0 if int(x["id"]) == 1 else (1 if x["available"] else 2), x["full_name"].lower()))
        return enriched

    def get_day_appointments(
        self,
        date_str: str,
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> list[dict[str, Any]]:
        loc_id = location_id if location_id is not None else self.default_location_id
        payload = self._api_post(
            "/api/v1/calendars/events/view",
            json_body={
                "load_location": True,
                "date": date_str,
                "start": date_str,
                "end": date_str,
                "view_type": "resourceView",
                "location_id": loc_id,
            },
            location_id=loc_id,
            register_id=register_id,
        )
        result = (payload.get("data") or {}).get("result") or payload.get("data") or {}
        if not isinstance(result, dict):
            result = {}

        appointments: list[dict[str, Any]] = []
        seen_keys: set[tuple[Any, str]] = set()

        for ev in result.get("events") or []:
            if not isinstance(ev, dict):
                continue
            if not ev.get("is_reservation"):
                continue
            if ev.get("is_canceled") or not ev.get("active", True):
                continue
            if ev.get("state_id") == 3:
                continue

            detail = ev.get("detail") if isinstance(ev.get("detail"), dict) else {}
            reservation = detail.get("reservation") if isinstance(detail.get("reservation"), dict) else {}
            if reservation.get("is_canceled") or reservation.get("state_id") == 3:
                continue

            cust = reservation.get("customer") if isinstance(reservation.get("customer"), dict) else {}
            if not cust and isinstance(reservation.get("user"), dict):
                cust = reservation.get("user")

            service = detail.get("service") if isinstance(detail.get("service"), dict) else {}
            staff = detail.get("staff") if isinstance(detail.get("staff"), dict) else {}

            full_name = (
                cust.get("full_name")
                or f"{cust.get('first_name') or ''} {cust.get('last_name') or ''}".strip()
                or "Cliente"
            )
            first_name = str(cust.get("first_name") or "").strip() or full_name.split()[0]
            raw_phone = cust.get("contact_cellphone") or cust.get("contact_phone") or ""
            digits = _clean_digits(raw_phone)
            if len(digits) == 10 and digits.startswith("3"):
                digits = f"57{digits}"

            start_hm = str(ev.get("start") or detail.get("start") or "")[:5]
            end_hm = str(ev.get("end") or detail.get("end") or "")[:5]
            customer_id = cust.get("id") or reservation.get("customer_id")
            reservation_id = reservation.get("id") or detail.get("reservation_id") or ev.get("id")

            dedup_key = (customer_id or digits or full_name.lower(), start_hm)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            appointments.append(
                {
                    "reservation_id": reservation_id,
                    "event_id": ev.get("id"),
                    "customer_id": customer_id,
                    "customer_name": full_name,
                    "first_name": first_name,
                    "cellphone": digits,
                    "raw_cellphone": str(raw_phone or ""),
                    "date": date_str,
                    "start_time": start_hm,
                    "end_time": end_hm,
                    "service_name": str(service.get("name") or ev.get("title") or "").strip(),
                    "staff_name": str(staff.get("full_name") or "").strip(),
                    "state_id": reservation.get("state_id") or ev.get("state_id"),
                }
            )

        appointments.sort(key=lambda x: (x.get("start_time") or "", x.get("customer_name") or ""))
        return appointments

    def create_reservation(
        self,
        customer_id: int,
        staff_id: int,
        service_id: int,
        date_str: str,
        time_str: str,
        duration_minutes: int = 60,
        price_id: int | None = None,
        price_value: float = 0,
        note: str = "",
        ignore_schedule: bool = False,
        selected_for_customer: bool = False,
        state_id: int | None = None,
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> dict[str, Any]:
        loc_id = location_id if location_id is not None else self.default_location_id
        t_clean = time_str.strip()[:5]
        start_dt = datetime.strptime(f"{date_str} {t_clean}", "%Y-%m-%d %H:%M")
        dur_min = max(15, int(duration_minutes or 60))
        end_dt = start_dt + timedelta(minutes=dur_min)
        dur_h, dur_m = divmod(dur_min, 60)
        duration_hhmmss = f"{dur_h:02d}:{dur_m:02d}:00"

        detail: dict[str, Any] = {
            "service_id": int(service_id),
            "staff_id": int(staff_id),
            "from_plan": False,
            "from_combo": False,
            "combo_id": None,
            "selected_for_customer": bool(selected_for_customer),
            "is_available_staff": True,
            "date": start_dt.strftime("%Y-%m-%d %H:%M:00"),
            "start": start_dt.strftime("%H:%M:00"),
            "end": end_dt.strftime("%H:%M:00"),
            "duration": duration_hhmmss,
            "price_id": int(price_id) if price_id is not None else None,
            "price_value": float(price_value or 0),
            "price_value_changed": False,
        }

        body: dict[str, Any] = {
            "date": date_str,
            "customer_id": int(customer_id),
            "note": note.strip() or None,
            "booked_by": "APP",
            "ignore_schedule": bool(ignore_schedule),
            "is_home_service": False,
            "home_service_address": None,
            "location_id": int(loc_id),
            "user_id": self._user_id,
            "details": [detail],
            "notifications": [],
            "repetitions": [],
            "is_repetition": False,
            "repeat_enable": False,
            "repeat_frecuency_number": None,
            "repeat_frecuency_string": None,
            "repeat_ending": None,
            "repeat_ending_date": None,
        }

        payload = self._api_post(
            "/api/v1/reservations",
            json_body=body,
            location_id=loc_id,
            register_id=register_id,
        )
        result = (payload.get("data") or {}).get("result") or payload.get("data") or {}
        if not isinstance(result, dict):
            result = {}
        new_id = result.get("id")
        final_state_id = result.get("state_id")
        if new_id and state_id is not None and int(state_id) != int(final_state_id or 1):
            self.update_reservation_state(
                reservation_id=int(new_id),
                state_id=int(state_id),
                location_id=loc_id,
                register_id=register_id,
            )
            final_state_id = int(state_id)
        return {
            "id": new_id,
            "uuid": result.get("uuid"),
            "date": result.get("date") or date_str,
            "state_id": final_state_id,
            "raw": result,
        }

    def change_reservation_staff(
        self,
        reservation_id: int,
        detail_id: int,
        staff_id: int = 1,
        selected_for_customer: bool = False,
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> dict[str, Any]:
        """Reassign a reservation detail to another specialist (e.g. staff_id=1 Primero Disponible)."""
        loc_id = location_id if location_id is not None else self.default_location_id
        payload = self._api_post(
            f"/api/v1/reservations/{int(reservation_id)}/change/staff",
            json_body={
                "detail_id": int(detail_id),
                "staff_id": int(staff_id),
                "selected_for_customer": bool(selected_for_customer),
                "user_id": self._user_id,
            },
            location_id=loc_id,
            register_id=register_id,
        )
        return (payload.get("data") or {}).get("result") or payload.get("data") or payload

    def update_reservation_state(
        self,
        reservation_id: int,
        state_id: int,
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> dict[str, Any]:
        """Update reservation state (e.g. state_id=2 'Cita Confirmada')."""
        loc_id = location_id if location_id is not None else self.default_location_id
        payload = self._api_put(
            f"/api/v1/reservations/{int(reservation_id)}",
            json_body={
                "state_updated_from_calendar": True,
                "state_id": int(state_id),
                "user_id": self._user_id,
            },
            location_id=loc_id,
            register_id=register_id,
        )
        return (payload.get("data") or {}).get("result") or payload.get("data") or payload

    def get_inventory_products(
        self,
        location_id: int | None = None,
        register_id: int | None = None,
        include_inactive: bool = False,
    ) -> list[dict[str, Any]]:
        loc_id = location_id if location_id is not None else self.default_location_id
        reg_id = register_id if register_id is not None else self.default_register_id

        all_items: list[dict[str, Any]] = []
        seen_ids: set[int] = set()
        limit = 500
        last_id = 0
        while True:
            query_obj: dict[str, Any] = {"_limit": limit, "_with": ["locations"]}
            if last_id > 0:
                query_obj["_filters"] = [{"key": "id", "value": last_id, "operator": ">"}]
            payload = self._api_get(
                "/api/v1/products",
                params={"query": json.dumps(query_obj, separators=(",", ":"))},
                location_id=loc_id,
                register_id=reg_id,
            )
            result = (payload.get("data") or {}).get("result") or {}
            items = result.get("items") or []
            if not items:
                break
            new_count = 0
            batch_max_id = last_id
            for it in items:
                if not isinstance(it, dict) or it.get("id") is None:
                    continue
                pid = int(it["id"])
                if pid > batch_max_id:
                    batch_max_id = pid
                if pid not in seen_ids:
                    seen_ids.add(pid)
                    all_items.append(it)
                    new_count += 1
            total_count = int(result.get("count") or 0)
            if len(items) < limit or new_count == 0 or (total_count > 0 and len(all_items) >= total_count) or batch_max_id <= last_id:
                break
            last_id = batch_max_id

        products: list[dict[str, Any]] = []
        for it in all_items:
            if not isinstance(it, dict):
                continue
            locs = it.get("locations") or []
            loc_match = next(
                (l for l in locs if isinstance(l, dict) and int(l.get("id") or 0) == int(loc_id)),
                None,
            )
            pivot = (loc_match.get("pivot") or {}) if isinstance(loc_match, dict) else {}
            is_active = bool(it.get("active", True)) and bool(pivot.get("active", True))
            if not include_inactive and not is_active:
                continue

            raw_qty = pivot.get("quantity") if pivot.get("quantity") is not None else it.get("quantity")
            raw_avail = (
                pivot.get("quantity_available")
                if pivot.get("quantity_available") is not None
                else it.get("quantity_available")
            )
            raw_blocked = pivot.get("quantity_blocked") if pivot.get("quantity_blocked") is not None else it.get("quantity_blocked")

            products.append(
                {
                    "product_id": int(it["id"]),
                    "name": (it.get("name") or "").strip(),
                    "sku": (it.get("sku") or "").strip(),
                    "bar_code": (it.get("bar_code") or "").strip(),
                    "stock_control": bool(it.get("stock_control", True)),
                    "can_sell": bool(it.get("can_sell", True)),
                    "sale_price": float(it.get("sale_price") or 0),
                    "avg_unit_cost": float(pivot.get("avg_unit_cost") or it.get("cost") or 0),
                    "quantity": _normalize_inventory_qty(raw_qty),
                    "quantity_blocked": _normalize_inventory_qty(raw_blocked),
                    "quantity_available": _normalize_inventory_qty(raw_avail),
                    "minimum_amount": _normalize_inventory_qty(pivot.get("minimum_amount")),
                    "active": is_active,
                }
            )

        products.sort(key=lambda p: p["name"].lower())
        return products

    def _adjust_product_stock(
        self,
        action: str,
        product_id: int,
        quantity: float,
        annotations: str = "",
        cost: float | None = None,
        code_movement_type: int = 201,
        date_str: str | None = None,
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> dict[str, Any]:
        loc_id = location_id if location_id is not None else self.default_location_id
        reg_id = register_id if register_id is not None else self.default_register_id
        now_co = datetime.now(_CO_TZ)
        if date_str:
            use_date = str(date_str).strip().split(" ")[0]
        else:
            use_date = now_co.strftime("%Y-%m-%d")

        # Resolve avg_unit_cost if not provided
        resolved_cost = cost
        if resolved_cost is None:
            try:
                p_list = self.get_inventory_products(location_id=loc_id, register_id=reg_id, include_inactive=True)
                match = next((x for x in p_list if int(x["product_id"]) == int(product_id)), None)
                resolved_cost = float(match["avg_unit_cost"]) if match else 0.0
            except Exception:
                resolved_cost = 0.0

        default_note = "Ingreso por remisión CRM" if action == "add" else "Uso interno CRM"
        body: dict[str, Any] = {
            "date": use_date,
            "code_movement_type": int(code_movement_type),
            "location_id": int(loc_id),
            "details": [
                {
                    "quantity": float(quantity),
                    "cost": float(resolved_cost or 0),
                    "annotations": (annotations or default_note).strip(),
                    "product_id": int(product_id),
                }
            ],
        }
        if self._user_id is not None:
            body["user_id"] = int(self._user_id)

        return self._api_post(
            f"/api/v1/products/{int(product_id)}/stock/{action}",
            json_body=body,
            location_id=loc_id,
            register_id=reg_id,
        )

    def subtrack_product_stock(
        self,
        product_id: int,
        quantity: float,
        annotations: str = "",
        cost: float | None = None,
        code_movement_type: int = 201,
        date_str: str | None = None,
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> dict[str, Any]:
        return self._adjust_product_stock(
            "subtrack",
            product_id=product_id,
            quantity=quantity,
            annotations=annotations,
            cost=cost,
            code_movement_type=code_movement_type,
            date_str=date_str,
            location_id=location_id,
            register_id=register_id,
        )

    def add_product_stock(
        self,
        product_id: int,
        quantity: float,
        annotations: str = "",
        cost: float | None = None,
        code_movement_type: int = 108,
        date_str: str | None = None,
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> dict[str, Any]:
        return self._adjust_product_stock(
            "add",
            product_id=product_id,
            quantity=quantity,
            annotations=annotations,
            cost=cost,
            code_movement_type=code_movement_type,
            date_str=date_str,
            location_id=location_id,
            register_id=register_id,
        )

    def get_billing_meta(
        self,
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> dict[str, Any]:
        loc_id = location_id if location_id is not None else self.default_location_id
        reg_id = register_id if register_id is not None else self.default_register_id

        pay_methods: list[dict[str, Any]] = []
        try:
            pm_payload = self._api_get(
                "/api/v1/company/pay_methods",
                params={"query": json.dumps({"_limit": 100}, separators=(",", ":"))},
                location_id=loc_id,
                register_id=reg_id,
            )
            pm_items = (((pm_payload.get("data") or {}).get("result") or {}).get("items")) or []
            allowed_slugs = {
                "transferencia-bancolombia": ("Bancolombia", 0),
                "method_transfer": ("Bancolombia", 0),
                "nequi": ("Nequi", 1),
                "method_nequi": ("Nequi", 1),
                "cash": ("Efectivo", 2),
                "addi": ("Addi", 3),
                "credit_card": ("Tarjeta de Crédito", 4),
                "debit": ("Tarjeta de Débito", 5),
                "sistecredito": ("Sistecredito", 6),
                "daviplata": ("Daviplata", 7),
                "method_daviplata": ("Daviplata", 7),
            }
            filtered: list[tuple[int, dict[str, Any]]] = []
            for it in pm_items:
                if not isinstance(it, dict) or not it.get("active", True):
                    continue
                slug = str(it.get("slug") or "").strip().lower()
                if slug in allowed_slugs:
                    label, order = allowed_slugs[slug]
                    filtered.append((order, {"id": it.get("id"), "name": label, "slug": slug}))
            if filtered:
                filtered.sort(key=lambda pair: pair[0])
                pay_methods = [item for _, item in filtered]
            else:
                for it in pm_items:
                    if isinstance(it, dict) and it.get("active", True):
                        pay_methods.append({"id": it.get("id"), "name": (it.get("name") or "").strip(), "slug": it.get("slug") or ""})
        except LiztoAuthError:
            raise
        except Exception:
            pass

        voucher_categories: list[dict[str, Any]] = []
        try:
            vc_payload = self._api_get(
                "/api/v1/vouchers/categories",
                params={"query": json.dumps({"active": {"eq": True}, "_c": {"onlyForBilling": []}}, separators=(",", ":"))},
                location_id=loc_id,
                register_id=reg_id,
            )
            vc_items = (((vc_payload.get("data") or {}).get("result") or {}).get("items")) or []
            for it in vc_items:
                if isinstance(it, dict):
                    voucher_categories.append({"id": it.get("id"), "name": (it.get("name") or "").strip()})
        except LiztoAuthError:
            raise
        except Exception:
            pass

        register_state: dict[str, Any] = {"is_open": False, "state": "UNKNOWN"}
        try:
            rs_payload = self._api_get(
                f"/api/v1/locations/registers/{loc_id}/default/currentState/{reg_id}",
                location_id=loc_id,
                register_id=reg_id,
            )
            res = (rs_payload.get("data") or {}).get("result") or {}
            st = res.get("state") or {}
            if isinstance(st, dict):
                register_state = {
                    "id": st.get("id"),
                    "is_open": bool(st.get("is_open")),
                    "state": st.get("state") or ("OPEN" if st.get("is_open") else "CLOSED"),
                    "date": st.get("date"),
                }
        except LiztoAuthError:
            raise
        except Exception:
            pass

        return {
            "location_id": loc_id,
            "register_id": reg_id,
            "payment_methods": pay_methods,
            "voucher_categories": voucher_categories,
            "register_state": register_state,
        }

    def create_deposit_transaction(
        self,
        customer_id: int,
        amount: float,
        pay_method_id: int,
        voucher_category_id: int | None = None,
        note: str = "",
        payment_verification_code: str = "",
        location_id: int | None = None,
        register_id: int | None = None,
    ) -> dict[str, Any]:
        import secrets as _secrets

        loc_id = location_id if location_id is not None else self.default_location_id
        reg_id = register_id if register_id is not None else self.default_register_id
        now = datetime.now()
        now_str = now.strftime("%Y-%m-%d %H:%M:%S")
        expires_at = (now + timedelta(days=182)).strftime("%Y-%m-%d")
        amt = int(round(float(amount))) if float(amount).is_integer() else float(amount)
        note_txt = note.strip() or None
        verif_code = payment_verification_code.strip()

        if verif_code:
            # Verify approval code against Lizto before creating the transaction
            v_resp = self._api_post(
                "/api/v1/transactions/bill/verifyPaymentCode",
                json_body={"payment_code": verif_code},
                location_id=loc_id,
                register_id=reg_id,
            )
            is_valid = bool(((v_resp.get("data") or {}).get("result") or {}).get("is_valid"))
            if not is_valid:
                raise LiztoError(
                    f"El código de aprobación '{verif_code}' no es válido o no está registrado en Lizto para este método de pago."
                )

        detail_item: dict[str, Any] = {
            "id": _secrets.token_hex(5),
            "rent_rented": False,
            "_isNew": True,
            "_isEdited": False,
            "item_price": amt,
            "final_price": amt,
            "discount_locked": False,
            "quantity": 1,
            "is_award": False,
            "sales_points": 0,
            "type_sales_points": "NONE",
            "discount": None,
            "award_points": 0,
            "is_voucher": True,
            "from_plan": False,
            "from_combo": False,
            "expires_period": "months_6",
            "expires_at": expires_at,
            "gift_id": None,
            "type_voucher": "NORMAL",
            "voucher_notes": note_txt,
            "category_id": int(voucher_category_id) if voucher_category_id is not None else None,
            "user_id": self._user_id,
            "tax_id": None,
            "tax_rate": 0,
            "external_consumer_products": [],
        }

        payment_item: dict[str, Any] = {
            "pay_method_id": int(pay_method_id),
            "price": amt,
            "date": now_str,
            "user_id": self._user_id,
        }
        if verif_code:
            payment_item["payment_verification_code"] = verif_code

        body: dict[str, Any] = {
            "customer_id": int(customer_id),
            "description": note_txt or "",
            "generate_as_electronic": None,
            "contact_id": None,
            "discount": None,
            "tax_id": None,
            "date": now_str,
            "register_id": int(reg_id),
            "location_id": int(loc_id),
            "details": [detail_item],
            "details_deleted": [],
            "payments": [payment_item],
            "customer_address": None,
            "on_hold": False,
            "_with_a": [
                "customer_info",
                "payments_voucher_code",
                "payments_credit_note_full_consecutive",
            ],
        }

        payload = self._api_post(
            "/api/v1/transactions",
            json_body=body,
            location_id=loc_id,
            register_id=reg_id,
        )
        result = (payload.get("data") or {}).get("result") or payload.get("data") or {}
        if not isinstance(result, dict):
            result = {}
        return {
            "id": result.get("id"),
            "full_consecutive": result.get("full_consecutive") or result.get("consecutive"),
            "total": result.get("total") or amt,
            "raw": result,
        }

    _pending_income_ruuids: dict[tuple[int, int, str, str], tuple[str, float]] = {}

    def get_cash_register_income(
        self,
        date_from: str,
        date_to: str | None = None,
        location_id: int | None = None,
        register_id: int | None = None,
        only_positive: bool = True,
        poll_timeout_seconds: int = 50,
    ) -> dict[str, Any]:
        """Fetch daily income breakdown by payment account from salesMovementCashRegister."""
        loc_id = location_id if location_id is not None else self.default_location_id
        reg_id = register_id if register_id is not None else self.default_register_id
        d_from = date_from
        d_to = date_to or date_from

        base_params: dict[str, Any] = {
            "from": d_from,
            "to": d_to,
            "location_id": loc_id,
            "register_id": reg_id,
        }
        pending_key = (int(loc_id), int(reg_id), d_from, d_to)
        ready_data = None

        # Reuse an in-flight ruuid if a previous poll timed out within the last 5 minutes
        prev = self._pending_income_ruuids.get(pending_key)
        if prev and (time.time() - prev[1]) < 300:
            prev_ruuid = prev[0]
            try:
                poll_payload = self._api_get(
                    "/api/v1/reports/salesMovementCashRegister",
                    params={**base_params, "ruuid": prev_ruuid},
                    location_id=loc_id,
                    register_id=reg_id,
                )
                poll_res = (poll_payload.get("data") or {}).get("result") or {}
                if isinstance(poll_res, dict) and isinstance(poll_res.get("data"), dict):
                    ready_data = poll_res["data"]
                    self._pending_income_ruuids.pop(pending_key, None)
            except Exception:
                self._pending_income_ruuids.pop(pending_key, None)

        if ready_data is None:
            payload = self._api_get(
                "/api/v1/reports/salesMovementCashRegister",
                params=base_params,
                location_id=loc_id,
                register_id=reg_id,
            )
            result = (payload.get("data") or {}).get("result") or {}

            # Lizto queues this report asynchronously; poll with ruuid until data.details arrives.
            if result.get("queued"):
                ruuid = ((result.get("reportQueued") or {}).get("report_uuid")) or ""
                if not ruuid:
                    raise LiztoError("Lizto encoló el reporte sin report_uuid.")
                self._pending_income_ruuids[pending_key] = (ruuid, time.time())
                started_at = time.time()
                deadline = started_at + max(5, poll_timeout_seconds)
                last_s3_error = None
                while time.time() < deadline:
                    time.sleep(2.0)
                    try:
                        poll_payload = self._api_get(
                            "/api/v1/reports/salesMovementCashRegister",
                            params={**base_params, "ruuid": ruuid},
                            location_id=loc_id,
                            register_id=reg_id,
                        )
                    except LiztoError as poll_err:
                        err_txt = str(poll_err)
                        if "File not found at path" in err_txt or "(S3)" in err_txt:
                            last_s3_error = err_txt
                            # S3 file may take a few seconds to appear; keep polling up to 25s
                            if (time.time() - started_at) < 25:
                                continue
                            self._pending_income_ruuids.pop(pending_key, None)
                            raise LiztoError(
                                "Lizto aún no ha terminado de guardar el reporte en S3. Intenta de nuevo en unos segundos."
                            ) from poll_err
                        self._pending_income_ruuids.pop(pending_key, None)
                        raise
                    poll_res = (poll_payload.get("data") or {}).get("result") or {}
                    if isinstance(poll_res, dict) and isinstance(poll_res.get("data"), dict):
                        ready_data = poll_res["data"]
                        self._pending_income_ruuids.pop(pending_key, None)
                        break
                if ready_data is None:
                    if last_s3_error:
                        self._pending_income_ruuids.pop(pending_key, None)
                    raise LiztoError(
                        "El reporte de caja en Lizto aún se está generando en segundo plano. Intenta de nuevo en unos segundos."
                    )
            else:
                ready_data = result.get("data") if isinstance(result.get("data"), dict) else result

        details = (ready_data or {}).get("details") or []
        loc_row = next(
            (d for d in details if isinstance(d, dict) and d.get("id") == loc_id),
            details[0] if details and isinstance(details[0], dict) else {},
        )

        accounts: list[dict[str, Any]] = []
        for pm in loc_row.get("pay_methods") or []:
            if not isinstance(pm, dict):
                continue
            total_pm = float(pm.get("total_pay_method") or 0)
            net_pm = float(pm.get("result_total") or 0)
            if only_positive and total_pm <= 0 and net_pm <= 0:
                continue
            accounts.append(
                {
                    "id": pm.get("id"),
                    "name": (pm.get("name") or "").strip(),
                    "slug": (pm.get("slug") or "").strip(),
                    "total": round(total_pm, 2),
                    "net": round(net_pm, 2),
                }
            )

        accounts.sort(key=lambda a: a["total"], reverse=True)
        total_income = float(loc_row.get("total_incomes_location") or sum(a["total"] for a in accounts))
        total_expenses = float(loc_row.get("total_expense_location") or 0)
        net_total = float(loc_row.get("total_result_total_location") or (total_income - total_expenses))

        return {
            "from": d_from,
            "to": d_to,
            "location_id": loc_row.get("id") or loc_id,
            "location_name": (loc_row.get("name") or f"Sede {loc_id}").strip(),
            "register_id": reg_id,
            "total_income": round(total_income, 2),
            "total_expenses": round(total_expenses, 2),
            "net_total": round(net_total, 2),
            "accounts_count": len(accounts),
            "accounts": accounts,
        }

    def _fetch_transaction_customer_map(
        self,
        location_id: int,
        date_from: str,
        date_to: str,
    ) -> dict[int, str]:
        """Map Lizto transaction_id -> customer full_name from transactions/history endpoints."""
        tx_map: dict[int, str] = {}
        endpoints = (
            ("/api/v1/transactions/receipts", "only_date", {"gte": date_from, "lte": date_to}),
            ("/api/v1/transactions/voucher_receipts", "only_date", {"gte": date_from, "lte": date_to}),
            ("/api/v1/transactions/invoices", "only_date", {"gte": date_from, "lte": date_to}),
            ("/api/v1/invoices", "date", {"gte": date_from, "s": "date", "lte": date_to}),
        )

        for ep, date_key, date_filter in endpoints:
            page = 1
            per_page = 200
            while True:
                query_obj = {
                    "_with": ["customer"],
                    "location_id": {"eq": int(location_id)},
                    date_key: date_filter,
                    "_forPage": {"page": page, "per": per_page},
                }
                try:
                    payload = self._api_get(
                        ep,
                        params={"query": json.dumps(query_obj)},
                        location_id=location_id,
                    )
                except Exception:
                    break

                result = (payload.get("data") or {}).get("result") or {}
                items = result.get("items") or []
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    tid = item.get("transaction_id")
                    cust = item.get("customer") or {}
                    full_name = (
                        cust.get("full_name")
                        or " ".join(
                            p for p in (cust.get("first_name"), cust.get("middle_name"), cust.get("last_name")) if p
                        ).strip()
                        or cust.get("commercial_name")
                        or ""
                    ).strip()
                    if tid and full_name and int(tid) not in tx_map:
                        tx_map[int(tid)] = full_name

                total_count = int(result.get("count") or len(items))
                if len(items) < per_page or page * per_page >= total_count or page >= 10:
                    break
                page += 1

        return tx_map

    def get_cash_register_movements(
        self,
        date_from: str,
        date_to: str | None = None,
        location_id: int | None = None,
        pay_method_slug: str = "transferencia-bancolombia",
        report_type: str = "incomes",
    ) -> dict[str, Any]:
        """Fetch individual income movements for a location from detailsSalesMovementCashRegister."""
        loc_id = location_id if location_id is not None else self.default_location_id
        d_from = date_from
        d_to = date_to or date_from

        payload = self._api_get(
            "/api/v1/reports/detailsSalesMovementCashRegister",
            params={
                "report_type": report_type,
                "location_id": int(loc_id),
                "from": d_from,
                "to": d_to,
            },
            location_id=loc_id,
        )
        details = ((payload.get("data") or {}).get("result") or {}).get("details") or []
        detail_key = f"detail_{pay_method_slug}"
        tx_customer_map = self._fetch_transaction_customer_map(int(loc_id), d_from, d_to)

        movements: list[dict[str, Any]] = []
        total_amount = 0.0
        for row in details:
            if not isinstance(row, dict):
                continue
            if row.get("canceled_username"):
                continue

            amt = float(row.get(detail_key) or 0)
            if amt <= 0:
                continue

            tx_id: int | None = None
            doc_label = ""
            if isinstance(row.get("electronic_invoice"), dict):
                ei = row["electronic_invoice"]
                fc = ei.get("full_consecutive") or ei.get("consecutive") or ""
                doc_label = f"Factura Electronica {fc}".strip()
                if ei.get("transaction_id"):
                    tx_id = int(ei["transaction_id"])
            elif isinstance(row.get("invoice"), dict):
                inv = row["invoice"]
                fc = inv.get("full_consecutive") or inv.get("consecutive") or ""
                doc_label = f"Factura {fc}".strip()
                if inv.get("transaction_id"):
                    tx_id = int(inv["transaction_id"])
            elif isinstance(row.get("receipt"), dict):
                rec = row["receipt"]
                fc = rec.get("full_consecutive") or rec.get("consecutive") or ""
                doc_label = f"Recibo {fc}".strip()
                if rec.get("transaction_id"):
                    tx_id = int(rec["transaction_id"])
            elif isinstance(row.get("voucher_receipt"), dict):
                vr = row["voucher_receipt"]
                fc = vr.get("full_consecutive") or vr.get("consecutive") or ""
                doc_label = f"Bono {fc}".strip()
                if vr.get("transaction_id"):
                    tx_id = int(vr["transaction_id"])
            else:
                fc = row.get("full_consecutive") or row.get("consecutive") or row.get("id") or ""
                doc_label = f"Movimiento {fc}".strip()

            if tx_id is None and row.get("is_transaction") and row.get("id"):
                tx_id = int(row["id"])

            verif_codes = []
            for p in row.get("payments") or []:
                if isinstance(p, dict) and p.get("payment_verification_code"):
                    code = str(p["payment_verification_code"]).strip()
                    if code and code not in verif_codes:
                        verif_codes.append(code)

            customer_name = ""
            for src in (
                row,
                row.get("electronic_invoice"),
                row.get("invoice"),
                row.get("receipt"),
                row.get("voucher_receipt"),
            ):
                if not isinstance(src, dict):
                    continue
                cust = src.get("customer")
                if isinstance(cust, dict):
                    full = f"{cust.get('name') or ''} {cust.get('last_name') or ''}".strip()
                    if full:
                        customer_name = full
                        break
                for key in ("customer_name", "client_name", "customer_full_name"):
                    if src.get(key):
                        customer_name = str(src[key]).strip()
                        break
                if customer_name:
                    break

            total_amount += amt
            movements.append(
                {
                    "id": row.get("id"),
                    "transaction_id": tx_id,
                    "customer_name": (tx_customer_map.get(tx_id, "") if tx_id else "") or customer_name,
                    "date": row.get("date") or "",
                    "document": doc_label,
                    "amount": round(amt, 2),
                    "total_transaction": round(float(row.get("total") or amt), 2),
                    "verification_code": ", ".join(verif_codes),
                    "state": row.get("state") or "",
                }
            )

        movements.sort(key=lambda m: m["date"])
        return {
            "from": d_from,
            "to": d_to,
            "location_id": int(loc_id),
            "pay_method_slug": pay_method_slug,
            "count": len(movements),
            "total": round(total_amount, 2),
            "movements": movements,
        }

    def get_datasheet_templates(
        self,
        search: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """Fetch active datasheet (Ficha Técnica) templates from Lizto."""
        query_obj: dict[str, Any] = {
            "_c": {"byDatasheetTypeDT": []},
            "active": {"eq": True},
            "_limit": max(1, min(int(limit or 50), 100)),
        }
        if search and search.strip():
            query_obj["customer__datasheet_template.title"] = {"like": f"%{search.strip()}%"}

        payload = self._api_get(
            "/api/v1/customers/datasheetTemplate",
            params={"query": json.dumps(query_obj)},
        )
        items = ((payload.get("data") or {}).get("result") or {}).get("items") or []
        out: list[dict[str, Any]] = []
        for it in items:
            if not isinstance(it, dict):
                continue
            raw_url = str(it.get("short_url_datasheet_template") or "").strip()
            if raw_url and not raw_url.startswith("http"):
                short_url = f"https://{raw_url}"
            else:
                short_url = raw_url
            out.append(
                {
                    "id": it.get("id"),
                    "uuid": it.get("uuid"),
                    "title": (it.get("title") or "").strip(),
                    "subtitle": it.get("subtitle"),
                    "datasheet_type": it.get("datasheet_type") or "DT",
                    "consent_send_by": it.get("consent_send_by") or "WHATSAPP",
                    "short_url": short_url,
                    "active": bool(it.get("active", True)),
                }
            )
        out.sort(key=lambda x: x["title"].lower())
        return out

    def get_customer_datasheets(
        self,
        customer_id: int,
        page: int = 1,
    ) -> list[dict[str, Any]]:
        """Fetch customer's datasheet history from Lizto."""
        payload = self._api_get(
            f"/api/v1/customers/{int(customer_id)}/datasheets/history",
            params={"page": max(1, int(page or 1))},
        )
        items = ((payload.get("data") or {}).get("result") or {}).get("items") or []
        out: list[dict[str, Any]] = []
        for it in items:
            if not isinstance(it, dict):
                continue
            tpl = it.get("template") or {}
            loc = it.get("location") or {}
            out.append(
                {
                    "id": it.get("id"),
                    "consecutive": it.get("consecutive"),
                    "customer_id": it.get("customer_id"),
                    "template_id": it.get("template_id") or tpl.get("id"),
                    "template_title": (tpl.get("title") or "").strip(),
                    "state": it.get("state") or "",
                    "date": it.get("date") or "",
                    "location_id": it.get("location_id") or loc.get("id"),
                    "location_name": (loc.get("name") or "").strip(),
                }
            )
        return out

    def send_datasheet_link(
        self,
        template_id: int,
        customer_id: int,
        destination: str = "",
        location_id: int | None = None,
        send_by: str = "WHATSAPP",
        indicator: str = "57",
        iso2: str = "co",
    ) -> dict[str, Any]:
        """Generate a personalized datasheet short link for a specific customer and location."""
        loc_id = location_id if location_id is not None else self.default_location_id
        digits = re.sub(r"\D+", "", str(destination or ""))
        if len(digits) > 10 and digits.startswith(str(indicator)):
            digits = digits[len(str(indicator)):]
        body = {
            "template_id": int(template_id),
            "location_id": int(loc_id),
            "customer_id": int(customer_id),
            "send_by": str(send_by or "WHATSAPP"),
            "destination": digits,
            "contact_cellphone_indicator": str(indicator or "57"),
            "contact_cellphone_ind_iso2": str(iso2 or "co"),
        }
        payload = self._api_post(
            f"/api/v1/customers/datasheet/templates/{int(template_id)}/send",
            json_body=body,
            location_id=loc_id,
        )
        res = ((payload.get("data") or {}).get("result") or {})
        raw_url = str(res.get("short_url") or "").strip()
        if not raw_url:
            raise LiztoError("Lizto no devolvió el enlace corto de la ficha técnica.")
        short_url = raw_url if raw_url.startswith("http") else f"https://{raw_url}"
        return {
            "short_url": short_url,
            "template_id": int(template_id),
            "customer_id": int(customer_id),
            "location_id": int(loc_id),
        }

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

                try:
                    payload = self._api_get(
                        "/api/v1/reports/salesByStaffToCustomer",
                        params=params,
                        location_id=loc_id,
                        register_id=reg_id,
                    )
                except LiztoError as api_exc:
                    msg_low = str(api_exc).lower()
                    if any(k in msg_low for k in ("ya se esta generando", "reportes generados", "en cola")):
                        raise LiztoReportTooLargeError(str(api_exc)) from api_exc
                    raise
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
                if staff_id is None:
                    raise
                raise LiztoError(
                    f"El día {date_from} tiene demasiados registros en Lizto para este especialista. "
                    "Exporta el reporte directamente desde Lizto."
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
        staff_ids: list[int] | None = None,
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
        aggregated_by_staff = False
        staff_queried_count = 0

        cursor = d_start
        while cursor <= d_end:
            chunk_end = min(cursor + timedelta(days=max_chunk_days - 1), d_end)
            try:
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
            except LiztoReportTooLargeError:
                if staff_id is not None:
                    raise
                # Lizto queued/rejected the unfiltered query for [cursor, d_end].
                # Fall back to querying each specialist individually and merging.
                resolved_ids: list[int] = []
                if staff_ids:
                    resolved_ids = [int(sid) for sid in staff_ids if sid is not None]
                else:
                    staff_list = self.get_staff(location_id=loc_id, register_id=reg_id)
                    resolved_ids = [
                        int(s["id"]) for s in staff_list if s.get("id") is not None
                    ]
                if not resolved_ids:
                    raise LiztoError(
                        "Lizto requiere filtrar por especialista para este día, pero no se encontraron especialistas."
                    )

                aggregated_by_staff = True
                staff_queried_count = len(resolved_ids)
                self._ensure_session(location_id=loc_id, register_id=reg_id)

                def _fetch_for_staff(sid: int) -> tuple[list[dict[str, Any]], float, int, bool]:
                    s_details: list[dict[str, Any]] = []
                    s_qty = 0.0
                    s_pages = 0
                    s_trunc = False
                    s_cursor = cursor
                    while s_cursor <= d_end:
                        s_end = min(s_cursor + timedelta(days=13), d_end)
                        d_chunk, t_chunk, p_chunk, tr_chunk = self._fetch_sales_chunk(
                            date_from=s_cursor.isoformat(),
                            date_to=s_end.isoformat(),
                            staff_id=sid,
                            loc_id=loc_id,
                            reg_id=reg_id,
                            per_page=per_page,
                            max_pages=max_pages,
                        )
                        s_details.extend(d_chunk)
                        s_qty += float(t_chunk.get("quantity_sale") or 0)
                        s_pages += p_chunk
                        s_trunc = s_trunc or tr_chunk
                        s_cursor = s_end + timedelta(days=1)
                        if s_cursor <= d_end:
                            time.sleep(0.15)
                    time.sleep(0.12)
                    return s_details, s_qty, s_pages, s_trunc

                with ThreadPoolExecutor(max_workers=1) as pool_ex:
                    for s_details, s_qty, s_pages, s_trunc in pool_ex.map(_fetch_for_staff, resolved_ids):
                        all_details.extend(s_details)
                        totals["quantity_sale"] += s_qty
                        pages_fetched += s_pages
                        truncated = truncated or s_trunc
                break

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
            "aggregated_by_staff": aggregated_by_staff,
            "staff_queried_count": staff_queried_count,
        }

    def get_sales_by_customer(
        self,
        date_from: str,
        date_to: str,
        location_id: int | None = None,
        register_id: int | None = None,
        min_total: float = 0,
        max_total: float | None = None,
        service_query: str = "",
        enrich_phones: bool = True,
        poll_timeout_seconds: int = 60,
    ) -> dict[str, Any]:
        """Fetch customer sales from Lizto /reports/salesByCustomer (queued JSON + ruuid polling)."""
        loc_id = location_id if location_id is not None else self.default_location_id
        reg_id = register_id if register_id is not None else self.default_register_id

        base_params: dict[str, Any] = {
            "from": date_from,
            "to": date_to,
            "location_id": loc_id,
            "register_id": reg_id,
        }
        payload = self._api_get(
            "/api/v1/reports/salesByCustomer",
            params=base_params,
            location_id=loc_id,
            register_id=reg_id,
        )
        result = (payload.get("data") or {}).get("result") or {}

        if result.get("queued"):
            ruuid = ((result.get("reportQueued") or {}).get("report_uuid")) or ""
            if not ruuid:
                raise LiztoError("Lizto encoló el reporte de ventas por cliente sin report_uuid.")
            deadline = time.time() + max(5, poll_timeout_seconds)
            ready_data = None
            while time.time() < deadline:
                time.sleep(2.0)
                try:
                    poll_payload = self._api_get(
                        "/api/v1/reports/salesByCustomer",
                        params={**base_params, "ruuid": ruuid},
                        location_id=loc_id,
                        register_id=reg_id,
                    )
                except (LiztoError, requests.HTTPError) as poll_exc:
                    msg_low = str(poll_exc).lower()
                    if any(k in msg_low for k in ("file not found", "no encontrado", "pendiente", "generando", "404")):
                        continue
                    raise
                poll_res = (poll_payload.get("data") or {}).get("result") or {}
                if isinstance(poll_res, dict) and isinstance(poll_res.get("data"), dict):
                    ready_data = poll_res["data"]
                    break
            if ready_data is None:
                raise LiztoError("El reporte de ventas por cliente en Lizto tardó demasiado en generarse.")
        else:
            ready_data = result.get("data") if isinstance(result.get("data"), dict) else result

        raw_details = (ready_data or {}).get("details") or []

        def _norm_q(s: str) -> str:
            txt = unicodedata.normalize("NFD", str(s or ""))
            return "".join(ch for ch in txt if unicodedata.category(ch) != "Mn").lower().strip()

        svc_q_norm = _norm_q(service_query)

        buckets: dict[int, dict[str, Any]] = {}
        for row in raw_details:
            if not isinstance(row, dict):
                continue
            tx = row.get("transaction") or {}
            item = row.get("item") or {}
            staff = row.get("staff") or {}
            row_details = row.get("details") or {}

            docs = (
                (row_details.get("receipts") or [])
                + (row_details.get("invoices") or [])
                + (row_details.get("invoiceInvoices") or [])
            )
            doc = docs[0] if docs and isinstance(docs[0], dict) else {}
            cust = doc.get("customer") if isinstance(doc.get("customer"), dict) else {}

            cid = cust.get("id") or tx.get("customer_id")
            if cid is None:
                continue
            cid_int = int(cid)

            cname = (
                cust.get("full_name")
                or f"{cust.get('first_name') or ''} {cust.get('last_name') or ''}".strip()
                or f"Cliente #{cid_int}"
            )
            cident = str(cust.get("identification") or "").strip()

            item_name = (item.get("name") or "").strip() or "Ítem"
            if svc_q_norm and svc_q_norm not in _norm_q(item_name):
                continue

            item_type = (
                "Servicio"
                if item.get("is_service")
                else ("Producto" if item.get("is_product") else "Otro")
            )
            staff_name = (
                staff.get("full_name")
                or f"{staff.get('first_name') or ''} {staff.get('last_name') or ''}".strip()
            )
            tx_date = str(doc.get("date") or tx.get("date") or "")
            doc_num = str(doc.get("full_consecutive") or tx.get("f_cons") or tx.get("consecutive") or "")
            amount = float(row.get("total_sales") or row.get("net_sales") or row.get("gross_sales") or 0)
            qty = float(row.get("quantity") or 1)

            b = buckets.get(cid_int)
            if b is None:
                b = {
                    "customer_id": cid_int,
                    "customer_name": cname,
                    "customer_identification": cident,
                    "total_spent": 0.0,
                    "items_count": 0.0,
                    "transaction_ids": set(),
                    "first_visit": tx_date,
                    "last_visit": tx_date,
                    "specialists": set(),
                    "service_counter": Counter(),
                    "items": [],
                }
                buckets[cid_int] = b

            b["total_spent"] += amount
            b["items_count"] += qty
            if tx.get("id") is not None:
                b["transaction_ids"].add(tx["id"])
            if tx_date:
                if not b["first_visit"] or tx_date < b["first_visit"]:
                    b["first_visit"] = tx_date
                if not b["last_visit"] or tx_date > b["last_visit"]:
                    b["last_visit"] = tx_date
            if staff_name:
                b["specialists"].add(staff_name)
            b["service_counter"][item_name] += qty
            b["items"].append(
                {
                    "date": tx_date,
                    "document": doc_num,
                    "item_name": item_name,
                    "item_type": item_type,
                    "staff_name": staff_name,
                    "quantity": int(qty) if qty.is_integer() else round(qty, 2),
                    "amount": round(amount, 2),
                }
            )

        filtered: list[dict[str, Any]] = []
        for b in buckets.values():
            total_val = round(b["total_spent"], 2)
            if total_val < float(min_total or 0):
                continue
            if max_total is not None and total_val > float(max_total):
                continue
            filtered.append(b)

        filtered.sort(key=lambda x: x["total_spent"], reverse=True)

        if not hasattr(self, "_customer_contact_cache"):
            self._customer_contact_cache: dict[int, dict[str, str]] = {}

        if enrich_phones and filtered:
            to_lookup = [
                b for b in filtered[:150]
                if b["customer_id"] not in self._customer_contact_cache and b["customer_id"] != 1
            ]

            def _lookup_phone(bucket: dict[str, Any]) -> tuple[int, dict[str, str]]:
                q = bucket["customer_identification"] or bucket["customer_name"]
                if not q:
                    return bucket["customer_id"], {}
                try:
                    matches = self.search_customers(q, limit=5, location_id=loc_id, register_id=reg_id)
                    picked = next(
                        (m for m in matches if m.get("id") == bucket["customer_id"]),
                        matches[0] if matches else None,
                    )
                    if picked and picked.get("cellphone"):
                        ind = str(picked.get("indicator") or "57").strip() or "57"
                        raw_cp = str(picked.get("cellphone") or "").strip()
                        return bucket["customer_id"], {
                            "cellphone": f"+{ind} {raw_cp}" if raw_cp else "",
                            "cellphone_raw": raw_cp,
                            "whatsapp_url": _format_whatsapp_url(ind, raw_cp) or "",
                            "email": str(picked.get("email") or ""),
                        }
                except Exception:
                    pass
                return bucket["customer_id"], {}

            if to_lookup:
                with ThreadPoolExecutor(max_workers=8) as pool_ex:
                    for cid_res, info in pool_ex.map(_lookup_phone, to_lookup):
                        if info:
                            self._customer_contact_cache[cid_res] = info

        customers_out: list[dict[str, Any]] = []
        total_sales_sum = 0.0
        for b in filtered:
            cid_int = b["customer_id"]
            contact = self._customer_contact_cache.get(cid_int, {})
            services = [
                {"name": name, "count": int(cnt) if cnt == int(cnt) else round(cnt, 2)}
                for name, cnt in b["service_counter"].most_common()
            ]
            items_sorted = sorted(b["items"], key=lambda it: it["date"] or "", reverse=True)
            total_val = round(b["total_spent"], 2)
            total_sales_sum += total_val

            customers_out.append(
                {
                    "customer_id": cid_int,
                    "customer_name": b["customer_name"],
                    "customer_identification": b["customer_identification"],
                    "cellphone": contact.get("cellphone", ""),
                    "cellphone_raw": contact.get("cellphone_raw", ""),
                    "whatsapp_url": contact.get("whatsapp_url", ""),
                    "email": contact.get("email", ""),
                    "first_visit": b["first_visit"],
                    "last_visit": b["last_visit"],
                    "transaction_count": len(b["transaction_ids"]),
                    "items_count": int(b["items_count"])
                    if b["items_count"] == int(b["items_count"])
                    else round(b["items_count"], 2),
                    "services": services,
                    "services_summary": ", ".join(
                        f"{s['name']} ({s['count']})" if s["count"] > 1 else s["name"]
                        for s in services
                    ),
                    "specialists": sorted(b["specialists"]),
                    "total_spent": total_val,
                    "items": items_sorted,
                }
            )

        return {
            "date_from": date_from,
            "date_to": date_to,
            "location_id": loc_id,
            "total_customers": len(customers_out),
            "total_sales": round(total_sales_sum, 2),
            "raw_items_count": len(raw_details),
            "customers": customers_out,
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


def _normalize_inventory_qty(val: Any) -> int | float:
    num = float(val or 0)
    return int(num) if num.is_integer() else round(num, 2)

