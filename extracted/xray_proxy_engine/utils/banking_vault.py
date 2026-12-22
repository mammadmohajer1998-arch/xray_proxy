"""Banking Continuity Vault & Impossible-Travel Guard (v87).

Persists named sensitive accounts (e.g. PayPal-Main, Wise-EU, Stripe-Admin) with
their locked geography (country, city, lat/lon), ASN/ISP, fingerprint_seed, and
last login timestamp. Uses the spherical Haversine formula to detect & hard-block
"Impossible Travel" (> 800 km/h implied velocity) or Residential->Datacenter drift
across sessions before connecting or launching the banking browser.
"""
from __future__ import annotations

import math
import re
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from utils import json_compat as orjson
from utils.banking_shield import COUNTRY_IDENTITY_MAP, compute_deterministic_fingerprint_seed
from utils.country_meta import country_code_to_flag, get_country_full_name, normalize_country_code
from utils.io_helpers import atomic_write_bytes, utc_now_iso

_EARTH_RADIUS_KM = 6371.0
_DC_HINTS: tuple[str, ...] = (
    "hetzner", "ovh", "digitalocean", "amazon", "aws", "google cloud", "azure",
    "linode", "vultr", "contabo", "m247", "datacamp", "hosting", "datacenter", "vps",
)


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """محاسبه دقیق فاصله کروی دو نقطه جغرافیایی بر حسب کیلومتر (فرمول هاورساین)."""
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2.0) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2.0) ** 2
    return round(2.0 * _EARTH_RADIUS_KM * math.asin(min(1.0, math.sqrt(a))), 1)


def _coords_for_country(cc: str) -> tuple[str, float, float]:
    c = normalize_country_code(cc) or "DE"
    row = COUNTRY_IDENTITY_MAP.get(c)
    if row is not None:
        return row[4], float(row[5]), float(row[6])
    return "Unknown", 51.5074, -0.1278


@dataclass(slots=True)
class BankingVaultAccount:
    account_name: str
    locked_country: str
    locked_city: str = ""
    locked_lat: float = 0.0
    locked_lon: float = 0.0
    locked_asn: str = ""
    locked_isp: str = ""
    locked_ip: str = ""
    fingerprint_seed: int = 0
    max_velocity_kmh: float = 800.0
    last_login_ts: float = 0.0
    last_login_iso: str = ""
    notes: str = ""

    def normalized(self) -> BankingVaultAccount:
        nm = re.sub(r"[^A-Za-z0-9_.\-\u0600-\u06FF ]+", "", (self.account_name or "").strip())[:48] or "DefaultBank"
        cc = normalize_country_code(self.locked_country) or "DE"
        def_city, def_lat, def_lon = _coords_for_country(cc)
        lat = float(self.locked_lat) if (self.locked_lat or self.locked_lon) else def_lat
        lon = float(self.locked_lon) if (self.locked_lat or self.locked_lon) else def_lon
        seed = int(self.fingerprint_seed) if self.fingerprint_seed else compute_deterministic_fingerprint_seed(nm, cc)
        return BankingVaultAccount(
            account_name=nm,
            locked_country=cc,
            locked_city=(self.locked_city or "").strip() or def_city,
            locked_lat=lat,
            locked_lon=lon,
            locked_asn=(self.locked_asn or "").strip().upper(),
            locked_isp=(self.locked_isp or "").strip(),
            locked_ip=(self.locked_ip or "").strip(),
            fingerprint_seed=seed,
            max_velocity_kmh=max(100.0, min(1500.0, float(self.max_velocity_kmh or 800.0))),
            last_login_ts=float(self.last_login_ts or 0.0),
            last_login_iso=(self.last_login_iso or "").strip(),
            notes=(self.notes or "").strip()[:240],
        )

    def to_dict(self) -> dict[str, Any]:
        n = self.normalized()
        d = asdict(n)
        d["country_name"] = get_country_full_name(n.locked_country)
        d["country_flag"] = country_code_to_flag(n.locked_country)
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> BankingVaultAccount:
        return cls(
            account_name=str(d.get("account_name") or ""),
            locked_country=str(d.get("locked_country") or "DE"),
            locked_city=str(d.get("locked_city") or ""),
            locked_lat=float(d.get("locked_lat") or 0.0),
            locked_lon=float(d.get("locked_lon") or 0.0),
            locked_asn=str(d.get("locked_asn") or ""),
            locked_isp=str(d.get("locked_isp") or ""),
            locked_ip=str(d.get("locked_ip") or ""),
            fingerprint_seed=int(d.get("fingerprint_seed") or 0),
            max_velocity_kmh=float(d.get("max_velocity_kmh") or 800.0),
            last_login_ts=float(d.get("last_login_ts") or 0.0),
            last_login_iso=str(d.get("last_login_iso") or ""),
            notes=str(d.get("notes") or ""),
        ).normalized()


@dataclass(slots=True)
class TravelGuardVerdict:
    allowed: bool
    verdict: str  # SAFE | CAUTION | IMPOSSIBLE_TRAVEL | COUNTRY_MISMATCH | DATACENTER_DRIFT
    score: int
    distance_km: float
    elapsed_hours: float | None
    implied_velocity_kmh: float | None
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def evaluate_vault_node_compatibility(
    account: BankingVaultAccount,
    candidate: dict[str, Any],
    *,
    now_ts: float | None = None,
) -> TravelGuardVerdict:
    """
    بررسی سخت انطباق یک نود کاندیدا با سابقه خزانه بانکی (گارد سفر غیرممکن):
    - تطبیق کشور قفل‌شده (عدم تطابق = مسدودیت فوری)
    - محاسبه سرعت سفر مجازی بین آخرین نشست ثبت‌شده و مختصات نود جدید (> 800 km/h = سفر غیرممکن!)
    - بررسی افت کیفیت از آی‌پی خانگی به دیتاسنتر (Datacenter Drift)
    """
    acc = account.normalized()
    cand_cc = normalize_country_code(str(candidate.get("country_code") or ""))
    cand_ip = str(candidate.get("exit_ipv4") or "").strip()
    cand_isp = str(candidate.get("isp") or candidate.get("ip_isp") or "").strip()
    cand_asn = str(candidate.get("asn") or "").strip().upper()
    _, def_lat, def_lon = _coords_for_country(cand_cc or acc.locked_country)
    cand_lat = float(candidate["latitude"]) if candidate.get("latitude") is not None else def_lat
    cand_lon = float(candidate["longitude"]) if candidate.get("longitude") is not None else def_lon

    dist_km = haversine_km(acc.locked_lat, acc.locked_lon, cand_lat, cand_lon)
    now = time.time() if now_ts is None else float(now_ts)
    elapsed_h: float | None = None
    vel_kmh: float | None = None
    if acc.last_login_ts > 0 and now >= acc.last_login_ts:
        elapsed_h = round(max(1.0 / 60.0, (now - acc.last_login_ts) / 3600.0), 3)
        vel_kmh = round(dist_km / elapsed_h, 1)

    reasons: list[str] = []
    score = 100
    allowed = True
    verdict = "SAFE"

    # 1) قفل کشور
    if cand_cc and cand_cc != acc.locked_country:
        allowed = False
        verdict = "COUNTRY_MISMATCH"
        score -= 60
        reasons.append(f"تضاد کشور قفل‌شده: حساب روی {acc.locked_country} قفل است اما نود در {cand_cc} قرار دارد.")

    # 2) گارد سفر غیرممکن (Haversine Velocity > max_velocity_kmh)
    if vel_kmh is not None and dist_km >= 50.0 and vel_kmh > acc.max_velocity_kmh:
        allowed = False
        if verdict == "SAFE":
            verdict = "IMPOSSIBLE_TRAVEL"
        score -= 55
        reasons.append(
            f"هشدار سفر غیرممکن! فاصله {dist_km:.0f}km در {elapsed_h:.2f} ساعت ({vel_kmh:.0f} km/h > سقف {acc.max_velocity_kmh:.0f} km/h)."
        )
    elif dist_km >= 250.0:
        score -= 15
        reasons.append(f"فاصله جغرافیایی زیاد از شهر قفل‌شده ({dist_km:.0f}km).")

    # 3) گارد افت به دیتاسنتر (Datacenter Drift)
    isp_low = cand_isp.lower()
    is_dc = any(h in isp_low for h in _DC_HINTS) or (
        candidate.get("is_clean_residential") is False and (candidate.get("clean_score") is not None and int(candidate["clean_score"]) < 70)
    )
    if is_dc:
        allowed = False
        if verdict == "SAFE":
            verdict = "DATACENTER_DRIFT"
        score -= 40
        reasons.append(f"ریسک تغییر از خانگی به دیتاسنتر/امتیاز پایین ({cand_isp or 'non-residential'}).")

    # 4) پاداش تطابق دقیق IP یا ASN قبلی
    if acc.locked_ip and cand_ip == acc.locked_ip:
        reasons.append("تطابق ۱۰۰٪ با همان IP قبلی حساب ✅")
    elif acc.locked_asn and cand_asn and cand_asn == acc.locked_asn:
        reasons.append(f"تطابق کامل با ASN قفل‌شده ({acc.locked_asn}) ✅")
    elif acc.locked_asn and cand_asn and cand_asn != acc.locked_asn:
        score -= 10
        reasons.append(f"تغییر ASN از {acc.locked_asn} به {cand_asn}.")

    score = max(0, min(100, score))
    if allowed and score < 80:
        verdict = "CAUTION"
    return TravelGuardVerdict(
        allowed=allowed,
        verdict=verdict,
        score=score,
        distance_km=dist_km,
        elapsed_hours=elapsed_h,
        implied_velocity_kmh=vel_kmh,
        reasons=reasons,
    )


def recommend_vault_nodes(
    account: BankingVaultAccount,
    pool: list[dict[str, Any]],
    *,
    now_ts: float | None = None,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """پیشنهاد بهترین و سازگارترین نودهای موجود برای یک حساب بانکی بدون نقض گارد سفر غیرممکن."""
    scored: list[tuple[int, int, float, dict[str, Any]]] = []
    for nd in pool:
        v = evaluate_vault_node_compatibility(account, nd, now_ts=now_ts)
        ping = float(nd.get("ping_ms") or 9999.0)
        scored.append((0 if v.allowed else 1, -v.score, ping, {**nd, "travel_guard": v.to_dict()}))
    scored.sort(key=lambda t: (t[0], t[1], t[2]))
    return [t[3] for t in scored[: max(1, int(limit))]]


class BankingVaultStore:
    """مخزن ماندگار JSON برای حساب‌های خزانه بانکی (قابل استفاده بدون وابستگی اضافی در وب‌پنل و کلاینت)."""

    def __init__(self, vault_path: Path) -> None:
        self._path = vault_path

    def list_accounts(self) -> list[BankingVaultAccount]:
        if not self._path.is_file():
            return []
        try:
            raw = orjson.loads(self._path.read_bytes())
            if isinstance(raw, list):
                return [BankingVaultAccount.from_dict(x) for x in raw if isinstance(x, dict)]
        except Exception:
            pass
        return []

    def get_account(self, account_name: str) -> BankingVaultAccount | None:
        key = (account_name or "").strip().lower()
        for acc in self.list_accounts():
            if acc.account_name.lower() == key:
                return acc
        return None

    def upsert_account(self, data: dict[str, Any]) -> BankingVaultAccount:
        acc = BankingVaultAccount.from_dict(data)
        existing = self.list_accounts()
        updated = [a for a in existing if a.account_name.lower() != acc.account_name.lower()]
        updated.append(acc)
        self._save(updated)
        return acc

    def record_login(self, account_name: str, *, exit_ip: str = "", country_code: str = "", city: str = "", lat: float | None = None, lon: float | None = None, asn: str = "", isp: str = "") -> BankingVaultAccount | None:
        existing = self.list_accounts()
        target: BankingVaultAccount | None = None
        for idx, acc in enumerate(existing):
            if acc.account_name.lower() == (account_name or "").strip().lower():
                if exit_ip:
                    acc.locked_ip = exit_ip
                if country_code:
                    acc.locked_country = normalize_country_code(country_code) or acc.locked_country
                if city:
                    acc.locked_city = city
                if lat is not None and lon is not None:
                    acc.locked_lat = float(lat)
                    acc.locked_lon = float(lon)
                if asn:
                    acc.locked_asn = asn.upper()
                if isp:
                    acc.locked_isp = isp
                acc.last_login_ts = time.time()
                acc.last_login_iso = utc_now_iso()
                existing[idx] = acc.normalized()
                target = existing[idx]
                break
        if target is not None:
            self._save(existing)
        return target

    def delete_account(self, account_name: str) -> bool:
        key = (account_name or "").strip().lower()
        existing = self.list_accounts()
        kept = [a for a in existing if a.account_name.lower() != key]
        if len(kept) == len(existing):
            return False
        self._save(kept)
        return True

    def _save(self, accounts: list[BankingVaultAccount]) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = orjson.dumps([a.to_dict() for a in accounts], option=orjson.OPT_INDENT_2)
        atomic_write_bytes(self._path, payload, fsync=True)
