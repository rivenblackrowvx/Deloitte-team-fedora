"""Utilidades de tiempo. Los logs van en UTC; la empresa vive en Europe/Madrid (cambio de hora el 25/10/2026)."""
from __future__ import annotations

import datetime as dt
from functools import lru_cache
from zoneinfo import ZoneInfo

MADRID = ZoneInfo("Europe/Madrid")
UTC = dt.timezone.utc
DIAS = ["lunes", "martes", "miércoles", "jueves", "viernes", "sábado", "domingo"]


@lru_cache(maxsize=500_000)
def parse(ts: str) -> dt.datetime | None:
    """ISO UTC ('2026-10-05T07:56:30.000Z') -> datetime aware UTC."""
    if not ts:
        return None
    try:
        s = ts.strip().replace("Z", "+00:00")
        d = dt.datetime.fromisoformat(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=UTC)
        return d.astimezone(UTC)
    except ValueError:
        return None


def parse_local(s: str) -> dt.datetime | None:
    """'2026-10-08 08:00' en hora de Madrid -> datetime aware UTC."""
    if not s:
        return None
    try:
        d = dt.datetime.fromisoformat(s.strip())
    except ValueError:
        return None
    return d.replace(tzinfo=MADRID).astimezone(UTC)


def local(d: dt.datetime) -> dt.datetime:
    return d.astimezone(MADRID)


def iso(d: dt.datetime) -> str:
    return d.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{d.microsecond // 1000:03d}Z"


def human_local(d: dt.datetime | str | None) -> str:
    """'sábado 10/10 04:13' en hora local."""
    if isinstance(d, str):
        d = parse(d)
    if d is None:
        return "?"
    l = local(d)
    return f"{DIAS[l.weekday()]} {l:%d/%m %H:%M}"


def is_business_hours(d: dt.datetime) -> bool:
    """Horario del SOC: L-V 8:00-20:00 local."""
    l = local(d)
    return l.weekday() < 5 and 8 <= l.hour < 20


def is_night_or_weekend(d: dt.datetime) -> bool:
    l = local(d)
    return l.weekday() >= 5 or l.hour < 7 or l.hour >= 22


def window(center: dt.datetime, before_h: float = 24, after_h: float = 24):
    return center - dt.timedelta(hours=before_h), center + dt.timedelta(hours=after_h)
