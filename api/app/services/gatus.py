"""Reads uptime from the Gatus sidecar's API: current state, uptime %, response time, per-day
downtime for the last 7, 30 or 90 days and the outages themselves (from Gatus's up/down events).

Gatus is our own internal service, so this is not a scan-target request.
Uses: httpx, core.config. Used by: app.routes.uptime, app.services (trends, timeline,
project_stats), worker.jobs.slow.
"""

from datetime import UTC, date, datetime, timedelta
from typing import Any

import httpx

from core.config import get_settings


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def downtime_by_day(events: list[dict[str, Any]], days: int, now: datetime) -> list[dict[str, Any]]:
    """Turn Gatus HEALTHY/UNHEALTHY events into minutes down per day."""
    start = (now - timedelta(days=days - 1)).date()
    minutes: dict[date, float] = {start + timedelta(days=i): 0.0 for i in range(days)}
    down_since: datetime | None = None
    for ev in sorted(events, key=lambda e: e.get("timestamp", "")):
        kind = ev.get("type")
        ts = _parse(ev["timestamp"])
        if kind == "UNHEALTHY" and down_since is None:
            down_since = ts
        elif kind == "HEALTHY" and down_since is not None:
            _add(minutes, down_since, ts)
            down_since = None
    if down_since is not None:
        _add(minutes, down_since, now)
    return [{"date": d.isoformat(), "down_minutes": round(m)} for d, m in sorted(minutes.items())]


def _add(minutes: dict[date, float], a: datetime, b: datetime) -> None:
    cur = a
    while cur < b:
        day_end = datetime.combine(cur.date() + timedelta(days=1), datetime.min.time(), UTC)
        seg_end = min(b, day_end)
        if cur.date() in minutes:
            minutes[cur.date()] += (seg_end - cur).total_seconds() / 60
        cur = seg_end


MAX_UPTIME_DAYS = 90


def _client(base: str) -> httpx.Client:
    """A client for Gatus. Gatus sits on the internal network over plain http, where loading the
    CA bundle (a quarter of a second of CPU on a small box, once per app on Home) buys nothing,
    so certificates are only loaded for an https address."""
    return httpx.Client(timeout=5, trust_env=False, verify=base.startswith("https://"))


def uptime_days(key: str, days: int, client: httpx.Client | None = None) -> dict[str, Any]:
    """Daily uptime percent for the last `days` days (at most 90, what Gatus keeps events for),
    from its up/down events. A day before Gatus first saw the endpoint has no percent (None).
    {"available": False} when Gatus can't be reached."""
    days = min(days, MAX_UPTIME_DAYS)
    events = _events(key, client)
    if isinstance(events, str):
        return {"available": False, "error": events}
    if events is None:
        return {"available": True, "known": False, "days": [], "percent": None}
    return {"available": True, "known": True, **daily_uptime(events, days, datetime.now(UTC))}


def _events(key: str, client: httpx.Client | None) -> list[dict[str, Any]] | str | None:
    """An endpoint's up/down events. None: Gatus doesn't know the endpoint. A string: why Gatus
    couldn't be read."""
    base = get_settings().gatus_url.rstrip("/")
    own = client is None
    c = client or _client(base)
    try:
        r = c.get(f"{base}/api/v1/endpoints/{key}/statuses", params={"pageSize": 1})
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return list(r.json().get("events") or [])
    except (httpx.HTTPError, ValueError) as exc:
        return f"Gatus not reachable: {type(exc).__name__}"
    finally:
        if own:
            c.close()


def recent_results(
    key: str, count: int, client: httpx.Client | None = None
) -> list[dict[str, Any]] | None:
    """The endpoint's last `count` checks, oldest first: {"success", "response_time_ms"}. None
    when Gatus can't be reached or doesn't watch the endpoint: nothing to judge."""
    base = get_settings().gatus_url.rstrip("/")
    own = client is None
    c = client or _client(base)
    try:
        r = c.get(f"{base}/api/v1/endpoints/{key}/statuses", params={"pageSize": count})
        r.raise_for_status()
        results = list(r.json().get("results") or [])[-count:]
    except (httpx.HTTPError, ValueError):
        return None
    finally:
        if own:
            c.close()
    return [
        {"success": bool(x.get("success")), "response_time_ms": round(x.get("duration", 0) / 1e6)}
        for x in results
    ]


def down_spans(
    events: list[dict[str, Any]], since: datetime, now: datetime
) -> list[dict[str, Any]]:
    """Each stretch of downtime that touches [since, now], from Gatus's UNHEALTHY and HEALTHY
    events: {"start", "end", "ongoing"}. One that is still going ends at now."""
    out: list[dict[str, Any]] = []
    down_since: datetime | None = None
    for ev in sorted(events, key=lambda e: e.get("timestamp", "")):
        kind = ev.get("type")
        ts = _parse(ev["timestamp"])
        if kind == "UNHEALTHY" and down_since is None:
            down_since = ts
        elif kind == "HEALTHY" and down_since is not None:
            if ts > since:
                out.append({"start": max(down_since, since), "end": ts, "ongoing": False})
            down_since = None
    if down_since is not None:
        out.append({"start": max(down_since, since), "end": now, "ongoing": True})
    return out


def outages(key: str, days: int, client: httpx.Client | None = None) -> dict[str, Any]:
    """The outages of the last `days` days (at most 90). available False: Gatus can't be reached;
    known False: Gatus doesn't watch this endpoint. Neither is "no downtime"."""
    now = datetime.now(UTC)
    events = _events(key, client)
    if isinstance(events, str):
        return {"available": False, "known": False, "outages": []}
    if events is None:
        return {"available": True, "known": False, "outages": []}
    since = now - timedelta(days=min(days, MAX_UPTIME_DAYS))
    return {"available": True, "known": True, "outages": down_spans(events, since, now)}


def daily_uptime(events: list[dict[str, Any]], days: int, now: datetime) -> dict[str, Any]:
    """{"days": [{"date", "percent" | None}], "percent"}: each day's share of time up, and the
    whole period's, counting only the time Gatus has watched (from its first event)."""
    first = min((_parse(e["timestamp"]) for e in events if e.get("timestamp")), default=None)
    down = {d["date"]: d["down_minutes"] for d in downtime_by_day(events, days, now)}
    out: list[dict[str, Any]] = []
    watched = lost = 0.0
    for date_str in sorted(down):
        day_start = datetime.combine(date.fromisoformat(date_str), datetime.min.time(), UTC)
        lo = max(day_start, first) if first else None
        hi = min(day_start + timedelta(days=1), now)
        minutes = (hi - lo).total_seconds() / 60 if lo else 0
        if minutes <= 0:
            out.append({"date": date_str, "percent": None})
            continue
        lost_here = min(down[date_str], minutes)
        watched += minutes
        lost += lost_here
        out.append({"date": date_str, "percent": round(100 * (1 - lost_here / minutes), 2)})
    return {"days": out, "percent": round(100 * (1 - lost / watched), 2) if watched else None}


# The longest stretch Gatus keeps its hourly uptime and response times for (its raw endpoints
# answer 1h, 24h, 7d and 30d); longer ranges are worked out from its up/down events instead.
GATUS_PERIOD_DAYS = (7, 30)


def endpoint_uptime(
    key: str,
    client: httpx.Client | None = None,
    periods: tuple[str, ...] = ("24h", "7d", "30d"),
    days: int | None = None,
) -> dict[str, Any]:
    """The endpoint's status and its uptime over `periods` (one request each). Home asks only for
    the 30 days it shows, so a page of many apps doesn't make three requests per app for nothing.
    With `days` (7, 30 or 90), `days` covers that many days and `period` holds that range's uptime
    and average response time (see _period)."""
    base = get_settings().gatus_url.rstrip("/")
    own = client is None
    c = client or _client(base)
    response_days = min((d for d in GATUS_PERIOD_DAYS if d >= (days or 0)), default=30)
    try:
        st = c.get(f"{base}/api/v1/endpoints/{key}/statuses", params={"pageSize": 50})
        if st.status_code == 404:
            return {"available": True, "known": False}
        st.raise_for_status()
        status = st.json()
        uptimes: dict[str, float | None] = {}
        for period in periods:
            r = c.get(f"{base}/api/v1/endpoints/{key}/uptimes/{period}")
            uptimes[period] = float(r.text) if r.status_code == 200 else None
        average: float | None = None
        if days is not None:
            r = c.get(f"{base}/api/v1/endpoints/{key}/response-times/{response_days}d")
            average = float(r.text) if r.status_code == 200 else None
    except (httpx.HTTPError, ValueError) as exc:
        return {"available": False, "error": f"Gatus not reachable: {type(exc).__name__}"}
    finally:
        if own:
            c.close()
    results = status.get("results") or []
    last = results[-1] if results else None
    now = datetime.now(UTC)
    events = status.get("events") or []
    out: dict[str, Any] = {
        "available": True,
        "known": True,
        "healthy": bool(last and last.get("success")),
        "last_check": last.get("timestamp") if last else None,
        "response_time_ms": round(last["duration"] / 1e6) if last and "duration" in last else None,
        "errors": (last or {}).get("errors") or [],
        "uptime": uptimes,
        "days": downtime_by_day(events, min(days or 30, MAX_UPTIME_DAYS), now),
        "recent": [
            {
                "timestamp": r.get("timestamp"),
                "success": r.get("success"),
                "response_time_ms": round(r.get("duration", 0) / 1e6),
            }
            for r in results[-50:]
        ],
    }
    if days is not None:
        out["period"] = _period(days, uptimes, events, now, average, response_days)
    return out


def _period(
    days: int,
    uptimes: dict[str, float | None],
    events: list[dict[str, Any]],
    now: datetime,
    average: float | None,
    response_days: int,
) -> dict[str, Any]:
    """One range's figures: uptime (0 to 1) from Gatus's own number where it keeps one, else from
    its up/down events over the watched time; the average response time over `response_days`
    (Gatus keeps response times for 30 days at most, so a 90-day range shows the last 30)."""
    if days in GATUS_PERIOD_DAYS and uptimes.get(f"{days}d") is not None:
        uptime = uptimes[f"{days}d"]
    else:
        percent = (
            daily_uptime(events, min(days, MAX_UPTIME_DAYS), now)["percent"] if events else None
        )
        uptime = None if percent is None else round(percent / 100, 6)
    return {
        "days": days,
        "uptime": uptime,
        "response_time_ms": None if average is None else round(average),
        "response_days": response_days,
    }


def uptime_30d(keys: list[str]) -> dict[str, float]:
    """The 30-day uptime (0 to 1) of each endpoint Gatus knows, one request each over one
    connection. An endpoint Gatus doesn't watch is left out; nothing comes back when Gatus can't
    be reached."""
    if not keys:
        return {}
    base = get_settings().gatus_url.rstrip("/")
    found: dict[str, float] = {}
    with _client(base) as c:
        try:
            for key in keys:
                r = c.get(f"{base}/api/v1/endpoints/{key}/uptimes/30d")
                if r.status_code == 200:
                    found[key] = float(r.text)
        except (httpx.HTTPError, ValueError):
            return {}
    return found
