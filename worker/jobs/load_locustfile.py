"""The Locust script of a load test, as a template filled in per run by
worker.jobs.load_test.locustfile (the paths, the stats file, when to stop).
Uses: nothing (the script runs in the Locust subprocess). Used by: worker.jobs.load_test.
"""

# Generated per run. The block detector is imported from a copy of core/host_block.py placed next
# to this file (stdlib only), since the Locust subprocess doesn't have the worker's packages.
LOCUSTFILE = """import json
import os
import time
from urllib.parse import urlsplit

import gevent
from locust import HttpUser, between, events, task

from host_block import detect_block

PATHS = __PATHS__
OUT = __OUT__
STOP_AFTER = __STOP__
# The app's custom request header, from the environment (never written into this file): sent with
# each request to the app's own origin and taken off a redirect to any other.
HDR_NAME = os.environ.get("SF_HDR_NAME", "")
HDR_VALUE = os.environ.get("SF_HDR_VALUE", "")
HDR_ORIGIN = os.environ.get("SF_HDR_ORIGIN", "")
DROP = {"set-cookie", "cookie", "authorization", "proxy-authorization", HDR_NAME.lower()}
ENV = []
state = {"total": 0, "statuses": {}, "blocked": 0, "block": None, "first_blocked_at": 0,
         "stopped_early": False, "stopped_at": 0, "samples": [], "peak_users": 0, "ran_s": 0}
streak = [0]
started = [0.0]


def _write():
    if started[0]:
        state["ran_s"] = round(time.time() - started[0], 1)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(state, f)


@events.test_start.add_listener
def _start(environment, **kw):
    started[0] = time.time()


def _sample(status, headers):
    # One sample per status: a few headers, never cookies or credentials, values cut short.
    if len(state["samples"]) >= 6 or any(s["status"] == status for s in state["samples"]):
        return
    kept = {k: str(v)[:200] for k, v in list(headers.items())[:25] if k.lower() not in DROP}
    state["samples"].append({"status": status, "headers": kept})


@events.init.add_listener
def _init(environment, **kw):
    ENV.append(environment)


@events.request.add_listener
def _on_request(response=None, exception=None, **kw):
    try:
        status = int(getattr(response, "status_code", 0) or 0)
        key = str(status) if status else "no answer"
        state["total"] += 1
        state["statuses"][key] = state["statuses"].get(key, 0) + 1
        if ENV and ENV[0].runner is not None:
            # Visitors running right now: the ramp may not reach the planned number.
            state["peak_users"] = max(state["peak_users"], ENV[0].runner.user_count)
        headers = dict(getattr(response, "headers", None) or {}) if status else {}
        if status:
            _sample(status, headers)
        body = (getattr(response, "text", "") or "")[:4000] if status >= 400 else ""
        hit = detect_block(status, headers, body) if status else None
        if hit is None:
            streak[0] = 0
            return
        state["blocked"] += 1
        streak[0] += 1
        if state["block"] is None:
            state["block"] = hit.as_dict()
            state["first_blocked_at"] = state["total"]
        if streak[0] >= STOP_AFTER and not state["stopped_early"]:
            # The host is blocking us: stop sending traffic now.
            state["stopped_early"] = True
            state["stopped_at"] = state["total"]
            _write()
            if ENV and ENV[0].runner is not None:
                gevent.spawn(ENV[0].runner.quit)
    except Exception:  # noqa: S110 (never let bookkeeping break the test)
        pass


@events.quitting.add_listener
def _quitting(environment, **kw):
    _write()


def _origin(url):
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}".lower()


class Visitor(HttpUser):
    wait_time = between(0.5, 2.0)

    def on_start(self):
        if not HDR_NAME:
            return
        rebuild = self.client.rebuild_auth

        def _rebuild(prepared, response):
            # requests calls this on every redirect hop, after copying the headers over.
            rebuild(prepared, response)
            if _origin(prepared.url) != HDR_ORIGIN:
                prepared.headers.pop(HDR_NAME, None)

        self.client.rebuild_auth = _rebuild

    @task
    def browse(self):
        extra = {HDR_NAME: HDR_VALUE} if HDR_NAME else None
        for p in PATHS:
            self.client.get(p, name=p, headers=extra)
"""
