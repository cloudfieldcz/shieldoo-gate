#!/usr/bin/env python3
"""Stateful OSV API stand-in for the E2E stack (stdlib only).

The gate's manifest scanner (internal/scanner/manifest/osv) calls three endpoints:

  POST /v1/querybatch   {"queries":[{"package":{"name","ecosystem"},"version"}]}
  GET  /v1/vulns/{id}   severity + affected ranges (fixed version)
  GET  /                health check

Packages whose name starts with RESERVED_PREFIX are answered locally from an
in-memory registry that the test arms through the control API; they are never
forwarded. Every other query is forwarded verbatim to OSV_UPSTREAM (the real
api.osv.dev), so suites that rely on real OSV data see exactly what they saw
before the gate was pointed at this mock. With OSV_UPSTREAM empty, foreign
packages get an empty result.

Control API (test-runner only, on the same port):

  PUT    /_mock/packages/{ecosystem}/{name}   {"vulns":[{"id","score","fixed","summary"}]}
  DELETE /_mock/packages/{ecosystem}/{name}
  GET    /_mock/packages                      current registry
  GET    /_mock/health

Severity: like real OSV data, a vuln carries only a CVSS v3.1 vector in
severity[] (no numeric score) and no database_specific.severity, so a CRITICAL
finding proves the gate scores CVSS vectors itself. The armed "score" picks one
of the vectors in SCORE_VECTORS (an unknown score is rejected with 400).
"""

import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RESERVED_PREFIX = os.environ.get("OSV_MOCK_PREFIX", "sgw-e2e-")
UPSTREAM = os.environ.get("OSV_UPSTREAM", "").rstrip("/")
PORT = int(os.environ.get("OSV_MOCK_PORT", "8080"))
CACHE_TTL = float(os.environ.get("OSV_MOCK_CACHE_TTL", "600"))
UPSTREAM_TIMEOUT = float(os.environ.get("OSV_MOCK_UPSTREAM_TIMEOUT", "20"))
MAX_BODY = 8 * 1024 * 1024

# Base score -> a CVSS v3.1 vector with exactly that base score.
SCORE_VECTORS = {
    10.0: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    9.8: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    9.1: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    7.5: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    5.3: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    3.7: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
}

_lock = threading.Lock()
# (ecosystem, name) -> [{"id","score","fixed","summary"}]
_registry = {}
# vuln id -> (ecosystem, name, entry)
_vulns = {}
# cache key -> (expires, status, body)
_cache = {}


def _log(msg):
    sys.stdout.write("osv-mock: %s\n" % msg)
    sys.stdout.flush()


def _is_local(name):
    return isinstance(name, str) and name.startswith(RESERVED_PREFIX)


def _set_package(eco, name, vulns):
    with _lock:
        for vid in [v["id"] for v in _registry.get((eco, name), [])]:
            _vulns.pop(vid, None)
        if vulns:
            _registry[(eco, name)] = vulns
            for v in vulns:
                _vulns[v["id"]] = (eco, name, v)
        else:
            _registry.pop((eco, name), None)


def _local_result(eco, name):
    with _lock:
        vulns = list(_registry.get((eco, name), []))
    if not vulns:
        return {}
    # Real querybatch returns id + modified only.
    return {"vulns": [{"id": v["id"], "modified": "2026-01-01T00:00:00Z"} for v in vulns]}


def _vuln_detail(vid):
    with _lock:
        hit = _vulns.get(vid)
    if hit is None:
        return None
    eco, name, v = hit
    events = [{"introduced": "0"}]
    if v.get("fixed"):
        events.append({"fixed": v["fixed"]})
    return {
        "id": vid,
        "summary": v.get("summary") or ("E2E synthetic vulnerability in %s" % name),
        "modified": "2026-01-01T00:00:00Z",
        "severity": [{"type": "CVSS_V3", "score": SCORE_VECTORS[v["score"]]}],
        "affected": [{
            "package": {"name": name, "ecosystem": eco},
            "ranges": [{"type": "ECOSYSTEM", "events": events}],
        }],
    }


def _upstream(method, path, body=None):
    """Forward one request to OSV_UPSTREAM; 200 answers are cached."""
    key = hashlib.sha256((method + " " + path + "\n").encode() + (body or b"")).hexdigest()
    now = time.time()
    with _lock:
        hit = _cache.get(key)
        if hit and hit[0] > now:
            return hit[1], hit[2]
    req = urllib.request.Request(UPSTREAM + path, data=body, method=method,
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "shieldoo-gate-e2e-osv-mock"})
    try:
        with urllib.request.urlopen(req, timeout=UPSTREAM_TIMEOUT) as resp:
            status, data = resp.status, resp.read()
    except urllib.error.HTTPError as e:
        status, data = e.code, e.read()
    except Exception as e:  # network error: the gate sees a 502, as with a dead OSV
        _log("upstream %s %s failed: %s" % (method, path, e))
        return 502, json.dumps({"error": "upstream unavailable"}).encode()
    if status == 200:
        with _lock:
            _cache[key] = (now + CACHE_TTL, status, data)
    return status, data


class Handler(BaseHTTPRequestHandler):
    server_version = "osv-mock/1"

    def log_message(self, fmt, *args):  # one line per request on stdout
        _log("%s %s" % (self.address_string(), fmt % args))

    def _send(self, status, payload):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n < 0 or n > MAX_BODY:
            raise ValueError("body too large")
        return self.rfile.read(n) if n else b""

    # -- GET ---------------------------------------------------------------
    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/_mock/health"):
            return self._send(200, {"ok": True, "upstream": UPSTREAM or None})
        if path == "/_mock/packages":
            with _lock:
                reg = [{"ecosystem": e, "name": n, "vulns": v} for (e, n), v in _registry.items()]
            return self._send(200, {"packages": reg})
        m = re.fullmatch(r"/v1/vulns/([^/]+)", path)
        if m:
            detail = _vuln_detail(m.group(1))
            if detail is not None:
                return self._send(200, detail)
            if UPSTREAM:
                status, data = _upstream("GET", path)
                return self._send(status, data)
            return self._send(404, {"code": 5, "message": "Bug not found."})
        return self._send(404, {"error": "not found"})

    # -- POST --------------------------------------------------------------
    def do_POST(self):
        if self.path.split("?", 1)[0] != "/v1/querybatch":
            return self._send(404, {"error": "not found"})
        try:
            raw = self._body()
            queries = json.loads(raw or b"{}").get("queries") or []
        except (ValueError, AttributeError) as e:
            return self._send(400, {"error": "bad request: %s" % e})

        results = [None] * len(queries)
        foreign = []  # indexes forwarded upstream
        for i, q in enumerate(queries):
            pkg = (q or {}).get("package") or {}
            if _is_local(pkg.get("name")):
                results[i] = _local_result(pkg.get("ecosystem", ""), pkg["name"])
            else:
                foreign.append(i)

        if foreign and not any(r is not None for r in results) and UPSTREAM:
            # Nothing of ours in the batch: relay the upstream answer byte for byte.
            status, data = _upstream("POST", "/v1/querybatch", raw)
            return self._send(status, data)
        if foreign:
            if UPSTREAM:
                sub = json.dumps({"queries": [queries[i] for i in foreign]}).encode()
                status, data = _upstream("POST", "/v1/querybatch", sub)
                if status != 200:
                    return self._send(status, data)
                up = json.loads(data).get("results") or []
                for j, i in enumerate(foreign):
                    results[i] = up[j] if j < len(up) else {}
            else:
                for i in foreign:
                    results[i] = {}
        return self._send(200, {"results": results})

    # -- PUT / DELETE (control API) ----------------------------------------
    def _pkg_path(self):
        m = re.fullmatch(r"/_mock/packages/([^/]+)/([^/]+)", self.path.split("?", 1)[0])
        if not m:
            return None
        eco, name = urllib.parse.unquote(m.group(1)), urllib.parse.unquote(m.group(2))
        return eco, name

    def do_PUT(self):
        target = self._pkg_path()
        if target is None:
            return self._send(404, {"error": "not found"})
        eco, name = target
        if not _is_local(name):
            return self._send(400, {"error": "package name must start with %r" % RESERVED_PREFIX})
        try:
            vulns = json.loads(self._body() or b"{}").get("vulns") or []
            clean = []
            for v in vulns:
                if not isinstance(v, dict) or not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", str(v.get("id", ""))):
                    raise ValueError("each vuln needs an id matching [A-Za-z0-9._:-]{1,128}")
                score = round(float(v.get("score", 9.8)), 1)
                if score not in SCORE_VECTORS:
                    raise ValueError("score must be one of %s" % sorted(SCORE_VECTORS))
                clean.append({"id": v["id"], "score": score,
                              "fixed": str(v.get("fixed", "")), "summary": str(v.get("summary", ""))})
        except (ValueError, TypeError, AttributeError) as e:
            return self._send(400, {"error": str(e)})
        _set_package(eco, name, clean)
        _log("armed %s/%s with %s" % (eco, name, [v["id"] for v in clean]))
        return self._send(200, {"ecosystem": eco, "name": name, "vulns": clean})

    def do_DELETE(self):
        target = self._pkg_path()
        if target is None:
            return self._send(404, {"error": "not found"})
        _set_package(target[0], target[1], [])
        _log("disarmed %s/%s" % target)
        return self._send(200, {"ecosystem": target[0], "name": target[1], "vulns": []})


def main():
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    srv.daemon_threads = True
    _log("listening on :%d, prefix=%r, upstream=%r" % (PORT, RESERVED_PREFIX, UPSTREAM))
    srv.serve_forever()


if __name__ == "__main__":
    main()
