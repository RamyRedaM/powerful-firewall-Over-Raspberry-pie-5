"""Clients for the privileged policy daemon and for AdGuard Home's REST API."""
from __future__ import annotations

import base64
import json
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


class PolicydError(RuntimeError):
    pass


class PolicydClient:
    def __init__(self, sock: Path, timeout: float = 30):
        self.sock, self.timeout = str(sock), timeout

    def call(self, cmd: str, **kw) -> dict:
        req = json.dumps({"cmd": cmd, **kw}).encode() + b"\n"
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(self.timeout)
                s.connect(self.sock)
                s.sendall(req)
                buf = b""
                while not buf.endswith(b"\n"):
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
        except OSError as exc:
            raise PolicydError(f"policy daemon unreachable: {exc}") from exc
        try:
            return json.loads(buf)
        except ValueError as exc:
            raise PolicydError("bad response from policy daemon") from exc

    def apply(self, state):
        return self.call("apply", state=state)

    def counters(self):
        return self.call("counters")

    def status(self):
        return self.call("status")

    def rollback(self):
        return self.call("rollback")

    def sets(self):
        return self.call("sets")

    def set_reservations(self, hosts):
        return self.call("set_reservations", hosts=hosts)


class AdGuardError(RuntimeError):
    pass


class AdGuardClient:
    """Thin wrapper over the endpoints we use (AdGuard Home v0.107+)."""

    def __init__(self, url: str, user: str, password: str, timeout: float = 8):
        self.url = url.rstrip("/")
        self.timeout = timeout
        tok = base64.b64encode(f"{user}:{password}".encode()).decode()
        self.headers = {"Authorization": f"Basic {tok}", "Content-Type": "application/json"}

    def _req(self, method: str, path: str, body=None, params: dict | None = None):
        url = f"{self.url}/control/{path}"
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = json.dumps(body).encode() if body is not None else None
        headers = self.headers if data is not None else {"Authorization": self.headers["Authorization"]}
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                raw = r.read()
        except urllib.error.HTTPError as exc:
            raise AdGuardError(f"AdGuard {path}: HTTP {exc.code} {exc.read()[:200]!r}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise AdGuardError(f"AdGuard unreachable: {exc}") from exc
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except ValueError:
            return {"raw": raw.decode(errors="replace")}

    def status(self):
        return self._req("GET", "status")

    def stats(self):
        return self._req("GET", "stats")

    def querylog(self, search: str = "", limit: int = 100, blocked_only: bool = False):
        params = {"limit": limit}
        if search:
            params["search"] = search
        if blocked_only:
            params["response_status"] = "blocked"
        return self._req("GET", "querylog", params=params)

    def services(self):
        return self._req("GET", "blocked_services/all")

    def clients(self):
        return self._req("GET", "clients")

    def add_client(self, c: dict):
        return self._req("POST", "clients/add", c)

    def update_client(self, name: str, c: dict):
        return self._req("POST", "clients/update", {"name": name, "data": c})

    def delete_client(self, name: str):
        return self._req("POST", "clients/delete", {"name": name})

    def set_rules(self, rules: list[str]):
        return self._req("POST", "filtering/set_rules", {"rules": rules})
