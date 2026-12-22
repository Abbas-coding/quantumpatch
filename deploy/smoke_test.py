"""Start QuantumPatch from deploy/compose.yml the way a new user does, and check that it really works.

    python deploy/smoke_test.py --prefix quantumpatch --version local      # images already on this machine

An empty folder with only compose.yml, .env and settings.env; free ports; its own project name, removed (with its
volumes) at the end. Checks: every service starts, only Caddy is published, nothing of ours runs as root, no secrets
inside the images, sign-in through the front door, a real scan (clones octocat/Hello-World, so it needs internet),
and that the data is still there after `down` and `up`. Standard library only.
"""

from __future__ import annotations

import argparse
import http.cookiejar
import json
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
EMAIL, PASSWORD = "admin@example.com", "smoke " + secrets.token_urlsafe(18)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Browser:
    """Just enough of a browser: cookies, the Origin header and the CSRF token the web app sends."""

    def __init__(self, base: str) -> None:
        # Our cookies are HTTPS-only; browsers make an exception for http://localhost, so do the same here.
        policy = http.cookiejar.DefaultCookiePolicy(secure_protocols=("https", "http"))
        self.base, self.jar = base, http.cookiejar.CookieJar(policy)
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def __call__(self, method: str, path: str, body: dict | None = None):
        headers = {"Origin": self.base, "Content-Type": "application/json"}
        if token := next((c.value for c in self.jar if c.name == "qp_csrf"), None):
            headers["X-CSRF-Token"] = token
        req = urllib.request.Request(self.base + path, method=method, headers=headers,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with self.opener.open(req, timeout=20) as r:
                return r.status, dict(r.headers), r.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read().decode()


def until(what: str, check, timeout: float = 120.0):
    end, last = time.monotonic() + timeout, None
    while time.monotonic() < end:
        try:
            if (last := check()):
                return last
        except (OSError, ValueError) as exc:
            last = exc
        time.sleep(1)
    raise AssertionError(f"timed out waiting for {what} (last: {last!r})")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--prefix", required=True, help="image name before -backend / -frontend")
    ap.add_argument("--version", required=True, help="image tag")
    args = ap.parse_args()
    port, project = free_port(), "qp-smoke-" + secrets.token_hex(4)
    base = f"http://localhost:{port}"
    folder = Path(tempfile.mkdtemp(prefix="qp-smoke-"))
    shutil.copy(HERE / "compose.yml", folder)
    env = {"QP_SECRET_KEY": secrets.token_hex(32), "POSTGRES_PASSWORD": secrets.token_hex(24), "QP_HTTP_PORT": port,
           "QP_HTTPS_PORT": free_port(), "QP_PUBLIC_URL": base, "QP_IMAGE_PREFIX": args.prefix, "QP_VERSION": args.version}
    (folder / ".env").write_text("".join(f"{k}={v}\n" for k, v in env.items()))
    (folder / "settings.env").write_text(f"QP_ADMIN_EMAIL={EMAIL}\nQP_ADMIN_PASSWORD={PASSWORD}\n")

    def compose(*cmd: str, check: bool = True) -> str:
        p = subprocess.run(["docker", "compose", "-p", project, *cmd], cwd=folder, capture_output=True, text=True, check=False)
        if check and p.returncode:
            raise AssertionError(f"docker compose {' '.join(cmd)} failed:\n{p.stderr[-3000:]}")
        return p.stdout

    def up() -> None:
        # Our own images must already be here: this tests exactly those, never something pulled by the same name.
        compose("up", "-d", "--wait", "--wait-timeout", "180")
        until("the web app", lambda: Browser(base)("GET", "/")[0] == 200)

    ok = False
    try:
        for image in ("backend", "frontend"):
            subprocess.run(["docker", "image", "inspect", f"{args.prefix}-{image}:{args.version}"], check=True, capture_output=True)
        up()
        print("started")

        ps = [json.loads(line) for line in compose("ps", "--format", "json").splitlines()]
        assert {s["Service"] for s in ps} == {"postgres", "app", "frontend", "caddy"}, ps
        published = {s["Service"] for s in ps for p in s["Publishers"] or [] if p["PublishedPort"]}
        assert published == {"caddy"}, f"published to the host: {published}"
        for service in ("app", "frontend"):
            assert compose("exec", "-T", service, "id", "-u").strip() != "0", f"{service} runs as root"
            leaked = compose("exec", "-T", service, "sh", "-c",
                             "find /app -name node_modules -prune -o \\( -name '.env*' -o -name '*.db' -o -name .git \\) -print")
            assert not [f for f in leaked.split() if not f.endswith(".env.example")], f"{service} image contains {leaked}"
        print("only Caddy is published, nothing of ours runs as root, no local files in the images")

        status, headers, page = Browser(base)("GET", "/")
        assert "QuantumPatch" in page and headers.get("X-Frame-Options") == "DENY", headers
        assert Browser(base)("GET", "/api/auth/me")[0] == 401, "the API must ask for sign-in"
        me = Browser(base)
        assert me("POST", "/api/auth/login", {"email": EMAIL, "password": PASSWORD})[0] == 200, "sign-in failed"
        assert me("GET", "/api/auth/me")[0] == 200
        print("sign-in works through the front door")

        status, _, body = me("POST", "/api/scans", {"repo_url": "https://github.com/octocat/Hello-World"})
        assert status in (200, 201, 202), (status, body)
        scan = json.loads(body)["scan_id"]

        def finished():
            state = json.loads(me("GET", f"/api/scans/{scan}")[2])["status"]
            assert state != "error", "the scan failed"
            return state == "done"
        until("the scan", finished)
        print("a real scan finished")

        compose("down")
        up()
        assert me("GET", f"/api/scans/{scan}")[0] == 200, "the scan or the session is gone after a restart"
        print("data survives down and up")
        ok = True
        return 0
    finally:
        if not ok:
            print(compose("ps", "-a", check=False), compose("logs", "--tail", "60", check=False), sep="\n", file=sys.stderr)
        compose("down", "-v", "--remove-orphans", check=False)
        shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
