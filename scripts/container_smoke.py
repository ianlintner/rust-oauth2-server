#!/usr/bin/env python3
"""Exercise a local server image without publishing it or using external services."""

import argparse
from contextlib import closing, contextmanager
from http.client import HTTPConnection, HTTPException
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import tempfile
import time

BINARY = "/app/rust_oauth2_server"
DB = "/app/data/smoke.db"


def docker(*args, timeout=45, **kwargs):
    return subprocess.check_output(
        ["docker", *args], timeout=timeout, text=True, **kwargs
    ).strip()


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


@contextmanager
def server(image, *options):
    env = dict(os.environ, OAUTH2_JWT_SECRET=secrets.token_hex(32),
               OAUTH2_SEED_PASSWORD=secrets.token_hex(32))
    env.pop("OAUTH2_DATABASE_URL", None)
    cid = docker("create", "-e", "OAUTH2_SEED_PASSWORD", *options, image, env=env)
    try:
        docker("start", cid)
        yield cid
    finally:
        docker("rm", "-f", "-v", cid)


def expect_failure(image, reason, *options):
    with server(image, *options) as cid:
        status = int(docker("wait", cid))
        logs = docker("logs", cid, stderr=subprocess.STDOUT)
        check(status != 0 and reason in logs, f"Expected rejection: {reason} (exit {status})")


def expect_ok(port, path):
    deadline = time.monotonic() + 30
    while True:
        try:
            with closing(HTTPConnection("127.0.0.1", port, timeout=3)) as conn:
                conn.request("GET", path)
                status = conn.getresponse().status
                if status == 200:
                    return
                error = f"HTTP {status}"
        except (OSError, HTTPException) as exc:
            error = str(exc)
        if time.monotonic() >= deadline:
            raise RuntimeError(f"{path}: {error}")
        time.sleep(0.5)


def smoke_sqlite(image):
    with server(image, "-p", "127.0.0.1::8080", "-e", "OAUTH2_JWT_SECRET",
                "-e", f"OAUTH2_DATABASE_URL=sqlite:{DB}") as cid:
        port = int(docker("port", cid, "8080/tcp").rsplit(":", 1)[1])
        for path in ("/health", "/ready", "/.well-known/openid-configuration"):
            expect_ok(port, path)
        docker("exec", cid, BINARY, "--healthcheck", timeout=5)
        docker("stop", cid)
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "smoke.db"
            docker("cp", f"{cid}:{DB}", str(db))
            with closing(sqlite3.connect(db)) as conn:
                rows = conn.execute("SELECT version, name FROM schema_migrations").fetchall()
                check(rows == [(1, "0001_v2_baseline")], "Missing SQLite baseline")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("--variant", choices=("base", "mongo", "mongo-only"), default="base")
    args = parser.parse_args()
    image = args.image
    config = json.loads(docker("image", "inspect", image))[0]["Config"]
    check(docker("run", "--rm", "--entrypoint", "id", image, "-u") == "1000", "Expected UID 1000")
    probe = config.get("Healthcheck") or {}
    check(probe.get("Test") == ["CMD", BINARY, "--healthcheck"], "Invalid HEALTHCHECK")
    for label in ("title", "description", "source", "licenses"):
        check((config.get("Labels") or {}).get(f"org.opencontainers.image.{label}"),
              f"Missing OCI label: {label}")
    expect_failure(image, "OAUTH2_JWT_SECRET must be explicitly set")
    if args.variant == "mongo-only":
        for url in ("OAUTH2_DATABASE_URL",
                    "OAUTH2_DATABASE_URL=mongodb://127.0.0.1:1/test?serverSelectionTimeoutMS=1000"):
            expect_failure(image, "storage backend", "-e", "OAUTH2_JWT_SECRET", "-e", url)
    else:
        smoke_sqlite(image)
    print(f"Container smoke passed: {image} ({args.variant})")


if __name__ == "__main__":
    main()
