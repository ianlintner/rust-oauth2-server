#!/usr/bin/env python3
"""Exercise a local server image without publishing it or using external services."""

import argparse
from contextlib import closing, contextmanager
from http.client import HTTPConnection, HTTPException
import json
import os
import secrets
import sqlite3
import subprocess
import tempfile
import time

BINARY = "/app/rust_oauth2_server"
DB = "/app/data/smoke.db"
MONGO = "mongo:7@sha256:2e7d41a1f44c2298ee549ab9be485f1e09fc80864b39d55b2a738d7bd8651208"

def docker(*args, timeout=45, **kwargs):
    return subprocess.check_output(["docker", *args], timeout=timeout, text=True, **kwargs).strip()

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

def expect_failure(image, reason, *options, before_wait=None):
    with server(image, *options) as cid:
        if before_wait:
            before_wait()
        status = int(docker("wait", cid))
        logs = docker("logs", cid, stderr=subprocess.STDOUT)
        check(status != 0 and reason in logs, f"Expected rejection: {reason} (exit {status})")

def expect_status(cid, path, expected=200):
    port = int(docker("port", cid, "8080/tcp").rsplit(":", 1)[1])
    for _ in range(30):
        try:
            with closing(HTTPConnection("127.0.0.1", port, timeout=3)) as conn:
                conn.request("GET", path)
                status = conn.getresponse().status
                if status == expected:
                    return
                error = f"HTTP {status}"
        except (OSError, HTTPException) as exc:
            error = str(exc)
        time.sleep(1)
    raise RuntimeError(f"{path}: {error}")


def smoke_sqlite(image):
    opts = ("-p", "127.0.0.1::8080", "-e", "OAUTH2_JWT_SECRET", "-e", f"OAUTH2_DATABASE_URL=sqlite:{DB}")
    with server(image, *opts) as cid:
        for path in ("/health", "/ready", "/.well-known/openid-configuration"):
            expect_status(cid, path)
        docker("exec", cid, BINARY, "--healthcheck", timeout=5)
        docker("stop", cid)
        with tempfile.NamedTemporaryFile() as db:
            docker("cp", f"{cid}:{DB}", db.name)
            with closing(sqlite3.connect(db.name)) as conn:
                rows = conn.execute("SELECT version, name FROM schema_migrations ORDER BY version").fetchall()
                check(rows == [(1, "0001_v2_baseline"), (2, "0002_auth_code_sid_and_auth_time")],
                      f"Unexpected SQLite migrations: {rows}")
    # With HTTPS enforced, the HTTP listener redirects even probes unless a TLS proxy is trusted.
    opts += ("-e", "OAUTH2_SERVER_ENFORCE_HTTPS=true")
    with server(image, *opts) as cid:
        expect_status(cid, "/health", 308)
        probe = subprocess.run(["docker", "exec", cid, BINARY, "--healthcheck"], timeout=5,
                               capture_output=True, text=True)
        check(probe.returncode == 1 and "308" in probe.stderr and "TRUST_PROXY_HEADERS" in probe.stderr,
              f"Expected proxy configuration diagnostic: {probe}")
    with server(image, *opts, "-e", "OAUTH2_SERVER_TRUST_PROXY_HEADERS=true") as cid:
        expect_status(cid, "/health", 308)
        docker("exec", cid, BINARY, "--healthcheck", timeout=5)


def smoke_mongo(image):
    mid = docker("run", "-d", "-p", "127.0.0.1::8080", MONGO, "--bind_ip", "127.0.0.1",
                 "--setParameter", "enableTestCommands=1", timeout=180)
    try:
        opts = ("--network", f"container:{mid}", "-e", "OAUTH2_JWT_SECRET",
                "-e", "OAUTH2_DATABASE_URL=mongodb://127.0.0.1/test")
        def mongo(js):
            return docker("exec", mid, "mongosh", "--quiet", "test", "--eval",
                          'const l=db.getCollection("_schema_migrations");' + js)

        with server(image, *opts):
            expect_status(mid, "/health")
        mongo('assert(l.countDocuments({})===1); const v=l.findOne({version:{$type:"int"}});'
              'assert(v.version===1 && v.name==="0001_v2_indexes" && Date.parse(v.applied_at));'
              'assert(/^[a-f0-9]{64}$/.test(v.checksum));'
              'assert(l.getIndexes().some(i=>i.key.version===1 && i.unique)); db.saved.insertOne(v)')
        with server(image, *opts):
            expect_status(mid, "/health")
        mongo('assert.deepStrictEqual(l.find().toArray(),db.saved.find().toArray());'
              'l.updateOne({},{$set:{checksum:"drift"}})')
        reason = "Unsupported or changed MongoDB migration"
        expect_failure(image, reason, *opts)
        # Pause the server's first insert so another initializer can win and advance to v2.
        mongo('l.deleteMany({}); assert(db.adminCommand({configureFailPoint:"failCommand",'
              'mode:{times:1},data:{failCommands:["insert"],appName:"oauth2-storage-mongo",'
              'blockConnection:true,blockTimeMS:5000}}).ok)')
        def advance():
            mongo('assert(db.adminCommand({waitForFailPoint:"failCommand",timesEntered:1,'
                  'maxTimeMS:15000}).ok); l.insertMany([db.saved.findOne(),{version:2}])')
        expect_failure(image, reason, *opts, before_wait=advance)
        expect_failure(image, reason, *opts)
    finally:
        docker("rm", "-f", "-v", mid)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("--variant", choices=("base", "mongo", "mongo-only"), default="base")
    args = parser.parse_args()
    image = args.image
    config = json.loads(docker("image", "inspect", image))[0]["Config"]
    check(docker("run", "--rm", "--entrypoint", "id", image, "-u") == "1000", "Expected UID 1000")
    check(config["Healthcheck"]["Test"] == ["CMD", BINARY, "--healthcheck"], "Invalid HEALTHCHECK")
    for label in ("title", "description", "source", "licenses"):
        check(config["Labels"].get(f"org.opencontainers.image.{label}"), f"Missing OCI label: {label}")
    expect_failure(image, "OAUTH2_JWT_SECRET must be explicitly set")
    if args.variant == "mongo-only":
        options = ("-e", "OAUTH2_JWT_SECRET", "-e")
        expect_failure(image, "feature `sqlx` disabled", *options, "OAUTH2_DATABASE_URL")
        expect_failure(image, "Server selection timeout", *options,
                       "OAUTH2_DATABASE_URL=mongodb://127.0.0.1:1/test?serverSelectionTimeoutMS=1000")
        smoke_mongo(image)
    else:
        smoke_sqlite(image)
    print(f"Container smoke passed: {image} ({args.variant})")

if __name__ == "__main__":
    main()
