"""The networked cast with the third plan switched on. ``nlip_trail/deploy.py`` is unchanged.

    python -m nlip_trail.lifecycle_deploy provision STATE [--base-port N]
        [--credential-seconds S] [--code-seconds S]
    python -m nlip_trail.lifecycle_deploy serve-login STATE ORG
    python -m nlip_trail.lifecycle_deploy serve STATE NAME            (replay memory kept on disk)
    python -m nlip_trail.lifecycle_deploy admin STATE ORG code|recover|revoke|record IDENTITY
    python -m nlip_trail.lifecycle_deploy enrol STATE NAME CODE       (the agent's own machine)
    python -m nlip_trail.lifecycle_deploy renew STATE NAME
    python -m nlip_trail.lifecycle_deploy rotate STATE NAME
    python -m nlip_trail.lifecycle_deploy forget STATE NAME           (test aid: a party with no key yet)

An agent's commands talk to its own organisation's login server over TLS,
checked against the deployment's certificate authority. The private key is made
on the agent's side and is written only to the agent's own directory. A key
that is replaced is moved to ``retired/``, never deleted. A running agent reads
its key at start, so it is restarted after ``enrol`` or ``rotate``.
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import subprocess
import sys
import time
import tomllib
from pathlib import Path

import httpx

from . import deploy
from .core import Key, Refused
from .lifecycle import enrol_request, renew_request, rotate_request

SETTINGS = "nlip_trail.lifecycle_settings"


_second_plan_env = deploy.login_env


def login_env(state: Path, org: str) -> dict[str, str]:
    return {**_second_plan_env(state, org), "DJANGO_SETTINGS_MODULE": SETTINGS}


def admin(state: Path, org: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "nlip_trail.lifecycle_admin", *args],
                          env=login_env(state, org), capture_output=True, text=True)


def provision(state: Path, base_port: int, credential_seconds: float,
              code_seconds: float) -> None:
    """The second plan's deployment, then the lifecycle tables and options."""
    code = deploy.main(["provision", str(state), "--plan", "2", "--base-port", str(base_port),
                        "--credential-lifetime", str(credential_seconds)])
    if code != 0:
        raise SystemExit(code)
    config = tomllib.loads((state / "shared" / "config.toml").read_text())
    for org in config["logins"]:
        (state / f"login-{org}" / "lifecycle.json").write_text(json.dumps(
            {"credential_seconds": credential_seconds, "code_seconds": code_seconds}))
        done = admin(state, org, "migrate")
        if done.returncode != 0:
            raise SystemExit(f"login server {org}: migrate failed\n{done.stderr[-800:]}")
    print("third plan: lifecycle tables added to each login server")


def serve_login(state: Path, org: str) -> None:
    # deploy.serve_login sets the environment from deploy.login_env; give it ours,
    # so the server it starts loads the lifecycle settings.
    deploy.login_env = login_env  # type: ignore[assignment]
    deploy.serve_login(state, org)


def serve(state: Path, name: str, mode: str) -> None:
    """The second plan's server, with replay memory that survives a restart."""
    from .durable import make_durable
    load = deploy.load

    def load_durable(state_: Path, name_: str, mode_: str | None):
        loaded = load(state_, name_, mode_)
        if loaded.get("trail") is not None:
            make_durable(loaded["trail"], state_ / name_ / "replay")
        return loaded

    deploy.load = load_durable  # type: ignore[assignment]
    deploy.serve(state, name, mode, "scripted", "", "none")


# ---------------------------------------------------------------- the agent's side

def _login(state: Path, name: str) -> tuple[str, str, ssl.SSLContext]:
    config = tomllib.loads((state / "shared" / "config.toml").read_text())
    identity = config["entities"][name]["id"]
    org = identity.partition("@")[2]
    tls = ssl.create_default_context(cafile=str(state / "shared" / "ca.pem"))
    return identity, config["logins"][org]["address"], tls


def _ask(address: str, tls: ssl.SSLContext, op: str, payload: dict) -> dict:
    reply = httpx.post(f"{address}/nlip-trail-lifecycle/{op}", json=payload, verify=tls,
                       timeout=20.0)
    if reply.status_code == 403:
        raise Refused(reply.json().get("error", "refused"))
    reply.raise_for_status()
    return reply.json()


def _retire(state: Path, name: str) -> None:
    key_file = state / name / "key.pem"
    if not key_file.exists():
        return
    kid = Key.from_pem(key_file.read_bytes()).kid
    target = state / name / "retired" / f"{int(time.time())}-{kid[:12]}"
    target.mkdir(parents=True)
    for part in ("key.pem", "cred.json"):
        if (state / name / part).exists():
            (state / name / part).rename(target / part)


def _pending(state: Path, name: str) -> Key:
    """A new key, written to disk before the login server is asked, so that a
    reply lost on the way does not leave the agent without the key it enrolled."""
    (state / name).mkdir(exist_ok=True)
    key = Key()
    deploy._write_private(state / name / "pending-key.pem", key.to_pem())  # noqa: SLF001
    return key


def _store(state: Path, name: str, key: Key | None, cred: dict) -> None:
    if key is not None:
        deploy._write_private(state / name / "key.pem", key.to_pem())  # noqa: SLF001
        (state / name / "pending-key.pem").unlink(missing_ok=True)
    (state / name / "cred.json").write_text(json.dumps(cred, indent=1))


def enrol(state: Path, name: str, code: str) -> dict:
    identity, address, tls = _login(state, name)
    key = _pending(state, name)
    cred = _ask(address, tls, "enrol", enrol_request(key, identity, code))
    _retire(state, name)
    _store(state, name, key, cred)
    return cred


def renew(state: Path, name: str) -> dict:
    identity, address, tls = _login(state, name)
    key = Key.from_pem((state / name / "key.pem").read_bytes())
    cred = _ask(address, tls, "renew", renew_request(key, identity))
    _store(state, name, None, cred)
    return cred


def rotate(state: Path, name: str) -> dict:
    identity, address, tls = _login(state, name)
    old, new = Key.from_pem((state / name / "key.pem").read_bytes()), _pending(state, name)
    cred = _ask(address, tls, "rotate", rotate_request(old, new, identity))
    _retire(state, name)
    _store(state, name, new, cred)
    return cred


def forget(state: Path, name: str) -> None:
    """Test aid: remove a provisioned party's key from its directory and from its
    login server's database, so that it is an agent that has never been enrolled."""
    identity, _, _ = _login(state, name)
    org = identity.partition("@")[2]
    script = ("import django; django.setup(); "
              "from nlip_trail.iam_app.models import AgentKey; "
              f"print(AgentKey.objects.filter(identity={identity!r}).delete()[0])")
    done = subprocess.run([sys.executable, "-c", script], env=login_env(state, org),
                          capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit(done.stderr[-800:])
    for part in ("key.pem", "cred.json"):
        (state / name / part).unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="nlip_trail.lifecycle_deploy")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("provision")
    p.add_argument("state", type=Path)
    p.add_argument("--base-port", type=int, default=8441)
    p.add_argument("--credential-seconds", type=float, default=86400.0)
    p.add_argument("--code-seconds", type=float, default=600.0)
    lg = sub.add_parser("serve-login")
    lg.add_argument("state", type=Path)
    lg.add_argument("org")
    sv = sub.add_parser("serve")
    sv.add_argument("state", type=Path)
    sv.add_argument("name")
    sv.add_argument("--mode", default="full")
    ad = sub.add_parser("admin")
    ad.add_argument("state", type=Path)
    ad.add_argument("org")
    ad.add_argument("action", choices=["code", "recover", "revoke", "record"])
    ad.add_argument("identity")
    for command in ("enrol", "renew", "rotate", "forget"):
        c = sub.add_parser(command)
        c.add_argument("state", type=Path)
        c.add_argument("name")
        if command == "enrol":
            c.add_argument("code")
    args = parser.parse_args(argv)
    try:
        if args.command == "provision":
            provision(args.state, args.base_port, args.credential_seconds, args.code_seconds)
        elif args.command == "serve-login":
            serve_login(args.state, args.org)
        elif args.command == "serve":
            serve(args.state, args.name, args.mode)
        elif args.command == "admin":
            done = admin(args.state, args.org, args.action, args.identity)
            sys.stdout.write(done.stdout)
            sys.stderr.write(done.stderr)
            return done.returncode
        elif args.command == "forget":
            forget(args.state, args.name)
        else:
            call = {"enrol": enrol, "renew": renew, "rotate": rotate}[args.command]
            extra = (args.code,) if args.command == "enrol" else ()
            cred = call(args.state, args.name, *extra)
            print(json.dumps({"ok": True, "identity": cred["sub"], "kid": cred["kid"],
                              "expires": cred["exp"]}))
    except Refused as refusal:
        print(json.dumps({"ok": False, "refused": refusal.code}))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
