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
from .lifecycle import (credential_request, enrol_request, renew_request,
                        rotate_request)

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


def _readable_key(path: Path) -> Key | None:
    try:
        return Key.from_pem(path.read_bytes())
    except (OSError, ValueError):
        return None


def _credential_for(path: Path, kid: str) -> bytes | None:
    """The bytes of a credential file, if it is a complete credential for that key."""
    try:
        raw = path.read_bytes()
        cred = json.loads(raw)
    except (OSError, ValueError):
        return None
    return raw if isinstance(cred, dict) and cred.get("kid") == kid else None


def _retire(state: Path, name: str) -> None:
    """Keep a copy of the key in use, and of its own credential, under
    ``retired/<start of the key id>/``. The files in use stay where they are
    until their replacements are written.

    Safe to repeat. The folder is named after the key, so a second attempt goes
    to the same place. Each file is written through a temporary file and a
    replace, so an interrupted copy leaves no half-written ``key.pem`` or
    ``cred.json`` there. Every attempt checks both archived files again and
    rewrites whichever is missing, unreadable or not the right one: a readable
    archived key does not excuse a missing credential. Other folders under
    ``retired/`` are never read, so damage there cannot block this one.
    (Found by Codex on 24 November 2026: a copy cut short left a file that made
    every later attempt fail while reading the archive.)"""
    key_file = state / name / "key.pem"
    if not key_file.exists():
        return
    pem = key_file.read_bytes()
    kid = Key.from_pem(pem).kid
    target = state / name / "retired" / kid[:16]
    target.mkdir(parents=True, exist_ok=True)
    kept = _readable_key(target / "key.pem")
    if kept is None or kept.kid != kid:
        _write_atomic(target / "key.pem", pem, private=True)
    # Never pair an old key with a credential that is not its own.
    own = _credential_for(state / name / "cred.json", kid)
    if own is not None and _credential_for(target / "cred.json", kid) is None:
        _write_atomic(target / "cred.json", own)


def _installed(state: Path, name: str) -> bool:
    """True only when ``key.pem`` and ``cred.json`` are both readable and the
    credential is for that key."""
    try:
        key = Key.from_pem((state / name / "key.pem").read_bytes())
        cred = json.loads((state / name / "cred.json").read_text())
    except (OSError, ValueError):
        return False
    return isinstance(cred, dict) and cred.get("kid") == key.kid and cred.get("pub") == key.pub


def _write_atomic(path: Path, data: bytes, private: bool = False) -> None:
    """The file is either the old one or the complete new one, never a part."""
    temporary = path.with_name(path.name + ".tmp")
    if private:
        temporary.touch(mode=0o600)
        temporary.chmod(0o600)
    with temporary.open("wb") as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.replace(temporary, path)


def _clear_pending(state: Path, name: str) -> None:
    (state / name / "pending-request.json").unlink(missing_ok=True)
    (state / name / "pending-key.pem").unlink(missing_ok=True)


def _pending(state: Path, name: str, identity: str, address: str, tls: ssl.SSLContext,
             ) -> tuple[Key, dict | None]:
    """The key this agent is in the middle of enrolling, and its credential if the
    login server already issued one.

    A new key is written to ``pending-key.pem`` before the login server is asked.
    If the reply is then lost, the key the server may have issued a credential
    for is that file, so a later attempt must not replace it (found by Codex on
    24 November 2026: a retry overwrote it and the issued key was gone). A later
    attempt therefore starts by asking the login server, with the pending key,
    whether a credential exists for it:

    - yes: the earlier request went through; that credential is returned;
    - no credential: it did not; the same pending key is used again;
    - revoked: the key is dead; it is moved to ``retired/`` and a new one made.

    Supported boundary. Covered: this code being interrupted at any step,
    including while it writes the pending key. Not covered: a pending key that
    was complete and is later damaged by something else. If that key had already
    been issued, the client cannot recover it; the damaged file is preserved and
    the administrator's recovery is the way back.
    """
    directory = state / name
    directory.mkdir(exist_ok=True)
    pending = directory / "pending-key.pem"
    current = directory / "key.pem"
    if not pending.exists() and current.exists() and not _installed(state, name):
        # A key with no matching credential beside it is not an installed pair:
        # ``key.pem`` existing proves nothing about the credential. Treat that key
        # as the unresolved one and ask the login server about it first.
        key = Key.from_pem(current.read_bytes())
        try:
            return key, _ask(address, tls, "credential", credential_request(key, identity))
        except Refused as refusal:
            if refusal.code not in ("no_credential", "credential_revoked"):
                raise
            _retire(state, name)  # a key the login server does not vouch for: kept, not used
    if pending.exists() and _readable_key(pending) is None:
        # Not something this code produces: the pending key is created through a
        # temporary file and a replace, so an interrupted creation leaves no
        # ``pending-key.pem`` at all. An unreadable one was damaged afterwards. It
        # may be a key the login server already issued a credential for, and its
        # private half cannot be rebuilt, so it is kept aside untouched and never
        # deleted. The attempt then goes on with a new key. If the damaged key had
        # been issued, the login server refuses (code_used, or credential_revoked
        # after a rotation) and only the administrator's recovery helps.
        aside = directory / "retired" / f"damaged-pending-{int(time.time())}"
        aside.mkdir(parents=True, exist_ok=True)
        pending.rename(aside / "pending-key.pem.damaged")
        request = directory / "pending-request.json"
        if request.exists():
            request.rename(aside / "pending-request.json")
    if pending.exists():
        key = Key.from_pem(pending.read_bytes())
        try:
            return key, _ask(address, tls, "credential", credential_request(key, identity))
        except Refused as refusal:
            if refusal.code == "no_credential":
                return key, None
            if refusal.code != "credential_revoked":
                raise
            target = directory / "retired" / f"{int(time.time())}-{key.kid[:12]}-pending"
            target.mkdir(parents=True, exist_ok=True)
            pending.rename(target / "key.pem")
            (directory / "pending-request.json").unlink(missing_ok=True)
    key = Key()
    # Through a temporary file and a replace: either there is no pending key yet
    # (and nothing has been sent), or there is a complete one. Found by Codex on
    # 24 November 2026: a creation cut short left a file every retry failed to read.
    _write_atomic(pending, key.to_pem(), private=True)
    return key, None


def _send(state: Path, name: str, address: str, tls: ssl.SSLContext, op: str,
          request: dict) -> dict:
    """Keep the signed request on disk while its outcome is unknown."""
    (state / name / "pending-request.json").write_text(json.dumps({"op": op,
                                                                    "request": request}))
    return _ask(address, tls, op, request)


def _store(state: Path, name: str, key: Key | None, cred: dict) -> None:
    """A renewed credential for the key already in use."""
    _write_atomic(state / name / "cred.json", json.dumps(cred, indent=1).encode())


def _adopt(state: Path, name: str, key: Key, cred: dict) -> dict:
    """Start using a key the login server has issued a credential for.

    ``pending-key.pem`` is the only copy of that key until ``key.pem`` holds it,
    so it is removed last, and only after both the key and the credential have
    been written and read back. If anything here is interrupted (found by Codex
    on 24 November 2026: a failed credential write left neither a pending key
    nor a credential), the pending key is still on disk, and the next attempt
    asks the login server about it, gets the same credential and runs this
    again. Every step can be repeated: nothing is issued twice.

    What this covers: a failed file operation or a stopped process at any step.
    Each file is synced before it replaces the old one, but the directory entry
    is not synced, so surviving a power cut at an arbitrary moment is not shown."""
    directory = state / name
    current = directory / "key.pem"
    if current.exists() and Key.from_pem(current.read_bytes()).kid != key.kid:
        _retire(state, name)
    _write_atomic(directory / "cred.json", json.dumps(cred, indent=1).encode())
    _write_atomic(current, key.to_pem(), private=True)
    if not _installed(state, name) or json.loads((directory / "cred.json").read_text()) != cred \
            or cred.get("kid") != key.kid:
        raise OSError("installed key and credential do not match what was issued")
    _clear_pending(state, name)
    return cred


def enrol(state: Path, name: str, code: str) -> dict:
    identity, address, tls = _login(state, name)
    key, cred = _pending(state, name, identity, address, tls)
    if cred is None:
        cred = _send(state, name, address, tls, "enrol", enrol_request(key, identity, code))
    return _adopt(state, name, key, cred)


def renew(state: Path, name: str) -> dict:
    identity, address, tls = _login(state, name)
    key = Key.from_pem((state / name / "key.pem").read_bytes())
    cred = _ask(address, tls, "renew", renew_request(key, identity))
    _store(state, name, None, cred)
    return cred


def rotate(state: Path, name: str) -> dict:
    identity, address, tls = _login(state, name)
    old = Key.from_pem((state / name / "key.pem").read_bytes())
    new, cred = _pending(state, name, identity, address, tls)
    if cred is None:
        cred = _send(state, name, address, tls, "rotate", rotate_request(old, new, identity))
    return _adopt(state, name, new, cred)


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
