"""Live exchange between our parties and NLIP's reference implementation.

    .venv/bin/python src/interop/run_interop.py [--ref-python PATH]

Our four parties (Alice's app, assistant, go-between, acting service) run as
separate TLS servers from this repository, first plan. Each scenario puts one or
two go-betweens built only on NLIP's reference implementation (src/interop/relay.py,
nlip_sdk 0.1.3 + nlip_server 0.1.3 + nlip_client b91edb7, in its own environment)
on the path, or sends from NLIP's reference client directly. Every scenario starts
from fresh keys and state. Results go to results/interop.json.
"""
from __future__ import annotations

import argparse
import datetime
import ipaddress
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from nlip_trail import demo  # noqa: E402

HERE = Path(__file__).resolve().parent
ASK = demo.ASK

# Which hop each relay sits on: the relay takes the place of that party's address
# for whoever sends to it, and passes everything on to the party's real address.
SCENARIOS = [
    {"id": "redirect-unmapped", "relays": {"assistant": "pass"}, "slash": "redirect",
     "what": "reference go-between on Alice->assistant with nlip_server's /nlip -> /nlip/ redirect left in place",
     "expect": {"ok": False, "actions": 0, "cause": "307 Temporary Redirect"}},
    {"id": "keep-null-label", "relays": {"service": "pass"}, "env": {"NLIP_TRAIL_KEEP_NULL_LABEL": "1"},
     "what": "reference go-between before the service, with our parties parsing nlip_server's top-level \"label\": null as UIUC's model does",
     "expect": {"ok": False, "actions": 1, "cause": "Extra inputs are not permitted"}},
    {"id": "pass-both-hops", "relays": {"assistant": "pass", "service": "pass"},
     "what": "reference go-between on Alice->assistant and on go-between->service, passing the parsed message on",
     "expect": {"ok": True, "actions": 1}},
    {"id": "rebuild-before-service", "relays": {"service": "rebuild"},
     "what": "reference go-between before the service builds a new text message from the request's text",
     "expect": {"ok": False, "actions": 0, "refusal": "no_envelope"}},
    {"id": "edit-before-service", "relays": {"service": "edit"},
     "what": "reference go-between before the service replaces the request's text and keeps the trail",
     "expect": {"ok": False, "actions": 0, "refusal": "message_altered"}},
    {"id": "twice-before-service", "relays": {"service": "twice"},
     "what": "reference go-between before the service sends the same request a second time",
     "expect": {"ok": True, "actions": 1, "second": "replayed"}},
]


def relay_tls(state: Path, names: list[str]) -> None:
    """The relays' operator has its own CA; the parties' trust bundle gains it."""
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "reference relay CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(minutes=5))
          .not_valid_after(now + datetime.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .sign(ca_key, hashes.SHA256()))
    with (state / "shared" / "ca.pem").open("ab") as bundle:
        bundle.write(ca.public_bytes(serialization.Encoding.PEM))
    for name in names:
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                .issuer_name(ca_name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.SubjectAlternativeName([
                    x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                    critical=False)
                .add_extension(x509.ExtendedKeyUsage([x509.OID_SERVER_AUTH]), critical=False)
                .sign(ca_key, hashes.SHA256()))
        (state / name).mkdir(exist_ok=True)
        (state / name / "tls.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (state / name / "tls.key").write_bytes(key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()))


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def free_port(taken):
    import socket
    while True:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        if port not in taken:
            return port


def run_scenario(spec: dict, ref_python: str, state: Path) -> dict:
    saved = dict(os.environ)
    os.environ.update(spec.get("env", {}))
    try:
        return _run_scenario(spec, ref_python, state)
    finally:
        os.environ.clear()
        os.environ.update(saved)


def _run_scenario(spec: dict, ref_python: str, state: Path) -> dict:
    cast = demo.Demo(1, None, state)
    config_path = state / "shared" / "config.toml"
    config = tomllib.loads(config_path.read_text())
    entities = config["entities"]
    relay_names = [f"relay-{target}" for target in spec["relays"]]
    relay_tls(state, relay_names)
    cast.tls = demo.ssl.create_default_context(cafile=str(state / "shared" / "ca.pem"))
    text = config_path.read_text()
    ports = {}
    for index, (target, mode) in enumerate(spec["relays"].items()):
        taken = {e.get('port') for e in entities.values()} | set(ports.values())
        port = free_port(taken)
        ports[target] = port
        real = entities[target]["endpoint"]
        text = text.replace(f'endpoint = "{real}"', f'endpoint = "https://127.0.0.1:{port}/nlip/"')
        name = f"relay-{target}"
        env = {**os.environ, "RELAY_NEXT": real, "RELAY_MODE": mode, "RELAY_SLASH": spec.get("slash", "map"), "RELAY_PORT": str(port),
               "RELAY_LOG": str(state / name / "relay.jsonl"),
               "RELAY_TLS_KEY": str(state / name / "tls.key"),
               "RELAY_TLS_CERT": str(state / name / "tls.crt"),
               "SSL_CERT_FILE": str(state / "shared" / "ca.pem")}
        log = (state / "logs" / f"{name}.log").open("ab")
        cast.procs[name] = subprocess.Popen([ref_python, "-I", str(HERE / "relay.py")], env=env,
                                            stdout=log, stderr=log, start_new_session=True)
        log.close()
    config_path.write_text(text)
    try:
        # Each party is started at its own port; only the addresses others dial changed.
        for name in demo.SERVERS:
            port = entities[name]["port"]
            cast.start(name, "serve", str(state), name)
            cast.wait(f"https://127.0.0.1:{port}/health", name)
        for target, port in ports.items():
            cast.wait(f"https://127.0.0.1:{port}/health", f"relay-{target}")
        started = time.time()
        result = cast.ask(ASK)
        elapsed = time.time() - started
        actions = cast.actions()
    finally:
        cast.stop()
    relays = {target: read_jsonl(state / f"relay-{target}" / "relay.jsonl")
              for target in spec["relays"]}
    causes = "".join((state / "logs" / f"{n}.log").read_text(errors="replace")
                     for n in demo.SERVERS if (state / "logs" / f"{n}.log").exists())
    return {"result": result, "actions": actions, "relays": relays, "seconds": elapsed,
            "party_log_excerpt": [line for line in causes.splitlines()
                                  if "ValidationError" in line or "Extra inputs" in line][:4],
            "trust": json.loads((state / "shared" / "trust.json").read_text())}


def reference_client(ref_python: str, state: Path) -> dict:
    """NLIP's reference client, unchanged, sends one plain request to our service."""
    cast = demo.Demo(1, None, state)
    entities = tomllib.loads((state / "shared" / "config.toml").read_text())["entities"]
    port = entities["service"]["port"]
    probe = (
        "import json,sys\n"
        "from nlip_client.nlip_client import NLIP_HTTPX_Client\n"
        "from nlip_sdk.nlip import NLIP_Factory\n"
        "c = NLIP_HTTPX_Client.create_from_url(sys.argv[1])\n"
        "try:\n"
        "    r = c.send(NLIP_Factory.create_text(sys.argv[2]))\n"
        "    print(json.dumps({'status': 200, 'reply': r.to_dict()}))\n"
        "except Exception as e:\n"
        "    resp = getattr(e, 'response', None)\n"
        "    print(json.dumps({'status': getattr(resp, 'status_code', None),\n"
        "                      'detail': getattr(resp, 'text', str(e))[:400]}))\n")
    try:
        cast.start("service", "serve", str(state), "service")
        cast.wait(f"https://127.0.0.1:{port}/health", "service")
        done = subprocess.run([ref_python, "-I", "-c", probe, f"https://127.0.0.1:{port}/nlip", ASK],
                              capture_output=True, text=True,
                              env={**os.environ, "SSL_CERT_FILE": str(state / "shared" / "ca.pem")})
        actions = cast.actions()
    finally:
        cast.stop()
    try:
        seen = json.loads(done.stdout)
    except json.JSONDecodeError:
        seen = {"error": (done.stdout + done.stderr)[-400:]}
    return {"client": seen, "actions": actions}


def node_vectors(runs: dict) -> dict:
    """The exact bodies the reference go-between sent to the service, as vectors
    for the independent Node checker, with the service's name and receive time."""
    vectors = []
    for sid in ("pass-both-hops", "edit-before-service"):
        run = runs[sid]
        sent = [e for e in run["relays"]["service"] if e["event"] == "sent"]
        expect = "accepted" if sid == "pass-both-hops" else "message_altered"
        for entry in sent:
            vectors.append({"id": f"live/{sid}", "now": entry["at"], "message": entry["body"],
                            "expect": expect, "login_server_keys": run["trust"]["anchors"]})
    return {"receiver": "service@orgb", "window_seconds": 60.0, "max_skew_seconds": 5.0,
            "vectors": vectors}


def refusal_code(detail: str | None) -> str | None:
    marker = "blocked ingress: "
    if not detail or marker not in detail:
        return None
    return detail.split(marker, 1)[1].split(":")[0].split('"')[0].strip()


def outcome(run: dict) -> dict:
    events = [e for ev in run["relays"].values() for e in ev]
    got = {"ok": bool(run["result"].get("ok")), "actions": len(run["actions"])}
    refused = [refusal_code(e.get("detail")) for e in events if e["event"] == "next_refused"]
    second = [refusal_code(e.get("detail")) for e in events if e["event"] == "second_refused"]
    if refused:
        got["refusal"] = refused[0]
    if second:
        got["second"] = second[0]
    text = json.dumps(run["result"]) + " ".join(run.get("party_log_excerpt", []))
    if "cause" in run["expect"]:
        got["cause"] = run["expect"]["cause"] if run["expect"]["cause"] in text else None
    verified = run["result"].get("verified") or {}
    if got["ok"]:
        got["verified_path"] = verified.get("path")
    got["match"] = all(got.get(k) == v for k, v in run["expect"].items())
    return got


def markdown(out: dict) -> str:
    rows = ["| Scenario | What the reference go-between or client does | Expected | Observed | Match |",
            "| --- | --- | --- | --- | --- |"]
    for sid, run in out["runs"].items():
        got = run["outcome"]
        shown = {k: v for k, v in got.items() if k not in ("match", "verified_path")}
        rows.append(f"| {sid} | {run['what']} | {json.dumps(run['expect'])} | {json.dumps(shown)} | "
                    f"{'yes' if got['match'] else 'NO'} |")
    node = out["node_checker"]
    return "\n".join([
        "# Live exchange with NLIP's reference implementation", "",
        f"Generated by `src/interop/run_interop.py` on {out['date']}. Reference stack: "
        + ", ".join(f"{k} {v}" for k, v in out["reference_stack"].items()) + f"; Python {out['python']}; Node {out['node']}.",
        "", *rows, "",
        f"Independent Node checker on the bodies the reference go-between sent to the service: "
        f"{node.get('matched')} of {node.get('total')} verdicts as expected.", "",
        f"Verified path in pass-both-hops: {' -> '.join(out['runs']['pass-both-hops']['outcome'].get('verified_path') or [])}.",
        ""])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ref-python", default=os.environ.get(
        "NLIP_REFERENCE_PYTHON", str(ROOT / ".venv-nlip-reference" / "bin" / "python")))
    parser.add_argument("--keep", action="store_true", help="keep the scenario state directories")
    parser.add_argument("--work", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "interop.json")
    args = parser.parse_args()
    versions = subprocess.run([args.ref_python, "-I", "-c",
                               "import importlib.metadata as m, json; print(json.dumps({p: m.version(p) for p in "
                               "('nlip-sdk','nlip-server','nlip-client','fastapi','pydantic','httpx')}))"],
                              capture_output=True, text=True, check=True)
    work = Path(tempfile.mkdtemp(prefix="nlip-interop-", dir=args.work))
    runs = {}
    for spec in SCENARIOS:
        print(f"scenario {spec['id']} ...", flush=True)
        runs[spec["id"]] = {**run_scenario(spec, args.ref_python, work / spec["id"]),
                            "what": spec["what"], "expect": spec["expect"],
                            "relay_modes": spec["relays"]}
    print("scenario reference-client ...", flush=True)
    rc = reference_client(args.ref_python, work / "reference-client")
    rc_got = {"status": rc["client"].get("status"), "refusal": refusal_code(rc["client"].get("detail")),
              "actions": len(rc["actions"])}
    rc_expect = {"status": 403, "refusal": "no_envelope", "actions": 0}
    rc_got["match"] = all(rc_got.get(k) == v for k, v in rc_expect.items())
    runs["reference-client"] = {**rc, "what": "NLIP's reference client sends a plain request to our service",
                                "expect": rc_expect, "outcome": rc_got}
    for sid, run in runs.items():
        if "outcome" not in run:
            run["outcome"] = outcome(run)
    (work / "live-vectors.json").write_text(json.dumps(node_vectors(runs), indent=1))
    node = subprocess.run(["node", str(HERE / "check_live.mjs"), str(work / "live-vectors.json"),
                           str(ROOT / "src" / "conformance" / "v1" / "schemas.json")],
                          capture_output=True, text=True)
    try:
        node_out = json.loads(node.stdout)
    except json.JSONDecodeError:
        node_out = {"error": (node.stdout + node.stderr)[-400:]}
    out = {"date": datetime.datetime.now(datetime.timezone.utc).isoformat(),
           "python": platform.python_version(), "reference_stack": json.loads(versions.stdout),
           "node": subprocess.run(["node", "--version"], capture_output=True, text=True).stdout.strip(),
           "runs": runs, "node_checker": node_out, "work_dir": work.name}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=1))
    args.out.with_suffix(".md").write_text(markdown(out))
    print(f"wrote {args.out} and {args.out.with_suffix('.md')}")
    shutil.copy(work / "live-vectors.json", args.out.with_name("interop-live-vectors.json"))
    for sid, run in runs.items():
        print(f"{sid}: {'as expected' if run['outcome']['match'] else 'DIFFERENT'} {run['outcome']}")
    node_ok = node_out.get("total") and node_out.get("matched") == node_out.get("total")
    print(f"node checker: {node_out.get('matched')}/{node_out.get('total')}")
    return 0 if node_ok and all(r["outcome"]["match"] for r in runs.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
