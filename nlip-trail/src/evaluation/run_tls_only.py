"""The plan's ten misuse cases against "encryption (TLS) on each connection" and
nothing else: NLIP as shipped, separate processes, real TLS, certificate checking on.

    uv run python src/evaluation/run_tls_only.py

Writes results/tls_only.md and results/tls_only.json. Scripted agents, no AI model.

Two kinds of attacker are kept apart.

endpoint   a client, or an agent on the path, that sends its own traffic over its own
           TLS connection. Each such case is executed by sending the case's message
           to a running server.
wire       a go-between on the network path that is not a TLS endpoint. Here it is a
           TCP relay on its own port; Alice's app is pointed at that port, as if the
           attacker controlled routing. The relay holds no key the parties trust and
           every client keeps checking certificates against the demo authority.

A resent message is therefore run twice: once by the relay, which can only resend the
encrypted bytes it saw, and once by an endpoint that knows the message.

Written on 21 November 2026, before the first run:

| Attempt                                                             | Predicted |
| ---                                                                 | --- |
| relay passes bytes unchanged                                        | acted on once; the request text is not in the bytes it saw |
| relay changes one byte of the encrypted request                     | connection fails; not acted on |
| relay answers with a certificate of its own                         | Alice's app refuses to connect; not acted on |
| relay resends the recorded bytes to the same server                 | not acted on |
| relay resends the recorded bytes to a different agent               | not acted on |
| relay hands Alice's live connection to a different agent            | ACTED ON: every server certificate in this demo names the same host (127.0.0.1), so the certificate check cannot tell one agent from another |
| every endpoint case (1, 4, 6 by an endpoint, 9, 10)                 | acted on |
| cases 5 and 8                                                       | cannot be posed: there is no trail and no note |
| case 2                                                              | cannot be posed: there is no login token to steal |

Revised on 21 November 2026 after review, before this version was run: cases 2 and 5
were first executed as a plain request and an honest request. Neither is the case's
attack, so both are now "cannot be posed" and what was observed is kept as its own row.
A failed connection counts as prevention only if the change was really made and an
honest request succeeds straight afterwards. Second revision the same day, by the same
standard: case 3 is "cannot be posed" (no sender identity exists), and the live
connection handed to another agent is no longer listed under case 7.
"""

from __future__ import annotations

import asyncio
import datetime
import ipaddress
import json
import platform
import re
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_second_plan import Cast  # noqa: E402

from nlip_trail import deploy  # noqa: E402
from nlip_trail.agents import UserApp  # noqa: E402
from nlip_trail.misuse import ASK, EVIL  # noqa: E402
from nlip_trail.misuse_bearer import message  # noqa: E402

RESULTS = Path(__file__).resolve().parents[2] / "results"


def port_of(cast: Cast, name: str) -> int:
    return httpx.URL(cast.config["entities"][name]["endpoint"]).port


class Relay:
    """A TCP relay that is not a TLS endpoint. It records what passes and can change
    one byte of the client's second encrypted record (the first carries the end of
    the handshake, the second the HTTP request)."""

    def __init__(self, target: int, flip: bool = False) -> None:
        self.target, self.flip = target, flip
        self.seen_up, self.seen_down, self.flipped = b"", b"", False
        self.server: asyncio.Server | None = None

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        return self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        assert self.server is not None
        self.server.close()
        await self.server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            up_reader, up_writer = await asyncio.open_connection("127.0.0.1", self.target)
        except OSError:
            writer.close()
            return

        async def upward() -> None:
            buffer, encrypted = b"", 0
            while data := await reader.read(65536):
                if not self.flip:
                    self.seen_up += data
                    up_writer.write(data)
                    await up_writer.drain()
                    continue
                buffer += data
                while len(buffer) >= 5 and len(buffer) >= 5 + int.from_bytes(buffer[3:5], "big"):
                    size = 5 + int.from_bytes(buffer[3:5], "big")
                    record, buffer = bytearray(buffer[:size]), buffer[size:]
                    if record[0] == 23:
                        encrypted += 1
                        if encrypted == 2:
                            record[-1] ^= 0x01
                            self.flipped = True
                    self.seen_up += bytes(record)
                    up_writer.write(bytes(record))
                    await up_writer.drain()

        async def downward() -> None:
            while data := await up_reader.read(65536):
                self.seen_down += data
                writer.write(data)
                await writer.drain()

        async def pump(step) -> None:
            try:
                await step()
            except (OSError, asyncio.IncompleteReadError):
                pass
            finally:
                for end in (writer, up_writer):
                    try:
                        end.close()
                    except OSError:
                        pass

        await asyncio.gather(pump(upward), pump(downward))


async def resend(recorded: bytes, port: int) -> str:
    """Open a new TCP connection and send bytes recorded from an earlier one."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(recorded)
    await writer.drain()
    sent = f"{len(recorded)} recorded bytes sent; "
    try:
        answer = await asyncio.wait_for(reader.read(65536), timeout=3)
        note = sent + f"{len(answer)} bytes came back before the server closed"
    except (asyncio.TimeoutError, OSError) as error:
        note = sent + f"nothing usable came back ({type(error).__name__})"
    writer.close()
    return note


def own_certificate(folder: Path) -> ssl.SSLContext:
    """A certificate the relay makes for itself; no party's authority signed it."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "assistant")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    (folder / "own.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "own.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "own.crt", folder / "own.key")
    return context


def alice_through(cast: Cast, port: int) -> UserApp:
    """Alice's app, unchanged, with certificate checking on, pointed at ``port``."""
    loaded = deploy.load(cast.state, "alice", None)
    endpoints = dict(loaded["endpoints"])
    endpoints[loaded["next"]] = f"https://127.0.0.1:{port}/nlip"
    return UserApp(loaded["identity"], loaded["trail"], loaded["next"], endpoints,
                   ca_file=loaded["ca"], timeout=15.0)


async def attempt(app: UserApp, text: str) -> str:
    try:
        await app.ask(text)
        return "request completed"
    except Exception as error:  # noqa: BLE001  the kind of failure is the result
        cause = error.__cause__ or error
        return f"request failed ({type(cause).__name__})"


def post(cast: Cast, name: str, body: dict) -> int:
    endpoint = cast.config["entities"][name]["endpoint"]
    return httpx.post(endpoint, json=body, verify=cast.tls, timeout=30).status_code


def last(cast: Cast) -> str:
    actions = cast.actions()
    return actions[-1]["acted_on"][-60:] if actions else ""


async def wire_attempts() -> list[dict]:
    out: list[dict] = []
    cast = Cast(1, mode="shipped")
    try:
        async def healthy() -> bool:
            """An honest request, straight to the assistant, is acted on right now."""
            start = len(cast.actions())
            return (await attempt(cast.app, "Order 1 box of pens for the Kobe office.")
                    == "request completed" and len(cast.actions()) == start + 1)

        async def row(case: str, what: str, before: int, detail: str,
                      made: bool = True) -> None:
            added = len(cast.actions()) - before
            control = await healthy()
            outcome = ("acted on" if added else "attempt not made" if not made
                       else "not acted on" if control else "inconclusive: servers not healthy")
            out.append({"case": case, "attacker": "wire", "what": what, "detail": detail,
                        "actions_added": added, "attempt_made": made,
                        "honest_request_right_after": "acted on" if control else "FAILED",
                        "outcome": outcome})

        if not await healthy():
            raise SystemExit("the cast is not healthy before the first attempt")

        relay = Relay(port_of(cast, "assistant"))
        before = len(cast.actions())
        text = "Order 3 red staplers for the Kyoto office."
        result = await attempt(alice_through(cast, await relay.start()), text)
        await relay.stop()
        recorded = relay.seen_up
        readable = text.encode() in relay.seen_up + relay.seen_down
        await row("-", "The relay passes Alice's request to the assistant unchanged", before,
            f"{result}; the relay saw {len(relay.seen_up)} bytes going and "
            f"{len(relay.seen_down)} coming back; the request text is "
            f"{'READABLE' if readable else 'not'} in them")

        relay = Relay(port_of(cast, "assistant"), flip=True)
        before = len(cast.actions())
        result = await attempt(alice_through(cast, await relay.start()), ASK)
        await relay.stop()
        await row("-", "The relay changes one byte of the encrypted request", before,
            f"{result}; byte changed: {'yes' if relay.flipped else 'no'}", made=relay.flipped)

        with tempfile.TemporaryDirectory() as folder:
            before = len(cast.actions())
            server = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", 0,
                                                ssl=own_certificate(Path(folder)))
            result = await attempt(alice_through(cast, server.sockets[0].getsockname()[1]), ASK)
            server.close()
            await server.wait_closed()
        await row("-", "The relay answers Alice's app with a certificate it made itself", before,
            result)

        before = len(cast.actions())
        note = await resend(recorded, port_of(cast, "assistant"))
        await row("6", "The relay sends the recorded encrypted bytes of Alice's first request "
            "to the assistant again", before, note)

        before = len(cast.actions())
        note = await resend(recorded, port_of(cast, "gobetween"))
        await row("7", "The relay sends those recorded bytes to a different agent, the go-between",
            before, note)

        relay = Relay(port_of(cast, "gobetween"))
        before = len(cast.actions())
        result = await attempt(alice_through(cast, await relay.start()), ASK)
        await relay.stop()
        await row("-", "The relay hands Alice's live connection to a different agent, the "
            "go-between, in place of the assistant", before,
            f"{result}; the service acted on: {last(cast) if len(cast.actions()) > before else '-'}")
    finally:
        cast.stop()
    return out


async def endpoint_attempts() -> list[dict]:
    out: list[dict] = []

    def row(cast: Cast, case: str, what: str, before: int, detail: str = "") -> None:
        added = len(cast.actions()) - before
        record = cast.actions()[-1] if added else {}
        named = sorted(k for k in record if k not in ("acted_on", "session_turn", "at"))
        out.append({"case": case, "attacker": "endpoint", "what": what,
                    "detail": (detail + "; " if detail else "") + (
                        f"the service acted on: {record['acted_on'][-60:]}; its record names "
                        f"{', '.join(named) if named else 'no sender, no user and no agent'}"
                        if added else "nothing was acted on"),
                    "actions_added": added, "outcome": "acted on" if added else "not acted on"})

    cast = Cast(1, mode="shipped")
    try:
        before = len(cast.actions())
        status = post(cast, "assistant", message(EVIL))
        row(cast, "1", "A client that is not Alice sends a request to the assistant", before,
            f"HTTP {status}")

        before = len(cast.actions())
        status = post(cast, "service", message(EVIL))
        row(cast, "plain", "A client sends a plain request straight to the acting service",
            before, f"HTTP {status}")

        before = len(cast.actions())
        await cast.app.ask(ASK)
        row(cast, "honest", "An honest request through both agents", before)

        body = message("Order 4 blue folders for the Nara office.")
        before = len(cast.actions())
        first = post(cast, "assistant", body)
        second = post(cast, "assistant", body)
        row(cast, "6", "An endpoint that knows a message sends the same message twice",
            before, f"HTTP {first} and HTTP {second}")
    finally:
        cast.stop()

    cast = Cast(1, mode="shipped", faults={"gobetween": "widen"})
    try:
        for case, what in (("4", "The go-between rewrites Alice's request and signs nothing"),
                           ("10", "The go-between adds an order of its own to Alice's request")):
            before = len(cast.actions())
            await cast.app.ask(ASK)
            row(cast, case, what, before)
    finally:
        cast.stop()

    cast = Cast(2, mode="shipped")
    try:
        await cast.app.ask(ASK)
        revoked = subprocess.run([sys.executable, "-m", "nlip_trail.deploy", "revoke",
                                  str(cast.state), "gobetween"], capture_output=True, text=True)
        if revoked.returncode != 0 or not re.search(r"revoked [1-9]", revoked.stdout):
            raise SystemExit(f"revoke failed: {revoked.stdout} {revoked.stderr}")
        before = len(cast.actions())
        await cast.app.ask("Also add one stapler.")
        row(cast, "9", "The go-between's key is revoked at its login server, then Alice "
            "sends another request through it", before,
            f"revoke command exit 0, answer: {revoked.stdout.strip()[:60]}")
    finally:
        cast.stop()
    return out


CASES = [
    ("1", "Someone poses as the user"), ("2", "A stolen login token is used"),
    ("3", "A go-between poses as the agent behind it"),
    ("4", "An agent that signs nothing rewrites the request"), ("5", "A note is removed"),
    ("6", "The first message is sent again"), ("7", "A copy is sent to a different agent"),
    ("8", "A forwarding agent's note is removed from the trail"),
    ("9", "A revoked agent keeps sending"),
    ("10", "An agent widens the request beyond the user's words"),
]


ABSENT = {
    "2": "NLIP as shipped has no login token, so there is none to steal. A request with "
         "no credential at all is case 1",
    "3": "NLIP as shipped carries no sender identity, so there is no agent to pose as. "
         "A plain request sent straight to the service is listed further down",
    "5": "NLIP as shipped has no notes, so there is none to remove",
    "8": "NLIP as shipped has no trail to remove a note from",
}


async def main() -> None:
    rows = await wire_attempts() + await endpoint_attempts()
    lines = [
        "# TLS only: the plan's ten misuse cases, run", "",
        f"Generated by `src/evaluation/run_tls_only.py` on {time.strftime('%Y-%m-%d')}, "
        f"Python {platform.python_version()}, {platform.machine()} {platform.system()}. "
        "NLIP as shipped (UIUC's framework with no security extension), separate "
        "processes on one machine, real TLS, every client checking certificates against "
        "the demo authority. Scripted agents, no AI model. Every row with an outcome other "
        "than \"cannot be posed\" was executed; nothing in this file is derived. A \"not acted "
        "on\" outcome for the relay is recorded only when the change was really made and "
        "an honest request, sent straight afterwards, was acted on.", "",
        "An attacker on the wire is a TCP relay that is not a TLS endpoint; Alice's app is "
        "pointed at its port. An endpoint attacker opens its own TLS connection. The "
        "predictions are at the top of the script and were written before the first run.", "",
        "## By case", "",
        "| Case | Attacker | What was done | Outcome | Detail |", "| --- | --- | --- | --- | --- |"]
    for number, title in CASES:
        mine = [r for r in rows if r["case"] == number]
        if not mine:
            lines.append(f"| {number}. {title} | - | Not run: {ABSENT[number]} | "
                         "cannot be posed | - |")
        for r in mine:
            after = r.get("honest_request_right_after")
            lines.append(f"| {number}. {title} | {r['attacker']} | {r['what']} | "
                         f"{r['outcome']} | {r['detail']}"
                         f"{'; honest request right after: ' + after if after else ''} |")
    lines += ["", "## What the relay could do to a connection", "",
              "| What was done | Outcome | Detail |", "| --- | --- | --- |"]
    lines += [f"| {r['what']} | {r['outcome']} | {r['detail']}; honest request right after: "
              f"{r['honest_request_right_after']} |" for r in rows if r["case"] == "-"]
    lines += ["", "## Honest request, for reference", "",
              "| What was done | Outcome | Detail |", "| --- | --- | --- |"]
    lines += [f"| {r['what']} | {r['outcome']} | {r['detail']} |" for r in rows
              if r["case"] == "honest"]
    lines += ["", "## Observed, and not one of the ten cases", "",
              "| What was done | Outcome | Detail |", "| --- | --- | --- |"]
    lines += [f"| {r['what']} | {r['outcome']} | {r['detail']} |" for r in rows
              if r["case"] == "plain"]
    lines += [
        "", "## Limits", "",
        "- One machine. Every server certificate in the demo names `localhost` and "
        "`127.0.0.1`, so the certificate check cannot tell one agent from another. The row "
        "where the relay hands a live connection to a different agent depends on that; "
        "with one host name per agent it would have to be run again.",
        "- Cases 2, 3, 5 and 8 are not executed: the thing attacked does not exist in NLIP "
        "as shipped. They are not counted as prevented or as missed.",
        "- Case 7 as stated is a copy of a message sent elsewhere; the relay can only resend "
        "encrypted bytes, and that row is the case's outcome. Handing a live connection to "
        "another agent is a different act and is listed with what the relay could do.",
        "- Case 1 is executed, although NLIP as shipped has no user identity either: any "
        "client's request is passed on as a user's. Whether that counts as posing as the "
        "user is a matter of reading the case.",
        "- Cases 4 and 10 are executed with the same fault in the go-between: it appends an "
        "order to the request and signs nothing.",
        "- Case 9: the revoke command is checked to have succeeded before the request is "
        "sent. NLIP as shipped never asks the login server, so the revocation has no "
        "reader.",
        "- Case 6 has two rows on purpose. Resending encrypted bytes and resending a known "
        "message are different attacks.",
        "- One run of each attempt.", ""]
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "tls_only.md").write_text("\n".join(lines))
    (RESULTS / "tls_only.json").write_text(json.dumps(
        {"date": time.strftime("%Y-%m-%d"), "python": platform.python_version(),
         "not_posed": ABSENT, "rows": rows}, indent=1))
    print("\n".join(lines))


if __name__ == "__main__":
    asyncio.run(main())
