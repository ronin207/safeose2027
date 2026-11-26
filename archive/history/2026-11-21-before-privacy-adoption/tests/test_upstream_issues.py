"""Two behaviours of UIUC's framework at commit a93b66c, with no extension loaded,
and the same two situations with the extension.

These run UIUC's own NLIPServer and NLIPClient unchanged; only the socket is
replaced by an in-process transport.
"""

import httpx
import pytest
from nlip_sdk import NLIPClient, NLIPMessage, NLIPServer, NLIPSession

from nlip_trail.misuse import run_case


class Notebook(NLIPServer):
    """Remembers what each conversation said, and hands out a one-time value per turn."""

    def __init__(self) -> None:
        super().__init__("notebook")
        self.turn = 0

    async def handle(self, message: NLIPMessage, session: NLIPSession) -> NLIPMessage:
        earlier = [t.request.extract_text(language=None) for t in session.history]
        self.turn += 1
        reply = NLIPMessage.text(f"earlier in this conversation: {earlier}")
        reply.add_token(f"one-time-{self.turn}", "nonce")
        return reply


def client_for(server: NLIPServer, identity: str, wire: list[dict]) -> NLIPClient:
    app = server.create_nlip_app()
    client = NLIPClient({"notebook": "http://notebook.test/nlip"}, identity=identity)

    async def post(destination: str, message: NLIPMessage) -> httpx.Response:
        wire.append(message.to_dict())
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://n") as http:
            return await http.post("/nlip", json=message.to_dict())

    client._post = post  # type: ignore[method-assign]
    return client


async def test_copied_session_code_takes_over_the_session() -> None:
    server, victim_wire, attacker_wire = Notebook(), [], []
    victim = client_for(server, "victim", victim_wire)
    await victim.send_text("notebook", "my card number is 4111")
    await victim.send_text("notebook", "hello again")
    # The attacker saw one of the victim's messages and copies the session code from it.
    code = next(p for p in victim_wire[1]["submessages"]
                if p["subformat"] == "conversation_notebook")
    attacker = client_for(server, "attacker", attacker_wire)
    stolen = NLIPMessage.text("what did I say earlier?")
    stolen.add_token(code["content"], code["subformat"])
    reply = await attacker.send("notebook", stolen)
    assert "my card number is 4111" in reply.extract_text(language=None)


async def test_one_time_values_are_all_resent_every_turn() -> None:
    server, wire = Notebook(), []
    client = client_for(server, "user", wire)
    for turn in range(5):
        await client.send_text("notebook", f"turn {turn + 1}")
    resent = [sum(1 for p in body.get("submessages", []) if p["subformat"] == "nonce")
              for body in wire]
    # Request n carries every one-time value issued so far, not only the newest.
    assert resent == [0, 1, 2, 3, 4]


@pytest.mark.parametrize("config,outcome", [("shipped", "MISSED"), ("full", "REFUSED")])
async def test_takeover_in_the_demo_cast(config: str, outcome: str) -> None:
    assert await run_case("02b_session_takeover", config) == outcome
