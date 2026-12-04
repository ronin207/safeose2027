"""Exact serialized request sizes for the tested selective-disclosure chain.

Uses the same in-process, real-hook fixture as test_privacy_integration.py. This
measures message bytes, not TLS framing or latency. Full-trail control forwards
the same common task, without private context. Run: python src/evaluation/run_capability_bytes.py
"""
import asyncio
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src/tests"))
from test_privacy_integration import private_world  # noqa: E402
from nlip_trail.testbed import build  # noqa: E402
from nlip_trail.agents import scripted  # noqa: E402
from nlip_trail import core  # noqa: E402


async def main():
    rows = []
    for private_chars in (32, 256, 1024):
        for mode in ("full", "privacy"):
            w = private_world() if mode == "privacy" else build("full", login=True)
            w.assistant.rewrite = scripted("Please: {text}")
            w.gobetween.rewrite = scripted("Fulfil: {text}")
            public = "Order two boxes of paper.\n"
            request = public + ("a" * private_chars + "\n" + "b" * private_chars + "\n"
                                + "c" * private_chars if mode == "privacy" else "")
            _, report = await w.alice.ask(request)
            assert report and len(w.service.actions) == 1
            for hop, (src, dst) in enumerate((("alice", "assistant"), ("assistant", "gobetween"),
                                              ("gobetween", "service"))):
                body = w.net.sent(src, dst)[0]["request"]
                envelope = next(p["content"] for p in body["submessages"]
                                if p["subformat"] == core.ENVELOPE_SUBFORMAT)
                rows.append({"private_chars_per_line": private_chars, "mode": mode,
                             "forwarders_so_far": hop, "sender": src,
                             "message_bytes": len(core.canon(body)),
                             "envelope_bytes": len(core.canon(envelope))})
    (ROOT / "results/capability_bytes.json").write_text(json.dumps(
        {"date": time.strftime("%Y-%m-%d"), "method": __doc__, "rows": rows}, indent=2))
    lines = ["# Selective-disclosure message size", "", "JCS-serialized NLIP requests, in-process real hooks; "
             "TLS/HTTP framing excluded. Two forwarders and three private lines: one per forwarder, "
             "one service-only. The service receives the complete signed original. Full-trail control "
             "forwards only the identical common task. This measures added privacy data, not equal information exposure.", "",
             "| Private characters per line | Mode | Forwarders so far | Message bytes | Envelope bytes |",
             "| --- | --- | --- | --- | --- |"]
    for r in rows:
        lines.append(f"| {r['private_chars_per_line']} | {r['mode']} | {r['forwarders_so_far']} | "
                     f"{r['message_bytes']} | {r['envelope_bytes']} |")
    (ROOT / "results/capability_bytes.md").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    asyncio.run(main())
