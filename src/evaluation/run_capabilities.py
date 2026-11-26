"""Draft trade-off capabilities over verified TLS and real separate servers.

Run after the core evaluation: python src/evaluation/run_capabilities.py [--model qwen3.5:9b]
Local models only. Every observation is retained, including failures. This does
not replace adversarial hook/crypto tests or fresh-machine reproduction.
"""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import statistics
import tempfile
import time

from nlip_trail import deploy
from nlip_trail.agents import UserApp
from nlip_trail.demo import Demo
from nlip_trail.deployment_capabilities import provision_capabilities

ROOT = Path(__file__).resolve().parents[2]
POLICY = {"public": [0], "service": "service@orgb",
          "contexts": {"assistant@orga": [1], "gobetween@orgb": [2]}}
PRIVATE = "Assistant private A17.\nGo-between private B28.\nService-only C39."
TASKS = ["Order two boxes of paper for Tokyo.", "Order five markers for Osaka.",
         "Order three chairs for Kyoto.", "Order one desk for Kobe."]


class CapabilityCast(Demo):
    def __init__(self, mode, *, adopters=None, policy="compatible", model=None):
        self.mode = mode
        super().__init__(2, model, Path(tempfile.mkdtemp(prefix="nlip-capability-")) / "state")
        provision_capabilities(self.state, list(deploy.CAST), adopters=adopters,
                               user_policy=policy, disclosure=POLICY if mode == "privacy" else None)
        try:
            for org, entry in self.config["logins"].items():
                self.start(f"login-{org}", "serve-login", str(self.state), org)
                self.wait(entry["address"] + "/nlip-trail/keys", f"login-{org}", post=True)
            for name in ("service", "gobetween", "assistant"):
                args = ["--rewriter", "ollama", "--model", model] if model else []
                self.start(name, "serve", str(self.state), name, "--mode", mode, *args)
                self.wait(self.config["entities"][name]["endpoint"].replace("/nlip", "/health"), name)
            loaded = deploy.load(self.state, "alice", mode)
            self.app = UserApp(loaded["identity"], loaded["trail"], loaded["next"], loaded["endpoints"],
                               ca_file=loaded["ca"], timeout=900)
        except BaseException:
            self.stop()
            raise


async def observe(cast, text):
    before, started = len(cast.actions()), time.perf_counter()
    row = {"state": str(cast.state), "request": text}
    try:
        reply, report = await cast.app.ask(text)
        row.update(ok=True, reply=reply, report=report)
    except Exception as error:
        row.update(ok=False, error=getattr(getattr(error, "response", None), "text", "") or str(error))
    row["seconds"] = time.perf_counter() - started
    row["actions"] = cast.actions()[before:]
    return row


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--model")
    args = parser.parse_args()
    out = ROOT / "results/capabilities.json"
    md = ROOT / "results/capabilities.md"
    result = {"date": time.strftime("%Y-%m-%d"), "model": args.model, "rows": [], "failures": [],
              "source_sha256": {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                                 for p in (ROOT / "src/nlip_trail").rglob("*.py")}}
    def save():
        out.write_text(json.dumps(result, indent=2))
    md.write_text("# Capability evaluation\n\nRUNNING; not a successful result yet.\n")
    save()
    def expect(condition, text):
        if not condition:
            result["failures"].append(text)

    try:
        stages = [[], ["service"], ["gobetween", "service"],
                  ["assistant", "gobetween", "service"], list(deploy.CAST),
                  ["alice", "assistant", "service"]]
        for stage in stages:
            cast = CapabilityCast("compat", adopters=stage)
            try:
                row = await observe(cast, TASKS[0])
                row.update(case="gradual adoption", adopters=stage)
                result["rows"].append(row)
                expect(row["ok"] and len(row["actions"]) == 1, f"adoption stage {stage}")
                expect(not (row.get("report") or {}).get("full_path_verified"), "partial path claimed full")
                save()
            finally:
                cast.stop()
        for complete in (False, True):
            stage = list(deploy.CAST) if complete else ["alice", "assistant", "service"]
            cast = CapabilityCast("compat", adopters=stage, policy="full")
            try:
                row = await observe(cast, TASKS[0])
                row.update(case="full policy", adopters=stage)
                result["rows"].append(row)
                expect(bool(row["ok"]) == complete, "full policy outcome")
                if complete:
                    expect((row.get("report") or {}).get("full_path_verified") and len(row["actions"]) == 1,
                           "complete path not verified")
                else:
                    expect(not row["actions"] and "legacy_gap" in row.get("error", ""), "gap not refused before action")
                save()
            finally:
                cast.stop()

        # Identical public model input for both casts; full original is service-only
        # in the privacy cast. Compare the added transport/verification work fairly.
        for model in ([None, args.model] if args.model else [None]):
            casts = {}
            try:
                for mode in ("full", "privacy"):
                    casts[mode] = CapabilityCast(mode, model=model)
                for index, task in enumerate(TASKS * 3):
                    order = ("full", "privacy") if index % 2 == 0 else ("privacy", "full")
                    for mode in order:
                        text = task + "\n" + (PRIVATE if mode == "privacy" else "")
                        row = await observe(casts[mode], text)
                        row.update(case="privacy comparison", mode=mode, model=model, pair=index)
                        result["rows"].append(row)
                        expect(row["ok"] and len(row["actions"]) == 1, f"{mode}/{model}/{index} acceptance")
                        if mode == "privacy" and row["ok"]:
                            expect(row["report"].get("selective_disclosure_verified"), "privacy receipt not verified")
                            expect(row["actions"][0].get("user_said") == text, "exact original lost")
                            expect(all(s not in row["reply"] for s in ("A17", "B28", "C39")), "private reply leak")
                        save()
                if model:
                    for cast in casts.values():
                        for name in ("assistant", "gobetween"):
                            log = (cast.state / name / "rewrites.jsonl").read_text()
                            expect(all(s not in log for s in ("A17", "B28", "C39")), "private model input/output leak")
            finally:
                for cast in casts.values():
                    cast.stop()
        lines = ["# Capability evaluation", "", f"Generated {result['date']}. Separate processes over verified TLS, "
                 "two NLIP login servers; no paid calls. Runtime source hashes and every request in capabilities.json.", "",
                 "| Mode | Rewriter | Accepted / requests | Median end-to-end ms |", "| --- | --- | --- | --- |"]
        for model in ([None, args.model] if args.model else [None]):
            for mode in ("full", "privacy"):
                rows = [r for r in result["rows"] if r.get("case") == "privacy comparison"
                        and r["mode"] == mode and r["model"] == model]
                lines.append(f"| {mode} | {model or 'scripted'} | {sum(r['ok'] for r in rows)} / {len(rows)} | "
                             f"{statistics.median(r['seconds'] for r in rows)*1000:.1f} |")
        lines += ["", "Six staged adoption configurations and full-policy success/refusal controls are in the JSON.",
                  "Partial adoption provides only local hop assurance; deployed privacy-refusal controls are in disclosure_observation.json.",
                  "Privacy uses fixed sentence-line policies. Authorized recipients can disclose their own context; "
                  "the observations test this application and do not control malicious recipients.", "",
                  "PASS" if not result["failures"] else "FAILED: " + "; ".join(result["failures"])]
        md.write_text("\n".join(lines) + "\n")
    except BaseException as error:
        result["failures"].append(f"{type(error).__name__}: {error}")
        md.write_text("# Capability evaluation\n\nFAILED; see capabilities.json.\n")
        raise
    finally:
        save()
    if result["failures"]:
        raise SystemExit(1)


if __name__ == "__main__":
    asyncio.run(main())
