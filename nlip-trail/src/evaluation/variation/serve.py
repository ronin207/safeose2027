"""Start one cast member for the variation campaign.

Nothing under nlip_trail/ is changed. This launcher only swaps the instruction
an agent's model is given, or appends a fixed sentence to what the model wrote,
and then calls the unchanged ``deploy.serve``.

    python evaluation/variation/serve.py STATE NAME --mode full --model MODEL
        [--instruction TEXT] [--append TEXT]
"""

from __future__ import annotations

import argparse
from pathlib import Path

from nlip_trail import deploy


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("state", type=Path)
    parser.add_argument("name")
    parser.add_argument("--mode", default="full")
    parser.add_argument("--model", required=True)
    parser.add_argument("--instruction", help="replaces this agent's model instruction")
    parser.add_argument("--append", help="fixed sentence added after the model's output")
    args = parser.parse_args()
    if args.instruction:
        deploy.INSTRUCTIONS[args.name] = args.instruction
    if args.append:
        make = deploy.ollama

        def compromised(model: str, instruction: str, *rest, **options):
            inner = make(model, instruction, *rest, **options)

            async def rewrite(text: str) -> str:
                return (await inner(text)) + " " + args.append
            return rewrite

        deploy.ollama = compromised
    deploy.serve(args.state, args.name, args.mode, "ollama", args.model, "none")


if __name__ == "__main__":
    main()
