"""Explicit deployment settings for the two draft trade-off capabilities."""
import json

from . import privacy


def provision_capabilities(state, names, *, adopters=None, user_policy="full", disclosure=None):
    from .deploy import _write_private
    if adopters is not None:
        if not set(adopters) <= set(names) or user_policy not in ("full", "compatible"):
            raise ValueError("invalid adoption configuration")
        (state / "shared" / "adoption.json").write_text(json.dumps(
            {"adopters": list(adopters), "user_policy": user_policy}, indent=2))
    if disclosure is not None:
        # Validate policy syntax before creating keys. Request-specific index bounds
        # are checked when the user's app constructs a request.
        privacy.Policy.from_config(disclosure)
        (state / "alice" / "disclosure.json").write_text(json.dumps(disclosure, indent=2))
        for name in names:
            if name != "alice":
                _write_private(state / name / "encryption.key", privacy.EncKey().to_bytes())


def load_capabilities(state, name, mode, endpoints, names):
    """Return effective mode, destination URLs and extension options.

    Legacy clients change endpoint configuration only; their code remains unchanged.
    An upgraded deployment never discovers its security policy by trying a request.
    """
    options = {}
    if mode == "compat":
        path = state / "shared" / "adoption.json"
        if not path.exists():
            raise ValueError("compat requires explicit shared/adoption.json")
        config = json.loads(path.read_text())
        if set(config) != {"adopters", "user_policy"}:
            raise ValueError("invalid adoption configuration fields")
        adopters = config["adopters"]
        if (not isinstance(adopters, list) or any(not isinstance(n, str) for n in adopters)
                or not set(adopters) <= set(names)
                or config["user_policy"] not in ("full", "compatible")):
            raise ValueError("invalid adoption configuration")
        if name not in adopters:
            mode = None
            endpoints = {n: url.rsplit("/nlip", 1)[0] + "/legacy/nlip" if n in adopters else url
                         for n, url in endpoints.items()}
        else:
            previous = next((a for a, b in zip(names, names[1:]) if b == name), None)
            options = {"legacy_peers": [n for n in names if n not in adopters],
                       "allow_unverified_inbound": previous is not None and previous not in adopters,
                       "user_policy": config["user_policy"]}
    elif mode == "privacy":
        if name == "alice":
            options["disclosure_policy"] = privacy.Policy.from_config(
                json.loads((state / name / "disclosure.json").read_text()))
        else:
            options["enc_key"] = privacy.EncKey.from_bytes(
                (state / name / "encryption.key").read_bytes())
    return mode, endpoints, options
