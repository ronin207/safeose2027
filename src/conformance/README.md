# Shared conformance tests

The `v1/` specification and vectors, and `independent-node/` checker, moved here
unchanged on 26 November 2026. Paths in their frozen text refer to the earlier
layout: prefix `conformance/`, `evaluation/` and `nlip_trail/` with `src/`.
Historical evidence locations are mapped in `../../archive/README.md`.

From the repository root:

```sh
.venv/bin/python src/conformance/v1/check_static.py
node src/conformance/independent-node/check.mjs
node --test src/conformance/independent-node/check.test.mjs
```

Both implementations read the same 348 static vectors. This does not establish
live-server interoperability or exhaustive protocol correctness. No exporter was
run against the retained v1 files during relocation.
