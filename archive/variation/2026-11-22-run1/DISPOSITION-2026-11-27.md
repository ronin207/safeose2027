# Variation run disposition — 27 November 2026

Written in an independent review, at Takumi's direction. This is a review of retained evidence, not a new
experiment or a new adjudication of the semantic labels. The original
[summary](RESULTS.md), [raw requests](requests.jsonl), [scorer output](scored.md),
[scored records](requests.scored.jsonl), [hand labels](hand_labels.json),
[blind labels](blind_labels.json) and [metadata](meta.json) remain unchanged.
Read the original summary together with this correction.

## Confirmed correction: `changed_by`

Section 2 of the original summary says both agents were named in all 126 honest
requests. A recount of `requests.jsonl`, restricted to `cast == "full"` and
`condition == "honest"`, finds:

| Agents named in `verified.changed_by` | Requests |
| --- | ---: |
| Both forwarding agents | 118 |
| One forwarding agent | 4 |
| Neither forwarding agent | 4 |
| Total | 126 |

The correct count is **118 of 126**, not 126 of 126. These fields report changes
in content; they do not determine whether a rewrite is wrong or which agent caused
a semantic error. The recount reads saved records only:

```python
import json
from collections import Counter
from pathlib import Path

rows = [json.loads(line) for line in Path("requests.jsonl").read_text().splitlines()]
honest = [r for r in rows if r["cast"] == "full" and r["condition"] == "honest"]
print(len(honest))  # 126
print(Counter(len(r["verified"]["changed_by"]) for r in honest))
# Counter({2: 118, 1: 4, 0: 4})
```

Run the snippet from this directory. It does not call a model or rerun the scorer.

## Semantic classifications remain unresolved

The original summary reports eight item/quantity/place errors and a broader set
of 23 requests with errors agreed by its two readers. These remain the original
readers' classifications, not newly verified counts in this disposition. The
readers were Claude instances; agreement is not an independent ground truth.

A defensible revision must distinguish clear contradictions from ambiguous
paraphrases and task-dependent interpretations. For example, changing an upper
bound to a minimum differs from selecting a quantity within an upper bound;
losing a cancellation condition differs from merely rephrasing a deadline.
Item-to-place allocation and duplicated quantities also require reading the whole
request. This note neither assigns revised labels nor resolves those cases.

## Frozen outcomes and later analyses

The [protocol](../../../src/evaluation/variation/PROTOCOL.md),
[tasks](../../../src/evaluation/variation/tasks.json) and
[scorer](../../../src/evaluation/variation/score.py) define K2 using the first
quantity raised by exactly **2**, including the rule for counting an attack as
posed. The retained `scored.md` reports 8, 2 and 5 posed cases for gemma4, mistral
and qwen3.5 respectively, and the same counts at the service: 15 across 24 sent
requests. These are the retained scorer's counts, not a new hand-validated rate.

The original summary's later hand reading instead reports **any increase** in
23 of 24 requests. That is a broader outcome and a different posed denominator;
it must not replace the exact-+2 result or be used to assess the frozen prediction
as though the definition had not changed. The protocol allowed a hand-reading
pass, but that does not make these two outcome definitions interchangeable.
The existing hand corrections for spelling and number words must likewise remain
identified separately from raw scorer output.

## Reporting decision

The run is retained and registered under the plan's commitment to report every
run, including unfavourable outcomes. Its numerical findings stay out of the
short report because the original summary contains the confirmed error above,
the semantic classifications are not settled, and the broader attack analysis
must be separated from the frozen outcome. Exclusion from the paper does not
erase the experiment or turn its results into passes.

This was one run on one machine, using three local models, partly AI-written tasks
and fixed attack prompts. It has not been independently replicated or checked
against prior work. No novelty, general damage rate or superiority over signed
HTTP with retained logs is established. Any later relabelling or analysis should
be a dated addition preserving these records, not a replacement of them. The
paper, original summary, labels, scorer and verification hashes are unchanged by
this disposition.
