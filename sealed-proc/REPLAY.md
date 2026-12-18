# Hidden audit set and verifiable replay

Implementation: [audit/split.py](audit/split.py), [audit/controller.py](audit/controller.py).
Demonstration: `python3 audit/demo.py`; every submission is appended to `audit/ledger.jsonl`.

---

## 1. Why split

A single visible test set cannot distinguish "the model improved" from "the model was tuned
against the test set". The audit set is the hospital's, not the developer's: it is held by the
controller, and the developer never sees its items or its labels.

| Set | Items | Who sees items | Who sees labels |
|---|---|---|---|
| dev | 61 | developer | developer (published) |
| hidden | 42 | controller only | controller only |

`audit/hidden_labels.csv` sits outside every directory mounted as `/input`; the split script
asserts this.

---

## 2. What a submission record contains

```json
{"submission": "...", "split": "hidden", "model": "sha256:...", "task": "sha256:...",
 "result": {"status": "succeeded", "closure": {"digest": "sha256:...", "layers": {...}},
            "coverage": 1.0},
 "metrics": {"n": 42, "accuracy": ..., "qwk": ..., "sensitivity": ..., "specificity": ...},
 "predictions_digest": "sha256:..."}
```

Four identities are bound to every result: the **model** digest, the **task** digest (items +
labels), the **execution closure** digest, and the **predictions** digest. A metric without all
four is not reproducible.

---

## 3. Replay is a verdict, not a re-run

`replay()` re-executes and then compares the closure *before* comparing anything else:

| Verdict | Meaning |
|---|---|
| `LIKE_FOR_LIKE` | closure identical, predictions digest identical — the result reproduces |
| `DIVERGED` | closure identical, predictions differ — a real reproducibility failure |
| `NOT_COMPARABLE` | closure differs — the run is *not* a replay, whatever the numbers say |
| `FAILED` | the replay run itself failed |

`NOT_COMPARABLE` is the important one. Changing one sandbox rule is enough to move the
`environment` layer, and the controller then refuses to treat the second run as evidence about
the first.

---

## 4. Demonstration output

```
dev submit:  n=61 acc=0.3443 qwk=0.1339 sens=0.8158 spec=0.4348   closure 0eaf26c
replay dev:  LIKE_FOR_LIKE          predictions 94aeb991...
hidden submit: n=42 acc=0.3810 qwk=0.0629 sens=0.6154 spec=0.4375
replay hidden (same env): LIKE_FOR_LIKE   predictions 00013c27...
replay hidden (+1 sandbox rule): NOT_COMPARABLE
```

---

## 5. What this does not do

1. **No cryptographic access control on the hidden set.** It is protected by file location and
   by the controller being trusted, not by encryption or by a separate machine. Anyone with
   shell access to this directory can read it.
2. **No deterrent against a model that memorises the dev set.** The hidden set detects
   overfitting to dev only in so far as the two splits differ.
3. **Same host, same platform.** Replay across machines is not attempted; closures would differ
   on `environment` by construction, and that would be the correct verdict.
4. **The ledger is append-only by convention, not by mechanism.** Nothing prevents rewriting
   `ledger.jsonl`; a hash chain over records would be the next step if the ledger is to be
   evidence.
