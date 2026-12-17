# Checker results

These numbers measure the **deterministic checker only** (`skills/scam-check/scripts/scamcheck`), with no AI model and no live lookups. In ScamShell the model reads every message as well and may raise the verdict, so real-world catch rates should be higher than the first-run number below. We haven't measured the combined system yet.

## The sets

All messages are invented by the ScamShell authors. None are real messages, and scam links use reserved `.example` domains (plus one made-up `.top` address).

| File | Messages | Scams | Legit | How it was used |
|---|---|---|---|---|
| `dataset.jsonl` | 63 (60 texts + 3 emails) | 38 | 25 | Development set. Rules were written and tuned against it. |
| `holdout.jsonl` | 20 | 10 | 10 | Written before tuning, then used for tuning after its first run. |
| `blind.jsonl` | 20 | 10 | 10 | Written after the checker was finished, run once, then used for tuning. |

The legit messages deliberately include the hard cases: real-style bank and Google texts that say "never share this code", bank warnings about "safe account" scams, legitimate toll and tax reminders, refunds, newsletters with hidden preview text, and friends asking for $20.

## Scoring

- A scam counts as **caught** if the floor is 🔴 or 🟡.
- A legit message counts as a **false alarm** if the floor is 🔴 or 🟡.

## First runs (before tuning on that set)

| Set | Scams caught | Of which 🔴 | False alarms |
|---|---|---|---|
| `holdout.jsonl` | 8 of 10 | 4 | 1 of 10 |
| `blind.jsonl` | 7 of 10 | 4 | 0 of 10 |

Misses on the blind set were a "Hi Dad" text with unusual wording ("phone smashed, using a mate's one"), an HMRC rebate using the word "rebate" instead of "refund", and a Christmas "customs fee" text. The holdout false alarm was a real Microsoft code text that matched an over-broad tech-support pattern. Each miss led to a narrower or new rule, and the fix was checked against all three sets.

## After tuning (current)

```
python3 eval/run_eval.py eval/dataset.jsonl eval/holdout.jsonl eval/blind.jsonl
```

| Set | Scams caught | Of which 🔴 | False alarms |
|---|---|---|---|
| `dataset.jsonl` | 38 of 38 | 22 | 0 of 25 |
| `holdout.jsonl` | 10 of 10 | 6 | 0 of 10 |
| `blind.jsonl` | 10 of 10 | 6 | 0 of 10 |

## Caveats

- Every set has now been used for tuning, so these after-tuning numbers overstate performance on new messages. The first-run numbers are the fairer guide. A fresh unseen set should be written for each release.
- 103 messages is small. The sets lean towards scams common in Australia, the US and the UK.
- Many scams land on 🟡 rather than 🔴. That's by design: the checker only goes 🔴 on its own when the evidence is strong, and the model decides the rest.
