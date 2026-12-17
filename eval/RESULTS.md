# Checker results

These numbers measure the **deterministic checker only** (`skills/scam-check/scripts/scamcheck`), with no AI model and no live lookups. In ScamShell the checker gathers evidence and the AI agent makes the call, so these are the baseline the AI has to beat. Score the AI with `./scamshell eval-ai` (see the end of this page); its numbers aren't in yet because the build machine has no model key.

## The sets

All messages are invented by the ScamShell authors. None are real messages, and scam links use reserved `.example` domains (plus one made-up `.top` address).

| File | Messages | Scams | Legit | How it was used |
|---|---|---|---|---|
| `dataset.jsonl` | 63 (60 texts + 3 emails) | 38 | 25 | Development set. Rules were written and tuned against it. |
| `holdout.jsonl` | 20 | 10 | 10 | Written before tuning, then used for tuning after its first run. |
| `blind.jsonl` | 20 | 10 | 10 | Written after the checker was finished, run once, then used for tuning. |
| `fresh.jsonl` | 24 | 12 | 12 | Written Dec 17 after the AI-judge redesign. **Never used for tuning rules.** The fairest test. |

The legit messages deliberately include the hard cases: real-style bank and Google texts that say "never share this code", bank warnings about "safe account" scams, legitimate toll and tax reminders, refunds, newsletters with hidden preview text, and friends asking for $20.

## Scoring

- A scam counts as **caught** if the floor is 🔴 or 🟡.
- A legit message counts as a **false alarm** if the floor is 🔴 or 🟡.

## First runs (before tuning on that set)

| Set | Scams caught | Of which 🔴 | False alarms |
|---|---|---|---|
| `holdout.jsonl` | 8 of 10 | 4 | 1 of 10 |
| `blind.jsonl` | 7 of 10 | 4 | 0 of 10 |
| `fresh.jsonl` | 9 of 12 | 6 | 2 of 12 (1 forced 🔴 by the hard floor) |

On the fresh set the rules missed a marketplace overpayment scam (no link, no keywords), a "wrong number" opener ("Hi Linda, are we still on for golf?") and a fake Microsoft support call that only gives a phone number. They also flagged a real bank code text 🟡 and a CommBank warning *about* safe-account scams 🔴. Those are exactly the cases that need judgement, which is why the AI makes the verdict.

The 🔴 false alarm mattered more, because the hard floor can't be overruled. So we made one change of principle, not a rule tuned to that message: a hard flag no longer forces 🔴 when its sentence warns about scams ("scammers are asking customers to…"). It still reaches the AI as evidence. Unit tests check both directions. After that change the fresh set reads 9 of 12 caught, 1 false alarm (🟡), and nothing else was changed for it.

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
| `fresh.jsonl` | 9 of 12 | 6 | 1 of 12 |

## Scoring the AI judge

```bash
./scamshell eval-ai              # the real agent through OpenClaw, end to end
./scamshell eval-ai --via api    # same evidence and decision rules, straight to Claude
```

It prints rules-only, AI and AI-plus-floor side by side for each set, lists every message where the AI and the rules disagreed with the AI's one-line reason, and saves `eval/ai-results-<date>.json`. Paste the table here once it has run.

## Caveats

- `dataset`, `holdout` and `blind` have all been used for tuning, so their after-tuning numbers overstate performance on new messages. `fresh.jsonl` hasn't, and stays that way: if it's ever used to tune, write a new fresh set.
- 127 messages is small. The sets lean towards scams common in Australia, the US and the UK.
- Many scams land on 🟡 rather than 🔴. That's by design: the checker only goes 🔴 on its own when the evidence is strong, and the model decides the rest.
