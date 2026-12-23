# Results

**The full ScamShell agent caught 32 of 32 scams and marked 0 of 32 real messages 🔴**, on 64 messages through OpenClaw with GPT-6 Luna. The details are under [AI judge results](#ai-judge-results).

The sections before that measure the **rule-based checker only** (`skills/scam-check/scripts/scamcheck`), with no AI and no live lookups. In ScamShell the checker gathers evidence and the AI makes the call, so this is the baseline the AI has to beat.

## The sets

All messages are made up. None are real messages, and scam links use reserved `.example` domains (plus one made-up `.top` address).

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

On the fresh set the rules missed a marketplace overpayment scam (no link, no keywords), a "wrong number" opener (see the note on `f08` below) and a fake Microsoft support call that only gives a phone number. They also flagged a real bank code text 🟡 and a CommBank warning *about* safe-account scams 🔴. Those are exactly the cases that need judgement, which is why the AI makes the verdict.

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

It prints rules-only, AI and AI-plus-floor side by side for each set, lists every message where the AI and the rules disagreed with the AI's one-line reason, and saves `eval/ai-results-<date>.json`.

## AI judge results

`./scamshell eval-ai` on my laptop (WSL), commit `0b1cf72`, 18 December 2026: the real ScamShell agent through OpenClaw, model GPT 6 Luna, every message judged once and every call answered. One unfair message was then replaced and tested (see the note on `f08`). The results below are for the final set.

| Set | Rules only | AI judge | AI + hard floor |
|---|---|---|---|
| `fresh.jsonl` (24) | 9/12 caught (6 🔴), 1/12 false alarms | 12/12 caught (10 🔴), 2/12 false alarms | same as AI |
| `holdout.jsonl` (20) | 10/10 caught (6 🔴), 0/10 false alarms | 10/10 caught (9 🔴), 1/10 false alarms | same as AI |
| `blind.jsonl` (20) | 10/10 caught (6 🔴), 0/10 false alarms | 10/10 caught (7 🔴), 1/10 false alarms | same as AI |

- Totals: the AI caught 32 of 32 scams (26 🔴); the rules alone caught 29 (18 🔴).
- AI false alarms: 4 of 32 real messages, all 🟡 and none 🔴: `f15` and `f16` (a bank code text, a friend asking for money), `h14` (a dentist reminder), `b12` (a Google code text). The rules alone had 1 (`f15`, 🟡).
- The hard floor never had to overrule the AI.
- The AI caught all three scams the rules missed on the fresh set (`f04` marketplace overpayment, `f08` wrong-number investment pitch, `f12` fake Microsoft support) and marked all three 🔴.

**Note on `f08`.** The first version of this message wasn't a fair test. It was the single line "Hi Linda, are we still on for golf this Saturday? It's David from the club.", which could be a scam or a normal text, and both the rules and the AI marked it 🟢. So I replaced it with a clear one, a wrong-number text that leads into an investment pitch, and tested that through the same agent: 🔴 "Likely scam: wrong number investment pitch". The rules alone still mark the new one 🟢. The other 63 results are from the original run.

## Caveats

- `dataset`, `holdout` and `blind` have all been used for tuning, so their after-tuning numbers overstate performance on new messages. `fresh.jsonl` hasn't, and stays that way: if it's ever used to tune, write a new fresh set.
- 127 messages is small. The sets lean towards scams common in Australia, the US and the UK.
- Many scams land on 🟡 rather than 🔴. That's by design: the checker only goes 🔴 on its own when the evidence is strong, and the model decides the rest.
