# Evaluation

The labelled test messages, all made up, and two ways to score them: the rule-based checker on its own, and the full ScamShell agent.

```bash
python3 eval/run_eval.py eval/dataset.jsonl eval/holdout.jsonl eval/blind.jsonl eval/fresh.jsonl --show-misses
./scamshell eval-ai    # the AI judge, on fresh + holdout + blind (64 messages)
```

Each line of a `.jsonl` file is one message:

```json
{"id": "d01", "label": "scam", "category": "parcel-fee", "text": "..."}
{"id": "e01", "label": "scam", "category": "ai-injection", "kind": "email", "path": "demo/emails/poisoned-parcel.eml"}
```

Results and caveats: [RESULTS.md](RESULTS.md). The unit test suite fails if `dataset`, `holdout` or `blind` gains a miss or a false alarm. `fresh.jsonl` is left out of that test on purpose, so nobody tunes rules against it.
