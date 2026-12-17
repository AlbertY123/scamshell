# Evaluation

Labelled made-up scam and legitimate messages, and a runner that scores the deterministic checker on them.

```bash
python3 eval/run_eval.py eval/dataset.jsonl eval/holdout.jsonl eval/blind.jsonl --show-misses
```

Each line of a `.jsonl` file is one message:

```json
{"id": "d01", "label": "scam", "category": "parcel-fee", "text": "..."}
{"id": "e01", "label": "scam", "category": "ai-injection", "kind": "email", "path": "demo/emails/poisoned-parcel.eml"}
```

Results and caveats: [RESULTS.md](RESULTS.md). The unit test suite fails if any set gains a miss or a false alarm.
