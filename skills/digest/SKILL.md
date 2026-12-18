---
name: digest
description: Write the weekly ScamShell digest (checks done, scams caught, one scam to watch for). Runs every Sunday evening, or when someone asks for "digest".
---

# Weekly digest

```bash
python3 /usr/local/lib/scamshell/skills/scam-check/scripts/memory.py digest --days 7
```

It prints counts only: `checks`, `red`, `amber`, `green`, `top_scams`, `people_helped`,
`times_someone_had_already_acted` and `watch_for` (a scam type and a one-line tip). No message
content is stored, so there is none to quote.

Turn it into a short, warm message. Use this shape and leave out any line that would be zero:

```
🛡️ Your ScamShell week

12 messages checked · 3 likely scams · 2 to be careful with
Most common: fake parcel fees (2)
Once, someone had already tapped a link, and got the recovery steps straight away.

👀 Watch for this week: "Hi Mum, new number" messages. Call the old number before sending any money.
```

- Name scam types in plain words (`parcel-fee` → "fake parcel fees", `hi-mum` → "Hi Mum scams").
- If `checks` is 0, send two lines: that nothing was forwarded this week, and the watch-for tip.
- Never invent numbers. Only use what the script printed.
