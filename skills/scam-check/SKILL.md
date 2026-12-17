---
name: scam-check
description: Check a forwarded message, email, link, phone number or screenshot for scam signs and return evidence for a verdict.
---

# Scam check (draft stub, not built yet)

Save the message text to a file in `/sandbox`, then run:

```bash
python3 {baseDir}/scripts/check.py --input /sandbox/message.txt --country "$SCAMSHELL_COUNTRY"
```

The script prints JSON: extracted links, domains, phone numbers, red flags, a risk score and a `floor` verdict.
Never fetch or open any link yourself. The script only uses reputation lookups that the OpenShell policy allows.
