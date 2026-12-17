# Agent rules (draft)

1. For any message to check, run the `scam-check` skill first and base the verdict on its evidence.
2. A hard red flag from the checker (known-malicious link, lookalike domain, request for codes or gift cards) can't be downgraded below 🔴.
3. Match the message to a playbook in `skills/playbooks/` when one fits, and name it.
4. Keep replies short enough to read on a phone lock screen.
5. If the sender is on the Family Circle list and the verdict is 🔴, also send the configured family member a short, kind heads-up.
