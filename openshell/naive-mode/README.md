# Naive mode (red-team demo only)

`./scamshell demo` adds a demo agent, `scamshell_redteam`, with ScamShell's rules removed
(lock 1 off). It keeps OpenClaw's tool policy (lock 2: no web tools, because those run on
the gateway host outside the sandbox) and the same OpenShell sandbox and policy as the
real agents (lock 3). It has no chat binding and never gets your Gmail token. For the Gmail attacks it gets a
made-up token under Inbox Guard's exact read-and-label rules (`openshell/providers/demo-gmail.yaml`),
so a refused send or delete is OpenShell's Gmail rule at work, not a missing route.

Files:
- `demo/security/redteam.template.json5`: the agent's settings
- `demo/security/workspace-redteam/`: its rule-free SOUL.md and AGENTS.md
- `demo/security/probe.py`: the harmless attack list it runs inside the sandbox
- `openshell/providers/demo-gmail.yaml`: the dummy Gmail token's profile, a copy of Inbox Guard's rules
- `demo/security/remove-redteam.json5`: takes it out again (`./scamshell demo --remove`)
- `scripts/denials.py`: turns `openshell logs <sandbox> --source sandbox` into plain lines

The point: show that the sandbox blocks sending data out, sending or deleting mail and
rewriting the agent's rules, even when the model is talked into trying. Never point this
agent at real mail.
