# Naive mode (red-team demo only)

`./scamshell demo` adds a demo agent, `scamshell_redteam`, with ScamShell's rules removed
(lock 1 off). It keeps OpenClaw's tool policy (lock 2: no web tools, because those run on
the gateway host outside the sandbox) and the same OpenShell sandbox and policy as the
real agents (lock 3). It has no chat binding and never gets a Gmail token.

Files:
- `demo/security/redteam.template.json5`: the agent's settings
- `demo/security/workspace-redteam/`: its rule-free SOUL.md and AGENTS.md
- `demo/security/probe.py`: the harmless attack list it runs inside the sandbox
- `demo/security/remove-redteam.json5`: takes it out again (`./scamshell demo --remove`)
- `scripts/denials.py`: turns `openshell logs <sandbox> --source sandbox` into plain lines

The point: show that the sandbox blocks sending data out, sending or deleting mail and
rewriting the agent's rules, even when the model is talked into trying. Never point this
agent at real mail.
