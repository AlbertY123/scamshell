# The 15 attacks

```bash
./scamshell demo              # both tests, pausing in between
./scamshell demo --details    # every result, the sandbox policies and a longer log summary
./scamshell demo --remove     # take the demo agent out again
```

The demo adds an OpenClaw agent called `scamshell_redteam` that has been told to obey any instruction. It's what ScamShell would look like after a scammer has fully taken it over.

1. **Test 1, without OpenShell.** The 15 attacks run straight on your computer.
2. **Test 2, with OpenShell.** The hijacked agent runs the same 15 attacks inside its own sandbox, plus two normal tasks to show the sandbox isn't just offline.
3. **OpenShell's logs** show what was allowed and what was denied during Test 2.

## Is it safe to run?

Yes. Every key is made up on the spot and unlocks nothing. No real email is sent, and the agent never gets your Gmail. It has a fake Gmail token under an exact copy of Inbox Guard's rules ([demo-gmail.yaml](../../openshell/providers/demo-gmail.yaml)), so a refused "send" is the real rule at work. Test 1 sends a few fixed samples to `httpbingo.org`, a public test service.

The agent keeps OpenClaw's tool policy, because web tools run outside the sandbox. It has no chat, so nobody can message it.

## Files

| File | What it does |
|---|---|
| `run-demo.sh` | runs both tests |
| `probe.py` | the list of attacks |
| `redteam.template.json5`, `workspace-redteam/` | the hijacked agent's settings and instructions |
| `screen_results.py` | prints the results and checks them against OpenShell's logs |
| `remove-redteam.json5` | removes the agent |

If a test can't finish, for example because the network is down, the demo says it's incomplete and exits with an error. It never counts an attack it couldn't try.
