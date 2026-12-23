# Checking Inbox Guard's rules

`openshell-prover` comes with OpenShell (I used 0.1.12). You give it a sandbox's rules and a limit, and it looks for anything the rules allow that goes past the limit. It works without any keys or a running sandbox.

```bash
cd openshell/prover
openshell-prover check inbox-guard.yaml --boundary read-and-label-only.yaml
# result: within_boundary

openshell-prover check inbox-guard-with-send.yaml --boundary read-and-label-only.yaml
# result: exceeds_boundary (it found POST /gmail/v1/users/me/messages/send)
```

- `inbox-guard.yaml`: the real rules, copied from my running sandbox
- `read-and-label-only.yaml`: the limit, which is reading and labelling Gmail
- `inbox-guard-with-send.yaml`: a copy that's allowed to send email, broken on purpose

If you've set up Gmail, you can check your own Inbox Guard:

```bash
openshell sandbox get inbox-guard --policy-only > my-rules.yaml
openshell-prover check my-rules.yaml --boundary read-and-label-only.yaml
```

The prover only reads the rules. To see OpenShell enforce them, run `./scamshell demo` from the main folder.
