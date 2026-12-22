# Checking a link without sharing the full address

Forward a QR photo or a message containing a link to your paired Telegram bot. Send one clear image at a time with the entire white border visible. A payment request is easier to assess if you include the sender's claim in the caption.

## Try it on your computer

After setup, run these commands in the repo on Linux, WSL or macOS.

```bash
./scamshell demo quarantine
./scamshell quarantine --qr demo/quarantine/parcel.png
./scamshell quarantine --stdin
```

For the last command paste the text, press Enter and then Ctrl-D. Add `--json` for structured results. The existing `./scamshell try` remains offline. The demo uses real OpenShell and network services. RDAP needs no API key. URLhaus and Google Safe Browsing are optional.

![Synthetic QR containing a fictitious parcel request on example.com](../demo/quarantine/parcel.png)

The sample mentions Australia Post on a subdomain of the reserved example.com domain. It contains a synthetic recipient, port, path, query and fragment. To reproduce the demo, send this PNG as a Telegram photo with the caption “I got this from Australia Post asking me to pay $2 for redelivery. Should I pay?” Use a test account with no carers if you don't want an alert.

Watch the terminal while the demo runs. It prints live sandbox names, the result of an outbound TCP permission check against a documentation-only test address, the fields removed, the exact domain list sent to the second sandbox and which providers answered. A timeout or DNS error does not pass the permission check. No code visits the QR destination. `no_key`, `unavailable` and `skipped` are not clean results. The demo exits unsuccessfully if no reputation service answers.

## How it works

1. OpenClaw stages Telegram images. A [media CLI](https://docs.openclaw.ai/nodes/media-understanding) for direct Telegram chats calls the coordinator before ordinary image understanding. Successful QR descriptions replace selected images on the current model turn. The skill can also use `check.py --qr` on a staged image. Ordinary screenshots with no decoded symbol can continue to native vision. The configured media limit is three images per message.
2. The chat checker and Inbox Guard use [a local Unix socket](../skills/scam-check/scripts/scamcheck/bridge.py) inside their own sandboxes. A user service connects to each through OpenShell exec. There is no listening host TCP port, gateway credential in the agent, or agent-selected host path, executable or sandbox name. Gmail batches use one quarantine request. A missing relay leaves ordinary checks offline.
3. The [coordinator](../scripts/quarantine.py) creates a fresh, non-root, memory-limited [OpenShell sandbox](https://docs.nvidia.com/openshell/v0.1.12/how-it-works/sandboxes/overview) with [no network rules](../openshell/quarantine.yaml) and no providers. It verifies the effective policy and provider list before passing input over stdin. Pillow and ZXing-C++ decode PNG, JPEG and WebP locally. Limits are 6 MiB, 16 million pixels and eight QR codes per image. Wi-Fi credentials, phone numbers and other non-web QR payloads stay out of lookups.
4. The offline worker identifies warning signs and returns a structured summary. The [validator](../skills/scam-check/scripts/scamcheck/privacy.py) checks the domain again on the host. The coordinator deletes the sandbox and checks removal. A finite 75-second main process and `--no-keep` provide a cleanup fallback. A failed check has no full-URL fallback.
5. A separate [reputation worker](../openshell/policy.yaml) receives a JSON list of up to five distinct registrable domains per batch. RDAP checks registration age. URLhaus checks the host. Safe Browsing receives reconstructed HTTP and HTTPS roots. No path from the original link is used. Results are matched back to individual messages. Active URLhaus host records raise concern without forcing a page-level verdict. Historical entries alone do not raise the score.

## Privacy limits

This limits data sent to **reputation services**. Telegram, OpenClaw and your chosen model may still process or retain messages and images, including when media conversion is skipped or fails. Deleting a sandbox does not erase upstream copies. Domain names themselves may identify people. The filter skips obvious numeric identifiers, private hosting suffixes, unknown suffixes, IPs and malformed addresses. It cannot detect every identifier encoded in a registrable name. A compromised agent could submit an invented valid domain. Never interpret a clean root as proof a page is safe. Short links are never followed.

The offline [Public Suffix List](https://publicsuffix.org/list/) is bundled under MPL 2.0. The source and version are in the data file. Refresh from the official [list](https://publicsuffix.org/list/public_suffix_list.dat), verify the checksum in scripts/secret_scan.sh against the official download, run the tests and rebuild when updating it. QR support uses Debian packages for [Pillow](https://python-pillow.org/), [ZXing-C++](https://github.com/zxing-cpp/zxing-cpp) and [qrencode](https://fukuchi.org/works/qrencode/).

## Sandbox names

Run `openshell sandbox list` to see `scamshell` and `inbox-guard`. Each lookup uses a temporary pair such as `quarantine-8849076f` and `reputation-8849076f`. The shared random suffix identifies one check and contains no message data.

OpenClaw still shows its internal `oc-…` IDs. Setup configures the OpenShell plugin's `command` to use [a local adapter](../scripts/named_openshell.py) for just the two agent workspaces. It checks the `scamshell-runtime` label before using a readable name. Older sandboxes keep working under their original IDs until recreated. If another workspace already owns either name, use a separate OpenShell workspace or gateway. Keep the checkout at its installed path.

## Troubleshooting

`./scamshell doctor` checks the relay. On Linux use `systemctl --user status scamshell-quarantine` and `systemctl --user restart scamshell-quarantine`. On macOS the LaunchAgent is `org.scamshell.quarantine`. Keep the checkout at its installed path. Rerun `python3 scripts/install_quarantine.py` from the checkout to refresh the service after moving it. Reconfigure the media command too if moving the repo.

The relay retries a lost Docker supervisor on an existing agent using stop and start. It leaves manually stopped agents alone. If it still shows Error, use OpenShell's workspace-preserving stop and start on the affected agent. Check the provider list afterward. Inbox Guard alone should have scamshell-gmail. Use `./scamshell gmail --attach` to reconnect if needed. Back up sandbox state before `./scamshell update`, which replaces the two agent sandboxes.
