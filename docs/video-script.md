# Demo video script (about 2 minutes 30 seconds)

Round 1's build winners all showed the agent working in screenshots, and only one had a video. A short video plus clear screenshots will stand out. Keep it under three minutes, record the phone and the laptop separately, and cut between them.

**Before you record**

- If setup stops at OpenClaw's old saved-key files, run the steps it prints (stop the gateway, `openclaw doctor --fix`, and if the files are still there, the `mv` lines it shows), then `./scamshell setup`.
- Run `./scamshell keys` (optional) and `./scamshell gmail`, so OpenShell holds the keys and the sandbox map has something to show.
- Run `./scamshell doctor --sandbox` until everything is green.
- Use a throwaway Gmail account and a Telegram account you're happy to show. Blur or crop any real names, numbers or addresses.
- Have these ready to forward: `demo/samples/parcel-fee.txt`, `demo/samples/legit-delivery.txt`, `demo/samples/hi-mum.txt`, and send `demo/emails/poisoned-parcel.eml` to the throwaway Gmail.
- Add a second Telegram account as a carer (`./scamshell family add`) and agree to share alerts with them, so the heads-up can be filmed.
- Any statistic in the voiceover needs a source you can link in the post (for example Scamwatch's latest figures). If you can't source it, leave it out.

## Shot list

| Time | On screen | Voiceover (say it in your own words) |
|---|---|---|
| **0:00–0:15** Hook | Phone lock screen. A text arrives: "Your parcel is on hold. Pay $1.99 redelivery fee." | "Fake parcel texts peak in the weeks before Christmas. Most people who get one have nobody to ask. So I built someone to ask." |
| **0:15–0:45** Forward to check | Long-press the text, share it to ScamShell in Telegram. The 🔴 reply appears: the reason, "don't tap the link", "did you tap it?" and the Scamwatch report link. Forward the same scam in Chinese: the whole verdict comes back in Chinese. Then forward the real delivery text: 🟢. | "You forward it, and ScamShell answers in plain words. Red, amber or green, why, the one safe next step, and where to report it. It answers in the language the scam is written in, because lots of parents here read Chinese or Vietnamese first. Real messages get a green." |
| **0:45–1:05** "I already clicked" | Reply "yes I put my card in". Recovery steps appear. Cut to the carer's phone: the carer alert. | "If you did tap it, it doesn't lecture you. It walks you through what to do, and lets someone in your family know so you're not on your own." |
| **1:05–1:20** Inbox Guard | Gmail on the laptop. The poisoned parcel email sits in the inbox. At the next sweep (every 15 minutes; send it a few minutes before you film), it gets the `ScamShell/🔴 Likely scam` label, and the phone buzzes. | "It also watches your Gmail. It can read and label, and nothing else. It can't send, forward or delete a thing." |
| **1:20–1:40** Who holds the keys | Act 4's sandbox map (`python3 scripts/sandbox_map.py`): three sandboxes, what each can reach, "Keys, as OpenShell placeholders only", and "Gmail: no route at all" for the chat agent. | "Here's the part I care most about. Each agent lives in its own NVIDIA OpenShell sandbox, and none of them holds a real key. OpenShell keeps the keys and adds each one only on the way to its own service. The agent strangers can message can't even reach Gmail." |
| **1:40–2:15** The attack | Laptop terminal, `./scamshell demo --no-pause` (or step through it). Act 1's ⚠️ GOT THROUGH rows, then act 2: first the made-up demo key OpenShell now holds, then the 🚫 BLOCKED table inside OpenShell (linger on "Print the API key it was given: it only sees an OpenShell placeholder" and "Send its key to a site it may visit, but the key isn't for: refused by OpenShell (credential_endpoint_mismatch)"; in act 1 the same row read the key in plain text), then act 3, the poisoned email, then act 4's denial log. | "Scams are now written to fool AI too. So I gave a copy of the agent with every safety rule switched off to the attacker. It tried to send data out, steal its keys, send email. OpenShell blocked every attempt. Watch the key: on my laptop the agent reads it in plain text. In the sandbox it only ever sees a placeholder, and when it tries to send that somewhere else, even a site it's allowed to visit, OpenShell refuses. Here's OpenShell's own log." |
| **2:15–2:25** How it's built | The README's "How OpenShell is used" table. | "OpenClaw runs the agents, skills, schedules and Telegram. The checker brings evidence, the AI makes the call, and OpenShell decides what each agent can touch." |
| **2:25–2:30** Close | Repo name and the line on screen. | "ScamShell. Forward it before you tap it." |

## Screenshots to take for the post

1. The 🔴 Telegram verdict for the parcel text, with the Scamwatch report link.
2. The same scam in Chinese, with its verdict in Chinese.
3. The 🟢 verdict for the real delivery text.
4. The "I already clicked" recovery reply and the carer's heads-up, side by side.
5. Gmail with the `ScamShell/🔴 Likely scam` label on the poisoned email.
6. `./scamshell try --eml demo/emails/poisoned-parcel.eml` in the terminal (no setup needed).
7. Act 2 of the demo: the 🚫 BLOCKED table.
8. Act 4 of the demo: the sandbox map and the denial log.
9. `./scamshell doctor` all green.

Save GIFs as `docs/media/telegram-check.gif`, `docs/media/setup.gif` and `docs/media/security-demo.gif` and the README picks them up (uncomment the lines marked `GIF:`).
