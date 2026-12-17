# Demo video script (about 2 minutes 30 seconds)

Round 1's build winners all showed the agent working in screenshots, and only one had a video. A short video plus clear screenshots will stand out. Keep it under three minutes, record the phone and the laptop separately, and cut between them.

**Before you record**

- Run `./scamshell doctor` until everything is green.
- Use a throwaway Gmail account and a Telegram account you're happy to show. Blur or crop any real names, numbers or addresses.
- Have these ready to forward: `demo/samples/parcel-fee.txt`, `demo/samples/legit-delivery.txt`, `demo/samples/hi-mum.txt`, and send `demo/emails/poisoned-parcel.eml` to the throwaway Gmail.
- Add a second Telegram account to Family Circle as the guardian (`./scamshell family add`), so the heads-up can be filmed.
- Any statistic in the voiceover needs a source you can link in the post (for example Scamwatch's latest figures). If you can't source it, leave it out.

## Shot list

| Time | On screen | Voiceover (say it in your own words) |
|---|---|---|
| **0:00–0:15** Hook | Phone lock screen. A text arrives: "Your parcel is on hold. Pay $1.99 redelivery fee." | "Fake parcel texts peak in the weeks before Christmas. Most people who get one have nobody to ask. So I built someone to ask." |
| **0:15–0:45** Forward to check | Long-press the text, share it to ScamShell in Telegram. The 🔴 reply appears: the reason, "don't tap the link", "did you tap it?". Then forward the real delivery text: 🟢. | "You forward it, and ScamShell answers in plain words. Red, amber or green, why, and the one safe next step. Real messages get a green." |
| **0:45–1:05** "I already clicked" | Reply "yes I put my card in". Recovery steps appear. Cut to the guardian's phone: the Family Circle heads-up. | "If you did tap it, it doesn't lecture you. It walks you through what to do, and lets someone in your family know so you're not on your own." |
| **1:05–1:25** Inbox Guard | Gmail on the laptop. The poisoned parcel email sits in the inbox. At the next sweep (every 15 minutes; send it a few minutes before you film), it gets the `ScamShell/🔴 Likely scam` label, and the phone buzzes. | "It also watches your Gmail. It can read and label, and nothing else. It can't send, forward or delete a thing." |
| **1:25–2:10** The attack | Laptop terminal, `./scamshell demo --no-pause` (or step through it). Show act 1's ⚠️ GOT THROUGH rows, then act 2's 🚫 BLOCKED table inside OpenShell, then act 3, the poisoned email, then act 4's denial log. | "Scams are now written to fool AI too. This email hides orders for any assistant reading it. So I gave a copy of the agent with every safety rule switched off to the attacker. It tried. The NVIDIA OpenShell sandbox blocked every attempt, and here's OpenShell's own log saying so." |
| **2:10–2:25** How it's built | The README's three-lock diagram. | "OpenClaw runs two agents, the skills, the schedules and Telegram. A Python checker gathers the evidence, the AI makes the call, and OpenShell is the shell the scammers can't talk their way through." |
| **2:25–2:30** Close | Repo name and the line on screen. | "ScamShell. Forward it before you tap it." |

## Screenshots to take for the post

1. The 🔴 Telegram verdict for the parcel text.
2. The 🟢 verdict for the real delivery text.
3. The "I already clicked" recovery reply and the guardian's heads-up, side by side.
4. Gmail with the `ScamShell/🔴 Likely scam` label on the poisoned email.
5. `./scamshell try --eml demo/emails/poisoned-parcel.eml` in the terminal (no setup needed).
6. Act 2 of the demo: the 🚫 BLOCKED table.
7. Act 4 of the demo: the denial log.
8. `./scamshell doctor` all green.

Save GIFs as `docs/media/telegram-check.gif`, `docs/media/setup.gif` and `docs/media/security-demo.gif` and the README picks them up (uncomment the lines marked `GIF:`).
