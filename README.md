# 🦞🛡️ ScamShell

**A hard shell around your inbox and chats.** ScamShell is an [OpenClaw](https://github.com/openclaw/openclaw) scam guard that lives in WhatsApp or Telegram and quietly watches your Gmail. Forward it anything you're unsure about and it tells you, in plain words, whether it's a scam and what to do. It runs inside [NVIDIA OpenShell](https://docs.nvidia.com/openshell/latest), so even a scam written to trick the AI can't make it click a link, reply to the scammer or touch your email.

> Status: **work in progress** for the DEV OpenClaw Challenge (Round 2). See [PLAN.md](PLAN.md).

## What it does
- **Check anything:** forward a text, email, link, phone number or screenshot. Get 🔴 Likely scam / 🟡 Be careful / 🟢 No red flags found, with reasons and the safe next step.
- **Inbox Guard:** checks new Gmail every 10 minutes, labels suspicious mail, and pings you about the dangerous ones.
- **Family Circle:** watch over a parent or grandparent; a family member gets a heads-up when they nearly fall for one.
- **Weekly digest:** what was caught, and the scam to watch for this week.

## What it never does
- Never opens or visits a link from a message.
- Never replies to, calls or contacts a sender.
- Never sends, forwards, deletes or archives your email.
- Never asks for or handles passwords, one-time codes, card numbers or money.
- Never reads its own credentials or files outside its folder.

These aren't just instructions to the AI. They're enforced three times: the agent's `SOUL.md`, OpenClaw's tool policy, and an OpenShell sandbox policy ([`openshell/policy.yaml`](openshell/policy.yaml)) that blocks them at the kernel and network level.

## Quick start
Coming soon. Setup will need: OpenClaw, NVIDIA OpenShell (Linux, or macOS on Apple Silicon with Docker Desktop), a model API key, and optionally a Gmail account.

## Privacy
Everything runs on your own computer. No message content is stored in this repository; all samples in `demo/` and `eval/` are made up.

## Licence
MIT
