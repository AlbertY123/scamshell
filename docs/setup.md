# Setup help

The short version is one command:

```bash
curl -fsSL https://raw.githubusercontent.com/AlbertY123/scamshell/main/install.sh | bash
```

If something stops it, fix the line with the ✗ and run `./scamshell setup` again. It skips what's already done. You can run `./scamshell doctor` at any time to check everything, and it says how to fix what's broken.

- [What the wizard does](#what-the-wizard-does)
- [Windows](#windows)
- [GitHub Codespaces and containers](#github-codespaces-and-containers)
- [Mac](#mac)
- [AI keys](#ai-keys)
- [If you already use OpenClaw](#if-you-already-use-openclaw)
- [Common problems](#common-problems)
- [Running it without a keyboard](#running-it-without-a-keyboard)
- [Remove ScamShell](#remove-scamshell)

## What the wizard does

1. **Your computer:** checks Python, Docker and the Linux features OpenShell needs.
2. **OpenClaw:** installs it if it's missing and starts its background service.
3. **NVIDIA OpenShell:** installs it if it's missing, builds the sandbox image and adds OpenClaw's OpenShell plugin.
4. **Your country,** so the advice and report links fit where you live.
5. **ScamShell:** installs the two agents and applies the settings.
6. **AI model:** you paste an API key, and it sends a test question to make sure it works.
7. **Telegram:** you make a bot with `@BotFather` and paste its token.
8. **People:** you pair your own Telegram, and anyone you look after.

Then it offers to connect Gmail and checks that the sandbox really blocks what it should. The installers ask for your password (`sudo`) to add system packages.

## Windows

OpenShell runs on Windows through WSL 2 with Docker Desktop. NVIDIA lists this as experimental, but it's what I built and tested ScamShell on.

1. In PowerShell, run `wsl --install -d Ubuntu-24.04`, then `wsl --update`. Ubuntu 22.04 works too.
2. Install [Docker Desktop](https://www.docker.com/products/docker-desktop/), turn on **Settings > Resources > WSL integration** for Ubuntu, and leave Docker Desktop running.
3. In Ubuntu, run `sudo loginctl enable-linger $USER`, then close the window and open a new one. This keeps the background services running.
4. Run the install command from your Linux home folder (`cd ~`), not from `/mnt/c`.

## GitHub Codespaces and containers

Only the rule-based checker works there (`./scamshell try 'message'`). The full ScamShell needs systemd to keep OpenClaw and OpenShell running, and Codespaces doesn't have it. Setup checks for this first and stops before installing anything.

## Mac

You need an Apple Silicon Mac, because OpenShell doesn't support Intel ones. Install [Homebrew](https://brew.sh) and [Docker Desktop](https://www.docker.com/products/docker-desktop/) first, and have Docker running.

I built ScamShell on Windows with WSL 2, so the Mac install is less tested. If something goes wrong, please [open an issue](https://github.com/AlbertY123/scamshell/issues).

## AI keys

You need an **API key**, which isn't the same as your ChatGPT, Claude or Gemini login:

- OpenAI: https://platform.openai.com/api-keys
- Anthropic: https://console.anthropic.com/settings/keys
- Google: https://aistudio.google.com/apikey

The key stays hidden while you paste it and goes straight into OpenClaw, never into this repo. To change the key, provider or model later, run `./scamshell model`.

## If you already use OpenClaw

ScamShell adds its own two agents next to yours. Before it first changes any settings, it saves a copy of your OpenClaw config in `~/.scamshell/backups`.

If your OpenClaw already has a Telegram bot, setup asks before using it, because ScamShell would answer that bot's messages from then on. To keep your bot as it is, say no and set ScamShell up under another user or computer.

## Common problems

| What you see | What to do |
|---|---|
| `openclaw: command not found` after setup | Close the terminal and open a new one |
| systemd user services aren't available | Run `sudo loginctl enable-linger $USER`, then open a new terminal. On WSL, check that `/etc/wsl.conf` has `systemd=true` under `[boot]`, then run `wsl --shutdown` in PowerShell |
| The `ssh` command isn't installed | Run `sudo apt install openssh-client`. OpenClaw uses it to run tools inside the sandbox |
| The AI didn't answer a test question | Setup shows the provider's reason. Usually the key was cut off when copying, or the account has no credit. Run `./scamshell model`, then `./scamshell setup` |
| Docker isn't running, or permission denied | Start Docker. On Linux, run `sudo usermod -aG docker $USER`, then log out and back in |
| The bot doesn't answer | Run `./scamshell doctor`. If it's all good, check that you paired your Telegram with `./scamshell family` |
| Gmail stopped getting labels | Run `./scamshell gmail --attach` |
| OpenClaw refuses the key because of old key files | The wizard prints the exact commands. You run them yourself, because they stop OpenClaw and change its files |
| OpenClaw's own doctor wants to turn on `skill_workshop` | Leave it off. An agent that reads scams all day shouldn't be able to save new skills |

Logs are in `~/.scamshell/logs`.

## Running it without a keyboard

`./scamshell setup --yes` takes the default answer to every question. It installs what it can, then stops at the first step that needs you, like pasting the AI key. Run `./scamshell model` in a terminal, then run setup again. `--skip-people` skips pairing, and you can do that later with `./scamshell family add`.

## Remove ScamShell

If you had your own Telegram or media settings in OpenClaw before ScamShell, first copy `~/.scamshell/backups` somewhere else. The last line below deletes it.

```bash
cd ~/scamshell
./scamshell demo --remove                              # only if you ran the security demo
openclaw agents delete scamshell --force
openclaw agents delete inbox_guard --force
openclaw config unset channels.telegram
openclaw config unset tools.media
openclaw config unset plugins.entries.openshell
openshell sandbox delete scamshell inbox-guard
systemctl --user disable --now scamshell-quarantine    # Linux and WSL
rm -f ~/.config/systemd/user/scamshell-quarantine.service
cd ~ && rm -rf ~/.scamshell ~/.config/scamshell ~/scamshell
```

Run `openclaw automations list` afterwards. If a line still says ScamShell, remove it with `openclaw automations rm` and its ID.

On a Mac, replace the `systemctl` line with `launchctl bootout gui/$(id -u)/org.scamshell.quarantine` and also delete `~/Library/LaunchAgents/org.scamshell.quarantine.plist`.

OpenClaw, OpenShell and your AI key in OpenClaw stay installed. To finish, delete the bot in `@BotFather`, and if you connected Gmail, remove ScamShell at [myaccount.google.com/permissions](https://myaccount.google.com/permissions).

