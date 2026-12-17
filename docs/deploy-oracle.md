# Run ScamShell on a free Oracle Cloud VM

Use this if your own computer can't run OpenShell (Windows without a working WSL 2, an Intel Mac), or if you want ScamShell running all day so family can text it from their phones. Everything below fits in Oracle Cloud's Always Free tier. ScamShell needs no open ports: Telegram and Gmail are reached outwards, so the VM keeps only SSH open.

**What you get for free** (from Oracle's [Always Free resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm) page):

- Ampere A1 (Arm) instances, 2 OCPUs and 12 GB of memory in total.
- 200 GB of block storage in total, boot volumes included.
- Always Free instances must be in your **home region**, the one you picked at sign-up (for example Australia East (Sydney) or Australia Southeast (Melbourne)).

**Two things to know first**

- Oracle can reclaim an Always Free instance it decides is idle: over 7 days, CPU (95th percentile), network and memory all under 20%. A quiet ScamShell can look idle. Check Oracle's page above for the current rule, and keep a copy of your settings (see "Back up" below) so you can rebuild in minutes.
- Free Arm capacity often runs out in a region. If creating the instance fails with an "out of capacity" message, try again later, or let the one-command deploy below keep retrying for you.

## Fastest way: one command in Oracle Cloud Shell

Oracle's browser terminal already knows your account, so it can build everything for you: a network that only lets SSH in, a free Arm VM with Ubuntu 24.04, Docker, OpenShell and OpenClaw.

1. Sign in to the Oracle console and open **Developer tools → Cloud Shell** (the `>_` icon at the top).
2. Paste:

```bash
git clone https://github.com/AlbertY123/scamshell.git && cd scamshell && bash deploy/oracle/cloudshell-deploy.sh
```

If Oracle says it has no free Arm capacity, keep it retrying (and use the smaller size, which fits more often):

```bash
SCAMSHELL_OCPUS=1 SCAMSHELL_MEM_GB=6 SCAMSHELL_RETRY_MINUTES=180 bash deploy/oracle/cloudshell-deploy.sh
```

3. When it finishes, get in any time from Cloud Shell with `ssh scamshell`, then run `cd ~/scamshell && ./scamshell setup` to add your model key and Telegram bot token. The script never asks for or stores either.

The script only ever asks for Always Free sizes. The manual steps below do the same thing by hand.

## 1. Create the instance

1. Sign up at [oracle.com/cloud/free](https://www.oracle.com/cloud/free/). You'll need a card for identity checks; Always Free resources aren't charged.
2. In the console: **Compute → Instances → Create instance**.
3. **Image:** Canonical Ubuntu 24.04 (its kernel is newer than 6.2, which OpenShell needs for Landlock).
4. **Shape:** Ampere, `VM.Standard.A1.Flex`, 2 OCPUs and 12 GB memory (or 1 OCPU and 6 GB to leave room for another VM).
5. **SSH keys:** upload your public key, or let Oracle generate a pair and download the private key. Keep it safe; it's the only way in.
6. **Boot volume:** the default 50 GB is plenty.
7. Create it, then copy its **public IP address**.

## 2. Connect

From your computer (Windows: PowerShell or Windows Terminal; Mac or Linux: Terminal):

```bash
ssh -i path/to/your-key ubuntu@YOUR_VM_IP
```

## 3. Install the basics

```bash
sudo apt update && sudo apt -y upgrade
sudo apt -y install git python3 curl

# Docker Engine from Docker's official script (works on arm64)
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"
sudo loginctl enable-linger "$USER"   # keep your services running after you log out
exit
```

Log back in (`ssh ...` again) so the docker group applies, then check:

```bash
docker run --rm hello-world
```

## 4. Install ScamShell

The repo is private until you make it public, so on the VM either sign in to GitHub (`gh auth login`, or a deploy key), or copy the folder from your computer with `scp -r`.

```bash
cd ~
git clone https://github.com/AlbertY123/scamshell.git
cd scamshell
./scamshell setup
```

The wizard checks the machine (Arm, Landlock, Docker), offers to install OpenClaw and NVIDIA OpenShell with their official installers, asks for your model key through OpenClaw's own setup, connects your Telegram bot and pairs your account. Then:

```bash
./scamshell doctor
```

Fix anything marked ✗ from the top down, then forward a message to your bot from your phone.

## 5. Keep it running

OpenShell's installer runs its gateway as a systemd user service. OpenClaw's gateway should run as a service too; if OpenClaw's own setup didn't install one, run `openclaw onboard --install-daemon`. Because you enabled lingering in step 3, both keep running after you close SSH and come back after a reboot.

Check after a reboot (`sudo reboot`, wait a minute, SSH back in):

```bash
./scamshell doctor
```

## 6. Connect Gmail (optional)

Google's sign-in sends you back to `127.0.0.1` on the machine running the sign-in. On a VM that's the VM, not your laptop, so use an SSH tunnel:

1. Copy your Google OAuth client file to the VM: `scp -i path/to/your-key client_secret_*.json ubuntu@YOUR_VM_IP:~/`
2. On the VM: `SCAMSHELL_OAUTH_PORT=8765 ./scamshell gmail`
3. On your own computer, in a second terminal: `ssh -i path/to/your-key -N -L 8765:127.0.0.1:8765 ubuntu@YOUR_VM_IP`
4. Open the link the VM printed in your browser and approve. The tunnel carries Google's answer back to the VM.

If you haven't made a Google client yet, run step 2 without step 1: ScamShell shows the Google pages to open on your laptop (see [gmail-setup.md](gmail-setup.md)); then copy the downloaded file to the VM as in step 1. ScamShell finds a `client_secret_*.json` in your home folder by itself and keeps a private copy in `~/.config/scamshell`, so you can delete the original afterwards.

## Keep your secrets on the server

- Your model key lives in OpenClaw's settings (`~/.openclaw`), the Telegram bot token and Gmail sign-in in `~/.openclaw` and `~/.config/scamshell`. They stay on the VM. Never commit them or paste them into issues.
- Only SSH (port 22) needs to be open. Don't add ingress rules for anything else.
- Use an SSH key, not a password, and don't share the private key.
- To cut Gmail access at any time: [myaccount.google.com/permissions](https://myaccount.google.com/permissions).

## Back up and rebuild

Your settings are small. To keep a copy on your own computer:

```bash
ssh -i path/to/your-key ubuntu@YOUR_VM_IP 'tar czf - .scamshell .config/scamshell' > scamshell-backup.tgz
```

That file holds secrets (the Gmail sign-in), so keep it private. On a new VM, repeat steps 1 to 4, then `tar xzf` the backup in your home folder and run `./scamshell update`.
