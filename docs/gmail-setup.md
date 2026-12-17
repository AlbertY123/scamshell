# Connect Gmail to Inbox Guard

Inbox Guard reads new mail every 15 minutes, judges it, and adds a ScamShell label. It can't send,
reply, trash or delete: OpenShell blocks those requests at the network layer.

Google requires you to make your own OAuth client for this. It takes about five minutes, once.

## 1. Make a Google Cloud project and turn on the Gmail API

1. Go to [console.cloud.google.com](https://console.cloud.google.com/) and sign in with the Google account whose mail you want protected.
2. Create a project (any name, for example `scamshell`).
3. Open **APIs & Services → Library**, search for **Gmail API**, and press **Enable**.

## 2. Set up the consent screen

1. Open **APIs & Services → OAuth consent screen** (Google may call it **Google Auth Platform**).
2. Choose **External**, give the app a name (`ScamShell`) and your email as the support and developer contact.
3. Under **Audience** (or **Test users**), add your own Gmail address.

Leaving the app in **Testing** is fine for personal use. One catch: Google expires sign-ins for
apps in Testing after 7 days, so you'd rerun step 4 weekly. Doctor tells you when that happens.
To avoid it, set the publishing status to **In production**. Google will then show an
"unverified app" warning on the sign-in screen, which is expected for a personal client.

## 3. Create the client

1. Open **APIs & Services → Credentials → Create credentials → OAuth client ID**.
2. Application type: **Desktop app**. Name: `ScamShell`.
3. Press **Download JSON**. Keep the file private; don't put it in the repo.

## 4. Sign in

```bash
./scamshell gmail
```

The wizard asks for the JSON file, opens your browser, and you approve. The sign-in is saved to
`~/.config/scamshell/gmail-token.json`, readable only by you. The wizard then hands it to NVIDIA
OpenShell as the `scamshell-gmail` provider and attaches that provider to Inbox Guard's sandbox
and no other. OpenShell's gateway keeps the refresh token and mints short-lived access tokens;
the sandbox only ever sees a placeholder, and OpenShell adds the real token only to Gmail's read
and label requests. If Inbox Guard's sandbox is ever rebuilt, run `./scamshell gmail --attach`.

To disconnect at any time: remove ScamShell at [myaccount.google.com/permissions](https://myaccount.google.com/permissions),
delete that file, and remove the provider with `openshell provider delete scamshell-gmail`.

## What the labels mean

| Label | Meaning |
|---|---|
| `ScamShell/🔴 Likely scam` | Inbox Guard thinks it's a scam. You also get an alert in chat. |
| `ScamShell/🟡 Be careful` | Something is off. Check through the official app or website. |
| `ScamShell/✅ Checked` | Checked, no red flags found. |
