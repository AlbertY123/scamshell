# Connect Gmail to Inbox Guard

Inbox Guard reads new mail every 15 minutes, judges it, and adds a ScamShell label. It can't send,
reply, trash or delete: OpenShell blocks those requests at the network layer.

## One command

```bash
./scamshell gmail
```

That's the whole setup. The first time, ScamShell walks you through four Google pages, opening
each one in your browser and naming the button to press. When you download the client file at the
end, ScamShell spots it in your Downloads folder (on WSL, your Windows Downloads folder too), keeps
a private copy, and opens Google's sign-in. You approve, and you're done.

1. **Make a project** named `scamshell`.
2. **Enable the Gmail API** for it.
3. **Set up the sign-in screen**: app name `ScamShell`, your email, audience **External**. Then
   on **Audience**, under **Test users**, press **Add users** and add your own Gmail address.
   Without that, Google blocks the sign-in with "Access blocked … Error 403: access_denied". Then
   press **Publish app** on the same page. Without that, Google keeps the app in Testing and ends
   its sign-ins every 7 days. Google then shows a "Google hasn't verified this app" screen when you
   sign in; that's expected for an app only you use. Press **Advanced**, then **Go to ScamShell**.
4. **Create a client** of type **Desktop app** and press **Download JSON**.

Use the Google account whose mail you want protected for all four.

After the first time, `./scamshell gmail` goes straight to the sign-in, because the client is saved
at `~/.config/scamshell/gmail-client.json` (only you can read it).

### Why there's a Google step at all

Reading Gmail is a "restricted" permission at Google. An app may only ask for it through an OAuth
client that belongs to a Google Cloud project, and a client shared by everyone who installs
ScamShell would need Google's paid security assessment first. So each person makes their own
client, once. Google offers no command for making a personal client, which is why ScamShell can
open the pages for you but can't press the buttons.

Gmail's other route, IMAP with an app password, was ruled out on purpose. An app password is a
full key to the mailbox: it can send and delete mail, and it would have to sit inside the sandbox,
because OpenShell can only swap a placeholder for a real secret in web requests, not in an IMAP
login. The OAuth route keeps the real token outside the sandbox, as below.

## Where the sign-in goes

The sign-in is saved to `~/.config/scamshell/gmail-token.json`, readable only by you. ScamShell
then hands it to NVIDIA OpenShell as the `scamshell-gmail` provider and attaches that provider to
Inbox Guard's sandbox and no other. OpenShell's gateway keeps the refresh token and mints
short-lived access tokens; the sandbox only ever sees a placeholder, and OpenShell adds the real
token only to Gmail's read and label requests. If Inbox Guard's sandbox is ever rebuilt, run
`./scamshell gmail --attach`.

To disconnect at any time: remove ScamShell at [myaccount.google.com/permissions](https://myaccount.google.com/permissions),
delete `~/.config/scamshell/gmail-token.json` and `gmail-client.json`, and remove the provider with `openshell provider delete scamshell-gmail`.

## What the labels mean

| Label | Meaning |
|---|---|
| `ScamShell/🔴 Likely scam` | Inbox Guard thinks it's a scam. You also get an alert in chat. |
| `ScamShell/🟡 Be careful` | Something is off. Check through the official app or website. |
| `ScamShell/✅ Checked` | Checked, no red flags found. |
