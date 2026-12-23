# Carers and the people they look after

ScamShell has two kinds of account, and setup asks which one you're making.

- **User:** someone who forwards messages to ScamShell. They only ever see their own checks.
- **Carer:** someone who looks after a user, like me with my parents. Carers can check their own messages too.

## What a carer gets

Only after the person they look after says yes:

- **Alerts.** When that person gets a 🔴, or Inbox Guard finds a dangerous email, the carer gets a short Telegram message. It says what kind of scam it was, whether the person said they acted on it, and what to do next. It never includes the message itself.
- **Answers.** The carer can ask the bot "how is Mum doing?" and get a short summary of recent checks.

Every carer needs that person's OK separately. ScamShell checks who's asking with Telegram's own sender ID, so nobody can get someone else's summary by typing a name.

## See it first

This runs offline with made-up people:

```bash
./scamshell demo carer
```

## Add people

```bash
./scamshell family            # who's set up, who looks after whom, and who agreed
./scamshell family add        # add a user or a carer
./scamshell family consent    # change who someone shares alerts with
```

Each person opens your bot in Telegram and sends it "hi". The bot replies with an 8-character pairing code, and you type that code into the wizard. Codes last an hour.

Changing the list restarts the sandboxes, which clears the check history behind "how is Mum doing?" and the weekly digest. ScamShell tells you this and asks first.

[config/family.example.json](../config/family.example.json) shows how the list is stored. The real one stays on your computer in `~/.scamshell`.
