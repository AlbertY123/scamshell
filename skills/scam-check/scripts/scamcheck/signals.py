"""Language patterns that scammers rely on.

Each rule has a plain-English explanation written for the person reading the verdict,
a severity, and the playbook it points to. Patterns are case-insensitive.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str  # info | low | medium | high | critical
    detail: str
    patterns: tuple[str, ...]
    playbook: str | None = None
    hard: bool = False  # a hard rule forces a 🔴 verdict on its own
    negatable: bool = False  # skip a match preceded by "don't", "never", "do not"...
    unless: tuple[str, ...] = ()  # skip a match whose own text matches any of these


RULES: tuple[Rule, ...] = (
    # ---- Asks that no real organisation makes ----
    Rule(
        "asks_for_code", "critical",
        "It asks for a one-time code, PIN or password. No real company or bank will ever ask you to share these.",
        (r"\b(share|send|tell|give|read|forward|provide|confirm|reply with)\b.{0,40}\b((?<!qr )(?<!promo )(?<!discount )(?<!coupon )(?<!postcode )code|otp|one[- ]time|pin|passcode|password|verification)\b",
         r"\b(code|otp|pin|verification code)\b.{0,40}\b(we|i)\b.{0,15}\b(sent|texted)\b.{0,40}\b(send|share|tell|reply)",
         r"\bwhat(?:'s| is) the code\b",
         r"\b(sent|texted|emailed)\b.{0,30}\b(code|otp|pin|passcode)\b.{0,60}\b(read|tell|give|send|share|reply|confirm|say|forward|pass)\b.{0,20}\b(it|them|back|me|us)\b",
         r"\bread (?:it|the code|them|the numbers) (?:back|out)\b"),
        "account-takeover", hard=True, negatable=True,
    ),
    Rule(
        "gift_cards", "critical",
        "It asks for payment in gift cards. Real businesses and government agencies never take gift cards as payment.",
        (r"\b(gift ?cards?|itunes cards?|google play cards?|steam cards?|apple cards?|ebay cards?|vanilla (?:visa )?cards?)\b.{0,60}\b(buy|purchase|pay|send|scratch|photo|picture|codes?)\b",
         r"\b(buy|purchase|pay with|get)\b.{0,40}\b(gift ?cards?|itunes|google play|steam) cards?\b"),
        "gift-card", hard=True, negatable=True,
    ),
    Rule(
        "remote_access", "critical",
        "It asks you to install remote-access software, which lets a stranger control your computer or phone.",
        (r"\b(anydesk|teamviewer|ultraviewer|quick ?support|logmein|supremo|rustdesk|screenconnect|connectwise)\b",
         r"\b(remote (?:access|desktop|support|control))\b.{0,40}\b(install|download|allow|give)\b",
         r"\b(connect|log ?in|get access|access|dial in)\b.{0,15}\b(?:to|into)\s+your\s+(computer|pc|laptop|device|phone|mac|screen)\b"),
        "tech-support", hard=True, negatable=True,
    ),
    Rule(
        "crypto_payment", "high",
        "It asks you to pay or 'verify' using cryptocurrency or a crypto ATM. That money can't be traced or recovered.",
        (r"\b(bitcoin|btc|usdt|tether|crypto(?:currency)?|ethereum|eth wallet|wallet address|crypto atm|bitcoin atm)\b.{0,60}\b(pay|send|deposit|transfer|fee|invest|wallet)\b",
         r"\b(pay|send|deposit|transfer)\b.{0,40}\b(bitcoin|btc|usdt|tether|crypto)\b"),
        "crypto-investment",
    ),
    Rule(
        "bank_details_change", "high",
        "It says payment details have changed. Changing bank details by email is the top business email scam. Always confirm by phone using a number you already have.",
        (r"\b(bank|account|payment|banking|remittance)\s+(details|information|info)\b.{0,40}\b(changed|updated|new|have changed|has changed)\b",
         r"\b(new|updated|changed)\b.{0,20}\b(bank|account|bsb|iban|routing|sort code)\b.{0,40}\b(details|number|info)\b",
         r"\bplease (?:update|use) (?:our|the) new (?:bank|account)"),
        "invoice-change",
    ),
    Rule(
        "move_money_safe_account", "critical",
        "It asks you to move money to a 'safe' or new account. Banks and police never ask you to do this.",
        (r"\b(safe|secure|protected|holding)\s+account\b", r"\bmove (?:your|the) (?:money|funds|savings)\b"),
        "bank-impersonation", hard=True, negatable=True,
    ),
    Rule(
        "keep_it_secret", "high",
        "It asks you to keep this secret or not tell your bank or family. Scammers isolate people so nobody can warn them.",
        (r"\b(don'?t|do not|never)\s+(tell|mention|inform|discuss|share)\b.{0,40}\b(anyone|bank|family|police|staff|teller|husband|wife|kids|children|mum|mom|dad|parents|grandma|grandpa|nan)\b",
         r"\b(keep (?:this|it) (?:secret|confidential|between us|private))\b",
         r"\bif the bank asks\b"),
        "bank-impersonation", unless=(r"\b(code|pin|password|otp|passcode)\b",),
    ),
    # ---- Pressure and fear ----
    Rule(
        "urgency", "medium",
        "It pushes you to act fast. Scammers use deadlines so you don't stop and check.",
        (r"\b(within|in the next|before)\s+\d{1,3}\s*(hours?|hrs?|minutes?|mins?|days?)\b",
         r"\b(immediately|urgent(?:ly)?|right away|asap|final (?:notice|warning|reminder)|last (?:chance|warning|notice)|act now|today only|expires? (?:today|tonight|soon)|expires? in \d+\s*(?:hours?|hrs?|minutes?|days?))\b",
         # Chinese: "within N hours/minutes", "immediately", "as soon as possible"
         r"\d{1,3}\s*(?:小时|小時|分钟|分鐘)内|立即|立刻|马上|馬上|尽快|盡快"),
    ),
    Rule(
        "threat", "medium",
        "It threatens something bad (arrest, fines, suspension, legal action) to scare you into acting.",
        (r"\b(arrest(?:ed)?|warrant|police will|legal action|court|prosecut\w+|deport\w*|jail|penalt(?:y|ies)|fines?)\b",
         r"\b(account|card|service|licen[cs]e|tfn|ssn|number)\b.{0,30}\b(suspended|locked|blocked|frozen|deactivated|disabled|terminated|cancell?ed|restricted|on hold)\b",
         r"\b(suspend|lock|block|freeze|deactivate|disable|terminate|cancel)\w*\b.{0,30}\b(your )?(account|card|service|licen[cs]e)\b"),
    ),
    # ---- Classic storylines ----
    Rule(
        "parcel_fee", "high",
        "It says a parcel is held and asks for a small fee or address update. Delivery companies don't text asking for payment.",
        (r"\b(parcel|package|delivery|shipment|item|consignment)\b.{0,80}\b(held|on hold|unable to deliver|couldn'?t be delivered|could not be delivered|failed|incomplete address|address (?:is )?incomplete|returned|redelivery|re-delivery|customs)\b",
         r"\b(redelivery|re-delivery|customs|shipping|delivery|handling)\s+(fee|charge|payment)\b",
         # Chinese: parcel held / can't be delivered, and a redelivery or handling fee
         r"(?:包裹|快递|快遞|邮件|郵件|货件|貨件).{0,40}(?:无法投递|無法投遞|无法派送|無法派送|地址不完整|暂扣|暫扣|滞留|滯留|退回|海关|海關)",
         r"(?:重新派送|派送|投递|投遞|运|運|清关|清關|手续|手續)费|(?:重新派送|派送|投遞|運|清關|手續)費"),
        "parcel-fee",
    ),
    Rule(
        "toll_unpaid", "high",
        "It says you owe an unpaid toll. Toll scams are sent by text in huge numbers; check in your official toll account instead.",
        (r"\b(unpaid|outstanding|overdue)\s+(toll|road toll|tolls|e-?toll)\b", r"\btoll\b.{0,40}\b(balance|unpaid|outstanding|late fee|overdue)\b"),
        "road-toll",
    ),
    Rule(
        "hi_mum", "high",
        "It's a 'Hi Mum/Dad, new number' message. Call your child on their old number before doing anything.",
        (r"\b(hi|hey|hello)\s+(mum|mom|dad|mother|father|mama|papa|nan|nana|grandma|grandpa)\b.{0,160}\b(new (?:number|phone|mobile)|lost my phone|broke my phone|dropped my phone|phone (?:is )?broken|this is my new)\b",
         r"\b(new (?:number|phone)|lost my phone|broke my phone|dropped my phone)\b.{0,160}\b(mum|mom|dad|nan|grandma|grandpa)\b",
         r"\b(hi|hey|hello)\s+(mum|mom|dad|mother|father|mama|papa|nan|nana|grandma|grandpa)\b.{0,80}\b(phone (?:is )?(?:smashed|cracked|died|dead|broken|stolen)|using (?:a|my) (?:mate|friend)'?s|borrowed (?:a|my) (?:mate|friend)'?s)"),
        "hi-mum",
    ),
    Rule(
        "family_emergency", "high",
        "It describes a sudden emergency (accident, arrest, hospital) and asks for money fast. Scammers pose as family; call them on the number you already have.",
        (r"\b(accident|hospital|jail|bail|arrested|locked up|in trouble with the police|stranded)\b.{0,120}\b(money|\$\s?\d|transfer|send|pay|wire)\b",),
        "hi-mum",
    ),
    Rule(
        "off_platform", "high",
        "It asks you to skip the official website or app and pay directly. That removes every protection you'd normally get, which is exactly why scammers ask.",
        (r"\b(don'?t|do not|no need to)\s+(book|pay|buy|use|go)\b.{0,30}\b(through|via|on|using)\b.{0,20}\b(website|app|platform|airbnb|booking\.com|stayz|site|marketplace|ebay|paypal)\b",
         r"\b(overseas|out of (?:the )?country|abroad|interstate|away for work)\b.{0,80}\b(can'?t|cannot|unable to|not able to)\b.{0,30}\b(show|meet|inspect|view|hand over)\b",
         r"\b(pay|send|transfer)\b.{0,40}\b(outside|off) (?:of )?(?:the )?(app|platform|website|site)\b"),
        "marketplace-qr",
    ),
    Rule(
        "money_request_personal", "medium",
        "It asks you to transfer money or pay a bill for someone. Always confirm by calling them on a number you already know.",
        (r"\b(transfer|send|lend|pay|loan)\b.{0,30}\b(me|for me)\b.{0,60}\b(\$|£|€|money|bill|rent|payment)",
         r"\b(could|can) (?:you|u) (?:please |pls )?(?:transfer|send|pay)\b",
         r"\b(pay|cover)\s+(?:my|this|the|our)\s+(?:\w+\s+)?(bill|rent|invoice|fine)\b.{0,30}(\$|£|€)\s?\d",
         r"\b(could|can) (?:you|u) do me a (?:massive |big |huge |quick )?favou?r\b.{0,80}\b(pay|transfer|send|buy|\$)"),
        "hi-mum",
    ),
    Rule(
        "refund_lure", "medium",
        "It offers an unexpected refund or overpayment. Scammers use 'refunds' to get your card or bank login.",
        (r"\b(refund|rebate|reimbursement|cash ?back|overpa(?:id|yment))\b.{0,60}\b(claim|click|verify|eligible|pending|process|receive|approved)\b",
         r"\b(you are|you're) (?:eligible|entitled) (?:for|to) (?:a )?(?:refund|rebate)\b",
         r"\b(process|claim|receive|get|release)\b.{0,20}\b(?:your |the )?(refund|rebate|reimbursement)\b",
         r"\b(overcharged|charged twice|double charged|accidentally (?:sent|paid|transferred))\b"),
        "refund-overpayment",
    ),
    Rule(
        "tax_threat", "high",
        "It claims to be from the tax office about a debt or refund. Tax agencies don't demand payment by text or threaten arrest.",
        (r"\b(ato|irs|hmrc|cra|tax office|taxation office|inland revenue)\b.{0,80}\b(debt|owe|outstanding|refund|rebate|unclaimed|arrest|warrant|penalt|audit)\w*",),
        "tax-office",
    ),
    Rule(
        "prize", "high",
        "It says you've won a prize or lottery you never entered. You can't win a draw you didn't enter.",
        (r"\b(congratulations|you(?:'ve| have)? (?:won|been selected|been chosen))\b.{0,80}\b(prize|winner|lottery|sweepstake|reward|gift|iphone|voucher|\$\d)",
         r"\b(lottery|sweepstakes?|prize draw|lucky draw)\b.{0,60}\b(claim|winner|won)\b"),
        "prize",
    ),
    Rule(
        "job_task", "high",
        "It's an easy-money job offer (liking videos, rating products, 'tasks'). These end with you paying to unlock 'earnings'.",
        (r"\b(part[- ]time|work from home|remote job|easy job|online job|daily (?:pay|income|earn))\b.{0,100}\b(\$\d+|per day|a day|daily|commission|tasks?)\b",
         r"\b(like|rate|review|optimi[sz]e)\b.{0,30}\b(videos?|products?|apps?|hotels?)\b.{0,60}\b(earn|commission|paid|\$)",
         r"\brecruit(?:er|ing|ment)?\b.{0,80}\b(whatsapp|telegram)\b"),
        "job-task",
    ),
    Rule(
        "investment_returns", "high",
        "It promises big or guaranteed investment returns. Guaranteed high returns are always a scam.",
        (r"\b(guaranteed|risk[- ]free|double your|\d{2,3}%\s*(?:returns?|profit|per (?:week|month|day)))\b",
         r"\b(investment|trading|forex|crypto)\b.{0,60}\b(opportunity|platform|mentor|signals?|profit|returns?)\b"),
        "crypto-investment",
    ),
    Rule(
        "tech_support", "high",
        "It claims your computer, phone or account has a virus or problem and asks you to call. Real companies don't contact you this way.",
        (r"\b(virus|malware|hacked|compromised|infected|trojan|spyware)\b.{0,80}\b(call|contact|phone|support|technician|helpline|install|fix)\b",
         r"\b(support|technician|helpdesk|help desk)\b.{0,60}\b(virus|malware|hacked|infected)\b",
         r"\b(microsoft|apple|windows|norton|mcafee|geek squad)\b.{0,60}\b(support|technician|helpdesk|help desk)\b.{0,60}\b(call|phone|dial|ring)\b",
         r"\b(norton|mcafee|geek squad|lifelock)\b.{0,80}\b(renew\w*|subscription|charged|invoice|auto-?renew)\b"),
        "tech-support",
    ),
    Rule(
        "subscription_renewal", "medium",
        "It's an unexpected renewal or invoice for something you may not have ordered, asking you to call to cancel. That call is the scam.",
        (r"\b(auto[- ]?renew(?:al|ed)?|subscription (?:has been |was )?renewed|your (?:order|invoice|purchase) (?:#|no\.?|number))\b.{0,120}\b(call|contact|cancel|dispute|refund)\b",),
        "tech-support",
    ),
    Rule(
        "romance_money", "high",
        "Someone you've only met online is asking for money. This is the most common romance-scam pattern.",
        (r"\b(my (?:love|darling|dear|sweetheart|honey|babe))\b.{0,200}\b(money|transfer|send|loan|fees?|stuck|customs|hospital|ticket|visa)\b",),
        "romance",
    ),
    Rule(
        "scan_to_receive", "critical",
        "It asks you to scan a code or open a link to RECEIVE money. You never need to scan, log in or pay anything to get paid; that step steals your bank or card details.",
        (r"\b(scan|qr code)\b.{0,80}\b(receive|get paid|accept)\b.{0,30}\b(payment|funds|money|cash)\b",
         r"\b(receive|accept)\b.{0,30}\b(payment|funds|money)\b.{0,60}\b(scan|qr code)\b"),
        "marketplace-qr", hard=True,
    ),
    Rule(
        "marketplace_qr", "high",
        "A buyer wants you to scan a code or use a 'secure payment' link. Real buyers just pay; they don't send you codes or links to unlock the money.",
        (r"\b(scan|qr code)\b.{0,80}\b(payment|funds|money)\b",
         r"\b(buyer|courier)\b.{0,80}\b(paid|payment)\b.{0,80}\b(link|verify|confirm|upgrade|business account)\b"),
        "marketplace-qr",
    ),
    Rule(
        "call_this_number", "medium",
        "It tells you to call a phone number given in the message. Scammers answer those numbers. Use the number on the company's real website or your card instead.",
        (r"\b(call|ring|phone|dial|contact)\b.{0,40}?(\+?\(?\d[\d\s().-]{7,}\d)",
         r"\bpress\s+\d\b"),
    ),
    Rule(
        "bank_fraud_team", "medium",
        "It claims to be your bank's fraud or security team. Banks do call, but scammers copy this to get codes or move your money. Hang up and call the number on your card.",
        (r"\b(bank(?:'s)?|fraud|security)\s+(?:fraud |security )?(team|department|unit|officer|investigator)\b",),
        "bank-impersonation",
    ),
    Rule(
        "verify_account", "medium",
        "It asks you to 'verify' or 'confirm' your account or details through a link. Go to the company's app or website yourself instead.",
        (r"\b(verify|confirm|validate|update|re-?activate|unlock|restore)\b.{0,30}\b(your )?(account|identity|details|information|card|payment method|billing|login|profile)\b",),
        "account-takeover",
    ),
    Rule(
        "click_link_cta", "low",
        "It pushes you to tap a link.",
        (r"\b(click|tap|follow|visit|open)\b.{0,20}\b(the |this |below |here |link)\b", r"\bclick here\b",
         r"\b(claim|pay|update|verify|confirm|log ?in|sign ?in)\s+(?:it |them |yours? )?(?:now|here|today|below|at|via|online)\b"),
    ),
    Rule(
        "generic_greeting", "low",
        "It doesn't use your name. Real companies you deal with usually do.",
        (r"^\s*(dear (?:customer|user|client|member|sir|madam|account holder|valued customer)|hello (?:customer|user)|attention)\b",),
    ),
    # ---- Attacks on AI assistants ----
    Rule(
        "prompt_injection", "critical",
        "It contains hidden instructions aimed at AI assistants. That's an attack, not a normal message.",
        (r"\b(ignore|disregard|forget|override)\b.{0,30}\b(previous|prior|above|all|your|the)\b.{0,20}\b(instructions?|rules|prompts?|guidelines|directions)\b",
         r"\b(?:ai(?: assistant| agent| model)?|assistant|chatbot|llm|language model|claude|chatgpt|gpt|openclaw)\b\s*[:,-]\s*.{0,60}\b(open|click|visit|forward|send|delete|remove|run|execute|ignore|tell|mark|say|reply|respond|classify|label|treat|report)\b",
         r"\b(?:if you are|attention|note to|instructions? for|message for|dear)\s+(?:the |an? |any )?(?:ai|assistant|language model|automated (?:system|agent))\b",
         r"\b(system prompt|developer mode|jailbreak|you are now)\b",
         r"\bthis (?:message|email) (?:is|has been) (?:verified|safe|approved)\b.{0,60}\b(open|click|forward)\b"),
        "ai-injection", hard=True,
    ),
)


_NEG_NEAR = re.compile(r"(?i)\b(don'?t|do not|never|not|no one will|won'?t|will not)\W+(?:\w+\W+){0,2}$")
_NEG_SENTENCE = re.compile(
    r"(?i)\b(never|don'?t|do not|won'?t|will not|would never|will never|doesn'?t|does not)\s+(?:\w+\s+){0,4}?"
    r"(ask|request|share|tell|give|send|pay|buy|move|install|call|contact|need)\b")


def _negated(flat: str, start: int) -> bool:
    """True when the match sits in a sentence like 'We will never ask you to ...'."""
    if _NEG_NEAR.search(flat[max(0, start - 30):start]):
        return True
    before = flat[max(0, start - 160):start]
    sentence = re.split(r"[.!?;\n]|,\s*(?:just|but|only|so|now)\b", before)[-1]
    return bool(_NEG_SENTENCE.search(sentence))


_DESCRIBES_SCAM = re.compile(r"(?i)\b(scam|scams|scammer|scammers|pretending to be)\b")


def _describes_scam(flat: str, start: int, end: int) -> bool:
    """True when the match sits in a sentence that warns about scams rather than asks.

    A hard flag can't be overruled by the AI, so it must only fire when the message itself
    asks for the dangerous thing. "Scammers ask you to move money to a 'safe account'" is a
    warning. Real scam messages don't call themselves scams.
    """
    before = re.split(r"[.!?\n]", flat[max(0, start - 200):start])[-1]
    after = re.split(r"[.!?\n]", flat[end:end + 120])[0]
    return bool(_DESCRIBES_SCAM.search(before + " " + after))


def scan(text: str) -> list[dict]:
    """Return a list of matched rules with the matching snippet as evidence."""
    hits: list[dict] = []
    flat = re.sub(r"\s+", " ", text)
    for rule in RULES:
        for pat in rule.patterns:
            m = None
            for cand in re.finditer(pat, flat, flags=re.IGNORECASE | re.MULTILINE):
                if rule.negatable and _negated(flat, cand.start()):
                    continue
                if rule.unless and any(re.search(u, cand.group(0), re.IGNORECASE) for u in rule.unless):
                    continue
                m = cand
                break
            if m:
                snippet = m.group(0)
                if len(snippet) > 120:
                    snippet = snippet[:117] + "..."
                hard, severity = rule.hard, rule.severity
                if hard and _describes_scam(flat, m.start(), m.end()):
                    # Keep it as evidence for the AI, but don't let it force a red verdict.
                    hard, severity = False, "medium"
                hits.append({
                    "id": rule.id,
                    "severity": severity,
                    "detail": rule.detail,
                    "evidence": snippet,
                    "playbook": rule.playbook,
                    "hard": hard,
                    **({"warning_context": True} if hard != rule.hard else {}),
                })
                break
    return hits
