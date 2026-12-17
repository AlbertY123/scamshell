"""Guess the language a message is written in, so ScamShell can reply in it.

Only the writing system is used, so no word lists or downloads are needed. It recognises the
scripts most used by people in Australia who read another language first. Latin-script text
comes back as "latin": the agent then replies in the language the message or the person uses.
"""
from __future__ import annotations

# (code, English name, name in the language itself, Unicode ranges)
_SCRIPTS = [
    ("ja", "Japanese", "日本語", [(0x3040, 0x30FF)]),            # kana; checked before Chinese
    ("ko", "Korean", "한국어", [(0xAC00, 0xD7AF), (0x1100, 0x11FF), (0x3130, 0x318F)]),
    ("zh", "Chinese", "中文", [(0x4E00, 0x9FFF), (0x3400, 0x4DBF)]),
    ("ar", "Arabic", "العربية", [(0x0600, 0x06FF), (0x0750, 0x077F)]),
    ("el", "Greek", "Ελληνικά", [(0x0370, 0x03FF)]),
    ("ru", "Russian", "Русский", [(0x0400, 0x04FF)]),
    ("hi", "Hindi", "हिन्दी", [(0x0900, 0x097F)]),
    ("pa", "Punjabi", "ਪੰਜਾਬੀ", [(0x0A00, 0x0A7F)]),
    ("th", "Thai", "ไทย", [(0x0E00, 0x0E7F)]),
    ("km", "Khmer", "ខ្មែរ", [(0x1780, 0x17FF)]),
]
_VIETNAMESE = set("ăâđêôơưạảấầẩẫậắằẳẵặẹẻẽếềểễệỉịọỏốồổỗộớờởỡợụủứừửữựỳỵỷỹ")
_TRADITIONAL = set("們個為這來說時會對發與門關開麼還點錢銀號碼帳戶過電話請確認費")
_SIMPLIFIED = set("们个为这来说时会对发与门关开么还点钱银号码账户过电话请确认费")


def _script_of(ch: str):
    o = ord(ch)
    for code, *_rest, ranges in _SCRIPTS:
        if any(lo <= o <= hi for lo, hi in ranges):
            return code
    return None


def detect(text: str) -> dict:
    """Return {"code", "name", "native", "reply_in"} for the main language of text."""
    counts: dict[str, int] = {}
    letters = 0
    for ch in text or "":
        if not ch.isalpha():
            continue
        code = _script_of(ch)
        weight = 3 if code in ("zh", "ja", "ko") else 1  # one character there is about a word
        letters += weight
        if code:
            counts[code] = counts.get(code, 0) + weight
    # Japanese uses Chinese characters too: any kana makes it Japanese.
    if counts.get("ja"):
        counts["ja"] += counts.pop("zh", 0)
    best = max(counts, key=counts.get) if counts else None
    if best and counts[best] * 3 >= letters:  # at least a third of the text
        code, name, native = next((c, n, nat) for c, n, nat, _ in _SCRIPTS if c == best)
        if code == "zh":
            trad = sum(ch in _TRADITIONAL for ch in text)
            simp = sum(ch in _SIMPLIFIED for ch in text)
            if trad > simp:
                name, native = "Chinese (Traditional)", "繁體中文"
            elif simp:
                name, native = "Chinese (Simplified)", "简体中文"
        return {"code": code, "name": name, "native": native, "reply_in": name}
    lowered = (text or "").lower()
    if sum(ch in _VIETNAMESE for ch in lowered) >= 3:
        return {"code": "vi", "name": "Vietnamese", "native": "Tiếng Việt", "reply_in": "Vietnamese"}
    return {"code": "latin", "name": "a Latin-script language", "native": "",
            "reply_in": "the language the message is written in (English if unsure)"}
