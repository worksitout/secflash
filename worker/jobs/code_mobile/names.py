"""What a name in app source says it holds: a password, token, key or other secret, or something
about one (its length, whether it is empty, a widget or a label for it). Shared by the Android
rules (Java and Kotlin) and the iOS rules (Swift and Objective-C), read as text.
Uses: re. Used by: worker.jobs.code_mobile (android_code, ios_rules, ios_web).
"""

import re

NAME = re.compile(r"[A-Za-z_]\w*")
# What a name says it holds. A widget or a label that carries the word is not the secret.
# The short words (pin, cvv, otp, ssn) count as a whole word, also as part of a camelCase name
# (pinTextField, userPin, CVV_CODE), never inside a longer word (spinner, pinned, SPINNER).
SECRET = re.compile(
    r"(?i:pass(?:word|wd|code|phrase)|passwd|pwd|secret|token|credential|api_?key"
    r"|priv(?:ate)?_?key|card_?num|login_?data)"
    r"|(?<![A-Za-z])(?:pin|cvv|otp|ssn)(?![a-z])|(?:Pin|Cvv|Otp|Ssn)(?![a-z])"
    r"|(?<![A-Z])(?:PIN|CVV|OTP|SSN)(?![A-Z])"
)
NOT_SECRET = re.compile(
    r"(?i)tokenizer|length|count|size|valid|error|exception|failed|type|label|hint|field|view"
    r"|edit|input|button|layout|activity|fragment|dialog|listener|tag$"
)
# What follows a name when the code reads something about the value, not the value itself:
# Java and Kotlin length, size and null checks; Swift and Objective-C count, isEmpty and nil.
ABOUT_IT = re.compile(
    r"\s*(?:\??\.\s*(?:length|size|isEmpty|isBlank|isNullOrEmpty|isNullOrBlank|isNotEmpty|hashCode"
    r"|count)\b|[!=]=\s*(?:null|nil)\b)"
)
_READS_TEXT = re.compile(r"\s*\??\.\s*(?:getText|text)\b")


def secret_names(text: str) -> list[str]:
    """Names in a piece of code that say they hold a secret."""
    out = []
    for m in NAME.finditer(text):
        name = m.group(0)
        after = text[m.end() : m.end() + 40]
        if ABOUT_IT.match(after):
            continue  # its length, or whether there is one: not the value
        if SECRET.search(name) and (_READS_TEXT.match(after) or not NOT_SECRET.search(name)):
            out.append(name)
    return list(dict.fromkeys(out))
