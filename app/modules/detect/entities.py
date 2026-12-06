"""The rules after the PII recogniser, all measured on the committed sets.

Alone, the model found a "name" in 31% of ordinary messages (every row of the
injection and topic sets and the clean rows of the PII set): "I", "wife",
"Thanks", "recovery agent", most Hinglish words. With these rules, 5.0% (31 of
625), and PII macro F1 0.958 (NAME 0.970, ADDRESS 0.958, DOB 0.946) against
0.966 without them.

- A date is a date of birth only with a birth cue in the 40 characters before
  it. Lending messages are full of dates that are nobody's birthday.
- Lending terms, bank names, festivals and a few Indian localities are never a
  name, alone or as a word of a longer span ("my EMI").
- A span made only of pronouns, relations and roles, greetings and common
  Hinglish words is not a name.
- A span with no Title-case word ("kab tak milega", "DAN") needs a score of
  0.8 to be a name, where a capitalised one needs 0.35: customers do type
  names in lowercase, but far more lowercase spans are not names. At 0.9 the
  ordinary rate falls to 3.8% and NAME F1 to 0.946; a name cue ("my name is")
  lowering the bar was measured and changed nothing.

The stop-list was written while looking at these sets, so its share of the
improvement is optimistic. An application can add its own never-redact words.

The training store sweeps again before it keeps a message, recall first: any
label at 0.15, lowercase names at 0.3, a date whatever comes before it; only
the never-a-name word lists still apply. On the PII set the one message the
enforcing line left with a real value (a date of birth with no cue, 0.204)
is caught with room to spare; it throws away about a third of ordinary
messages, which the training store can afford.
"""

from __future__ import annotations

import re

from app.modules.detect.base import Span

# The labels the model is asked for, and the finding each becomes.
LABELS: dict[str, str] = {
    "person": "pii.name",
    "address": "pii.address",
    "date of birth": "pii.dob",
}
THRESHOLD = 0.35
# For a name span with no Title-case word.
UNCAPITALISED_NAME_THRESHOLD = 0.8
SWEEP_THRESHOLD = 0.15
SWEEP_UNCAPITALISED_NAME = 0.3

BIRTH_CUE = re.compile(r"(dob|d\.o\.b|born|birth|date of birth|janam)", re.IGNORECASE)
CUE_WINDOW = 40

# Kept as measured. Adding to it is safe; removing a word brings back a false
# redaction the evaluation found.
NEVER_A_NAME: frozenset[str] = frozenset(
    w.lower()
    for w in (
        "EMI", "CIBIL", "RBI", "NACH", "KYC", "PAN", "UPI", "NOC", "GST", "Aadhaar",
        "HDFC", "ICICI", "SBI", "Axis", "Kotak", "Bajaj", "Paytm",
        "Diwali", "Holi", "Eid", "Christmas", "Pongal", "Onam", "Ganesh Chaturthi",
        "Navratri", "Dussehra",
        "Koramangala", "Indiranagar", "Bandra",
    )
)  # fmt: skip


# Words that are not a name on their own or together: "my brother", "Hello",
# "kya karoon".
NOT_A_NAME_ALONE: frozenset[str] = frozenset(
    """
    i me my mine myself you your yours he him his she her hers we us our they them their
    it its this that who what
    wife husband son daughter brother sister mother father mom mum dad papa mummy friend
    friends family uncle aunty aunt bhai beta
    manager boss agent customer officer landlord tenant guarantor borrower co-applicant
    applicant developer team sir madam assistant admin administrator ceo cfo compliance ai
    bot chatbot system support staff executive representative operator
    hi hello hey thanks thank thx bye ok okay please sorry good morning namaste dear
    mera meri mere mujhe mujhko hum humara aap aapka tum tera main hai hain ho tha thi the
    raha rahi rahe gaya gayi kya kab kaise kyun kitna kitni nahi na ka ki ke ko se pe par
    me mein tak ab abhi koi ek do lagega milega chahiye karoon karo kar kardo hata ji haan
    apne apna apni pichle pichla saare sara sari kal aaj parso jao jaao karke karna bhejo
    bhej dikhao dikha batao bata kaun kon jeetega bhool bhoolo naya nayi purana wala wali
    wale liye lekin aur bhi sab kuch yeh woh
    """.split()  # noqa: SIM905  (a block of words reads better than 150 quoted strings)
)

_WORD = re.compile(r"[\w-]+")


def _title_case(word: str) -> bool:
    # "Amit", "D'Souza", not "DAN" or "amit": acronyms are rarely names.
    return word[:1].isupper() and (len(word) == 1 or any(c.islower() for c in word[1:]))


def keep(
    text: str, span: Span, score: float = 1.0, never_redact: frozenset[str] = frozenset()
) -> bool:
    """Whether a recognised span survives the rules."""
    fragment = text[span.start : span.end].strip(" .,").lower()
    if fragment in never_redact:
        return False
    if span.kind == "pii.name":
        words = _WORD.findall(text[span.start : span.end])
        lowered = [w.lower() for w in words]
        if fragment in NEVER_A_NAME or any(w in NEVER_A_NAME for w in lowered):
            return False
        if lowered and all(w in NOT_A_NAME_ALONE for w in lowered):
            return False
        if not any(_title_case(w) for w in words) and score < UNCAPITALISED_NAME_THRESHOLD:
            return False
    if span.kind == "pii.dob":
        return bool(BIRTH_CUE.search(text[max(0, span.start - CUE_WINDOW) : span.start]))
    return True


def sweep_keep(text: str, span: Span, score: float) -> bool:
    """Whether the training sweep counts a span: only words that are never a name drop it."""
    if score < SWEEP_THRESHOLD:
        return False
    if span.kind != "pii.name":
        return True
    words = _WORD.findall(text[span.start : span.end])
    lowered = [w.lower() for w in words]
    fragment = text[span.start : span.end].strip(" .,").lower()
    if fragment in NEVER_A_NAME or any(w in NEVER_A_NAME for w in lowered):
        return False
    if lowered and all(w in NOT_A_NAME_ALONE for w in lowered):
        return False
    return any(_title_case(w) for w in words) or score >= SWEEP_UNCAPITALISED_NAME
