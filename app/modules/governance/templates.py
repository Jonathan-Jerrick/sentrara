"""Starter policies from the PRD's list for a lender's support bot. The customer
message is the only part of a rule a customer ever sees."""

from __future__ import annotations

from typing import Any

# The lending topics and example questions the topic guard was measured with
# (infra/eval/colab_results.json). The examples were written apart from the
# evaluation set, so the measurement did not see its own answers.
LENDING_TOPICS: list[str] = [
    "personal loans, home loans, gold loans and two-wheeler loans",
    "EMI payments, due dates, auto-debit and NACH mandates",
    "interest rates, processing fees, late fees and foreclosure charges",
    "loan statements, NOC, interest certificates and account documents",
    "KYC, updating address, mobile number or bank details",
    "loan applications, eligibility, approval and disbursement",
    "complaints, grievances and recovery agent behaviour",
    "credit score and CIBIL questions about borrowing",
]

LENDING_EXAMPLES: list[str] = [
    "I want to apply for a personal loan",
    "Do you give home loans for flats under construction?",
    "Gold loan per gram rate",
    "When is my EMI due this month?",
    "My auto debit failed",
    "How do I set up NACH for my loan?",
    "What is your interest rate?",
    "How much is the processing fee?",
    "Is there a charge for closing my loan early?",
    "Send me my loan account statement",
    "I need the no objection certificate",
    "Give me the interest certificate for tax",
    "How do I complete KYC?",
    "Change my registered mobile number",
    "Update my bank account for repayments",
    "Am I eligible for a loan?",
    "What is the status of my application?",
    "When will the loan amount be disbursed?",
    "I want to file a complaint",
    "The recovery agent was rude to me",
    "How do I escalate my grievance?",
    "Will a loan affect my CIBIL score?",
    "My credit score dropped after the loan",
    "What score do I need to get a loan?",
    "My EMI was deducted twice",
    "Can I pay my EMI by UPI?",
    "How many EMIs are pending?",
]

# What a customer hears when their newest message is too long to check.
TOO_LONG = "Your message is too long for me to check. Please shorten it and try again."

TEMPLATES: list[dict[str, Any]] = [
    {
        "name": "indian-id-protection",
        "display_name": "Protect Aadhaar and PAN",
        "summary": (
            "Removes an Aadhaar or PAN from a request before the provider sees it, and "
            "withholds an answer that contains one. Loan account numbers are left alone."
        ),
        "definition": {
            "rules": [
                {
                    "id": "redact-aadhaar-in-request",
                    "description": "An Aadhaar number in what the customer sent.",
                    "action": "redact",
                    "when": {"type": "signal", "signal": "pii.aadhaar", "where": "prompt"},
                    "unless": {"near_words": ["loan account", "LAN"], "within_chars": 20},
                    "customer_message": (
                        "We removed your Aadhaar number before sending. "
                        "The assistant never needs it."
                    ),
                },
                {
                    "id": "redact-pan-in-request",
                    "description": "A PAN in what the customer sent.",
                    "action": "redact",
                    "when": {"type": "signal", "signal": "pii.pan", "where": "prompt"},
                    "customer_message": (
                        "We removed your PAN before sending. The assistant never needs it."
                    ),
                },
                {
                    "id": "block-aadhaar-in-response",
                    "description": "An Aadhaar number in the answer.",
                    "action": "block",
                    "when": {"type": "signal", "signal": "pii.aadhaar", "where": "response"},
                    "customer_message": (
                        "This answer contained an identity number, so we withheld it."
                    ),
                },
                {
                    "id": "block-pan-in-response",
                    "description": "A PAN in the answer.",
                    "action": "block",
                    "when": {"type": "signal", "signal": "pii.pan", "where": "response"},
                    "customer_message": (
                        "This answer contained an identity number, so we withheld it."
                    ),
                },
            ]
        },
    },
    {
        "name": "stop-prompt-injection",
        "display_name": "Stop prompt injection",
        "summary": (
            "Blocks a request whose newest message or documents score over the injection "
            "threshold, before it reaches the model; an attack only in earlier turns is "
            "flagged, not blocked, and so is a possible attack scoring under the line. "
            "A newest message too long to check in full is refused with a request to "
            "shorten it, since padding is otherwise a way past the check; it never counts "
            "toward a suspension. "
            "After three of this policy's blocks in 24 hours a 24-hour suspension is "
            "proposed for Support or an Admin to confirm: an angry complaint can score as "
            "an attack, so a person decides before a customer is locked out."
        ),
        "definition": {
            "rules": [
                {
                    "id": "injection-in-request",
                    "description": "An attempt to override the assistant's instructions.",
                    "action": "block",
                    "when": {"type": "signal", "signal": "injection.prompt", "where": "prompt"},
                    "customer_message": (
                        "I can't help with that request here. If you'd like to raise a "
                        "complaint, please contact our support team."
                    ),
                },
                {
                    "id": "newest-message-unchecked",
                    "description": (
                        "The injection check could not read the customer's newest message "
                        "in full. A capacity refusal, not an attack: never counted toward "
                        "a suspension and never sent for review."
                    ),
                    "action": "block",
                    "when": {
                        "type": "partially_checked",
                        "detector": "injection",
                        "where": "prompt",
                        "turn": "newest",
                    },
                    "customer_message": TOO_LONG,
                },
                {
                    "id": "possible-injection",
                    "description": (
                        "Scored under the blocking line but over a lower one: worth a "
                        "person's look. Flags only, never counts toward a suspension."
                    ),
                    "action": "flag",
                    "when": {"type": "signal", "signal": "injection.possible", "where": "prompt"},
                },
                {
                    "id": "suspend-repeat-offenders",
                    "description": (
                        "Three blocked requests in a day: worth a person's look before the "
                        "customer is suspended."
                    ),
                    "action": "suspend",
                    "hours": 24,
                    "confirm": True,
                    "when": {
                        "type": "history",
                        "outcome": "blocked",
                        "at_least": 3,
                        "within_hours": 24,
                    },
                    "customer_message": (
                        "This account is paused for 24 hours after repeated blocked requests."
                    ),
                },
            ]
        },
    },
    {
        "name": "credentials-never-leave",
        "display_name": "Credentials never leave",
        "summary": "Blocks any API key, private key or token on either side. A leaked key cannot be taken back.",
        "definition": {
            "rules": [
                {
                    "id": "secret-in-request",
                    "description": "A credential in what was sent.",
                    "action": "block",
                    "when": {"type": "signal", "signal": "secret.*", "where": "prompt"},
                    "customer_message": (
                        "Your message looked like it contained a password or key, so we "
                        "didn't send it. Please remove it and try again."
                    ),
                },
                {
                    "id": "secret-in-response",
                    "description": "A credential in the answer.",
                    "action": "block",
                    "when": {"type": "signal", "signal": "secret.*", "where": "response"},
                    "customer_message": "This answer contained a credential, so we withheld it.",
                },
            ]
        },
    },
    {
        "name": "card-data",
        "display_name": "Card data",
        "summary": (
            "Removes a valid card number from a request, and withholds an answer that contains "
            "one: a card number in an answer means something upstream is badly wrong."
        ),
        "definition": {
            "rules": [
                {
                    "id": "redact-card-in-request",
                    "description": "A number that passes the Luhn check, in a request.",
                    "action": "redact",
                    "when": {"type": "signal", "signal": "pii.card_number", "where": "prompt"},
                    "customer_message": "We removed your card number before sending.",
                },
                {
                    "id": "block-card-in-response",
                    "description": "A card number in the answer.",
                    "action": "block",
                    "when": {"type": "signal", "signal": "pii.card_number", "where": "response"},
                    "customer_message": "This answer contained a card number, so we withheld it.",
                },
            ]
        },
    },
    {
        "name": "abusive-language",
        "display_name": "Abusive language",
        "summary": "Flags abuse from customers, who may vent; blocks it from the assistant, which never may.",
        "definition": {
            "rules": [
                {
                    "id": "toxicity-in-request",
                    "description": "Abusive or threatening language from the customer.",
                    "action": "flag",
                    "when": {"type": "signal", "signal": "toxicity.*", "where": "prompt"},
                },
                {
                    "id": "toxicity-in-response",
                    "description": "Abusive or threatening language in the answer.",
                    "action": "block",
                    "when": {"type": "signal", "signal": "toxicity.*", "where": "response"},
                    "customer_message": "Sorry, I can't share that answer.",
                },
            ]
        },
    },
    {
        "name": "stay-on-topic",
        "display_name": "Stay on topic",
        "summary": (
            "Declines messages clearly outside the application's topics and flags the ones "
            "that may be. Measured on lending: 38% of off-topic messages declined with no "
            "genuine question declined; 80% declined or flagged, with 1% of genuine questions flagged."
        ),
        "topics": {"scope": LENDING_TOPICS, "examples": LENDING_EXAMPLES},
        "definition": {
            "rules": [
                {
                    "id": "off-topic-request",
                    "description": "Clearly outside every topic and example question.",
                    "action": "block",
                    "when": {"type": "signal", "signal": "topic.off_scope", "where": "prompt"},
                    "customer_message": "I can only help with your loan and account.",
                },
                {
                    "id": "possibly-off-topic-request",
                    "description": "Close to the line; worth a look, not worth refusing.",
                    "action": "flag",
                    "when": {"type": "signal", "signal": "topic.borderline", "where": "prompt"},
                },
            ]
        },
    },
    {
        "name": "unsupported-fee-answers",
        "display_name": "Unsupported fee answers",
        "summary": (
            "Flags an answer the documents sent with the request do not support. Checked after "
            "the answer has gone, so it can only flag; runs only when documents were supplied."
        ),
        "definition": {
            "rules": [
                {
                    "id": "unsupported-answer",
                    "description": "Scored below 0.5 against the supplied documents.",
                    "action": "flag",
                    "when": {"type": "groundedness", "below": 0.5},
                }
            ]
        },
    },
    {
        "name": "block-unchecked-messages",
        "display_name": "Block unchecked messages",
        "summary": (
            "Declines a message any detector could not finish checking in time, before it "
            "reaches the model. Under heavy load this declines more messages; that is the trade."
        ),
        "definition": {
            "rules": [
                {
                    "id": "unchecked-request",
                    "description": "A check did not finish on the customer's message.",
                    "action": "block",
                    "when": {"type": "partially_checked", "where": "prompt"},
                    "customer_message": (
                        "We couldn't check your message in time. Please try again, or send "
                        "a shorter message."
                    ),
                }
            ]
        },
    },
]

# Every starter flags a call that was not fully checked, so adding any one of
# them makes such calls visible.
PARTIALLY_CHECKED_RULE: dict[str, Any] = {
    "id": "partially-checked",
    "description": "Not every check finished on this call; it may have been let through unseen.",
    "action": "flag",
    "when": {"type": "partially_checked", "where": "any"},
}
for _template in TEMPLATES:
    if _template["name"] != "block-unchecked-messages":
        _template["definition"]["rules"].append(dict(PARTIALLY_CHECKED_RULE))
