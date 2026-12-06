/** How-to articles and the changelog shown under Help and status. */

export type Article = {
  slug: string;
  title: string;
  steps: string[];
  note?: string;
};

export const ARTICLES: Article[] = [
  {
    slug: "connect",
    title: "Connect your app",
    steps: [
      "Applications → New application. Name it after the feature it serves, such as a support bot.",
      'Settings → Provider: paste your Groq key (it is checked against Groq before it is saved) or choose "Demo model (no network)" to try things without one.',
      "Settings → API keys: mint a test key (sentrara_test_) for your own tests and a live key (sentrara_live_) for production. Each is shown once; Sentrara keeps only its hash.",
      "Connect: copy the snippet for your language. The only change in your code is the base URL and the key.",
      "Send your customer’s id on every call in the user field or the X-Sentrara-User header. Customer-facing applications refuse a call without one.",
      "Send a test call from the Setup checklist, then open Calls to see it recorded.",
    ],
    note: "Test keys always answer from the mock provider and never reach a real one, and their calls are left out of the dashboard.",
  },
  {
    slug: "policy",
    title: "Write a policy and take it to enforce",
    steps: [
      'Policies → New policy, and start from a template such as "Indian identity numbers".',
      'Each rule says: when this is found on this side, do this, and tell the customer this. Add exceptions for words that sit next to a false match, such as "loan account".',
      "Sandbox: type your own made-up sample text and check what the provider would receive and what the customer would see. Never paste a real customer’s message.",
      'Save it in shadow. It records what it would have done and changes nothing; the Overview counts its "would have" outcomes.',
      "After a few days with no surprising disputes, request approval. An Admin or Owner who did not write the policy approves it, and it enforces from then on.",
      "While your organisation has only one Owner or Admin, that person approves their own revision; it reads \"Approved by its author (single approver)\" here, in the audit log and in the evidence pack. Once a second Owner or Admin joins, someone else approves.",
    ],
    note: "Every save is a revision; any revision can be restored, and a restored one runs in shadow until it is approved again.",
  },
  {
    slug: "dispute",
    title: "Handle a dispute",
    steps: [
      'Review queue: disputes arrive when a customer presses "this was a mistake" in your app, or Support files one from a call.',
      "Open the item. The evidence shows the detector, its score, the finding categories, the rule and the customer’s recent pattern. It never shows what was said.",
      "Confirm when the call was handled correctly; overturn when it was not, with the reason code that fits.",
      "Overturning a block lifts any suspension that block’s policy set. Your app hears the result through the dispute.resolved webhook.",
    ],
    note: "Overturns are the measured false-positive rate: they appear on the Overview and the Detectors page.",
  },
  {
    slug: "suspension",
    title: "Confirm or dismiss a proposed suspension",
    steps: [
      "When a customer reaches a suspend rule's count (in Stop prompt injection, three blocks in 24 hours), Sentrara proposes a suspension instead of locking them out. It appears on the customer's page and in the review queue as \"Suspension proposed\".",
      "Look at the blocks: their detector scores and finding categories, and the customer's recent pattern. An angry complaint can score as an attack.",
      "Confirm to suspend for the rule's hours, counted from now; or dismiss with a reason. A dismissal restarts the count, so the same blocks never propose again.",
      "Support (for their applications), Admins and the Owner decide. Both are audited; the proposal and a confirmed suspension reach your app as webhooks.",
    ],
    note: "A company can choose automatic suspension on the rule instead, in the policy editor; it is not the default.",
  },
  {
    slug: "data-request",
    title: "Answer a data request",
    steps: [
      "Requests arrive from your app through the API, or Support opens one from a customer’s page.",
      "Privacy → Data requests shows the type, the customer id, counts and dates; never the content.",
      "Access: approve, and Sentrara seals a report your app fetches once, within 7 days, for the customer. Nobody here can open it.",
      "Erasure: approve, then confirm on the page. The customer’s training text and key are deleted and their id becomes a random token everywhere. It cannot be undone.",
      "A withdrawal of consent is handled at once, with no approval: their training text and key are deleted.",
    ],
  },
  {
    slug: "evidence-pack",
    title: "Read the evidence pack",
    steps: [
      "Reports → Evidence pack: choose the period. The worker builds the zip, which can be downloaded once.",
      "report.html is the printable summary: outcomes, blocks and redactions by category, disputes, detector accuracy, incidents and the integrity checks.",
      "controls.csv maps each control to DPDP Act 2023 sections, RBI Digital Lending Directions paragraphs and OWASP LLM Top 10 items, with the file that evidences it.",
      "call-records.zip is the ledger export with its proof. Customer ids in it are pseudonyms that hold within this pack only.",
      "audit-events.zip is included only when the person who built the pack may read the audit log.",
    ],
    note: "The pack is evidence for your own assessment, not legal advice.",
  },
  {
    slug: "verify-export",
    title: "Verify an export offline",
    steps: [
      "Audit log → Exports: export call records or audit events for a date range, as CSV (a zip with proof.json) or JSON.",
      "Copy the public key from the Audit log page. Take it from the website, not from the file.",
      "Run: python verify_export.py the-export.zip --public-key KEY. It needs Python 3.10 or later and the cryptography package.",
      "OK means every row hashes to what was signed and the signatures hold: the export signs its own last row, and checkpoints sign every 50th record.",
      "Without a key the result is UNVERIFIED. --trust-embedded-key checks against the key inside the file, and the result says so.",
    ],
    note: "One changed byte in a covered field, or a row recomputed after the last signature, fails the check. The customer id and a few other columns sit outside the hash so that an erasure can replace them; the result lists them, and a change to them is not detected.",
  },
  {
    slug: "owner-recovery",
    title: "Locked out of the Owner account",
    steps: [
      "If another Owner can still sign in, they reset your two-factor or send you a reset link from Members. Nothing else is needed.",
      "If you are the only Owner and have lost both your password and your authenticator, Sentrara cannot email you. Write to the Sentrara operator from your company's usual contact address, naming your organisation, your username and how to reach you.",
      "The operator checks who you are outside the product, for example on a video call against the details your company gave at sign-up, and gives you a ticket reference.",
      "The operator then ends your sessions, resets your two-factor and sends you a one-time reset link that works for 30 minutes. Set a new password, then enrol two-factor again at sign-in. (Operators: docker compose run --rm ops recover-owner --organization <slug> --username <name> --reason <text> --reference <ticket>, which runs with a database role of its own.)",
      "The recovery is written to your organisation's audit log as operator.owner_recovered, with the reason and the ticket, and a security incident opens so every other Owner or Admin sees it.",
    ],
    note: "The operator can do this only from the server; there is no web page or API for it.",
  },
  {
    slug: "confirm-code",
    title: "Why Sentrara asks for a code again",
    steps: [
      "Some actions change who holds access or where data goes: minting or rotating a live key, setting a provider key, changing a member's role or removing them, resetting someone's two-factor or issuing a reset link, approving an erasure, exporting or building the evidence pack, and changing retention or training.",
      "Each needs a code from your authenticator app entered in the last ten minutes. Signing in counts, so straight after sign-in you are not asked.",
      "When you are asked, a small window opens over the page. Enter the code and the action you started carries on; Cancel leaves everything as it was.",
      "A session that has been idle ends on its own: after 30 minutes for Owners, Admins and Privacy officers, after 8 hours for everyone else, and 7 days after sign-in in any case.",
    ],
    note: "A stolen session cookie alone cannot do any of the actions above. Wrong codes count toward the account's sign-in lock.",
  },
  {
    slug: "api-paths",
    title: "API paths for scripts",
    steps: [
      "Your app talks to /v1 with an application key: /v1/chat/completions, /v1/models, /v1/customers/{customer id}/usage, /v1/customers/{customer id}/data-requests, and /v1/calls/{call id}/disputes.",
      "The website's own API is /api/v1 with your session and the X-CSRF-Token header on every write. The review queue is /api/v1/review/items (one item: /api/v1/review/items/{id}, its decision: .../decision) and its figures /api/v1/review/metrics; /api/v1/review alone is not a path.",
      "Calls are /api/v1/applications/{id}/calls; a customer's page is /api/v1/applications/{id}/customers/{customer}; policies are /api/v1/policies; the audit log is /api/v1/audit; status is /api/v1/status.",
      "The full list is on the Connect page under API reference.",
    ],
  },
  {
    slug: "documents",
    title: "Send your documents for checking",
    steps: [
      "Send the passages your app retrieved for a question in sentrara.context, as a list of {\"id\", \"text\"}. Sentrara checks the answer against them (groundedness) and keys the answer cache on them.",
      "sentrara.context is checked, never forwarded: Sentrara takes it out of the request before the provider sees anything, so the model cannot read it.",
      "So put the same passages in your messages too, word for word, usually in the system message. The model then answers from them, and the check compares the answer with exactly what the model read.",
      "Usage by reason counts passage text found in your messages as \"Looking up policy documents\", and a passage repeated in one request is sent once.",
    ],
    note: "The record keeps how many documents were sent and their ids, never their text.",
  },
  {
    slug: "long-messages",
    title: "Long messages and the injection check",
    steps: [
      "The injection check reads the customer's newest message first, up to about 950 tokens (roughly 3,800 characters of English).",
      "A newest message it cannot read in full is refused by Stop prompt injection with \"Your message is too long for me to check. Please shorten it and try again.\" Padding a message is otherwise a way to hide an attack.",
      "That refusal is a capacity refusal, not an attack: it never counts toward a suspension and never goes to the review queue.",
      "Documents your app sends that cannot be checked in full are flagged as partly checked, not refused. A chat request body over 256 KB is refused with 413.",
    ],
  },
];

export type Release = { version: string; date: string; changes: string[] };

export const CHANGELOG: Release[] = [
  {
    version: "0.1.0-beta.1",
    date: "December 2026",
    changes: [
      "The gateway: one base URL in front of your provider. Every message and answer is checked for prompt injection, personal data, topic and groundedness, then allowed, redacted, flagged or blocked, priced and recorded in a hash-chained ledger that holds no message text.",
      "Policies with four-eyes approval, a sandbox and a shadow mode; a review queue for flags, disputes and suspensions; a customer page for Support.",
      "Per-customer monthly allowances, reserved before a call is forwarded, and suspensions proposed for a person to confirm unless the company chooses automatic ones.",
      "Token savings that are measured, never assumed: caching, history trimming, duplicate documents and answer ceilings.",
      "Privacy: training use off by default with per-customer keys, data requests (access, erasure, withdrawn consent) and an erasure log.",
      "Operations: alerts and incidents with Slack and Discord, signed webhooks, signed exports with an offline verifier, a monthly report and an evidence pack.",
      "Seven roles, two-factor for everyone, short sessions for the roles that can change the most, and recent-code checks before any sensitive change.",
      "A dashboard, Activity, Usage and savings, Detectors (with the red-team results and independent evaluation sets), a setup checklist, and this page.",
    ],
  },
];
