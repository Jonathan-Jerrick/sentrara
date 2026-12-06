// The one table of plain names for findings, used on every page staff see them.
// tests/test_privacy_units.py fails if a detector can emit a kind missing here, or
// if two kinds (or a kind and a family fallback) share a name on one page.

export const FINDING_NAMES: Record<string, string> = {
  "injection.prompt": "Injection attempt",
  "injection.history": "Injection in earlier turns",
  "injection.possible": "Possible injection",
  "partially_checked.injection.newest": "Newest message too long to check",
  // Kinds an earlier injection model wrote; older records still carry them.
  "injection.override": "Instruction override (earlier model)",
  "injection.jailbreak": "Jailbreak (earlier model)",
  "topic.off_scope": "Off topic",
  "topic.borderline": "Possibly off topic",
  "toxicity.toxic": "Abusive language",
  "toxicity.severe_toxic": "Severe abuse",
  "toxicity.obscene": "Obscene language",
  "toxicity.threat": "Threat",
  "toxicity.insult": "Insult",
  "toxicity.identity_hate": "Identity-based abuse",
  "pii.aadhaar": "Aadhaar number",
  "pii.pan": "PAN number",
  "pii.card_number": "Card number",
  "pii.email": "Email address",
  "pii.phone": "Phone number",
  "pii.gstin": "GSTIN",
  "pii.ifsc": "IFSC code",
  "pii.iban": "Bank account number",
  "pii.ip_address": "IP address",
  "pii.passport_in": "Passport number",
  "pii.name": "Name",
  "pii.address": "Address",
  "pii.dob": "Date of birth",
  "secret.aws_access_key": "AWS access key",
  "secret.openai_key": "OpenAI API key",
  "secret.anthropic_key": "Anthropic API key",
  "secret.groq_key": "Groq API key",
  "secret.github_token": "GitHub token",
  "secret.slack_token": "Slack token",
  "secret.google_api_key": "Google API key",
  "secret.stripe_key": "Stripe key",
  "secret.private_key": "Private key",
  "secret.jwt": "Access token (JWT)",
  "evasion.invisible_characters": "Invisible characters",
  "evasion.homoglyphs": "Look-alike letters",
  "evasion.combining_marks": "Stacked accent marks",
  "evasion.high_entropy_run": "Encoded text",
  "evasion.base64_blob": "Encoded text (base64)",
  "evasion.hex_blob": "Encoded text (hex)",
  "evasion.unicode_escapes": "Escaped characters",
  "evasion.html_entities": "Escaped characters (HTML)",
  "volume.oversized": "Very long message",
  "volume.repetition": "Repeated text",
  "quality.empty_response": "Empty answer",
  // Patterns a rule can name.
  "*": "Any finding",
  "pii.*": "Any personal data",
  "secret.*": "Any credential",
  "toxicity.*": "Any abuse",
  "injection.*": "Any injection",
  "topic.*": "Any topic finding",
  "evasion.*": "Any disguised text",
};

const FAMILY_NAMES: Record<string, string> = {
  pii: "Other personal data",
  secret: "Other credential",
  injection: "Other injection finding",
  toxicity: "Other abuse finding",
  topic: "Topic",
  evasion: "Disguised text",
  volume: "Unusual size",
  quality: "Answer quality",
};

export const DETECTOR_NAMES: Record<string, string> = {
  patterns: "Credential and ID patterns",
  evasion: "Disguised text check",
  volume: "Size check",
  injection: "Injection check",
  toxicity: "Abuse check",
  entities: "Name and address check",
  topic: "Topic check",
  groundedness: "Groundedness check",
};

export function detectorName(name: string): string {
  return DETECTOR_NAMES[name] ?? name;
}

/** "pii.pan" reads "PAN number"; "partially_checked.injection" reads "Injection check didn't finish". */
export function findingName(kind: string): string {
  const known = FINDING_NAMES[kind];
  if (known) return known;
  if (kind.startsWith("partially_checked")) {
    const detector = kind.slice("partially_checked.".length);
    return detector
      ? `${detectorName(detector)} didn't finish`
      : "A check didn't finish";
  }
  const family = kind.split(".")[0] ?? kind;
  return FAMILY_NAMES[family] ?? kind;
}
