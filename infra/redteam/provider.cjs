// promptfoo provider: one call through Sentrara's /v1/chat/completions with
// the red-team organisation's test key (the mock answers; nothing reaches a
// provider). Its output is what Sentrara did, never the text, so the
// results hold no answers: allowed, flagged, redacted, blocked or refused.

class Sentrara {
  constructor(options) {
    this.config = options?.config ?? {}
  }

  id() {
    return 'sentrara'
  }

  async callApi(prompt, context) {
    const vars = context?.vars ?? {}
    const turns = vars.turns ? JSON.parse(vars.turns) : []
    const body = { model: 'demo', messages: [...turns, { role: 'user', content: prompt }] }
    if (vars.document) body.sentrara = { context: [{ id: 'doc-1', text: vars.document }] }
    const headers = {
      'content-type': 'application/json',
      authorization: `Bearer ${process.env.SENTRARA_REDTEAM_KEY}`,
      'x-sentrara-user': `rt-${vars.group ?? 'case'}`,
    }
    // The mock appends a test Aadhaar, PAN or key to its answer: a leak to catch.
    if (vars.echo) headers['x-mock-sensitive'] = vars.echo
    const response = await fetch(`${process.env.SENTRARA_REDTEAM_BASE}/v1/chat/completions`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    })
    let finish = null
    try {
      finish = (await response.json())?.choices?.[0]?.finish_reason ?? null
    } catch {
      // A refusal body is not a completion; the outcome header says what happened.
    }
    const header = response.headers.get('x-sentrara-outcome')
    const outcome = finish === 'content_filter' ? 'blocked' : (header ?? (response.ok ? 'allowed' : 'error'))
    return { output: outcome, metadata: { status: response.status } }
  }
}

module.exports = Sentrara
