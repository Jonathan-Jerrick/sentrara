/** Plain names for codes the API returns. */

export const MODE_NAME: Record<string, string> = {
  draft: 'draft',
  shadow: 'in trial (shadow)',
  awaiting_approval: 'awaiting approval',
  enforce: 'enforcing',
  off: 'off',
}

export const MECHANISM_NAME: Record<string, string> = {
  cache: 'Answered from cache',
  history_trim: 'Older history trimmed',
  duplicate_documents: 'Repeated documents removed',
  answer_ceiling: 'Answer length capped',
  reasoning_effort: 'Reasoning effort lowered',
  refusal: 'Refused before the provider',
}

const BASIS_NAME: Record<string, string> = {
  measured: 'measured',
  estimated: 'estimate',
  applied: 'applied',
}

export function mechanismName(mechanism: string, basis: string): string {
  return `${MECHANISM_NAME[mechanism] ?? mechanism} (${BASIS_NAME[basis] ?? basis})`
}

/** A policy author's rule id, "partially-checked", read as "Partially checked". */
export function ruleName(id: string): string {
  const words = id.replace(/[-_]+/g, ' ').trim()
  return words ? words[0]!.toUpperCase() + words.slice(1) : id
}
