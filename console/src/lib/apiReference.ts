/** The API reference on the Connect page. A test holds every path here to a real route. */

export type Endpoint = { method: string; path: string; what: string };

/** Called by your app with an application key (`Authorization: Bearer sentrara_live_…`). */
export const GATEWAY: Endpoint[] = [
  { method: "POST", path: "/v1/chat/completions", what: "Chat completions, OpenAI-compatible; streaming included" },
  { method: "GET", path: "/v1/models", what: "The models this application may use" },
  { method: "GET", path: "/v1/customers/{customer_id}/usage", what: "A customer's allowance and usage by reason, for your app to show them" },
  { method: "POST", path: "/v1/calls/{call_id}/disputes", what: "The customer's \"this was a mistake\", with a reason code" },
  { method: "GET", path: "/v1/calls/{call_id}/disputes", what: "Where that dispute stands: open, upheld or rejected" },
  { method: "POST", path: "/v1/customers/{customer_id}/data-requests", what: "Access, erasure or withdrawn consent, on the customer's behalf" },
  { method: "GET", path: "/v1/customers/{customer_id}/data-requests/{request_id}", what: "A data request's status" },
  { method: "GET", path: "/v1/customers/{customer_id}/data-requests/{request_id}/report", what: "The access report, fetched once, for the customer only" },
];

/** The website's own API, with the session cookie and `X-CSRF-Token` on every write. */
export const CONSOLE: Endpoint[] = [
  { method: "GET", path: "/api/v1/applications", what: "Applications" },
  { method: "GET", path: "/api/v1/applications/{application_id}/calls", what: "An application's calls, as metadata" },
  { method: "GET", path: "/api/v1/applications/{application_id}/customers/{customer_id}", what: "One customer's page" },
  { method: "GET", path: "/api/v1/policies", what: "Policies" },
  { method: "POST", path: "/api/v1/policies/{policy_id}/approve", what: "Approve a revision to enforce" },
  { method: "GET", path: "/api/v1/review/items", what: "The review queue (not /api/v1/review)" },
  { method: "GET", path: "/api/v1/review/items/{item_id}", what: "One review item with its evidence" },
  { method: "POST", path: "/api/v1/review/items/{item_id}/decision", what: "Confirm or overturn, with a reason code" },
  { method: "GET", path: "/api/v1/review/metrics", what: "Disputes per 1,000 calls and overturn rates" },
  { method: "GET", path: "/api/v1/activity", what: "Every call across the organisation" },
  { method: "GET", path: "/api/v1/dashboard", what: "The whole dashboard in one request" },
  { method: "GET", path: "/api/v1/audit", what: "The audit log" },
  { method: "POST", path: "/api/v1/exports", what: "An export with its proof" },
  { method: "GET", path: "/api/v1/status", what: "Help and status" },
];
