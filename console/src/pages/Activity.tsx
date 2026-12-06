import { useState } from "react";
import { Link } from "react-router-dom";

import { Page, PageHead } from "../components/Shell";
import {
  Empty,
  ErrorState,
  Field,
  Panel,
  SkeletonRows,
  Status,
  Table,
} from "../components/ui";
import type { ActivityRow } from "../lib/api";
import { findingName } from "../lib/findings";
import { ruleName } from "../lib/labels";
import { ago, count, fullTime, money, ms } from "../lib/format";
import { useResource, useSession } from "../state/store";
import { useShell } from "./shell-context";

const CATEGORIES = {
  secrets: "Credentials",
  indian_identifiers: "Indian identifiers",
  personal_data: "Other personal data",
  injection: "Injection",
  toxicity: "Abuse",
  off_topic: "Off topic",
} as const;

/** Calls across the organisation, as metadata only. */
export default function Activity() {
  const { openMenu } = useShell();
  const { user, can } = useSession();
  const lookup = can("customers.read");
  const [application, setApplication] = useState("");
  const [customer, setCustomer] = useState("");
  const [outcome, setOutcome] = useState("");
  const [rule, setRule] = useState("");
  const [category, setCategory] = useState("");
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const [pages, setPages] = useState<string[]>([""]);

  const query = new URLSearchParams({ limit: "50" });
  if (application) query.set("application_id", application);
  if (customer && lookup) query.set("customer", customer.trim());
  if (outcome) query.set("outcome", outcome);
  if (rule) query.set("rule", rule.trim());
  if (category) query.set("category", category);
  if (since) query.set("since", new Date(`${since}T00:00:00`).toISOString());
  if (until)
    query.set("until", new Date(`${until}T23:59:59.999`).toISOString());
  const cursor = pages[pages.length - 1];
  if (cursor) query.set("before", cursor);
  const page = useResource<{ items: ActivityRow[]; next: string | null }>(
    `/api/v1/activity?${query}`,
  );
  const reset = (set: (v: string) => void) => (value: string) => {
    set(value);
    setPages([""]);
  };

  return (
    <>
      <PageHead
        title="Activity"
        description="Every call as metadata: never what was said"
        onMenu={openMenu}
      />
      <Page>
        <Panel bodyClass="">
          <div className="grid grid-cols-1 gap-3 border-b border-line p-4 sm:grid-cols-2 lg:grid-cols-4">
            <Field label="Application" htmlFor="a-app">
              <select
                id="a-app"
                className="input cursor-pointer"
                value={application}
                onChange={(e) => reset(setApplication)(e.target.value)}
              >
                <option value="">Every application</option>
                {(user?.applications ?? []).map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            </Field>
            {lookup && (
              <Field
                label="Customer id"
                htmlFor="a-customer"
                hint="Exact, as your app sends it"
              >
                <input
                  id="a-customer"
                  className="input font-mono"
                  value={customer}
                  onChange={(e) => reset(setCustomer)(e.target.value)}
                />
              </Field>
            )}
            <Field label="Outcome" htmlFor="a-outcome">
              <select
                id="a-outcome"
                className="input cursor-pointer"
                value={outcome}
                onChange={(e) => reset(setOutcome)(e.target.value)}
              >
                <option value="">Any</option>
                {["allowed", "redacted", "flagged", "blocked", "refused"].map(
                  (o) => (
                    <option key={o} value={o}>
                      {o}
                    </option>
                  ),
                )}
              </select>
            </Field>
            <Field label="Finding category" htmlFor="a-category">
              <select
                id="a-category"
                className="input cursor-pointer"
                value={category}
                onChange={(e) => reset(setCategory)(e.target.value)}
              >
                <option value="">Any</option>
                {Object.entries(CATEGORIES).map(([key, label]) => (
                  <option key={key} value={key}>
                    {label}
                  </option>
                ))}
              </select>
            </Field>
            <Field
              label="Rule id"
              htmlFor="a-rule"
              hint="As written in the policy"
            >
              <input
                id="a-rule"
                className="input font-mono"
                value={rule}
                onChange={(e) => reset(setRule)(e.target.value)}
              />
            </Field>
            <Field label="From" htmlFor="a-since">
              <input
                id="a-since"
                type="date"
                className="input"
                value={since}
                onChange={(e) => reset(setSince)(e.target.value)}
              />
            </Field>
            <Field label="To" htmlFor="a-until">
              <input
                id="a-until"
                type="date"
                className="input"
                value={until}
                onChange={(e) => reset(setUntil)(e.target.value)}
              />
            </Field>
          </div>
          {!lookup && (
            <p className="border-b border-line px-4 py-2 text-xs text-ink-3">
              Your role does not see customer ids, so none are shown or
              searchable here.
            </p>
          )}
          {page.error !== null && (
            <div className="p-4">
              <ErrorState error={page.error} onRetry={page.reload} />
            </div>
          )}
          <Table
            head={
              <>
                <th className="head-cell">When</th>
                <th className="head-cell">Application</th>
                {lookup && <th className="head-cell">Customer</th>}
                <th className="head-cell">Outcome</th>
                <th className="head-cell">Findings</th>
                <th className="head-cell">Rule</th>
                <th className="head-cell">Tokens</th>
                <th className="head-cell">Added</th>
              </>
            }
          >
            {page.loading && !page.data ? (
              <SkeletonRows rows={8} cols={lookup ? 8 : 7} />
            ) : (
              <tbody>
                {(page.data?.items ?? []).map((row) => (
                  <tr
                    key={row.call_id}
                    className="border-b border-line align-top last:border-0"
                  >
                    <td className="cell text-[13px] whitespace-nowrap">
                      <Link
                        className="underline-offset-4 hover:underline"
                        to={`/app/a/${row.application_id}/calls/${row.call_id}`}
                        title={fullTime(row.created_at)}
                      >
                        {ago(row.created_at)}
                      </Link>
                    </td>
                    <td className="cell text-[13px]">{row.application}</td>
                    {lookup && (
                      <td className="cell font-mono text-[12px]">
                        {row.customer_id ?? "none"}
                      </td>
                    )}
                    <td className="cell">
                      <Status value={row.outcome} />
                      {row.partially_checked && (
                        <span className="ml-1 text-xs text-ink-3">
                          partly checked
                        </span>
                      )}
                    </td>
                    <td className="cell text-[13px] text-ink-2">
                      {row.findings.map(findingName).join(", ") || "—"}
                    </td>
                    <td className="cell text-[13px] text-ink-2">
                      {row.policy ?? (row.risk_flag ? "Risk score, no rule" : "—")}
                      {row.rules.length > 0 && (
                        <span className="block font-mono text-[11px] text-ink-3">
                          {row.rules.map(ruleName).join(", ")}
                        </span>
                      )}
                    </td>
                    <td className="cell text-[13px] tabular">
                      {row.cached ? "from cache" : count(row.tokens)}
                      <span className="block text-[11px] text-ink-3">
                        {money(row.cost_usd)}
                      </span>
                    </td>
                    <td className="cell text-[13px] tabular">
                      {ms(row.overhead_ms)}
                    </td>
                  </tr>
                ))}
              </tbody>
            )}
          </Table>
          {page.data && page.data.items.length === 0 && (
            <div className="p-5">
              <Empty title="No calls match" />
            </div>
          )}
          <div className="flex items-center justify-between border-t border-line px-4 py-3">
            <button
              className="btn btn-sm"
              disabled={pages.length < 2}
              onClick={() => setPages(pages.slice(0, -1))}
            >
              Newer
            </button>
            <button
              className="btn btn-sm"
              disabled={!page.data?.next}
              onClick={() =>
                page.data?.next && setPages([...pages, page.data.next])
              }
            >
              Older
            </button>
          </div>
        </Panel>
      </Page>
    </>
  );
}
