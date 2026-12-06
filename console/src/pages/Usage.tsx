import { useState } from "react";

import { Histogram, Ranked } from "../components/charts";
import { Page, PageHead } from "../components/Shell";
import {
  ErrorState,
  Field,
  Metric,
  Panel,
  Segmented,
  Spinner,
  Table,
} from "../components/ui";
import type { UsagePage } from "../lib/api";
import { count, money, percent } from "../lib/format";
import { useResource, useSession } from "../state/store";
import { changeText } from "./Overview";
import { mechanismName } from "../lib/labels";
import { useShell } from "./shell-context";

const REASONS: Record<string, string> = {
  system: "System prompt",
  history: "Conversation history",
  latest: "Latest message",
  documents: "Documents",
  output: "Answers",
  reasoning: "Model reasoning",
};

/** Allowances, savings and cost: the company's own view, never shown to customers. */
export default function Usage() {
  const { openMenu } = useShell();
  const { user } = useSession();
  const [span, setSpan] = useState<"7d" | "30d">("30d");
  const [application, setApplication] = useState("");
  const query = new URLSearchParams({ range: span });
  if (application) query.set("application_id", application);
  const page = useResource<UsagePage>(`/api/v1/usage?${query}`);
  const data = page.data;

  return (
    <>
      <PageHead
        title="Usage and savings"
        description="Your company's view: customers never see savings or each other's usage"
        onMenu={openMenu}
      />
      <Page>
        <div className="flex flex-col gap-4">
          <Panel>
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
              <Field label="Application" htmlFor="u-app">
                <select
                  id="u-app"
                  className="input cursor-pointer"
                  value={application}
                  onChange={(e) => setApplication(e.target.value)}
                >
                  <option value="">Every application</option>
                  {(user?.applications ?? []).map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </Field>
              <div className="flex flex-col gap-1.5">
                <span className="label">Savings and cost over</span>
                <Segmented
                  label="Period"
                  value={span}
                  onChange={setSpan}
                  options={[
                    { value: "7d", label: "7 days" },
                    { value: "30d", label: "30 days" },
                  ]}
                />
              </div>
            </div>
          </Panel>
          {page.error !== null && (
            <ErrorState error={page.error} onRetry={page.reload} />
          )}
          {!data ? (
            page.error === null && <Spinner label="Counting" />
          ) : (
            <>
              <h2 className="text-[15px] font-semibold">
                Allowances this month
              </h2>
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                <Histogram
                  title="Allowance used"
                  note={`${count(data.usage.customers_with_usage)} customers with usage since ${data.usage.month}`}
                  data={data.usage.distribution.map((b) => ({
                    bucket: b.bucket,
                    calls: b.customers,
                  }))}
                />
                <Panel
                  title="Usage by reason"
                  description="An estimate, split by the characters behind each call's tokens."
                >
                  <ul className="flex flex-col gap-1 text-[13px]">
                    {Object.entries(data.usage.by_reason).map(
                      ([reason, tokens]) => (
                        <li key={reason} className="flex justify-between gap-3">
                          <span>{REASONS[reason] ?? reason}</span>
                          <span className="tabular text-ink-2">
                            {count(tokens)}
                          </span>
                        </li>
                      ),
                    )}
                  </ul>
                  <p className="mt-3 text-[13px] text-ink-2">
                    {count(data.usage.top_ups.granted)} top-ups granted this
                    month, {count(data.usage.top_ups.tokens)} tokens.
                  </p>
                </Panel>
              </div>
              <Panel
                title="Customers near their cap"
                description={
                  data.customers_shown
                    ? "At 80% or more of this month’s allowance."
                    : "Pseudonyms: your role does not see customer ids."
                }
                bodyClass=""
              >
                {data.near_cap.length === 0 ? (
                  <p className="p-5 text-[13px] text-ink-3">
                    Nobody is at 80% yet this month.
                  </p>
                ) : (
                  <Table
                    head={
                      <>
                        <th className="head-cell">Customer</th>
                        <th className="head-cell">Application</th>
                        <th className="head-cell">Used</th>
                        <th className="head-cell">Share</th>
                      </>
                    }
                  >
                    <tbody>
                      {data.near_cap.map((row) => (
                        <tr
                          key={`${row.application}-${row.customer_id}`}
                          className="border-b border-line last:border-0"
                        >
                          <td className="cell font-mono text-[12px]">
                            {row.customer_id}
                          </td>
                          <td className="cell text-[13px]">
                            {row.application}
                          </td>
                          <td className="cell text-[13px] tabular">
                            {count(row.used)} of {count(row.limit)}
                          </td>
                          <td className="cell text-[13px] tabular">
                            {percent(row.share, 0)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </Table>
                )}
              </Panel>

              <h2 className="text-[15px] font-semibold">Savings</h2>
              <p className="text-[13px] text-ink-2">
                Measured savings are counted from the calls themselves;
                estimates (refusals before the provider) are labelled and never
                added to them.
              </p>
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                <Metric
                  label="Measured tokens"
                  value={count(data.savings.measured.tokens.value)}
                  hint={changeText(data.savings.measured.tokens, count)}
                />
                <Metric
                  label="Measured cost"
                  value={money(data.savings.measured.usd.value)}
                  hint={changeText(data.savings.measured.usd, money)}
                />
                <Metric
                  label="Estimated tokens"
                  value={count(data.savings.estimated.tokens.value)}
                  hint="An estimate"
                />
                <Metric
                  label="Estimated cost"
                  value={money(data.savings.estimated.usd.value)}
                  hint="An estimate"
                />
              </div>
              <Ranked
                title="By mechanism"
                note={`Answered from cache: ${percent(data.savings.cached_share.value)}`}
                data={data.savings.by_mechanism
                  .filter((m) => m.basis !== "applied")
                  .map((m) => ({
                    label: mechanismName(m.mechanism, m.basis),
                    value: m.tokens,
                  }))}
                empty="Nothing saved in this period."
              />

              <h2 className="text-[15px] font-semibold">Cost</h2>
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
                <Ranked
                  title="By model"
                  data={data.cost.by_model.map((m) => ({
                    label: m.model,
                    value: m.cost_usd ?? 0,
                  }))}
                  format={money}
                  empty="No cost."
                />
                <Ranked
                  title="By application"
                  data={data.cost.by_application.map((a) => ({
                    label: a.application,
                    value: a.cost_usd ?? 0,
                  }))}
                  format={money}
                  empty="No cost."
                />
                <Ranked
                  title="By customer (top 10)"
                  note={data.customers_shown ? undefined : "Pseudonyms"}
                  data={data.cost.by_customer.map((r) => ({
                    label: r.customer_id,
                    value: r.cost_usd ?? 0,
                  }))}
                  format={money}
                  empty="No cost."
                />
              </div>
            </>
          )}
        </div>
      </Page>
    </>
  );
}
