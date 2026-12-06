import { useState, type ReactNode } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";

import {
  Histogram,
  Meter,
  Outcomes,
  Ranked,
  Series,
} from "../components/charts";
import { IconCheck } from "../components/Icons";
import { Page, PageHead } from "../components/Shell";
import {
  ErrorState,
  Field,
  Metric,
  Notice,
  Panel,
  Segmented,
  Spinner,
  Table,
} from "../components/ui";
import {
  api,
  type Change,
  type FullDashboard,
  type Range,
  type SetupChecklist,
} from "../lib/api";
import {
  backlogLine,
  bucketLabel,
  count,
  fullTime,
  localDay,
  money,
  ms,
  percent,
  rupees,
} from "../lib/format";
import { detectorName } from "../lib/findings";
import { MODE_NAME, mechanismName, ruleName } from "../lib/labels";
import {
  invalidate,
  useAction,
  useResource,
  useSession,
  useToast,
} from "../state/store";
import { useShell } from "./shell-context";

type Traffic = "all" | "real" | "demo";

const CATEGORY_LABEL: Record<string, string> = {
  secrets: "Credentials",
  indian_identifiers: "Indian identifiers",
  personal_data: "Other personal data",
  injection: "Injection",
  toxicity: "Abuse",
  off_topic: "Off topic",
  other: "Other",
};

const REASON_LABEL: Record<string, string> = {
  system: "System prompt",
  history: "Conversation history",
  latest: "Latest message",
  documents: "Documents",
  output: "Answers",
  reasoning: "Model reasoning",
};

/** "up 12% on the previous period", in words, so the direction never rests on colour. */
export function changeText(
  change: Change<number | null>,
  format: (v: number) => string,
): string {
  const { value, previous } = change;
  if (value === null || previous === null) return "no earlier figure";
  if (previous === 0)
    return value === 0 ? "unchanged" : `was ${format(previous)}`;
  const delta = (value - previous) / Math.abs(previous);
  if (Math.abs(delta) < 0.005) return "unchanged";
  return `${delta > 0 ? "▲ up" : "▼ down"} ${Math.abs(delta * 100).toFixed(0)}% (was ${format(previous)})`;
}

function Figure({
  label,
  change,
  format,
}: {
  label: string;
  change: Change<number | null>;
  format: (v: number) => string;
}) {
  return (
    <Metric
      label={label}
      value={change.value === null ? "—" : format(change.value)}
      hint={changeText(change, format)}
    />
  );
}

const asCount = (v: number) => count(v);
const asShare = (v: number) => percent(v);

export default function Overview() {
  const { openMenu } = useShell();
  const { applicationId } = useParams<{ applicationId: string }>();
  const navigate = useNavigate();
  const { can, user } = useSession();
  const [span, setSpan] = useState<Range>("7d");
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const [traffic, setTraffic] = useState<Traffic>("all");

  const query = new URLSearchParams({ range: span, traffic });
  if (applicationId) query.set("application_id", applicationId);
  const custom = span === "custom" && since && until;
  if (custom) {
    query.set("since", new Date(`${since}T00:00:00`).toISOString());
    query.set("until", new Date(`${until}T23:59:59.999`).toISOString());
  }
  const board = useResource<FullDashboard>(
    span !== "custom" || custom ? `/api/v1/dashboard?${query}` : null,
  );
  const setup = useResource<SetupChecklist>(
    can("applications.write") ? "/api/v1/setup" : null,
  );
  const data = board.data;
  const current = user?.applications.find((a) => a.id === applicationId);

  return (
    <>
      <PageHead
        title="Overview"
        description={current ? current.name : "Every application"}
        onMenu={openMenu}
        actions={
          <button
            className="btn btn-sm"
            onClick={board.reload}
            disabled={board.refreshing}
          >
            {board.refreshing && <Spinner />}
            Refresh
          </button>
        }
      />
      <Page>
        <div className="flex flex-col gap-4">
          {setup.data && !setup.data.done && (
            <SetupCard checklist={setup.data} />
          )}

          <Panel>
            <div className="flex flex-col gap-3 lg:flex-row lg:flex-wrap lg:items-end">
              <Field label="Application" htmlFor="o-app">
                <select
                  id="o-app"
                  className="input cursor-pointer"
                  value={applicationId ?? ""}
                  onChange={(e) =>
                    void navigate(
                      e.target.value
                        ? `/app/a/${e.target.value}`
                        : "/app/overview",
                    )
                  }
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
                <span className="label">Period</span>
                <Segmented
                  label="Period"
                  value={span}
                  onChange={setSpan}
                  options={[
                    { value: "24h", label: "24 hours" },
                    { value: "7d", label: "7 days" },
                    { value: "30d", label: "30 days" },
                    { value: "custom", label: "Custom" },
                  ]}
                />
              </div>
              {span === "custom" && (
                <>
                  <Field label="From" htmlFor="o-since">
                    <input
                      id="o-since"
                      type="date"
                      className="input"
                      value={since}
                      onChange={(e) => setSince(e.target.value)}
                    />
                  </Field>
                  <Field label="To" htmlFor="o-until">
                    <input
                      id="o-until"
                      type="date"
                      className="input"
                      value={until}
                      onChange={(e) => setUntil(e.target.value)}
                    />
                  </Field>
                </>
              )}
              <div className="flex flex-col gap-1.5">
                <span className="label">Traffic</span>
                <Segmented
                  label="Traffic"
                  value={traffic}
                  onChange={setTraffic}
                  options={[
                    { value: "all", label: "All" },
                    { value: "real", label: "Real" },
                    { value: "demo", label: "Demo" },
                  ]}
                />
              </div>
            </div>
            {data && (
              <p className="mt-3 text-xs text-ink-3">
                {fullTime(data.window.start)} to {fullTime(data.window.end)},
                each figure beside the same length of time before it. Test-key
                calls are left out.
              </p>
            )}
          </Panel>

          {board.error !== null && (
            <ErrorState error={board.error} onRetry={board.reload} />
          )}
          {span === "custom" && !custom && (
            <Notice>Choose both dates for a custom period.</Notice>
          )}
          {!data && board.error === null && (span !== "custom" || custom) && (
            <Spinner label="Counting" />
          )}
          {data && <Groups data={data} />}
        </div>
      </Page>
    </>
  );
}

function SetupCard({ checklist }: { checklist: SetupChecklist }) {
  const left = checklist.steps.filter((s) => !s.done).length;
  return (
    <Panel
      title="Setup checklist"
      description={`${left} of ${checklist.steps.length} steps left. Each is read from what exists, and this card goes once they are done.`}
      action={
        <Link className="btn btn-sm btn-primary" to="/app/setup">
          Continue setup
        </Link>
      }
    >
      <ul className="grid grid-cols-1 gap-2 sm:grid-cols-5">
        {checklist.steps.map((step) => (
          <li key={step.key} className="flex items-center gap-2 text-[13px]">
            <span
              className={`grid size-5 shrink-0 place-items-center rounded-full border ${
                step.done
                  ? "border-ok-line bg-ok-bg text-ok"
                  : "border-line-2 text-ink-3"
              }`}
              aria-hidden="true"
            >
              {step.done && <IconCheck size={12} />}
            </span>
            <span>
              {step.label}
              <span className="sr-only">
                {step.done ? " (done)" : " (to do)"}
              </span>
            </span>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function Section({
  title,
  description,
  children,
}: {
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <section className="flex flex-col gap-3" aria-label={title}>
      <div>
        <h2 className="text-[15px] font-semibold">{title}</h2>
        {description && <p className="text-[13px] text-ink-2">{description}</p>}
      </div>
      {children}
    </section>
  );
}

function Groups({ data }: { data: FullDashboard }) {
  const bucket = data.window.bucket;
  const t = data.traffic_group;
  const o = data.outcomes;
  const q = data.quality;
  const l = data.latency;
  const c = data.cost;
  const h = data.health;
  return (
    <div className="flex flex-col gap-6">
      <Section title="Traffic">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Figure label="Calls" change={t.calls} format={asCount} />
          <Figure
            label="Active customers"
            change={t.active_customers}
            format={asCount}
          />
          <Figure
            label="Calls per customer"
            change={t.calls_per_customer}
            format={(v) => v.toFixed(1)}
          />
          <Figure
            label="Peak calls per minute"
            change={t.peak_per_minute}
            format={asCount}
          />
        </div>
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <Series
            title={bucket === "hour" ? "Calls per hour" : "Calls per day"}
            data={data.series.map((r) => ({
              label: bucketLabel(r.at, bucket),
              value: r.calls,
            }))}
            format={count}
          />
          <Ranked
            title="Calls by application"
            data={t.by_application.map((r) => ({
              label: r.application,
              value: r.calls,
            }))}
            empty="No calls in this period."
          />
        </div>
      </Section>

      <Section
        title="Outcomes"
        description="Counts and rates; what shadow policies would have done is counted apart."
      >
        <Outcomes
          allowed={o.counts.allowed?.value ?? 0}
          flagged={o.counts.flagged?.value ?? 0}
          redacted={o.counts.redacted?.value ?? 0}
          blocked={o.counts.blocked?.value ?? 0}
          refused={o.counts.refused?.value ?? 0}
        />
        <Panel bodyClass="">
          <Table
            head={
              <>
                <th className="head-cell">Outcome</th>
                <th className="head-cell">Calls</th>
                <th className="head-cell">Rate</th>
                <th className="head-cell">Against the previous period</th>
              </>
            }
          >
            <tbody>
              {(
                [
                  "allowed",
                  "redacted",
                  "flagged",
                  "blocked",
                  "suspended",
                  "refused",
                ] as const
              ).map((name) => (
                <tr key={name} className="border-b border-line last:border-0">
                  <td className="cell text-[13px]">{name}</td>
                  <td className="cell text-[13px] tabular">
                    {count(o.counts[name]?.value ?? 0)}
                  </td>
                  <td className="cell text-[13px] tabular">
                    {percent(o.rates[name]?.value)}
                  </td>
                  <td className="cell text-[13px] text-ink-2">
                    {o.rates[name] ? changeText(o.rates[name], asShare) : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
          <p className="border-t border-line px-4 py-3 text-[13px] text-ink-2">
            Shadow policies would also have blocked{" "}
            {count(o.would_have.blocked)}, redacted{" "}
            {count(o.would_have.redacted)} and flagged{" "}
            {count(o.would_have.flagged)} calls.
          </p>
        </Panel>
        <Ranked
          title="Calls acted on, by policy"
          data={o.by_policy.map((p) => ({
            label: `${p.policy} (${MODE_NAME[p.mode] ?? p.mode})`,
            value: p.acted,
          }))}
          empty="No policy acted in this period."
        />
      </Section>

      <Section title="Protection">
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <Panel title="Findings by category" bodyClass="">
            <Table
              head={
                <>
                  <th className="head-cell">Category</th>
                  <th className="head-cell">Calls</th>
                  <th className="head-cell">Against the previous period</th>
                </>
              }
            >
              <tbody>
                {data.protection.categories.map((row) => (
                  <tr
                    key={row.category}
                    className="border-b border-line last:border-0"
                  >
                    <td className="cell text-[13px]">
                      {CATEGORY_LABEL[row.category] ?? row.category}
                    </td>
                    <td className="cell text-[13px] tabular">
                      {count(row.value ?? 0)}
                    </td>
                    <td className="cell text-[13px] text-ink-2">
                      {changeText(row, asCount)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </Panel>
          <Ranked
            title="Rules that fired most"
            data={data.protection.rules.map((r) => ({
              label: `${r.policy}: ${ruleName(r.rule)}`,
              value: r.fired,
            }))}
            empty="No enforcing rule fired."
          />
          <Series
            title={bucket === "hour" ? "Attacks per hour" : "Attacks per day"}
            note="Calls with an injection finding"
            data={data.series.map((r) => ({
              label: bucketLabel(r.at, bucket),
              value: r.attacks,
            }))}
            format={count}
          />
          <Ranked
            title="Customers with the most blocks"
            note={
              data.customers_shown
                ? undefined
                : "Pseudonyms: your role does not see customer ids"
            }
            data={data.protection.customers_most_blocked.map((r) => ({
              label: r.customer_id,
              value: r.blocks,
            }))}
            empty="No customer was blocked."
          />
        </div>
      </Section>

      <Section title="Answer quality">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Figure
            label="Checked answers grounded"
            change={q.grounded_share}
            format={asShare}
          />
          <Figure
            label="Unsupported answers"
            change={q.unsupported}
            format={asCount}
          />
          <Figure
            label="Disputes per 1,000 calls"
            change={q.disputes_per_1000}
            format={(v) => v.toFixed(2)}
          />
          <Figure
            label="Overturn rate"
            change={q.overturn_rate}
            format={asShare}
          />
        </div>
        <p className="text-[13px] text-ink-2">
          The overturn rate is the measured false-positive rate: decisions in
          this period that went against the detector or rule.
        </p>
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <Ranked
            title="Overturned, by detector"
            data={q.by_detector.map((r) => ({
              label: `${r.detector} (${r.overturned} of ${r.decided})`,
              value: r.overturned,
            }))}
            empty="No review decisions in this period."
          />
          <Ranked
            title="Overturned, by rule"
            data={q.by_rule.map((r) => ({
              label: `${r.policy}: ${ruleName(r.rule)} (${r.overturned} of ${r.decided})`,
              value: r.overturned,
            }))}
            empty="No review decisions in this period."
          />
        </div>
      </Section>

      <Section
        title="Customer usage"
        description={`This month (IST, from ${data.usage.month}); allowances are monthly whatever the period above.`}
      >
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <Histogram
            title="Allowance used"
            note={`${count(data.usage.customers_with_usage)} customers with usage`}
            data={data.usage.distribution.map((b) => ({
              bucket: b.bucket,
              calls: b.customers,
            }))}
          />
          <Panel
            title="Usage by reason"
            description="An estimate: each call's tokens split by the characters behind them."
          >
            <ul className="flex flex-col gap-1 text-[13px]">
              {Object.entries(data.usage.by_reason).map(([reason, tokens]) => (
                <li key={reason} className="flex justify-between gap-3">
                  <span>{REASON_LABEL[reason] ?? reason}</span>
                  <span className="tabular text-ink-2">
                    {count(tokens)} tokens
                  </span>
                </li>
              ))}
            </ul>
            <p className="mt-3 text-[13px] text-ink-2">
              {count(data.usage.near_cap)} customers at 80–99% of their
              allowance, {count(data.usage.at_cap)} at it;{" "}
              {count(data.usage.top_ups.granted)} top-ups granted (
              {count(data.usage.top_ups.tokens)} tokens).
            </p>
          </Panel>
        </div>
      </Section>

      {data.savings && (
        <Section
          title="Savings"
          description="Shown to your company only. Measured and estimated are never added together."
        >
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Figure
              label="Measured tokens saved"
              change={data.savings.measured.tokens}
              format={asCount}
            />
            <Figure
              label="Measured cost saved"
              change={data.savings.measured.usd}
              format={money}
            />
            <Figure
              label="Estimated tokens saved"
              change={data.savings.estimated.tokens}
              format={asCount}
            />
            <Figure
              label="Calls answered from cache"
              change={data.savings.cached_share}
              format={asShare}
            />
          </div>
          <Ranked
            title="Tokens saved by mechanism"
            note={`${count(data.savings.tokens_trimmed)} tokens trimmed from history`}
            data={data.savings.by_mechanism
              .filter((m) => m.basis !== "applied")
              .map((m) => ({
                label: mechanismName(m.mechanism, m.basis),
                value: m.tokens,
              }))}
            empty="Nothing saved in this period."
          />
        </Section>
      )}

      <Section
        title="Latency"
        description="Added time is Sentrara's own; provider time is the rest of each call."
      >
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
          <Panel title="Added by Sentrara">
            <Percentiles values={l.added_ms} />
            <p className="mt-2 text-xs text-ink-3">
              p95 {changeText(l.added_p95_ms, (v) => ms(v))}
            </p>
          </Panel>
          <Panel title="Provider">
            <Percentiles values={l.provider_ms} />
            <p className="mt-2 text-xs text-ink-3">
              Time to first token: p50 {ms(l.ttft_ms.p50)}, p95{" "}
              {ms(l.ttft_ms.p95)}
            </p>
          </Panel>
          <Panel title="Errors by type">
            <ul className="flex flex-col gap-1 text-[13px] tabular">
              <li className="flex justify-between">
                <span>Refused (4xx)</span>
                <span>{count(l.errors.client_4xx)}</span>
              </li>
              <li className="flex justify-between">
                <span>Budget (402)</span>
                <span>{count(l.errors.budget_402)}</span>
              </li>
              <li className="flex justify-between">
                <span>Limits (429)</span>
                <span>{count(l.errors.limit_429)}</span>
              </li>
              <li className="flex justify-between">
                <span>Recording down (503)</span>
                <span>{count(l.errors.recording_503)}</span>
              </li>
              <li className="flex justify-between">
                <span>Provider (5xx)</span>
                <span>{count(l.errors.provider_5xx.value)}</span>
              </li>
            </ul>
          </Panel>
        </div>
        {l.by_application_model.length > 0 && (
          <Panel bodyClass="">
            <Table
              head={
                <>
                  <th className="head-cell">Application</th>
                  <th className="head-cell">Model</th>
                  <th className="head-cell">Calls</th>
                  <th className="head-cell">Added p50 / p95</th>
                  <th className="head-cell">Provider p95</th>
                </>
              }
            >
              <tbody>
                {l.by_application_model.map((r) => (
                  <tr
                    key={`${r.application}-${r.model}`}
                    className="border-b border-line last:border-0"
                  >
                    <td className="cell text-[13px]">{r.application}</td>
                    <td className="cell font-mono text-[12px]">{r.model}</td>
                    <td className="cell text-[13px] tabular">
                      {count(r.calls)}
                    </td>
                    <td className="cell text-[13px] tabular">
                      {ms(r.added_p50_ms)} / {ms(r.added_p95_ms)}
                    </td>
                    <td className="cell text-[13px] tabular">
                      {ms(r.provider_p95_ms)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </Panel>
        )}
      </Section>

      <Section title="Cost">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Figure label="Cost" change={c.usd} format={money} />
          <Metric
            label="In rupees"
            value={c.inr.value === null ? "—" : rupees(c.inr.value)}
            hint={
              c.inr.rate
                ? `at ₹${c.inr.rate} per $, as of ${c.inr.as_of}`
                : "No rate set"
            }
          />
          <Figure label="Tokens" change={c.tokens.total} format={asCount} />
          <Metric
            label="Month-end forecast"
            value={money(c.forecast_usd.value)}
            hint={`A straight-line projection from ${c.forecast_usd.days_elapsed.toFixed(1)} of ${c.forecast_usd.days_in_month} days`}
          />
        </div>
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
          <Series
            title={bucket === "hour" ? "Cost per hour" : "Cost per day"}
            note="Its own chart, never sharing an axis with calls"
            data={data.series.map((r) => ({
              label: bucketLabel(r.at, bucket),
              value: r.cost_usd ?? 0,
            }))}
            format={money}
          />
          {c.budget_usd ? (
            <Meter
              title="Spend this month against budget"
              used={c.month_to_date_usd ?? 0}
              cap={c.budget_usd}
              fraction={c.used_fraction}
              format={money}
            />
          ) : (
            <Panel title="Spend this month">
              <p className="text-sm tabular">
                {money(c.month_to_date_usd ?? 0)}; no budget set.
              </p>
            </Panel>
          )}
          <Ranked
            title="Cost by model"
            data={c.by_model.map((m) => ({
              label: m.model,
              value: m.cost_usd ?? 0,
            }))}
            format={money}
            empty="No cost in this period."
          />
          <Ranked
            title="Cost by customer (top 10)"
            note={
              data.customers_shown
                ? undefined
                : "Pseudonyms: your role does not see customer ids"
            }
            data={c.by_customer.map((r) => ({
              label: r.customer_id,
              value: r.cost_usd ?? 0,
            }))}
            format={money}
            empty="No customer cost in this period."
          />
        </div>
        {c.tokens && (
          <p className="text-[13px] text-ink-2 tabular">
            Tokens in {count(c.tokens.in)}, out {count(c.tokens.out)}, reasoning{" "}
            {count(c.tokens.reasoning)}.
          </p>
        )}
        <RupeeRate current={c.inr} />
      </Section>

      <Section title="System health">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Figure
            label="Detector coverage"
            change={h.coverage}
            format={asShare}
          />
          <Figure
            label="Calls only partly checked"
            change={h.partially_checked_share}
            format={asShare}
          />
          <Metric
            label="Redis"
            value={h.redis.status === "up" ? "Up" : "Down"}
            hint={
              h.queue
                ? backlogLine(h.queue)
                : "Queue unknown"
            }
            tone={h.redis.status === "up" ? undefined : "bad"}
          />
          <Metric
            label="Last ledger check"
            value={
              h.chain_checks.ledger
                ? h.chain_checks.ledger.valid
                  ? "Holds"
                  : "Broken"
                : "Not yet"
            }
            hint={
              h.chain_checks.ledger
                ? fullTime(h.chain_checks.ledger.checked_at)
                : "The worker checks hourly"
            }
            tone={
              h.chain_checks.ledger && !h.chain_checks.ledger.valid
                ? "bad"
                : undefined
            }
          />
        </div>
        <p className="text-[13px] text-ink-2">
          {h.degraded_detectors.length
            ? `Detectors with failed runs in this period: ${h.degraded_detectors.join(", ")}. See Detectors.`
            : "No detector failed to run in this period."}{" "}
          Models live:{" "}
          {h.models_live
            .map((m) => `${detectorName(m.detector)} ${m.version.split("/")[0]}`)
            .join(", ") ||
            "none seen in the last day"}
          .
        </p>
      </Section>

      <p className="text-xs text-ink-3">Counted in {data.query_ms} ms.</p>
    </div>
  );
}

function Percentiles({
  values,
}: {
  values: { p50: number | null; p95: number | null; p99?: number | null };
}) {
  return (
    <dl className="grid grid-cols-3 gap-2 text-[13px]">
      <div>
        <dt className="text-xs text-ink-3">p50</dt>
        <dd className="font-mono tabular">{ms(values.p50)}</dd>
      </div>
      <div>
        <dt className="text-xs text-ink-3">p95</dt>
        <dd className="font-mono tabular">{ms(values.p95)}</dd>
      </div>
      <div>
        <dt className="text-xs text-ink-3">p99</dt>
        <dd className="font-mono tabular">{ms(values.p99 ?? null)}</dd>
      </div>
    </dl>
  );
}

function RupeeRate({ current }: { current: FullDashboard["cost"]["inr"] }) {
  const { can } = useSession();
  const toast = useToast();
  const [rate, setRate] = useState(current.rate ? String(current.rate) : "");
  const [asOf, setAsOf] = useState(
    current.as_of ?? localDay(),
  );
  const save = useAction(async () => {
    await api("/api/v1/organization/rupee-rate", {
      method: "PUT",
      body: JSON.stringify({ inr_per_usd: Number(rate), as_of: asOf }),
    });
    invalidate("/api/v1/dashboard");
    toast("ok", "Rupee rate saved");
  });
  if (!can("organization.manage")) return null;
  return (
    <form
      className="flex flex-col gap-3 sm:flex-row sm:items-end"
      onSubmit={(event) => {
        event.preventDefault();
        void save.call();
      }}
    >
      <Field
        label="Rupees per dollar"
        htmlFor="inr-rate"
        hint="Entered by you; no rate service is called"
      >
        <input
          id="inr-rate"
          className="input tabular"
          type="number"
          step="0.0001"
          min="0.0001"
          value={rate}
          onChange={(e) => setRate(e.target.value)}
          required
        />
      </Field>
      <Field label="As of" htmlFor="inr-asof">
        <input
          id="inr-asof"
          className="input"
          type="date"
          value={asOf}
          onChange={(e) => setAsOf(e.target.value)}
          required
        />
      </Field>
      <button className="btn sm:mb-5" disabled={save.pending || !rate}>
        {save.pending && <Spinner />}
        Save rate
      </button>
      {save.error !== null && <ErrorState error={save.error} />}
    </form>
  );
}
