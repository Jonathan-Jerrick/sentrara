import { useEffect, useState } from "react";

import { Page, PageHead } from "../components/Shell";
import {
  Empty,
  ErrorState,
  Field,
  Metric,
  Notice,
  Panel,
  Spinner,
  Table,
} from "../components/ui";
import {
  api,
  download,
  type ControlMapping,
  type ExportRow,
  type MonthlyReport,
} from "../lib/api";
import { findingName } from "../lib/findings";
import { ago, count, fullTime, localDay, money } from "../lib/format";
import {
  invalidate,
  useAction,
  useResource,
  useSession,
  useToast,
} from "../state/store";
import { useShell } from "./shell-context";

function thisMonth(): string {
  return new Date().toISOString().slice(0, 7);
}

function pct(value: number): string {
  return `${(value * 100).toFixed(1)}%`;
}

/** The monthly report and the compliance evidence pack. */
export default function Reports() {
  const { openMenu } = useShell();
  const { user } = useSession();
  const [month, setMonth] = useState(thisMonth());
  const [applicationId, setApplicationId] = useState("");
  const report = useResource<MonthlyReport>(
    `/api/v1/reports/monthly?month=${month}${applicationId ? `&application_id=${applicationId}` : ""}`,
  );
  const data = report.data;

  return (
    <>
      <PageHead
        title="Reports"
        description="What happened in a month, and the evidence pack for your own assessment"
        onMenu={openMenu}
        actions={
          <button className="btn btn-sm" onClick={() => window.print()}>
            Print
          </button>
        }
      />
      <Page>
        <div className="flex flex-col gap-4">
          <Panel>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label="Month" htmlFor="r-month">
                <input
                  id="r-month"
                  className="input"
                  type="month"
                  value={month}
                  max={thisMonth()}
                  onChange={(e) => setMonth(e.target.value || thisMonth())}
                />
              </Field>
              <Field label="Application" htmlFor="r-app">
                <select
                  id="r-app"
                  className="input cursor-pointer"
                  value={applicationId}
                  onChange={(e) => setApplicationId(e.target.value)}
                >
                  <option value="">All applications</option>
                  {(user?.applications ?? []).map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </Field>
            </div>
          </Panel>

          {report.error !== null && (
            <ErrorState error={report.error} onRetry={report.reload} />
          )}
          {!data ? (
            report.error === null && <Spinner label="Building the report" />
          ) : (
            <ReportBody data={data} />
          )}
          <EvidencePack />
          <Controls />
        </div>
      </Page>
    </>
  );
}

function ReportBody({ data }: { data: MonthlyReport }) {
  const categories = (["blocked", "redacted"] as const).flatMap((outcome) =>
    Object.entries(data.by_category[outcome]).map(([kind, n]) => ({
      outcome,
      kind,
      n,
    })),
  );
  return (
    <>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Metric
          label="Calls"
          value={count(data.calls.total)}
          hint="Test traffic left out"
        />
        <Metric
          label="Blocked"
          value={pct(data.calls.rates.blocked ?? 0)}
          hint={`${count(data.calls.outcomes.blocked ?? 0)} calls`}
        />
        <Metric
          label="Redacted"
          value={pct(data.calls.rates.redacted ?? 0)}
          hint={`${count(data.calls.outcomes.redacted ?? 0)} calls`}
        />
        <Metric
          label="Spend"
          value={money(data.spend.usd)}
          hint={`${count(data.calls.tokens)} tokens`}
        />
      </div>

      <Panel title="Calls and outcomes" bodyClass="">
        <Table
          head={
            <>
              <th className="head-cell">Outcome</th>
              <th className="head-cell">Calls</th>
              <th className="head-cell">Share</th>
            </>
          }
        >
          <tbody>
            {Object.entries(data.calls.outcomes).map(([outcome, n]) => (
              <tr key={outcome} className="border-b border-line last:border-0">
                <td className="cell text-[13px]">{outcome}</td>
                <td className="cell text-[13px] tabular">{count(n)}</td>
                <td className="cell text-[13px] tabular">
                  {pct(data.calls.rates[outcome] ?? 0)}
                </td>
              </tr>
            ))}
          </tbody>
        </Table>
      </Panel>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <Panel title="Blocks and redactions by category" bodyClass="">
          {categories.length === 0 ? (
            <div className="p-5">
              <Empty title="None this month" />
            </div>
          ) : (
            <Table
              head={
                <>
                  <th className="head-cell">Finding</th>
                  <th className="head-cell">Outcome</th>
                  <th className="head-cell">Calls</th>
                </>
              }
            >
              <tbody>
                {categories.map((row) => (
                  <tr
                    key={`${row.outcome}-${row.kind}`}
                    className="border-b border-line last:border-0"
                  >
                    <td className="cell text-[13px]">
                      {findingName(row.kind)}
                    </td>
                    <td className="cell text-[13px] text-ink-2">
                      {row.outcome}
                    </td>
                    <td className="cell text-[13px] tabular">{count(row.n)}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Panel>

        <Panel title="Disputes and overturns">
          <p className="text-sm">
            {count(data.disputes.total)} disputes (
            {data.disputes.per_1000_calls} per 1,000 calls)
            {Object.keys(data.disputes.by_status).length > 0 &&
              `: ${Object.entries(data.disputes.by_status)
                .map(([status, n]) => `${n} ${status}`)
                .join(", ")}`}
            .
          </p>
          {data.overturns.length > 0 ? (
            <ul className="mt-3 flex flex-col gap-1 text-[13px]">
              {data.overturns.map((o) => (
                <li key={o.detector} className="flex justify-between gap-3">
                  <span>{o.detector}</span>
                  <span className="tabular text-ink-2">
                    {o.overturned} of {o.decided} overturned (
                    {pct(o.overturn_rate)})
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-2 text-[13px] text-ink-3">
              No review decisions this month.
            </p>
          )}
        </Panel>
      </div>

      <Panel
        title="Detector coverage and measured accuracy"
        description={data.accuracy.note}
        bodyClass=""
      >
        <p className="px-5 pt-4 text-[13px]">
          Mean coverage{" "}
          {data.coverage.mean === null ? "—" : pct(data.coverage.mean)};{" "}
          {count(data.coverage.partially_checked)} calls only partly checked (
          {pct(data.coverage.partially_checked_rate)}).
        </p>
        <Table
          head={
            <>
              <th className="head-cell">Detector</th>
              <th className="head-cell">Measure</th>
              <th className="head-cell">Value</th>
            </>
          }
        >
          <tbody>
            {data.accuracy.detectors.map((d) => (
              <tr
                key={d.detector}
                className="border-b border-line last:border-0"
              >
                <td className="cell text-[13px]">{d.name}</td>
                <td className="cell text-[13px] text-ink-2">{d.measure}</td>
                <td className="cell text-[13px] tabular">{d.value}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      </Panel>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <Panel title="Allowances">
          <p className="text-sm tabular">
            {count(data.allowance.near_cap)} customers at 80–99%,{" "}
            {count(data.allowance.at_cap)} at their cap, of{" "}
            {count(data.allowance.customers)} with an allowance.
          </p>
        </Panel>
        <Panel title="Policies that acted most">
          {data.top_policies.length === 0 ? (
            <p className="text-[13px] text-ink-3">None acted this month.</p>
          ) : (
            <ul className="flex flex-col gap-1 text-[13px]">
              {data.top_policies.map((p) => (
                <li key={p.policy} className="flex justify-between gap-3">
                  <span>{p.policy}</span>
                  <span className="tabular text-ink-2">{count(p.calls)}</span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="Incidents">
          {data.incidents.length === 0 ? (
            <p className="text-[13px] text-ink-3">None this month.</p>
          ) : (
            <ul className="flex flex-col gap-1 text-[13px]">
              {data.incidents.map((i, index) => (
                <li key={index}>
                  {i.title}{" "}
                  <span className="text-ink-3">
                    ({i.kind}, {i.status})
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      {data.savings && (
        <Panel
          title="Token savings"
          description="Shown to your company only, never to customers"
        >
          <ul className="flex flex-col gap-1 text-[13px]">
            {Object.entries(data.savings).map(([basis, s]) => (
              <li key={basis} className="flex justify-between gap-3">
                <span>
                  {basis === "estimated"
                    ? "Estimated (labelled as such)"
                    : basis}
                </span>
                <span className="tabular text-ink-2">
                  {count(s.tokens)} tokens · {money(s.usd)}
                </span>
              </li>
            ))}
          </ul>
        </Panel>
      )}
    </>
  );
}

// A queued pack is checked on this often, and this many times: the worker
// usually finishes in seconds, and a pack still queued after two minutes is
// stuck rather than slow.
const POLL_MS = 3000;
const POLL_LIMIT = 40;

function EvidencePack() {
  const toast = useToast();
  const list = useResource<ExportRow[]>("/api/v1/exports");
  const [since, setSince] = useState(localDay(-30));
  const [until, setUntil] = useState(localDay());
  const build = useAction(async () => {
    await api("/api/v1/exports", {
      method: "POST",
      body: JSON.stringify({
        kind: "evidence",
        since: new Date(`${since}T00:00:00`).toISOString(),
        until: new Date(`${until}T23:59:59.999`).toISOString(),
      }),
    });
    invalidate("/api/v1/exports");
    toast(
      "ok",
      "The worker is building the pack; it appears below in a few seconds",
    );
  });
  const fetchOnce = useAction(async (id: string) => {
    await download(`/api/v1/exports/${id}/download`);
    invalidate("/api/v1/exports");
  });
  const packs = (list.data ?? []).filter((row) => row.kind === "evidence");
  const building = packs.some((row) => row.status === "queued");
  const reload = list.reload;

  useEffect(() => {
    if (!building) return;
    let polls = 0;
    const timer = window.setInterval(() => {
      polls += 1;
      reload();
      if (polls >= POLL_LIMIT) window.clearInterval(timer);
    }, POLL_MS);
    return () => {
      window.clearInterval(timer);
    };
  }, [building, reload]);

  return (
    <Panel
      title="Evidence pack"
      description="A zip: a printable report, CSV and JSON attachments, the ledger export with its proof and the offline verifier, mapped to DPDP, the RBI digital lending directions and the OWASP Top 10 for LLM applications"
    >
      <div className="flex flex-col gap-4">
        <Notice tone="warn">
          Evidence for your company's own assessment, not legal advice.
        </Notice>
        <form
          className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_1fr_auto] sm:items-end"
          onSubmit={(event) => {
            event.preventDefault();
            void build.call();
          }}
        >
          <Field label="From" htmlFor="e-since">
            <input
              id="e-since"
              className="input"
              type="date"
              value={since}
              onChange={(e) => setSince(e.target.value)}
              required
            />
          </Field>
          <Field label="To" htmlFor="e-until">
            <input
              id="e-until"
              className="input"
              type="date"
              value={until}
              onChange={(e) => setUntil(e.target.value)}
              required
            />
          </Field>
          <button
            className="btn btn-primary sm:mb-0.5"
            disabled={build.pending}
          >
            {build.pending && <Spinner />}
            Build pack
          </button>
        </form>
        {build.error !== null && <ErrorState error={build.error} />}
        {list.error !== null && (
          <ErrorState error={list.error} onRetry={list.reload} />
        )}
        {packs.length > 0 && (
          <ul className="flex flex-col divide-y divide-line rounded-lg border border-line">
            {packs.map((row) => (
              <li
                key={row.id}
                className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-[13px]"
              >
                <span>
                  {row.since.slice(0, 10)} to {row.until.slice(0, 10)}
                  <span
                    className="ml-2 text-ink-3"
                    title={fullTime(row.created_at)}
                  >
                    requested {ago(row.created_at)}
                  </span>
                </span>
                {row.status === "ready" ? (
                  <button
                    className="btn btn-sm"
                    disabled={fetchOnce.pending}
                    onClick={() => void fetchOnce.call(row.id)}
                  >
                    Download once
                  </button>
                ) : (
                  <span className="text-ink-2">
                    {row.status === "queued" ? "Building" : row.status}
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
        {fetchOnce.error !== null && <ErrorState error={fetchOnce.error} />}
      </div>
    </Panel>
  );
}

function Controls() {
  const map = useResource<{ disclaimer: string; mappings: ControlMapping[] }>(
    "/api/v1/reports/controls",
  );
  return (
    <Panel
      title="Controls mapped"
      description={map.data?.disclaimer}
      bodyClass=""
    >
      {map.error !== null ? (
        <div className="p-4">
          <ErrorState error={map.error} onRetry={map.reload} />
        </div>
      ) : !map.data ? (
        <div className="p-4">
          <Spinner label="Loading" />
        </div>
      ) : (
        <Table
          head={
            <>
              <th className="head-cell">Control</th>
              <th className="head-cell">Framework</th>
              <th className="head-cell">Clause or item</th>
            </>
          }
        >
          <tbody>
            {map.data.mappings.map((m, index) => (
              <tr
                key={index}
                className="border-b border-line align-top last:border-0"
              >
                <td className="cell text-[13px]">
                  {m.control}
                  <span className="block text-xs text-ink-3">{m.evidence}</span>
                </td>
                <td className="cell text-[13px] text-ink-2">{m.framework}</td>
                <td className="cell text-[13px]">{m.reference}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </Panel>
  );
}
