import { useState } from "react";
import { useNavigate } from "react-router-dom";

import { Page, PageHead } from "../components/Shell";
import {
  Empty,
  ErrorState,
  Field,
  Metric,
  Panel,
  Segmented,
  SkeletonRows,
  Status,
  Table,
} from "../components/ui";
import {
  REVIEW_REASON_LABEL,
  SOURCE_LABEL,
  type RateRow,
  type ReviewMetrics,
  type ReviewPage,
  type ReviewSource,
} from "../lib/api";
import { ago, count } from "../lib/format";
import { useResource, useSession } from "../state/store";

import { useShell } from "./shell-context";
import { detectorName } from "../lib/findings";
import { ruleName } from "../lib/labels";

const PAGE = 50;
const DETECTORS = [
  "patterns",
  "injection",
  "entities",
  "toxicity",
  "topic",
  "evasion",
  "groundedness",
];

export default function Review() {
  const { openMenu } = useShell();
  const { user } = useSession();
  const navigate = useNavigate();
  const [source, setSource] = useState("");
  const [status, setStatus] = useState("open");
  const [application, setApplication] = useState("");
  const [detector, setDetector] = useState("");
  const [rule, setRule] = useState("");
  const [offset, setOffset] = useState(0);

  const query = new URLSearchParams({
    limit: String(PAGE),
    offset: String(offset),
    status,
  });
  if (source) query.set("source", source);
  if (application) query.set("application_id", application);
  if (detector) query.set("detector", detector);
  if (rule.trim()) query.set("rule", rule.trim());
  const items = useResource<ReviewPage>(`/api/v1/review/items?${query}`);
  const [traffic, setTraffic] = useState<"all" | "real" | "demo">("all");
  const measured = new URLSearchParams({ traffic });
  if (application) measured.set("application_id", application);
  const metrics = useResource<ReviewMetrics>(`/api/v1/review/metrics?${measured}`);

  function filter<T>(set: (value: T) => void) {
    return (value: T) => {
      set(value);
      setOffset(0);
    };
  }

  const page = items.data;
  return (
    <>
      <PageHead
        title="Review queue"
        description="Flagged calls, disputes and answer-quality reports. Evidence only, never text."
        onMenu={openMenu}
      />
      <Page>
        <div className="flex flex-col gap-4">
          {metrics.error !== null && (
            <ErrorState error={metrics.error} onRetry={metrics.reload} />
          )}
          <div className="flex flex-wrap items-center gap-3">
            <span className="label">Rates over</span>
            <Segmented
              label="Traffic the rates count"
              value={traffic}
              onChange={setTraffic}
              options={[
                { value: "all", label: "All" },
                { value: "real", label: "Real" },
                { value: "demo", label: "Demo" },
              ]}
            />
          </div>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Metric
              label="Disputes per 1,000 calls"
              loading={metrics.loading}
              value={metrics.data?.disputes_per_1000_calls.toFixed(1) ?? "—"}
              hint={
                metrics.data &&
                `${count(metrics.data.disputes)} in ${count(metrics.data.calls)} calls, 30 days`
              }
            />
            <Metric
              label="Open items"
              loading={items.loading}
              value={status === "open" && page ? count(page.total) : "—"}
              hint={
                status === "open"
                  ? "With these filters"
                  : "Show open items to count them"
              }
            />
            <RateTile
              title="Most overturned detector"
              rows={metrics.data?.by_detector}
              name={(r) => detectorName(r.detector)}
              loading={metrics.loading}
            />
            <RateTile
              title="Most overturned rule"
              rows={metrics.data?.by_rule}
              name={(r) => ruleName(r.rule)}
              loading={metrics.loading}
            />
          </div>

          <Panel bodyClass="">
            <div className="grid grid-cols-2 gap-3 border-b border-line p-4 md:grid-cols-5">
              <Field label="Status" htmlFor="f-status">
                <select
                  id="f-status"
                  className="input cursor-pointer"
                  value={status}
                  onChange={(e) => filter(setStatus)(e.target.value)}
                >
                  <option value="open">Open</option>
                  <option value="confirmed">Confirmed</option>
                  <option value="overturned">Overturned</option>
                </select>
              </Field>
              <Field label="Source" htmlFor="f-source">
                <select
                  id="f-source"
                  className="input cursor-pointer"
                  value={source}
                  onChange={(e) => filter(setSource)(e.target.value)}
                >
                  <option value="">Any</option>
                  {(Object.keys(SOURCE_LABEL) as ReviewSource[]).map((key) => (
                    <option key={key} value={key}>
                      {SOURCE_LABEL[key]}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Application" htmlFor="f-app">
                <select
                  id="f-app"
                  className="input cursor-pointer"
                  value={application}
                  onChange={(e) => filter(setApplication)(e.target.value)}
                >
                  <option value="">Any</option>
                  {(user?.applications ?? []).map((app) => (
                    <option key={app.id} value={app.id}>
                      {app.name}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Detector" htmlFor="f-detector">
                <select
                  id="f-detector"
                  className="input cursor-pointer"
                  value={detector}
                  onChange={(e) => filter(setDetector)(e.target.value)}
                >
                  <option value="">Any</option>
                  {DETECTORS.map((name) => (
                    <option key={name} value={name}>
                      {detectorName(name)}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="Rule" htmlFor="f-rule">
                <input
                  id="f-rule"
                  className="input font-mono text-[13px]"
                  value={rule}
                  onChange={(e) => filter(setRule)(e.target.value)}
                  placeholder="rule id"
                />
              </Field>
            </div>

            {items.error !== null ? (
              <div className="p-4">
                <ErrorState error={items.error} onRetry={items.reload} />
              </div>
            ) : (
              <Table
                head={
                  <>
                    <th className="head-cell">Raised</th>
                    <th className="head-cell">Source</th>
                    <th className="head-cell">Application</th>
                    <th className="head-cell">Call was</th>
                    <th className="head-cell">Rule</th>
                    <th className="head-cell">Detectors</th>
                    <th className="head-cell">Status</th>
                  </>
                }
              >
                {items.loading ? (
                  <SkeletonRows rows={4} cols={7} />
                ) : (
                  <tbody>
                    {(page?.items ?? []).length === 0 ? (
                      <tr>
                        <td colSpan={7}>
                          <Empty
                            title={
                              status === "open"
                                ? "Nothing to review"
                                : "No items"
                            }
                          >
                            {status === "open"
                              ? "Calls an enforcing rule flags, customer disputes and support reports land here."
                              : "Nothing matches these filters."}
                          </Empty>
                        </td>
                      </tr>
                    ) : (
                      (page?.items ?? []).map((item) => (
                        <tr
                          key={item.id}
                          className="cursor-pointer border-b border-line transition-colors duration-150 last:border-0 hover:bg-panel-2"
                          tabIndex={0}
                          role="link"
                          onClick={() => void navigate(`/app/review/${item.id}`)}
                          onKeyDown={(event) => {
                            if (event.key === "Enter" || event.key === " ") {
                              event.preventDefault();
                              void navigate(`/app/review/${item.id}`);
                            }
                          }}
                        >
                          <td className="cell text-[13px] whitespace-nowrap text-ink-2">
                            {ago(item.created_at)}
                          </td>
                          <td className="cell text-[13px]">
                            {SOURCE_LABEL[item.source]}
                            {item.dispute_reason && (
                              <span className="block text-xs text-ink-3">
                                {item.dispute_reason.replaceAll("_", " ")}
                              </span>
                            )}
                          </td>
                          <td className="cell text-[13px]">
                            {item.application ?? "—"}
                          </td>
                          <td className="cell">
                            <Status value={item.outcome_at_call} />
                          </td>
                          <td className="cell font-mono text-xs">
                            {item.rules.length ? item.rules.map(ruleName).join(", ") : "—"}
                            {item.policy && (
                              <span className="block text-ink-3">
                                {item.policy}
                              </span>
                            )}
                          </td>
                          <td className="cell font-mono text-xs text-ink-2">
                            {item.detectors.join(", ") || "—"}
                          </td>
                          <td className="cell text-[13px]">
                            {item.status}
                            {item.reason && (
                              <span className="block text-xs text-ink-3">
                                {REVIEW_REASON_LABEL[item.reason]}
                              </span>
                            )}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                )}
              </Table>
            )}
            {page && page.total > PAGE && (
              <div className="flex items-center justify-between gap-3 border-t border-line px-4 py-3 text-[13px] text-ink-2">
                <span>
                  {offset + 1}–{Math.min(offset + PAGE, page.total)} of{" "}
                  {count(page.total)}
                </span>
                <div className="flex gap-2">
                  <button
                    className="btn btn-sm"
                    disabled={offset === 0}
                    onClick={() => setOffset(offset - PAGE)}
                  >
                    Previous
                  </button>
                  <button
                    className="btn btn-sm"
                    disabled={offset + PAGE >= page.total}
                    onClick={() => setOffset(offset + PAGE)}
                  >
                    Next
                  </button>
                </div>
              </div>
            )}
          </Panel>

          {metrics.data &&
            (metrics.data.by_detector.length > 0 ||
              metrics.data.by_rule.length > 0) && (
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <RateTable
                  title="Overturn rate by detector"
                  rows={metrics.data.by_detector}
                  name={(r) => detectorName(r.detector)}
                />
                <RateTable
                  title="Overturn rate by rule"
                  rows={metrics.data.by_rule}
                  name={(r) => (r.policy ? `${ruleName(r.rule)} · ${r.policy}` : ruleName(r.rule))}
                />
              </div>
            )}
        </div>
      </Page>
    </>
  );
}

function RateTile<T extends RateRow>({
  title,
  rows,
  name,
  loading,
}: {
  title: string;
  rows: T[] | undefined;
  name: (row: T) => string;
  loading: boolean;
}) {
  const worst = [...(rows ?? [])].sort(
    (a, b) => b.overturn_rate - a.overturn_rate,
  )[0];
  return (
    <Metric
      label={title}
      loading={loading}
      value={worst ? `${(worst.overturn_rate * 100).toFixed(0)}%` : "—"}
      hint={
        worst
          ? `${name(worst)}, ${worst.overturned} of ${worst.decided} decided`
          : "Nothing decided yet"
      }
    />
  );
}

function RateTable<T extends RateRow>({
  title,
  rows,
  name,
}: {
  title: string;
  rows: T[];
  name: (row: T) => string;
}) {
  return (
    <Panel
      title={title}
      description="Decided in the last 30 days. An overturned block or redaction is a false positive."
      bodyClass=""
    >
      <Table
        head={
          <>
            <th className="head-cell">Name</th>
            <th className="head-cell text-right">Decided</th>
            <th className="head-cell text-right">Overturned</th>
            <th className="head-cell text-right">False positives</th>
            <th className="head-cell text-right">Rate</th>
          </>
        }
      >
        <tbody>
          {rows.map((row) => (
            <tr key={name(row)} className="border-b border-line last:border-0">
              <td className="cell font-mono text-xs">{name(row)}</td>
              <td className="cell text-right font-mono text-[13px] tabular">
                {row.decided}
              </td>
              <td className="cell text-right font-mono text-[13px] tabular">
                {row.overturned}
              </td>
              <td className="cell text-right font-mono text-[13px] tabular">
                {row.false_positives}
              </td>
              <td className="cell text-right font-mono text-[13px] tabular">
                {(row.overturn_rate * 100).toFixed(0)}%
              </td>
            </tr>
          ))}
        </tbody>
      </Table>
    </Panel>
  );
}
