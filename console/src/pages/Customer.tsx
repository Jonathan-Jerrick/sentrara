import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { ProposalDecision } from "../components/ProposalDecision";
import { Page, PageHead } from "../components/Shell";
import {
  Empty,
  ErrorState,
  Field,
  Loading,
  Notice,
  Panel,
  Spinner,
  Status,
  Table,
} from "../components/ui";
import {
  api,
  DATA_REQUEST_LABEL,
  DATA_REQUEST_STATUS_LABEL,
  DISPUTE_REASON_LABEL,
  LIFT_REASON_LABEL,
  REFUSAL_LABEL,
  TOP_UP_REASON_LABEL,
  type CustomerDetail,
  type LiftReason,
  type TimelineRow,
  type TopUpReason,
} from "../lib/api";
import {
  ago,
  count,
  fullTime,
  suspensionLine,
} from "../lib/format";
import {
  invalidate,
  useAction,
  useResource,
  useSession,
  useToast,
} from "../state/store";

import { useApplicationRoutes, useShell } from "./shell-context";
import { findingName } from '../lib/findings'

export default function Customer() {
  const { id = "" } = useParams();
  const { openMenu } = useShell();
  const { api: path, to } = useApplicationRoutes();
  const customer = useResource<CustomerDetail>(path(`/customers/${id}`));
  const timeline = useResource<TimelineRow[]>(
    path(`/customers/${id}/timeline`),
  );
  const crumb = { label: "Customers", to: to("customers") };

  if (customer.error !== null) {
    return (
      <>
        <PageHead title="Customer" crumb={crumb} onMenu={openMenu} />
        <Page>
          <ErrorState error={customer.error} onRetry={customer.reload} />
        </Page>
      </>
    );
  }
  if (!customer.data) {
    return (
      <>
        <PageHead title="Customer" crumb={crumb} onMenu={openMenu} />
        <Page>
          <Loading label="Loading customer" />
        </Page>
      </>
    );
  }

  const data = customer.data;
  return (
    <>
      <PageHead
        title={data.external_id}
        crumb={crumb}
        description={`First seen ${ago(data.first_seen_at)}, last seen ${ago(data.last_seen_at)}`}
        onMenu={openMenu}
      />
      <Page>
        <div className="flex flex-col gap-4">
          {data.proposals.length > 0 && <ProposalsPanel customer={data} />}
          <SuspensionPanel customer={data} />
          <AllowancePanel customer={data} />
          <DisputesPanel customer={data} />
          <DataRequestsPanel customer={data} />
          <Panel
            title="Last 50 calls"
            description="What happened and what the customer was shown. No message text is kept."
            bodyClass=""
          >
            {timeline.error !== null ? (
              <div className="p-4">
                <ErrorState error={timeline.error} onRetry={timeline.reload} />
              </div>
            ) : !timeline.data ? (
              <Loading label="Loading calls" />
            ) : timeline.data.length === 0 ? (
              <Empty title="No calls yet">
                This customer's calls appear here as they are recorded.
              </Empty>
            ) : (
              <Table
                head={
                  <>
                    <th className="head-cell">When</th>
                    <th className="head-cell">Outcome</th>
                    <th className="head-cell">Found</th>
                    <th className="head-cell">Rule</th>
                    <th className="head-cell">Customer was shown</th>
                    <th className="head-cell text-right">Tokens</th>
                    <th className="head-cell">
                      <span className="sr-only">Call</span>
                    </th>
                  </>
                }
              >
                <tbody>
                  {timeline.data.map((row) => (
                    <tr
                      key={row.call_id}
                      className="border-b border-line align-top last:border-0"
                    >
                      <td className="cell text-[13px] whitespace-nowrap text-ink-2">
                        <span title={fullTime(row.created_at)}>
                          {ago(row.created_at)}
                        </span>
                      </td>
                      <td className="cell">
                        <div className="flex flex-col items-start gap-1">
                          <Status value={row.outcome} />
                          {row.suspended_here ? (
                            <span className="chip border-bad-line bg-bad-bg text-bad">
                              Suspended here
                            </span>
                          ) : (
                            row.error_code &&
                            row.status === "refused" && (
                              <span className="text-xs text-ink-3">
                                {REFUSAL_LABEL[row.error_code] ??
                                  row.error_code}
                              </span>
                            )
                          )}
                        </div>
                      </td>
                      <td className="cell text-[13px] text-ink-2">
                        {row.findings.length
                          ? row.findings.map(findingName).join(", ")
                          : "—"}
                      </td>
                      <td className="cell text-[13px]">{row.rule ?? "—"}</td>
                      <td className="cell max-w-72 text-[13px] text-ink-2">
                        {row.customer_message ?? "—"}
                      </td>
                      <td className="cell text-right font-mono text-[13px] tabular">
                        {count(row.tokens_in + row.tokens_out)}
                      </td>
                      <td className="cell text-right">
                        <Link
                          className="btn btn-sm"
                          to={to(`calls/${row.call_id}`)}
                        >
                          Call
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Panel>
        </div>
      </Page>
    </>
  );
}

function ProposalsPanel({ customer }: { customer: CustomerDetail }) {
  const { can } = useSession();
  const { api: path } = useApplicationRoutes();
  return (
    <Panel
      title="Suspension proposed"
      description="A policy reached its count of blocked requests. Nobody is suspended until a person confirms; angry complaints can read as attacks."
    >
      <ul className="flex flex-col divide-y divide-line">
        {customer.proposals.map((proposal) => (
          <li key={proposal.id} className="flex flex-col gap-3 py-3 first:pt-0 last:pb-0">
            <p className="text-sm">
              {count(proposal.blocks)} blocked request{proposal.blocks === 1 ? "" : "s"} by{" "}
              <span className="font-medium">{proposal.policy ?? "a policy"}</span>
              {proposal.within_hours !== null
                ? ` within ${proposal.within_hours} hours (its count is ${proposal.at_least})`
                : ""}
              ; it asks for a {proposal.hours}-hour suspension.{" "}
              <span className="text-ink-3">Proposed {ago(proposal.created_at)}.</span>
              {can("review.read") && (
                <>
                  {" "}
                  <Link className="text-ink underline underline-offset-4" to={`/app/review/${proposal.id}`}>
                    See the blocks and their scores
                  </Link>
                </>
              )}
            </p>
            {can("customers.suspensions.decide") && (
              <ProposalDecision
                base={path(`/customers/${customer.id}/proposals/${proposal.id}`)}
                hours={proposal.hours}
                onDone={() => invalidate(path(`/customers/${customer.id}`))}
              />
            )}
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function SuspensionPanel({ customer }: { customer: CustomerDetail }) {
  const { can } = useSession();
  const { api: path } = useApplicationRoutes();
  const toast = useToast();
  const [reason, setReason] = useState<LiftReason>("account_holds_up");
  const lift = useAction(async () => {
    await api(path(`/customers/${customer.id}/unsuspend`), {
      method: "POST",
      body: JSON.stringify({ reason }),
    });
    invalidate(path(`/customers/${customer.id}`));
    toast("ok", "Suspension lifted");
  });
  const suspension = customer.suspension;

  return (
    <Panel title="Suspension">
      {!suspension ? (
        <p className="text-sm text-ink-2">Not suspended.</p>
      ) : (
        <div className="flex flex-col gap-4">
          <Notice tone="bad">{suspensionLine(suspension)}.</Notice>
          <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-sm sm:grid-cols-3">
            <Fact
              label="Ends"
              value={
                <span title={fullTime(suspension.until)}>
                  {fullTime(suspension.until)}
                </span>
              }
            />
            <Fact
              label="Set by"
              value={
                suspension.policy
                  ? `Policy: ${suspension.policy}${suspension.member ? `, confirmed by ${suspension.member}` : ""}`
                  : suspension.member
                    ? suspension.member
                    : "—"
              }
            />
            <Fact
              label="Reason"
              value={
                suspension.policy
                  ? "Repeated blocked requests"
                  : suspension.reason
                    ? (REFUSAL_LABEL[suspension.reason] ?? suspension.reason)
                    : "—"
              }
            />
          </dl>
          {can("customers.top_up") && (
            <form
              className="flex flex-col gap-3 sm:flex-row sm:items-end"
              onSubmit={(event) => {
                event.preventDefault();
                void lift.call();
              }}
            >
              <Field label="Reason for lifting" htmlFor="lift-reason">
                <select
                  id="lift-reason"
                  className="input cursor-pointer"
                  value={reason}
                  onChange={(event) =>
                    setReason(event.target.value as LiftReason)
                  }
                >
                  {(Object.keys(LIFT_REASON_LABEL) as LiftReason[]).map(
                    (code) => (
                      <option key={code} value={code}>
                        {LIFT_REASON_LABEL[code]}
                      </option>
                    ),
                  )}
                </select>
              </Field>
              <button
                type="submit"
                className="btn btn-primary self-start sm:self-auto"
                disabled={lift.pending}
              >
                {lift.pending && <Spinner />}
                Lift suspension
              </button>
            </form>
          )}
          {lift.error !== null && <ErrorState error={lift.error} />}
        </div>
      )}
    </Panel>
  );
}

function AllowancePanel({ customer }: { customer: CustomerDetail }) {
  const { can } = useSession();
  const { api: path } = useApplicationRoutes();
  const toast = useToast();
  const [tokens, setTokens] = useState("");
  const [reason, setReason] = useState<TopUpReason>("long_conversations");
  const allowance = customer.allowance;
  const total =
    allowance.limit === null ? null : allowance.limit + allowance.top_up;
  const ceiling = customer.top_up_left;
  const amount = Number(tokens);
  const valid =
    Number.isInteger(amount) &&
    amount > 0 &&
    (ceiling === null || amount <= ceiling);

  const topUp = useAction(async () => {
    await api(path(`/customers/${customer.id}/top-ups`), {
      method: "POST",
      body: JSON.stringify({ tokens: amount, reason }),
    });
    invalidate(path(`/customers/${customer.id}`));
    setTokens("");
    toast("ok", `Topped up ${count(amount)} tokens`);
  });

  return (
    <Panel title="Allowance" description="This month, counted in IST.">
      <div className="flex flex-col gap-4">
        <dl className="grid grid-cols-2 gap-x-6 gap-y-3 text-sm sm:grid-cols-4">
          <Fact
            label="Used"
            value={<span className="tabular">{count(allowance.used)}</span>}
          />
          <Fact
            label="Left"
            value={
              <span className="tabular">
                {allowance.left === null ? "Unlimited" : count(allowance.left)}
              </span>
            }
          />
          <Fact
            label="Of"
            value={
              <span className="tabular">
                {total === null ? "—" : count(total)}
              </span>
            }
          />
          <Fact label="Resets" value={allowance.resets_on} />
        </dl>
        {allowance.warning && (
          <Notice tone="warn">
            Over 80% used: the customer is being warned in the app.
          </Notice>
        )}
        {can("customers.top_up") && allowance.limit !== null && (
          <form
            className="flex flex-col gap-3 sm:flex-row sm:items-end"
            onSubmit={(event) => {
              event.preventDefault();
              if (valid) void topUp.call();
            }}
          >
            <Field
              label="Top up (tokens)"
              htmlFor="top-up-tokens"
              hint={
                ceiling === null
                  ? `${count(customer.top_up_this_month)} topped up this month`
                  : `Up to ${count(ceiling)} more this month (limit ${count(customer.top_up_limit_tokens)})`
              }
              error={
                tokens && !valid
                  ? ceiling !== null && amount > ceiling
                    ? "Over your limit."
                    : "A whole number above zero."
                  : undefined
              }
            >
              <input
                id="top-up-tokens"
                className="input tabular sm:w-40"
                inputMode="numeric"
                value={tokens}
                onChange={(event) =>
                  setTokens(event.target.value.replace(/[^0-9]/g, ""))
                }
              />
            </Field>
            <Field label="Reason" htmlFor="top-up-reason">
              <select
                id="top-up-reason"
                className="input cursor-pointer"
                value={reason}
                onChange={(event) =>
                  setReason(event.target.value as TopUpReason)
                }
              >
                {(Object.keys(TOP_UP_REASON_LABEL) as TopUpReason[]).map(
                  (code) => (
                    <option key={code} value={code}>
                      {TOP_UP_REASON_LABEL[code]}
                    </option>
                  ),
                )}
              </select>
            </Field>
            <button
              type="submit"
              className="btn btn-primary self-start sm:mb-5 sm:self-end"
              disabled={!valid || topUp.pending || ceiling === 0}
            >
              {topUp.pending && <Spinner />}
              Top up
            </button>
          </form>
        )}
        {topUp.error !== null && <ErrorState error={topUp.error} />}
      </div>
    </Panel>
  );
}

function DisputesPanel({ customer }: { customer: CustomerDetail }) {
  const { to } = useApplicationRoutes();
  const open = customer.disputes.filter((d) => d.status === "open");
  return (
    <Panel
      title="Disputes"
      description={open.length ? `${open.length} open` : "None open."}
      bodyClass={customer.disputes.length ? "" : "p-5"}
    >
      {customer.disputes.length === 0 ? (
        <p className="text-sm text-ink-2">
          This customer has not disputed a call.
        </p>
      ) : (
        <Table
          head={
            <>
              <th className="head-cell">Filed</th>
              <th className="head-cell">Reason</th>
              <th className="head-cell">By</th>
              <th className="head-cell">Status</th>
              <th className="head-cell">
                <span className="sr-only">Call</span>
              </th>
            </>
          }
        >
          <tbody>
            {customer.disputes.map((dispute) => (
              <tr
                key={dispute.id}
                className="border-b border-line last:border-0"
              >
                <td className="cell text-[13px] whitespace-nowrap text-ink-2">
                  {ago(dispute.created_at)}
                </td>
                <td className="cell text-[13px]">
                  {DISPUTE_REASON_LABEL[dispute.reason] ?? dispute.reason}
                </td>
                <td className="cell text-[13px] text-ink-2">
                  {dispute.filed_by}
                </td>
                <td className="cell text-[13px]">{dispute.status}</td>
                <td className="cell text-right">
                  <Link
                    className="btn btn-sm"
                    to={to(`calls/${dispute.call_id}`)}
                  >
                    Call
                  </Link>
                </td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </Panel>
  );
}

function DataRequestsPanel({ customer }: { customer: CustomerDetail }) {
  const { can } = useSession();
  const { api: path } = useApplicationRoutes();
  const toast = useToast();
  const [confirming, setConfirming] = useState<"access" | "erasure" | null>(null);
  const open = useAction(async (type: "access" | "erasure") => {
    await api(path(`/customers/${customer.id}/data-requests`), {
      method: "POST",
      body: JSON.stringify({ type }),
    });
    setConfirming(null);
    invalidate(path(`/customers/${customer.id}`));
    toast("ok", "Request opened for the Privacy officer");
  });
  const pending = (type: string) =>
    customer.data_requests.some(
      (r) => r.type === type && (r.status === "pending" || r.status === "ready"),
    );

  return (
    <Panel
      title="Data requests"
      description="Access and erasure go to the Privacy officer, who sees only counts and dates."
    >
      <div className="flex flex-col gap-4">
        {customer.consent_withdrawn_at && (
          <Notice tone="info">
            Training consent withdrawn {ago(customer.consent_withdrawn_at)}.
          </Notice>
        )}
        {customer.data_requests.length === 0 ? (
          <p className="text-sm text-ink-2">No data requests.</p>
        ) : (
          <ul className="flex flex-col divide-y divide-line text-sm">
            {customer.data_requests.map((r) => (
              <li key={r.id} className="flex flex-wrap items-baseline justify-between gap-2 py-2">
                <span>{DATA_REQUEST_LABEL[r.type]}</span>
                <span className="text-ink-2">
                  {DATA_REQUEST_STATUS_LABEL[r.status] ?? r.status} ·{" "}
                  <span title={fullTime(r.created_at)}>{ago(r.created_at)}</span>
                </span>
              </li>
            ))}
          </ul>
        )}
        {can("data_requests.open") && (
          <div className="flex flex-col gap-3">
            {confirming ? (
              <Notice
                tone="warn"
                action={
                  <div className="flex gap-2">
                    <button className="btn btn-sm" onClick={() => setConfirming(null)}>
                      Cancel
                    </button>
                    <button
                      className="btn btn-sm btn-primary"
                      disabled={open.pending}
                      onClick={() => void open.call(confirming)}
                    >
                      {open.pending && <Spinner />}
                      Open request
                    </button>
                  </div>
                }
              >
                {confirming === "erasure"
                  ? "Open an erasure request for this customer? Once a Privacy officer approves it, their history is unlinked and cannot be restored."
                  : "Open an access request? The report goes to your app for the customer; no one here can read it."}
              </Notice>
            ) : (
              <div className="flex flex-wrap gap-2">
                <button
                  className="btn"
                  disabled={pending("access")}
                  onClick={() => setConfirming("access")}
                >
                  Request their data
                </button>
                <button
                  className="btn"
                  disabled={pending("erasure")}
                  onClick={() => setConfirming("erasure")}
                >
                  Request erasure
                </button>
              </div>
            )}
            {open.error !== null && <ErrorState error={open.error} />}
          </div>
        )}
      </div>
    </Panel>
  );
}

function Fact({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11px] font-semibold tracking-[0.06em] text-ink-3 uppercase">
        {label}
      </dt>
      <dd className="mt-0.5 break-words">{value}</dd>
    </div>
  );
}
