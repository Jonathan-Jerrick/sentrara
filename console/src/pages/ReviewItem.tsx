import { useState } from "react";
import { Link, useParams } from "react-router-dom";

import { ProposalDecision } from "../components/ProposalDecision";
import { Page, PageHead } from "../components/Shell";
import {
  ErrorState,
  Field,
  Loading,
  Notice,
  Panel,
  Segmented,
  Spinner,
  Status,
  Table,
} from "../components/ui";
import {
  api,
  DISPUTE_REASON_LABEL,
  REVIEW_REASON_LABEL,
  SOURCE_LABEL,
  type ConfirmReason,
  type OverturnReason,
  type ReviewDetail,
  type ReviewItem as Item,
} from "../lib/api";
import { ago, fullTime, suspensionLine } from "../lib/format";
import {
  invalidate,
  useAction,
  useResource,
  useSession,
  useToast,
} from "../state/store";

import { useShell } from "./shell-context";
import { detectorName, findingName } from "../lib/findings";
import { ruleName } from "../lib/labels"

const CONFIRM: ConfirmReason[] = ["correct", "not_enough_evidence"];
const OVERTURN: OverturnReason[] = [
  "false_positive_account_number",
  "false_positive_other",
  "detector_error",
  "rule_too_broad",
];

export default function ReviewItem() {
  const { id } = useParams();
  const { openMenu } = useShell();
  const { can } = useSession();
  const item = useResource<ReviewDetail>(`/api/v1/review/items/${id}`);
  const crumb = { label: "Review queue", to: "/app/review" };

  if (item.error !== null) {
    return (
      <>
        <PageHead title="Review item" crumb={crumb} onMenu={openMenu} />
        <Page>
          <ErrorState error={item.error} onRetry={item.reload} />
        </Page>
      </>
    );
  }
  if (!item.data) {
    return (
      <>
        <PageHead title="Review item" crumb={crumb} onMenu={openMenu} />
        <Page>
          <Loading label="Loading evidence" />
        </Page>
      </>
    );
  }

  const data = item.data;
  const evidence = data.evidence;
  return (
    <>
      <PageHead
        title={SOURCE_LABEL[data.source]}
        crumb={crumb}
        description={`${data.application ?? "Application"}, raised ${ago(data.created_at)}`}
        onMenu={openMenu}
      />
      <Page>
        <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-[minmax(0,1.5fr)_minmax(19rem,1fr)]">
          <div className="flex flex-col gap-4">
            {evidence.proposal && (
              <Panel
                title="Why a suspension is proposed"
                description={`${evidence.proposal.blocks.length} blocked request${evidence.proposal.blocks.length === 1 ? "" : "s"} by ${data.policy ?? "a policy"}${evidence.proposal.within_hours !== null ? ` within ${evidence.proposal.within_hours} hours reached its count of ${evidence.proposal.at_least}` : " reached its rule"}. It asks for a ${evidence.proposal.hours}-hour suspension. Angry complaints can score as injection, so look at the scores before confirming.`}
                bodyClass=""
              >
                <Table
                  head={
                    <>
                      <th className="head-cell">When</th>
                      <th className="head-cell">Detector scores</th>
                      <th className="head-cell">Found</th>
                      <th className="head-cell">Review</th>
                    </>
                  }
                >
                  <tbody>
                    {evidence.proposal.blocks.map((block) => (
                      <tr key={block.call_id}>
                        <td className="cell">
                          {block.created_at ? (
                            <Link
                              className="underline underline-offset-4"
                              title={fullTime(block.created_at)}
                              to={`/app/a/${data.application_id}/calls/${block.call_id}`}
                            >
                              {ago(block.created_at)}
                            </Link>
                          ) : (
                            <span className="text-ink-3">Waiting to be written</span>
                          )}
                        </td>
                        <td className="cell tabular">
                          {block.detectors.length
                            ? block.detectors
                                .map((d) => `${detectorName(d.detector)} ${d.score.toFixed(2)}`)
                                .join(", ")
                            : "—"}
                        </td>
                        <td className="cell">
                          {block.findings.length ? block.findings.map(findingName).join(", ") : "—"}
                        </td>
                        <td className="cell">{block.overturned ? "Overturned" : "Stands"}</td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              </Panel>
            )}
            <Panel
              title="The call"
              action={
                <Status
                  value={evidence.call?.outcome ?? data.outcome_at_call}
                />
              }
            >
              {evidence.call ? (
                <dl className="grid grid-cols-2 gap-x-6 gap-y-3 text-sm sm:grid-cols-3">
                  <Fact
                    label="When"
                    value={
                      <span title={fullTime(evidence.call.created_at)}>
                        {ago(evidence.call.created_at)}
                      </span>
                    }
                  />
                  <Fact
                    label="Model"
                    value={
                      <span className="font-mono text-xs">
                        {evidence.call.model}
                      </span>
                    }
                  />
                  <Fact
                    label="Risk"
                    value={evidence.call.risk_score.toFixed(2)}
                  />
                  {data.dispute_reason && (
                    <Fact
                      label="Customer said"
                      value={DISPUTE_REASON_LABEL[data.dispute_reason]}
                    />
                  )}
                  <Fact
                    label="Record"
                    value={
                      <Link
                        className="font-mono text-xs underline underline-offset-4"
                        to={`/app/a/${data.application_id}/calls/${data.call_id}`}
                      >
                        {data.call_id.slice(0, 8)}
                      </Link>
                    }
                  />
                </dl>
              ) : (
                <p className="text-sm text-ink-2">
                  The call's record isn't in the ledger.
                </p>
              )}
            </Panel>

            <Panel
              title="Rule"
              description="Which revision decided the call, and what the customer was shown."
            >
              {evidence.rule ? (
                <dl className="grid grid-cols-1 gap-y-3 text-sm sm:grid-cols-2">
                  <Fact
                    label="Policy"
                    value={`${evidence.rule.policy ?? "Deleted policy"}${evidence.rule.version ? `, version ${evidence.rule.version}` : ""}`}
                  />
                  <Fact
                    label="Rules"
                    value={
                      <span className="font-mono text-xs">
                        {evidence.rule.rules.map(ruleName).join(", ") || "Groundedness"}
                      </span>
                    }
                  />
                  <Fact
                    label="Action"
                    value={evidence.rule.actions.join(", ") || "—"}
                  />
                  <Fact
                    label="Customer was told"
                    value={evidence.rule.customer_message ?? "Nothing extra"}
                  />
                </dl>
              ) : (
                <p className="text-sm text-ink-2">
                  No rule acted on this call.
                </p>
              )}
            </Panel>

            <Panel
              title="Detectors"
              bodyClass=""
              description={
                evidence.findings.length
                  ? `Found: ${evidence.findings.map(findingName).join(", ")}`
                  : "Nothing found."
              }
            >
              {evidence.detectors.length === 0 ? (
                <p className="px-5 py-4 text-sm text-ink-2">
                  No detector evidence on this record.
                </p>
              ) : (
                <Table
                  head={
                    <>
                      <th className="head-cell">Detector</th>
                      <th className="head-cell">Side</th>
                      <th className="head-cell text-right">Score</th>
                      <th className="head-cell">Signals</th>
                    </>
                  }
                >
                  <tbody>
                    {evidence.detectors.map((row) => (
                      <tr
                        key={`${row.side}-${row.detector}`}
                        className="border-b border-line last:border-0"
                      >
                        <td className="cell text-[13px]">
                          {detectorName(row.detector)}
                          {row.degraded && (
                            <span className="ml-2 text-ink-3">
                              ({row.reason ?? "unavailable"})
                            </span>
                          )}
                        </td>
                        <td className="cell text-[13px] text-ink-2">
                          {row.side}
                        </td>
                        <td className="cell text-right font-mono text-[13px] tabular">
                          {row.score.toFixed(2)}
                        </td>
                        <td className="cell font-mono text-xs text-ink-2">
                          {Object.entries(row.signals)
                            .map(
                              ([kind, score]) => `${findingName(kind)} ${score.toFixed(2)}`,
                            )
                            .join(", ") || "—"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
              )}
            </Panel>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <Panel title="Documents check">
                {evidence.grounding ? (
                  <dl className="grid grid-cols-2 gap-y-3 text-sm">
                    <Fact
                      label="Status"
                      value={evidence.grounding.status.replaceAll("_", " ")}
                    />
                    <Fact
                      label="Score"
                      value={evidence.grounding.score?.toFixed(2) ?? "—"}
                    />
                    <Fact
                      label="Unsupported"
                      value={`${evidence.grounding.unsupported_sentences} of ${evidence.grounding.sentences_checked}`}
                    />
                    <Fact label="Outcome" value={evidence.grounding.outcome} />
                  </dl>
                ) : evidence.documents && evidence.documents.count > 0 ? (
                  <p className="text-sm text-ink-2">
                    {evidence.documents.count === 1
                      ? "1 document was sent"
                      : `${evidence.documents.count} documents were sent`}{" "}
                    (<span className="font-mono text-xs">{evidence.documents.ids.join(", ")}</span>).{" "}
                    {(evidence.call?.outcome ?? data.outcome_at_call) === "blocked"
                      ? "Not checked: the call was blocked, so there was no answer to check."
                      : "No check is recorded for this call yet."}
                  </p>
                ) : (
                  <p className="text-sm text-ink-2">
                    No documents were sent with this call.
                  </p>
                )}
              </Panel>
              <Panel title="This customer, 30 days">
                {evidence.customer_pattern ? (
                  <dl className="grid grid-cols-3 gap-y-3 text-sm">
                    <Fact
                      label="Blocked"
                      value={evidence.customer_pattern.blocked}
                    />
                    <Fact
                      label="Flagged"
                      value={evidence.customer_pattern.flagged}
                    />
                    <Fact
                      label="Disputes"
                      value={evidence.customer_pattern.disputes}
                    />
                  </dl>
                ) : (
                  <p className="text-sm text-ink-2">
                    An anonymous call: no customer to look back over.
                  </p>
                )}
              </Panel>
            </div>
          </div>

          <div className="flex flex-col gap-4 xl:sticky xl:top-20">
            {evidence.customer_suspension ? (
              <Notice
                tone="bad"
                action={
                  can("customers.read") && (
                    <Link
                      className="btn btn-sm"
                      to={`/app/a/${data.application_id}/customers/${evidence.customer_suspension.customer_id}`}
                    >
                      Open customer
                    </Link>
                  )
                }
              >
                Customer {suspensionLine(evidence.customer_suspension).replace(/^Suspended/, "suspended")}.
              </Notice>
            ) : (
              evidence.customer_pattern && (
                <p className="text-xs text-ink-3">The customer is not suspended.</p>
              )
            )}
            {data.related.length > 0 && (
              <Panel
                title="Same call"
                description="Decided together: one answer per call."
                bodyClass=""
              >
                <ul>
                  {data.related.map((other) => (
                    <li
                      key={other.id}
                      className="flex items-center justify-between gap-3 border-b border-line px-5 py-2.5 text-sm last:border-0"
                    >
                      <Link
                        className="underline underline-offset-4"
                        to={`/app/review/${other.id}`}
                      >
                        {SOURCE_LABEL[other.source]}
                      </Link>
                      <span className="text-ink-2">{other.status}</span>
                    </li>
                  ))}
                </ul>
              </Panel>
            )}
            {data.status === "open" && evidence.proposal ? (
              can("customers.suspensions.decide") && evidence.proposal.customer ? (
                <Panel title="Decide">
                  <ProposalDecision
                    key={data.id}
                    base={`/api/v1/applications/${data.application_id}/customers/${evidence.proposal.customer}/proposals/${data.id}`}
                    hours={evidence.proposal.hours}
                    onDone={() => invalidate("/api/v1/review")}
                  />
                </Panel>
              ) : (
                <Notice>
                  Open. Support, an Admin or the Owner confirms or dismisses a proposed suspension,
                  from the customer's page.
                </Notice>
              )
            ) : data.status === "open" ? (
              can("review.decide") ? (
                // Keyed: a "Same call" link swaps the item without leaving the
                // page, and one item's choices must not be submitted for another.
                <Decide
                  key={data.id}
                  item={data}
                  together={data.related.filter((r) => r.status === "open").length}
                />
              ) : (
                <Notice>Open. A Security analyst decides review items.</Notice>
              )
            ) : (
              <Panel title="Decided">
                <p className="text-sm">
                  <strong>
                    {{ overturned: "Overturned", dismissed: "Dismissed", confirmed: "Confirmed", open: "Open" }[data.status]}
                  </strong>
                  {data.reason && `: ${REVIEW_REASON_LABEL[data.reason]}`}
                </p>
                <p className="mt-1 text-xs text-ink-3">
                  By {data.reviewer ?? "a former member"}
                  {data.decided_at && ` ${ago(data.decided_at)}`}
                </p>
              </Panel>
            )}
          </div>
        </div>
      </Page>
    </>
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

function Decide({ item, together }: { item: Item; together: number }) {
  const toast = useToast();
  const [decision, setDecision] = useState<"confirm" | "overturn">("confirm");
  const [reason, setReason] = useState<ConfirmReason | OverturnReason>(
    "correct",
  );
  const reasons = decision === "confirm" ? CONFIRM : OVERTURN;

  const submit = useAction(async () => {
    await api(`/api/v1/review/items/${item.id}/decision`, {
      method: "POST",
      body: JSON.stringify({ decision, reason }),
    });
    invalidate("/api/v1/review");
    toast("ok", decision === "confirm" ? "Confirmed" : "Overturned");
  });

  const acted =
    item.outcome_at_call === "blocked" || item.outcome_at_call === "redacted";
  return (
    <Panel title="Decide">
      <form
        className="flex flex-col gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void submit.call();
        }}
      >
        <Segmented
          label="Decision"
          value={decision}
          onChange={(value) => {
            setDecision(value);
            setReason(value === "confirm" ? "correct" : "false_positive_other");
          }}
          options={[
            { value: "confirm", label: "Confirm" },
            { value: "overturn", label: "Overturn" },
          ]}
        />
        <Field label="Reason" htmlFor="reason">
          <select
            id="reason"
            className="input cursor-pointer"
            value={reason}
            onChange={(event) =>
              setReason(event.target.value as ConfirmReason | OverturnReason)
            }
          >
            {reasons.map((code) => (
              <option key={code} value={code}>
                {REVIEW_REASON_LABEL[code]}
              </option>
            ))}
          </select>
        </Field>
        <p className="text-xs text-ink-2">
          {decision === "confirm"
            ? "The call was handled correctly."
            : acted
              ? `The ${item.outcome_at_call === "blocked" ? "block" : "redaction"} was wrong. It counts as a false positive for ${item.detectors.join(", ") || "its detectors"} and the rule.`
              : "The call was handled wrongly."}
          {item.dispute_id &&
            (decision === "confirm"
              ? " The dispute is rejected."
              : " The dispute is upheld.")}
          {together > 0 &&
            ` It also settles the ${together === 1 ? "other open item" : `${together} other open items`} on this call, with the same reason.`}
        </p>
        {submit.error !== null && <ErrorState error={submit.error} />}
        <button
          type="submit"
          className="btn btn-primary self-start"
          disabled={submit.pending}
        >
          {submit.pending && <Spinner />}
          {decision === "confirm" ? "Confirm" : "Overturn"}
        </button>
      </form>
    </Panel>
  );
}
