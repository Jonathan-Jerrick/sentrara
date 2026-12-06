import { useEffect, useState } from "react";

import { Page, PageHead } from "../components/Shell";
import {
  Empty,
  ErrorState,
  Field,
  Metric,
  Notice,
  Panel,
  Segmented,
  SkeletonRows,
  Spinner,
  Table,
} from "../components/ui";
import {
  api,
  APPROVE_REASON_LABEL,
  DATA_REQUEST_LABEL,
  DATA_REQUEST_STATUS_LABEL,
  REJECT_REASON_LABEL,
  type DataRequestRow,
  type ErasureRow,
  type PrivacyOverview,
  type PrivacySettings,
} from "../lib/api";
import { ago, count, fullTime } from "../lib/format";
import {
  invalidate,
  useAction,
  useResource,
  useSession,
  useToast,
} from "../state/store";

import { useShell } from "./shell-context";

const KIND_LABEL: Record<string, string> = {
  training_samples: "Training samples",
  data_keys: "Data key",
  call_records: "Call records unlinked",
  disputes: "Disputes unlinked",
  review_items: "Review items unlinked",
  data_requests: "Data requests unlinked",
  audit_events: "Audit entries unlinked",
  redis_entries: "Retry and limit entries",
  end_users: "Customer record",
  policies: "Policy exceptions unlinked",
  webhook_events: "Webhook events unlinked",
  exports_withdrawn: "Pending exports withdrawn",
};

function percent(value: number | null): string {
  return value === null ? "—" : `${Math.round(value * 100)}%`;
}

export default function Privacy() {
  const { openMenu } = useShell();
  const overview = useResource<PrivacyOverview>("/api/v1/privacy");
  const data = overview.data;

  return (
    <>
      <PageHead
        title="Privacy"
        description="Training use, consent, data requests and erasure. Counts and dates only, never text."
        onMenu={openMenu}
      />
      <Page>
        <div className="flex flex-col gap-4">
          {overview.error !== null && (
            <ErrorState error={overview.error} onRetry={overview.reload} />
          )}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <Metric
              label="Consent share, 30 days"
              value={data ? percent(data.consent.share) : "—"}
              hint={
                data
                  ? `${count(data.consent.consenting)} of ${count(data.consent.active)} active customers`
                  : undefined
              }
              loading={overview.loading && !data}
            />
            <Metric
              label="Training text stored"
              value={data ? count(data.stored.samples) : "—"}
              hint={
                data
                  ? data.stored.samples
                    ? `${count(data.stored.customers)} customers, oldest ${ago(data.stored.oldest ?? "")}`
                    : "None stored"
                  : undefined
              }
              loading={overview.loading && !data}
            />
            <Metric
              label="Requests waiting"
              value={data ? count(data.requests.pending ?? 0) : "—"}
              hint={
                data && data.requests.ready
                  ? `${count(data.requests.ready)} reports not yet fetched`
                  : undefined
              }
              loading={overview.loading && !data}
              tone={
                data && (data.requests.pending ?? 0) > 0 ? "warn" : undefined
              }
            />
          </div>
          {data && (
            <TrainingPanel
              settings={data.settings}
              stored={data.stored.samples}
            />
          )}
          <RequestsPanel />
          <ErasurePanel />
          {data && <RunsPanel runs={data.runs} />}
          {data && (
            <Panel title="Sub-processors" bodyClass="">
              <Table
                head={
                  <>
                    <th className="head-cell">Name</th>
                    <th className="head-cell">Purpose</th>
                    <th className="head-cell">Location</th>
                  </>
                }
              >
                <tbody>
                  {data.subprocessors.map((row) => (
                    <tr
                      key={row.name}
                      className="border-b border-line last:border-0"
                    >
                      <td className="cell text-[13px] font-medium">
                        {row.name}
                      </td>
                      <td className="cell text-[13px] text-ink-2">
                        {row.purpose}
                      </td>
                      <td className="cell text-[13px] text-ink-2">
                        {row.location}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            </Panel>
          )}
        </div>
      </Page>
    </>
  );
}

function TrainingPanel({
  settings,
  stored,
}: {
  settings: PrivacySettings;
  stored: number;
}) {
  const { can } = useSession();
  const toast = useToast();
  const owner = can("training.manage");
  const recommender = can("training.recommend");
  const [enabled, setEnabled] = useState(settings.training_enabled);
  const [retention, setRetention] = useState(String(settings.retention_days));
  const [training, setTraining] = useState(
    String(settings.training_retention_days),
  );
  const [confirming, setConfirming] = useState(false);
  const [typed, setTyped] = useState("");

  useEffect(() => {
    setEnabled(settings.training_enabled);
    setRetention(String(settings.retention_days));
    setTraining(String(settings.training_retention_days));
  }, [settings]);

  const days = (value: string, low: number) => {
    const n = Number(value);
    return Number.isInteger(n) && n >= low && n <= 3650 ? n : null;
  };
  const valid = days(retention, 7) !== null && days(training, 1) !== null;
  const body = {
    training_enabled: enabled,
    retention_days: days(retention, 7),
    training_retention_days: days(training, 1),
  };

  const save = useAction(async () => {
    await api("/api/v1/privacy/settings", {
      method: "PATCH",
      body: JSON.stringify(body),
    });
    invalidate("/api/v1/privacy");
    toast("ok", "Privacy settings saved");
  });
  const recommend = useAction(async () => {
    await api("/api/v1/privacy/recommendation", {
      method: "POST",
      body: JSON.stringify(body),
    });
    invalidate("/api/v1/privacy");
    toast("ok", "Recommendation sent to the Owner");
  });
  const wipe = useAction(async () => {
    const removed = await api<Record<string, number>>(
      "/api/v1/privacy/training/delete-all",
      {
        method: "POST",
        body: JSON.stringify({ confirm: "DELETE" }),
      },
    );
    setConfirming(false);
    setTyped("");
    invalidate("/api/v1/privacy");
    toast(
      "ok",
      `Deleted ${count(removed.training_samples ?? 0)} training samples`,
    );
  });
  const editable = owner || recommender;
  const rec = settings.recommendation;

  return (
    <Panel
      title="Training use and retention"
      description="Off by default. When on, only customers whose consent your app sends are sampled, and no message in which any personal details were found is ever stored."
    >
      <div className="flex flex-col gap-4">
        {!settings.training_key_configured && (
          <Notice tone="warn">
            The server has no TRAINING_KEY, so training cannot be switched on.
          </Notice>
        )}
        {rec && (
          <Notice tone="info">
            {rec.by} recommended {ago(rec.at)}: training{" "}
            {rec.training_enabled ? "on" : "off"}, call records kept{" "}
            {rec.retention_days} days, training text{" "}
            {rec.training_retention_days} days.
          </Notice>
        )}
        <form
          className="grid grid-cols-1 gap-4 sm:grid-cols-3"
          onSubmit={(event) => {
            event.preventDefault();
            if (owner) void save.call();
            else void recommend.call();
          }}
        >
          <div className="flex flex-col gap-1.5">
            <span className="label">Training use</span>
            <Segmented
              value={enabled ? "on" : "off"}
              onChange={(value) => setEnabled(value === "on")}
              options={[
                { value: "off", label: "Off" },
                { value: "on", label: "On" },
              ]}
              label="Training use"
              disabled={!editable}
            />
          </div>
          <Field
            label="Keep call records (days)"
            htmlFor="retention-days"
            hint="Metadata only, 7–3,650."
          >
            <input
              id="retention-days"
              className="input font-mono"
              inputMode="numeric"
              value={retention}
              disabled={!editable}
              onChange={(event) => setRetention(event.target.value)}
            />
          </Field>
          <Field
            label="Keep training text (days)"
            htmlFor="training-days"
            hint="1–3,650."
          >
            <input
              id="training-days"
              className="input font-mono"
              inputMode="numeric"
              value={training}
              disabled={!editable}
              onChange={(event) => setTraining(event.target.value)}
            />
          </Field>
          {editable && (
            <div className="sm:col-span-3">
              <button
                type="submit"
                className="btn btn-primary"
                disabled={!valid || save.pending || recommend.pending}
              >
                {(save.pending || recommend.pending) && <Spinner />}
                {owner ? "Save" : "Recommend to the Owner"}
              </button>
            </div>
          )}
        </form>
        {save.error !== null && <ErrorState error={save.error} />}
        {recommend.error !== null && <ErrorState error={recommend.error} />}
        {owner && (
          <div className="flex flex-col gap-3 border-t border-line pt-4">
            {confirming ? (
              <form
                className="flex flex-col gap-3 sm:flex-row sm:items-end"
                onSubmit={(event) => {
                  event.preventDefault();
                  void wipe.call();
                }}
              >
                <Field
                  label="Type DELETE to delete every training sample and data key"
                  htmlFor="wipe-confirm"
                  hint="This cannot be undone."
                >
                  <input
                    id="wipe-confirm"
                    className="input font-mono"
                    value={typed}
                    autoComplete="off"
                    onChange={(event) => setTyped(event.target.value)}
                  />
                </Field>
                <div className="flex gap-2 sm:mb-5">
                  <button
                    type="button"
                    className="btn"
                    onClick={() => setConfirming(false)}
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    className="btn btn-danger"
                    disabled={typed !== "DELETE" || wipe.pending}
                  >
                    {wipe.pending && <Spinner />}
                    Delete all training text
                  </button>
                </div>
              </form>
            ) : (
              <div>
                <button
                  className="btn"
                  disabled={stored === 0}
                  onClick={() => setConfirming(true)}
                >
                  Delete all training text now
                </button>
              </div>
            )}
            {wipe.error !== null && <ErrorState error={wipe.error} />}
          </div>
        )}
      </div>
    </Panel>
  );
}

function RequestsPanel() {
  const [status, setStatus] = useState("pending");
  const path = `/api/v1/privacy/requests${status === "all" ? "" : `?status=${status}`}`;
  const requests = useResource<DataRequestRow[]>(path);
  const rows = requests.data ?? [];

  return (
    <Panel
      title="Data requests"
      description="Access and erasure wait for a Privacy officer. An access report goes to the company's app; nobody here can open it."
      bodyClass=""
      action={
        <Segmented
          value={status}
          onChange={setStatus}
          label="Status"
          options={[
            { value: "pending", label: "Waiting" },
            { value: "ready", label: "Report ready" },
            { value: "completed", label: "Completed" },
            { value: "rejected", label: "Rejected" },
            { value: "all", label: "All" },
          ]}
        />
      }
    >
      {requests.error !== null ? (
        <div className="p-4">
          <ErrorState error={requests.error} onRetry={requests.reload} />
        </div>
      ) : requests.loading && !requests.data ? (
        <Table head={<th className="head-cell">Request</th>}>
          <SkeletonRows rows={3} cols={1} />
        </Table>
      ) : rows.length === 0 ? (
        <div className="p-5">
          <Empty title="Nothing here">No data requests in this state.</Empty>
        </div>
      ) : (
        <ul className="flex flex-col divide-y divide-line">
          {rows.map((row) => (
            <RequestItem key={row.id} row={row} />
          ))}
        </ul>
      )}
    </Panel>
  );
}

function RequestItem({ row }: { row: DataRequestRow }) {
  const { can } = useSession();
  const toast = useToast();
  const [approveReason, setApproveReason] = useState("identity_verified");
  const [rejectReason, setRejectReason] = useState("identity_not_verified");
  // Erasure takes a second, deliberate step on the page itself.
  const [confirming, setConfirming] = useState(false);
  const decide = useAction(async (verdict: "approve" | "reject") => {
    await api(`/api/v1/privacy/requests/${row.id}/${verdict}`, {
      method: "POST",
      body: JSON.stringify({
        reason: verdict === "approve" ? approveReason : rejectReason,
      }),
    });
    invalidate("/api/v1/privacy");
    toast("ok", verdict === "approve" ? "Approved" : "Rejected");
  });
  const decidable =
    row.status === "pending" &&
    row.type !== "withdraw_consent" &&
    can("data_requests.decide");

  return (
    <li className="flex flex-col gap-3 px-5 py-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div className="min-w-0">
          <span className="font-medium">{DATA_REQUEST_LABEL[row.type]}</span>
          <span className="ml-2 font-mono text-xs text-ink-2">
            {row.customer_id}
          </span>
          <span className="ml-2 text-xs text-ink-3">{row.application}</span>
        </div>
        <span className="text-[13px] text-ink-2">
          {DATA_REQUEST_STATUS_LABEL[row.status] ?? row.status}
        </span>
      </div>
      <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-[13px] sm:grid-cols-5">
        <Fact label="Calls" value={count(row.counts.calls ?? 0)} />
        <Fact label="Training samples" value={count(row.counts.samples ?? 0)} />
        <Fact label="Disputes" value={count(row.counts.disputes ?? 0)} />
        <Fact
          label="Opened"
          value={
            <span title={fullTime(row.created_at)}>
              {ago(row.created_at)} by {row.opened_by}
            </span>
          }
        />
        <Fact
          label={row.decided_at ? "Decided" : "Report expires"}
          value={
            row.decided_at
              ? `${ago(row.decided_at)}${row.decided_by ? ` by ${row.decided_by}` : ""}`
              : row.report_expires_at
                ? fullTime(row.report_expires_at)
                : "—"
          }
        />
      </dl>
      {row.reason && (
        <p className="text-xs text-ink-3">
          Reason:{" "}
          {APPROVE_REASON_LABEL[row.reason] ??
            REJECT_REASON_LABEL[row.reason] ??
            row.reason}
        </p>
      )}
      {decidable && (
        <div className="flex flex-col gap-3 lg:flex-row lg:items-end">
          <Field label="Approve because" htmlFor={`approve-${row.id}`}>
            <select
              id={`approve-${row.id}`}
              className="input cursor-pointer"
              value={approveReason}
              onChange={(event) => setApproveReason(event.target.value)}
            >
              {Object.entries(APPROVE_REASON_LABEL).map(([code, label]) => (
                <option key={code} value={code}>
                  {label}
                </option>
              ))}
            </select>
          </Field>
          <button
            className="btn btn-primary lg:mb-0.5"
            disabled={decide.pending || confirming}
            onClick={() => {
              if (row.type === "erasure") setConfirming(true);
              else void decide.call("approve");
            }}
          >
            {decide.pending && !confirming && <Spinner />}
            {row.type === "erasure"
              ? "Approve erasure…"
              : "Approve and build report"}
          </button>
          <Field label="Or reject because" htmlFor={`reject-${row.id}`}>
            <select
              id={`reject-${row.id}`}
              className="input cursor-pointer"
              value={rejectReason}
              onChange={(event) => setRejectReason(event.target.value)}
            >
              {Object.entries(REJECT_REASON_LABEL).map(([code, label]) => (
                <option key={code} value={code}>
                  {label}
                </option>
              ))}
            </select>
          </Field>
          <button
            className="btn lg:mb-0.5"
            disabled={decide.pending}
            onClick={() => void decide.call("reject")}
          >
            Reject
          </button>
        </div>
      )}
      {row.type === "erasure" && decidable && !confirming && (
        <p className="text-xs text-ink-3">
          Erasure deletes their training text and data key and their customer
          record, and replaces their id with a random token everywhere else. It
          cannot be undone.
        </p>
      )}
      {row.type === "erasure" && decidable && confirming && (
        <div
          role="alertdialog"
          aria-labelledby={`erase-title-${row.id}`}
          className="flex flex-col gap-3 rounded-lg border border-bad-line bg-bad-bg p-4"
        >
          <p id={`erase-title-${row.id}`} className="font-semibold text-bad">
            Erase customer <span className="font-mono">{row.customer_id}</span>?
          </p>
          <p className="text-[13px] text-ink">
            {count(row.counts.calls ?? 0)} call records will lose the link to
            them, {count(row.counts.samples ?? 0)} training samples and their
            data key will be deleted, and {count(row.counts.disputes ?? 0)}{" "}
            disputes will be unlinked. Their customer record goes. This cannot
            be undone.
          </p>
          <div className="flex flex-wrap gap-2">
            <button
              className="btn btn-danger"
              disabled={decide.pending}
              onClick={() => void decide.call("approve")}
            >
              {decide.pending && <Spinner />}
              Erase permanently
            </button>
            <button
              className="btn"
              disabled={decide.pending}
              onClick={() => setConfirming(false)}
              autoFocus
            >
              Keep the customer
            </button>
          </div>
        </div>
      )}
      {decide.error !== null && <ErrorState error={decide.error} />}
    </li>
  );
}

function ErasurePanel() {
  const erasures = useResource<ErasureRow[]>("/api/v1/privacy/erasures");
  const rows = erasures.data ?? [];
  return (
    <Panel
      title="Erasure log"
      description="When, what kinds of data and how much. Never the customer id."
      bodyClass=""
    >
      {erasures.error !== null ? (
        <div className="p-4">
          <ErrorState error={erasures.error} onRetry={erasures.reload} />
        </div>
      ) : rows.length === 0 ? (
        <div className="p-5">
          <Empty title="No erasures yet">
            {erasures.loading ? "Loading" : "Approved erasures appear here."}
          </Empty>
        </div>
      ) : (
        <Table
          head={
            <>
              <th className="head-cell">When</th>
              <th className="head-cell">Application</th>
              <th className="head-cell">What</th>
              <th className="head-cell">Approved by</th>
              <th className="head-cell">Earlier training bundles</th>
            </>
          }
        >
          <tbody>
            {rows.map((row) => (
              <tr
                key={row.id}
                className="border-b border-line align-top last:border-0"
              >
                <td className="cell text-[13px] whitespace-nowrap text-ink-2">
                  <span title={fullTime(row.erased_at)}>
                    {ago(row.erased_at)}
                  </span>
                </td>
                <td className="cell text-[13px]">{row.application}</td>
                <td className="cell text-[13px]">
                  {row.kinds
                    .map(
                      (kind) =>
                        `${KIND_LABEL[kind] ?? kind}: ${count(row.counts[kind] ?? 0)}`,
                    )
                    .join(" · ")}
                </td>
                <td className="cell text-[13px] text-ink-2">
                  {row.approved_by ?? "—"}
                </td>
                <td className="cell text-[13px] text-ink-2">
                  {row.bundles.length === 0
                    ? "None"
                    : row.bundles.map((b) => (
                        <span
                          key={b.export_id}
                          className="block font-mono text-xs"
                          title={`Exported ${fullTime(b.exported_at)}; delete this file wherever it is. Recording a run from it is refused.`}
                        >
                          {b.sha256.slice(0, 12)}…
                        </span>
                      ))}
                </td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </Panel>
  );
}

function RunsPanel({ runs }: { runs: PrivacyOverview["runs"] }) {
  return (
    <Panel
      title="Model versions your traffic helped produce"
      description="Sentrara retrains its own detectors on consenting customers' samples. Your models and your provider's are never trained."
      bodyClass={runs.length ? "" : "p-5"}
    >
      {runs.length === 0 ? (
        <p className="text-sm text-ink-2">
          No training run has used your samples yet.
        </p>
      ) : (
        <Table
          head={
            <>
              <th className="head-cell">Run</th>
              <th className="head-cell text-right">Your samples</th>
              <th className="head-cell">Model versions produced</th>
            </>
          }
        >
          <tbody>
            {runs.map((run) => (
              <tr key={run.id} className="border-b border-line last:border-0">
                <td className="cell text-[13px] text-ink-2">
                  {fullTime(run.recorded_at)}
                </td>
                <td className="cell text-right font-mono text-[13px] tabular">
                  {count(run.samples_from_you)} of {count(run.samples)}
                </td>
                <td className="cell font-mono text-xs">
                  {Object.keys(run.model_versions).length
                    ? Object.entries(run.model_versions)
                        .map(([name, version]) => `${name} ${version}`)
                        .join(", ")
                    : "None shipped (gate not passed)"}
                </td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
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
