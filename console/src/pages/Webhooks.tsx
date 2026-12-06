import { useState } from "react";

import { Page, PageHead } from "../components/Shell";
import {
  Copy,
  Empty,
  ErrorState,
  Field,
  Notice,
  Panel,
  SkeletonRows,
  Spinner,
  Table,
} from "../components/ui";
import {
  api,
  WEBHOOK_EVENTS,
  type WebhookCreated,
  type WebhookDelivery,
  type WebhookEndpoint,
  type WebhookEventType,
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

const EVENT_LABEL: Record<WebhookEventType, string> = {
  "call.blocked": "A call was blocked",
  "customer.allowance_warning": "A customer passed 80% of their allowance",
  "customer.suspension_proposed": "A suspension was proposed for a person to confirm",
  "customer.suspended": "A customer was suspended",
  "dispute.resolved": "A dispute was resolved",
  "data_request.completed": "A data request completed",
  "incident.opened": "An incident was opened",
};

const ERROR_LABEL: Record<string, string> = {
  timeout: "No answer in 5 s",
  connect: "Could not connect",
  tls: "TLS failed",
  refused_address: "Address refused (private or reserved)",
  not_https: "Not https",
  dns: "Host did not resolve",
  endpoint_disabled: "Endpoint switched off",
  secret_unreadable: "Secret unreadable",
  http: "HTTP error",
};

const PATH = "/api/v1/webhooks";

/** Webhook endpoints, their signed deliveries and the log of each attempt. */
export default function Webhooks() {
  const { openMenu } = useShell();
  const endpoints = useResource<WebhookEndpoint[]>(PATH);
  const [secret, setSecret] = useState<{ url: string; secret: string } | null>(
    null,
  );
  const rows = endpoints.data ?? [];

  return (
    <>
      <PageHead
        title="Webhooks"
        description="Signed events to your backend, sent by the worker and retried for about a day"
        onMenu={openMenu}
      />
      <Page>
        <div className="flex flex-col gap-4">
          {secret && (
            <Notice
              tone="warn"
              action={
                <button className="btn btn-sm" onClick={() => setSecret(null)}>
                  Done
                </button>
              }
            >
              <span className="block">
                Signing secret for{" "}
                <span className="font-mono">{secret.url}</span>. It is shown
                once: store it with your receiver now.
              </span>
              <span className="mt-2 flex flex-wrap items-center gap-2">
                <code className="font-mono text-[13px] break-all text-ink">
                  {secret.secret}
                </code>
                <Copy text={secret.secret} />
              </span>
            </Notice>
          )}

          <NewEndpoint
            onCreated={(created) =>
              setSecret({ url: created.url, secret: created.secret })
            }
          />

          <Panel title="Endpoints" bodyClass="">
            {endpoints.error !== null ? (
              <div className="p-4">
                <ErrorState
                  error={endpoints.error}
                  onRetry={endpoints.reload}
                />
              </div>
            ) : endpoints.loading && !endpoints.data ? (
              <Table head={<th className="head-cell">Endpoint</th>}>
                <SkeletonRows rows={2} cols={1} />
              </Table>
            ) : rows.length === 0 ? (
              <div className="p-5">
                <Empty title="No endpoints yet">
                  Add one above. Every event is signed; your receiver checks the
                  signature before trusting it.
                </Empty>
              </div>
            ) : (
              <ul className="flex flex-col divide-y divide-line">
                {rows.map((row) => (
                  <EndpointItem
                    key={row.id}
                    row={row}
                    onSecret={(value) =>
                      setSecret({ url: row.url, secret: value })
                    }
                  />
                ))}
              </ul>
            )}
          </Panel>

          <Panel
            title="Checking a signature"
            description="What your receiver does with every POST"
          >
            <ol className="ml-5 list-decimal space-y-1 text-sm text-ink-2">
              <li>
                Read <code className="font-mono">X-Sentrara-Timestamp</code>{" "}
                and refuse it if it is more than five minutes from now: a
                captured request cannot be replayed later.
              </li>
              <li>
                Compute HMAC-SHA256 with your secret over the timestamp, a full
                stop, then the raw body bytes, and compare it in constant time
                with the hex after <code className="font-mono">v1=</code> in{" "}
                <code className="font-mono">X-Sentrara-Signature</code>.
              </li>
              <li>
                Use <code className="font-mono">X-Sentrara-Event-Id</code>{" "}
                to ignore an event you have already handled: a resend keeps the
                same id. The full example is on each application's Connect page.
              </li>
            </ol>
          </Panel>
        </div>
      </Page>
    </>
  );
}

function NewEndpoint({
  onCreated,
}: {
  onCreated: (created: WebhookCreated) => void;
}) {
  const { user } = useSession();
  const toast = useToast();
  const [url, setUrl] = useState("");
  const [events, setEvents] = useState<WebhookEventType[]>([
    "call.blocked",
    "incident.opened",
  ]);
  const [applicationId, setApplicationId] = useState("");
  const create = useAction(async () => {
    const created = await api<WebhookCreated>(PATH, {
      method: "POST",
      body: JSON.stringify({
        url,
        events,
        application_id: applicationId || null,
      }),
    });
    invalidate(PATH);
    setUrl("");
    onCreated(created);
    toast("ok", "Endpoint added");
  });

  return (
    <Panel
      title="Add an endpoint"
      description="https only; private and internal addresses are refused"
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void create.call();
        }}
      >
        <div className="grid grid-cols-1 gap-4 md:grid-cols-[2fr_1fr]">
          <Field label="URL" htmlFor="webhook-url">
            <input
              id="webhook-url"
              className="input font-mono"
              type="url"
              inputMode="url"
              placeholder="https://api.example.com/sentrara/events"
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              required
            />
          </Field>
          <Field
            label="Application"
            htmlFor="webhook-app"
            hint="Or every application"
          >
            <select
              id="webhook-app"
              className="input cursor-pointer"
              value={applicationId}
              onChange={(event) => setApplicationId(event.target.value)}
            >
              <option value="">Every application</option>
              {(user?.applications ?? []).map((app) => (
                <option key={app.id} value={app.id}>
                  {app.name}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <fieldset>
          <legend className="label mb-2">Events</legend>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {WEBHOOK_EVENTS.map((kind) => (
              <label
                key={kind}
                className="flex cursor-pointer items-start gap-2 text-sm"
              >
                <input
                  type="checkbox"
                  className="mt-1"
                  checked={events.includes(kind)}
                  onChange={(event) =>
                    setEvents(
                      event.target.checked
                        ? [...events, kind]
                        : events.filter((e) => e !== kind),
                    )
                  }
                />
                <span>
                  <span className="font-mono text-[12px]">{kind}</span>
                  <span className="block text-xs text-ink-3">
                    {EVENT_LABEL[kind]}
                  </span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>
        {create.error !== null && <ErrorState error={create.error} />}
        <div>
          <button
            className="btn btn-primary"
            disabled={create.pending || !url || events.length === 0}
          >
            {create.pending && <Spinner />}
            Add endpoint
          </button>
        </div>
      </form>
    </Panel>
  );
}

function EndpointItem({
  row,
  onSecret,
}: {
  row: WebhookEndpoint;
  onSecret: (secret: string) => void;
}) {
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [removing, setRemoving] = useState(false);
  const toggle = useAction(async () => {
    await api(`${PATH}/${row.id}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled: !row.enabled }),
    });
    invalidate(PATH);
    toast("ok", row.enabled ? "Switched off" : "Switched on");
  });
  const rotate = useAction(async () => {
    const created = await api<WebhookCreated>(
      `${PATH}/${row.id}/rotate-secret`,
      { method: "POST" },
    );
    invalidate(PATH);
    onSecret(created.secret);
  });
  const remove = useAction(async () => {
    await api(`${PATH}/${row.id}`, { method: "DELETE" });
    invalidate(PATH);
    toast("ok", "Endpoint removed");
  });

  return (
    <li className="flex flex-col gap-3 px-5 py-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="font-mono text-[13px] break-all">{row.url}</div>
          <div className="mt-1 flex flex-wrap gap-1.5">
            {row.events.map((kind) => (
              <span key={kind} className="chip border-line bg-panel-2 font-mono text-[11px] text-ink-2">
                {kind}
              </span>
            ))}
          </div>
        </div>
        <span className={`chip ${row.enabled ? "border-ok-line bg-ok-bg text-ok" : "border-bad-line bg-bad-bg text-bad"}`}>
          {row.enabled
            ? "On"
            : row.disabled_reason === "failing_for_a_day"
              ? "Off: failing for a day"
              : "Off"}
        </span>
      </div>
      <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-[13px] sm:grid-cols-5">
        <Fact label="Delivered (7 days)" value={count(row.delivered_7d)} />
        <Fact label="Failed (7 days)" value={count(row.failed_7d)} />
        <Fact label="Retrying" value={count(row.pending)} />
        <Fact
          label="Last success"
          value={
            row.last_success_at ? (
              <span title={fullTime(row.last_success_at)}>
                {ago(row.last_success_at)}
              </span>
            ) : (
              "—"
            )
          }
        />
        <Fact
          label="Secret"
          value={<span className="font-mono">{row.secret_hint}</span>}
        />
      </dl>
      {row.failing_since && row.enabled && (
        <Notice tone="warn">
          Failing since {fullTime(row.failing_since)}. After a day of failures
          it is switched off.
        </Notice>
      )}
      <div className="flex flex-wrap gap-2">
        <button
          className="btn btn-sm"
          onClick={() => setOpen(!open)}
          aria-expanded={open}
        >
          {open ? "Hide deliveries" : "Deliveries"}
        </button>
        <button
          className="btn btn-sm"
          disabled={toggle.pending}
          onClick={() => void toggle.call()}
        >
          {row.enabled ? "Switch off" : "Switch on"}
        </button>
        <button
          className="btn btn-sm"
          disabled={rotate.pending}
          onClick={() => void rotate.call()}
        >
          New secret
        </button>
        {!removing ? (
          <button
            className="btn btn-sm btn-ghost"
            onClick={() => setRemoving(true)}
          >
            Remove
          </button>
        ) : (
          <span className="flex items-center gap-2 text-[13px]">
            Remove this endpoint and its log?
            <button
              className="btn btn-sm btn-danger"
              disabled={remove.pending}
              onClick={() => void remove.call()}
            >
              Remove
            </button>
            <button className="btn btn-sm" onClick={() => setRemoving(false)}>
              Keep
            </button>
          </span>
        )}
      </div>
      {[toggle.error, rotate.error, remove.error].map(
        (error, index) =>
          error !== null && <ErrorState key={index} error={error} />,
      )}
      {open && <Deliveries endpoint={row} />}
    </li>
  );
}

function Deliveries({ endpoint }: { endpoint: WebhookEndpoint }) {
  const toast = useToast();
  const path = `${PATH}/${endpoint.id}/deliveries?limit=30`;
  const deliveries = useResource<WebhookDelivery[]>(path);
  const resend = useAction(async (deliveryId: string) => {
    await api(`${PATH}/${endpoint.id}/deliveries/${deliveryId}/resend`, {
      method: "POST",
    });
    invalidate(path);
    toast("ok", "Queued again, under the same event id");
  });
  const rows = deliveries.data ?? [];

  if (deliveries.error !== null)
    return <ErrorState error={deliveries.error} onRetry={deliveries.reload} />;
  if (!deliveries.data) return <Spinner label="Loading deliveries" />;
  if (rows.length === 0)
    return (
      <p className="text-[13px] text-ink-3">
        Nothing sent to this endpoint yet.
      </p>
    );
  return (
    <div className="rounded-lg border border-line">
      <Table
        head={
          <>
            <th className="head-cell">Event</th>
            <th className="head-cell">State</th>
            <th className="head-cell">Attempts: status, time</th>
            <th className="head-cell">
              <span className="sr-only">Resend</span>
            </th>
          </>
        }
      >
        <tbody>
          {rows.map((row) => (
            <tr
              key={row.id}
              className="border-b border-line align-top last:border-0"
            >
              <td className="cell text-[13px]">
                <span className="font-mono text-[12px]">{row.event_type}</span>
                {row.test && (
                  <span className="chip ml-2 border-line bg-panel-2 text-[11px] text-ink-2">test</span>
                )}
                <span
                  className="block text-xs text-ink-3"
                  title={fullTime(row.created_at)}
                >
                  {ago(row.created_at)}
                  {row.resent && " · resent"}
                </span>
              </td>
              <td className="cell text-[13px]">
                {row.state === "delivered"
                  ? "Delivered"
                  : row.state === "failed"
                    ? "Failed"
                    : "Retrying"}
                {row.state === "pending" && row.next_attempt_at && (
                  <span className="block text-xs text-ink-3">
                    next {fullTime(row.next_attempt_at)}
                  </span>
                )}
              </td>
              <td className="cell text-[13px] tabular">
                {row.log.length === 0
                  ? "—"
                  : row.log.map((a) => (
                      <span key={a.attempt} className="block">
                        #{a.attempt}{" "}
                        {a.status_code ?? ERROR_LABEL[a.error ?? ""] ?? a.error}{" "}
                        · {a.latency_ms} ms
                      </span>
                    ))}
              </td>
              <td className="cell text-right">
                {row.state !== "pending" && endpoint.enabled && (
                  <button
                    className="btn btn-sm"
                    disabled={resend.pending}
                    onClick={() => void resend.call(row.id)}
                  >
                    Resend
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </Table>
      {resend.error !== null && (
        <div className="p-3">
          <ErrorState error={resend.error} />
        </div>
      )}
    </div>
  );
}

function Fact({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-ink-3">{label}</dt>
      <dd className="tabular">{value}</dd>
    </div>
  );
}
