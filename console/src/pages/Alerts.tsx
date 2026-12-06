import { useState } from "react";
import { useSearchParams } from "react-router-dom";

import { Page, PageHead } from "../components/Shell";
import {
  Empty,
  ErrorState,
  Field,
  Notice,
  Panel,
  Segmented,
  SkeletonRows,
  Spinner,
  Table,
} from "../components/ui";
import {
  api,
  type AlertChannel,
  type AlertMetric,
  type AlertRule,
  type Incident,
  type IncidentDetail,
} from "../lib/api";
import { ago, fullTime } from "../lib/format";
import {
  invalidate,
  useAction,
  useResource,
  useSession,
  useToast,
} from "../state/store";
import { useShell } from "./shell-context";

const AFFECTED_LABEL: Record<string, string> = {
  call_metadata: "Call metadata",
  customer_ids: "Customer ids",
  finding_categories: "Finding categories",
  audit_log: "Audit log",
  sealed_training_text: "Sealed training text",
  provider_keys: "Provider keys",
  api_keys: "API keys",
  webhook_secrets: "Webhook secrets",
  member_accounts: "Member accounts",
  other: "Other",
};

const TIMELINE_LABEL: Record<string, string> = {
  opened: "Opened",
  fired: "Fired again",
  cleared: "Back within the threshold",
  notified: "Sent to a channel",
  notify_failed: "A channel did not take it",
  acknowledged: "Acknowledged",
  resolved: "Resolved",
};

const RESOLUTIONS = {
  fixed: "Fixed",
  false_alarm: "False alarm",
  expected: "Expected",
  duplicate: "Duplicate",
  other: "Other",
} as const;

/** Detail fields arrive untyped; an object reads as JSON, not "[object Object]". */
function text(value: unknown): string {
  return typeof value === "object" && value !== null
    ? JSON.stringify(value)
    : String(value);
}

function figure(value: unknown, unit: unknown): string {
  if (typeof value !== "number") return "—";
  const shown = Number.isInteger(value) ? String(value) : value.toFixed(2);
  return unit === "%" ? `${shown}%` : `${shown} ${text(unit ?? "")}`.trim();
}

/** Alert rules and channels, and the incidents they open. */
export default function Alerts() {
  const { openMenu } = useShell();
  const { can, user } = useSession();
  const [params, setParams] = useSearchParams();
  const selected = params.get("incident");
  const role = user?.member.role;
  const declares =
    can("alerts.manage") && (role === "owner" || role === "admin");

  return (
    <>
      <PageHead
        title="Alerts and incidents"
        description="Rules the worker checks every minute; an incident gathers every firing until someone resolves it"
        onMenu={openMenu}
      />
      <Page>
        <div className="flex flex-col gap-4">
          {selected ? (
            <IncidentView id={selected} onClose={() => setParams({})} />
          ) : (
            <Incidents onOpen={(id) => setParams({ incident: id })} />
          )}
          {declares && (
            <SecurityIncident onOpened={(id) => setParams({ incident: id })} />
          )}
          <Rules />
          <Channels />
        </div>
      </Page>
    </>
  );
}

function Incidents({ onOpen }: { onOpen: (id: string) => void }) {
  const [status, setStatus] = useState<"unresolved" | "resolved" | "all">(
    "unresolved",
  );
  const incidents = useResource<Incident[]>(
    `/api/v1/incidents${status === "all" ? "" : `?status=${status}`}`,
  );
  const rows = incidents.data ?? [];
  return (
    <Panel
      title="Incidents"
      bodyClass=""
      action={
        <Segmented
          label="Status"
          value={status}
          onChange={setStatus}
          options={[
            { value: "unresolved", label: "Open" },
            { value: "resolved", label: "Resolved" },
            { value: "all", label: "All" },
          ]}
        />
      }
    >
      {incidents.error !== null ? (
        <div className="p-4">
          <ErrorState error={incidents.error} onRetry={incidents.reload} />
        </div>
      ) : incidents.loading && !incidents.data ? (
        <Table head={<th className="head-cell">Incident</th>}>
          <SkeletonRows rows={3} cols={1} />
        </Table>
      ) : rows.length === 0 ? (
        <div className="p-5">
          <Empty
            title={
              status === "resolved"
                ? "Nothing resolved yet"
                : "No open incidents"
            }
          />
        </div>
      ) : (
        <Table
          head={
            <>
              <th className="head-cell">Opened</th>
              <th className="head-cell">Incident</th>
              <th className="head-cell">Kind</th>
              <th className="head-cell">Status</th>
              <th className="head-cell">Fired</th>
            </>
          }
        >
          <tbody>
            {rows.map((row) => (
              <tr
                key={row.id}
                className="cursor-pointer border-b border-line last:border-0 hover:bg-panel-2"
                onClick={() => onOpen(row.id)}
              >
                <td
                  className="cell text-[13px] whitespace-nowrap text-ink-2"
                  title={fullTime(row.opened_at)}
                >
                  {ago(row.opened_at)}
                </td>
                <td className="cell text-[13px]">
                  <button
                    className="text-left underline-offset-4 hover:underline"
                    onClick={() => onOpen(row.id)}
                  >
                    {row.title}
                  </button>
                  {row.severity === "critical" && (
                    <span className="chip ml-2 border-bad-line bg-bad-bg text-[11px] text-bad">
                      critical
                    </span>
                  )}
                </td>
                <td className="cell text-[13px] text-ink-2">{row.kind}</td>
                <td className="cell text-[13px]">{row.status}</td>
                <td className="cell text-[13px] tabular">{row.fires}×</td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </Panel>
  );
}

function IncidentView({ id, onClose }: { id: string; onClose: () => void }) {
  const { can } = useSession();
  const toast = useToast();
  const path = `/api/v1/incidents/${id}`;
  const incident = useResource<IncidentDetail>(path);
  const [reason, setReason] = useState<keyof typeof RESOLUTIONS>("fixed");
  const act = useAction(async (verb: "acknowledge" | "resolve") => {
    await api(`${path}/${verb}`, {
      method: "POST",
      body: verb === "resolve" ? JSON.stringify({ reason }) : undefined,
    });
    invalidate("/api/v1/incidents");
    toast("ok", verb === "resolve" ? "Resolved" : "Acknowledged");
  });
  const data = incident.data;
  const detail = data?.detail ?? {};
  const affected = (detail.affected ?? null) as Record<string, unknown> | null;

  return (
    <Panel
      title={data ? data.title : "Incident"}
      description={
        data ? `${data.kind} · ${data.severity} · ${data.status}` : undefined
      }
      action={
        <button className="btn btn-sm" onClick={onClose}>
          All incidents
        </button>
      }
    >
      {incident.error !== null ? (
        <ErrorState error={incident.error} onRetry={incident.reload} />
      ) : !data ? (
        <Spinner label="Loading" />
      ) : (
        <div className="flex flex-col gap-4">
          {data.kind === "alert" && (
            <p className="text-sm">
              {String(detail.label ?? detail.metric)} was{" "}
              {figure(detail.value, detail.unit)} against{" "}
              {figure(detail.threshold, detail.unit)} (
              {text(detail.comparison ?? "above")}), last{" "}
              {String(detail.window_minutes)} minutes, {String(detail.scope)}.
              {typeof detail.latest_value === "number" &&
                ` Latest: ${figure(detail.latest_value, detail.unit)}.`}
            </p>
          )}
          {affected && (
            <dl className="grid grid-cols-2 gap-x-6 gap-y-1 text-[13px] sm:grid-cols-4">
              <div>
                <dt className="text-xs text-ink-3">Customers affected</dt>
                <dd className="tabular">{String(affected.customers)}</dd>
              </div>
              <div>
                <dt className="text-xs text-ink-3">Calls affected</dt>
                <dd className="tabular">{String(affected.calls)}</dd>
              </div>
              <div className="col-span-2">
                <dt className="text-xs text-ink-3">What</dt>
                <dd>
                  {((affected.categories as string[]) ?? [])
                    .map((c) => AFFECTED_LABEL[c] ?? c)
                    .join(", ")}
                </dd>
              </div>
            </dl>
          )}
          <ol className="flex flex-col gap-1.5 border-l border-line pl-4">
            {data.timeline.map((line, index) => (
              <li key={index} className="text-[13px]">
                <span className="text-ink-3 tabular" title={fullTime(line.at)}>
                  {fullTime(line.at)}
                </span>{" "}
                {TIMELINE_LABEL[line.kind] ?? line.kind}
                {line.member && ` by ${line.member}`}
                {line.kind.startsWith("notif") &&
                  ` (${String(line.detail.channel)}: ${String(line.detail.status ?? line.detail.error)})`}
                {line.kind === "resolved" &&
                  line.detail.reason !== undefined &&
                  ` (${text(line.detail.reason)})`}
              </li>
            ))}
          </ol>
          {can("alerts.manage") && data.status !== "resolved" && (
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
              {data.status === "open" && (
                <button
                  className="btn"
                  disabled={act.pending}
                  onClick={() => void act.call("acknowledge")}
                >
                  Acknowledge
                </button>
              )}
              <Field label="Resolve as" htmlFor="resolution">
                <select
                  id="resolution"
                  className="input cursor-pointer"
                  value={reason}
                  onChange={(event) =>
                    setReason(event.target.value as keyof typeof RESOLUTIONS)
                  }
                >
                  {Object.entries(RESOLUTIONS).map(([code, label]) => (
                    <option key={code} value={code}>
                      {label}
                    </option>
                  ))}
                </select>
              </Field>
              <button
                className="btn btn-primary"
                disabled={act.pending}
                onClick={() => void act.call("resolve")}
              >
                {act.pending && <Spinner />}
                Resolve
              </button>
            </div>
          )}
          {act.error !== null && <ErrorState error={act.error} />}
        </div>
      )}
    </Panel>
  );
}

function SecurityIncident({ onOpened }: { onOpened: (id: string) => void }) {
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [title, setTitle] = useState("");
  const [categories, setCategories] = useState<string[]>([]);
  const [customers, setCustomers] = useState("0");
  const [calls, setCalls] = useState("0");
  const [detected, setDetected] = useState(() =>
    new Date().toISOString().slice(0, 16),
  );
  const submit = useAction(async () => {
    const created = await api<Incident>("/api/v1/incidents/security", {
      method: "POST",
      body: JSON.stringify({
        title,
        severity: "critical",
        categories,
        customers_affected: Number(customers),
        calls_affected: Number(calls),
        detected_at: new Date(detected).toISOString(),
      }),
    });
    invalidate("/api/v1/incidents");
    toast("ok", "Security incident opened; your webhooks are told");
    setOpen(false);
    onOpened(created.id);
  });
  return (
    <Panel
      title="Security incident"
      description="Record a breach with what was affected, as counts and categories. It goes to your webhooks as incident.opened."
      action={
        !open && (
          <button className="btn btn-sm" onClick={() => setOpen(true)}>
            Open one
          </button>
        )
      }
      bodyClass={open ? "p-5" : "hidden"}
    >
      <form
        className="flex flex-col gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void submit.call();
        }}
      >
        <Field
          label="Title"
          htmlFor="sec-title"
          hint="A short label; no customer details"
        >
          <input
            id="sec-title"
            className="input"
            maxLength={120}
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            required
          />
        </Field>
        <fieldset>
          <legend className="label mb-2">What was affected</legend>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            {Object.entries(AFFECTED_LABEL).map(([code, label]) => (
              <label
                key={code}
                className="flex cursor-pointer items-center gap-2 text-sm"
              >
                <input
                  type="checkbox"
                  checked={categories.includes(code)}
                  onChange={(e) =>
                    setCategories(
                      e.target.checked
                        ? [...categories, code]
                        : categories.filter((c) => c !== code),
                    )
                  }
                />
                {label}
              </label>
            ))}
          </div>
        </fieldset>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <Field label="Customers affected" htmlFor="sec-customers">
            <input
              id="sec-customers"
              className="input tabular"
              type="number"
              min={0}
              value={customers}
              onChange={(e) => setCustomers(e.target.value)}
            />
          </Field>
          <Field label="Calls affected" htmlFor="sec-calls">
            <input
              id="sec-calls"
              className="input tabular"
              type="number"
              min={0}
              value={calls}
              onChange={(e) => setCalls(e.target.value)}
            />
          </Field>
          <Field label="Detected" htmlFor="sec-detected">
            <input
              id="sec-detected"
              className="input"
              type="datetime-local"
              value={detected}
              onChange={(e) => setDetected(e.target.value)}
            />
          </Field>
        </div>
        {submit.error !== null && <ErrorState error={submit.error} />}
        <div className="flex gap-2">
          <button
            className="btn btn-danger"
            disabled={
              submit.pending || categories.length === 0 || title.length < 5
            }
          >
            {submit.pending && <Spinner />}
            Open security incident
          </button>
          <button type="button" className="btn" onClick={() => setOpen(false)}>
            Cancel
          </button>
        </div>
      </form>
    </Panel>
  );
}

function Rules() {
  const { can, user } = useSession();
  const toast = useToast();
  const rules = useResource<AlertRule[]>("/api/v1/alerts/rules");
  const channels = useResource<AlertChannel[]>("/api/v1/alerts/channels");
  const toggle = useAction(async (rule: AlertRule) => {
    await api(`/api/v1/alerts/rules/${rule.id}`, {
      method: "PATCH",
      body: JSON.stringify({ enabled: !rule.enabled }),
    });
    invalidate("/api/v1/alerts/rules");
    toast("ok", rule.enabled ? "Rule switched off" : "Rule switched on");
  });
  const remove = useAction(async (rule: AlertRule) => {
    await api(`/api/v1/alerts/rules/${rule.id}`, { method: "DELETE" });
    invalidate("/api/v1/alerts/rules");
  });
  const names = new Map((channels.data ?? []).map((c) => [c.id, c.name]));
  const apps = new Map((user?.applications ?? []).map((a) => [a.id, a.name]));
  const rows = rules.data ?? [];

  return (
    <Panel title="Rules" bodyClass="">
      {rules.error !== null ? (
        <div className="p-4">
          <ErrorState error={rules.error} onRetry={rules.reload} />
        </div>
      ) : rules.loading && !rules.data ? (
        <Table head={<th className="head-cell">Rule</th>}>
          <SkeletonRows rows={3} cols={1} />
        </Table>
      ) : (
        <Table
          head={
            <>
              <th className="head-cell">Rule</th>
              <th className="head-cell">When</th>
              <th className="head-cell">Last value</th>
              <th className="head-cell">Sends to</th>
              <th className="head-cell">
                <span className="sr-only">Actions</span>
              </th>
            </>
          }
        >
          <tbody>
            {rows.map((rule) => (
              <tr
                key={rule.id}
                className="border-b border-line align-top last:border-0"
              >
                <td className="cell text-[13px]">
                  {rule.name}
                  {rule.built_in && (
                    <span className="block text-xs text-ink-3">Built in</span>
                  )}
                  <span className="block text-xs text-ink-3">
                    {rule.application_id
                      ? (apps.get(rule.application_id) ?? "One application")
                      : "Whole organisation"}
                  </span>
                </td>
                <td className="cell text-[13px]">
                  {rule.metric_label}
                  {rule.code && ` (${rule.code})`} {rule.comparison}{" "}
                  {rule.threshold !== null
                    ? figure(rule.threshold, rule.unit)
                    : `${rule.baseline_multiple}× its 7-day average`}
                  <span className="block text-xs text-ink-3">
                    over {rule.window_minutes} min
                  </span>
                </td>
                <td className="cell text-[13px] tabular">
                  {rule.last_value === null
                    ? "—"
                    : figure(rule.last_value, rule.unit)}
                  {rule.firing && (
                    <span className="chip ml-2 border-bad-line bg-bad-bg text-[11px] text-bad">
                      firing
                    </span>
                  )}
                </td>
                <td className="cell text-[13px] text-ink-2">
                  Website
                  {rule.channel_ids
                    .map((id) => `, ${names.get(id) ?? "a channel"}`)
                    .join("")}
                </td>
                <td className="cell text-right whitespace-nowrap">
                  {can("alerts.manage") && (
                    <>
                      <button
                        className="btn btn-sm"
                        disabled={toggle.pending}
                        onClick={() => void toggle.call(rule)}
                      >
                        {rule.enabled ? "Switch off" : "Switch on"}
                      </button>
                      {!rule.built_in && (
                        <button
                          className="btn btn-sm btn-ghost ml-1"
                          disabled={remove.pending}
                          onClick={() => void remove.call(rule)}
                        >
                          Remove
                        </button>
                      )}
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      {(toggle.error ?? remove.error) !== null && (
        <div className="p-4">
          <ErrorState error={toggle.error ?? remove.error} />
        </div>
      )}
      {can("alerts.manage") && <NewRule channels={channels.data ?? []} />}
    </Panel>
  );
}

function NewRule({ channels }: { channels: AlertChannel[] }) {
  const { user } = useSession();
  const toast = useToast();
  const catalogue = useResource<{
    metrics: AlertMetric[];
    refusal_codes: string[];
  }>("/api/v1/alerts/metrics");
  const [name, setName] = useState("");
  const [metric, setMetric] = useState("redaction_rate");
  const [applicationId, setApplicationId] = useState("");
  const [comparison, setComparison] = useState<"above" | "below">("above");
  const [bar, setBar] = useState<"threshold" | "baseline">("baseline");
  const [value, setValue] = useState("2");
  const [windowMinutes, setWindowMinutes] = useState("60");
  const [minCalls, setMinCalls] = useState("20");
  const [code, setCode] = useState("");
  const [chosen, setChosen] = useState<string[]>([]);
  const current = catalogue.data?.metrics.find((m) => m.key === metric);
  const create = useAction(async () => {
    await api("/api/v1/alerts/rules", {
      method: "POST",
      body: JSON.stringify({
        name,
        metric,
        application_id: applicationId || null,
        comparison,
        threshold: bar === "threshold" ? Number(value) : null,
        baseline_multiple: bar === "baseline" ? Number(value) : null,
        window_minutes: Number(windowMinutes),
        min_calls: Number(minCalls),
        code: metric === "refusals" && code ? code : null,
        channel_ids: chosen,
      }),
    });
    invalidate("/api/v1/alerts/rules");
    setName("");
    toast("ok", "Rule added");
  });

  return (
    <form
      className="flex flex-col gap-4 border-t border-line p-5"
      onSubmit={(event) => {
        event.preventDefault();
        void create.call();
      }}
    >
      <h3 className="text-sm font-semibold">Add a rule</h3>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <Field label="Name" htmlFor="rule-name">
          <input
            id="rule-name"
            className="input"
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
            minLength={3}
            maxLength={120}
          />
        </Field>
        <Field label="Metric" htmlFor="rule-metric">
          <select
            id="rule-metric"
            className="input cursor-pointer"
            value={metric}
            onChange={(e) => {
              setMetric(e.target.value);
              const next = catalogue.data?.metrics.find(
                (m) => m.key === e.target.value,
              );
              if (next && !next.baseline) setBar("threshold");
            }}
          >
            {(catalogue.data?.metrics ?? []).map((m) => (
              <option key={m.key} value={m.key}>
                {m.label}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Scope" htmlFor="rule-scope">
          <select
            id="rule-scope"
            className="input cursor-pointer"
            value={applicationId}
            onChange={(e) => setApplicationId(e.target.value)}
          >
            <option value="">Whole organisation</option>
            {(user?.applications ?? []).map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Fires when it is" htmlFor="rule-comparison">
          <select
            id="rule-comparison"
            className="input cursor-pointer"
            value={comparison}
            onChange={(e) => setComparison(e.target.value as "above" | "below")}
          >
            <option value="above">Above</option>
            <option value="below">Below</option>
          </select>
        </Field>
        <Field label="Compared with" htmlFor="rule-bar">
          <select
            id="rule-bar"
            className="input cursor-pointer"
            value={bar}
            onChange={(e) => setBar(e.target.value as "threshold" | "baseline")}
          >
            <option value="threshold">
              A fixed value{current ? ` (${current.unit})` : ""}
            </option>
            {current?.baseline !== false && (
              <option value="baseline">A multiple of its 7-day average</option>
            )}
          </select>
        </Field>
        <Field
          label={bar === "baseline" ? "Multiple" : "Value"}
          htmlFor="rule-value"
        >
          <input
            id="rule-value"
            className="input tabular"
            type="number"
            min={0}
            step="any"
            value={value}
            onChange={(e) => setValue(e.target.value)}
            required
          />
        </Field>
        <Field label="Over the last (minutes)" htmlFor="rule-window">
          <input
            id="rule-window"
            className="input tabular"
            type="number"
            min={1}
            max={1440}
            value={windowMinutes}
            onChange={(e) => setWindowMinutes(e.target.value)}
          />
        </Field>
        <Field
          label="Only over at least (calls)"
          htmlFor="rule-min"
          hint="A rate over fewer calls is noise"
        >
          <input
            id="rule-min"
            className="input tabular"
            type="number"
            min={0}
            value={minCalls}
            onChange={(e) => setMinCalls(e.target.value)}
          />
        </Field>
        {metric === "refusals" && (
          <Field label="Refusal code" htmlFor="rule-code">
            <select
              id="rule-code"
              className="input cursor-pointer"
              value={code}
              onChange={(e) => setCode(e.target.value)}
            >
              <option value="">Any</option>
              {(catalogue.data?.refusal_codes ?? []).map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </Field>
        )}
      </div>
      {channels.length > 0 && (
        <fieldset>
          <legend className="label mb-2">Also send to</legend>
          <div className="flex flex-wrap gap-4">
            {channels.map((c) => (
              <label
                key={c.id}
                className="flex cursor-pointer items-center gap-2 text-sm"
              >
                <input
                  type="checkbox"
                  checked={chosen.includes(c.id)}
                  onChange={(e) =>
                    setChosen(
                      e.target.checked
                        ? [...chosen, c.id]
                        : chosen.filter((x) => x !== c.id),
                    )
                  }
                />
                {c.name} ({c.kind})
              </label>
            ))}
          </div>
        </fieldset>
      )}
      {create.error !== null && <ErrorState error={create.error} />}
      <div>
        <button
          className="btn btn-primary"
          disabled={create.pending || name.length < 3}
        >
          {create.pending && <Spinner />}
          Add rule
        </button>
      </div>
    </form>
  );
}

function Channels() {
  const { can } = useSession();
  const toast = useToast();
  const channels = useResource<AlertChannel[]>("/api/v1/alerts/channels");
  const [kind, setKind] = useState<"slack" | "discord">("slack");
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const create = useAction(async () => {
    await api("/api/v1/alerts/channels", {
      method: "POST",
      body: JSON.stringify({ kind, name, url }),
    });
    invalidate("/api/v1/alerts/channels");
    setUrl("");
    setName("");
    toast("ok", "Channel added");
  });
  const test = useAction(async (id: string) => {
    const result = await api<{
      ok: boolean;
      status: number | null;
      error: string | null;
    }>(`/api/v1/alerts/channels/${id}/test`, { method: "POST" });
    toast(
      result.ok ? "ok" : "bad",
      result.ok
        ? "Test message sent"
        : `Not delivered (${result.status ?? result.error})`,
    );
  });
  const remove = useAction(async (id: string) => {
    await api(`/api/v1/alerts/channels/${id}`, { method: "DELETE" });
    invalidate("/api/v1/alerts");
  });
  const rows = channels.data ?? [];

  return (
    <Panel
      title="Channels"
      description="Slack and Discord incoming webhooks; every incident also shows here on the website"
    >
      <div className="flex flex-col gap-4">
        {channels.error !== null && (
          <ErrorState error={channels.error} onRetry={channels.reload} />
        )}
        {rows.length === 0 ? (
          <p className="text-[13px] text-ink-3">
            No channels yet: incidents show on the website only.
          </p>
        ) : (
          <ul className="flex flex-col gap-2">
            {rows.map((c) => (
              <li
                key={c.id}
                className="flex flex-wrap items-center justify-between gap-2 text-[13px]"
              >
                <span>
                  {c.name} <span className="text-ink-3">({c.kind})</span>{" "}
                  <span className="font-mono text-xs text-ink-3">
                    {c.url_hint}
                  </span>
                </span>
                {can("alerts.manage") && (
                  <span className="flex gap-1">
                    <button
                      className="btn btn-sm"
                      disabled={test.pending}
                      onClick={() => void test.call(c.id)}
                    >
                      Send a test
                    </button>
                    <button
                      className="btn btn-sm btn-ghost"
                      disabled={remove.pending}
                      onClick={() => void remove.call(c.id)}
                    >
                      Remove
                    </button>
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
        {can("alerts.manage") && (
          <form
            className="grid grid-cols-1 gap-4 md:grid-cols-[auto_1fr_2fr_auto] md:items-end"
            onSubmit={(event) => {
              event.preventDefault();
              void create.call();
            }}
          >
            <Field label="Kind" htmlFor="ch-kind">
              <select
                id="ch-kind"
                className="input cursor-pointer"
                value={kind}
                onChange={(e) => setKind(e.target.value as "slack" | "discord")}
              >
                <option value="slack">Slack</option>
                <option value="discord">Discord</option>
              </select>
            </Field>
            <Field label="Name" htmlFor="ch-name">
              <input
                id="ch-name"
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
                minLength={2}
                maxLength={80}
              />
            </Field>
            <Field
              label="Incoming webhook URL"
              htmlFor="ch-url"
              hint="Stored encrypted; shown afterwards only as a hint"
            >
              <input
                id="ch-url"
                className="input font-mono"
                type="url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                required
              />
            </Field>
            <button
              className="btn btn-primary md:mb-5"
              disabled={create.pending || !url || name.length < 2}
            >
              {create.pending && <Spinner />}
              Add channel
            </button>
          </form>
        )}
        {(create.error ?? test.error ?? remove.error) !== null && (
          <ErrorState error={create.error ?? test.error ?? remove.error} />
        )}
        <Notice>
          Alert messages carry the metric, its value, the threshold and a link
          here. Never a customer id or message text.
        </Notice>
      </div>
    </Panel>
  );
}
