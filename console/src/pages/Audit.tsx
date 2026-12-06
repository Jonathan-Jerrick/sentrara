import { useState } from "react";

import { IconBan, IconCheck, IconLeft, IconRight } from "../components/Icons";
import { Page, PageHead } from "../components/Shell";
import {
  Copy,
  Empty,
  ErrorState,
  Field,
  Panel,
  SkeletonRows,
  Spinner,
  Table,
} from "../components/ui";
import {
  download,
  type AuditChain,
  type AuditEvent,
  type AuditFacets,
  type AuditPage,
  type ExportRow,
} from "../lib/api";
import { ago, count, fullTime, localDay, shortHash } from "../lib/format";
import { invalidate, useAction, useResource, useToast } from "../state/store";
import { useShell } from "./shell-context";

const PAGE = 50;

function changes(event: AuditEvent): string {
  const keys = new Set([
    ...Object.keys(event.before ?? {}),
    ...Object.keys(event.after ?? {}),
  ]);
  return [...keys]
    .map((key) => {
      const before = event.before?.[key];
      const after = event.after?.[key];
      const show = (value: unknown) =>
        typeof value === "string" ? value : JSON.stringify(value);
      if (before === undefined) return `${key}: ${show(after)}`;
      if (after === undefined) return `${key} was ${show(before)}`;
      return `${key}: ${show(before)} → ${show(after)}`;
    })
    .join(" · ");
}

/** Every change a member made, chained like the ledger, with exports anyone can check. */
export default function Audit() {
  const { openMenu } = useShell();
  return (
    <>
      <PageHead
        title="Audit log"
        description="Staff actions, hash-chained with a signed checkpoint every 50 events"
        onMenu={openMenu}
      />
      <Page>
        <div className="flex flex-col gap-4">
          <Events />
          <Chain />
          <Exports />
        </div>
      </Page>
    </>
  );
}

function Events() {
  const facets = useResource<AuditFacets>("/api/v1/audit/facets");
  const [member, setMember] = useState("");
  const [action, setAction] = useState("");
  const [target, setTarget] = useState("");
  const [since, setSince] = useState("");
  const [until, setUntil] = useState("");
  const [offset, setOffset] = useState(0);
  const query = new URLSearchParams({
    limit: String(PAGE),
    offset: String(offset),
  });
  if (member) query.set("member_id", member);
  if (action) query.set("action", action);
  if (target) query.set("target_type", target);
  if (since) query.set("since", new Date(`${since}T00:00:00`).toISOString());
  if (until)
    query.set("until", new Date(`${until}T23:59:59.999`).toISOString());
  const page = useResource<AuditPage>(`/api/v1/audit?${query}`);
  const total = page.data?.total ?? 0;
  const reset = (set: (v: string) => void) => (value: string) => {
    set(value);
    setOffset(0);
  };
  const prefixes = [
    ...new Set((facets.data?.actions ?? []).map((a) => `${a.split(".")[0]}.`)),
  ];

  return (
    <Panel bodyClass="">
      <div className="grid grid-cols-1 gap-3 border-b border-line p-4 sm:grid-cols-2 lg:grid-cols-5">
        <Field label="Member" htmlFor="f-member">
          <select
            id="f-member"
            className="input cursor-pointer"
            value={member}
            onChange={(e) => reset(setMember)(e.target.value)}
          >
            <option value="">Anyone</option>
            {(facets.data?.members ?? []).map((m) => (
              <option key={m.id} value={m.id}>
                {m.username}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Action" htmlFor="f-action">
          <select
            id="f-action"
            className="input cursor-pointer"
            value={action}
            onChange={(e) => reset(setAction)(e.target.value)}
          >
            <option value="">Any</option>
            {prefixes.map((p) => (
              <option key={p} value={p}>
                {p}*
              </option>
            ))}
            {(facets.data?.actions ?? []).map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Target" htmlFor="f-target">
          <select
            id="f-target"
            className="input cursor-pointer"
            value={target}
            onChange={(e) => reset(setTarget)(e.target.value)}
          >
            <option value="">Any</option>
            {(facets.data?.target_types ?? []).map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
        </Field>
        <Field label="From" htmlFor="f-since">
          <input
            id="f-since"
            className="input"
            type="date"
            value={since}
            onChange={(e) => reset(setSince)(e.target.value)}
          />
        </Field>
        <Field label="To" htmlFor="f-until">
          <input
            id="f-until"
            className="input"
            type="date"
            value={until}
            onChange={(e) => reset(setUntil)(e.target.value)}
          />
        </Field>
      </div>
      {page.error !== null && (
        <div className="p-4">
          <ErrorState error={page.error} onRetry={page.reload} />
        </div>
      )}
      <Table
        head={
          <>
            <th className="head-cell">When</th>
            <th className="head-cell">Who</th>
            <th className="head-cell">Action</th>
            <th className="head-cell">Target</th>
            <th className="head-cell">Change</th>
            <th className="head-cell">Chain</th>
          </>
        }
      >
        {page.loading && !page.data ? (
          <SkeletonRows rows={8} cols={6} />
        ) : (
          <tbody>
            {(page.data?.items ?? []).map((event) => (
              <tr
                key={event.id}
                className="border-b border-line align-top last:border-0"
              >
                <td
                  className="cell whitespace-nowrap text-ink-2"
                  title={fullTime(event.at)}
                >
                  {ago(event.at)}
                </td>
                <td className="cell">{event.member ?? "System"}</td>
                <td className="cell font-mono text-[12px]">{event.action}</td>
                <td className="cell text-[12px] text-ink-2">
                  {event.target_type}
                  {event.target_id && (
                    <span className="block font-mono text-[11px] text-ink-3">
                      {event.target_id.slice(0, 8)}
                    </span>
                  )}
                </td>
                <td className="cell max-w-[28rem] text-[13px] break-words text-ink-2">
                  {changes(event) || "—"}
                </td>
                <td className="cell text-[12px] text-ink-3 tabular">
                  {event.seq ? `#${event.seq}` : "chaining"}
                </td>
              </tr>
            ))}
          </tbody>
        )}
      </Table>
      {page.data && page.data.items.length === 0 && (
        <Empty title="Nothing matches" />
      )}
      {total > PAGE && (
        <div className="flex items-center justify-between border-t border-line px-4 py-3 text-sm text-ink-2">
          <span className="tabular">
            {offset + 1}–{Math.min(offset + PAGE, total)} of {total}
          </span>
          <div className="flex gap-2">
            <button
              className="btn btn-sm"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - PAGE))}
              aria-label="Newer"
            >
              <IconLeft size={14} />
            </button>
            <button
              className="btn btn-sm"
              disabled={offset + PAGE >= total}
              onClick={() => setOffset(offset + PAGE)}
              aria-label="Older"
            >
              <IconRight size={14} />
            </button>
          </div>
        </div>
      )}
    </Panel>
  );
}

function Chain() {
  const chain = useResource<AuditChain>("/api/v1/audit/verify");
  const key = useResource<{ algorithm: string; public_key: string | null }>(
    "/api/v1/ledger/public-key",
  );
  const result = chain.data;
  const holds = result?.valid === true && result.checkpoints_valid;
  return (
    <Panel
      title="Verify the audit chain"
      action={
        <button
          className="btn btn-sm"
          onClick={chain.reload}
          disabled={chain.refreshing}
        >
          {chain.refreshing && <Spinner />}
          Check again
        </button>
      }
    >
      {chain.error !== null ? (
        <ErrorState error={chain.error} onRetry={chain.reload} />
      ) : !result ? (
        <Spinner label="Walking the chain" />
      ) : (
        <div className="flex flex-col gap-3">
          <div className="flex items-start gap-3">
            <span
              aria-hidden="true"
              className={`grid size-9 shrink-0 place-items-center rounded-xl border ${
                holds
                  ? "border-ok-line bg-ok-bg text-ok"
                  : "border-bad-line bg-bad-bg text-bad"
              }`}
            >
              {holds ? <IconCheck size={17} /> : <IconBan size={17} />}
            </span>
            <div className="text-sm">
              <p className={`font-semibold ${holds ? "text-ok" : "text-bad"}`}>
                {holds
                  ? "The audit chain holds"
                  : "The audit chain does not hold"}
              </p>
              <p className="text-ink-2">
                {result.valid
                  ? `${count(result.checked)} events checked, ${result.checkpoints.length} signed checkpoints${
                      result.unchained
                        ? `, ${result.unchained} waiting to be chained`
                        : ""
                    }. ${
                      result.last_signed_seq
                        ? `Signed through event ${count(result.last_signed_seq)}.`
                        : "No checkpoint yet; one is signed every 50 events."
                    } Head ${shortHash(result.head)}.`
                  : `${result.reason} (event #${result.seq})`}
              </p>
            </div>
          </div>
          {key.data?.public_key && (
            <div className="text-[13px]">
              <span className="label">
                Public key for checkpoint signatures ({key.data.algorithm})
              </span>
              <span className="flex flex-wrap items-center gap-2">
                <code className="font-mono text-[12px] break-all">
                  {key.data.public_key}
                </code>
                <Copy text={key.data.public_key} />
              </span>
              <span className="text-xs text-ink-3">
                An auditor checks an export offline with{" "}
                <code className="font-mono">
                  python verify_export.py FILE --public-key KEY
                </code>
                , taking the key from here, not from the file.
              </span>
            </div>
          )}
        </div>
      )}
    </Panel>
  );
}

function Exports() {
  const toast = useToast();
  const list = useResource<ExportRow[]>("/api/v1/exports");
  const [kind, setKind] = useState<"calls" | "audit">("calls");
  const [format, setFormat] = useState<"csv" | "json">("csv");
  const [since, setSince] = useState(localDay(-30));
  const [until, setUntil] = useState(localDay());
  const create = useAction(async () => {
    const queued = await download("/api/v1/exports", {
      method: "POST",
      body: JSON.stringify({
        kind,
        format,
        since: new Date(`${since}T00:00:00`).toISOString(),
        until: new Date(`${until}T23:59:59.999`).toISOString(),
      }),
    });
    invalidate("/api/v1/exports");
    toast(
      "ok",
      queued
        ? "Large export: the worker is building it; download it below once"
        : "Downloaded",
    );
  });
  const fetchOnce = useAction(async (id: string) => {
    await download(`/api/v1/exports/${id}/download`);
    invalidate("/api/v1/exports");
  });
  const rows = (list.data ?? []).filter((row) => row.kind !== "evidence");

  return (
    <Panel
      title="Exports with proof"
      description="Metadata only. Each carries its chain segment's head, start hash and checkpoint signatures."
    >
      <div className="flex flex-col gap-4">
        <form
          className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-[1fr_1fr_1fr_1fr_auto] lg:items-end"
          onSubmit={(event) => {
            event.preventDefault();
            void create.call();
          }}
        >
          <Field label="What" htmlFor="x-kind">
            <select
              id="x-kind"
              className="input cursor-pointer"
              value={kind}
              onChange={(e) => setKind(e.target.value as "calls" | "audit")}
            >
              <option value="calls">Call records</option>
              <option value="audit">Audit events</option>
            </select>
          </Field>
          <Field label="Format" htmlFor="x-format">
            <select
              id="x-format"
              className="input cursor-pointer"
              value={format}
              onChange={(e) => setFormat(e.target.value as "csv" | "json")}
            >
              <option value="csv">CSV (zip with proof.json)</option>
              <option value="json">JSON</option>
            </select>
          </Field>
          <Field label="From" htmlFor="x-since">
            <input
              id="x-since"
              className="input"
              type="date"
              value={since}
              onChange={(e) => setSince(e.target.value)}
              required
            />
          </Field>
          <Field label="To" htmlFor="x-until">
            <input
              id="x-until"
              className="input"
              type="date"
              value={until}
              onChange={(e) => setUntil(e.target.value)}
              required
            />
          </Field>
          <button
            className="btn btn-primary lg:mb-0.5"
            disabled={create.pending}
          >
            {create.pending && <Spinner />}
            Export
          </button>
        </form>
        {create.error !== null && <ErrorState error={create.error} />}
        {rows.length > 0 && (
          <Table
            head={
              <>
                <th className="head-cell">Requested</th>
                <th className="head-cell">What</th>
                <th className="head-cell">Rows</th>
                <th className="head-cell">Status</th>
                <th className="head-cell">SHA-256</th>
              </>
            }
          >
            <tbody>
              {rows.map((row) => (
                <tr key={row.id} className="border-b border-line last:border-0">
                  <td
                    className="cell text-[13px] text-ink-2"
                    title={fullTime(row.created_at)}
                  >
                    {ago(row.created_at)}
                  </td>
                  <td className="cell text-[13px]">
                    {row.kind === "calls" ? "Call records" : "Audit events"} ·{" "}
                    {row.format}
                    <span className="block text-xs text-ink-3">
                      {row.since.slice(0, 10)} to {row.until.slice(0, 10)}
                    </span>
                  </td>
                  <td className="cell text-[13px] tabular">
                    {row.rows === null ? "—" : count(row.rows)}
                  </td>
                  <td className="cell text-[13px]">
                    {row.status === "ready" ? (
                      <button
                        className="btn btn-sm"
                        disabled={fetchOnce.pending}
                        onClick={() => void fetchOnce.call(row.id)}
                      >
                        Download once
                      </button>
                    ) : row.status === "queued" ? (
                      "Building"
                    ) : (
                      row.status
                    )}
                  </td>
                  <td className="cell font-mono text-[11px] text-ink-3">
                    {row.sha256 ? shortHash(row.sha256) : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
        {fetchOnce.error !== null && <ErrorState error={fetchOnce.error} />}
      </div>
    </Panel>
  );
}
