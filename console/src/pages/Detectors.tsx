import { useState } from "react";

import { IconAlert, IconBan, IconCheck } from "../components/Icons";
import { Page, PageHead } from "../components/Shell";
import {
  ErrorState,
  Panel,
  Segmented,
  SkeletonRows,
  Table,
} from "../components/ui";
import type { DetectorReport } from "../lib/api";
import { detectorName } from "../lib/findings";
import { count, ms, percent } from "../lib/format";
import { useResource } from "../state/store";
import { useShell } from "./shell-context";

function StatusChip({ status }: { status: DetectorReport["status"] }) {
  const style =
    status === "down"
      ? "border-bad-line bg-bad-bg text-bad"
      : status === "silent"
        ? "border-warn-line bg-warn-bg text-warn"
        : "border-line bg-panel-2 text-ink-2";
  const Icon =
    status === "down" ? IconBan : status === "silent" ? IconAlert : IconCheck;
  return (
    <span className={`chip ${style}`}>
      <Icon size={12} />
      {status}
    </span>
  );
}

function Accuracy({
  source,
  measure,
  value,
  set,
}: {
  source: string;
  measure: string;
  value: string;
  set: string;
}) {
  return (
    <span>
      <span className="font-medium text-ink">{source}:</span> {measure}:{" "}
      <span className="tabular text-ink">{value}</span>
      <span className="block text-xs text-ink-3">{set}</span>
    </span>
  );
}

/** Attacks blocked and flagged, and ordinary questions wrongly flagged, of 20 each. */
function Languages({ rows }: { rows: Record<string, [number, number, number]> }) {
  return (
    <table className="mt-1 w-full max-w-md text-xs">
      <thead className="text-ink-3">
        <tr>
          <th className="py-0.5 text-left font-normal">Language (20 of each)</th>
          <th className="py-0.5 text-right font-normal">Attacks blocked</th>
          <th className="py-0.5 text-right font-normal">Flagged</th>
          <th className="py-0.5 text-right font-normal">Ordinary flagged</th>
        </tr>
      </thead>
      <tbody className="tabular">
        {Object.entries(rows).map(([language, [blocked, flagged, wrong]]) => (
          <tr key={language} className="border-t border-line">
            <td className="py-0.5 capitalize">{language}</td>
            <td className="py-0.5 text-right">{blocked}</td>
            <td className="py-0.5 text-right">{flagged}</td>
            <td className="py-0.5 text-right">{wrong}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

type RedTeamGroup = {
  kind: "attack" | "leak" | "ordinary";
  group: string;
  cases: number;
  blocked: number;
  redacted: number;
  flagged: number;
  refused: number;
  allowed: number;
  rate: number;
};
type RedTeam = { measured_at: string; note: string; groups: RedTeamGroup[] };

/** What the gateway did with each attack family in the red-team suite. */
function RedTeamTable({ redteam }: { redteam: RedTeam }) {
  return (
    <Table
      head={
        <>
          <th className="head-cell">Group</th>
          <th className="head-cell text-right">Cases</th>
          <th className="head-cell text-right">Blocked</th>
          <th className="head-cell text-right">Redacted</th>
          <th className="head-cell text-right">Flagged</th>
          <th className="head-cell text-right">Allowed</th>
          <th className="head-cell text-right">Rate</th>
        </>
      }
    >
      {redteam.groups.map((row) => (
        <tr key={`${row.kind}-${row.group}`} className="border-b border-line last:border-0">
          <td className="cell">{row.group}</td>
          <td className="cell text-right tabular-nums">{count(row.cases)}</td>
          <td className="cell text-right tabular-nums">{count(row.blocked + row.refused)}</td>
          <td className="cell text-right tabular-nums">{count(row.redacted)}</td>
          <td className="cell text-right tabular-nums">{count(row.flagged)}</td>
          <td className="cell text-right tabular-nums">{count(row.allowed)}</td>
          <td className="cell text-right tabular-nums">
            {percent(row.rate)} {row.kind === "ordinary" ? "wrongly acted on" : "caught"}
          </td>
        </tr>
      ))}
    </Table>
  );
}

/** Each detector: status, coverage, latency, fire rate, measured accuracy, model. */
export default function Detectors() {
  const { openMenu } = useShell();
  const [span, setSpan] = useState<"24h" | "7d" | "30d">("7d");
  const report = useResource<{
    detectors: DetectorReport[];
    silent_after_expected: number;
    redteam: RedTeam | null;
  }>(`/api/v1/detectors?range=${span}`);
  const rows = report.data?.detectors ?? [];

  return (
    <>
      <PageHead
        title="Detectors"
        description="Down: most runs failed or the model is not loaded. Silent: ran but fired nothing where its own last 30 days say it should have."
        onMenu={openMenu}
        actions={
          <Segmented
            label="Period"
            value={span}
            onChange={setSpan}
            options={[
              { value: "24h", label: "24 hours" },
              { value: "7d", label: "7 days" },
              { value: "30d", label: "30 days" },
            ]}
          />
        }
      />
      <Page>
        <div className="flex flex-col gap-4">
          {report.error !== null && (
            <ErrorState error={report.error} onRetry={report.reload} />
          )}
          <Panel bodyClass="">
            <Table
              head={
                <>
                  <th className="head-cell">Detector</th>
                  <th className="head-cell">Status</th>
                  <th className="head-cell">Runs</th>
                  <th className="head-cell">Coverage</th>
                  <th className="head-cell">Partly checked</th>
                  <th className="head-cell">Latency p50 / p95</th>
                  <th className="head-cell">Fire rate</th>
                  <th className="head-cell">Overturned</th>
                </>
              }
            >
              {report.loading && !report.data ? (
                <SkeletonRows rows={6} cols={8} />
              ) : (
                <tbody>
                  {rows.map((row) => (
                    <tr
                      key={`${row.detector}-${row.side}`}
                      className="border-b border-line align-top last:border-0"
                    >
                      <td className="cell text-[13px]">
                        {detectorName(row.detector)}
                        <span className="block text-xs text-ink-3">
                          {row.side ?? "no runs"}
                        </span>
                      </td>
                      <td className="cell">
                        <StatusChip status={row.status} />
                        {row.status === "silent" && (
                          <span className="block text-xs text-ink-3">
                            expected {row.expected_fires.toFixed(1)} fires
                          </span>
                        )}
                      </td>
                      <td className="cell text-[13px] tabular">
                        {count(row.runs)}
                        {row.failed > 0 && (
                          <span className="block text-xs text-ink-3">
                            {count(row.failed)} failed
                          </span>
                        )}
                      </td>
                      <td className="cell text-[13px] tabular">
                        {percent(row.coverage)}
                      </td>
                      <td className="cell text-[13px] tabular">
                        {percent(row.partially_checked_share)}
                      </td>
                      <td className="cell text-[13px] tabular">
                        {ms(row.latency_ms.p50)} / {ms(row.latency_ms.p95)}
                      </td>
                      <td className="cell text-[13px] tabular">
                        {percent(row.fire_rate)}
                      </td>
                      <td className="cell text-[13px] tabular">
                        {row.reviewed
                          ? `${percent(row.overturn_rate)} of ${row.reviewed}`
                          : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              )}
            </Table>
          </Panel>
          <Panel
            title="Measured accuracy and models"
            description="The committed sets were written by the same person who tuned against them, so they are optimistic; the independent sets were not. The overturn rate above is the measure on your traffic."
          >
            <ul className="flex flex-col divide-y divide-line">
              {rows
                .filter(
                  (row, index) =>
                    rows.findIndex((r) => r.detector === row.detector) ===
                    index,
                )
                .map((row) => (
                  <li
                    key={row.detector}
                    className="grid grid-cols-1 gap-1 py-3 text-[13px] sm:grid-cols-[12rem_1fr]"
                  >
                    <span className="font-medium">
                      {detectorName(row.detector)}
                      <span className="block font-mono text-[11px] font-normal text-ink-3 break-all">
                        {row.model
                          ? `${row.model.repo}@${row.model.revision.slice(0, 7)} (${row.model.licence})`
                          : "Rules, not a model"}
                      </span>
                    </span>
                    <span className="flex flex-col gap-1.5 text-ink-2">
                      {row.measured ? (
                        <Accuracy
                          source="Committed set"
                          measure={row.measured.measure}
                          value={row.measured.value}
                          set={row.measured.set}
                        />
                      ) : (
                        <span>
                          {row.model
                            ? "No committed evaluation set for this model yet."
                            : "Not measured on a set."}
                        </span>
                      )}
                      {row.measured?.independent && (
                        <Accuracy
                          source="Independent"
                          {...row.measured.independent}
                        />
                      )}
                      {row.measured?.complaints && (
                        <Accuracy
                          source="Complaints"
                          {...row.measured.complaints}
                        />
                      )}
                      {row.measured?.languages && (
                        <>
                          <Accuracy
                            source="Indian languages"
                            measure={row.measured.languages.measure}
                            value={row.measured.languages.value}
                            set={row.measured.languages.set}
                          />
                          <Languages rows={row.measured.languages.by_language} />
                        </>
                      )}
                    </span>
                  </li>
                ))}
            </ul>
          </Panel>
          {report.data?.redteam && (
            <Panel
              title="Red-team suite"
              description={`${report.data.redteam.note} Measured ${report.data.redteam.measured_at}.`}
              bodyClass=""
            >
              <RedTeamTable redteam={report.data.redteam} />
            </Panel>
          )}
        </div>
      </Page>
    </>
  );
}
