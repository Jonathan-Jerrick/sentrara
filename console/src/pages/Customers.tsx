import { useState } from "react";
import { useNavigate } from "react-router-dom";

import { IconSearch } from "../components/Icons";
import { Page, PageHead } from "../components/Shell";
import {
  Empty,
  ErrorState,
  Panel,
  SkeletonRows,
  Table,
} from "../components/ui";
import type { CustomerPage } from "../lib/api";
import { ago, count, fullTime, money } from "../lib/format";
import { useResource } from "../state/store";

import { useApplicationRoutes, useShell } from "./shell-context";

type Sort = "recent" | "risk" | "blocks" | "spend" | "allowance";

const SORTS: Record<Sort, string> = {
  recent: "Recently seen",
  risk: "Most risk, 30 days",
  blocks: "Most blocks, 30 days",
  spend: "Most spend, 30 days",
  allowance: "Most allowance used",
};

export default function Customers() {
  const { openMenu } = useShell();
  const { api, to } = useApplicationRoutes();
  const navigate = useNavigate();
  const [typed, setTyped] = useState("");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<Sort>("recent");
  const params = new URLSearchParams({ limit: "50", sort });
  if (query) params.set("q", query);
  const page = useResource<CustomerPage>(api(`/customers?${params}`));
  const items = page.data?.items ?? [];

  return (
    <>
      <PageHead
        title="Customers"
        description="One customer at a time, by your own customer id. Metadata only, never text."
        onMenu={openMenu}
      />
      <Page>
        <div className="flex flex-col gap-4">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
          <form
            className="flex max-w-xl flex-1 gap-2"
            role="search"
            onSubmit={(event) => {
              event.preventDefault();
              setQuery(typed.trim());
            }}
          >
            <label htmlFor="customer-search" className="sr-only">
              Customer id
            </label>
            <input
              id="customer-search"
              className="input font-mono text-[13px]"
              value={typed}
              onChange={(event) => setTyped(event.target.value)}
              placeholder="Customer id, e.g. cust_10482"
              autoComplete="off"
              spellCheck={false}
            />
            <button type="submit" className="btn btn-primary shrink-0">
              <IconSearch />
              Find
            </button>
          </form>
            <div className="flex flex-col gap-1.5">
              <label htmlFor="customer-sort" className="label">
                Rank by
              </label>
              <select
                id="customer-sort"
                className="input cursor-pointer"
                value={sort}
                onChange={(event) => setSort(event.target.value as Sort)}
              >
                {Object.entries(SORTS).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <Panel
            bodyClass=""
            title={query ? `Ids starting “${query}”` : SORTS[sort]}
            description={
              page.data ? `${count(page.data.total)} found` : undefined
            }
          >
            {page.error !== null ? (
              <div className="p-4">
                <ErrorState error={page.error} onRetry={page.reload} />
              </div>
            ) : (
              <Table
                head={
                  <>
                    <th className="head-cell">Customer</th>
                    <th className="head-cell">Last seen</th>
                    <th className="head-cell">State</th>
                    <th
                      className="head-cell text-right"
                      title="Calls blocked in the last 30 days"
                    >
                      Blocks
                    </th>
                    <th
                      className="head-cell text-right"
                      title="Provider cost of this customer's calls in the last 30 days"
                    >
                      Spend
                    </th>
                    <th
                      className="head-cell text-right"
                      title="Sum of risk scores at or above 0.35 in the last 30 days"
                    >
                      Risk
                    </th>
                    <th className="head-cell text-right">Used this month</th>
                  </>
                }
              >
                {page.loading && !page.data ? (
                  <SkeletonRows rows={4} cols={7} />
                ) : (
                  <tbody>
                    {items.length === 0 ? (
                      <tr>
                        <td colSpan={7}>
                          <Empty
                            title={
                              query ? "No such customer" : "No customers yet"
                            }
                          >
                            {query
                              ? "Ids are matched from the start. Check the id your app sends as `user`."
                              : "A customer appears the first time your app sends their id."}
                          </Empty>
                        </td>
                      </tr>
                    ) : (
                      items.map((customer) => (
                        <tr
                          key={customer.id}
                          className="cursor-pointer border-b border-line transition-colors duration-150 last:border-0 hover:bg-panel-2"
                          tabIndex={0}
                          role="link"
                          onClick={() =>
                            void navigate(to(`customers/${customer.id}`))
                          }
                          onKeyDown={(event) => {
                            if (event.key === "Enter" || event.key === " ") {
                              event.preventDefault();
                              void navigate(to(`customers/${customer.id}`));
                            }
                          }}
                        >
                          <td className="cell font-mono text-xs">
                            {customer.external_id}
                          </td>
                          <td className="cell text-[13px] whitespace-nowrap text-ink-2">
                            <span title={fullTime(customer.last_seen_at)}>
                              {ago(customer.last_seen_at)}
                            </span>
                          </td>
                          <td className="cell text-[13px]">
                            {customer.suspended_until ? (
                              <span className="chip border-bad-line bg-bad-bg text-bad">
                                Suspended
                              </span>
                            ) : (
                              <span className="text-ink-2">Active</span>
                            )}
                          </td>
                          <td className="cell text-right text-[13px] tabular">
                            {count(customer.blocks_30d)}
                          </td>
                          <td className="cell text-right text-[13px] tabular">
                            {money(customer.spend_30d)}
                          </td>
                          <td className="cell text-right text-[13px] tabular">
                            {customer.risk_30d.toFixed(2)}
                          </td>
                          <td className="cell text-right font-mono text-[13px] tabular">
                            {count(customer.allowance.used)}
                            {customer.allowance.limit ? (
                              <span className="text-ink-3">
                                {" "}
                                /{" "}
                                {count(
                                  customer.allowance.limit +
                                    customer.allowance.top_up,
                                )}
                              </span>
                            ) : null}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                )}
              </Table>
            )}
          </Panel>
        </div>
      </Page>
    </>
  );
}
