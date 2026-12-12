import type { AuditLogEntry } from "../types/api";
import { ROLE_LABELS } from "../types/roles";
import { DataTable, type DataColumn } from "./DataTable";
import { StatusBadge } from "./StatusBadge";

export interface AuditLogTableProps {
  entries: AuditLogEntry[];
}

export function AuditLogTable({ entries }: AuditLogTableProps) {
  const columns: DataColumn<AuditLogEntry>[] = [
    {
      key: "timestamp",
      header: "Timestamp (UTC)",
      className: "font-mono whitespace-nowrap",
      render: (entry) => entry.timestamp_utc,
    },
    {
      key: "actor",
      header: "Actor UID",
      className: "font-mono",
      render: (entry) => entry.actor_uid,
    },
    {
      key: "role",
      header: "Role",
      render: (entry) => ROLE_LABELS[entry.actor_role] ?? entry.actor_role,
    },
    {
      key: "action",
      header: "Action",
      render: (entry) => entry.action,
    },
    {
      key: "resource",
      header: "Resource",
      className: "font-mono",
      render: (entry) => entry.resource_id,
    },
    {
      key: "outcome",
      header: "Outcome",
      render: (entry) => {
        const lower = entry.outcome.toLowerCase();
        const tone =
          lower.includes("allow") || lower.includes("success") || lower.includes("approved")
            ? "success"
            : lower.includes("deny") || lower.includes("reject") || lower.includes("fail")
              ? "danger"
              : "info";
        return <StatusBadge label={entry.outcome} tone={tone} />;
      },
    },
  ];

  return (
    <DataTable
      columns={columns}
      rows={entries}
      rowKey={(entry) => entry.log_id}
      emptyTitle="No audit entries loaded"
      emptyDescription="Tamper-evident audit logs from /api/v1/admin/audit-logs will appear here once backend persistence is connected."
    />
  );
}
