import type { ReactNode } from "react";

export interface DataColumn<T> {
  key: string;
  header: string;
  render: (row: T) => ReactNode;
  className?: string;
}

export interface DataTableProps<T> {
  columns: DataColumn<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  emptyTitle?: string;
  emptyDescription?: string;
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  emptyTitle = "No records yet",
  emptyDescription = "Records will appear here once retrieved from the backend.",
}: DataTableProps<T>) {
  if (rows.length === 0) {
    return (
      <div className="rounded-2xl border border-[#22332A] bg-[#151515]/85 p-6 text-center">
        <p className="text-sm font-medium text-white">{emptyTitle}</p>
        <p className="mt-1 text-xs text-[#A0A0A0]">{emptyDescription}</p>
      </div>
    );
  }

  return (
    <div className="overflow-x-auto rounded-2xl border border-[#22332A] bg-[#151515]/90">
      <table className="min-w-full divide-y divide-[#22332A] text-left text-xs">
        <thead className="bg-[#050505]/90 text-[11px] uppercase tracking-wider text-[#A0A0A0]">
          <tr>
            {columns.map((col) => (
              <th key={col.key} className={`px-4 py-3 font-semibold ${col.className ?? ""}`}>
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y divide-[#1E2B24] text-white">
          {rows.map((row) => (
            <tr key={rowKey(row)} className="transition-colors hover:bg-[#123D2B]/25">
              {columns.map((col) => (
                <td key={col.key} className={`px-4 py-2.5 ${col.className ?? ""}`}>
                  {col.render(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
