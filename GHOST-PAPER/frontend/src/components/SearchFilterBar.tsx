import { Search } from "lucide-react";

export interface FilterOption {
  label: string;
  value: string;
}

export interface SearchFilterBarProps {
  searchQuery: string;
  onSearchChange: (value: string) => void;
  searchPlaceholder?: string;
  filterLabel?: string;
  filterValue?: string;
  filterOptions?: FilterOption[];
  onFilterChange?: (value: string) => void;
}

export function SearchFilterBar({
  searchQuery,
  onSearchChange,
  searchPlaceholder = "Search records...",
  filterLabel = "Filter",
  filterValue = "",
  filterOptions = [],
  onFilterChange,
}: SearchFilterBarProps) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
      <div className="relative flex-1">
        <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#00F56A]/70" />
        <input
          type="search"
          value={searchQuery}
          onChange={(e) => onSearchChange(e.target.value)}
          placeholder={searchPlaceholder}
          className="w-full rounded-xl border border-[#22332A] bg-[#050505] py-2 pl-9 pr-3 text-xs text-white placeholder:text-[#A0A0A0]/60 focus:border-[#00F56A] focus:outline-none"
        />
      </div>
      {filterOptions.length > 0 && onFilterChange && (
        <div className="flex items-center gap-2">
          <label htmlFor="table-filter" className="text-xs font-medium text-[#A0A0A0]">
            {filterLabel}
          </label>
          <select
            id="table-filter"
            value={filterValue}
            onChange={(e) => onFilterChange(e.target.value)}
            className="rounded-xl border border-[#22332A] bg-[#050505] px-3 py-2 text-xs text-white focus:border-[#00F56A] focus:outline-none"
          >
            {filterOptions.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      )}
    </div>
  );
}
