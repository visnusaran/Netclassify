import { useState } from 'react';
import { Columns2, Rows2 } from 'lucide-react';
import type { FilterValidationResult, PacketDetail, PacketSummary } from '../../../shared/types';
import { DisplayFilterBar } from '../DisplayFilterBar';
import { PacketInspector } from '../PacketInspector';
import { PacketTable } from '../PacketTable';

interface PacketAnalysisViewProps {
  packets: PacketSummary[];
  totalPackets: number;
  filteredTotal: number;
  offset: number;
  limit: number;
  onPageChange: (offset: number) => void;
  sortBy: string;
  sortDir: 'asc' | 'desc';
  onSortChange: (col: string) => void;
  filterDraft: string;
  appliedFilter: string;
  filterValidation: FilterValidationResult | null;
  filterHistory: string[];
  onFilterDraftChange: (val: string) => void;
  onApplyFilter: (val: string) => void;
  onClearFilter: () => void;
  selectedId: number | null;
  selectedIds: Set<number>;
  onSelectPacket: (pkt: PacketSummary, multi: boolean, range: boolean) => void;
  packetDetail: PacketDetail | null;
  detailLoading: boolean;
  listLoading: boolean;
}

export function PacketAnalysisView({
  packets,
  totalPackets,
  filteredTotal,
  offset,
  limit,
  onPageChange,
  sortBy,
  sortDir,
  onSortChange,
  filterDraft,
  appliedFilter,
  filterValidation,
  filterHistory,
  onFilterDraftChange,
  onApplyFilter,
  onClearFilter,
  selectedId,
  selectedIds,
  onSelectPacket,
  packetDetail,
  detailLoading,
  listLoading,
}: PacketAnalysisViewProps) {
  const [layout, setLayout] = useState<'horizontal' | 'vertical'>('horizontal');

  return (
    <div className="flex flex-col h-full min-h-0">
      {/* Display Filter Toolbar */}
      <div className="flex items-stretch">
        <div className="flex-1 min-w-0">
          <DisplayFilterBar
            value={filterDraft}
            appliedValue={appliedFilter}
            onChange={onFilterDraftChange}
            onApply={onApplyFilter}
            onClear={onClearFilter}
            validation={filterValidation}
            history={filterHistory}
            matchCount={filteredTotal}
            totalCount={totalPackets}
          />
        </div>
        <div className="hidden xl:flex items-center px-1.5 bg-[#F4F5F6] dark:bg-[#202328] border-b border-l border-[#DADCE0] dark:border-[#383D43] gap-1 shrink-0">
          <button
            type="button"
            onClick={() => setLayout('horizontal')}
            title="Stacked pane layout (Packet List above Inspector)"
            className={`h-6 w-6 flex items-center justify-center rounded-xs cursor-pointer ${
              layout === 'horizontal'
                ? 'bg-[#DCEBFA] dark:bg-[#263A50] text-[#1D5CA4] dark:text-[#7AB3F0]'
                : 'text-[#70757A] dark:text-[#9AA0A6] hover:bg-[#EAECEF] dark:hover:bg-[#2A2E35]'
            }`}
          >
            <Rows2 className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={() => setLayout('vertical')}
            title="Side-by-side pane layout"
            className={`h-6 w-6 flex items-center justify-center rounded-xs cursor-pointer ${
              layout === 'vertical'
                ? 'bg-[#DCEBFA] dark:bg-[#263A50] text-[#1D5CA4] dark:text-[#7AB3F0]'
                : 'text-[#70757A] dark:text-[#9AA0A6] hover:bg-[#EAECEF] dark:hover:bg-[#2A2E35]'
            }`}
          >
            <Columns2 className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Split Pane: Packet List + Details/Hex Inspector */}
      <div
        className={`flex-1 min-h-0 grid ${
          layout === 'horizontal'
            ? 'grid-rows-[54%_46%] grid-cols-1'
            : 'grid-cols-1 xl:grid-cols-[56%_44%] grid-rows-1'
        }`}
      >
        <div
          className={`min-h-0 min-w-0 overflow-hidden ${
            layout === 'horizontal'
              ? 'border-b border-[#DADCE0] dark:border-[#383D43]'
              : 'xl:border-r border-[#DADCE0] dark:border-[#383D43]'
          }`}
        >
          <PacketTable
            packets={packets}
            selectedId={selectedId}
            selectedIds={selectedIds}
            onSelectPacket={onSelectPacket}
            sortBy={sortBy}
            sortDir={sortDir}
            onSortChange={onSortChange}
            offset={offset}
            limit={limit}
            totalFiltered={filteredTotal}
            onPageChange={onPageChange}
            loading={listLoading}
          />
        </div>

        <div className="min-h-0 min-w-0 overflow-hidden">
          <PacketInspector
            packet={packetDetail}
            loading={detailLoading}
            onQuickFilter={(expr) => {
              onFilterDraftChange(expr);
              onApplyFilter(expr);
            }}
          />
        </div>
      </div>
    </div>
  );
}
