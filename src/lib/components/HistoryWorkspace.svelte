<script lang="ts">
  import type { ScanDiffReport, ScanSummary } from "$lib/types";
  import ConfirmDialog from "./ConfirmDialog.svelte";
  import ScanDiffView from "./ScanDiffView.svelte";
  import {
    AlertCircle,
    ArrowLeftRight,
    GitCompare,
    HardDrive,
    Loader2,
    Trash2,
    X,
  } from "lucide-svelte";

  let {
    history = [],
    pendingDiffPair = null,
    onConsumePendingDiff,
    onSelectScan,
    onDeleteScan,
    onClearHistory,
    onCompareScans,
    onExportDiffMarkdown,
  }: {
    history: ScanSummary[];
    pendingDiffPair?: { baselineId: string; targetId: string; nonce: number } | null;
    onConsumePendingDiff?: () => void;
    onSelectScan?: (id: string) => void;
    onDeleteScan?: (id: string) => void;
    onClearHistory?: () => void;
    onCompareScans?: (baselineId: string, targetId: string) => Promise<ScanDiffReport>;
    onExportDiffMarkdown?: (diffReport: ScanDiffReport) => Promise<string>;
  } = $props();

  let pendingDeleteScan = $state<ScanSummary | null>(null);
  let baselineId = $state<string | null>(null);
  let targetId = $state<string | null>(null);
  let activeDiff = $state<ScanDiffReport | null>(null);
  let isComparing = $state(false);
  let compareError = $state<string | null>(null);

  const baselineScan = $derived(history.find((h) => h.id === baselineId) ?? null);
  const targetScan = $derived(history.find((h) => h.id === targetId) ?? null);
  const canCompare = $derived(
    Boolean(baselineId && targetId && baselineId !== targetId && onCompareScans && !isComparing)
  );

  // Clear stale selections or active diff whenever history changes (e.g. after deletion)
  $effect(() => {
    const ids = new Set(history.map((h) => h.id));
    if (baselineId && !ids.has(baselineId)) {
      baselineId = null;
    }
    if (targetId && !ids.has(targetId)) {
      targetId = null;
    }
    if (
      activeDiff &&
      (!ids.has(activeDiff.baseline_scan_id) || !ids.has(activeDiff.target_scan_id))
    ) {
      activeDiff = null;
    }
  });

  // Trigger comparison automatically when navigated from Watchdog "View Diff"
  $effect(() => {
    if (pendingDiffPair) {
      const { baselineId: bId, targetId: tId } = pendingDiffPair;
      onConsumePendingDiff?.();
      baselineId = bId;
      targetId = tId;
      void runComparison(bId, tId);
    }
  });

  function findPreviousScanForTarget(index: number): ScanSummary | null {
    const current = history[index];
    if (!current) return null;
    for (let j = index + 1; j < history.length; j++) {
      if (history[j].target_url === current.target_url) {
        return history[j];
      }
    }
    return null;
  }

  function selectBaseline(id: string) {
    compareError = null;
    if (baselineId === id) {
      baselineId = null;
      return;
    }
    baselineId = id;
    if (targetId === id) {
      targetId = null;
    }
  }

  function selectTarget(id: string) {
    compareError = null;
    if (targetId === id) {
      targetId = null;
      return;
    }
    targetId = id;
    if (baselineId === id) {
      baselineId = null;
    }
  }

  function swapSelection() {
    const prevBase = baselineId;
    baselineId = targetId;
    targetId = prevBase;
  }

  function clearSelection() {
    baselineId = null;
    targetId = null;
    compareError = null;
  }

  async function runComparison(bId: string, tId: string) {
    if (!onCompareScans) return;
    if (bId === tId) {
      compareError = "Cannot compare a scan against itself. Select two different snapshots.";
      return;
    }
    isComparing = true;
    compareError = null;
    try {
      activeDiff = await onCompareScans(bId, tId);
    } catch (e: unknown) {
      const msg =
        typeof e === "string"
          ? e
          : e instanceof Error
            ? e.message
            : "Failed to compare the selected scan snapshots.";
      compareError = msg;
      activeDiff = null;
    } finally {
      isComparing = false;
    }
  }

  function handleDelete(id: string) {
    if (baselineId === id) baselineId = null;
    if (targetId === id) targetId = null;
    if (activeDiff && (activeDiff.baseline_scan_id === id || activeDiff.target_scan_id === id)) {
      activeDiff = null;
    }
    compareError = null;
    onDeleteScan?.(id);
  }

  function confirmDeleteScan() {
    if (!pendingDeleteScan || !onDeleteScan) return;
    const id = pendingDeleteScan.id;
    pendingDeleteScan = null;
    handleDelete(id);
  }

  function handleClearAll() {
    baselineId = null;
    targetId = null;
    activeDiff = null;
    compareError = null;
    onClearHistory?.();
  }

  function getScoreBadge(score?: number) {
    if (score === undefined || score === null)
      return "bg-surface-container text-outline border border-surface-container-high";
    if (score >= 85) return "bg-emerald-500/10 text-emerald-400 border border-emerald-500/30";
    if (score >= 70) return "bg-blue-500/10 text-blue-400 border border-blue-500/30";
    if (score >= 50) return "bg-amber-500/10 text-amber-400 border border-amber-500/30";
    return "bg-error/10 text-error border border-error/30";
  }
</script>

<div class="space-y-4 max-w-6xl w-full mx-auto animate-fade-in pb-10 flex-1 font-mono">
  {#if activeDiff}
    <ScanDiffView
      diff={activeDiff}
      onClose={() => (activeDiff = null)}
      onExportMarkdown={onExportDiffMarkdown}
    />
  {:else}
    <!-- Header Bar -->
    <div class="flex items-center justify-between pb-3 border-b border-surface-container-high">
      <div class="flex items-center gap-2.5">
        <HardDrive class="w-4 h-4 text-primary" />
        <div>
          <h2 class="text-sm font-bold text-on-surface uppercase tracking-tight">
            Local SQLite Audit Logs ({history.length})
          </h2>
          <p class="text-[11px] text-outline mt-0.5">
            Persisted assessment snapshots with historical vulnerability scores and diff comparison
          </p>
        </div>
      </div>

      {#if history.length > 0 && onClearHistory}
        <button
          type="button"
          onclick={handleClearAll}
          class="px-3 py-1.5 bg-surface-container-low hover:bg-surface-container text-error border border-error/30 rounded text-xs uppercase font-bold transition-colors cursor-pointer flex items-center gap-1.5"
        >
          <Trash2 class="w-3.5 h-3.5" />
          <span>Clear History</span>
        </button>
      {/if}
    </div>

    <!-- Comparison Selection Toolbar -->
    {#if history.length >= 2 && onCompareScans}
      <div
        class="p-3 bg-surface-container-low border border-surface-container-high rounded flex flex-col lg:flex-row lg:items-center justify-between gap-3"
      >
        <div class="flex flex-wrap items-center gap-2 text-xs min-w-0">
          <div class="flex items-center gap-1.5 text-primary font-bold uppercase text-[11px]">
            <GitCompare class="w-3.5 h-3.5" />
            <span>Compare Snapshots</span>
          </div>

          <span class="text-outline">|</span>

          <div
            class="px-2 py-1 rounded bg-surface-container-lowest border border-surface-container-high text-[11px] truncate max-w-xs"
          >
            <span class="text-outline uppercase mr-1">Baseline:</span>
            {#if baselineScan}
              <span class="text-on-surface font-bold">
                {baselineScan.target_url} ({new Date(baselineScan.scanned_at).toLocaleTimeString()})
              </span>
            {:else}
              <span class="text-outline">Select a scan</span>
            {/if}
          </div>

          <button
            type="button"
            disabled={!baselineId && !targetId}
            onclick={swapSelection}
            class="p-1 text-outline hover:text-on-surface disabled:opacity-40 rounded cursor-pointer"
            title="Swap baseline and target"
          >
            <ArrowLeftRight class="w-3.5 h-3.5" />
          </button>

          <div
            class="px-2 py-1 rounded bg-surface-container-lowest border border-surface-container-high text-[11px] truncate max-w-xs"
          >
            <span class="text-outline uppercase mr-1">Target:</span>
            {#if targetScan}
              <span class="text-on-surface font-bold">
                {targetScan.target_url} ({new Date(targetScan.scanned_at).toLocaleTimeString()})
              </span>
            {:else}
              <span class="text-outline">Select a scan</span>
            {/if}
          </div>
        </div>

        <div class="flex items-center gap-2 shrink-0 self-end lg:self-auto">
          {#if baselineId || targetId}
            <button
              type="button"
              onclick={clearSelection}
              class="px-2.5 py-1.5 bg-surface-container hover:bg-surface-container-high text-outline hover:text-on-surface rounded text-xs uppercase font-bold cursor-pointer"
            >
              Clear
            </button>
          {/if}
          <button
            type="button"
            disabled={!canCompare}
            onclick={() => baselineId && targetId && runComparison(baselineId, targetId)}
            class="px-3 py-1.5 bg-primary text-on-primary disabled:opacity-40 rounded text-xs uppercase font-bold flex items-center gap-1.5 cursor-pointer disabled:cursor-not-allowed transition-opacity"
          >
            {#if isComparing}
              <Loader2 class="w-3.5 h-3.5 animate-spin" />
              <span>Comparing...</span>
            {:else}
              <GitCompare class="w-3.5 h-3.5" />
              <span>Compare</span>
            {/if}
          </button>
        </div>
      </div>
    {/if}

    <!-- Error Banner -->
    {#if compareError}
      <div
        class="p-3 bg-error/10 border border-error/30 rounded flex items-center justify-between gap-3 text-xs text-error"
      >
        <div class="flex items-center gap-2 min-w-0">
          <AlertCircle class="w-4 h-4 shrink-0" />
          <span class="truncate">{compareError}</span>
        </div>
        <button
          type="button"
          onclick={() => (compareError = null)}
          class="p-1 hover:opacity-80 cursor-pointer shrink-0"
          aria-label="Dismiss error"
        >
          <X class="w-3.5 h-3.5" />
        </button>
      </div>
    {/if}

    <!-- Historical Log Items -->
    {#if history.length === 0}
      <div
        class="py-16 text-center bg-surface-container-low border border-surface-container-high rounded text-outline text-xs uppercase space-y-2"
      >
        <HardDrive class="w-8 h-8 mx-auto text-outline opacity-50" />
        <div>No historical scan logs recorded yet.</div>
      </div>
    {:else}
      <div class="space-y-2">
        {#each history as item, index (item.id)}
          {@const prevScan = findPreviousScanForTarget(index)}
          {@const isBaseline = baselineId === item.id}
          {@const isTarget = targetId === item.id}
          <div
            class="p-3 bg-surface-container-low border rounded flex flex-col sm:flex-row sm:items-center justify-between gap-3 transition-colors {isBaseline ||
            isTarget
              ? 'border-primary/60'
              : 'border-surface-container-high hover:border-surface-container-highest'}"
          >
            <div class="space-y-1 min-w-0 flex-1">
              <div class="flex flex-wrap items-center gap-2">
                <span class="font-bold text-on-surface text-xs truncate">{item.target_url}</span>
                <span
                  class="px-2 py-0.5 text-[10px] rounded font-bold {getScoreBadge(
                    item.security_score
                  )}"
                >
                  SCORE: {item.security_score}/100
                </span>
                {#if isBaseline}
                  <span
                    class="px-1.5 py-0.5 text-[10px] rounded font-bold uppercase bg-blue-500/15 text-blue-400 border border-blue-500/30"
                  >
                    Baseline
                  </span>
                {:else if isTarget}
                  <span
                    class="px-1.5 py-0.5 text-[10px] rounded font-bold uppercase bg-primary/15 text-primary border border-primary/30"
                  >
                    Target
                  </span>
                {/if}
              </div>
              <div class="text-[11px] text-outline uppercase">
                {new Date(item.scanned_at).toLocaleString()} • {item.total_findings} FINDINGS ({item.critical_count}
                CRITICAL){#if item.suppressed_count}
                  • {item.suppressed_count} SUPPRESSED{/if}
              </div>
            </div>

            <div class="flex flex-wrap items-center gap-1.5 shrink-0">
              {#if onCompareScans && history.length >= 2}
                <button
                  type="button"
                  onclick={() => selectBaseline(item.id)}
                  class="px-2 py-1 rounded text-[10px] font-bold uppercase border transition-colors cursor-pointer {isBaseline
                    ? 'bg-blue-500/20 text-blue-300 border-blue-500/50'
                    : 'bg-surface-container text-outline border-surface-container-high hover:text-on-surface'}"
                  title="Set as baseline snapshot"
                >
                  Base
                </button>
                <button
                  type="button"
                  onclick={() => selectTarget(item.id)}
                  class="px-2 py-1 rounded text-[10px] font-bold uppercase border transition-colors cursor-pointer {isTarget
                    ? 'bg-primary/20 text-primary border-primary/50'
                    : 'bg-surface-container text-outline border-surface-container-high hover:text-on-surface'}"
                  title="Set as target snapshot"
                >
                  Target
                </button>
                {#if prevScan}
                  <button
                    type="button"
                    disabled={isComparing}
                    onclick={() => {
                      baselineId = prevScan.id;
                      targetId = item.id;
                      void runComparison(prevScan.id, item.id);
                    }}
                    class="px-2 py-1 bg-surface-container hover:bg-surface-container-high text-on-surface border border-surface-container-high rounded text-[10px] font-bold uppercase transition-colors cursor-pointer flex items-center gap-1"
                    title="Compare against the previous scan for this target"
                  >
                    <GitCompare class="w-3 h-3 text-primary" />
                    <span>vs Prev</span>
                  </button>
                {/if}
              {/if}

              {#if onSelectScan}
                <button
                  type="button"
                  onclick={() => onSelectScan(item.id)}
                  class="px-3 py-1 bg-on-surface text-surface-container-lowest font-bold rounded text-xs uppercase transition-opacity cursor-pointer hover:opacity-90 shadow-xs"
                >
                  Load
                </button>
              {/if}
              {#if onDeleteScan}
                <button
                  type="button"
                  onclick={() => (pendingDeleteScan = item)}
                  class="p-1 text-outline hover:text-error rounded cursor-pointer"
                  title="Delete scan"
                  aria-label={`Delete scan for ${item.target_url}`}
                >
                  <X class="w-4 h-4" />
                </button>
              {/if}
            </div>
          </div>
        {/each}
      </div>
    {/if}
  {/if}
</div>

<ConfirmDialog
  isOpen={pendingDeleteScan !== null}
  title="Delete Scan Record"
  message={pendingDeleteScan
    ? `Permanently delete the scan record for "${pendingDeleteScan.target_url}" from ${new Date(pendingDeleteScan.scanned_at).toLocaleString()}? This action cannot be undone.`
    : ""}
  confirmLabel="Delete Scan"
  cancelLabel="Cancel"
  variant="danger"
  onConfirm={confirmDeleteScan}
  onCancel={() => (pendingDeleteScan = null)}
/>
