<script lang="ts">
  import {
    CATEGORY_LABELS,
    type DiffStatus,
    type FindingDiff,
    type ScanDiffReport,
  } from "$lib/types";
  import SeverityBadge from "./SeverityBadge.svelte";
  import {
    AlertTriangle,
    ArrowLeft,
    ArrowRight,
    Check,
    Copy,
    Download,
    FileText,
    GitCompare,
    Layers,
    Network,
    X,
  } from "lucide-svelte";

  let {
    diff,
    onClose,
    onExportMarkdown,
  }: {
    diff: ScanDiffReport;
    onClose: () => void;
    onExportMarkdown?: (diffReport: ScanDiffReport) => Promise<string>;
  } = $props();

  let statusFilter = $state<"all" | DiffStatus>("all");
  let isExportPreviewOpen = $state(false);
  let exportMarkdown = $state("");
  let isExporting = $state(false);
  let copied = $state(false);

  const allFindings = $derived<FindingDiff[]>([
    ...diff.added_findings,
    ...diff.changed_findings,
    ...diff.resolved_findings,
    ...diff.unchanged_findings,
  ]);

  const filteredFindings = $derived<FindingDiff[]>(
    statusFilter === "all"
      ? allFindings
      : statusFilter === "added"
        ? diff.added_findings
        : statusFilter === "resolved"
          ? diff.resolved_findings
          : statusFilter === "changed"
            ? diff.changed_findings
            : diff.unchanged_findings
  );

  function formatDelta(val: number): string {
    if (val > 0) return `+${val}`;
    return `${val}`;
  }

  function scoreDeltaClass(delta: number): string {
    if (delta > 0) return "text-emerald-400";
    if (delta < 0) return "text-error";
    return "text-outline";
  }

  function severityDeltaClass(delta: number): string {
    if (delta > 0) return "text-error border-error/30 bg-error/10";
    if (delta < 0) return "text-emerald-400 border-emerald-500/30 bg-emerald-500/10";
    return "text-outline border-surface-container-high bg-surface-container";
  }

  function statusBadgeClass(status: DiffStatus): string {
    switch (status) {
      case "added":
        return "bg-error/10 text-error border border-error/30";
      case "resolved":
        return "bg-emerald-500/10 text-emerald-400 border border-emerald-500/30";
      case "changed":
        return "bg-amber-500/10 text-amber-400 border border-amber-500/30";
      case "unchanged":
        return "bg-surface-container text-outline border border-surface-container-high";
    }
  }

  async function handleExportMarkdown() {
    if (!onExportMarkdown) return;
    isExporting = true;
    try {
      exportMarkdown = await onExportMarkdown(diff);
      isExportPreviewOpen = true;
    } finally {
      isExporting = false;
    }
  }

  async function copyMarkdown() {
    try {
      await navigator.clipboard.writeText(exportMarkdown);
      copied = true;
      setTimeout(() => {
        copied = false;
      }, 2000);
    } catch (e) {
      console.error("Failed to copy markdown", e);
    }
  }

  function downloadMarkdown() {
    let host: string;
    try {
      const urlToParse = diff.target_target_url.startsWith("http")
        ? diff.target_target_url
        : `https://${diff.target_target_url}`;
      host = new URL(urlToParse).hostname.replace(/[^a-zA-Z0-9.-]/g, "_");
    } catch {
      host = diff.target_target_url.replace(/[^a-zA-Z0-9.-]/g, "_");
    }
    const filename = `vulnradar-diff-${host}-${new Date().toISOString().slice(0, 10)}.md`;
    const blob = new Blob([exportMarkdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }
</script>

<div class="space-y-4 font-mono animate-fade-in">
  <!-- Diff Header -->
  <div
    class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-surface-container-high"
  >
    <div class="flex items-center gap-2.5 min-w-0">
      <button
        type="button"
        onclick={onClose}
        class="px-2.5 py-1.5 bg-surface-container-low hover:bg-surface-container border border-surface-container-high rounded text-xs font-bold uppercase text-on-surface flex items-center gap-1.5 cursor-pointer shrink-0"
      >
        <ArrowLeft class="w-3.5 h-3.5" />
        <span>History</span>
      </button>
      <GitCompare class="w-4 h-4 text-primary shrink-0" />
      <div class="min-w-0">
        <h3 class="text-sm font-bold text-on-surface uppercase tracking-tight truncate">
          Scan Comparison Diff
        </h3>
        <p class="text-[11px] text-outline truncate">
          {new Date(diff.baseline_scanned_at).toLocaleString()} → {new Date(
            diff.target_scanned_at
          ).toLocaleString()}
        </p>
      </div>
    </div>

    {#if onExportMarkdown}
      <button
        type="button"
        disabled={isExporting}
        onclick={handleExportMarkdown}
        class="px-3 py-1.5 bg-on-surface text-surface-container-lowest hover:opacity-90 disabled:opacity-50 rounded text-xs font-bold uppercase flex items-center gap-1.5 cursor-pointer shrink-0 self-end sm:self-auto"
      >
        <FileText class="w-3.5 h-3.5" />
        <span>{isExporting ? "Exporting..." : "Export Markdown"}</span>
      </button>
    {/if}
  </div>

  <!-- Different Target Warning -->
  {#if diff.different_targets}
    <div
      class="p-3 bg-amber-500/10 border border-amber-500/30 rounded flex items-start gap-2.5 text-xs text-amber-300"
    >
      <AlertTriangle class="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
      <div>
        <div class="font-bold uppercase tracking-wider text-[11px]">
          Comparing Different Target URLs
        </div>
        <div class="text-[11px] mt-0.5 text-on-surface-variant">
          Baseline: <span class="text-on-surface font-bold">{diff.baseline_target_url}</span>
          <span class="mx-1.5">→</span>
          Target: <span class="text-on-surface font-bold">{diff.target_target_url}</span>
        </div>
      </div>
    </div>
  {/if}

  <!-- Summary KPI Row -->
  <div class="grid grid-cols-2 md:grid-cols-5 gap-2.5">
    <div class="p-3 bg-surface-container-low border border-surface-container-high rounded">
      <div class="text-[10px] text-outline uppercase">Security Score</div>
      <div class="mt-1 flex items-baseline gap-1.5 text-sm font-bold text-on-surface">
        <span>{diff.baseline_score}</span>
        <ArrowRight class="w-3 h-3 text-outline" />
        <span>{diff.target_score}</span>
        <span class="text-xs {scoreDeltaClass(diff.score_delta)}">
          ({formatDelta(diff.score_delta)})
        </span>
      </div>
    </div>

    <div class="p-3 bg-surface-container-low border border-error/30 rounded">
      <div class="text-[10px] text-outline uppercase">Added</div>
      <div class="mt-1 text-lg font-bold text-error">+{diff.added_findings.length}</div>
    </div>

    <div class="p-3 bg-surface-container-low border border-emerald-500/30 rounded">
      <div class="text-[10px] text-outline uppercase">Resolved</div>
      <div class="mt-1 text-lg font-bold text-emerald-400">-{diff.resolved_findings.length}</div>
    </div>

    <div class="p-3 bg-surface-container-low border border-amber-500/30 rounded">
      <div class="text-[10px] text-outline uppercase">Changed</div>
      <div class="mt-1 text-lg font-bold text-amber-400">{diff.changed_findings.length}</div>
    </div>

    <div class="p-3 bg-surface-container-low border border-surface-container-high rounded">
      <div class="text-[10px] text-outline uppercase">Unchanged</div>
      <div class="mt-1 text-lg font-bold text-on-surface-variant">
        {diff.unchanged_findings.length}
      </div>
    </div>
  </div>

  <!-- Severity Delta Strip -->
  <div
    class="p-3 bg-surface-container-low border border-surface-container-high rounded flex flex-wrap items-center gap-2 text-[11px]"
  >
    <span class="text-outline uppercase font-bold mr-1">Severity Deltas:</span>
    <span
      class="px-2 py-0.5 rounded border font-bold {severityDeltaClass(
        diff.severity_delta.critical
      )}"
    >
      CRIT {formatDelta(diff.severity_delta.critical)}
    </span>
    <span
      class="px-2 py-0.5 rounded border font-bold {severityDeltaClass(diff.severity_delta.high)}"
    >
      HIGH {formatDelta(diff.severity_delta.high)}
    </span>
    <span
      class="px-2 py-0.5 rounded border font-bold {severityDeltaClass(diff.severity_delta.medium)}"
    >
      MED {formatDelta(diff.severity_delta.medium)}
    </span>
    <span
      class="px-2 py-0.5 rounded border font-bold {severityDeltaClass(diff.severity_delta.low)}"
    >
      LOW {formatDelta(diff.severity_delta.low)}
    </span>
    <span
      class="px-2 py-0.5 rounded border font-bold {severityDeltaClass(diff.severity_delta.info)}"
    >
      INFO {formatDelta(diff.severity_delta.info)}
    </span>
    <span class="ml-auto text-outline">
      NET: <strong class="text-on-surface">{formatDelta(diff.severity_delta.total)}</strong>
    </span>
  </div>

  <!-- Technology & Open Port Deltas (if any) -->
  {#if diff.technologies_added.length > 0 || diff.technologies_removed.length > 0 || (diff.port_diff && (diff.port_diff.added_ports.length > 0 || diff.port_diff.removed_ports.length > 0))}
    <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
      {#if diff.technologies_added.length > 0 || diff.technologies_removed.length > 0}
        <div
          class="p-3 bg-surface-container-low border border-surface-container-high rounded space-y-2"
        >
          <div class="flex items-center gap-1.5 text-[11px] font-bold uppercase text-on-surface">
            <Layers class="w-3.5 h-3.5 text-primary" />
            <span>Technology Stack Changes</span>
          </div>
          <div class="flex flex-wrap gap-1.5 text-[11px]">
            {#each diff.technologies_added as tech (tech)}
              <span
                class="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30"
              >
                + {tech}
              </span>
            {/each}
            {#each diff.technologies_removed as tech (tech)}
              <span class="px-2 py-0.5 rounded bg-error/10 text-error border border-error/30">
                - {tech}
              </span>
            {/each}
          </div>
        </div>
      {/if}

      {#if diff.port_diff && (diff.port_diff.added_ports.length > 0 || diff.port_diff.removed_ports.length > 0)}
        <div
          class="p-3 bg-surface-container-low border border-surface-container-high rounded space-y-2"
        >
          <div class="flex items-center gap-1.5 text-[11px] font-bold uppercase text-on-surface">
            <Network class="w-3.5 h-3.5 text-primary" />
            <span>Open Port Changes</span>
          </div>
          <div class="flex flex-wrap gap-1.5 text-[11px]">
            {#each diff.port_diff.added_ports as port (`add-${port.port}-${port.protocol}`)}
              <span class="px-2 py-0.5 rounded bg-error/10 text-error border border-error/30">
                + {port.port}/{port.protocol.toUpperCase()} ({port.service})
              </span>
            {/each}
            {#each diff.port_diff.removed_ports as port (`rem-${port.port}-${port.protocol}`)}
              <span
                class="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 border border-emerald-500/30"
              >
                - {port.port}/{port.protocol.toUpperCase()} ({port.service})
              </span>
            {/each}
          </div>
        </div>
      {/if}
    </div>
  {/if}

  <!-- Filter Tabs (OWASP ZAP-inspired session comparison filters) -->
  <div class="flex flex-wrap items-center gap-1.5">
    {#each [{ id: "all", label: "All", count: allFindings.length }, { id: "added", label: "Added", count: diff.added_findings.length }, { id: "resolved", label: "Resolved", count: diff.resolved_findings.length }, { id: "changed", label: "Changed", count: diff.changed_findings.length }, { id: "unchanged", label: "Unchanged", count: diff.unchanged_findings.length }] as tab (tab.id)}
      <button
        type="button"
        onclick={() => (statusFilter = tab.id as "all" | DiffStatus)}
        class="px-3 py-1.5 rounded text-xs font-bold uppercase transition-colors cursor-pointer border {statusFilter ===
        tab.id
          ? 'bg-on-surface text-surface-container-lowest border-on-surface'
          : 'bg-surface-container-low text-outline border-surface-container-high hover:text-on-surface'}"
      >
        {tab.label} ({tab.count})
      </button>
    {/each}
  </div>

  <!-- Filtered Findings List -->
  {#if filteredFindings.length === 0}
    <div
      class="py-12 text-center bg-surface-container-low border border-surface-container-high rounded text-outline text-xs uppercase"
    >
      No findings match the "{statusFilter}" filter.
    </div>
  {:else}
    <div class="space-y-2">
      {#each filteredFindings as item, idx (`${item.status}-${item.finding.id}-${idx}`)}
        <div
          class="p-3.5 bg-surface-container-low border border-surface-container-high rounded space-y-2"
        >
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex flex-wrap items-center gap-2 min-w-0">
              <span
                class="px-2 py-0.5 rounded text-[10px] font-bold uppercase {statusBadgeClass(
                  item.status
                )}"
              >
                {item.status}
              </span>
              <SeverityBadge severity={item.finding.severity} />
              <span class="font-bold text-xs text-on-surface">{item.finding.title}</span>
            </div>
            <span class="text-[10px] text-outline uppercase shrink-0">
              {CATEGORY_LABELS[item.finding.category] ?? item.finding.category} • {item.finding
                .owasp_category}
            </span>
          </div>

          <p class="text-xs text-on-surface-variant leading-relaxed">
            {item.finding.description}
          </p>

          {#if item.status === "changed"}
            <div
              class="p-2.5 bg-surface-container-lowest border border-amber-500/20 rounded space-y-1.5 text-[11px]"
            >
              {#if item.previous_severity && item.previous_severity !== item.finding.severity}
                <div class="flex items-center gap-2">
                  <span class="text-outline uppercase font-bold">Severity:</span>
                  <span class="uppercase text-amber-400">{item.previous_severity}</span>
                  <ArrowRight class="w-3 h-3 text-outline" />
                  <span class="uppercase text-on-surface font-bold">{item.finding.severity}</span>
                </div>
              {/if}
              {#if item.previous_evidence !== undefined && item.previous_evidence !== item.finding.evidence}
                <div class="space-y-1">
                  <div class="text-outline uppercase font-bold">Evidence Diff:</div>
                  <div class="text-error/90 break-all">- {item.previous_evidence || "None"}</div>
                  <div class="text-emerald-400 break-all">+ {item.finding.evidence || "None"}</div>
                </div>
              {/if}
            </div>
          {:else if item.finding.evidence}
            <div
              class="p-2 bg-surface-container-lowest border border-surface-container-high rounded text-[11px] text-on-surface-variant break-all"
            >
              <span class="text-outline uppercase font-bold mr-1.5">Evidence:</span>
              {item.finding.evidence}
            </div>
          {/if}
        </div>
      {/each}
    </div>
  {/if}
</div>

<!-- Markdown Export Preview Modal -->
{#if isExportPreviewOpen}
  <div
    class="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 animate-fade-in"
    onclick={(e) => {
      if (e.target === e.currentTarget) isExportPreviewOpen = false;
    }}
    onkeydown={(e) => {
      if (e.key === "Escape") isExportPreviewOpen = false;
    }}
    role="dialog"
    aria-modal="true"
    tabindex="-1"
  >
    <div
      class="bg-surface-container-low border border-surface-container-high rounded w-full max-w-3xl max-h-[85vh] flex flex-col shadow-2xl overflow-hidden font-mono"
    >
      <div
        class="p-4 border-b border-surface-container-high flex items-center justify-between gap-3"
      >
        <div class="flex items-center gap-2">
          <FileText class="w-4 h-4 text-primary" />
          <h3 class="text-xs font-bold uppercase text-on-surface">Export Scan Diff (Markdown)</h3>
        </div>
        <button
          type="button"
          onclick={() => (isExportPreviewOpen = false)}
          class="p-1 text-outline hover:text-on-surface cursor-pointer"
          aria-label="Close markdown export"
        >
          <X class="w-4 h-4" />
        </button>
      </div>

      <div class="flex-1 overflow-hidden p-4 flex flex-col bg-surface-container-lowest">
        <pre
          class="flex-1 p-3.5 bg-surface-container-low border border-surface-container-high rounded text-xs text-on-surface overflow-auto whitespace-pre-wrap">{exportMarkdown}</pre>
      </div>

      <div class="p-3.5 border-t border-surface-container-high flex items-center justify-end gap-2">
        <button
          type="button"
          onclick={copyMarkdown}
          class="px-3 py-1.5 bg-surface-container hover:bg-surface-container-high text-on-surface border border-surface-container-high rounded text-xs font-bold uppercase flex items-center gap-1.5 cursor-pointer"
        >
          {#if copied}
            <Check class="w-3.5 h-3.5 text-emerald-400" />
            <span class="text-emerald-400">Copied</span>
          {:else}
            <Copy class="w-3.5 h-3.5" />
            <span>Copy</span>
          {/if}
        </button>
        <button
          type="button"
          onclick={downloadMarkdown}
          class="px-3.5 py-1.5 bg-on-surface text-surface-container-lowest hover:opacity-90 rounded text-xs font-bold uppercase flex items-center gap-1.5 cursor-pointer"
        >
          <Download class="w-3.5 h-3.5" />
          <span>Download .MD</span>
        </button>
      </div>
    </div>
  </div>
{/if}
