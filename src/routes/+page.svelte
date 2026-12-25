<script lang="ts">
  import { onMount, tick } from "svelte";
  import {
    TRIAGE_STATUS_LABELS,
    type MonitorTarget,
    type ScanDiffReport,
    type ScanOptions,
    type ScanProgressEvent,
    type ScanReport,
    type ScanSummary,
    type TriageChangePayload,
    type TriageRule,
    type TriageUpdateResult,
    type WatchdogAlert,
  } from "$lib/types";
  import AppHeader from "$lib/components/AppHeader.svelte";
  import Sidebar from "$lib/components/Sidebar.svelte";
  import AuditWorkspace from "$lib/components/AuditWorkspace.svelte";
  import PortMatrixWorkspace from "$lib/components/PortMatrixWorkspace.svelte";
  import DnsPostureWorkspace from "$lib/components/DnsPostureWorkspace.svelte";
  import PathAnalysisWorkspace from "$lib/components/PathAnalysisWorkspace.svelte";
  import FleetWorkspace from "$lib/components/FleetWorkspace.svelte";
  import WatchdogWorkspace from "$lib/components/WatchdogWorkspace.svelte";
  import HistoryWorkspace from "$lib/components/HistoryWorkspace.svelte";
  import SettingsWorkspace from "$lib/components/SettingsWorkspace.svelte";
  import ExportModal from "$lib/components/ExportModal.svelte";
  import ExecutiveReportModal from "$lib/components/ExecutiveReportModal.svelte";
  import ShortcutsModal from "$lib/components/ShortcutsModal.svelte";
  import UpdateModal from "$lib/components/UpdateModal.svelte";
  import ConfirmDialog from "$lib/components/ConfirmDialog.svelte";
  import Toast from "$lib/components/Toast.svelte";
  import { FOOTER_SHORTCUTS } from "$lib/shortcuts";
  import { Bell, X } from "lucide-svelte";

  type ModuleStatus = "pending" | "running" | "completed" | "skipped" | "cancelled";

  let targetUrl = $state("https://example.com");
  let isScanning = $state(false);
  let isCancelling = $state(false);
  let scanError = $state<string | null>(null);
  let report = $state<ScanReport | null>(null);
  let history = $state<ScanSummary[]>([]);
  let monitors = $state<MonitorTarget[]>([]);
  let scanModules = $state<Record<string, ModuleStatus>>({
    headers: "pending",
    ports: "pending",
    dns: "pending",
    heuristics: "pending",
  });
  let scanProgressPercent = $state(0);
  let scanProgressMessage = $state("Initializing security audit...");
  let triageRules = $state<TriageRule[]>([]);

  // Scan Configuration - Default port scan enabled with Top 20
  let scanOptions = $state<ScanOptions>({
    timeout_seconds: 15,
    include_subdomains: true,
    enable_port_scan: true,
    port_scan_profile: "top20",
    port_timeout_ms: 600,
    allow_insecure_tls: false,
  });

  type WorkspaceId =
    "audit" | "ports" | "dns" | "paths" | "batch" | "watchdog" | "history" | "settings";

  // Active Workspace Navigation View
  let currentWorkspace = $state<WorkspaceId>("audit");

  // Modal & Guard States
  let settingsTab = $state<"params" | "data" | "updates">("params");
  let settingsDirty = $state(false);
  let pendingNavigation = $state<(() => void) | null>(null);
  let isClearHistoryConfirmOpen = $state(false);
  let isClearingHistory = $state(false);
  let isExportOpen = $state(false);
  let isExecutiveReportOpen = $state(false);
  let isShortcutsOpen = $state(false);
  let isUpdateOpen = $state(false);
  let hasUpdateAvailable = $state(false);
  let updateVersion = $state("");
  let updateModalRef: any = $state(null);
  let exportMarkdown = $state("");
  let exportSarif = $state("");
  let currentAppVersion = $state("1.5.2");

  function requestWorkspaceChange(nextWorkspace: WorkspaceId) {
    if (nextWorkspace === currentWorkspace) return;
    if (currentWorkspace === "settings" && settingsDirty) {
      pendingNavigation = () => {
        settingsDirty = false;
        currentWorkspace = nextWorkspace;
      };
      return;
    }
    currentWorkspace = nextWorkspace;
  }

  function confirmDiscardAndNavigate() {
    const action = pendingNavigation;
    pendingNavigation = null;
    action?.();
  }

  function handleCheckUpdates() {
    isUpdateOpen = true;
    if (updateModalRef) {
      updateModalRef.checkForUpdates(true);
    }
  }

  // Toast Notification System
  let toastMessage = $state("");
  let toastType = $state<"success" | "error" | "info">("info");
  let toastVisible = $state(false);
  let toastTimer: any = null;

  function showToast(msg: string, type: "success" | "error" | "info" = "info") {
    toastMessage = msg;
    toastType = type;
    toastVisible = true;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      toastVisible = false;
    }, 2800);
  }

  // Watchdog Alert Banner
  let watchdogAlert = $state<WatchdogAlert | null>(null);
  let pendingDiffPair = $state<{ baselineId: string; targetId: string; nonce: number } | null>(
    null
  );

  const watchdogCanViewDiff = $derived.by(() => {
    if (
      !watchdogAlert?.baseline_scan_id ||
      !watchdogAlert?.current_scan_id ||
      watchdogAlert.baseline_scan_id === watchdogAlert.current_scan_id
    ) {
      return false;
    }
    const ids = new Set(history.map((h) => h.id));
    return ids.has(watchdogAlert.baseline_scan_id) && ids.has(watchdogAlert.current_scan_id);
  });

  async function invokeTauri<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      return await invoke<T>(cmd, args);
    } catch (e: any) {
      console.warn("Tauri invoke fallback / error:", cmd, e);
      throw e;
    }
  }

  async function loadHistory() {
    try {
      history = await invokeTauri<ScanSummary[]>("get_history");
    } catch {}
  }

  async function loadMonitors() {
    try {
      monitors = await invokeTauri<MonitorTarget[]>("get_monitors");
    } catch {}
  }

  async function loadTriageRules() {
    try {
      triageRules = await invokeTauri<TriageRule[]>("get_triage_rules");
    } catch {}
  }

  function handleKeydown(e: KeyboardEvent) {
    if (pendingNavigation !== null || isClearHistoryConfirmOpen) {
      return;
    }

    if (e.key === "Escape") {
      if (document.querySelector("dialog[open]")) {
        return;
      }
      scanError = null;
      if (currentWorkspace === "settings" || currentWorkspace === "batch") {
        requestWorkspaceChange("audit");
      }
      return;
    }

    if (
      e.key === "/" &&
      document.activeElement?.tagName !== "INPUT" &&
      document.activeElement?.tagName !== "TEXTAREA"
    ) {
      e.preventDefault();
      const input = document.getElementById("finding-search") as HTMLInputElement | null;
      input?.focus();
      return;
    }

    if ((e.ctrlKey || e.metaKey) && e.key === ",") {
      e.preventDefault();
      requestWorkspaceChange("settings");
      return;
    }

    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      currentWorkspace = "audit";
      void tick().then(() => {
        const input = document.getElementById("target-url-input") as HTMLInputElement | null;
        if (input) {
          input.focus();
          input.select();
        }
      });
      return;
    }

    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "b") {
      e.preventDefault();
      requestWorkspaceChange("batch");
      return;
    }

    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "h") {
      e.preventDefault();
      requestWorkspaceChange("history");
      return;
    }

    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "m") {
      e.preventDefault();
      requestWorkspaceChange("watchdog");
      return;
    }

    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "e") {
      e.preventDefault();
      openExportModal();
      return;
    }

    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "p") {
      e.preventDefault();
      if (report) {
        isExecutiveReportOpen = true;
      }
      return;
    }

    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "o") {
      e.preventDefault();
      settingsTab = "params";
      requestWorkspaceChange("settings");
      return;
    }

    if (
      e.key === "?" &&
      document.activeElement?.tagName !== "INPUT" &&
      document.activeElement?.tagName !== "TEXTAREA"
    ) {
      e.preventDefault();
      isShortcutsOpen = true;
      return;
    }
  }

  onMount(() => {
    window.addEventListener("keydown", handleKeydown);
    loadHistory();
    loadMonitors();
    loadTriageRules();

    (async () => {
      try {
        const { getVersion } = await import("@tauri-apps/api/app");
        const ver = await getVersion();
        if (ver) currentAppVersion = ver;
      } catch {}
    })();

    let unlistenWatchdog: (() => void) | null = null;
    let unlistenScanProgress: (() => void) | null = null;
    (async () => {
      try {
        const { listen } = await import("@tauri-apps/api/event");
        unlistenWatchdog = await listen<WatchdogAlert>("watchdog_alert", async (event) => {
          watchdogAlert = event.payload;
          await Promise.all([loadMonitors(), loadHistory()]);
          showToast(`Watchdog: Security alert on ${event.payload.target_url}`, "error");
        });
        unlistenScanProgress = await listen<ScanProgressEvent>("scan_progress", (event) => {
          const payload = event.payload;
          if (payload.module in scanModules) {
            scanModules[payload.module] = payload.status;
          }
          if (payload.total_steps > 0) {
            scanProgressPercent = Math.min(
              100,
              Math.round((payload.completed_steps / payload.total_steps) * 100)
            );
          }
          if (payload.message) {
            scanProgressMessage = payload.message;
          }
        });
      } catch {}
    })();

    return () => {
      window.removeEventListener("keydown", handleKeydown);
      if (unlistenWatchdog) unlistenWatchdog();
      if (unlistenScanProgress) unlistenScanProgress();
      if (toastTimer) clearTimeout(toastTimer);
    };
  });

  let activeScanRequestId = 0;

  function resetScanProgress() {
    scanModules = {
      headers: "pending",
      ports: "pending",
      dns: "pending",
      heuristics: "pending",
    };
    scanProgressPercent = 0;
    scanProgressMessage = "Connecting to target...";
  }

  async function handleCancelScan() {
    if (!isScanning || isCancelling) return;
    isCancelling = true;
    scanProgressMessage = "Cancelling active security audit...";
    try {
      await invokeTauri<boolean>("cancel_scan", { scope: "single" });
    } catch {}
  }

  async function handleScan(overrideUrl?: string) {
    const url = (overrideUrl || targetUrl).trim();
    if (!url) {
      showToast("Please enter a valid target URL or hostname", "error");
      return;
    }

    const requestId = ++activeScanRequestId;
    isScanning = true;
    isCancelling = false;
    scanError = null;
    resetScanProgress();

    try {
      const res = await invokeTauri<ScanReport>("scan_target", {
        targetUrl: url,
        url,
        options: scanOptions,
      });

      if (requestId !== activeScanRequestId) return;

      report = res;
      targetUrl = res.target_url;
      await loadHistory();

      if (requestId !== activeScanRequestId) return;

      if (res.findings.length === 0) {
        showToast("Audit completed: 0 security findings", "success");
      } else {
        const activeCount = res.total_findings;
        const suppressed = res.suppressed_count ?? 0;
        const crit = res.critical_count;
        const suppressedSuffix = suppressed > 0 ? `, ${suppressed} suppressed` : "";
        const msg = `Audit completed: ${activeCount} active findings (${crit} critical${suppressedSuffix})`;
        showToast(msg, crit > 0 ? "error" : "success");
      }
    } catch (e: any) {
      if (requestId !== activeScanRequestId) return;

      const errStr = typeof e === "string" ? e : e?.message || "Audit failed to execute.";
      if (isCancelling || errStr.toLowerCase().includes("cancelled")) {
        scanError = null;
        showToast("Security audit cancelled", "info");
      } else {
        scanError = errStr;
        showToast(errStr, "error");
      }
    } finally {
      if (requestId === activeScanRequestId) {
        isScanning = false;
        isCancelling = false;
      }
    }
  }

  async function handleSelectHistoryScan(scanId: string) {
    try {
      const fullReport = await invokeTauri<ScanReport>("get_scan_report", { id: scanId });
      report = fullReport;
      targetUrl = fullReport.target_url;
      scanError = null;
      currentWorkspace = "audit";
      showToast(`Loaded audit snapshot for ${fullReport.target_url}`, "success");
    } catch {
      showToast("Failed to load historical scan report", "error");
    }
  }

  async function handleDeleteScan(scanId: string) {
    try {
      await invokeTauri("delete_scan", { id: scanId });
      await loadHistory();
      if (report?.id === scanId) {
        report = null;
      }
      showToast("Scan report removed", "info");
    } catch {
      showToast("Failed to delete scan", "error");
    }
  }

  function requestClearAllHistory() {
    if (history.length === 0) return;
    isClearHistoryConfirmOpen = true;
  }

  async function handleClearAllHistory() {
    isClearingHistory = true;
    try {
      await invokeTauri("clear_history");
      history = [];
      isClearHistoryConfirmOpen = false;
      showToast("Scan history cleared", "info");
    } catch {
      showToast("Failed to clear history", "error");
    } finally {
      isClearingHistory = false;
    }
  }

  async function handleCompareScans(baselineId: string, targetId: string): Promise<ScanDiffReport> {
    return await invokeTauri<ScanDiffReport>("compare_scans", {
      baselineId,
      targetId,
    });
  }

  async function handleExportDiffMarkdown(diffReport: ScanDiffReport): Promise<string> {
    return await invokeTauri<string>("export_diff_markdown", {
      diffReport,
    });
  }

  function handleOpenWatchdogDiff() {
    if (!watchdogAlert?.baseline_scan_id || !watchdogAlert?.current_scan_id) {
      showToast("Baseline snapshot is unavailable for comparison", "error");
      return;
    }
    pendingDiffPair = {
      baselineId: watchdogAlert.baseline_scan_id,
      targetId: watchdogAlert.current_scan_id,
      nonce: Date.now(),
    };
    currentWorkspace = "history";
    watchdogAlert = null;
  }

  async function handleAddMonitor(url: string, intervalHours: number) {
    try {
      await invokeTauri("add_monitor", { url, intervalHours });
      await loadMonitors();
      showToast(`Added ${url} to continuous monitoring (${intervalHours}h schedule)`, "success");
    } catch {
      showToast("Failed to add target to watchdog", "error");
    }
  }

  async function handleDeleteMonitor(id: string) {
    try {
      await invokeTauri("delete_monitor", { id });
      await loadMonitors();
      showToast("Target removed from watchdog", "info");
    } catch {
      showToast("Failed to delete monitor", "error");
    }
  }

  async function handleToggleMonitor(id: string) {
    try {
      await invokeTauri("toggle_monitor", { id });
      await loadMonitors();
      showToast("Monitor status updated", "info");
    } catch {
      showToast("Failed to toggle monitor", "error");
    }
  }

  async function handleTriageChange(payload: TriageChangePayload) {
    const activeTargetUrl = report?.target_url || targetUrl;
    if (!activeTargetUrl) {
      showToast("No target host available for triage rule", "error");
      return;
    }

    try {
      const res = await invokeTauri<TriageUpdateResult>("set_finding_triage", {
        scanId: report?.id ?? null,
        targetUrl: activeTargetUrl,
        findingId: payload.findingId,
        scope: payload.scope,
        status: payload.status,
        note: payload.note || null,
        evidenceMatch: payload.evidenceMatch || null,
      });

      if (res.report) {
        report = res.report;
      }
      await Promise.all([loadTriageRules(), loadHistory()]);
      showToast(
        payload.status === "open"
          ? "Finding restored to Open and score recalculated"
          : `Saved ${TRIAGE_STATUS_LABELS[payload.status]} rule (${payload.scope === "global" ? "all hosts" : "this host"})`,
        "success"
      );
    } catch (e: any) {
      const errStr = typeof e === "string" ? e : e?.message || "Failed to save triage rule";
      showToast(errStr, "error");
    }
  }

  async function handleDeleteTriageRule(ruleId: string) {
    try {
      const updatedReport = await invokeTauri<ScanReport | null>("delete_triage_rule", {
        id: ruleId,
        scanId: report?.id ?? null,
      });

      if (updatedReport) {
        report = updatedReport;
      }
      await Promise.all([loadTriageRules(), loadHistory()]);
      showToast("Triage rule removed and score recalculated", "info");
    } catch (e: any) {
      const errStr = typeof e === "string" ? e : e?.message || "Failed to delete triage rule";
      showToast(errStr, "error");
    }
  }

  async function openExportModal() {
    if (!report) {
      showToast("Execute an audit before exporting findings", "info");
      return;
    }

    const [mdResult, sarifResult] = await Promise.allSettled([
      invokeTauri<string>("export_report_markdown", { report }),
      invokeTauri<string>("export_report_sarif", { report }),
    ]);

    exportMarkdown = mdResult.status === "fulfilled" ? mdResult.value : "";
    exportSarif = sarifResult.status === "fulfilled" ? sarifResult.value : "";
    isExportOpen = true;
  }
</script>

<svelte:head>
  <title>VulnRadar — Enterprise Web Security Posture & Vulnerability Scanner</title>
</svelte:head>

<!-- Application Window Frame Container -->
<div
  class="app-shell-print-hide h-screen w-screen flex flex-col overflow-hidden bg-surface-container-lowest text-on-surface"
>
  <AppHeader
    {currentWorkspace}
    currentVersion={currentAppVersion}
    {hasUpdateAvailable}
    {updateVersion}
    onCheckUpdates={handleCheckUpdates}
  />

  <!-- Watchdog Alert Banner -->
  {#if watchdogAlert}
    <div
      class="bg-error-container text-on-error-container border-b border-error/40 px-4 py-2 text-xs flex items-center justify-between gap-4 animate-fade-in flex-shrink-0 print:hidden"
    >
      <div class="flex flex-wrap items-center gap-x-2.5 gap-y-1 min-w-0">
        <Bell class="w-4 h-4 text-error animate-bounce flex-shrink-0" />
        <span class="font-bold uppercase tracking-wider font-mono text-[10px]">
          Watchdog Alert:
        </span>
        <span class="truncate font-mono font-bold text-on-surface">{watchdogAlert.target_url}</span>
        <span class="hidden sm:inline text-xs">
          Score {watchdogAlert.previous_score} → {watchdogAlert.new_score} ({watchdogAlert.critical_count}
          critical)
        </span>
        {#if watchdogAlert.added_count !== undefined || watchdogAlert.resolved_count !== undefined}
          <span class="inline-flex items-center gap-1.5 font-mono text-[10px] font-bold uppercase">
            <span class="px-1.5 py-0.5 rounded bg-black/30 text-white border border-white/25">
              +{watchdogAlert.added_count ?? 0} added
            </span>
            <span
              class="px-1.5 py-0.5 rounded bg-emerald-950/70 text-emerald-300 border border-emerald-400/40"
            >
              -{watchdogAlert.resolved_count ?? 0} resolved
            </span>
          </span>
        {/if}
        {#if watchdogAlert.top_added_findings && watchdogAlert.top_added_findings.length > 0}
          <span
            class="hidden lg:inline text-[11px] text-on-error-container/85 truncate max-w-md font-mono"
          >
            Top new: {watchdogAlert.top_added_findings.slice(0, 3).join(" • ")}
          </span>
        {/if}
      </div>
      <div class="flex items-center gap-2 flex-shrink-0">
        <button
          type="button"
          disabled={!watchdogCanViewDiff}
          onclick={handleOpenWatchdogDiff}
          title={watchdogCanViewDiff
            ? "Open scan diff between baseline and current snapshot"
            : "Baseline or current snapshot is unavailable in history"}
          class="px-2.5 py-1 bg-primary text-on-primary disabled:opacity-40 font-bold rounded text-xs cursor-pointer disabled:cursor-not-allowed transition-all shadow-sm"
        >
          View Diff
        </button>
        <button
          type="button"
          onclick={() => (watchdogAlert = null)}
          class="p-1 text-outline hover:text-on-surface rounded cursor-pointer"
          aria-label="Dismiss alert"
        >
          <X class="w-3.5 h-3.5" />
        </button>
      </div>
    </div>
  {/if}

  <!-- Main Body Layout: Vertical Sidebar + Active Workspace View -->
  <div class="flex-1 flex overflow-hidden">
    <Sidebar
      {currentWorkspace}
      activeMonitorsCount={monitors.filter((m) => m.is_active).length}
      historyCount={history.length}
      {hasUpdateAvailable}
      {updateVersion}
      onCheckUpdates={handleCheckUpdates}
      onSelectWorkspace={(ws) => {
        scanError = null;
        requestWorkspaceChange(ws as WorkspaceId);
      }}
    />

    <!-- Main Workspace Area -->
    <main
      class="flex-1 w-full overflow-y-auto p-5 md:p-6 lg:p-8 bg-surface-container-lowest flex flex-col focus:outline-none"
    >
      <!-- 1. WORKSPACE 01: POSTURE AUDIT DASHBOARD -->
      {#if currentWorkspace === "audit"}
        <AuditWorkspace
          bind:targetUrl
          {report}
          {isScanning}
          {isCancelling}
          {scanModules}
          {scanProgressPercent}
          {scanProgressMessage}
          {scanError}
          bind:scanOptions
          {triageRules}
          onScan={(url) => {
            if (url) targetUrl = url;
            handleScan(url);
          }}
          onCancelScan={handleCancelScan}
          onTriageChange={handleTriageChange}
          onDeleteTriageRule={handleDeleteTriageRule}
          onDismissError={() => (scanError = null)}
          onRetryScan={() => handleScan()}
          onOpenExecutiveReport={() => {
            if (report) isExecutiveReportOpen = true;
          }}
          onOpenExport={openExportModal}
          onOpenSettings={() => {
            settingsTab = "params";
            currentWorkspace = "settings";
          }}
          onResetBuffer={() => {
            report = null;
            scanError = null;
            showToast("Audit buffer reset", "info");
          }}
        />

        <!-- 4. WORKSPACE 02: PORT MATRIX & RECONNAISSANCE -->
      {:else if currentWorkspace === "ports"}
        <PortMatrixWorkspace
          {targetUrl}
          portReport={report?.port_report || null}
          options={scanOptions}
          onOptionsChange={(newOpts) => (scanOptions = newOpts)}
          onUpdateReport={(updatedPortReport) => {
            if (report) {
              report.port_report = updatedPortReport;
            }
          }}
        />

        <!-- 5. WORKSPACE 03: DNS SECURITY & ARCHITECTURE -->
      {:else if currentWorkspace === "dns"}
        <DnsPostureWorkspace
          {targetUrl}
          dnsReport={report?.dns_security || null}
          onUpdateReport={(updatedDnsReport) => {
            if (report) {
              report.dns_security = updatedDnsReport;
            }
          }}
        />

        <!-- 6. WORKSPACE 04: PATH RADAR & CONTENT DISCOVERY -->
      {:else if currentWorkspace === "paths"}
        <PathAnalysisWorkspace
          defaultUrl={targetUrl}
          onScanReport={(url) => {
            targetUrl = url;
            handleScan(url);
          }}
        />

        <!-- 7. WORKSPACE 05: FLEET RECONNAISSANCE & BATCH SCANNER -->
      {:else if currentWorkspace === "batch"}
        <FleetWorkspace
          options={scanOptions}
          onSelectReport={(batchReport) => {
            report = batchReport;
            targetUrl = batchReport.target_url;
            scanError = null;
            currentWorkspace = "audit";
          }}
          onNotify={showToast}
          onClose={() => (currentWorkspace = "audit")}
        />

        <!-- 8. WORKSPACE 06: WATCHDOG CONTINUOUS MONITORING -->
      {:else if currentWorkspace === "watchdog"}
        <WatchdogWorkspace
          {monitors}
          onAddMonitor={handleAddMonitor}
          onDeleteMonitor={handleDeleteMonitor}
          onToggleMonitor={handleToggleMonitor}
          onScanTarget={(url) => {
            targetUrl = url;
            currentWorkspace = "audit";
            handleScan(url);
          }}
        />

        <!-- 9. WORKSPACE 07: SCAN HISTORY -->
      {:else if currentWorkspace === "history"}
        <HistoryWorkspace
          {history}
          {pendingDiffPair}
          onConsumePendingDiff={() => (pendingDiffPair = null)}
          onSelectScan={handleSelectHistoryScan}
          onDeleteScan={handleDeleteScan}
          onClearHistory={requestClearAllHistory}
          onCompareScans={handleCompareScans}
          onExportDiffMarkdown={handleExportDiffMarkdown}
        />

        <!-- 10. WORKSPACE 08: SETTINGS & ENGINE CONFIGURATION -->
      {:else if currentWorkspace === "settings"}
        <SettingsWorkspace
          activeTab={settingsTab}
          options={scanOptions}
          monitorsCount={monitors.length}
          historyCount={history.length}
          {hasUpdateAvailable}
          {updateVersion}
          currentVersion={currentAppVersion}
          onCheckUpdates={handleCheckUpdates}
          onApplyOptions={(opts) => {
            scanOptions = opts;
            showToast("Scan configuration updated", "success");
          }}
          onClearHistory={requestClearAllHistory}
          onNavigateWorkspace={(ws) => requestWorkspaceChange(ws)}
          onOpenShortcuts={() => (isShortcutsOpen = true)}
          onDirtyChange={(dirty) => {
            settingsDirty = dirty;
          }}
          onClose={() => requestWorkspaceChange("audit")}
        />
      {/if}
    </main>
  </div>

  <!-- Telemetry Footer Status Bar -->
  <footer
    class="h-6 bg-surface-container-lowest border-t border-surface-container-high z-50 px-4 flex items-center justify-between font-mono text-xs text-on-surface-variant flex-shrink-0 select-none"
  >
    <div class="flex items-center gap-3">
      <span class="flex items-center gap-1.5 text-tertiary font-medium">
        <span
          class="w-1.5 h-1.5 rounded-full {isScanning ? 'bg-primary animate-ping' : 'bg-tertiary'}"
        ></span>
        {isScanning ? "Scanning..." : "Ready"}
      </span>
      {#if report?.target_url || targetUrl}
        <span class="text-outline">/</span>
        <span class="truncate max-w-xs text-on-surface">
          {report?.target_url || targetUrl}
        </span>
      {/if}
      {#if report}
        <span class="text-outline">/</span>
        <span class="text-outline">
          {report.total_findings} active{#if report.suppressed_count}
            ({report.suppressed_count} suppressed){/if}
        </span>
        <span class="text-outline">/</span>
        <span class="text-outline">{report.response_time_ms}ms</span>
      {/if}
    </div>
    <div class="flex items-center gap-3 text-outline text-[11px]">
      {#each FOOTER_SHORTCUTS as sc (sc.id)}
        {#if sc.id === "open-help"}
          <button
            type="button"
            onclick={() => (isShortcutsOpen = true)}
            class="hover:text-on-surface cursor-pointer"
          >
            {sc.footerLabel}
          </button>
        {:else}
          <span>{sc.footerLabel}</span>
        {/if}
      {/each}
    </div>
  </footer>
</div>

<!-- Global Modals System -->
<ExportModal
  isOpen={isExportOpen}
  {report}
  markdownContent={exportMarkdown}
  sarifContent={exportSarif}
  onOpenExecutiveReport={() => {
    isExportOpen = false;
    isExecutiveReportOpen = true;
  }}
  onClose={() => (isExportOpen = false)}
/>

<ExecutiveReportModal
  isOpen={isExecutiveReportOpen}
  {report}
  currentVersion={currentAppVersion}
  onClose={() => (isExecutiveReportOpen = false)}
/>

<ShortcutsModal isOpen={isShortcutsOpen} onClose={() => (isShortcutsOpen = false)} />

<ConfirmDialog
  isOpen={isClearHistoryConfirmOpen}
  title="Clear Scan History"
  message={`Permanently delete all ${history.length} saved scan ${history.length === 1 ? "report" : "reports"}? This action cannot be undone.`}
  confirmLabel="Clear History"
  cancelLabel="Cancel"
  variant="danger"
  isLoading={isClearingHistory}
  onConfirm={handleClearAllHistory}
  onCancel={() => (isClearHistoryConfirmOpen = false)}
/>

<ConfirmDialog
  isOpen={pendingNavigation !== null}
  title="Discard Unsaved Changes"
  message="You have unsaved scan parameter edits in Settings. Discard your changes and leave Settings?"
  confirmLabel="Discard Changes"
  cancelLabel="Stay in Settings"
  variant="warning"
  onConfirm={confirmDiscardAndNavigate}
  onCancel={() => (pendingNavigation = null)}
/>

<UpdateModal
  bind:this={updateModalRef}
  bind:isOpen={isUpdateOpen}
  currentVersion={currentAppVersion}
  onUpdateStatusChange={(hasUp, ver) => {
    hasUpdateAvailable = hasUp;
    if (ver) updateVersion = ver;
  }}
  onClose={() => (isUpdateOpen = false)}
/>

<!-- Toast Notifications -->
<Toast
  message={toastMessage}
  type={toastType}
  visible={toastVisible}
  onDismiss={() => (toastVisible = false)}
/>
