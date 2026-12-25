<script lang="ts">
  import {
    CATEGORY_OPTIONS,
    getSeverityDeductions,
    gradeForScore,
    TRIAGE_STATUS_LABELS,
    isSuppressedStatus,
    type Category,
    type ScanOptions,
    type ScanReport,
    type Severity,
    type TriageChangePayload,
    type TriageRule,
  } from "$lib/types";
  import AccessibleCheckbox from "./AccessibleCheckbox.svelte";
  import FindingCard from "./FindingCard.svelte";
  import FormField from "./ui/FormField.svelte";
  import IconButton from "./ui/IconButton.svelte";
  import {
    AlertOctagon,
    AlertTriangle,
    Check,
    CheckCircle2,
    Circle,
    Database,
    EyeOff,
    FileDown,
    Filter,
    Globe,
    Loader2,
    MinusCircle,
    Search,
    Server,
    ShieldAlert,
    Sliders,
    Square,
    Terminal,
    Trash2,
    X,
  } from "lucide-svelte";

  let {
    targetUrl = $bindable(""),
    report = null,
    isScanning = false,
    isCancelling = false,
    scanModules = {
      headers: "pending",
      ports: "pending",
      dns: "pending",
      heuristics: "pending",
    },
    scanProgressPercent = 0,
    scanProgressMessage = "Initializing security audit...",
    scanError = null,
    scanOptions = $bindable(),
    triageRules = [],
    onScan,
    onCancelScan,
    onTriageChange,
    onDeleteTriageRule,
    onDismissError,
    onRetryScan,
    onOpenExecutiveReport,
    onOpenExport,
    onOpenSettings,
    onResetBuffer,
  }: {
    targetUrl: string;
    report: ScanReport | null;
    isScanning: boolean;
    isCancelling?: boolean;
    scanModules?: Record<string, "pending" | "running" | "completed" | "skipped" | "cancelled">;
    scanProgressPercent?: number;
    scanProgressMessage?: string;
    scanError?: string | null;
    scanOptions: ScanOptions;
    triageRules?: TriageRule[];
    onScan: (url?: string) => void;
    onCancelScan?: () => void;
    onTriageChange?: (payload: TriageChangePayload) => Promise<void> | void;
    onDeleteTriageRule?: (ruleId: string) => Promise<void> | void;
    onDismissError?: () => void;
    onRetryScan?: () => void;
    onOpenExecutiveReport?: () => void;
    onOpenExport?: () => void;
    onOpenSettings?: () => void;
    onResetBuffer?: () => void;
  } = $props();

  let searchQuery = $state("");
  let selectedSeverity = $state<Severity | "all">("all");
  let selectedCategory = $state<Category | "all">("all");
  let triageFilter = $state<"active" | "suppressed" | "all">("active");
  let sortFindingsBy = $state<"severity" | "title" | "category">("severity");
  let showRulesPanel = $state(false);
  let copiedCurl = $state(false);

  const severityWeights: Record<Severity, number> = {
    critical: 5,
    high: 4,
    medium: 3,
    low: 2,
    info: 1,
  };

  const activeFindings = $derived(
    report ? report.findings.filter((f) => !isSuppressedStatus(f.triage_status)) : []
  );

  const suppressedFindings = $derived(
    report ? report.findings.filter((f) => isSuppressedStatus(f.triage_status)) : []
  );

  const suppressedCount = $derived(suppressedFindings.length);

  const ruleMap = $derived.by(() => {
    const map = new Map<string, TriageRule>();
    for (const rule of triageRules) {
      map.set(rule.id, rule);
    }
    return map;
  });

  const triageScopedFindings = $derived.by(() => {
    if (!report) return [];
    if (triageFilter === "active") return activeFindings;
    if (triageFilter === "suppressed") return suppressedFindings;
    return report.findings;
  });

  const filteredFindings = $derived.by(() => {
    if (!report) return [];
    let list = triageScopedFindings.filter((finding) => {
      if (selectedSeverity !== "all" && finding.severity !== selectedSeverity) {
        return false;
      }
      if (selectedCategory !== "all" && finding.category !== selectedCategory) {
        return false;
      }
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        const matchesId = finding.id.toLowerCase().includes(q);
        const matchesTitle = finding.title.toLowerCase().includes(q);
        const matchesDesc = finding.description.toLowerCase().includes(q);
        const matchesOwasp = finding.owasp_category.toLowerCase().includes(q);
        const matchesCve = finding.cve_id?.toLowerCase().includes(q) || false;
        const matchesNote = finding.triage_note?.toLowerCase().includes(q) || false;
        return (
          matchesId || matchesTitle || matchesDesc || matchesOwasp || matchesCve || matchesNote
        );
      }
      return true;
    });

    if (sortFindingsBy === "severity") {
      list.sort((a, b) => severityWeights[b.severity] - severityWeights[a.severity]);
    } else if (sortFindingsBy === "title") {
      list.sort((a, b) => a.title.localeCompare(b.title));
    } else if (sortFindingsBy === "category") {
      list.sort((a, b) => a.category.localeCompare(b.category));
    }
    return list;
  });

  const postureScore = $derived(report ? report.security_score : null);

  const scoreGrade = $derived.by(() => {
    if (!report) return "";
    return report.security_grade || gradeForScore(report.security_score);
  });

  const severityDeductions = $derived(getSeverityDeductions(report));

  const targetProtocol = $derived.by(() => {
    const trimmed = targetUrl.trim().toLowerCase();
    if (trimmed.startsWith("http://")) return "HTTP";
    if (trimmed.startsWith("https://")) return "HTTPS";
    if (
      trimmed.startsWith("localhost") ||
      trimmed.startsWith("127.0.0.1") ||
      trimmed.startsWith("0.0.0.0") ||
      trimmed.startsWith("[::1]")
    ) {
      return "HTTP";
    }
    return "HTTPS";
  });

  // Active (unsuppressed) counts match score deductions
  const criticalCount = $derived(activeFindings.filter((f) => f.severity === "critical").length);
  const highCount = $derived(activeFindings.filter((f) => f.severity === "high").length);
  const medCount = $derived(activeFindings.filter((f) => f.severity === "medium").length);
  const lowCount = $derived(activeFindings.filter((f) => f.severity === "low").length);
  const infoCount = $derived(activeFindings.filter((f) => f.severity === "info").length);

  function toggleSeverityFilter(severity: Severity) {
    selectedSeverity = selectedSeverity === severity ? "all" : severity;
  }

  function focusTargetInput() {
    const input = document.getElementById("target-url-input") as HTMLInputElement | null;
    if (input) {
      input.focus();
      input.select();
    }
  }

  async function copyCurlCommand() {
    if (!targetUrl) return;
    const cmd = `curl -I -s -L "${targetUrl}"`;
    try {
      await navigator.clipboard.writeText(cmd);
      copiedCurl = true;
      setTimeout(() => (copiedCurl = false), 1500);
    } catch {}
  }
</script>

<div class="flex flex-col w-full gap-6 max-w-7xl mx-auto pb-14 animate-fade-in flex-1">
  <!-- TOP COMMAND & TARGETING BAR -->
  <section
    class="bg-surface-container-low p-5 sm:p-6 rounded-lg flex flex-col gap-4 border border-surface-container-high shadow-sm"
  >
    <div class="flex flex-wrap items-center justify-between gap-3 sm:gap-4">
      <!-- Target Input Group -->
      <div
        class="flex items-center flex-1 min-w-[200px] sm:min-w-[280px] h-10 bg-surface-container-lowest px-3.5 rounded border border-control-border focus-within:border-outline focus-ring-within transition-colors"
      >
        <span
          class="px-2 py-0.5 rounded font-mono text-[10px] tracking-wider font-bold mr-2.5 {targetProtocol ===
          'HTTP'
            ? 'bg-primary/15 text-primary'
            : 'bg-tertiary/10 text-tertiary'}"
        >
          {targetProtocol}
        </span>
        <FormField
          label="Target URL or IP address"
          id="target-url-input"
          visuallyHidden
          class="flex items-center flex-1 min-w-0 font-mono text-xs text-on-surface"
        >
          {#snippet children(id)}
            <input
              {id}
              class="bg-transparent border-0 w-full text-on-surface focus:text-secondary selection:bg-surface-container-highest"
              spellcheck="false"
              type="text"
              placeholder="Enter target URL or IP..."
              bind:value={targetUrl}
              oninput={() => {
                if (scanError) onDismissError?.();
              }}
              onkeydown={(e) => {
                if (e.key === "Enter") onScan();
              }}
            />
          {/snippet}
        </FormField>
        <div class="flex items-center gap-1.5 pl-2 text-outline">
          <span class="w-1.5 h-1.5 rounded-full {report ? 'bg-tertiary' : 'bg-outline'}"></span>
          <span class="font-mono text-xs text-on-surface-variant font-medium">
            {report ? `${report.response_time_ms}ms` : "—"}
          </span>
        </div>
      </div>

      <!-- Action Exec Group -->
      <div class="flex items-center gap-2.5">
        <!-- Main Audit Action Button -->
        <button
          id="btn-audit"
          type="button"
          disabled={isScanning}
          onclick={() => onScan()}
          class="h-10 flex items-center gap-2.5 bg-on-surface text-surface-container-lowest px-5 rounded font-mono text-xs uppercase tracking-wider font-bold hover:bg-surface-bright hover:text-on-surface transition-all active:scale-[0.98] cursor-pointer disabled:opacity-50 whitespace-nowrap shadow-sm"
        >
          <span class="relative flex h-2 w-2">
            <span
              class="animate-ping absolute inline-flex h-full w-full rounded-full bg-primary-container opacity-75"
            ></span>
            <span class="relative inline-flex rounded-full h-2 w-2 bg-primary"></span>
          </span>
          <span>AUDIT TARGET</span>
          {#if report}
            <span
              class="font-mono text-[11px] bg-surface-container-highest text-on-surface px-1.5 py-0.5 rounded font-medium ml-1"
            >
              {(report.response_time_ms / 1000).toFixed(2)}s
            </span>
          {/if}
        </button>

        <!-- Command Utility Icons -->
        <div
          class="h-10 flex items-center bg-surface-container-lowest rounded border border-surface-container-high px-1 gap-1"
        >
          {#if onOpenExecutiveReport}
            <IconButton
              label="Executive Audit Report (PDF)"
              disabled={!report}
              onclick={() => {
                if (report) onOpenExecutiveReport();
              }}
              class="w-8 h-8 flex items-center justify-center text-on-surface-variant hover:text-on-surface hover:bg-surface-container rounded transition-colors cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:bg-transparent disabled:hover:text-on-surface-variant"
              title={report
                ? "Executive Audit Report (PDF)"
                : "Run an audit to open Executive Report (PDF)"}
            >
              <FileDown class="w-3.5 h-3.5" />
            </IconButton>
          {/if}
          {#if onOpenExport}
            <IconButton
              label="Export Report (Markdown, SARIF, JSON, CSV, cURL)"
              title="Export Report (Markdown, SARIF, JSON, CSV, cURL)"
              onclick={onOpenExport}
              class="w-8 h-8 flex items-center justify-center text-on-surface-variant hover:text-on-surface hover:bg-surface-container rounded transition-colors cursor-pointer"
            >
              <Database class="w-3.5 h-3.5" />
            </IconButton>
          {/if}
          <IconButton
            label={copiedCurl ? "Copied target cURL command" : "Copy target cURL probe"}
            title="Copy Target cURL probe"
            onclick={copyCurlCommand}
            class="w-8 h-8 flex items-center justify-center text-on-surface-variant hover:text-secondary hover:bg-surface-container rounded transition-colors cursor-pointer"
          >
            {#if copiedCurl}
              <Check class="w-3.5 h-3.5 text-tertiary" />
            {:else}
              <Terminal class="w-3.5 h-3.5" />
            {/if}
          </IconButton>
          {#if onResetBuffer}
            <IconButton
              label="Reset audit buffer"
              title="Reset Audit Buffer"
              onclick={onResetBuffer}
              class="w-8 h-8 flex items-center justify-center text-on-surface-variant hover:text-error hover:bg-surface-container rounded transition-colors cursor-pointer"
            >
              <X class="w-3.5 h-3.5" />
            </IconButton>
          {/if}
        </div>
      </div>
    </div>

    <!-- Quick Target Scope Selector Pills -->
    <div class="flex items-center gap-2 flex-wrap font-mono text-[11px] pt-1">
      <span class="uppercase tracking-wider text-outline text-[10px] mr-1">Scope Presets:</span>
      {#each [{ host: "example.com", url: "https://example.com" }, { host: "httpbin.org", url: "https://httpbin.org" }, { host: "testphp.vulnweb.com", url: "http://testphp.vulnweb.com" }, { host: "localhost:8000", url: "http://localhost:8000" }] as preset}
        <button
          type="button"
          class="px-2.5 py-1 bg-surface-container-lowest hover:bg-surface-container text-on-surface-variant rounded transition-colors text-[11px] font-mono border cursor-pointer {targetUrl ===
          preset.url
            ? 'border-primary text-primary font-medium'
            : 'border-surface-container-high'}"
          onclick={() => {
            targetUrl = preset.url;
            onScan(preset.url);
          }}
        >
          {preset.host}
        </button>
      {/each}
    </div>

    <!-- Quick Options Bar -->
    <div
      class="flex items-center justify-between gap-4 pt-3.5 border-t border-surface-container-high/60 flex-wrap text-xs font-mono"
    >
      <div class="flex items-center gap-5 sm:gap-6 flex-wrap">
        <!-- Subdomains -->
        <AccessibleCheckbox bind:checked={scanOptions.include_subdomains} label="Subdomains" />

        <!-- Port Scan Toggle & Profile -->
        <div class="flex items-center gap-2">
          <AccessibleCheckbox bind:checked={scanOptions.enable_port_scan} label="Port Recon" />
          {#if scanOptions.enable_port_scan}
            <FormField label="Port scan profile" visuallyHidden>
              {#snippet children(id)}
                <select
                  {id}
                  bind:value={scanOptions.port_scan_profile}
                  class="bg-surface-container-lowest text-on-surface border border-surface-container-high rounded px-2 py-1 text-xs ml-1 cursor-pointer"
                >
                  <option value="top20">Top 20</option>
                  <option value="top100">Top 100</option>
                  <option value="databases">Databases</option>
                  <option value="custom">Custom</option>
                </select>
              {/snippet}
            </FormField>
          {/if}
        </div>

        <!-- Timeout -->
        <FormField
          label="Timeout:"
          class="flex items-center gap-1.5 text-on-surface-variant"
          labelClass="text-outline"
        >
          {#snippet children(id)}
            <select
              {id}
              bind:value={scanOptions.timeout_seconds}
              class="bg-surface-container-lowest text-on-surface border border-surface-container-high rounded px-2 py-1 text-xs cursor-pointer"
            >
              <option value={5}>5s</option>
              <option value={10}>10s</option>
              <option value={15}>15s</option>
              <option value={30}>30s</option>
            </select>
          {/snippet}
        </FormField>

        <!-- Scoped Insecure TLS Opt-In -->
        <label
          class="flex items-center gap-2 cursor-pointer select-none group {scanOptions.allow_insecure_tls
            ? 'text-error font-bold'
            : 'text-on-surface-variant hover:text-on-surface'}"
          title="Allow invalid or self-signed TLS certificates for the target host only"
        >
          <input
            type="checkbox"
            bind:checked={scanOptions.allow_insecure_tls}
            class="sr-only peer"
          />
          <span
            aria-hidden="true"
            class="focus-ring-indicator w-4 h-4 rounded flex items-center justify-center border transition-colors {scanOptions.allow_insecure_tls
              ? 'bg-error border-error text-surface-container-lowest'
              : 'bg-surface-container-lowest border-surface-container-high group-hover:border-outline'}"
          >
            {#if scanOptions.allow_insecure_tls}
              <Check class="w-2.5 h-2.5 stroke-[3]" />
            {/if}
          </span>
          <span>Insecure TLS</span>
        </label>
      </div>

      <!-- Open Settings -->
      {#if onOpenSettings}
        <button
          type="button"
          onclick={onOpenSettings}
          class="flex items-center gap-1.5 text-outline hover:text-on-surface transition-colors cursor-pointer text-xs"
        >
          <Sliders class="w-3.5 h-3.5" />
          <span>Advanced Config (⌘O)</span>
        </button>
      {/if}
    </div>

    {#if scanOptions.allow_insecure_tls}
      <div
        role="alert"
        class="p-2.5 bg-error/10 border border-error/40 rounded flex items-start gap-2 text-xs font-mono text-error animate-fade-in"
      >
        <AlertTriangle class="w-4 h-4 shrink-0 mt-0.5" />
        <p class="text-[11px] leading-relaxed">
          <span class="font-bold uppercase">Insecure TLS Enabled:</span>
          Certificate validation is bypassed for the target host only. Use only for trusted local or self-signed
          staging services. Third-party recon remains strictly verified without custom headers.
        </p>
      </div>
    {/if}
  </section>

  <!-- INLINE ACTIVE SCAN PROGRESS PANEL -->
  {#if isScanning}
    <section
      aria-live="polite"
      class="bg-surface-container-low border border-surface-container-high rounded-lg p-4 sm:p-5 flex flex-col gap-3.5 shadow-xs animate-fade-in font-mono"
    >
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="flex items-center gap-3 min-w-0">
          <div
            class="w-9 h-9 rounded-full bg-surface-container-highest flex items-center justify-center text-primary shrink-0"
          >
            <Loader2 class="w-4 h-4 animate-spin" />
          </div>
          <div class="min-w-0">
            <div
              class="flex items-center gap-2 text-[10px] uppercase font-bold tracking-wider text-primary"
            >
              <span class="w-1.5 h-1.5 rounded-full bg-primary animate-pulse"></span>
              <span>Running Multi-Threaded Security Audit</span>
            </div>
            <p class="text-xs text-on-surface truncate mt-0.5">
              Auditing Target Surface: <span class="text-secondary font-semibold">{targetUrl}</span>
            </p>
          </div>
        </div>
        <div class="flex items-center gap-2 shrink-0">
          <span
            class="px-2.5 py-1 rounded bg-surface-container-lowest border border-surface-container-high text-[10px] uppercase tracking-wider text-outline"
          >
            Live Pipeline
          </span>
          {#if onCancelScan}
            <button
              type="button"
              onclick={onCancelScan}
              disabled={isCancelling}
              class="px-3 py-1 bg-error/10 hover:bg-error/20 border border-error/40 text-error rounded text-[10px] font-bold uppercase tracking-wider transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-1.5"
            >
              <Square class="w-3 h-3 fill-current" />
              <span>{isCancelling ? "Cancelling..." : "Cancel Scan"}</span>
            </button>
          {/if}
        </div>
      </div>

      <!-- Live Progress Bar & Phase Status -->
      <div class="space-y-1.5">
        <div class="flex items-center justify-between text-[11px] text-on-surface-variant">
          <span class="truncate pr-2">{scanProgressMessage}</span>
          <span class="font-bold text-primary shrink-0">{scanProgressPercent}%</span>
        </div>
        <div
          class="w-full h-1.5 bg-surface-container-lowest rounded-full overflow-hidden border border-surface-container-high"
        >
          <div
            class="h-full bg-primary transition-all duration-300"
            style="width: {scanProgressPercent}%"
          ></div>
        </div>
      </div>

      <div
        class="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] pt-3 border-t border-surface-container-high/60 text-on-surface-variant"
      >
        {#each [{ key: "headers", label: "HTTP HEADERS" }, { key: "ports", label: "PORT DISCOVERY" }, { key: "dns", label: "DOH ANTI-SPOOF" }, { key: "heuristics", label: "SCA CVE HEURISTICS" }] as mod}
          {@const status = scanModules[mod.key] ?? "pending"}
          <div class="flex items-center gap-1.5">
            {#if status === "completed"}
              <CheckCircle2 class="w-3.5 h-3.5 text-tertiary shrink-0" />
            {:else if status === "running"}
              <Loader2 class="w-3.5 h-3.5 text-primary animate-spin shrink-0" />
            {:else if status === "skipped"}
              <MinusCircle class="w-3.5 h-3.5 text-outline shrink-0" />
            {:else}
              <Circle class="w-3.5 h-3.5 text-outline/50 shrink-0" />
            {/if}
            <span
              class="truncate {status === 'completed'
                ? 'text-on-surface'
                : status === 'running'
                  ? 'text-primary font-bold'
                  : 'text-outline'}"
            >
              {mod.label}
            </span>
          </div>
        {/each}
      </div>
    </section>

    <!-- INLINE SCAN ERROR BANNER -->
  {:else if scanError}
    <section
      role="alert"
      class="p-3.5 sm:p-4 bg-surface-container-low border border-error/40 rounded-lg flex flex-wrap items-center justify-between gap-3 text-xs text-error font-mono animate-fade-in"
    >
      <div class="flex items-start gap-2.5 min-w-0 flex-1">
        <AlertOctagon class="w-4 h-4 text-error shrink-0 mt-0.5" />
        <div class="min-w-0 flex-1 space-y-0.5">
          <div class="text-[10px] font-bold uppercase tracking-wider text-error">
            Audit Execution Failed
          </div>
          <p
            class="text-xs text-on-surface-variant break-words whitespace-pre-line leading-relaxed"
          >
            {scanError}
          </p>
        </div>
      </div>
      <div class="flex items-center gap-2 flex-wrap shrink-0">
        {#if scanError.toLowerCase().includes("tls certificate") && onOpenSettings}
          <button
            type="button"
            onclick={() => {
              onDismissError?.();
              onOpenSettings();
            }}
            class="px-2.5 py-1 bg-surface-container-lowest border border-surface-container-high text-on-surface hover:bg-surface-container font-bold rounded cursor-pointer uppercase text-[10px] transition-colors"
          >
            Open TLS Settings (⌘O)
          </button>
        {/if}
        <button
          type="button"
          onclick={() => (onRetryScan ? onRetryScan() : onScan())}
          class="px-2.5 py-1 bg-error text-surface-container-lowest font-bold rounded cursor-pointer uppercase text-[10px] hover:opacity-90 transition-opacity"
        >
          Retry Audit
        </button>
        <button
          type="button"
          onclick={focusTargetInput}
          class="px-2.5 py-1 bg-surface-container-lowest border border-surface-container-high text-on-surface hover:bg-surface-container font-bold rounded cursor-pointer uppercase text-[10px] transition-colors"
        >
          Edit Target
        </button>
        <button
          type="button"
          onclick={() => onDismissError?.()}
          class="px-2.5 py-1 bg-surface-container-lowest border border-error/30 text-error hover:bg-error/10 font-bold rounded cursor-pointer uppercase text-[10px] transition-colors"
        >
          Dismiss
        </button>
      </div>
    </section>
  {/if}

  <!-- POSTURE SCORE & SEVERITY GAUGES SECTION -->
  <section class="grid grid-cols-1 lg:grid-cols-12 gap-4 lg:gap-5 items-stretch">
    <!-- Hero Score Indicator Card -->
    <div
      class="lg:col-span-4 bg-surface-container-low p-5 sm:p-6 rounded-lg flex flex-col justify-between relative overflow-hidden border border-surface-container-high shadow-xs"
    >
      <div
        class="absolute -right-10 -bottom-10 w-44 h-44 bg-tertiary/5 rounded-full pointer-events-none blur-2xl"
      ></div>
      <div class="flex items-start justify-between">
        <span class="font-mono text-xs uppercase tracking-wider text-outline font-semibold">
          Security Posture Score
        </span>
        {#if postureScore !== null && scoreGrade}
          <div
            class="px-2.5 py-0.5 rounded font-mono text-xs font-bold {postureScore >= 80
              ? 'bg-tertiary-container/30 text-tertiary'
              : postureScore >= 60
                ? 'bg-primary/20 text-primary'
                : 'bg-error/20 text-error'}"
          >
            Grade {scoreGrade}
          </div>
        {/if}
      </div>

      <!-- Center Metric Hero -->
      <div class="my-4 sm:my-5 flex items-baseline justify-between gap-2">
        <div class="flex items-baseline gap-1.5">
          {#if postureScore !== null}
            <span
              class="text-4xl sm:text-5xl leading-none font-extrabold text-on-surface tracking-tight font-mono"
            >
              {postureScore}
            </span>
          {:else}
            <span
              class="text-3xl sm:text-4xl leading-none font-normal text-on-surface-variant font-mono"
            >
              —
            </span>
          {/if}
          <span class="font-code-inline text-base text-outline">/100</span>
        </div>

        {#if suppressedCount > 0}
          <button
            type="button"
            onclick={() => (triageFilter = triageFilter === "suppressed" ? "active" : "suppressed")}
            class="px-2 py-1 rounded text-[10px] font-mono font-bold uppercase inline-flex items-center gap-1.5 bg-surface-container-highest text-on-surface-variant border border-outline/40 hover:border-primary hover:text-primary transition-colors cursor-pointer"
            title="View suppressed findings excluded from score"
          >
            <EyeOff class="w-3 h-3" />
            <span>{suppressedCount} Suppressed</span>
          </button>
        {/if}
      </div>

      <!-- Segmented Calibrated Bar Metric (10 ticks) -->
      <div class="flex flex-col gap-2 w-full">
        <div class="flex items-center justify-between font-code-inline text-[11px] text-outline">
          <span>0</span>
          <span>50</span>
          <span class="text-tertiary">100</span>
        </div>
        <div class="grid grid-cols-10 gap-1.5 w-full h-2.5">
          {#each [10, 20, 30, 40, 50, 60, 70, 80, 90, 100] as tick, i}
            {@const active = postureScore !== null && postureScore >= tick}
            {@const col =
              i < 2
                ? "bg-error/80"
                : i < 4
                  ? "bg-primary-container/80"
                  : i < 6
                    ? "bg-primary/80"
                    : i < 8
                      ? "bg-secondary/80"
                      : "bg-tertiary"}
            <div class="{active ? col : 'bg-surface-container-highest'} rounded-xs"></div>
          {/each}
        </div>
      </div>
    </div>

    <!-- Severity Deduction Metric Cards (Responsive 5-column grid) -->
    <div
      class="lg:col-span-8 grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-3 sm:gap-3.5 items-stretch"
    >
      <!-- Critical -->
      <button
        type="button"
        aria-pressed={selectedSeverity === "critical"}
        onclick={() => toggleSeverityFilter("critical")}
        class="text-left bg-surface-container-low p-4 rounded-lg flex flex-col justify-between relative overflow-hidden border shadow-xs cursor-pointer transition-colors {selectedSeverity ===
        'critical'
          ? 'border-error ring-1 ring-error/40'
          : 'border-surface-container-high hover:border-error/60'}"
      >
        <div class="flex items-center justify-between w-full font-label-sm text-outline">
          <span class="font-semibold tracking-wider text-[11px]">CRITICAL</span>
          <span
            class="font-code-inline text-[11px] {severityDeductions.critical > 0
              ? 'text-error'
              : 'text-tertiary'}"
          >
            {severityDeductions.critical > 0 ? `-${severityDeductions.critical} PTS` : "0 PTS"}
          </span>
        </div>
        <div class="my-3">
          <span
            class="text-2xl font-bold font-mono {criticalCount > 0
              ? 'text-error'
              : 'text-on-surface'}"
          >
            {criticalCount}
          </span>
        </div>
        <div
          class="text-[11px] font-label-sm flex items-center gap-1.5 {criticalCount > 0
            ? 'text-error'
            : 'text-outline'}"
        >
          <span
            class="w-1.5 h-1.5 rounded-full {criticalCount > 0
              ? 'bg-error animate-ping'
              : 'bg-outline'}"
          ></span>
          <span>{criticalCount > 0 ? "Action Required" : "All Clear"}</span>
        </div>
      </button>

      <!-- High -->
      <button
        type="button"
        aria-pressed={selectedSeverity === "high"}
        onclick={() => toggleSeverityFilter("high")}
        class="text-left bg-surface-container-low p-4 rounded-lg flex flex-col justify-between relative overflow-hidden border shadow-xs cursor-pointer transition-colors {selectedSeverity ===
        'high'
          ? 'border-primary-container ring-1 ring-primary-container/40'
          : 'border-surface-container-high hover:border-primary-container/60'}"
      >
        <div class="absolute top-0 left-0 w-full h-0.5 bg-primary-container"></div>
        <div class="flex items-center justify-between w-full font-label-sm text-primary-container">
          <span class="font-semibold tracking-wider text-[11px]">HIGH</span>
          <span class="font-code-inline text-[11px] font-medium">
            {severityDeductions.high > 0 ? `-${severityDeductions.high} PTS` : "0 PTS"}
          </span>
        </div>
        <div class="my-3">
          <span class="text-2xl font-bold text-primary-container font-mono">{highCount}</span>
        </div>
        <div
          class="text-[11px] font-label-sm text-primary-container flex items-center gap-1.5 font-medium"
        >
          <span
            class="w-1.5 h-1.5 rounded-full {highCount > 0
              ? 'bg-primary-container animate-pulse'
              : 'bg-outline'}"
          ></span>
          <span>{highCount > 0 ? "Action Required" : "All Clear"}</span>
        </div>
      </button>

      <!-- Medium -->
      <button
        type="button"
        aria-pressed={selectedSeverity === "medium"}
        onclick={() => toggleSeverityFilter("medium")}
        class="text-left bg-surface-container-low p-4 rounded-lg flex flex-col justify-between relative overflow-hidden border shadow-xs cursor-pointer transition-colors {selectedSeverity ===
        'medium'
          ? 'border-primary ring-1 ring-primary/40'
          : 'border-surface-container-high hover:border-primary/60'}"
      >
        <div class="absolute top-0 left-0 w-full h-0.5 bg-primary"></div>
        <div class="flex items-center justify-between w-full font-label-sm text-primary">
          <span class="font-semibold tracking-wider text-[11px]">MEDIUM</span>
          <span class="font-code-inline text-[11px] font-medium">
            {severityDeductions.medium > 0 ? `-${severityDeductions.medium} PTS` : "0 PTS"}
          </span>
        </div>
        <div class="my-3">
          <span class="text-2xl font-bold text-primary font-mono">{medCount}</span>
        </div>
        <div class="text-[11px] font-label-sm text-primary flex items-center gap-1.5">
          <span class="w-1.5 h-1.5 rounded-full {medCount > 0 ? 'bg-primary' : 'bg-outline'}"
          ></span>
          <span>{medCount > 0 ? "Attention" : "All Clear"}</span>
        </div>
      </button>

      <!-- Low -->
      <button
        type="button"
        aria-pressed={selectedSeverity === "low"}
        onclick={() => toggleSeverityFilter("low")}
        class="text-left bg-surface-container-low p-4 rounded-lg flex flex-col justify-between relative overflow-hidden border shadow-xs cursor-pointer transition-colors {selectedSeverity ===
        'low'
          ? 'border-secondary ring-1 ring-secondary/40'
          : 'border-surface-container-high hover:border-secondary/60'}"
      >
        <div class="absolute top-0 left-0 w-full h-0.5 bg-secondary"></div>
        <div class="flex items-center justify-between w-full font-label-sm text-secondary">
          <span class="font-semibold tracking-wider text-[11px]">LOW</span>
          <span class="font-code-inline text-[11px] font-medium">
            {severityDeductions.low > 0 ? `-${severityDeductions.low} PTS` : "0 PTS"}
          </span>
        </div>
        <div class="my-3">
          <span class="text-2xl font-bold text-secondary font-mono">{lowCount}</span>
        </div>
        <div class="text-[11px] font-label-sm text-secondary flex items-center gap-1.5">
          <span class="w-1.5 h-1.5 rounded-full {lowCount > 0 ? 'bg-secondary' : 'bg-outline'}"
          ></span>
          <span>{lowCount > 0 ? "Info" : "All Clear"}</span>
        </div>
      </button>

      <!-- Info -->
      <button
        type="button"
        aria-pressed={selectedSeverity === "info"}
        onclick={() => toggleSeverityFilter("info")}
        class="text-left bg-surface-container-low p-4 rounded-lg flex flex-col justify-between border shadow-xs cursor-pointer transition-colors {selectedSeverity ===
        'info'
          ? 'border-outline ring-1 ring-outline/40'
          : 'border-surface-container-high hover:border-outline/60'}"
      >
        <div class="flex items-center justify-between w-full font-label-sm text-outline">
          <span class="font-semibold tracking-wider text-[11px]">INFO</span>
          <span class="font-code-inline text-[11px]">
            {severityDeductions.info > 0 ? `-${severityDeductions.info} PTS` : "0 PTS"}
          </span>
        </div>
        <div class="my-3">
          <span class="text-2xl font-bold text-on-surface-variant font-mono">{infoCount}</span>
        </div>
        <div class="text-[11px] font-label-sm text-outline flex items-center gap-1.5">
          <span class="w-1.5 h-1.5 rounded-full bg-outline"></span>
          <span>Telemetry</span>
        </div>
      </button>
    </div>
  </section>

  <!-- INTERACTIVE AUDIT FINDINGS INSPECTOR -->
  <section class="flex flex-col gap-4">
    <!-- Filter Toolbar Controls -->
    <div
      class="bg-surface-container-low p-3 sm:p-3.5 rounded-lg flex flex-wrap items-center justify-between gap-3 border border-surface-container-high shadow-xs"
    >
      <!-- Monospace Search Query Input -->
      <div
        class="h-9.5 flex items-center gap-2.5 bg-surface-container-lowest px-3.5 rounded min-w-[240px] flex-1 border border-surface-container-high focus-within:border-outline focus-ring-within transition-colors"
      >
        <Search class="w-3.5 h-3.5 text-outline flex-shrink-0" aria-hidden="true" />
        <FormField label="Filter security findings" id="finding-search" visuallyHidden>
          {#snippet children(id)}
            <input
              {id}
              bind:value={searchQuery}
              placeholder="Filter by CVE, header, endpoint, vector..."
              type="text"
              class="bg-transparent border-0 font-mono text-xs text-on-surface w-full placeholder:text-outline"
            />
          {/snippet}
        </FormField>
        <span class="font-mono text-[10px] text-outline bg-surface-container px-1.5 py-0.5 rounded">
          /
        </span>
      </div>

      <!-- Triage Status Filter & Rules Manager -->
      <div class="flex items-center gap-1.5 font-mono text-xs flex-wrap">
        <button
          type="button"
          onclick={() => (triageFilter = "active")}
          class="h-9 px-3 rounded transition-colors cursor-pointer border {triageFilter === 'active'
            ? 'bg-on-surface text-surface-container-lowest border-on-surface font-bold'
            : 'bg-surface-container-lowest hover:bg-surface-container text-on-surface-variant border-surface-container-high'}"
        >
          Active ({activeFindings.length})
        </button>
        <button
          type="button"
          onclick={() => (triageFilter = "suppressed")}
          class="h-9 px-3 rounded transition-colors cursor-pointer border inline-flex items-center gap-1.5 {triageFilter ===
          'suppressed'
            ? 'bg-primary text-on-primary border-primary font-bold'
            : 'bg-surface-container-lowest hover:bg-surface-container text-on-surface-variant border-surface-container-high'}"
        >
          <EyeOff class="w-3 h-3" />
          <span>Suppressed ({suppressedCount})</span>
        </button>
        <button
          type="button"
          onclick={() => (triageFilter = "all")}
          class="h-9 px-3 rounded transition-colors cursor-pointer border {triageFilter === 'all'
            ? 'bg-surface-container-highest text-on-surface border-outline/50 font-bold'
            : 'bg-surface-container-lowest hover:bg-surface-container text-outline border-surface-container-high'}"
        >
          All ({report?.findings.length || 0})
        </button>

        {#if onDeleteTriageRule}
          <button
            type="button"
            onclick={() => (showRulesPanel = !showRulesPanel)}
            class="h-9 px-3 rounded transition-colors cursor-pointer border inline-flex items-center gap-1.5 {showRulesPanel
              ? 'bg-secondary/15 text-secondary border-secondary/40 font-bold'
              : 'bg-surface-container-lowest hover:bg-surface-container text-outline border-surface-container-high'}"
            title="Manage saved SQLite triage & suppression rules"
          >
            <Filter class="w-3 h-3" />
            <span>Rules ({triageRules.length})</span>
          </button>
        {/if}
      </div>

      <!-- Severity Filter Buttons -->
      <div class="flex items-center gap-1.5 font-mono text-xs flex-wrap">
        <button
          type="button"
          onclick={() => (selectedSeverity = "all")}
          class="h-9 px-3.5 rounded transition-colors cursor-pointer {selectedSeverity === 'all'
            ? 'bg-surface-container-highest text-on-surface font-bold'
            : 'bg-surface-container-lowest hover:bg-surface-container text-outline'}"
        >
          All ({triageScopedFindings.length})
        </button>
        <button
          type="button"
          onclick={() => (selectedSeverity = "critical")}
          class="h-9 px-3.5 rounded transition-colors cursor-pointer {selectedSeverity ===
          'critical'
            ? 'bg-error text-on-primary font-bold'
            : 'bg-surface-container-lowest hover:bg-surface-container text-error'}"
        >
          Critical ({criticalCount})
        </button>
        <button
          type="button"
          onclick={() => (selectedSeverity = "high")}
          class="h-9 px-3.5 rounded transition-colors cursor-pointer {selectedSeverity === 'high'
            ? 'bg-primary-container text-on-primary font-bold'
            : 'bg-surface-container-lowest hover:bg-surface-container text-primary-container'}"
        >
          High ({highCount})
        </button>
        <button
          type="button"
          onclick={() => (selectedSeverity = "medium")}
          class="h-9 px-3.5 rounded transition-colors cursor-pointer {selectedSeverity === 'medium'
            ? 'bg-primary text-on-primary font-bold'
            : 'bg-surface-container-lowest hover:bg-surface-container text-primary'}"
        >
          Med ({medCount})
        </button>
        <button
          type="button"
          onclick={() => (selectedSeverity = "low")}
          class="h-9 px-3.5 rounded transition-colors cursor-pointer {selectedSeverity === 'low'
            ? 'bg-secondary text-surface-container-lowest font-bold'
            : 'bg-surface-container-lowest hover:bg-surface-container text-secondary'}"
        >
          Low ({lowCount})
        </button>
        <button
          type="button"
          onclick={() => (selectedSeverity = "info")}
          class="h-9 px-3.5 rounded transition-colors cursor-pointer {selectedSeverity === 'info'
            ? 'bg-surface-container-highest text-on-surface font-bold'
            : 'bg-surface-container-lowest hover:bg-surface-container text-outline'}"
        >
          Info ({infoCount})
        </button>
      </div>

      <!-- OWASP Classification & Sort Dropdowns -->
      <div class="flex items-center gap-2.5">
        <FormField
          label="Category:"
          class="h-9 bg-surface-container-lowest px-3 rounded flex items-center gap-2 font-mono text-xs text-on-surface border border-surface-container-high focus-ring-within"
          labelClass="text-outline"
        >
          {#snippet children(id)}
            <select
              {id}
              bind:value={selectedCategory}
              class="bg-transparent border-0 text-on-surface font-mono text-xs cursor-pointer"
            >
              <option value="all">All</option>
              {#each CATEGORY_OPTIONS as category}
                <option value={category.value}>{category.label}</option>
              {/each}
            </select>
          {/snippet}
        </FormField>
        <FormField
          label="Sort:"
          class="h-9 bg-surface-container-lowest px-3 rounded flex items-center gap-2 font-mono text-xs text-on-surface border border-surface-container-high focus-ring-within"
          labelClass="text-outline"
        >
          {#snippet children(id)}
            <select
              {id}
              bind:value={sortFindingsBy}
              class="bg-transparent border-0 text-on-surface font-mono text-xs cursor-pointer"
            >
              <option value="severity">Severity</option>
              <option value="title">Title</option>
              <option value="category">Category</option>
            </select>
          {/snippet}
        </FormField>
      </div>
    </div>

    <!-- Saved Triage & Suppression Rules Panel -->
    {#if showRulesPanel}
      <div
        class="bg-surface-container-low border border-surface-container-high rounded-lg p-4 space-y-3 font-mono text-xs"
      >
        <div
          class="flex items-center justify-between border-b border-surface-container-high pb-2.5"
        >
          <div>
            <h3 class="font-bold text-on-surface uppercase tracking-wider text-xs">
              Saved Triage & Suppression Rules ({triageRules.length})
            </h3>
            <p class="text-[11px] text-outline mt-0.5 font-sans">
              Rules persist in SQLite and automatically apply to manual audits, batch scans, and
              Watchdog checks.
            </p>
          </div>
          <button
            type="button"
            onclick={() => (showRulesPanel = false)}
            class="p-1 text-outline hover:text-on-surface rounded cursor-pointer"
            aria-label="Close triage rules panel"
          >
            <X class="w-4 h-4" />
          </button>
        </div>

        {#if triageRules.length === 0}
          <p class="text-outline text-xs py-3 text-center">
            No triage rules saved yet. Expand any finding card below to mark it as False Positive,
            Accepted Risk, or Confirmed.
          </p>
        {:else}
          <div class="space-y-2 max-h-64 overflow-y-auto">
            {#each triageRules as rule (rule.id)}
              <div
                class="p-2.5 bg-surface-container-lowest border border-surface-container-high rounded flex items-center justify-between gap-3"
              >
                <div class="min-w-0 flex-1 space-y-1">
                  <div class="flex flex-wrap items-center gap-2">
                    <span
                      class="px-1.5 py-0.5 text-[10px] font-bold uppercase rounded border inline-flex items-center gap-1 {rule.host_scope ===
                      '*'
                        ? 'bg-primary/15 text-primary border-primary/40'
                        : 'bg-surface-container text-on-surface border-surface-container-high'}"
                    >
                      {#if rule.host_scope === "*"}
                        <Globe class="w-2.5 h-2.5" />
                        <span>ALL HOSTS (*)</span>
                      {:else}
                        <Server class="w-2.5 h-2.5" />
                        <span>{rule.host_scope}</span>
                      {/if}
                    </span>
                    <span class="font-bold text-on-surface text-xs">{rule.finding_id}</span>
                    <span
                      class="px-1.5 py-0.5 text-[10px] font-bold uppercase rounded bg-surface-container-highest text-on-surface-variant"
                    >
                      {TRIAGE_STATUS_LABELS[rule.status]}
                    </span>
                  </div>
                  {#if rule.note}
                    <p class="text-[11px] text-on-surface-variant font-sans truncate">
                      Note: {rule.note}
                    </p>
                  {/if}
                </div>
                {#if onDeleteTriageRule}
                  <button
                    type="button"
                    onclick={() => onDeleteTriageRule(rule.id)}
                    class="p-1.5 text-outline hover:text-error hover:bg-surface-container rounded transition-colors cursor-pointer shrink-0"
                    title="Delete rule and recalculate score"
                  >
                    <Trash2 class="w-3.5 h-3.5" />
                  </button>
                {/if}
              </div>
            {/each}
          </div>
        {/if}
      </div>
    {/if}

    <!-- Findings Card List -->
    <div class="flex flex-col gap-3">
      {#if report}
        {#if filteredFindings.length === 0}
          <div
            class="p-12 text-center bg-surface-container-low rounded border border-surface-container-high text-outline font-mono"
          >
            <CheckCircle2 class="w-8 h-8 text-tertiary mx-auto mb-2 opacity-80" />
            <p class="font-bold text-on-surface">
              {#if triageFilter === "active" && suppressedCount > 0 && selectedSeverity === "all" && selectedCategory === "all" && !searchQuery.trim()}
                All findings on this target are currently suppressed.
              {:else if triageFilter === "suppressed" && suppressedCount === 0}
                No suppressed findings for this scan.
              {:else}
                No findings match active filter.
              {/if}
            </p>
            <p class="text-xs mt-1 text-outline">
              {#if triageFilter === "active" && suppressedCount > 0}
                Switch to Suppressed ({suppressedCount}) or All to inspect or restore triaged
                findings.
              {:else}
                Adjust triage, severity, or category selectors to view other security telemetry.
              {/if}
            </p>
          </div>
        {:else}
          {#each filteredFindings as finding (finding.id)}
            <FindingCard
              {finding}
              targetUrl={report.target_url}
              matchedRule={finding.triage_rule_id
                ? (ruleMap.get(finding.triage_rule_id) ?? null)
                : null}
              {onTriageChange}
            />
          {/each}
        {/if}
      {:else}
        <div
          class="p-12 text-center bg-surface-container-low rounded border border-surface-container-high text-outline font-mono"
        >
          <ShieldAlert class="w-10 h-10 text-outline mx-auto mb-3 opacity-60" />
          <p class="font-bold text-on-surface">No Active Target Audited</p>
          <p class="text-xs mt-1 text-outline">
            Enter a target URL above and initiate an audit to view live security findings.
          </p>
        </div>
      {/if}
    </div>
  </section>
</div>
