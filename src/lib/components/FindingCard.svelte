<script lang="ts">
  import {
    CATEGORY_LABELS,
    TRIAGE_STATUS_LABELS,
    isSuppressedStatus,
    type Finding,
    type TriageChangePayload,
    type TriageRule,
    type TriageStatus,
  } from "$lib/types";
  import SeverityBadge from "./SeverityBadge.svelte";
  import {
    ChevronDown,
    ChevronUp,
    Sparkles,
    Copy,
    Check,
    ExternalLink,
    EyeOff,
    Globe,
    Server,
    MessageSquare,
    RotateCcw,
    Save,
  } from "lucide-svelte";

  let {
    finding,
    targetUrl = "",
    matchedRule = null,
    onTriageChange,
  }: {
    finding: Finding;
    targetUrl?: string;
    matchedRule?: TriageRule | null;
    onTriageChange?: (payload: TriageChangePayload) => Promise<void> | void;
  } = $props();

  let expanded = $state(false);
  let copiedRepro = $state(false);
  let copiedEvidence = $state(false);
  let copiedRemediationText = $state(false);
  let copiedAiPrompt = $state(false);

  let selectedStatus = $state<TriageStatus>("open");
  let selectedScope = $state<"host" | "global">("host");
  let noteInput = $state("");
  let isSavingTriage = $state(false);

  $effect(() => {
    selectedStatus = finding.triage_status ?? "open";
    noteInput = finding.triage_note ?? "";
    selectedScope = matchedRule?.host_scope === "*" ? "global" : "host";
  });

  const currentStatus = $derived<TriageStatus>(finding.triage_status ?? "open");
  const suppressed = $derived(isSuppressedStatus(currentStatus));

  const normalizedHostLabel = $derived.by(() => {
    const raw = targetUrl?.trim();
    if (!raw) return "this host";
    try {
      const parsed = new URL(raw.includes("://") ? raw : `https://${raw}`);
      const port =
        parsed.port && parsed.port !== "80" && parsed.port !== "443" ? `:${parsed.port}` : "";
      return `${parsed.hostname.toLowerCase()}${port}`;
    } catch {
      return raw.replace(/^https?:\/\//i, "").split("/")[0] || "this host";
    }
  });

  const triageStatusOptions: { value: TriageStatus; label: string }[] = [
    { value: "open", label: "Open" },
    { value: "confirmed", label: "Confirmed" },
    { value: "false_positive", label: "False Positive" },
    { value: "accepted_risk", label: "Accepted Risk" },
  ];

  const triageBadgeStyles: Record<TriageStatus, string> = {
    open: "",
    confirmed: "bg-secondary/15 text-secondary border-secondary/40",
    false_positive: "bg-surface-container-highest text-on-surface-variant border-outline/40",
    accepted_risk: "bg-primary/15 text-primary border-primary/40",
  };

  async function handleSaveTriage(e: MouseEvent) {
    e.stopPropagation();
    if (!onTriageChange || isSavingTriage) return;
    isSavingTriage = true;
    try {
      await onTriageChange({
        findingId: finding.id,
        status: selectedStatus,
        scope: selectedScope,
        note: noteInput.trim(),
      });
    } finally {
      isSavingTriage = false;
    }
  }

  const sanitizedTargetUrl = $derived.by(() => {
    const raw = targetUrl?.trim() || "https://target.endpoint";
    return raw.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
  });

  const reproCommand = $derived.by(() => {
    if (finding.repro_command?.trim()) {
      return finding.repro_command.trim();
    }
    return `curl -i -s -k -X GET "${sanitizedTargetUrl}"`;
  });

  const validReferences = $derived(
    (finding.references || []).filter(
      (ref) => ref.startsWith("https://") || ref.startsWith("http://")
    )
  );

  function toggle() {
    expanded = !expanded;
  }

  async function copyRepro(e: MouseEvent) {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(reproCommand);
      copiedRepro = true;
      setTimeout(() => (copiedRepro = false), 2000);
    } catch {}
  }

  async function copyEvidence(e: MouseEvent) {
    e.stopPropagation();
    if (!finding.evidence) return;
    try {
      await navigator.clipboard.writeText(finding.evidence);
      copiedEvidence = true;
      setTimeout(() => (copiedEvidence = false), 2000);
    } catch {}
  }

  async function copyRemediation(e: MouseEvent) {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(finding.remediation);
      copiedRemediationText = true;
      setTimeout(() => (copiedRemediationText = false), 2000);
    } catch {}
  }

  async function copyAiPrompt(e: MouseEvent) {
    e.stopPropagation();
    const promptText = `Fix this vulnerability in my application:\n\nTitle: ${finding.title}\nSeverity: ${finding.severity.toUpperCase()}\nOWASP: ${finding.owasp_category}\n${finding.cve_id ? `CVE: ${finding.cve_id}\n` : ""}\nDescription:\n${finding.description}\n\nEvidence:\n${finding.evidence || "Not available"}\n\nRecommended Remediation:\n${finding.remediation}\n\nPlease generate the exact configuration or code patch required to resolve this security issue.`;
    try {
      await navigator.clipboard.writeText(promptText);
      copiedAiPrompt = true;
      setTimeout(() => (copiedAiPrompt = false), 2000);
    } catch {}
  }

  const severityBorders: Record<string, string> = {
    critical: "border-l-error",
    high: "border-l-primary-container",
    medium: "border-l-primary",
    low: "border-l-secondary",
    info: "border-l-outline",
  };
</script>

<article
  class="bg-surface-container-low border border-surface-container-high border-l-4 {suppressed
    ? 'border-l-outline opacity-80'
    : severityBorders[finding.severity] ||
      'border-l-surface-container-high'} rounded-lg transition-colors overflow-hidden shadow-2xs"
>
  <!-- Card Header Row -->
  <button
    type="button"
    class="w-full text-left px-4 py-3 flex items-center justify-between gap-3 cursor-pointer select-none focus-ring-inset hover:bg-surface-container/60 transition-colors"
    onclick={toggle}
  >
    <div class="flex items-center gap-2.5 min-w-0 flex-1">
      <SeverityBadge severity={finding.severity} />
      <span
        class="font-bold text-xs md:text-sm font-mono tracking-tight truncate {suppressed
          ? 'text-on-surface-variant line-through decoration-outline/60'
          : 'text-on-surface'}"
      >
        {finding.title}
      </span>
      {#if currentStatus !== "open"}
        <span
          class="px-2 py-0.5 text-[10px] font-mono font-bold border rounded uppercase shrink-0 inline-flex items-center gap-1 {triageBadgeStyles[
            currentStatus
          ]}"
        >
          {#if suppressed}
            <EyeOff class="w-2.5 h-2.5" />
          {/if}
          <span>{TRIAGE_STATUS_LABELS[currentStatus]}</span>
        </span>
      {/if}
      {#if finding.triage_note}
        <span
          class="hidden lg:inline-flex items-center gap-1 px-1.5 py-0.5 text-[10px] font-mono text-outline bg-surface-container-lowest border border-surface-container-high rounded truncate max-w-[200px]"
          title={finding.triage_note}
        >
          <MessageSquare class="w-2.5 h-2.5 shrink-0" />
          <span class="truncate">{finding.triage_note}</span>
        </span>
      {/if}
      {#if finding.cve_id}
        <span
          class="px-2 py-0.5 text-[10px] font-mono font-bold bg-secondary/10 text-secondary border border-secondary/30 rounded uppercase shrink-0"
        >
          {finding.cve_id}
        </span>
      {/if}
    </div>

    <div class="flex items-center gap-3 font-mono text-xs flex-shrink-0">
      {#if finding.cvss_score != null}
        <span class="font-bold text-primary text-xs">
          CVSS {finding.cvss_score.toFixed(1)}
        </span>
      {/if}
      <span
        class="text-[10px] text-on-surface-variant font-semibold hidden md:inline-block px-2 py-0.5 bg-surface-container-lowest border border-surface-container-high rounded uppercase tracking-wider"
      >
        {CATEGORY_LABELS[finding.category]}
      </span>
      <span
        class="text-[10px] text-outline font-semibold hidden sm:inline-block px-2 py-0.5 bg-surface-container-lowest border border-surface-container-high rounded uppercase tracking-wider"
      >
        {finding.owasp_category}
      </span>
      <div class="text-outline p-0.5 hover:text-on-surface transition-colors">
        {#if expanded}
          <ChevronUp class="w-4 h-4 text-on-surface" />
        {:else}
          <ChevronDown class="w-4 h-4" />
        {/if}
      </div>
    </div>
  </button>

  <!-- Expanded Section -->
  {#if expanded}
    <div
      class="p-4 sm:p-5 border-t border-surface-container-high space-y-4 bg-surface-container-lowest"
    >
      {#if onTriageChange}
        <!-- Inline Triage & Suppression Rule Controls -->
        <div
          class="bg-surface-container-low border border-surface-container-high rounded-lg p-3.5 space-y-3 font-mono text-xs"
        >
          <div class="flex flex-wrap items-center justify-between gap-2">
            <div class="flex items-center gap-2">
              <span class="text-[10px] font-bold uppercase tracking-wider text-outline">
                Triage Status
              </span>
              <span
                class="text-[10px] text-outline/80 bg-surface-container-lowest px-1.5 py-0.5 rounded border border-surface-container-high"
              >
                Rule ID: {finding.id}
              </span>
            </div>

            <!-- Explicit Scope Toggle -->
            <div class="flex items-center gap-1.5">
              <span class="text-[10px] uppercase tracking-wider text-outline">Scope:</span>
              <button
                type="button"
                onclick={() => (selectedScope = "host")}
                class="px-2 py-1 rounded text-[10px] font-bold uppercase inline-flex items-center gap-1 border transition-colors cursor-pointer {selectedScope ===
                'host'
                  ? 'bg-surface-container-highest text-on-surface border-outline/50'
                  : 'bg-surface-container-lowest text-outline border-surface-container-high hover:text-on-surface'}"
                title="Apply rule only to {normalizedHostLabel}"
              >
                <Server class="w-2.5 h-2.5" />
                <span>This Host ({normalizedHostLabel})</span>
              </button>
              <button
                type="button"
                onclick={() => (selectedScope = "global")}
                class="px-2 py-1 rounded text-[10px] font-bold uppercase inline-flex items-center gap-1 border transition-colors cursor-pointer {selectedScope ===
                'global'
                  ? 'bg-primary/15 text-primary border-primary/40'
                  : 'bg-surface-container-lowest text-outline border-surface-container-high hover:text-on-surface'}"
                title="Explicitly apply rule across all scanned hosts (*)"
              >
                <Globe class="w-2.5 h-2.5" />
                <span>All Hosts (*)</span>
              </button>
            </div>
          </div>

          <!-- Status Selector Pills -->
          <div class="flex flex-wrap items-center gap-1.5">
            {#each triageStatusOptions as opt}
              <button
                type="button"
                onclick={() => (selectedStatus = opt.value)}
                class="px-2.5 py-1.5 rounded text-[11px] font-bold uppercase border transition-colors cursor-pointer {selectedStatus ===
                opt.value
                  ? opt.value === 'false_positive' || opt.value === 'accepted_risk'
                    ? 'bg-primary text-on-primary border-primary'
                    : opt.value === 'confirmed'
                      ? 'bg-secondary text-surface-container-lowest border-secondary'
                      : 'bg-on-surface text-surface-container-lowest border-on-surface'
                  : 'bg-surface-container-lowest text-on-surface-variant border-surface-container-high hover:border-outline'}"
              >
                {opt.label}
              </button>
            {/each}
          </div>

          <!-- Analyst Note + Save Row -->
          <div class="flex flex-col sm:flex-row items-stretch sm:items-center gap-2">
            <input
              type="text"
              bind:value={noteInput}
              placeholder="Add analyst note or suppression reason (optional)..."
              class="flex-1 h-8.5 px-3 rounded bg-surface-container-lowest border border-surface-container-high focus:border-outline outline-none text-xs text-on-surface placeholder:text-outline font-sans"
            />
            <button
              type="button"
              disabled={isSavingTriage}
              onclick={handleSaveTriage}
              class="h-8.5 px-3.5 rounded font-mono text-[11px] font-bold uppercase inline-flex items-center justify-center gap-1.5 cursor-pointer transition-colors disabled:opacity-50 shrink-0 {selectedStatus ===
              'open'
                ? 'bg-surface-container-highest hover:bg-surface-container text-on-surface border border-outline/40'
                : 'bg-on-surface hover:bg-surface-bright text-surface-container-lowest hover:text-on-surface'}"
            >
              {#if selectedStatus === "open"}
                <RotateCcw class="w-3 h-3" />
                <span>{isSavingTriage ? "Updating..." : "Restore Open"}</span>
              {:else}
                <Save class="w-3 h-3" />
                <span>{isSavingTriage ? "Saving..." : "Save Rule"}</span>
              {/if}
            </button>
          </div>

          {#if selectedScope === "global" && selectedStatus !== "open"}
            <p class="text-[10px] text-primary">
              Global wildcard (*) rules apply to all hosts scanned in VulnRadar. Use "This Host" for
              host-specific exceptions.
            </p>
          {/if}
        </div>
      {/if}

      <p class="text-xs text-on-surface-variant leading-relaxed font-sans">
        {finding.description}
      </p>

      <div class="grid grid-cols-1 lg:grid-cols-12 gap-4 pt-1">
        <!-- Left Column: Proof of Concept Probe & Evidence -->
        <div class="lg:col-span-6 flex flex-col gap-2.5">
          <div class="flex items-center justify-between text-[11px] font-mono text-outline">
            <span class="uppercase tracking-wider font-bold">Proof of Concept Probe</span>
            <button
              type="button"
              onclick={copyRepro}
              class="text-secondary hover:underline flex items-center gap-1.5 font-mono text-[10px] font-bold uppercase cursor-pointer"
            >
              {#if copiedRepro}
                <Check class="w-3 h-3 text-tertiary" />
                <span>COPIED REPRO</span>
              {:else}
                <Copy class="w-3 h-3" />
                <span>COPY REPRO</span>
              {/if}
            </button>
          </div>

          <div
            class="bg-surface-container-low border border-surface-container-high rounded p-3 font-mono text-xs text-on-surface overflow-x-auto leading-relaxed select-text"
          >
            <span class="text-outline"># Diagnostic Security Assessment</span>
            <div class="text-on-surface mt-1 break-all">
              {reproCommand}
            </div>
          </div>

          <div class="flex items-center justify-between text-[11px] font-mono text-outline mt-1">
            <span class="text-[10px] uppercase tracking-wider font-bold">
              Server Response Evidence
            </span>
            {#if finding.evidence}
              <button
                type="button"
                onclick={copyEvidence}
                class="text-secondary hover:underline flex items-center gap-1.5 font-mono text-[10px] font-bold uppercase cursor-pointer"
              >
                {#if copiedEvidence}
                  <Check class="w-3 h-3 text-tertiary" />
                  <span>COPIED EVIDENCE</span>
                {:else}
                  <Copy class="w-3 h-3" />
                  <span>COPY EVIDENCE</span>
                {/if}
              </button>
            {/if}
          </div>
          <div
            class="bg-surface-container-low border border-surface-container-high rounded p-3 font-mono text-xs text-error overflow-x-auto leading-relaxed select-text max-h-48"
          >
            {#if finding.evidence}
              <pre class="whitespace-pre-wrap break-all font-mono"><code>{finding.evidence}</code
                ></pre>
            {:else}
              <span class="text-outline">
                No explicit payload evidence string recorded for this finding.
              </span>
            {/if}
          </div>

          {#if validReferences.length > 0}
            <div class="flex flex-col gap-1.5 mt-1">
              <span class="text-[10px] font-mono text-outline uppercase tracking-wider font-bold">
                References
              </span>
              <div class="flex flex-col gap-1">
                {#each validReferences as ref}
                  <a
                    href={ref}
                    target="_blank"
                    rel="noopener noreferrer"
                    class="inline-flex items-center gap-1.5 text-[11px] font-mono text-secondary hover:underline break-all"
                  >
                    <ExternalLink class="w-3 h-3 flex-shrink-0" />
                    <span>{ref}</span>
                  </a>
                {/each}
              </div>
            </div>
          {/if}
        </div>

        <!-- Right Column: Remediation Blueprint & Configuration Patch -->
        <div
          class="lg:col-span-6 flex flex-col justify-between gap-3 bg-surface-container-low p-4 rounded-lg border border-surface-container-high"
        >
          <div class="flex flex-col gap-2.5">
            <div class="flex items-center justify-between">
              <span
                class="text-[11px] font-mono text-on-surface font-bold uppercase tracking-wider"
              >
                Remediation Blueprint
              </span>
              <span
                class="px-2 py-0.5 text-[9px] font-mono bg-tertiary/10 text-tertiary border border-tertiary/30 rounded uppercase font-bold"
              >
                Safe Configuration Patch
              </span>
            </div>

            <!-- Impact Summary -->
            <div
              class="text-[11px] font-sans text-on-surface-variant leading-relaxed bg-error/5 border border-error/20 rounded p-2.5"
            >
              <strong class="font-mono text-[10px] uppercase block mb-1 text-error">
                Security Impact:
              </strong>
              {finding.impact}
            </div>

            <!-- Remediation Directive Code Block -->
            <div class="flex flex-col gap-1.5 mt-1">
              <span class="font-mono text-[10px] text-outline uppercase font-bold">
                Security Remediation Directive
              </span>
              <div
                class="bg-surface-container-lowest border border-surface-container-high rounded p-3 font-mono text-xs text-tertiary overflow-x-auto leading-relaxed select-text max-h-40"
              >
                <pre class="whitespace-pre-wrap break-all"><code>{finding.remediation}</code></pre>
              </div>
            </div>
          </div>

          <!-- Bottom Action Buttons in Blueprint -->
          <div
            class="flex items-center justify-between pt-2.5 border-t border-surface-container-high"
          >
            <button
              type="button"
              onclick={copyAiPrompt}
              class="px-3 py-1.5 bg-secondary/10 hover:bg-secondary/20 text-secondary border border-secondary/30 rounded text-[10px] font-mono font-bold uppercase flex items-center gap-1.5 cursor-pointer transition-colors"
            >
              <Sparkles class="w-3 h-3 text-secondary" />
              <span>{copiedAiPrompt ? "Copied AI Prompt!" : "Generate AI Fix Prompt"}</span>
            </button>

            <button
              type="button"
              onclick={copyRemediation}
              class="text-outline hover:text-on-surface text-[10px] font-mono uppercase font-bold cursor-pointer transition-colors"
            >
              {copiedRemediationText ? "Copied Patch!" : "Copy Directive"}
            </button>
          </div>
        </div>
      </div>
    </div>
  {/if}
</article>
