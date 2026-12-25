<script lang="ts">
  import { onMount } from "svelte";
  import type { ScanOptions, WordlistConfig, WordlistRecord } from "$lib/types";
  import { fetchWordlistsFromBackend, WORDLIST_PRESETS } from "$lib/wordlists";
  import FormField from "./ui/FormField.svelte";
  import IconButton from "./ui/IconButton.svelte";
  import {
    Sliders,
    Database,
    Plus,
    Trash2,
    RotateCw,
    AlertTriangle,
    ShieldCheck,
    Sparkles,
    ExternalLink,
    ArrowLeft,
    ArrowUpRight,
    Radar,
    FolderSearch,
    Activity,
    History,
    Keyboard,
    AlertTriangle,
  } from "lucide-svelte";

  type SettingsTab = "params" | "data" | "updates";

  const DEFAULT_WORDLIST_CONFIG: WordlistConfig = {
    selectedIds: ["common_paths", "sensitive_files", "api_documentation"],
    customPaths: [],
    activePreset: "balanced",
  };

  let {
    activeTab = "params",
    options,
    monitorsCount = 0,
    historyCount = 0,
    hasUpdateAvailable = false,
    updateVersion = "",
    currentVersion = "1.5.2",
    onCheckUpdates,
    onApplyOptions,
    onClearHistory,
    onNavigateWorkspace,
    onOpenShortcuts,
    onDirtyChange,
    onClose,
  }: {
    activeTab?: SettingsTab;
    options: ScanOptions;
    monitorsCount?: number;
    historyCount?: number;
    hasUpdateAvailable?: boolean;
    updateVersion?: string;
    currentVersion?: string;
    onCheckUpdates?: () => void;
    onApplyOptions?: (newOptions: ScanOptions) => void;
    onClearHistory?: () => void;
    onNavigateWorkspace?: (ws: "ports" | "paths" | "watchdog" | "history") => void;
    onOpenShortcuts?: () => void;
    onDirtyChange?: (dirty: boolean) => void;
    onClose?: () => void;
  } = $props();

  let currentTab = $state<SettingsTab>("params");
  let builtinWordlists = $state<WordlistRecord[]>([]);

  onMount(async () => {
    try {
      const records = await fetchWordlistsFromBackend();
      builtinWordlists = records.filter((w) => !w.is_custom);
    } catch {
      builtinWordlists = [];
    }
  });

  $effect(() => {
    if (activeTab) {
      currentTab = activeTab;
    }
  });

  // --- Scan Parameters Local State ---
  let headerRows = $state<{ key: string; value: string }[]>([{ key: "", value: "" }]);
  let userAgentInput = $state("");
  let timeoutSeconds = $state(15);
  let includeSubdomains = $state<boolean>(true);
  let allowInsecureTls = $state<boolean>(false);
  let wordlistConfig = $state<WordlistConfig>({
    selectedIds: [...DEFAULT_WORDLIST_CONFIG.selectedIds],
    customPaths: [...DEFAULT_WORDLIST_CONFIG.customPaths],
    activePreset: DEFAULT_WORDLIST_CONFIG.activePreset,
  });

  function loadFromOptions(opts: ScanOptions | undefined) {
    headerRows =
      opts?.custom_headers && opts.custom_headers.length > 0
        ? opts.custom_headers.map(([key, value]) => ({ key, value }))
        : [{ key: "", value: "" }];
    userAgentInput = opts?.user_agent || "";
    timeoutSeconds = opts?.timeout_seconds ?? 15;
    includeSubdomains = opts?.include_subdomains ?? true;
    allowInsecureTls = opts?.allow_insecure_tls ?? false;
    wordlistConfig = opts?.wordlist_config
      ? {
          selectedIds: [...opts.wordlist_config.selectedIds],
          customPaths: [...opts.wordlist_config.customPaths],
          activePreset: opts.wordlist_config.activePreset,
        }
      : {
          selectedIds: [...DEFAULT_WORDLIST_CONFIG.selectedIds],
          customPaths: [...DEFAULT_WORDLIST_CONFIG.customPaths],
          activePreset: DEFAULT_WORDLIST_CONFIG.activePreset,
        };
  }

  let initialized = $state(false);
  $effect(() => {
    if (options && !initialized) {
      loadFromOptions(options);
      initialized = true;
    }
  });

  function normalizeHeaders(rows: { key: string; value: string }[]): [string, string][] {
    return rows
      .filter((r) => r.key.trim().length > 0)
      .map((r) => [r.key.trim(), r.value.trim()] as [string, string]);
  }

  function serializeState(
    headers: [string, string][],
    ua: string,
    timeout: number,
    subdomains: boolean,
    insecureTls: boolean,
    wl: WordlistConfig
  ): string {
    return JSON.stringify({
      headers,
      ua: ua.trim(),
      timeout: Number(timeout) || 15,
      subdomains,
      insecureTls,
      selectedIds: [...wl.selectedIds].sort(),
      customPaths: [...wl.customPaths],
      activePreset: wl.activePreset,
    });
  }

  const savedSnapshot = $derived(
    serializeState(
      options?.custom_headers ?? [],
      options?.user_agent ?? "",
      options?.timeout_seconds ?? 15,
      options?.include_subdomains ?? true,
      options?.allow_insecure_tls ?? false,
      options?.wordlist_config ?? DEFAULT_WORDLIST_CONFIG
    )
  );

  const currentSnapshot = $derived(
    serializeState(
      normalizeHeaders(headerRows),
      userAgentInput,
      timeoutSeconds,
      includeSubdomains,
      allowInsecureTls,
      wordlistConfig
    )
  );

  const isDirty = $derived(initialized && currentSnapshot !== savedSnapshot);

  $effect(() => {
    onDirtyChange?.(isDirty);
  });

  function addHeaderRow() {
    headerRows = [...headerRows, { key: "", value: "" }];
  }

  function removeHeaderRow(index: number) {
    headerRows = headerRows.filter((_, i) => i !== index);
    if (headerRows.length === 0) {
      headerRows = [{ key: "", value: "" }];
    }
  }

  function applyWordlistPreset(presetId: string) {
    const preset = WORDLIST_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    wordlistConfig = {
      ...wordlistConfig,
      activePreset: preset.id,
      selectedIds: [...preset.selectedIds],
    };
  }

  function toggleWordlistId(id: string) {
    const exists = wordlistConfig.selectedIds.includes(id);
    const nextIds = exists
      ? wordlistConfig.selectedIds.filter((item) => item !== id)
      : [...wordlistConfig.selectedIds, id];
    const matchedPreset = WORDLIST_PRESETS.find(
      (p) =>
        p.selectedIds.length === nextIds.length &&
        p.selectedIds.every((pid) => nextIds.includes(pid))
    );
    wordlistConfig = {
      ...wordlistConfig,
      selectedIds: nextIds,
      activePreset: matchedPreset ? matchedPreset.id : "custom",
    };
  }

  function handleDiscardChanges() {
    loadFromOptions(options);
  }

  function handleSaveParameters() {
    const validHeaders = normalizeHeaders(headerRows);

    const newOptions: ScanOptions = {
      ...options,
      custom_headers: validHeaders.length > 0 ? validHeaders : undefined,
      user_agent: userAgentInput.trim() ? userAgentInput.trim() : undefined,
      timeout_seconds: Number(timeoutSeconds) || 15,
      include_subdomains: includeSubdomains,
      allow_insecure_tls: allowInsecureTls,
      wordlist_config: {
        selectedIds: [...wordlistConfig.selectedIds],
        customPaths: [...wordlistConfig.customPaths],
        activePreset: wordlistConfig.activePreset,
      },
    };

    onApplyOptions?.(newOptions);
  }

  const hasCustomParams = $derived(
    !!(
      headerRows.filter((r) => r.key.trim().length > 0).length > 0 ||
      userAgentInput.trim() ||
      timeoutSeconds !== 15 ||
      includeSubdomains === false ||
      allowInsecureTls === true
    )
  );

  const quickLinks: {
    id: "ports" | "paths" | "watchdog" | "history";
    title: string;
    subtitle: string;
    badge: string;
    icon: typeof Radar;
  }[] = [
    {
      id: "ports",
      title: "Port Matrix",
      subtitle: "Configure TCP port profiles and run network scans",
      badge: "02/PORTS",
      icon: Radar,
    },
    {
      id: "paths",
      title: "Path Radar & Wordlists",
      subtitle: "Manage custom wordlists and probe exposed paths",
      badge: "04/PATHS",
      icon: FolderSearch,
    },
    {
      id: "watchdog",
      title: "Watchdog Monitor",
      subtitle: "Schedule recurring checks and score alerts",
      badge: "06/WATCHDOG",
      icon: Activity,
    },
    {
      id: "history",
      title: "Scan History",
      subtitle: "Browse, reload, or remove saved scan reports",
      badge: "07/LOGS",
      icon: History,
    },
  ];
</script>

<div class="flex flex-col w-full max-w-7xl mx-auto pb-10 animate-fade-in flex-1">
  <!-- Top Workspace Header -->
  <section
    class="bg-surface-container rounded-t-lg p-4 sm:p-5 flex items-center justify-between border border-surface-container-high border-b-0 shadow-xs"
  >
    <div class="flex items-center gap-3">
      <div
        class="w-9 h-9 rounded bg-surface-container-lowest border border-surface-container-high flex items-center justify-center text-primary shrink-0"
      >
        <Sliders class="w-4 h-4" />
      </div>
      <div>
        <div class="flex items-center gap-2">
          <h2 class="text-sm font-black text-on-surface uppercase tracking-tight font-mono">
            Settings & Engine Configuration
          </h2>
          {#if isDirty}
            <span
              class="px-1.5 py-0.5 text-[10px] bg-amber-500/15 text-amber-400 rounded font-mono border border-amber-500/30 uppercase font-bold"
            >
              Unsaved
            </span>
          {/if}
        </div>
        <p class="text-xs text-outline font-mono mt-0.5">
          Configure global scan parameters, storage preferences, and software updates
        </p>
      </div>
    </div>

    <div class="flex items-center gap-2 shrink-0">
      {#if onOpenShortcuts}
        <button
          type="button"
          onclick={onOpenShortcuts}
          class="h-8 px-2.5 rounded bg-surface-container-lowest hover:bg-surface-container-high border border-surface-container-high text-xs font-mono font-bold uppercase text-outline hover:text-on-surface transition-colors cursor-pointer flex items-center gap-1.5"
          title="View keyboard shortcuts (?)"
        >
          <Keyboard class="w-3.5 h-3.5" />
          <span class="hidden sm:inline">Shortcuts</span>
          <kbd class="text-[10px] opacity-70">?</kbd>
        </button>
      {/if}
      {#if onClose}
        <button
          type="button"
          onclick={onClose}
          class="h-8 px-3 rounded bg-surface-container-lowest hover:bg-surface-container-high border border-surface-container-high text-xs font-mono font-bold uppercase text-outline hover:text-on-surface transition-colors cursor-pointer flex items-center gap-1.5"
          title="Return to primary audit workspace"
        >
          <ArrowLeft class="w-3.5 h-3.5" />
          <span class="hidden sm:inline">Back to Audit</span>
        </button>
      {/if}
    </div>
  </section>

  <!-- Main Dual-Pane Container -->
  <div
    class="flex-1 flex flex-col md:flex-row min-h-[600px] bg-surface-container-low border border-surface-container-high rounded-b-lg overflow-hidden shadow-sm"
  >
    <!-- Left Navigation Rail (Global Configuration Only) -->
    <nav
      aria-label="Settings sections"
      class="w-full md:w-56 bg-surface-container border-b md:border-b-0 md:border-r border-surface-container-high p-3 flex md:flex-col gap-1 overflow-x-auto md:overflow-y-auto shrink-0 font-mono"
    >
      <button
        type="button"
        onclick={() => (currentTab = "params")}
        class="px-3 py-2 rounded text-xs font-bold uppercase flex items-center justify-between transition-colors cursor-pointer whitespace-nowrap {currentTab ===
        'params'
          ? 'bg-on-surface text-surface-container-lowest font-black'
          : 'text-outline hover:text-on-surface hover:bg-surface-container-highest'}"
      >
        <div class="flex items-center gap-2.5">
          <Sliders class="w-3.5 h-3.5" />
          <span>01/PARAMETERS</span>
        </div>
        {#if isDirty}
          <span class="w-1.5 h-1.5 rounded-full bg-amber-400" title="Unsaved changes"></span>
        {:else if hasCustomParams}
          <span class="w-1.5 h-1.5 rounded-full bg-primary" title="Custom parameters active"></span>
        {/if}
      </button>

      <button
        type="button"
        onclick={() => (currentTab = "data")}
        class="px-3 py-2 rounded text-xs font-bold uppercase flex items-center justify-between transition-colors cursor-pointer whitespace-nowrap {currentTab ===
        'data'
          ? 'bg-on-surface text-surface-container-lowest font-black'
          : 'text-outline hover:text-on-surface hover:bg-surface-container-highest'}"
      >
        <div class="flex items-center gap-2.5">
          <Database class="w-3.5 h-3.5" />
          <span>02/STORAGE & ABOUT</span>
        </div>
        {#if historyCount > 0}
          <span class="text-[10px] font-mono opacity-80">{historyCount}</span>
        {/if}
      </button>

      <button
        type="button"
        onclick={() => (currentTab = "updates")}
        class="px-3 py-2 rounded text-xs font-bold uppercase flex items-center justify-between transition-colors cursor-pointer whitespace-nowrap {currentTab ===
        'updates'
          ? 'bg-on-surface text-surface-container-lowest font-black'
          : 'text-outline hover:text-on-surface hover:bg-surface-container-highest'}"
      >
        <div class="flex items-center gap-2.5">
          <Sparkles class="w-3.5 h-3.5 text-primary" />
          <span>03/UPDATES</span>
        </div>
        {#if hasUpdateAvailable}
          <span class="w-2 h-2 rounded-full bg-primary animate-pulse" title="Update available"
          ></span>
        {/if}
      </button>
    </nav>

    <!-- Right Expansive Content Workspace -->
    <div class="flex-1 min-w-0 flex flex-col bg-surface-container-lowest overflow-hidden">
      <div class="flex-1 overflow-y-auto p-5 sm:p-6 md:p-8 space-y-8">
        <!-- 01/PARAMETERS TAB -->
        {#if currentTab === "params"}
          <div class="space-y-6 animate-fade-in">
            <div>
              <h3 class="text-sm font-bold text-on-surface font-mono uppercase tracking-tight">
                Scan Reconnaissance & Request Parameters
              </h3>
              <p class="text-xs text-outline mt-0.5 font-mono">
                Configure HTTP injection headers, client identity, timeout limits, subdomain scope,
                and endpoint wordlist presets.
              </p>
            </div>

            <!-- Custom Headers Section -->
            <div class="space-y-3">
              <div class="flex items-center justify-between">
                <span class="text-xs font-bold uppercase tracking-wider text-outline font-mono">
                  Custom Request Headers & Auth Tokens
                </span>
                <button
                  type="button"
                  onclick={addHeaderRow}
                  class="px-2.5 py-1 bg-surface-container hover:bg-surface-container-highest text-on-surface rounded text-xs font-mono font-bold uppercase flex items-center gap-1.5 transition-colors cursor-pointer border border-surface-container-high"
                >
                  <Plus class="w-3.5 h-3.5" />
                  <span>Add Header</span>
                </button>
              </div>

              <div class="space-y-2">
                {#each headerRows as row, i}
                  <div class="flex items-center gap-2.5">
                    <FormField label={`Custom header ${i + 1} name`} visuallyHidden>
                      {#snippet children(id)}
                        <input
                          {id}
                          type="text"
                          bind:value={row.key}
                          placeholder="Header Name (e.g. Authorization, X-API-Key)"
                          class="flex-1 h-9 px-3 text-xs bg-surface-container rounded border border-surface-container-high font-mono text-on-surface placeholder:text-outline focus:border-outline"
                        />
                      {/snippet}
                    </FormField>
                    <FormField label={`Custom header ${i + 1} value`} visuallyHidden>
                      {#snippet children(id)}
                        <input
                          {id}
                          type="text"
                          bind:value={row.value}
                          placeholder="Value (e.g. Bearer eyJhbGciOi...)"
                          class="flex-1 h-9 px-3 text-xs bg-surface-container rounded border border-surface-container-high font-mono text-on-surface placeholder:text-outline focus:border-outline"
                        />
                      {/snippet}
                    </FormField>
                    <IconButton
                      label={`Remove header ${i + 1}`}
                      title="Remove header"
                      onclick={() => removeHeaderRow(i)}
                      class="w-9 h-9 flex items-center justify-center text-outline hover:text-error hover:bg-surface-container-highest rounded transition-colors cursor-pointer"
                    >
                      <Trash2 class="w-3.5 h-3.5" />
                    </IconButton>
                  </div>
                {/each}
              </div>
            </div>

            <!-- User-Agent Input -->
            <div class="space-y-1.5">
              <label
                for="settings-user-agent"
                class="text-xs font-bold uppercase tracking-wider text-outline font-mono"
              >
                Custom User-Agent Identifier
              </label>
              <input
                id="settings-user-agent"
                type="text"
                bind:value={userAgentInput}
                placeholder="Default: VulnRadar/1.x (+https://github.com/manuja-me/vuln-radar)"
                class="w-full h-9 px-3 text-xs bg-surface-container rounded border border-surface-container-high font-mono text-on-surface placeholder:text-outline focus:border-outline"
              />
            </div>

            <!-- Timeout & Scope Controls -->
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div class="space-y-1.5">
                <label
                  for="settings-timeout"
                  class="text-xs font-bold uppercase tracking-wider text-outline font-mono"
                >
                  HTTP Request Timeout (Seconds)
                </label>
                <input
                  id="settings-timeout"
                  type="number"
                  min="3"
                  max="60"
                  bind:value={timeoutSeconds}
                  class="w-full h-9 px-3 text-xs bg-surface-container rounded border border-surface-container-high font-mono text-on-surface focus:border-outline"
                />
              </div>

              <div class="space-y-1.5 flex flex-col justify-end">
                <label
                  class="flex items-center gap-2.5 p-2 bg-surface-container rounded border border-surface-container-high cursor-pointer hover:bg-surface-container-highest transition-colors"
                >
                  <input
                    type="checkbox"
                    bind:checked={includeSubdomains}
                    class="rounded text-primary cursor-pointer"
                  />
                  <span class="text-xs font-mono font-bold uppercase text-on-surface">
                    Audit Related Subdomains
                  </span>
                </label>
              </div>
            </div>

            <!-- TLS Verification Control -->
            <div class="space-y-2.5 pt-2 border-t border-surface-container-high">
              <span class="text-xs font-bold uppercase tracking-wider text-outline font-mono">
                TLS Certificate Verification
              </span>
              <label
                class="flex items-start gap-2.5 p-3 bg-surface-container rounded border cursor-pointer transition-colors {allowInsecureTls
                  ? 'border-error/50 bg-error/5'
                  : 'border-surface-container-high hover:bg-surface-container-highest'}"
              >
                <input
                  id="settings-allow-insecure-tls"
                  type="checkbox"
                  bind:checked={allowInsecureTls}
                  class="mt-0.5 rounded text-error focus:ring-0 cursor-pointer"
                />
                <div class="space-y-0.5">
                  <span class="text-xs font-mono font-bold uppercase text-on-surface">
                    Allow Insecure TLS (Self-Signed / Unverified Certificates)
                  </span>
                  <p class="text-[11px] font-mono text-outline">
                    Off by default. Enable only when auditing a trusted local or internal staging
                    target with a self-signed certificate.
                  </p>
                </div>
              </label>

              {#if allowInsecureTls}
                <div
                  role="alert"
                  class="p-3 bg-error/10 border border-error/40 rounded flex items-start gap-2.5 text-xs font-mono text-error animate-fade-in"
                >
                  <AlertTriangle class="w-4 h-4 shrink-0 mt-0.5" />
                  <div class="space-y-1">
                    <div class="font-bold uppercase tracking-wider">
                      Warning: TLS Certificate Verification Disabled for Target
                    </div>
                    <p class="text-[11px] text-on-surface-variant leading-relaxed">
                      Requests to the scan target will accept invalid, expired, or self-signed
                      certificates. Custom headers and auth tokens sent to the target could be
                      intercepted on untrusted networks. Third-party recon requests (subdomains and
                      DNS-over-HTTPS) always enforce strict TLS verification and never receive
                      custom headers.
                    </p>
                  </div>
                </div>
              {/if}
            </div>

            <!-- Endpoint Discovery Wordlist Presets -->
            <div
              class="p-4 bg-surface-container rounded border border-surface-container-high space-y-3 font-mono"
            >
              <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div>
                  <span class="text-xs font-bold uppercase tracking-wider text-on-surface">
                    Audit Endpoint Wordlist Presets
                  </span>
                  <p class="text-[11px] text-outline mt-0.5">
                    Selected built-in catalogs are probed during target audits.
                  </p>
                </div>
                <select
                  aria-label="Wordlist preset"
                  value={wordlistConfig.activePreset}
                  onchange={(e) =>
                    applyWordlistPreset((e.currentTarget as HTMLSelectElement).value)}
                  class="h-8 px-2.5 text-xs bg-surface-container-lowest rounded border border-surface-container-high text-on-surface outline-none cursor-pointer"
                >
                  {#each WORDLIST_PRESETS as preset (preset.id)}
                    <option value={preset.id}>{preset.name}</option>
                  {/each}
                </select>
              </div>

              {#if builtinWordlists.length > 0}
                <div class="flex flex-wrap gap-2">
                  {#each builtinWordlists as wl (wl.id)}
                    {@const selected = wordlistConfig.selectedIds.includes(wl.id)}
                    <button
                      type="button"
                      onclick={() => toggleWordlistId(wl.id)}
                      class="px-2.5 py-1 rounded text-[11px] font-bold border transition-colors cursor-pointer {selected
                        ? 'bg-primary/15 text-primary border-primary/40'
                        : 'bg-surface-container-lowest text-outline border-surface-container-high hover:text-on-surface'}"
                    >
                      {wl.name} ({wl.item_count})
                    </button>
                  {/each}
                </div>
              {/if}
            </div>
          </div>

          <!-- 02/STORAGE & ABOUT TAB -->
        {:else if currentTab === "data"}
          <div class="space-y-6 animate-fade-in">
            <div>
              <h3 class="text-sm font-bold text-on-surface font-mono uppercase tracking-tight">
                Storage, Diagnostics & About
              </h3>
              <p class="text-xs text-outline mt-0.5 font-mono">
                Local scan storage metrics and application build information.
              </p>
            </div>

            <!-- Storage Metrics Cards -->
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div
                class="p-4 bg-surface-container rounded border border-surface-container-high space-y-1 font-mono"
              >
                <span class="text-xs font-bold text-outline uppercase tracking-wider">
                  Saved Scans
                </span>
                <div class="text-xl font-bold text-on-surface flex items-center justify-between">
                  <span>{historyCount} Snapshots</span>
                  {#if onNavigateWorkspace}
                    <button
                      type="button"
                      onclick={() => onNavigateWorkspace("history")}
                      class="text-xs text-primary hover:underline uppercase cursor-pointer"
                    >
                      View History
                    </button>
                  {/if}
                </div>
              </div>

              <div
                class="p-4 bg-surface-container rounded border border-surface-container-high space-y-1 font-mono"
              >
                <span class="text-xs font-bold text-outline uppercase tracking-wider">
                  Watchdog Targets
                </span>
                <div class="text-xl font-bold text-on-surface flex items-center justify-between">
                  <span>{monitorsCount} Configured</span>
                  {#if onNavigateWorkspace}
                    <button
                      type="button"
                      onclick={() => onNavigateWorkspace("watchdog")}
                      class="text-xs text-primary hover:underline uppercase cursor-pointer"
                    >
                      Manage
                    </button>
                  {/if}
                </div>
              </div>
            </div>

            <!-- Clear History Action -->
            {#if onClearHistory && historyCount > 0}
              <div
                class="p-4 bg-error/10 border border-error/30 rounded flex items-center justify-between gap-4 font-mono"
              >
                <div>
                  <div class="text-xs font-bold text-error uppercase">Clear Saved Scan History</div>
                  <p class="text-[11px] text-outline mt-0.5">
                    Permanently delete all {historyCount} saved security audit reports stored on this
                    device.
                  </p>
                </div>
                <button
                  type="button"
                  onclick={onClearHistory}
                  class="px-3 py-1.5 bg-error text-white font-bold rounded text-xs uppercase cursor-pointer hover:opacity-90 shrink-0"
                >
                  Clear History
                </button>
              </div>
            {/if}

            <!-- About Card -->
            <div
              class="p-5 bg-surface-container rounded border border-surface-container-high space-y-3 font-mono"
            >
              <div class="flex items-center gap-3">
                <div
                  class="w-8 h-8 rounded bg-surface-container-lowest border border-surface-container-high flex items-center justify-center text-primary"
                >
                  <ShieldCheck class="w-4 h-4" />
                </div>
                <div>
                  <div class="text-xs font-bold text-on-surface uppercase">
                    VulnRadar Desktop v{currentVersion}
                  </div>
                  <div class="text-[11px] text-outline uppercase">
                    Tauri v2 • Svelte 5 • Rust 2021 Engine
                  </div>
                </div>
              </div>
              <p class="text-xs text-outline leading-relaxed">
                Lightweight passive reconnaissance, HTTP security posture verification, TLS cipher
                audit, DNS SPF/DMARC alignment, and asynchronous TCP port scanner.
              </p>
            </div>
          </div>

          <!-- 03/UPDATES TAB -->
        {:else if currentTab === "updates"}
          <div class="space-y-6 animate-fade-in">
            <div>
              <h3 class="text-sm font-bold text-on-surface font-mono uppercase tracking-tight">
                Software Updates & Channel
              </h3>
              <p class="text-xs text-outline mt-0.5 font-mono">
                Manage application auto-updates, verify cryptographic signatures, and check for new
                releases.
              </p>
            </div>

            <!-- Update Status Card -->
            <div
              class="p-5 bg-surface-container rounded border border-surface-container-high space-y-4 font-mono"
            >
              <div
                class="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4"
              >
                <div class="flex items-center gap-3">
                  <div
                    class="w-10 h-10 rounded bg-primary/10 border border-primary/20 flex items-center justify-center text-primary shrink-0"
                  >
                    <Sparkles class="w-5 h-5" />
                  </div>
                  <div>
                    <div class="text-xs font-bold text-on-surface uppercase">
                      VulnRadar Desktop v{currentVersion}
                    </div>
                    <div class="text-[11px] text-outline mt-0.5">
                      Channel: <span class="text-primary font-bold">Stable (GitHub Releases)</span>
                    </div>
                  </div>
                </div>

                {#if onCheckUpdates}
                  <button
                    type="button"
                    onclick={onCheckUpdates}
                    class="px-4 py-2 bg-primary hover:bg-primary/90 text-on-primary font-bold text-xs uppercase rounded flex items-center gap-1.5 transition-colors cursor-pointer shrink-0 shadow-xs"
                  >
                    <RotateCw class="w-3.5 h-3.5" />
                    <span>Check for Updates</span>
                  </button>
                {/if}
              </div>

              {#if hasUpdateAvailable}
                <div
                  class="p-3 bg-primary/10 border border-primary/30 rounded flex items-center justify-between"
                >
                  <span class="text-xs font-mono font-bold text-primary">
                    Update v{updateVersion} is ready to download!
                  </span>
                  {#if onCheckUpdates}
                    <button
                      type="button"
                      onclick={onCheckUpdates}
                      class="px-3 py-1 bg-primary text-on-primary font-bold text-xs uppercase rounded hover:bg-primary/90 transition-colors cursor-pointer"
                    >
                      Install Update
                    </button>
                  {/if}
                </div>
              {/if}
            </div>

            <!-- Cryptographic Verification Notice -->
            <div
              class="p-4 bg-surface-container rounded border border-surface-container-high space-y-2 font-mono"
            >
              <div class="flex items-center gap-2 text-xs font-bold text-on-surface uppercase">
                <ShieldCheck class="w-4 h-4 text-emerald-400" />
                <span>Cryptographic Signature Verification</span>
              </div>
              <p class="text-[11px] text-outline leading-relaxed">
                All updates are digitally signed with an Ed25519 Minisign private key during
                automated GitHub Actions releases. VulnRadar verifies the binary integrity and
                author signature before applying updates.
              </p>
            </div>

            <!-- Release Channel Link -->
            <div
              class="flex items-center justify-between p-3.5 bg-surface-container rounded border border-surface-container-high text-xs font-mono"
            >
              <span class="text-outline uppercase">Official Release Repository</span>
              <a
                href="https://github.com/manuja-me/vuln-radar/releases"
                target="_blank"
                rel="noreferrer"
                class="text-primary hover:underline flex items-center gap-1 font-bold"
              >
                <span>github.com/manuja-me/vuln-radar/releases</span>
                <ExternalLink class="w-3.5 h-3.5" />
              </a>
            </div>
          </div>
        {/if}

        <!-- Compact Quick-Link Cards to Standalone Sidebar Workspaces -->
        {#if onNavigateWorkspace}
          <section class="pt-6 border-t border-surface-container-high space-y-3 font-mono">
            <div class="flex items-center justify-between">
              <span class="text-[11px] font-bold uppercase tracking-wider text-outline">
                Standalone Workspaces
              </span>
              <span class="text-[10px] text-outline"> Jump directly to dedicated tool views </span>
            </div>
            <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
              {#each quickLinks as link (link.id)}
                {@const Icon = link.icon}
                <button
                  type="button"
                  onclick={() => onNavigateWorkspace(link.id)}
                  class="p-3 bg-surface-container hover:bg-surface-container-highest border border-surface-container-high rounded text-left transition-colors cursor-pointer group flex flex-col justify-between gap-2"
                >
                  <div class="flex items-center justify-between gap-2">
                    <div class="flex items-center gap-2 min-w-0">
                      <Icon class="w-3.5 h-3.5 text-primary shrink-0" />
                      <span class="text-xs font-bold text-on-surface truncate">{link.title}</span>
                    </div>
                    <ArrowUpRight
                      class="w-3.5 h-3.5 text-outline group-hover:text-primary shrink-0 transition-colors"
                    />
                  </div>
                  <p class="text-[11px] text-outline leading-snug">{link.subtitle}</p>
                  <span class="text-[10px] text-outline/80 uppercase font-bold">{link.badge}</span>
                </button>
              {/each}
            </div>
          </section>
        {/if}
      </div>

      <!-- Persistent Save Footer (Always shown on Parameters tab or whenever edits are dirty) -->
      {#if currentTab === "params" || isDirty}
        <div
          class="px-6 py-3.5 border-t border-surface-container-high flex flex-wrap items-center justify-between gap-3 bg-surface-container text-xs font-mono shrink-0"
        >
          <div class="flex items-center gap-2 text-[11px] uppercase">
            {#if isDirty}
              <AlertTriangle class="w-3.5 h-3.5 text-amber-400 shrink-0" />
              <span class="text-amber-400 font-bold">
                You have unsaved scan parameter changes.
              </span>
            {:else}
              <span class="text-outline">
                Changes apply immediately to subsequent security audits.
              </span>
            {/if}
          </div>
          <div class="flex items-center gap-2">
            {#if isDirty}
              <button
                type="button"
                onclick={handleDiscardChanges}
                class="px-3 py-2 bg-surface-container-lowest hover:bg-surface-container-highest text-on-surface border border-surface-container-high font-bold uppercase rounded text-xs transition-colors cursor-pointer"
              >
                Discard
              </button>
            {/if}
            <button
              type="button"
              onclick={handleSaveParameters}
              class="px-4 py-2 bg-primary hover:bg-primary/90 text-on-primary font-bold uppercase rounded text-xs transition-colors cursor-pointer shadow-sm"
            >
              Apply Parameters
            </button>
          </div>
        </div>
      {/if}
    </div>
  </div>
</div>
