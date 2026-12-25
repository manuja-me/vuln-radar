<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import AccessibleCheckbox from "./AccessibleCheckbox.svelte";
  import type {
    PathProbeResult,
    PathProbeProgressEvent,
    WordlistRecord,
    DynamicWordlistParams,
  } from "$lib/types";
  import ConfirmDialog from "./ConfirmDialog.svelte";
  import ModalDialog from "./ModalDialog.svelte";
  import FormField from "./ui/FormField.svelte";
  import IconButton from "./ui/IconButton.svelte";
  import {
    fetchWordlistsFromBackend,
    saveWordlistToBackend,
    deleteWordlistFromBackend,
    exportWordlistToDisk,
    exportWordlistTxt,
    generateDynamicWordlistBackend,
  } from "$lib/wordlists";
  import {
    Upload,
    FileText,
    Play,
    Square,
    Loader2,
    AlertTriangle,
    AlertOctagon,
    Search,
    ExternalLink,
    Copy,
    Check,
    Download,
    Trash2,
    Sliders,
    Sparkles,
    Shield,
    ChevronDown,
    ChevronRight,
    FileCode,
    RefreshCw,
    Terminal,
    Save,
    Wand2,
    X,
  } from "lucide-svelte";

  let {
    defaultUrl = "",
    onScanReport,
  }: {
    defaultUrl?: string;
    onScanReport?: (url: string) => void;
  } = $props();

  let targetUrl = $state("");
  let rawPathsText = $state(
    "/.env\n/.git/config\n/config.json\n/backup.sql\n/swagger.json\n/phpinfo.php\n/api/v1\n/admin\n/login\n/robots.txt"
  );
  let savedWordlists = $state<WordlistRecord[]>([]);
  let backendUnavailable = $state<boolean>(false);
  let generatorError = $state<string | null>(null);
  let selectedPreset = $state<string>("sensitive");
  let isAnalyzing = $state<boolean>(false);
  let isCancelling = $state<boolean>(false);
  let probedCount = $state<number>(0);
  let analysisError = $state<string | null>(null);
  let results = $state<PathProbeResult[]>([]);
  let fallbackAbortController: AbortController | null = null;
  let completedProbes = $state<number>(0);
  let totalProbes = $state<number>(0);
  let pendingDeleteWordlist = $state<WordlistRecord | null>(null);
  let isDeletingWordlist = $state<boolean>(false);
  let unlistenPathProgress: (() => void) | null = null;

  function cleanupProgressListener() {
    if (unlistenPathProgress) {
      unlistenPathProgress();
      unlistenPathProgress = null;
    }
  }

  onDestroy(() => {
    cleanupProgressListener();
  });
  let filterCategory = $state<"all" | "content_only" | "status_200" | "status_403" | "status_3xx">(
    "all"
  );
  let filterQuery = $state<string>("");
  let concurrency = $state<number>(20);
  let timeoutMs = $state<number>(2500);
  let allowInsecureTls = $state<boolean>(false);
  let copiedPath = $state<string | null>(null);
  let copiedContentPath = $state<string | null>(null);
  let expandedPaths = $state<Record<string, boolean>>({});
  let fetchedBodies = $state<Record<string, string | null>>({});
  let loadingBodyPaths = $state<Record<string, boolean>>({});
  let bodyErrorPaths = $state<Record<string, string | null>>({});
  let activeScanUrl = $state<string>("");
  let scanGeneration = 0;
  let showPathsEditor = $state<boolean>(false);
  let showSaveModal = $state<boolean>(false);
  let showGenModal = $state<boolean>(false);

  // Save Modal State
  let saveListName = $state<string>("");
  let saveListCategory = $state<string>("custom");
  let isSavingList = $state<boolean>(false);
  let statusMessage = $state<string | null>(null);

  // Dynamic Generator State
  let genBaseWords = $state<string>("admin, api, config, backup, login, user, dev, auth");
  let genDirs = $state<string>("api/, v1/, config/, backup/, internal/");
  let genExts = $state<string>("json, sql, php, env, yml, bak");
  let genDotfiles = $state<boolean>(true);
  let genBackups = $state<boolean>(true);
  let isGenerating = $state<boolean>(false);

  // Hidden File Input
  let fileInput: HTMLInputElement;

  // Sync defaultUrl if updated
  $effect(() => {
    if (defaultUrl && !targetUrl) {
      targetUrl = defaultUrl;
    }
  });

  onMount(() => {
    loadWordlists();

    let unlistenPathProgress: (() => void) | null = null;
    (async () => {
      try {
        const { listen } = await import("@tauri-apps/api/event");
        unlistenPathProgress = await listen<PathProbeProgressEvent>(
          "path_probe_progress",
          (event) => {
            const payload = event.payload;
            probedCount = payload.completed;
            if (payload.result) {
              results = [...results, payload.result];
            }
          }
        );
      } catch {}
    })();

    return () => {
      if (unlistenPathProgress) unlistenPathProgress();
      if (fallbackAbortController) fallbackAbortController.abort();
    };
  });

  async function loadWordlists() {
    backendUnavailable = false;
    try {
      savedWordlists = await fetchWordlistsFromBackend();
    } catch (e) {
      console.warn("Could not fetch saved wordlists:", e);
      savedWordlists = [];
      backendUnavailable = true;
    }
  }

  // Calculate parsed paths
  const parsedPaths = $derived.by(() => {
    const lines = rawPathsText
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#"));

    const set = new Set<string>();
    for (const p of lines) {
      const normalized = p.startsWith("/") ? p : `/${p}`;
      set.add(normalized);
    }
    return Array.from(set);
  });

  // Filtered results
  const filteredResults = $derived.by(() => {
    return results.filter((item) => {
      if (filterCategory === "content_only" && !item.has_content) return false;
      if (filterCategory === "status_200" && item.status !== 200) return false;
      if (filterCategory === "status_403" && item.status !== 403) return false;
      if (filterCategory === "status_3xx" && (item.status < 300 || item.status >= 400))
        return false;

      if (filterQuery.trim()) {
        const q = filterQuery.toLowerCase();
        const matchesPath = item.path.toLowerCase().includes(q);
        const matchesType = item.content_type.toLowerCase().includes(q);
        const matchesStatus = item.status.toString().includes(q);
        return matchesPath || matchesType || matchesStatus;
      }

      return true;
    });
  });

  const badgeCounts = $derived.by(() => {
    let content = 0;
    let status200 = 0;
    let status403 = 0;
    let status3xx = 0;

    for (const r of results) {
      if (r.has_content) content++;
      if (r.status === 200) status200++;
      else if (r.status === 403) status403++;
      else if (r.status >= 300 && r.status < 400) status3xx++;
    }

    return { content, status200, status403, status3xx };
  });
  const builtinWordlists = $derived(savedWordlists.filter((w) => !w.is_custom));
  const customWordlists = $derived(savedWordlists.filter((w) => w.is_custom));
  const isCurrentPresetCustom = $derived(
    savedWordlists.some((w) => w.id === selectedPreset && w.is_custom)
  );

  const PATH_BODY_CAP_BYTES = 65_536;

  async function invokeTauri<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
    const { invoke } = await import("@tauri-apps/api/core");
    return await invoke<T>(cmd, args);
  }

  async function loadPathBody(path: string) {
    const baseUrl = (activeScanUrl || targetUrl).trim();
    if (!baseUrl) return;

    const generation = scanGeneration;
    loadingBodyPaths[path] = true;
    bodyErrorPaths[path] = null;

    try {
      const body = await invokeTauri<string | null>("fetch_path_body", {
        targetUrl: baseUrl,
        path,
        timeoutSeconds: Math.ceil(Number(timeoutMs) / 1000) || 5,
        allowInsecureTls,
      });
      if (generation !== scanGeneration) return;
      fetchedBodies[path] = body ?? null;
    } catch (e: unknown) {
      if (generation !== scanGeneration) return;
      bodyErrorPaths[path] =
        typeof e === "string"
          ? e
          : e instanceof Error
            ? e.message
            : "Failed to load response preview.";
    } finally {
      if (generation === scanGeneration) {
        loadingBodyPaths[path] = false;
      }
    }
  }

  function toggleExpand(item: PathProbeResult) {
    const nextExpanded = !expandedPaths[item.path];
    expandedPaths[item.path] = nextExpanded;

    if (
      nextExpanded &&
      item.has_content &&
      item.body == null &&
      !(item.path in fetchedBodies) &&
      !loadingBodyPaths[item.path]
    ) {
      void loadPathBody(item.path);
    }
  }

  async function copyContent(content: string, path: string) {
    try {
      await navigator.clipboard.writeText(content);
      copiedContentPath = path;
      setTimeout(() => {
        if (copiedContentPath === path) copiedContentPath = null;
      }, 2000);
    } catch {}
  }

  function requestDeleteCustomPreset() {
    const target = savedWordlists.find((w) => w.id === selectedPreset && w.is_custom);
    if (!target) return;
    pendingDeleteWordlist = target;
  }

  async function confirmDeleteCustomPreset() {
    if (!pendingDeleteWordlist) return;
    const target = pendingDeleteWordlist;
    isDeletingWordlist = true;
    try {
      await deleteWordlistFromBackend(target.id);
      savedWordlists = savedWordlists.filter((w) => w.id !== target.id);
      selectedPreset = "sensitive";
      handlePresetChange();
      pendingDeleteWordlist = null;
      showToastMsg(`Deleted custom wordlist "${target.name}"`);
    } catch (e) {
      console.error("Failed to delete custom wordlist:", e);
    } finally {
      isDeletingWordlist = false;
    }
  }

  async function stopAnalysis() {
    if (!isAnalyzing || isCancelling) return;
    isCancelling = true;
    if (fallbackAbortController) {
      fallbackAbortController.abort();
    }
    try {
      await invokeTauri<boolean>("cancel_scan", { scope: "paths" });
    } catch {}
  }

  async function startAnalysis() {
    let url = targetUrl.trim();
    if (!url || parsedPaths.length === 0 || isAnalyzing) return;
    if (!url.startsWith("http://") && !url.startsWith("https://")) {
      url = "https://" + url;
      targetUrl = url;
    }

    cleanupProgressListener();
    isAnalyzing = true;
    isCancelling = false;
    probedCount = 0;
    analysisError = null;
    results = [];
    completedProbes = 0;
    totalProbes = parsedPaths.length;
    expandedPaths = {};
    fetchedBodies = {};
    loadingBodyPaths = {};
    bodyErrorPaths = {};
    activeScanUrl = url;
    scanGeneration += 1;

    const seenPaths = new Set<string>();

    try {
      const probeResults = await invokeTauri<PathProbeResult[]>("analyze_paths", {
        targetUrl: url,
        paths: parsedPaths,
        concurrency: Number(concurrency) || 20,
        timeoutSeconds: Math.ceil(Number(timeoutMs) / 1000) || 5,
        allowInsecureTls,
      });
      results = probeResults;
      probedCount = parsedPaths.length;
      completedProbes = totalProbes || parsedPaths.length;
    } catch (e: any) {
      const errMsg = typeof e === "string" ? e : e?.message || "Path probe execution failed.";
      if (isCancelling || errMsg.toLowerCase().includes("cancelled")) {
        analysisError = null;
        showToastMsg("Path Radar scan cancelled");
      } else if (errMsg.toLowerCase().includes("tls certificate")) {
        analysisError = errMsg;
        console.warn("Backend analyze_paths rejected untrusted TLS certificate:", e);
      } else {
        analysisError = errMsg;
        console.warn("Backend analyze_paths failed, falling back to client fetch:", e);
        try {
          await clientSideFallbackScan(url, parsedPaths);
        } catch {}
      }
    } finally {
      cleanupProgressListener();
      isAnalyzing = false;
      isCancelling = false;
      fallbackAbortController = null;
    }
  }

  async function readCappedResponseBody(
    resp: Response,
    capBytes: number
  ): Promise<{ text: string | null; bytesRead: number }> {
    if (!resp.body) {
      return { text: null, bytesRead: 0 };
    }

    const reader = resp.body.getReader();
    const chunks: Uint8Array[] = [];
    let bytesRead = 0;

    try {
      while (bytesRead < capBytes) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;

        const remaining = capBytes - bytesRead;
        if (value.byteLength > remaining) {
          chunks.push(value.subarray(0, remaining));
          bytesRead += remaining;
          await reader.cancel();
          break;
        }

        chunks.push(value);
        bytesRead += value.byteLength;
      }
    } catch {
      try {
        await reader.cancel();
      } catch {}
    }

    if (bytesRead === 0) {
      return { text: null, bytesRead: 0 };
    }

    const merged = new Uint8Array(bytesRead);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }

    return {
      text: new TextDecoder("utf-8", { fatal: false }).decode(merged),
      bytesRead,
    };
  }

  async function clientSideFallbackScan(baseUrl: string, paths: string[]) {
    const cleanBase = baseUrl.replace(/\/+$/, "");
    const probeResults: PathProbeResult[] = [];
    const controller = new AbortController();
    fallbackAbortController = controller;
    totalProbes = paths.length;
    completedProbes = 0;

    for (const p of paths) {
      if (controller.signal.aborted) {
        break;
      }

      const fullUrl = `${cleanBase}${p}`;
      const start = performance.now();
      const reqController = new AbortController();
      const onOuterAbort = () => reqController.abort();
      controller.signal.addEventListener("abort", onOuterAbort, { once: true });
      const timer = setTimeout(() => reqController.abort(), timeoutMs);

      try {
        const resp = await fetch(fullUrl, {
          method: "GET",
          headers: { Accept: "*/*" },
          signal: reqController.signal,
        });
        const elapsed = Math.round(performance.now() - start);
        const status = resp.status;
        const contentType = resp.headers.get("content-type") || "unknown";
        const isFound = status !== 404 && status !== 0;
        const headerLenRaw = resp.headers.get("content-length");
        const headerLen =
          headerLenRaw !== null && /^\d+$/.test(headerLenRaw.trim())
            ? Number.parseInt(headerLenRaw.trim(), 10)
            : null;
        let body: string | null = null;
        let contentLen = headerLen ?? 0;

        if (!isFound) {
          await resp.body?.cancel().catch(() => {});
        } else {
          try {
            const { text, bytesRead } = await readCappedResponseBody(resp, PATH_BODY_CAP_BYTES);
            body = text;
            if (headerLen === null) {
              contentLen = bytesRead;
            }
          } catch {}
        }

        const hasContent = contentLen > 0 && isFound;

        const item: PathProbeResult = {
          path: p,
          status,
          content_length: contentLen,
          content_type: contentType,
          response_time_ms: elapsed,
          has_content: hasContent,
          is_found: isFound,
          body: hasContent ? body : null,
        };
        probeResults.push(item);
        results = [...probeResults];
      } catch {
        if (controller.signal.aborted) {
          break;
        }
      } finally {
        clearTimeout(timer);
        controller.signal.removeEventListener("abort", onOuterAbort);
      }

      probedCount += 1;
      completedProbes = probedCount;
    }

    if (controller.signal.aborted) {
      analysisError = null;
      showToastMsg("Path Radar scan cancelled");
    } else if (probeResults.length > 0) {
      results = probeResults;
      analysisError = null;
    }
  }

  function handlePresetChange() {
    if (selectedPreset === "sensitive") {
      rawPathsText =
        "/.env\n/.git/config\n/config.json\n/backup.sql\n/swagger.json\n/phpinfo.php\n/api/v1\n/admin\n/login\n/robots.txt";
    } else if (selectedPreset === "api") {
      rawPathsText =
        "/api\n/api/v1\n/api/v2\n/api/docs\n/swagger\n/graphql\n/v1/users\n/v1/auth\n/healthz\n/metrics";
    } else if (selectedPreset === "git") {
      rawPathsText =
        "/.git/HEAD\n/.git/config\n/.git/index\n/.gitignore\n/.env.local\n/.env.production\n/backup.tar.gz\n/dump.sql";
    } else {
      const foundSaved = savedWordlists.find((w) => w.id === selectedPreset);
      if (foundSaved) {
        rawPathsText = foundSaved.paths.join("\n");
      }
    }
  }

  function appendExtension(ext: string) {
    const lines = rawPathsText.split("\n").filter((l) => l.trim().length > 0);
    const addition = [`/index${ext}`, `/config${ext}`, `/app${ext}`, `/api${ext}`];
    for (const add of addition) {
      if (!lines.includes(add)) {
        lines.push(add);
      }
    }
    rawPathsText = lines.join("\n");
  }

  async function handleSaveWordlist() {
    if (!saveListName.trim() || parsedPaths.length === 0) return;
    isSavingList = true;
    try {
      const id = `wl_${Date.now()}`;
      const record: WordlistRecord = {
        id,
        name: saveListName.trim(),
        category: saveListCategory,
        description: `Custom wordlist containing ${parsedPaths.length} target paths`,
        paths: parsedPaths,
        item_count: parsedPaths.length,
        is_custom: true,
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      };
      await saveWordlistToBackend(record);
      await loadWordlists();
      selectedPreset = id;
      showSaveModal = false;
      saveListName = "";
      showToastMsg(`Saved wordlist "${record.name}" to database & disk`);
    } catch (e: any) {
      console.error("Save wordlist failed:", e);
    } finally {
      isSavingList = false;
    }
  }

  async function handleExportWordlist() {
    if (parsedPaths.length === 0) return;
    const filename = `wordlist_${targetUrl.replace(/[^a-zA-Z0-9]/g, "_") || "paths"}.txt`;
    try {
      await exportWordlistToDisk(filename, parsedPaths);
      showToastMsg(`Exported ${parsedPaths.length} paths to ${filename}`);
    } catch {
      exportWordlistTxt(parsedPaths, filename);
      showToastMsg(`Downloaded ${filename}`);
    }
  }

  function handleImportFile(e: Event) {
    const input = e.target as HTMLInputElement;
    if (!input.files || input.files.length === 0) return;
    const file = input.files[0];
    const reader = new FileReader();
    reader.onload = (event) => {
      const text = event.target?.result as string;
      if (text) {
        rawPathsText = text;
        showToastMsg(`Imported ${file.name} (${parsedPaths.length} paths)`);
      }
    };
    reader.readAsText(file);
    input.value = "";
  }

  async function handleGenerateDynamic() {
    isGenerating = true;
    generatorError = null;
    try {
      const baseWords = genBaseWords
        .split(",")
        .map((w) => w.trim())
        .filter(Boolean);
      const directories = genDirs
        .split(",")
        .map((d) => d.trim())
        .filter(Boolean);
      const extensions = genExts
        .split(",")
        .map((e) => e.trim().replace(/^\./, ""))
        .filter(Boolean);

      const params: DynamicWordlistParams = {
        base_words: baseWords,
        directories: directories,
        extensions: extensions,
        include_dotfiles: genDotfiles,
        include_backups: genBackups,
      };

      const generated = await generateDynamicWordlistBackend(params);
      if (generated && generated.length > 0) {
        const currentSet = new Set(parsedPaths);
        for (const g of generated) {
          currentSet.add(g);
        }
        rawPathsText = Array.from(currentSet).join("\n");
        showGenModal = false;
        showToastMsg(`Generated ${generated.length} permutation paths`);
      }
    } catch (e: any) {
      console.error("Dynamic generation failed:", e);
      generatorError =
        "Dynamic wordlist generator requires the Rust desktop backend (Tauri IPC unavailable).";
    } finally {
      isGenerating = false;
    }
  }

  function showToastMsg(msg: string) {
    statusMessage = msg;
    setTimeout(() => {
      if (statusMessage === msg) statusMessage = null;
    }, 3000);
  }

  function formatBytes(bytes: number): string {
    if (bytes === 0) return "0 B";
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function getStatusColor(status: number): string {
    if (status === 200) return "bg-tertiary-container/30 text-tertiary border-tertiary";
    if (status === 403 || status === 401) return "bg-error/20 text-error border-error";
    if (status >= 300 && status < 400) return "bg-secondary/20 text-secondary border-secondary";
    if (status === 404)
      return "bg-surface-container-high text-outline border-surface-container-highest";
    return "bg-error/30 text-error border-error";
  }

  async function copyToClipboard(text: string) {
    try {
      await navigator.clipboard.writeText(text);
      copiedPath = text;
      setTimeout(() => {
        if (copiedPath === text) copiedPath = null;
      }, 2000);
    } catch {}
  }
</script>

<!-- Hidden File Input for .txt import -->
<input
  type="file"
  accept=".txt,.lst,.list"
  bind:this={fileInput}
  onchange={handleImportFile}
  class="hidden"
/>

<div class="flex flex-col w-full gap-space-md max-w-7xl mx-auto pb-10">
  <!-- Toast Status Message Banner -->
  {#if statusMessage}
    <div
      class="p-2.5 bg-tertiary/10 border border-tertiary/30 rounded text-xs text-tertiary font-mono flex items-center justify-between animate-fade-in"
    >
      <span>{statusMessage}</span>
      <IconButton
        label="Dismiss status message"
        onclick={() => (statusMessage = null)}
        class="text-tertiary hover:opacity-75 cursor-pointer"
      >
        <X class="w-3.5 h-3.5" />
      </IconButton>
    </div>
  {/if}

  <!-- Backend Unavailable Notice (Browser-Only Preview) -->
  {#if backendUnavailable}
    <div
      class="p-2.5 bg-surface-container-low border border-amber-500/40 rounded flex items-center justify-between gap-2 text-xs text-amber-400 font-mono"
    >
      <div class="flex items-center gap-2">
        <AlertTriangle class="w-4 h-4 flex-shrink-0" />
        <span>
          Rust backend unavailable (Tauri IPC not detected). Built-in wordlist catalogs and dynamic
          generation require the desktop app.
        </span>
      </div>
      <button
        type="button"
        onclick={loadWordlists}
        class="px-2 py-0.5 bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 border border-amber-500/40 font-bold rounded cursor-pointer uppercase text-[10px] flex-shrink-0"
      >
        Retry
      </button>
    </div>
  {/if}

  <!-- Error Banner -->
  {#if analysisError}
    <div
      class="p-3 bg-surface-container-low border border-error/40 rounded flex items-center justify-between text-xs text-error font-mono"
    >
      <div class="flex items-center gap-2">
        <AlertOctagon class="w-4 h-4 flex-shrink-0" />
        <span>{analysisError}</span>
      </div>
      <button
        type="button"
        onclick={startAnalysis}
        class="px-2 py-0.5 bg-error text-surface-container-lowest font-bold rounded cursor-pointer uppercase text-[10px]"
      >
        Retry
      </button>
    </div>
  {/if}

  <!-- Scan Configuration & Engine Control Ribbon -->
  <section
    class="w-full bg-surface-container-low rounded p-3 sm:p-4 flex flex-col gap-3 shadow-sm border border-surface-container-high"
  >
    <!-- Row 1: Target Host & Wordlist & Main Action -->
    <div class="flex flex-wrap items-center gap-2">
      <!-- Target Input Pill -->
      <div
        class="h-9 flex items-center gap-2 bg-surface-container-lowest px-3 rounded border border-surface-container-high flex-1 min-w-[220px] focus-ring-within"
      >
        <FormField
          label="Target:"
          labelClass="font-mono text-[10px] text-outline uppercase tracking-wider font-semibold"
        >
          {#snippet children(id)}
            <input
              {id}
              type="text"
              bind:value={targetUrl}
              placeholder="https://api.target.com"
              class="bg-transparent font-mono text-xs text-on-surface w-full"
            />
          {/snippet}
        </FormField>
        <span
          class="flex items-center gap-1 px-1.5 py-0.5 rounded bg-tertiary-container/30 text-tertiary font-mono text-[10px] ml-1"
        >
          <span class="w-1.5 h-1.5 rounded-full bg-tertiary animate-pulse"></span>
          LIVE
        </span>
      </div>

      <!-- Wordlist Selector Dropdown -->
      <div
        class="h-9 flex items-center gap-2 bg-surface-container-lowest px-3 rounded border border-surface-container-high max-w-full sm:max-w-xs focus-ring-within"
      >
        <FormField
          label="Wordlist:"
          labelClass="font-mono text-[10px] text-outline uppercase font-semibold"
        >
          {#snippet children(id)}
            <select
              {id}
              bind:value={selectedPreset}
              onchange={handlePresetChange}
              class="bg-transparent font-mono text-xs text-on-surface cursor-pointer pr-2 py-0 border-0 truncate max-w-[170px] sm:max-w-[210px]"
            >
              <optgroup
                label="Built-in Presets"
                class="bg-surface-container-highest text-on-surface"
              >
                <option value="sensitive">Built-in Sensitive Dumps (10)</option>
                <option value="api">Common API Endpoints (10)</option>
                <option value="git">Git & Backup Artifacts (8)</option>
                {#each builtinWordlists as bw}
                  <option value={bw.id}>{bw.name} ({bw.paths.length})</option>
                {/each}
              </optgroup>
              {#if customWordlists.length > 0}
                <optgroup
                  label="Custom Saved Wordlists"
                  class="bg-surface-container-highest text-on-surface"
                >
                  {#each customWordlists as cw}
                    <option value={cw.id}>{cw.name} ({cw.item_count})</option>
                  {/each}
                </optgroup>
              {/if}
            </select>
          {/snippet}
        </FormField>
        {#if isCurrentPresetCustom}
          <IconButton
            label="Delete selected custom wordlist"
            title="Delete this custom wordlist"
            onclick={requestDeleteCustomPreset}
            class="p-1 hover:bg-error/20 text-error rounded border border-error/30 transition-colors cursor-pointer ml-1"
          >
            <Trash2 class="w-3.5 h-3.5" />
          </IconButton>
        {/if}
      </div>

      {#if onScanReport && targetUrl.trim()}
        <button
          type="button"
          onclick={() => onScanReport(targetUrl.trim())}
          class="h-9 flex items-center gap-1.5 px-3 rounded font-mono text-xs border border-secondary text-secondary hover:bg-secondary/10 transition-colors cursor-pointer whitespace-nowrap"
          title="Audit current target in Workspace 01 (AUDIT)"
        >
          <Shield class="w-3.5 h-3.5" />
          <span>Audit (01)</span>
        </button>
      {/if}

      {#if isAnalyzing}
        <button
          type="button"
          onclick={stopAnalysis}
          disabled={isCancelling}
          class="h-9 flex items-center gap-1.5 bg-error/10 hover:bg-error/20 border border-error/40 text-error px-3.5 rounded font-mono text-xs font-bold transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
        >
          <Square class="w-3.5 h-3.5 fill-current" />
          <span>{isCancelling ? "Stopping..." : "Stop Path Radar"}</span>
        </button>
      {/if}

      <button
        type="button"
        onclick={startAnalysis}
        disabled={isAnalyzing || !targetUrl.trim() || parsedPaths.length === 0}
        class="h-9 flex items-center gap-1.5 bg-primary text-on-primary px-4 rounded font-mono text-xs font-bold hover:opacity-90 active:scale-95 transition-all cursor-pointer disabled:opacity-50 whitespace-nowrap"
      >
        {#if isAnalyzing}
          <RefreshCw class="w-3.5 h-3.5 animate-spin" />
          <span>Scanning ({probedCount}/{totalProbes || parsedPaths.length})</span>
        {:else}
          <Play class="w-3.5 h-3.5 fill-current" />
          <span>Start Path Radar ({parsedPaths.length})</span>
        {/if}
      </button>
    </div>

    <!-- Row 2: Wordlist Tools & Scan Parameters -->
    <div
      class="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-surface-container-high text-xs font-mono"
    >
      <!-- Left: Wordlist Tools -->
      <div class="flex items-center gap-1.5 flex-wrap">
        <button
          type="button"
          onclick={() => (showPathsEditor = !showPathsEditor)}
          class="h-8 flex items-center gap-1.5 px-2.5 rounded font-mono text-xs border border-surface-container-high transition-colors cursor-pointer {showPathsEditor
            ? 'bg-surface-container-high text-on-surface font-semibold'
            : 'bg-surface-container-lowest text-outline hover:text-on-surface'}"
        >
          <FileText class="w-3.5 h-3.5" />
          <span>{showPathsEditor ? "Hide Paths" : "Edit Paths"} ({parsedPaths.length})</span>
        </button>

        <button
          type="button"
          onclick={() => {
            generatorError = null;
            showGenModal = true;
          }}
          class="h-8 flex items-center gap-1.5 px-2.5 rounded font-mono text-xs bg-surface-container-lowest hover:bg-surface-container border border-surface-container-high text-outline hover:text-secondary transition-colors cursor-pointer"
          title="Permutation Generator"
        >
          <Wand2 class="w-3.5 h-3.5" />
          <span>Generator</span>
        </button>

        <button
          type="button"
          onclick={() => fileInput.click()}
          class="h-8 flex items-center gap-1.5 px-2.5 rounded font-mono text-xs bg-surface-container-lowest hover:bg-surface-container border border-surface-container-high text-outline hover:text-on-surface transition-colors cursor-pointer"
          title="Import .txt file"
        >
          <Upload class="w-3.5 h-3.5" />
          <span>Import</span>
        </button>

        <button
          type="button"
          onclick={handleExportWordlist}
          class="h-8 flex items-center gap-1.5 px-2.5 rounded font-mono text-xs bg-surface-container-lowest hover:bg-surface-container border border-surface-container-high text-outline hover:text-on-surface transition-colors cursor-pointer"
          title="Export .txt file"
        >
          <Download class="w-3.5 h-3.5" />
          <span>Export</span>
        </button>

        <button
          type="button"
          onclick={() => (showSaveModal = true)}
          class="h-8 flex items-center gap-1.5 px-2.5 rounded font-mono text-xs bg-surface-container-lowest hover:bg-surface-container border border-surface-container-high text-outline hover:text-tertiary transition-colors cursor-pointer"
          title="Save as custom wordlist"
        >
          <Save class="w-3.5 h-3.5" />
          <span>Save</span>
        </button>
      </div>

      <!-- Right: Scan Execution Parameters -->
      <div class="flex items-center gap-3 flex-wrap">
        <!-- Concurrency Slider -->
        <div class="flex items-center gap-2">
          <Sliders class="w-3.5 h-3.5 text-outline" aria-hidden="true" />
          <FormField label="Workers:" labelClass="text-outline uppercase text-[10px]">
            {#snippet children(id)}
              <span class="text-on-surface font-semibold font-mono text-xs w-5 text-right">
                {concurrency}
              </span>
              <input
                {id}
                class="w-24 h-1 cursor-pointer"
                max="50"
                min="1"
                type="range"
                bind:value={concurrency}
                style="background: linear-gradient(to right, var(--color-secondary, #00e5ff) 0%, var(--color-secondary, #00e5ff) {((concurrency -
                  1) /
                  49) *
                  100}%, var(--color-surface-container-high, #333333) {((concurrency - 1) / 49) *
                  100}%, var(--color-surface-container-high, #333333) 100%);"
                title="Concurrency workers: {concurrency}"
              />
            {/snippet}
          </FormField>
        </div>

        <!-- Timeout Selector -->
        <FormField
          label="Timeout:"
          class="flex items-center gap-1"
          labelClass="text-outline uppercase text-[10px]"
        >
          {#snippet children(id)}
            <div
              class="bg-surface-container-lowest px-1.5 py-0.5 rounded border border-surface-container-high focus-ring-within"
            >
              <select
                {id}
                bind:value={timeoutMs}
                class="bg-transparent text-on-surface cursor-pointer border-0 text-xs font-mono"
              >
                <option value={1000}>1000ms</option>
                <option value={2500}>2500ms</option>
                <option value={5000}>5000ms</option>
                <option value={8000}>8000ms</option>
              </select>
            </div>
          {/snippet}
        </FormField>

        <!-- Extensions Filters -->
        <div class="flex items-center gap-1 flex-wrap">
          <span class="text-outline uppercase text-[10px]">Ext:</span>
          {#each [".env", ".git", ".json", ".bak", ".sql", ".php"] as ext}
            <button
              type="button"
              onclick={() => appendExtension(ext)}
              class="bg-surface-container-highest text-secondary text-xs font-mono px-1.5 py-0.5 rounded cursor-pointer hover:bg-surface-bright"
            >
              {ext}
            </button>
          {/each}
        </div>

        <!-- Scoped Insecure TLS Opt-In -->
        <label
          class="flex items-center gap-1.5 px-2 py-1 rounded border cursor-pointer select-none transition-colors {allowInsecureTls
            ? 'bg-error/10 border-error/50 text-error font-bold'
            : 'bg-surface-container-lowest border-surface-container-high text-outline hover:text-on-surface'}"
          title="Allow invalid or self-signed TLS certificates for path probes against this target only"
        >
          <input
            id="paths-allow-insecure-tls"
            type="checkbox"
            bind:checked={allowInsecureTls}
            class="rounded text-error focus:ring-0 cursor-pointer"
          />
          <span class="uppercase text-[10px]">Insecure TLS</span>
        </label>
      </div>
    </div>

    {#if allowInsecureTls}
      <div
        role="alert"
        class="p-2.5 bg-error/10 border border-error/40 rounded flex items-start gap-2 text-xs font-mono text-error animate-fade-in"
      >
        <AlertTriangle class="w-4 h-4 shrink-0 mt-0.5" />
        <p class="text-[11px] leading-relaxed">
          <span class="font-bold uppercase">Insecure TLS Enabled:</span>
          Path probes will bypass TLS certificate verification for this target. Enable only for trusted
          local or self-signed staging services.
        </p>
      </div>
    {/if}

    <!-- Active Scan Dynamic Bar -->
    <div
      class="w-full bg-surface-container-lowest rounded-full h-1.5 overflow-hidden flex border border-surface-container-high"
    >
      <div
        class="bg-secondary h-full rounded-full transition-all duration-300"
        style="width: {(totalProbes || parsedPaths.length) > 0
          ? Math.min(100, Math.round((probedCount / (totalProbes || parsedPaths.length)) * 100))
          : 0}%;"
      ></div>
    </div>

    <!-- Collapsible Paths Editor -->
    {#if showPathsEditor}
      <FormField
        label="Target Paths (1 per line, leading slash optional, # for comments):"
        hint={`${parsedPaths.length} unique paths`}
        class="p-3 bg-surface-container-lowest border border-surface-container-high rounded flex flex-col gap-2 animate-fade-in"
        labelClass="text-xs font-mono text-outline"
        hintClass="text-xs font-mono text-outline"
      >
        {#snippet children(id)}
          <textarea
            {id}
            bind:value={rawPathsText}
            rows="6"
            class="w-full bg-surface-container-low font-mono text-xs text-on-surface p-2.5 rounded border border-surface-container-high resize-y leading-relaxed"
            placeholder="/.env&#10;/.git/config&#10;/admin"></textarea>
        {/snippet}
      </FormField>
    {/if}
  </section>

  <!-- Telemetry Filter Tabs & Findings Summary Ribbon (Shown only when results exist) -->
  {#if results.length > 0}
    <div class="flex flex-wrap items-center justify-between gap-2 font-mono text-xs">
      <div
        class="flex items-center gap-1 bg-surface-container-low p-1 rounded border border-surface-container-high flex-wrap"
      >
        <button
          type="button"
          onclick={() => (filterCategory = "all")}
          class="flex items-center gap-1.5 px-2.5 py-1 rounded cursor-pointer transition-colors {filterCategory ===
          'all'
            ? 'bg-surface-container-high text-on-surface font-bold'
            : 'text-on-surface-variant hover:bg-surface-container'}"
        >
          <span>All</span>
          <span class="bg-surface-container-lowest px-1 py-0.2 rounded text-outline">
            {results.length}
          </span>
        </button>

        <button
          type="button"
          onclick={() => (filterCategory = "content_only")}
          class="flex items-center gap-1.5 px-2.5 py-1 rounded cursor-pointer transition-colors {filterCategory ===
          'content_only'
            ? 'bg-surface-container-high text-on-surface font-bold'
            : 'text-on-surface-variant hover:bg-surface-container'}"
        >
          <span>With Content</span>
          <span
            class="bg-surface-container-lowest px-1 py-0.2 rounded text-secondary font-semibold"
          >
            {badgeCounts.content}
          </span>
        </button>

        <button
          type="button"
          onclick={() => (filterCategory = "status_200")}
          class="flex items-center gap-1.5 px-2.5 py-1 rounded cursor-pointer transition-colors {filterCategory ===
          'status_200'
            ? 'bg-surface-container-high text-on-surface font-bold'
            : 'text-on-surface-variant hover:bg-surface-container'}"
        >
          <span class="w-1.5 h-1.5 rounded-full bg-tertiary"></span>
          <span>200 OK</span>
          <span class="bg-surface-container-lowest px-1 py-0.2 rounded text-tertiary font-semibold">
            {badgeCounts.status200}
          </span>
        </button>

        <button
          type="button"
          onclick={() => (filterCategory = "status_403")}
          class="flex items-center gap-1.5 px-2.5 py-1 rounded cursor-pointer transition-colors {filterCategory ===
          'status_403'
            ? 'bg-surface-container-high text-on-surface font-bold'
            : 'text-on-surface-variant hover:bg-surface-container'}"
        >
          <span class="w-1.5 h-1.5 rounded-full bg-error"></span>
          <span>403 Forbidden</span>
          <span class="bg-surface-container-lowest px-1 py-0.2 rounded text-error font-semibold">
            {badgeCounts.status403}
          </span>
        </button>

        <button
          type="button"
          onclick={() => (filterCategory = "status_3xx")}
          class="flex items-center gap-1.5 px-2.5 py-1 rounded cursor-pointer transition-colors {filterCategory ===
          'status_3xx'
            ? 'bg-surface-container-high text-on-surface font-bold'
            : 'text-on-surface-variant hover:bg-surface-container'}"
        >
          <span class="w-1.5 h-1.5 rounded-full bg-secondary"></span>
          <span>3xx Redirects</span>
          <span
            class="bg-surface-container-lowest px-1 py-0.2 rounded text-secondary font-semibold"
          >
            {badgeCounts.status3xx}
          </span>
        </button>
      </div>

      <!-- Search Query Input -->
      <div
        class="h-9 flex items-center bg-surface-container-lowest px-3 rounded gap-2 border border-surface-container-high min-w-[200px] focus-ring-within"
      >
        <Search class="w-3.5 h-3.5 text-outline" aria-hidden="true" />
        <FormField label="Filter discovered paths" visuallyHidden>
          {#snippet children(id)}
            <input
              {id}
              type="text"
              bind:value={filterQuery}
              placeholder="Filter path, type..."
              class="bg-transparent font-mono text-xs text-on-surface w-full placeholder:text-outline"
            />
          {/snippet}
        </FormField>
      </div>
    </div>
  {/if}

  <!-- Path Results Table with Inline Accordion -->
  <div
    class="w-full bg-surface-container-low rounded overflow-hidden shadow-sm flex flex-col border border-surface-container-high"
  >
    <div class="overflow-x-auto">
      <table class="w-full text-left text-xs border-collapse font-mono">
        <thead>
          <tr
            class="bg-surface-container-high border-b border-surface-container-highest text-outline font-label-sm"
          >
            <th class="p-3">STATUS</th>
            <th class="p-3">PROBED TARGET PATH</th>
            <th class="p-3">SIZE</th>
            <th class="p-3">CONTENT TYPE</th>
            <th class="p-3">LATENCY</th>
            <th class="p-3 text-right">ACTIONS</th>
          </tr>
        </thead>
        <tbody class="divide-y divide-surface-container-high">
          {#if filteredResults.length === 0}
            <tr>
              <td colspan="6" class="p-8 text-center text-outline">
                {#if isAnalyzing}
                  <div class="flex items-center justify-center gap-2">
                    <Loader2 class="w-4 h-4 animate-spin text-primary" />
                    <span>Probing {parsedPaths.length} paths across target web server...</span>
                  </div>
                {:else}
                  <span>
                    No path probes match the selected filter. Click "START PATH RADAR" above to
                    begin.
                  </span>
                {/if}
              </td>
            </tr>
          {:else}
            {#each filteredResults as item (item.path)}
              {@const fullUrl = `${(activeScanUrl || targetUrl).replace(/\/+$/, "")}${item.path}`}
              {@const isExpanded = !!expandedPaths[item.path]}
              {@const previewBody =
                item.path in fetchedBodies ? fetchedBodies[item.path] : (item.body ?? null)}
              {@const isLoadingBody = !!loadingBodyPaths[item.path]}
              {@const bodyError = bodyErrorPaths[item.path]}
              <tr
                class="hover:bg-surface-container transition-colors {isExpanded
                  ? 'bg-surface-container/60'
                  : ''}"
              >
                <!-- Status Badge -->
                <td class="p-3 whitespace-nowrap">
                  <span
                    class="px-2 py-0.5 font-label-sm rounded uppercase font-semibold border {getStatusColor(
                      item.status
                    )}"
                  >
                    HTTP {item.status}
                  </span>
                </td>

                <!-- Path Name & Accordion Trigger -->
                <td class="p-3 font-semibold text-on-surface">
                  <div class="flex items-center gap-2">
                    <IconButton
                      label={isExpanded
                        ? `Collapse inline preview for ${item.path}`
                        : `Expand inline preview for ${item.path}`}
                      title={isExpanded ? "Collapse inline preview" : "Expand inline preview"}
                      onclick={() => toggleExpand(item)}
                      class="p-0.5 text-outline hover:text-on-surface cursor-pointer flex-shrink-0"
                    >
                      {#if isExpanded}
                        <ChevronDown class="w-3.5 h-3.5 text-secondary" />
                      {:else}
                        <ChevronRight class="w-3.5 h-3.5" />
                      {/if}
                    </IconButton>
                    <button
                      type="button"
                      onclick={() => toggleExpand(item)}
                      class="truncate text-left hover:underline cursor-pointer text-secondary font-code-inline"
                    >
                      {item.path}
                    </button>
                    {#if item.has_content}
                      <span
                        class="px-1.5 py-0.2 text-[9px] font-bold uppercase bg-tertiary-container/20 text-tertiary border border-tertiary/40 rounded flex-shrink-0"
                      >
                        CONTENT
                      </span>
                    {/if}
                  </div>
                </td>

                <!-- Size -->
                <td class="p-3 whitespace-nowrap text-outline tabular-nums font-code-inline">
                  {formatBytes(item.content_length)}
                </td>

                <!-- Content Type -->
                <td class="p-3 whitespace-nowrap text-outline truncate max-w-xs font-code-inline">
                  {item.content_type || "—"}
                </td>

                <!-- Latency -->
                <td class="p-3 whitespace-nowrap text-outline tabular-nums font-code-inline">
                  {item.response_time_ms} ms
                </td>

                <!-- Actions -->
                <td class="p-3 whitespace-nowrap text-right">
                  <div class="flex items-center justify-end gap-1.5">
                    <IconButton
                      label={isExpanded
                        ? `Collapse inline content preview for ${item.path}`
                        : `Expand inline content preview for ${item.path}`}
                      title={isExpanded
                        ? "Collapse inline preview"
                        : "Expand inline content preview"}
                      onclick={() => toggleExpand(item)}
                      class="p-1 hover:bg-surface-container-high border border-surface-container-high text-outline hover:text-on-surface rounded cursor-pointer inline-flex items-center {isExpanded
                        ? 'bg-surface-container-high text-on-surface'
                        : ''}"
                    >
                      <FileCode class="w-3.5 h-3.5" />
                    </IconButton>

                    <IconButton
                      label={copiedPath === fullUrl
                        ? `Copied URL for ${item.path}`
                        : `Copy full URL for ${item.path}`}
                      title="Copy full URL to clipboard"
                      onclick={() => copyToClipboard(fullUrl)}
                      class="p-1 hover:bg-surface-container-high border border-surface-container-high text-outline hover:text-on-surface rounded cursor-pointer"
                    >
                      {#if copiedPath === fullUrl}
                        <Check class="w-3.5 h-3.5 text-tertiary" />
                      {:else}
                        <Copy class="w-3.5 h-3.5" />
                      {/if}
                    </IconButton>

                    {#if onScanReport}
                      <IconButton
                        label={`Audit ${item.path} in Workspace 01`}
                        title="Audit endpoint in Workspace 01"
                        onclick={() => onScanReport(fullUrl)}
                        class="p-1 hover:bg-surface-container-high border border-surface-container-high text-secondary hover:text-on-surface rounded cursor-pointer inline-flex items-center"
                      >
                        <Shield class="w-3.5 h-3.5" />
                      </IconButton>
                    {/if}

                    <a
                      href={fullUrl}
                      target="_blank"
                      rel="noreferrer"
                      aria-label={`Open ${item.path} in browser`}
                      class="p-1 hover:bg-surface-container-high border border-surface-container-high text-outline hover:text-on-surface rounded cursor-pointer inline-flex items-center"
                      title="Open in browser"
                    >
                      <ExternalLink class="w-3.5 h-3.5" aria-hidden="true" />
                    </a>
                  </div>
                </td>
              </tr>

              <!-- EXPANDED INLINE ACCORDION DRAWER -->
              {#if isExpanded}
                <tr class="bg-surface-container-lowest border-b border-surface-container-highest">
                  <td colspan="6" class="p-space-md">
                    <div
                      class="border border-surface-container-high rounded bg-surface-container-low p-space-md flex flex-col gap-space-sm"
                    >
                      <div
                        class="flex items-center justify-between border-b border-surface-container-high pb-2"
                      >
                        <div class="flex items-center gap-2">
                          <Terminal class="w-3.5 h-3.5 text-secondary" />
                          <span class="font-code-inline text-xs font-bold text-on-surface">
                            {fullUrl}
                          </span>
                          <span class="text-outline text-xs">
                            ({item.content_type || "unknown"})
                          </span>
                        </div>
                        <div class="flex items-center gap-2">
                          {#if previewBody}
                            <button
                              type="button"
                              onclick={() => copyContent(previewBody, item.path)}
                              class="px-2 py-0.5 bg-surface-container-high hover:bg-surface-bright text-on-surface font-label-sm rounded flex items-center gap-1 cursor-pointer transition-colors"
                            >
                              {#if copiedContentPath === item.path}
                                <Check class="w-3 h-3 text-tertiary" />
                                <span class="text-tertiary">Copied</span>
                              {:else}
                                <Copy class="w-3 h-3" />
                                <span>Copy Payload</span>
                              {/if}
                            </button>
                          {/if}
                          {#if onScanReport}
                            <button
                              type="button"
                              onclick={() => onScanReport(fullUrl)}
                              class="px-2 py-0.5 border border-secondary text-secondary hover:bg-secondary/10 font-label-sm font-semibold rounded flex items-center gap-1 cursor-pointer transition-colors"
                              title="Audit endpoint in Workspace 01"
                            >
                              <Shield class="w-3 h-3" />
                              <span>Audit in 01</span>
                            </button>
                          {/if}
                          <a
                            href={fullUrl}
                            target="_blank"
                            rel="noreferrer"
                            class="px-2 py-0.5 bg-secondary text-surface-container-lowest font-label-sm font-semibold rounded flex items-center gap-1 hover:opacity-90"
                          >
                            <ExternalLink class="w-3 h-3" />
                            <span>Open Web View</span>
                          </a>
                        </div>
                      </div>

                      <!-- Response Snippet Box -->
                      {#if isLoadingBody}
                        <div
                          class="p-4 flex items-center justify-center gap-2 text-outline text-xs"
                        >
                          <Loader2 class="w-3.5 h-3.5 animate-spin text-secondary" />
                          <span>Loading response preview...</span>
                        </div>
                      {:else if bodyError}
                        <div
                          class="p-3 bg-error-container/15 border border-error/40 rounded flex items-center justify-between gap-3 text-xs text-error"
                        >
                          <div class="flex items-center gap-2 min-w-0">
                            <AlertTriangle class="w-3.5 h-3.5 flex-shrink-0" />
                            <span class="truncate">
                              Failed to load response preview: {bodyError}
                            </span>
                          </div>
                          <button
                            type="button"
                            onclick={() => loadPathBody(item.path)}
                            class="px-2 py-0.5 bg-surface-container-high hover:bg-surface-bright text-on-surface font-label-sm rounded flex items-center gap-1 cursor-pointer flex-shrink-0 transition-colors"
                          >
                            <RefreshCw class="w-3 h-3" />
                            <span>Retry</span>
                          </button>
                        </div>
                      {:else if previewBody}
                        <pre
                          class="p-3 bg-surface-container-lowest rounded font-code-inline text-xs text-on-surface overflow-x-auto max-h-64 whitespace-pre-wrap break-all leading-relaxed select-text border border-surface-container-high">{previewBody}</pre>
                      {:else}
                        <div class="p-4 text-center text-outline text-xs">
                          No body payload returned for HTTP {item.status}.
                        </div>
                      {/if}
                    </div>
                  </td>
                </tr>
              {/if}
            {/each}
          {/if}
        </tbody>
      </table>
    </div>
  </div>
</div>

<!-- Save Custom Wordlist Modal -->
<ModalDialog
  open={showSaveModal}
  onClose={() => (showSaveModal = false)}
  labelledBy="save-wordlist-modal-title"
  dialogClass="animate-fade-in"
>
  <div
    class="bg-surface-container-low border border-surface-container-high rounded p-6 max-w-md w-full space-y-4 shadow-xl text-on-surface"
  >
    <div class="flex items-center justify-between pb-2 border-b border-surface-container-high">
      <h3 id="save-wordlist-modal-title" class="font-bold text-sm uppercase font-mono">
        Save Custom Wordlist
      </h3>
      <IconButton
        label="Close save custom wordlist dialog"
        onclick={() => (showSaveModal = false)}
        class="text-outline hover:text-on-surface cursor-pointer"
      >
        <X class="w-4 h-4" />
      </IconButton>
    </div>

    <div class="space-y-3 font-mono text-xs">
      <div>
        <label for="save-wordlist-name" class="text-outline uppercase text-[11px] block mb-1">
          Wordlist Name
        </label>
        <input
          id="save-wordlist-name"
          type="text"
          bind:value={saveListName}
          placeholder="e.g. My Target API Routes"
          class="w-full bg-surface-container-lowest p-2 rounded border border-surface-container-high text-on-surface"
        />
      </div>

      <div>
        <label for="save-wordlist-category" class="text-outline uppercase text-[11px] block mb-1">
          Category
        </label>
        <select
          id="save-wordlist-category"
          bind:value={saveListCategory}
          class="w-full bg-surface-container-lowest p-2 rounded border border-surface-container-high text-on-surface cursor-pointer"
        >
          <option value="custom">Custom</option>
          <option value="api">API Endpoints</option>
          <option value="paths">General Paths</option>
          <option value="backups">Backups</option>
          <option value="files">Files & Secrets</option>
        </select>
      </div>

      <div class="text-outline text-[11px]">
        Saving {parsedPaths.length} paths to local SQLite database and filesystem storage.
      </div>
    </div>

    <div class="flex items-center justify-end gap-2 pt-2 border-t border-surface-container-high">
      <button
        type="button"
        onclick={() => (showSaveModal = false)}
        class="px-3 py-1.5 text-xs text-outline hover:text-on-surface rounded cursor-pointer"
      >
        Cancel
      </button>
      <button
        type="button"
        onclick={handleSaveWordlist}
        disabled={!saveListName.trim() || isSavingList}
        class="px-4 py-1.5 bg-primary text-on-primary font-bold text-xs rounded cursor-pointer disabled:opacity-50"
      >
        {isSavingList ? "Saving..." : "Save Wordlist"}
      </button>
    </div>
  </div>
</ModalDialog>

<!-- Dynamic Permutation Generator Modal -->
<ModalDialog
  open={showGenModal}
  onClose={() => (showGenModal = false)}
  labelledBy="dynamic-wordlist-modal-title"
  dialogClass="animate-fade-in"
>
  <div
    class="bg-surface-container-low border border-surface-container-high rounded p-6 max-w-lg w-full space-y-4 shadow-xl text-on-surface"
  >
    <div class="flex items-center justify-between pb-2 border-b border-surface-container-high">
      <div class="flex items-center gap-2">
        <Wand2 class="w-4 h-4 text-primary" />
        <h3 id="dynamic-wordlist-modal-title" class="font-bold text-sm uppercase font-mono">
          Dynamic Wordlist Generator
        </h3>
      </div>
      <IconButton
        label="Close dynamic wordlist generator dialog"
        onclick={() => (showGenModal = false)}
        class="text-outline hover:text-on-surface cursor-pointer"
      >
        <X class="w-4 h-4" />
      </IconButton>
    </div>

    <div class="space-y-3 font-mono text-xs">
      <div>
        <label for="gen-base-words" class="text-outline uppercase text-[11px] block mb-1">
          Base Keywords (comma-separated)
        </label>
        <input
          id="gen-base-words"
          type="text"
          bind:value={genBaseWords}
          class="w-full bg-surface-container-lowest p-2 rounded border border-surface-container-high text-on-surface"
        />
      </div>

      <div>
        <label for="gen-directories" class="text-outline uppercase text-[11px] block mb-1">
          Prefix Directories (comma-separated)
        </label>
        <input
          id="gen-directories"
          type="text"
          bind:value={genDirs}
          class="w-full bg-surface-container-lowest p-2 rounded border border-surface-container-high text-on-surface"
        />
      </div>

      <div>
        <label for="gen-extensions" class="text-outline uppercase text-[11px] block mb-1">
          Extensions (comma-separated)
        </label>
        <input
          id="gen-extensions"
          type="text"
          bind:value={genExts}
          class="w-full bg-surface-container-lowest p-2 rounded border border-surface-container-high text-on-surface"
        />
      </div>

      <div class="flex items-center gap-6 pt-1 text-xs font-mono">
        <AccessibleCheckbox
          bind:checked={genDotfiles}
          size="sm"
          label="Include Dotfiles (e.g. .env, .git)"
        />
        <AccessibleCheckbox
          bind:checked={genBackups}
          size="sm"
          label="Include Backups (.bak, .old)"
        />
      </div>
    </div>

    {#if generatorError}
      <div
        class="p-2.5 bg-surface-container-lowest border border-amber-500/40 rounded flex items-center gap-2 text-xs text-amber-400 font-mono"
      >
        <AlertTriangle class="w-4 h-4 flex-shrink-0" />
        <span>{generatorError}</span>
      </div>
    {/if}

    <div class="flex items-center justify-end gap-2 pt-2 border-t border-surface-container-high">
      <button
        type="button"
        onclick={() => (showGenModal = false)}
        class="px-3 py-1.5 text-xs text-outline hover:text-on-surface rounded cursor-pointer"
      >
        Cancel
      </button>
      <button
        type="button"
        onclick={handleGenerateDynamic}
        disabled={isGenerating}
        class="px-4 py-1.5 bg-primary text-on-primary font-bold text-xs rounded cursor-pointer disabled:opacity-50 flex items-center gap-1.5"
      >
        {#if isGenerating}
          <Loader2 class="w-3.5 h-3.5 animate-spin" />
          <span>Generating...</span>
        {:else}
          <Sparkles class="w-3.5 h-3.5" />
          <span>Generate & Append</span>
        {/if}
      </button>
    </div>
  </div>
</ModalDialog>

<ConfirmDialog
  isOpen={pendingDeleteWordlist !== null}
  title="Delete Custom Wordlist"
  message={pendingDeleteWordlist
    ? `Permanently delete custom wordlist "${pendingDeleteWordlist.name}" (${pendingDeleteWordlist.item_count} paths)? This action cannot be undone.`
    : ""}
  confirmLabel="Delete Wordlist"
  cancelLabel="Cancel"
  variant="danger"
  isLoading={isDeletingWordlist}
  onConfirm={confirmDeleteCustomPreset}
  onCancel={() => (pendingDeleteWordlist = null)}
/>
