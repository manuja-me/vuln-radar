import type { WordlistItem, WordlistRecord, DynamicWordlistParams } from "$lib/types";

export interface WordlistPreset {
  id: string;
  name: string;
  description: string;
  selectedIds: string[];
}

export const WORDLIST_PRESETS: WordlistPreset[] = [
  {
    id: "balanced",
    name: "Default Balanced (Essential Paths)",
    description:
      "Standard reconnaissance covering critical secrets, common portals, and API specs.",
    selectedIds: ["common_paths", "sensitive_files", "api_documentation"],
  },
  {
    id: "quick",
    name: "Quick Recon (Top Paths)",
    description:
      "Fastest pass targeting admin panels, authentication portals, and exposed dotfiles.",
    selectedIds: ["common_paths", "sensitive_files"],
  },
  {
    id: "directories",
    name: "Directory & Structure Audit",
    description: "Audits folder structures, static assets, and subdirectories.",
    selectedIds: ["common_paths", "directory_names"],
  },
  {
    id: "sensitive_leaks",
    name: "Sensitive Files & Backup Hunt",
    description: "Focused scan targeting SQL dumps, git repositories, .env files, and backups.",
    selectedIds: ["sensitive_files", "backup_archives"],
  },
  {
    id: "full",
    name: "Full Comprehensive Audit",
    description: "Scans all built-in wordlists (over 100+ high-fidelity paths & probes).",
    selectedIds: [
      "common_paths",
      "directory_names",
      "sensitive_files",
      "backup_archives",
      "api_documentation",
      "debuggers_telemetry",
    ],
  },
  {
    id: "custom",
    name: "Custom Wordlist Only",
    description: "Scans exclusively with user-provided paths from a .txt file or manual input.",
    selectedIds: [],
  },
];

export function computeUniquePaths(
  wordlists: Pick<WordlistItem, "id" | "paths">[],
  selectedIds: string[],
  customPaths: string[] = []
): string[] {
  const set = new Set<string>();

  for (const wl of wordlists) {
    if (selectedIds.includes(wl.id)) {
      for (const p of wl.paths) {
        const clean = p.trim();
        if (clean) set.add(clean.startsWith("/") ? clean : `/${clean}`);
      }
    }
  }

  for (const p of customPaths) {
    const clean = p.trim();
    if (clean) set.add(clean.startsWith("/") ? clean : `/${clean}`);
  }

  return Array.from(set).sort();
}

export function exportWordlistTxt(paths: string[], filename: string = "vulnradar-wordlist.txt") {
  const content = paths.join("\n");
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

async function invokeTauri<T>(cmd: string, args: Record<string, unknown> = {}): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return await invoke<T>(cmd, args);
}

export async function fetchWordlistsFromBackend(): Promise<WordlistRecord[]> {
  return await invokeTauri<WordlistRecord[]>("get_wordlists");
}

export async function saveWordlistToBackend(item: WordlistRecord): Promise<WordlistRecord> {
  try {
    return await invokeTauri<WordlistRecord>("save_wordlist", { item });
  } catch (e) {
    console.warn("Backend save_wordlist not available:", e);
    return item;
  }
}

export async function deleteWordlistFromBackend(id: string): Promise<void> {
  try {
    await invokeTauri<void>("delete_wordlist", { id });
  } catch (e) {
    console.warn("Backend delete_wordlist not available:", e);
  }
}

export async function generateDynamicWordlistBackend(
  params: DynamicWordlistParams
): Promise<string[]> {
  return await invokeTauri<string[]>("generate_dynamic_wordlist", { params });
}

export async function exportWordlistToDisk(filename: string, paths: string[]): Promise<string> {
  try {
    return await invokeTauri<string>("export_wordlist_file", { filename, paths });
  } catch (e) {
    console.warn(
      "Backend export_wordlist_file not available, falling back to browser download:",
      e
    );
    exportWordlistTxt(paths, filename);
    return filename;
  }
}

export async function getServerPort(): Promise<number> {
  try {
    return await invokeTauri<number>("get_server_port");
  } catch (e) {
    console.warn("Could not get server port:", e);
    return 0;
  }
}

export async function downloadWordlistFromServer(
  id: string,
  filename?: string,
  fallbackPaths: string[] = []
): Promise<void> {
  const safeFilename = filename || `${id}.txt`;
  try {
    const port = await getServerPort();
    if (port > 0) {
      const downloadUrl = `http://127.0.0.1:${port}/api/wordlist/download?id=${encodeURIComponent(id)}`;
      const response = await fetch(downloadUrl);
      if (response.ok) {
        const blob = await response.blob();
        const disposition = response.headers.get("Content-Disposition");
        let resolvedFilename = safeFilename;
        if (disposition && disposition.includes("filename=")) {
          const match = disposition.match(/filename="?([^";]+)"?/);
          if (match && match[1]) resolvedFilename = match[1];
        }
        const blobUrl = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = blobUrl;
        a.download = resolvedFilename;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(blobUrl);
        return;
      }
    }
  } catch (e) {
    console.warn("Server HTTP download failed, using client-side fallback:", e);
  }

  // Fallback if local HTTP server is unavailable
  exportWordlistTxt(fallbackPaths, safeFilename);
}
