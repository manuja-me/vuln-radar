export interface KeyboardShortcut {
  id: string;
  key: string;
  description: string;
  footerLabel?: string;
  showInFooter?: boolean;
}

export const KEYBOARD_SHORTCUTS: KeyboardShortcut[] = [
  {
    id: "focus-target",
    key: "⌘ / Ctrl + K",
    description: "Focus target URL audit input",
    footerLabel: "⌘K Target",
    showInFooter: true,
  },
  {
    id: "search-findings",
    key: "/",
    description: "Focus findings search filter",
    footerLabel: "/ Search",
    showInFooter: true,
  },
  {
    id: "open-fleet",
    key: "⌘ / Ctrl + B",
    description: "Open Fleet Batch Scanner",
    footerLabel: "⌘B Fleet",
    showInFooter: true,
  },
  {
    id: "open-history",
    key: "⌘ / Ctrl + H",
    description: "Open Scan History Archive",
  },
  {
    id: "open-watchdog",
    key: "⌘ / Ctrl + M",
    description: "Open Continuous Watchdog",
  },
  {
    id: "open-options",
    key: "⌘ / Ctrl + O",
    description: "Open Scan Parameters & Headers",
    footerLabel: "⌘O Options",
    showInFooter: true,
  },
  {
    id: "open-settings",
    key: "⌘ / Ctrl + ,",
    description: "Open Settings Workspace",
    footerLabel: "⌘, Settings",
    showInFooter: true,
  },
  {
    id: "export-report",
    key: "⌘ / Ctrl + E",
    description: "Export Report (Markdown, JSON, CSV, cURL)",
  },
  {
    id: "print-report",
    key: "⌘ / Ctrl + P",
    description: "Open Executive PDF / Print Report",
  },
  {
    id: "open-help",
    key: "?",
    description: "Open keyboard shortcuts guide",
    footerLabel: "? Help",
    showInFooter: true,
  },
  {
    id: "escape",
    key: "Esc",
    description: "Close active dialog or return to Audit",
  },
];

export const FOOTER_SHORTCUTS = KEYBOARD_SHORTCUTS.filter((s) => s.showInFooter);
