<script lang="ts">
  import { tick } from "svelte";
  import { AlertTriangle, Trash2, X } from "lucide-svelte";

  let {
    isOpen = false,
    title = "Confirm Action",
    message = "Are you sure you want to continue?",
    confirmLabel = "Confirm",
    cancelLabel = "Cancel",
    variant = "danger",
    isLoading = false,
    onConfirm,
    onCancel,
  }: {
    isOpen: boolean;
    title: string;
    message: string;
    confirmLabel?: string;
    cancelLabel?: string;
    variant?: "danger" | "warning";
    isLoading?: boolean;
    onConfirm: () => void | Promise<void>;
    onCancel: () => void;
  } = $props();

  let cancelBtnRef = $state<HTMLButtonElement | null>(null);
  let previouslyFocused: HTMLElement | null = null;
  const dialogId = `confirm-dialog-${Math.random().toString(36).slice(2, 8)}`;

  $effect(() => {
    if (!isOpen) return;

    previouslyFocused = document.activeElement as HTMLElement | null;

    tick().then(() => {
      cancelBtnRef?.focus();
    });

    const handleCaptureKeydown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        if (!isLoading) {
          onCancel();
        }
      }
    };

    window.addEventListener("keydown", handleCaptureKeydown, { capture: true });

    return () => {
      window.removeEventListener("keydown", handleCaptureKeydown, { capture: true });
      previouslyFocused?.focus?.();
      previouslyFocused = null;
    };
  });
</script>

{#if isOpen}
  <div
    class="fixed inset-0 z-[100] flex items-center justify-center bg-black/70 backdrop-blur-xs p-4 animate-fade-in"
    onclick={(e) => {
      if (e.target === e.currentTarget && !isLoading) onCancel();
    }}
    role="presentation"
  >
    <div
      role="alertdialog"
      aria-modal="true"
      aria-labelledby={`${dialogId}-title`}
      aria-describedby={`${dialogId}-desc`}
      class="bg-surface-container border border-surface-container-high rounded-lg w-full max-w-md shadow-2xl overflow-hidden text-on-surface font-mono"
    >
      <!-- Header -->
      <div
        class="px-4 py-3.5 border-b border-surface-container-high flex items-center justify-between gap-3 bg-surface-container-low"
      >
        <div class="flex items-center gap-2.5 min-w-0">
          <div
            class="w-7 h-7 rounded flex items-center justify-center shrink-0 {variant === 'danger'
              ? 'bg-error/15 text-error border border-error/30'
              : 'bg-amber-500/15 text-amber-400 border border-amber-500/30'}"
          >
            {#if variant === "danger"}
              <Trash2 class="w-3.5 h-3.5" />
            {:else}
              <AlertTriangle class="w-3.5 h-3.5" />
            {/if}
          </div>
          <h2
            id={`${dialogId}-title`}
            class="text-xs font-black uppercase tracking-tight text-on-surface truncate"
          >
            {title}
          </h2>
        </div>
        <button
          type="button"
          disabled={isLoading}
          onclick={onCancel}
          aria-label="Close confirmation dialog"
          class="p-1 text-outline hover:text-on-surface hover:bg-surface-container-highest rounded transition-colors cursor-pointer disabled:opacity-50"
        >
          <X class="w-4 h-4" />
        </button>
      </div>

      <!-- Message Body -->
      <div class="p-5">
        <p id={`${dialogId}-desc`} class="text-xs text-on-surface-variant leading-relaxed">
          {message}
        </p>
      </div>

      <!-- Actions Footer -->
      <div
        class="px-4 py-3 border-t border-surface-container-high bg-surface-container-low flex items-center justify-end gap-2"
      >
        <button
          bind:this={cancelBtnRef}
          type="button"
          disabled={isLoading}
          onclick={onCancel}
          class="px-3.5 py-1.5 bg-surface-container-lowest hover:bg-surface-container-highest text-on-surface border border-surface-container-high rounded text-xs font-bold uppercase transition-colors cursor-pointer disabled:opacity-50"
        >
          {cancelLabel}
        </button>
        <button
          type="button"
          disabled={isLoading}
          onclick={onConfirm}
          class="px-3.5 py-1.5 rounded text-xs font-bold uppercase transition-opacity cursor-pointer disabled:opacity-50 {variant ===
          'danger'
            ? 'bg-error text-white hover:opacity-90'
            : 'bg-primary text-on-primary hover:opacity-90'}"
        >
          {isLoading ? "Processing..." : confirmLabel}
        </button>
      </div>
    </div>
  </div>
{/if}
