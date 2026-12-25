<script module lang="ts">
  let lastNonDialogTrigger: HTMLElement | null = null;
</script>

<script lang="ts">
  import type { Snippet } from "svelte";

  type AccessibleNameProps =
    { labelledBy: string; label?: string } | { labelledBy?: string; label: string };

  type ModalDialogProps = AccessibleNameProps & {
    open: boolean;
    onClose: () => void;
    dismissible?: boolean;
    backdrop?: "default" | "blur";
    printable?: boolean;
    dialogClass?: string;
    children: Snippet;
  };

  let {
    open = false,
    onClose,
    dismissible = true,
    labelledBy,
    label,
    backdrop = "default",
    printable = false,
    dialogClass = "",
    children,
  }: ModalDialogProps = $props();

  let dialogEl: HTMLDialogElement | undefined = $state();
  let returnFocusTo: HTMLElement | null = null;

  const FOCUSABLE_SELECTOR = [
    "a[href]",
    "area[href]",
    "button:not([disabled])",
    'input:not([disabled]):not([type="hidden"])',
    "select:not([disabled])",
    "textarea:not([disabled])",
    '[tabindex]:not([tabindex="-1"])',
    '[contenteditable="true"]',
  ].join(", ");

  function getFocusableElements(container: HTMLElement): HTMLElement[] {
    return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter((el) => {
      if (el.hasAttribute("hidden") || el.closest("[hidden]")) return false;
      if (el.getAttribute("aria-hidden") === "true") return false;
      const style = window.getComputedStyle(el);
      return style.display !== "none" && style.visibility !== "hidden";
    });
  }

  function focusInitialElement(dialog: HTMLDialogElement) {
    const autoFocusEl = dialog.querySelector<HTMLElement>("[autofocus]:not([disabled])");
    if (autoFocusEl) {
      autoFocusEl.focus();
      return;
    }

    const focusables = getFocusableElements(dialog);
    if (focusables.length > 0) {
      focusables[0].focus();
      return;
    }

    dialog.focus();
  }

  function restoreFocus(target: HTMLElement | null) {
    queueMicrotask(() => {
      if (document.querySelector("dialog[open]")) {
        return;
      }
      lastNonDialogTrigger = null;
      if (target?.isConnected) {
        target.focus();
      }
    });
  }

  $effect(() => {
    const dialog = dialogEl;
    if (!dialog) return;

    if (open) {
      if (!dialog.open) {
        const active =
          document.activeElement instanceof HTMLElement ? document.activeElement : null;
        const isRealTrigger =
          active !== null &&
          active !== document.body &&
          active !== document.documentElement &&
          !active.closest("dialog");

        if (isRealTrigger) {
          returnFocusTo = active;
          lastNonDialogTrigger = active;
        } else if (lastNonDialogTrigger?.isConnected) {
          returnFocusTo = lastNonDialogTrigger;
        } else {
          returnFocusTo = null;
        }

        dialog.showModal();
        focusInitialElement(dialog);
      }
    } else if (dialog.open) {
      const target = returnFocusTo;
      returnFocusTo = null;
      dialog.close();
      restoreFocus(target);
    }
  });

  $effect(() => {
    return () => {
      const dialog = dialogEl;
      if (dialog?.open) {
        const target = returnFocusTo;
        returnFocusTo = null;
        dialog.close();
        restoreFocus(target);
      }
    };
  });

  function handleCancel(event: Event) {
    event.preventDefault();
    if (dismissible) {
      onClose();
    }
  }

  function handleClose() {
    if (open) {
      if (dismissible) {
        onClose();
      } else if (dialogEl && !dialogEl.open) {
        dialogEl.showModal();
      }
    }
  }

  function handleClick(event: MouseEvent) {
    if (!dismissible) return;
    if (event.target === dialogEl) {
      onClose();
    }
  }

  function handleKeydown(event: KeyboardEvent) {
    if (event.key !== "Tab" || !dialogEl) return;

    const focusables = getFocusableElements(dialogEl);
    if (focusables.length === 0) {
      event.preventDefault();
      dialogEl.focus();
      return;
    }

    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement;

    if (event.shiftKey) {
      if (active === first || active === dialogEl || !dialogEl.contains(active)) {
        event.preventDefault();
        last.focus();
      }
    } else if (active === last || !dialogEl.contains(active)) {
      event.preventDefault();
      first.focus();
    }
  }
</script>

<dialog
  bind:this={dialogEl}
  class="modal-dialog {backdrop === 'blur' ? 'modal-dialog-blur' : ''} {dialogClass}"
  data-printable={printable ? "true" : undefined}
  aria-labelledby={labelledBy}
  aria-label={label}
  tabindex="-1"
  oncancel={handleCancel}
  onclose={handleClose}
  onclick={handleClick}
  onkeydown={handleKeydown}
>
  {#if open}
    {@render children()}
  {/if}
</dialog>
