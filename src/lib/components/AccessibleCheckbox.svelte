<script lang="ts">
  import { Check } from "lucide-svelte";

  interface Props {
    checked?: boolean;
    label: string;
    size?: "sm" | "md";
    id?: string;
    disabled?: boolean;
  }

  let { checked = $bindable(false), label, size = "md", id, disabled = false }: Props = $props();
</script>

<label
  class="flex items-center gap-2 cursor-pointer text-on-surface-variant hover:text-on-surface select-none group {disabled
    ? 'opacity-50 cursor-not-allowed'
    : ''}"
>
  <input {id} type="checkbox" bind:checked {disabled} class="sr-only peer" />
  <span
    aria-hidden="true"
    class="focus-ring-indicator {size === 'sm'
      ? 'w-3.5 h-3.5'
      : 'w-4 h-4'} rounded flex items-center justify-center border transition-colors shrink-0 {checked
      ? 'bg-primary border-primary text-on-primary'
      : 'bg-surface-container-lowest border-surface-container-high group-hover:border-outline'}"
  >
    {#if checked}
      <Check class="w-2.5 h-2.5 stroke-[3]" />
    {/if}
  </span>
  <span>{label}</span>
</label>
