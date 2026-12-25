<script lang="ts">
  import type { Snippet } from "svelte";

  interface Props {
    label: string;
    id?: string;
    visuallyHidden?: boolean;
    class?: string;
    labelClass?: string;
    hint?: string;
    hintClass?: string;
    children: Snippet<[string]>;
  }

  const generatedId = $props.id();

  let {
    label,
    id,
    visuallyHidden = false,
    class: className = "",
    labelClass = "",
    hint,
    hintClass = "",
    children,
  }: Props = $props();

  const fieldId = $derived(id ?? generatedId);
</script>

{#if className}
  <div class={className}>
    {#if !visuallyHidden && hint}
      <div class="flex items-center justify-between gap-2">
        <label for={fieldId} class={labelClass}>{label}</label>
        <span class={hintClass}>{hint}</span>
      </div>
    {:else}
      <label for={fieldId} class={visuallyHidden ? "sr-only" : labelClass}>{label}</label>
    {/if}
    {@render children(fieldId)}
  </div>
{:else}
  {#if !visuallyHidden && hint}
    <div class="flex items-center justify-between gap-2">
      <label for={fieldId} class={labelClass}>{label}</label>
      <span class={hintClass}>{hint}</span>
    </div>
  {:else}
    <label for={fieldId} class={visuallyHidden ? "sr-only" : labelClass}>{label}</label>
  {/if}
  {@render children(fieldId)}
{/if}
