<script lang="ts">
  import "../app.css";
  let { children } = $props();
</script>

<div
  class="h-screen w-screen overflow-hidden flex flex-col bg-[var(--color-canvas)] text-[var(--color-text-body)] transition-colors duration-150 print:h-auto print:w-auto print:overflow-visible print:bg-white"
>
  {@render children?.()}
</div>
