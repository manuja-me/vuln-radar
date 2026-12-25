<script lang="ts">
  import type { Snippet } from "svelte";
  import type { HTMLButtonAttributes } from "svelte/elements";

  interface Props extends Omit<HTMLButtonAttributes, "aria-label" | "children"> {
    label: string;
    children: Snippet;
  }

  let { label, type = "button", title, class: className = "", children, ...rest }: Props = $props();
</script>

<button {type} aria-label={label} {title} class={className} {...rest}>
  <span aria-hidden="true" class="contents">
    {@render children()}
  </span>
</button>
