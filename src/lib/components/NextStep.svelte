<script lang="ts">
  import type { Snippet } from "svelte";
  import { t } from "$lib/i18n.svelte";
  import { ArrowRight } from "@lucide/svelte";

  /** Подсказка «что сделать дальше» под включённым модулем: текст и кнопки действий. */
  let { text, children }: { text: string; children?: Snippet } = $props();
</script>

<div class="next" role="note">
  <div class="nt mono"><ArrowRight size={12} /> {t("следующий шаг", "next step")}</div>
  <div class="nx">{text}</div>
  {#if children}<div class="na">{@render children()}</div>{/if}
</div>

<style>
  .next {
    align-self: stretch;
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    border-radius: var(--radius);
    border: 1px solid color-mix(in srgb, var(--accent) 35%, transparent);
    background: color-mix(in srgb, var(--accent) 8%, transparent);
    text-align: left;
  }
  .nt {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--accent);
  }
  .nx {
    font-size: 12.5px;
    line-height: 1.5;
  }
  .na {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
  }
</style>
