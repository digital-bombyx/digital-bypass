<script lang="ts">
  import { t } from "$lib/i18n.svelte";
  import { RefreshCw, Loader } from "@lucide/svelte";

  /** Пока данных нет: «загрузка…» или ошибка с кнопкой «Повторить» — вместо пустой вкладки. */
  let { error = null, onretry }: { error?: string | null; onretry: () => void } = $props();
</script>

<section class="card block state fade-in" role={error ? "alert" : "status"}>
  {#if error}
    <div class="err mono">{t("Не удалось получить состояние", "Could not get the state")}: {error}</div>
    <div><button class="btn sm" onclick={onretry}><RefreshCw size={12} /> {t("Повторить", "Retry")}</button></div>
  {:else}
    <div class="faint mono"><span class="spin"><Loader size={13} /></span> {t("загрузка…", "loading…")}</div>
  {/if}
</section>

<style>
  .state {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 16px;
  }
  .err {
    color: var(--danger-text);
    font-size: 12px;
    white-space: pre-wrap;
  }
  .faint {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
  }
  .spin {
    display: inline-grid;
    animation: spin 1s linear infinite;
  }
  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }
</style>
