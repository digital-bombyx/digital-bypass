<script lang="ts">
  import { api, type TgSpeed, type TgTransfer } from "$lib/api";
  import { toast } from "$lib/state.svelte";
  import { t } from "$lib/i18n.svelte";
  import { Gauge, Loader } from "@lucide/svelte";

  let busy = $state(false);
  let r = $state<TgSpeed | null>(null);

  async function run() {
    if (busy) return;
    busy = true;
    r = null;
    try {
      r = await api.tgSpeed();
    } catch (e) {
      toast(String(e));
    } finally {
      busy = false;
    }
  }

  const mbit = (bps: number) => ((bps * 8) / 1e6).toFixed(bps * 8 < 1e7 ? 1 : 0);
  const mb = (b: number) => (b / 1048576).toFixed(1);
  const stText = (x: TgTransfer) =>
    ({
      ok: t("ок", "ok"),
      slow: t("медленно", "slow"),
      stalled: t(`встала на ${mb(x.bytes)} МБ`, `stalled at ${mb(x.bytes)} MB`),
      blocked: t("недоступно", "unreachable"),
    })[x.status];
  const stCls = (x: TgTransfer) => (x.status === "ok" ? "ok" : x.status === "blocked" ? "bad" : "warn");
  const throttled = $derived(!!r && [r.download, r.upload].some((x) => x.status === "stalled" || x.status === "slow"));
</script>

<section class="card block">
  <div class="head">
    <div class="label">{t("скорость telegram", "telegram speed")}</div>
    <button class="btn sm" disabled={busy} onclick={run}>
      {#if busy}<span class="spin"><Loader size={12} /></span>{:else}<Gauge size={12} />{/if}
      {busy ? t("Меряю… (до минуты)", "Measuring… (up to a minute)") : t("Проверить", "Check")}
    </button>
  </div>
  <div class="hint faint mono">
    {t(
      "Напрямую, мимо прокси: задержка до дата-центров, скачивание картинки с telegram.org (~31 МБ) и отправка 10 МБ на сервер загрузки. Замедление провайдером видно как низкая скорость или передача, которая встала. Методика — dpi-detector (Runnin4ik, MIT).",
      "Direct, bypassing the proxy: latency to the data centers, downloading an image from telegram.org (~31 MB) and sending 10 MB to the upload server. ISP throttling shows as low speed or a transfer that stalls. Method from dpi-detector (Runnin4ik, MIT).",
    )}
  </div>
  {#if r}
    <div class="dcs mono">
      {#each r.dcs as d (d.dc)}
        <span class="chip {d.ms !== null ? 'ok' : 'bad'}" title={d.ip}>DC{d.dc} {d.ms !== null ? `${d.ms} ${t("мс", "ms")}` : "×"}</span>
      {/each}
    </div>
    {#each [[t("скачивание", "download"), r.download], [t("отправка", "upload"), r.upload]] as [name, x] (name)}
      {@const tr = x as TgTransfer}
      <div class="it mono" title={tr.detail ?? ""}>
        <span>{name}</span>
        <span class="faint">{mbit(tr.bps)} {t("Мбит/с", "Mbit/s")} · {mb(tr.bytes)} {t("МБ", "MB")} / {tr.secs.toFixed(1)} {t("с", "s")}</span>
        <span class="chip {stCls(tr)}">{stText(tr)}</span>
      </div>
    {/each}
    {#if r.dcs.every((d) => d.ms === null)}
      <div class="vx">{t("Дата-центры Telegram напрямую недоступны — нужен Telegram-прокси (он выше).", "Telegram data centers are unreachable directly — the Telegram proxy (above) is needed.")}</div>
    {:else if throttled}
      <div class="vx">{t("Похоже на замедление Telegram провайдером. Telegram-прокси обходит его через WebSocket.", "Looks like the ISP throttles Telegram. The Telegram proxy bypasses it over WebSocket.")}</div>
    {/if}
  {/if}
</section>

<style>
  .block {
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .hint {
    font-size: 11px;
  }
  .dcs {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    font-size: 11.5px;
  }
  .it {
    display: grid;
    grid-template-columns: 1fr auto auto;
    gap: 10px;
    align-items: center;
    font-size: 12px;
    padding-top: 6px;
    border-top: 1px solid var(--border-soft);
  }
  .vx {
    font-size: 12.5px;
    line-height: 1.5;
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
  .chip.ok {
    color: var(--ok);
    border-color: rgba(63, 185, 120, 0.4);
    background: var(--ok-soft);
  }
  .chip.warn {
    color: var(--warn);
    border-color: rgba(210, 153, 34, 0.4);
    background: var(--warn-soft);
  }
  .chip.bad {
    color: var(--danger-text);
    border-color: var(--danger-line);
    background: var(--danger-soft);
  }
</style>
