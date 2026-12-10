<script lang="ts">
  import { api, type VolumeProbe, type VolumeAsReport } from "$lib/api";
  import { toast } from "$lib/state.svelte";
  import { t } from "$lib/i18n.svelte";
  import { Gauge, Loader, Square, Network } from "@lucide/svelte";

  // Свой адрес (сервер Xray и т. п.).
  let target = $state("");
  let snis = $state("");
  let busy = $state(false);
  let probes = $state<VolumeProbe[] | null>(null);

  // Хостинги по сетям.
  let all = $state(false);
  let scanning = $state(false);
  let asr = $state<VolumeAsReport | null>(null);

  async function checkOwn() {
    if (busy || !target.trim()) return;
    busy = true;
    probes = null;
    try {
      probes = await api.volumeCheck(target, snis.split(/[\s,;]+/).filter((s) => s.includes(".")));
    } catch (e) {
      toast(String(e));
    } finally {
      busy = false;
    }
  }

  async function scanAs() {
    if (scanning) return;
    scanning = true;
    asr = null;
    try {
      asr = await api.volumeScanAs(all);
    } catch (e) {
      toast(String(e));
    } finally {
      scanning = false;
    }
  }

  const resText = (v: VolumeProbe) =>
    ({
      ok: t(`${v.at_kb} КБ прошло`, `${v.at_kb} KB passed`),
      cut: t(`сброс на ~${v.at_kb} КБ`, `reset at ~${v.at_kb} KB`),
      stall: t(`заморозка на ~${v.at_kb} КБ`, `freeze at ~${v.at_kb} KB`),
      early: t(`оборвалось на ${v.at_kb} КБ`, `cut at ${v.at_kb} KB`),
      no_tcp: t("нет TCP", "no TCP"),
      no_tls: t("нет TLS", "no TLS"),
    })[v.result];
  const resCls = (v: VolumeProbe) => (v.result === "ok" ? "ok" : v.result === "cut" || v.result === "stall" ? "bad" : "");
</script>

<div class="vol">
  <section class="card block">
    <div class="label">{t("ограничение объёма (16–20 КБ)", "volume limit (16–20 KB)")}</div>
    <p class="muted text">
      {t(
        "С 2025 года соединения к зарубежным хостингам режут или замораживают после ~16–20 КБ — по сети назначения, а не по имени сайта. Проверка шлёт по одному соединению запросы по 4 КБ и показывает, на каком килобайте оно умерло. Таймаут — 3×RTT, обычная задержка за заморозку не считается.",
        "Since 2025 connections to foreign hostings are cut or frozen after ~16–20 KB — by destination network, not by site name. The check sends 4 KB requests over one connection and shows at which kilobyte it died. The timeout is 3×RTT, so plain latency isn't taken for a freeze.",
      )}
    </p>
  </section>

  <section class="card block">
    <div class="label">{t("свой сервер", "your server")}</div>
    <div class="row">
      <input class="input" placeholder="203.0.113.7:443" bind:value={target} onkeydown={(e) => e.key === "Enter" && checkOwn()} />
      <button class="btn primary" disabled={busy || !target.trim()} onclick={checkOwn}>
        {#if busy}<span class="spin"><Loader size={13} /></span>{:else}<Gauge size={13} />{/if}
        {t("Проверить", "Check")}
      </button>
    </div>
    <label class="field">
      <span class="k mono">{t("имена SNI (необязательно): например, SNI вашего Reality", "SNI names (optional): e.g. your Reality SNI")}</span>
      <textarea class="textarea" spellcheck="false" rows="2" placeholder="www.microsoft.com" bind:value={snis}></textarea>
    </label>
    <div class="hint faint mono">{t("Без имени и с каждым из имён. Режется без имени, а с именем из белого списка проходит — значит, Reality с этим SNI на сервере будет работать.", "Without a name and with each name. Cut without a name but passing with a whitelisted name means Reality with that SNI will work on the server.")}</div>
    {#if probes}
      {#each probes as p, i (i)}
        <div class="it mono" title={p.detail ?? ""}>
          <span class="name">{p.sni ?? t("без SNI", "no SNI")}</span>
          <span class="faint">{p.rtt_ms !== null ? `RTT ${p.rtt_ms} ${t("мс", "ms")}` : ""}</span>
          <span class="chip {resCls(p)}">{resText(p)}</span>
        </div>
      {/each}
    {/if}
  </section>

  <section class="card block">
    <div class="label">{t("хостинги и CDN по сетям", "hostings and CDNs by network")}</div>
    <div class="hint faint mono">{t("Hetzner, OVH, DigitalOcean, Vultr, Cloudflare, AWS и др. Если адрес режется, проверяются имена из белых списков: какое из них спасает. Адреса и белый список — из dpi-detector (Runnin4ik, MIT).", "Hetzner, OVH, DigitalOcean, Vultr, Cloudflare, AWS, etc. If an address is cut, whitelisted names are tried to see which one rescues it. Addresses and the whitelist come from dpi-detector (Runnin4ik, MIT).")}</div>
    <div class="actions">
      <label class="chk mono"><input type="checkbox" bind:checked={all} disabled={scanning} /> {t("все адреса (дольше)", "all addresses (slower)")}</label>
      <span class="grow"></span>
      {#if scanning}
        <button class="btn sm" onclick={() => api.volumeStop()}><Square size={12} /> {t("Стоп", "Stop")}</button>
      {/if}
      <button class="btn primary" disabled={scanning} onclick={scanAs}>
        {#if scanning}<span class="spin"><Loader size={13} /></span>{:else}<Network size={13} />{/if}
        {scanning ? t("Проверяю…", "Checking…") : t("Проверить сети", "Check networks")}
      </button>
    </div>
    {#if asr}
      <div class="sum mono">
        {asr.ok} {t("без ограничения", "unrestricted")} · {asr.limited} {t("режутся по объёму", "volume-limited")}{asr.limited ? ` · ${asr.rescued} ${t("спасает белый SNI", "rescued by a white SNI")}` : ""}
      </div>
      {#each asr.rows as r (r.target.id)}
        <div class="it mono" title={r.plain.detail ?? ""}>
          <span class="name">{r.target.provider} <span class="faint">AS{r.target.asn} · {r.target.addr}</span></span>
          <span class="faint">{r.white_pass ? `✓ ${r.white_pass}` : r.white_tried ? t(`белые SNI не помогли (${r.white_tried})`, `white SNIs didn't help (${r.white_tried})`) : ""}</span>
          <span class="chip {resCls(r.plain)}">{resText(r.plain)}</span>
        </div>
      {/each}
    {/if}
  </section>
</div>

<style>
  .vol {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .block {
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .text {
    margin: 0;
    font-size: 12.5px;
    line-height: 1.5;
  }
  .row,
  .actions {
    display: flex;
    gap: 8px;
    align-items: center;
  }
  .grow {
    flex: 1;
  }
  .field {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .k {
    font-size: 11px;
    color: var(--muted);
  }
  .hint {
    font-size: 11px;
  }
  .chk {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
  }
  .sum {
    font-size: 12px;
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
  .name {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    user-select: text;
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
  .chip.bad {
    color: var(--danger-text);
    border-color: var(--danger-line);
    background: var(--danger-soft);
  }
</style>
