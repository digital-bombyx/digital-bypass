<script lang="ts">
  /** Обход zapret2 для серверов Xray или мостов Tor: свой winws2 только на их адреса,
   *  стратегии Golden из igareck/anti-dpi-for-russia. На вкладке Xray — подбор стратегии. */
  import Switch from "./Switch.svelte";
  import { onMount } from "svelte";
  import { api, type SrvdpiView, type SrvdpiStrategy, type SrvdpiConfig } from "$lib/api";
  import { app, act, toast } from "$lib/state.svelte";
  import { t } from "$lib/i18n.svelte";
  import { Shield, WandSparkles, Square } from "@lucide/svelte";

  let {
    which,
    view,
    onview,
    reload,
    pickable = false,
  }: {
    which: "xray" | "tor" | "tg";
    view: SrvdpiView;
    onview: (v: SrvdpiView) => void;
    /** Свежее состояние — пока идёт подбор. */
    reload: () => Promise<SrvdpiView | null>;
    pickable?: boolean;
  } = $props();

  let catalog = $state<SrvdpiStrategy[]>([]);
  /** Кто сейчас пользуется общим winws2 — чтобы смена стратегии не была сюрпризом для другой вкладки. */
  const users = $derived(
    [view.config.xray && "Xray", view.config.tor && "Tor", view.config.tg && "Telegram"].filter((x): x is string => !!x),
  );
  // Свой запуск или подбор, начатый до того, как вкладку открыли заново.
  let started = $state(false);
  const picking = $derived(started || (view.picking && view.pick_for === which));
  onMount(() => {
    api.srvdpiCatalog().then((c) => (catalog = c)).catch(() => {});
  });

  const on = $derived(view.config[which]);
  const label = (n: number) => {
    const s = catalog.find((x) => x.n === n);
    return s ? `#${n} · ${s.chain} · ${s.kind}` : `#${n}`;
  };

  async function set(p: Partial<SrvdpiConfig>, msg?: string) {
    const r = await act(() => api.srvdpiSet({ ...view.config, ...p }), msg);
    if (r) onview(r);
  }

  // Итоги подбора приходят по одной стратегии — подтягиваем их.
  $effect(() => {
    if (!picking) return;
    const id = setInterval(async () => {
      const r = await reload().catch(() => null);
      if (r) onview(r);
    }, 1500);
    return () => clearInterval(id);
  });

  async function pick() {
    if (picking) {
      api.srvdpiPickStop().catch(() => {});
      return;
    }
    started = true;
    try {
      const r = await api.srvdpiPick(which);
      onview(r);
      const best = r.config.strategy;
      const won = r.pick.find((x) => x.n === best && x.n !== 0);
      const base = r.pick.filter((x) => isBase(x.n)).sort((a, b) => b.alive - a.alive)[0];
      const what = which === "xray" ? t("серверов", "servers") : which === "tg" ? t("проверок", "checks") : t("мостов", "bridges");
      if (won && base && won.alive > base.alive) toast(t(`Включена стратегия #${best}: отвечают ${won.alive} из ${won.total} ${what} (без обхода — ${base.alive})`, `Strategy #${best} is on: ${won.alive} of ${won.total} ${what} answer (without it — ${base.alive})`), "ok");
      else toast(t(`Ни одна стратегия не оживила больше ${what}, чем без обхода`, `No strategy brought more ${what} to life than going without it`));
    } catch (e) {
      toast(String(e));
    }
    started = false;
  }

  // Подбор: строка без обхода и лучшие стратегии сверху.
  const rows = $derived.by(() => {
    if (view.pick_for !== which) return [];
    const base = view.pick.filter((r) => isBase(r.n));
    const rest = view.pick
      .filter((r) => !isBase(r.n))
      .sort((a, b) => Number(!!a.error) - Number(!!b.error) || b.alive - a.alive || (a.avg_ms ?? 1e9) - (b.avg_ms ?? 1e9))
      .slice(0, 8);
    return [...base, ...rest];
  });
  /** Строки без zapret2: «нарезка в xray» и «через прокси-обходчик» (srvdpi::FRAGMENT_ROW, PROXY_ROW). */
  const FRAG = 1000;
  const PROXY = 1001;
  const isBase = (n: number) => n === 0 || n === FRAG || n === PROXY;
  const total = $derived(catalog.length + (which === "xray" ? 2 : 1) + (view.pick.some((r) => r.n === PROXY) ? 1 : 0));
  // Победитель подбора — как в srvdpi::best: больше ответивших, чем без обхода.
  const winner = $derived.by(() => {
    const base = Math.max(0, ...rows.filter((r) => isBase(r.n)).map((r) => r.alive));
    const w = rows.filter((r) => !isBase(r.n) && !r.error && r.alive > base).sort((a, b) => b.alive - a.alive || (a.avg_ms ?? 1e9) - (b.avg_ms ?? 1e9))[0];
    return w?.n ?? null;
  });
</script>

<section class="card block">
  <div class="opt">
    <div>
      <div class="label"><Shield size={11} /> {which === "xray" ? t("xray через zapret2", "xray through zapret2") : which === "tg" ? t("telegram через zapret2", "telegram through zapret2") : t("мосты через zapret2", "bridges through zapret2")}</div>
      <div class="hint faint mono">
        {which === "tg"
          ? t(
              "Отдельный winws2 только на адреса своих Worker'ов: фейковые пакеты и нарезка ClientHello. Нужен, если провайдер замораживает WebSocket к workers.dev после первого обмена (Telegram пишет «online», но сообщения не уходят) или рвёт его на загрузке фото и видео. Адреса Cloudflare общие: стратегия затронет и другие сайты на тех же адресах.",
              "A separate winws2 only on the addresses of your own Workers: fake packets and ClientHello splitting. Needed when the ISP freezes the WebSocket to workers.dev after the first exchange (Telegram shows “online” but messages do not go out) or breaks it on photo and video uploads. Cloudflare addresses are shared: the strategy also touches other sites on the same addresses.",
            )
          : which === "xray"
          ? t(
              "Отдельный winws2 только на адреса серверов Xray: фейковые пакеты и нарезка ClientHello, которых не умеет своя нарезка Xray. Для серверов, которые не отвечают даже с нарезкой. Остальной трафик не затрагивается.",
              "A separate winws2 only on the Xray server addresses: fake packets and ClientHello splitting that xray's own splitting cannot do. For servers that stay silent even with splitting. Other traffic is untouched.",
            )
          : t(
              "Отдельный winws2 только на адреса мостов: фейковые пакеты и нарезка ClientHello. Работает для webtunnel и обычных мостов (у них TLS); obfs4, snowflake и meek не затрагивает.",
              "A separate winws2 only on the bridge addresses: fake packets and ClientHello splitting. Works for webtunnel and vanilla bridges (they use TLS); obfs4, snowflake and meek are left alone.",
            )}
        {#if !view.admin}<span class="warn"> {t("Нужны права администратора.", "Needs administrator rights.")}</span>{/if}
      </div>
    </div>
    <Switch checked={on} disabled={app.busy || picking || !view.admin} onchange={(v) => set({ [which]: v }, v ? t("zapret2 включён", "zapret2 is on") : t("zapret2 выключен", "zapret2 is off"))} />
  </div>

  <div class="actions">
    <label class="mono strat"><span class="k">{t("стратегия", "strategy")}</span>
      <select class="input" value={view.config.strategy} disabled={app.busy || picking || !catalog.length} onchange={(e) => set({ strategy: Number((e.currentTarget as HTMLSelectElement).value) })}>
        {#each catalog as s (s.n)}
          <option value={s.n} title={s.name}>{label(s.n)}</option>
        {/each}
      </select>
    </label>
    <span class="grow"></span>
    {#if pickable}
      <button class="btn sm" disabled={(app.busy && !picking) || !view.admin} onclick={pick} title={which === "tg" ? t("Отправить через свой Worker по три запроса к Telegram без обхода и с каждой стратегией, включить лучшую", "Send three requests to Telegram through your Worker without the bypass and with each strategy, turn on the best one") : which === "xray" ? t("Проверить задержку серверов без обхода и с каждой стратегией, включить лучшую", "Test server latency without the bypass and with each strategy, turn on the best one") : t("Проверить свои мосты webtunnel и обычные без обхода и с каждой стратегией, включить лучшую", "Check your webtunnel and vanilla bridges without the bypass and with each strategy, turn on the best one")}>
        {#if picking}<Square size={11} /> {t("Стоп", "Stop")} · {view.pick.length}/{total}{:else}<WandSparkles size={12} /> {t("Подобрать", "Pick")}{/if}
      </button>
    {/if}
  </div>
  {#if catalog.find((s) => s.n === view.config.strategy)}
    <div class="hint faint mono">{catalog.find((s) => s.n === view.config.strategy)?.name}</div>
  {/if}
  <!-- Стратегия одна на всех: winws2 общий для серверов Xray, мостов Tor и Worker'ов Telegram. -->
  <div class="hint faint mono shared">
    {t("Стратегия общая для Xray, Tor и Telegram: смена или подбор здесь меняют её и на других вкладках.", "The strategy is shared by Xray, Tor and Telegram: changing or picking it here changes it on the other tabs too.")}
    {#if users.length}{t("Сейчас zapret2 включён для", "zapret2 is on now for")}: {users.join(", ")}.{/if}
  </div>

  {#if view.running}
    <div class="hint mono state"><span class="ok">●</span> {t(`работает · стратегия #${view.strategy} · адресов: ${view.targets}`, `running · strategy #${view.strategy} · addresses: ${view.targets}`)}</div>
  {:else if on && !view.error}
    <div class="hint faint mono">{which === "tg" ? t("включится вместе с Telegram-прокси (нужен свой Worker)", "starts together with the Telegram proxy (needs your own Worker)") : which === "xray" ? t("включится вместе с Xray", "starts together with Xray") : t("включится вместе с Tor (нужны webtunnel или обычные мосты)", "starts together with Tor (needs webtunnel or vanilla bridges)")}</div>
  {/if}
  {#if view.error}<div class="err mono">{view.error}</div>{/if}

  {#if pickable && rows.length}
    <div class="pick mono">
      {#each rows as r (r.n)}
        <div class="prow" class:best={r.n === winner && !picking}>
          <span class="pn">{r.n === 0 ? t("без обхода", "no bypass") : r.n === FRAG ? t("своя нарезка Xray", "Xray's own splitting") : r.n === PROXY ? t("через прокси-обходчик", "through the bypass proxy") : label(r.n)}</span>
          {#if r.error}<span class="bad" title={r.error}>{t("ошибка", "error")}</span>
          {:else}<span>{r.alive}/{r.total}</span><span class="faint">{r.avg_ms != null ? `${r.avg_ms} ${t("мс", "ms")}` : "—"}</span>{/if}
        </div>
      {/each}
    </div>
    {#if !picking && winner === null}<div class="hint faint mono">{which === "tg" ? t("Ни одна стратегия не помогла: провайдер не мешает Worker'у или режет его иначе. Если загрузка фото всё равно обрывается — включите zapret2 со стратегией #1 вручную и проверьте.", "No strategy helped: the ISP does not interfere with the Worker or blocks it differently. If photo uploads still break, turn zapret2 on with strategy #1 manually and check.") : which === "xray" ? t("Ни одна стратегия не оживила больше серверов, чем без обхода: на этой сети они не нужны.", "No strategy revived more servers than going without it: they are not needed on this network.") : t("Ни одна стратегия не оживила больше мостов, чем без обхода: на этой сети они не нужны.", "No strategy revived more bridges than going without it: they are not needed on this network.")}</div>{/if}
    {#if picking}<div class="hint faint mono">{which === "tg" ? t("каждая стратегия — три запроса и загрузка 256 КБ через Worker на каждый его адрес, это 4–6 минут", "each strategy means three requests and a 256 KB upload through the Worker per address, this takes 4–6 minutes") : which === "xray" ? t("каждая стратегия — проверка задержки всех серверов, это несколько минут", "each strategy means a latency test of all servers, this takes a few minutes") : t("каждая стратегия — проверка всех мостов (до 16), это до 10 минут", "each strategy means checking every bridge (up to 16), this takes up to 10 minutes")}</div>{/if}
  {/if}
  <div class="hint faint mono">{t("Стратегии: igareck/anti-dpi-for-russia (GPL-3.0), движок zapret2 bol-van.", "Strategies: igareck/anti-dpi-for-russia (GPL-3.0), zapret2 engine by bol-van.")}</div>
</section>

<style>
  .block {
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .opt {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .label {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .hint {
    font-size: 11px;
    margin-top: 3px;
  }
  .actions {
    display: flex;
    gap: 8px;
    align-items: center;
    flex-wrap: wrap;
  }
  .grow {
    flex: 1;
    min-width: 0;
  }
  .strat {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 11px;
    color: var(--muted);
  }
  .strat select {
    min-width: 260px;
    max-width: 100%;
  }
  .state .ok {
    color: var(--sage);
  }
  .err {
    font-size: 11px;
    color: var(--danger-text);
    word-break: break-word;
    white-space: pre-wrap;
  }
  .warn {
    color: var(--warn);
  }
  .pick {
    display: flex;
    flex-direction: column;
    gap: 2px;
    font-size: 11.5px;
  }
  .prow {
    display: grid;
    grid-template-columns: 1fr 56px 70px;
    gap: 8px;
    padding: 4px 8px;
    border-radius: var(--radius-sm);
    color: var(--muted);
  }
  .prow > :not(.pn) {
    text-align: right;
  }
  .prow.best {
    color: var(--text);
    background: var(--accent-soft);
  }
  .pn {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .bad {
    color: var(--danger-text);
    grid-column: span 2;
  }
</style>
