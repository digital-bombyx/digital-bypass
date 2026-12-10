<script lang="ts">
  import PowerButton from "./PowerButton.svelte";
  import LoadState from "./LoadState.svelte";
  import { onMount } from "svelte";
  import { api, on, type TgConfig, type TgStatus } from "$lib/api";
  import { app, act, toast } from "$lib/state.svelte";
  import { t } from "$lib/i18n.svelte";
  import { TG_WORKER_CODE } from "$lib/tgWorker";
  import SrvDpi from "./SrvDpi.svelte";
  import Switch from "./Switch.svelte";
  import SubTabs from "./SubTabs.svelte";
  import More from "./More.svelte";
  import TgSpeed from "./TgSpeed.svelte";
  import { Copy, Send, RefreshCw, Cloud, Eye, EyeOff } from "@lucide/svelte";

  let st = $state<TgStatus | null>(null);
  let cfg = $state<TgConfig | null>(null);
  let text = $state({ dc_ip: "", cf_domains: "", cf_workers: "" });
  let showSecret = $state(false);
  let showWorker = $state(false);
  let sniText = $state("");
  /** Имя из белых списков, которое использует tg-ws-proxy. */
  const SNI_EXAMPLE = "sprinthost.ru";
  const running = $derived(!!st?.stats.running);
  let sub = $state<"main" | "routes">("main");
  /** Своё на подвкладке Routes (отличия от стандартного) — для значка. */
  const routesCount = $derived(
    cfg ? cfg.cf_workers.length + (cfg.worker_first ? 1 : 0) + (st?.srvdpi.config.tg ? 1 : 0) + (cfg.cf_domains.length ? 1 : 0) + (cfg.sni ? 1 : 0) + (!cfg.cf_proxy ? 1 : 0) + (!cfg.fragment ? 1 : 0) : 0,
  );

  const lines = (v: string[]) => v.join("\n");
  const fromLines = (s: string) => s.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean);

  /** Ошибка загрузки состояния: вкладка показывает её с кнопкой «Повторить», а не пустоту. */
  let loadError = $state<string | null>(null);
  async function load() {
    try {
      st = await api.tgStatus();
      cfg = { ...st.config };
      text = { dc_ip: lines(cfg.dc_ip), cf_domains: lines(cfg.cf_domains), cf_workers: lines(cfg.cf_workers) };
      sniText = cfg.sni || SNI_EXAMPLE;
      loadError = null;
    } catch (e) {
      loadError = String(e);
      toast(String(e));
    }
  }
  onMount(() => {
    load();
    const id = setInterval(async () => {
      if (running) st = await api.tgStatus().catch(() => st);
    }, 2000);
    const un = on("tg-changed", load);
    return () => {
      clearInterval(id);
      un.then((f) => f());
    };
  });

  async function toggle() {
    if (!cfg) return;
    const r = running
      ? await act(() => api.tgStop(), t("Telegram-прокси выключен", "Telegram proxy is off"))
      : await act(() => api.tgStart({ ...cfg!, port: Number(cfg!.port) }), t("Telegram-прокси включён", "Telegram proxy is on"));
    if (r) st = r;
  }
  async function save(patch: Partial<TgConfig>) {
    if (!cfg) return;
    cfg = { ...cfg, ...patch };
    const r = await act(() => api.tgSetConfig({ ...cfg!, port: Number(cfg!.port) }));
    if (r) {
      st = r;
      cfg = { ...r.config };
    }
  }
  function saveLists() {
    save({ dc_ip: fromLines(text.dc_ip), cf_domains: fromLines(text.cf_domains), cf_workers: fromLines(text.cf_workers) });
  }
  const listsDirty = $derived(
    !!cfg && (text.dc_ip !== lines(cfg.dc_ip) || text.cf_domains !== lines(cfg.cf_domains) || text.cf_workers !== lines(cfg.cf_workers)),
  );
  async function regen() {
    if (!confirm(t("Создать новый секрет? Старая ссылка в Telegram перестанет работать.", "Create a new secret? The old link in Telegram will stop working."))) return;
    const r = await act(() => api.tgRegenSecret(), t("Новый секрет создан", "New secret created"));
    if (r) {
      st = r;
      cfg = { ...r.config };
    }
  }
  const copy = (s: string, msg: string) => navigator.clipboard?.writeText(s).then(() => toast(msg, "ok"));
  const mb = (n: number) => (n < 1024 * 1024 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1024 / 1024).toFixed(1)} MB`);
</script>

<div class="tg fade-in">
  {#if st && cfg}
    <SubTabs
      key="telegram"
      bind:value={sub}
      tabs={[
        { id: "main", label: "Main", title: t("Включение и подключение Telegram", "On/off and connecting Telegram") },
        { id: "routes", label: "Routes", badge: routesCount || null, title: t("Запасные пути и обход: подмена SNI, CF-прокси, свой Worker, нарезка, zapret2", "Fallback paths and bypass: SNI override, CF proxy, own Worker, splitting, zapret2") },
      ]} />
    {#if sub === "main"}
    <section class="card block hero">
      <div class="prompt mono">{t("telegram-прокси · MTProto → WebSocket, для Telegram Desktop", "telegram proxy · MTProto → WebSocket, for Telegram Desktop")}</div>
      <PowerButton name={t("Telegram-прокси", "the Telegram proxy")} on={running} disabled={app.busy} onclick={toggle} />
      <div class="state-line mono">
        {#if app.busy}<span class="muted">{t("подождите…", "please wait…")}</span>{:else if running}<span class="on">● 127.0.0.1:{st.config.port}</span>{:else}<span class="faint">○ {t("выключен", "off")}</span>{/if}
      </div>
      {#if running}
        <div class="stats mono">
          <span><b>{st.stats.active}</b> {t("активных", "active")}</span>
          <span><b>{st.stats.total}</b> {t("всего", "total")}</span>
          <span title={t("прямой WS / свой Worker / CF-прокси / TCP", "direct WS / own Worker / CF proxy / TCP")}>
            WS <b>{st.stats.ws}</b>{st.stats.fronted ? ` (SNI ${st.stats.fronted})` : ""} · Worker <b>{st.stats.worker}</b> · CF <b>{st.stats.cf}</b> · TCP <b>{st.stats.tcp}</b>
          </span>
          <span>↑ <b>{mb(st.stats.bytes_up)}</b> ↓ <b>{mb(st.stats.bytes_down)}</b></span>
          {#if st.stats.bad}<span class="warn">{t("неверный секрет", "wrong secret")}: <b>{st.stats.bad}</b></span>{/if}
        </div>
        {#if st.stats.last_error}<div class="err mono">{st.stats.last_error}</div>{/if}
      {/if}
      <p class="muted text">
        {t(
          "Telegram Desktop подключается к локальному прокси, а тот ведёт трафик через WebSocket к веб-адресам Telegram, а если они недоступны — через свой Worker или CF-прокси (домены за Cloudflare). Сообщения остаются зашифрованными MTProto: посредники их не видят. Порт tg-ws-proxy (Flowseal).",
          "Telegram Desktop connects to a local proxy that carries traffic over WebSocket to Telegram's web endpoints, or, if they are unreachable, through your own Worker or a CF proxy (domains behind Cloudflare). Messages stay MTProto-encrypted: intermediaries cannot read them. A port of tg-ws-proxy (Flowseal).",
        )}
      </p>
    </section>

    <section class="card block">
      <div class="label">{t("подключение telegram", "connect telegram")}</div>
      <div class="actions">
        <button class="btn primary" disabled={!running} title={running ? "" : t("Сначала включите Telegram-прокси кнопкой выше", "Turn on the Telegram proxy with the button above first")} onclick={() => act(() => api.tgOpenLink())}><Send size={13} /> {t("Открыть в Telegram", "Open in Telegram")}</button>
        <button class="btn" onclick={() => copy(st!.link, t("Ссылка скопирована", "Link copied"))}><Copy size={13} /> {t("Скопировать ссылку", "Copy link")}</button>
      </div>
      {#if !running}<div class="hint warn mono">{t("Прокси выключен: Telegram подключится к нему, только когда он работает.", "The proxy is off: Telegram can connect to it only while it runs.")}</div>{/if}
      <div class="kv mono">
        <span class="k">{t("тип", "type")}</span><span>MTProto</span>
        <span class="k">{t("сервер", "server")}</span><span>127.0.0.1</span>
        <span class="k">{t("порт", "port")}</span>
        <span><input class="input port" type="number" min="1024" max="65535" bind:value={cfg.port} onchange={() => save({ port: Number(cfg!.port) })} disabled={app.busy} /></span>
        <span class="k">{t("секрет", "secret")}</span>
        <span class="secret">
          <span class="val">{showSecret ? `dd${cfg.secret}` : "dd" + "•".repeat(32)}</span>
          <button class="btn sm ghost" title={t("Показать", "Show")} onclick={() => (showSecret = !showSecret)}>
            {#if showSecret}<EyeOff size={12} />{:else}<Eye size={12} />{/if}
          </button>
          <button class="btn sm ghost" title={t("Скопировать", "Copy")} onclick={() => copy(`dd${cfg!.secret}`, t("Секрет скопирован", "Secret copied"))}><Copy size={12} /></button>
          <button class="btn sm ghost" title={t("Новый секрет", "New secret")} disabled={app.busy} onclick={regen}><RefreshCw size={12} /></button>
        </span>
      </div>
      <div class="hint faint mono">
        {t(
          "Вручную: Telegram → Настройки → Продвинутые настройки → Тип подключения → Прокси → MTProto. Если не грузятся фото и видео — оставьте в «DC → IP» (вкладка Routes → дополнительно) только 4:149.154.167.220.",
          "Manually: Telegram → Settings → Advanced → Connection type → Proxy → MTProto. If photos and videos do not load, keep only 4:149.154.167.220 in \"DC → IP\" (Routes tab → advanced).",
        )}
      </div>
    </section>

    <TgSpeed />

    {:else}
    <section class="card block">
      <div class="label"><Cloud size={11} /> {t("свой worker", "own worker")}</div>
      <div class="lists">
        <label class="field">
          <span class="k mono">{t("свои Worker'ы", "own Workers")}</span>
          <textarea class="textarea" rows="4" spellcheck="false" placeholder="name.account.workers.dev" bind:value={text.cf_workers}></textarea>
        </label>
      </div>
      <div class="opt">
        <div>
          <div class="label">{t("сначала свой worker", "own worker first")}</div>
          <div class="hint faint mono">
            {t(
              "Соединения сразу идут в свой Worker, без попытки прямого WebSocket. Включите, если прямой WebSocket у вас не работает: иначе каждое соединение к DC из маршрутов сначала ждёт его таймаута (5–20 с), и сообщения висят.",
              "Connections go straight to your Worker without trying the direct WebSocket. Turn on if the direct WebSocket does not work for you: otherwise every connection to a DC from the routes first waits for its timeout (5–20 s) and messages hang.",
            )}
            {#if cfg.worker_first && !cfg.cf_workers.length}<span class="warn"> {t("Сначала добавьте свой Worker выше.", "Add your own Worker above first.")}</span>{/if}
          </div>
        </div>
        <Switch checked={cfg.worker_first} disabled={app.busy} onchange={(v) => save({ worker_first: v })} />
      </div>
      <div class="actions">
        <span class="hint faint mono grow">
          {cfg.worker_first && cfg.cf_workers.length
            ? t("Порядок: свой Worker → прямой WebSocket → CF-прокси → TCP к дата-центру.", "Order: own Worker → direct WebSocket → CF proxy → TCP to the data center.")
            : t("Порядок: прямой WebSocket → свой Worker → CF-прокси → TCP к дата-центру. Встроенные CF-домены могут перестать работать — тогда помогут свои.", "Order: direct WebSocket → own Worker → CF proxy → TCP to the data center. Built-in CF domains may stop working — then your own help.")}
        </span>
        <button class="btn sm" disabled={app.busy || !listsDirty} onclick={saveLists}>{t("Сохранить", "Save")}</button>
      </div>
      <details class="how" bind:open={showWorker}>
        <summary class="mono">{t("Как сделать свой Worker (бесплатно)", "How to make your own Worker (free)")}</summary>
        <ol class="text">
          <li>{t("Войдите в Cloudflare (dash.cloudflare.com), подтвердите почту.", "Sign in to Cloudflare (dash.cloudflare.com) and confirm your email.")}</li>
          <li>{t("Compute → Workers & Pages → Create application → Start with Hello World! → Deploy.", "Compute → Workers & Pages → Create application → Start with Hello World! → Deploy.")}</li>
          <li>{t("Edit code → вставьте код ниже → Deploy.", "Edit code → paste the code below → Deploy.")}</li>
          <li>{t("Скопируйте домен Worker'а (…workers.dev) в поле «свои Worker'ы».", "Copy the Worker domain (…workers.dev) into \"own Workers\".")}</li>
          <li>{t("Если панель Cloudflare не открывается — добавьте cloudflare.com, cloudflare.dev и workers.dev в список обхода zapret2.", "If the Cloudflare dashboard does not load, add cloudflare.com, cloudflare.dev and workers.dev to the zapret2 bypass list.")}</li>
        </ol>
        <div class="code-head">
          <span class="k mono">worker.js · tg-ws-proxy (MIT)</span>
          <button class="btn sm" onclick={() => copy(TG_WORKER_CODE, t("Код Worker'а скопирован", "Worker code copied"))}><Copy size={12} /> {t("Скопировать код", "Copy code")}</button>
        </div>
        <pre class="code mono">{TG_WORKER_CODE}</pre>
      </details>
    </section>

    <!-- Обход рядом, как в Xray и Tor: нарезка своими силами и zapret2. -->
    <section class="card opts">
      <div class="opt">
        <div>
          <div class="label">{t("нарезка clienthello в telegram", "split clienthello in telegram")}</div>
          <div class="hint faint mono">
            {t(
              "TLS к Telegram и Cloudflare — с нарезкой ClientHello теми же приёмами, что в прокси-обходчике (сам прокси-обходчик не нужен). Без неё у многих провайдеров не работает. Если соединения со своим Worker'ом замирают после первого обмена — нарезка не поможет, нужен zapret2.",
              "TLS to Telegram and Cloudflare with a split ClientHello, using the bypass proxy's techniques (the bypass proxy itself is not needed). Many ISPs need it. If connections to your Worker freeze after the first exchange, splitting won't help — use zapret2.",
            )}
            {cfg.cf_workers.length ? t("Он ниже.", "It is below.") : t("Он появится ниже, когда добавите свой Worker.", "It appears below once you add your own Worker.")}
          </div>
        </div>
        <Switch checked={cfg.fragment} disabled={app.busy} onchange={(v) => save({ fragment: v })} />
      </div>
    </section>

    {#if cfg.cf_workers.length}
      <SrvDpi which="tg" pickable view={st.srvdpi} onview={(v) => (st = { ...st!, srvdpi: v })} reload={async () => (await api.tgStatus()).srvdpi} />
    {/if}

    <More key="telegram.routes" active={(cfg.sni ? 1 : 0) + (!cfg.cf_proxy ? 1 : 0) + (cfg.cf_domains.length ? 1 : 0)}>
      <div class="morebody">
      <div class="opt">
        <div class="grow">
          <div class="label">{t("подмена sni", "sni override")}</div>
          <div class="hint faint mono">
            {t(
              "для прямого WebSocket в TLS уходит другое имя (например, из белого списка), Host остаётся настоящим; если не вышло — повтор с настоящим именем",
              "the direct WebSocket sends another name in TLS (e.g. a whitelisted one), Host stays real; on failure — retry with the real name",
            )}
          </div>
          {#if cfg.sni}
            <div class="sni-row">
              <input class="input mono" spellcheck="false" placeholder={SNI_EXAMPLE} bind:value={sniText} onkeydown={(e) => e.key === "Enter" && sniText.trim() && save({ sni: sniText.trim() })} disabled={app.busy} />
              <button class="btn sm" disabled={app.busy || !sniText.trim() || sniText.trim() === cfg.sni} onclick={() => save({ sni: sniText.trim() })}>{t("Сохранить", "Save")}</button>
            </div>
          {/if}
        </div>
        <Switch checked={!!cfg.sni} disabled={app.busy} onchange={(v) => save({ sni: v ? sniText.trim() || SNI_EXAMPLE : "" })} />
      </div>
      <div class="opt">
        <div>
          <div class="label">{t("cf-прокси", "cf proxy")}</div>
          <div class="hint faint mono">{t("запасной путь через домены за Cloudflare", "fallback through domains behind Cloudflare")}</div>
        </div>
        <Switch checked={cfg.cf_proxy} disabled={app.busy} onchange={(v) => save({ cf_proxy: v })} />
      </div>
        <div class="lists">
        <label class="field">
          <span class="k mono">DC → IP {t("(прямой WebSocket)", "(direct WebSocket)")}</span>
          <textarea class="textarea" rows="4" spellcheck="false" placeholder="2:149.154.167.220" bind:value={text.dc_ip}></textarea>
        </label>
        <label class="field">
          <span class="k mono">{t("свои CF-домены", "own CF domains")}</span>
          <textarea class="textarea" rows="4" spellcheck="false" placeholder={t(`пусто — встроенные (${st.default_cf.length})`, `empty — built-in (${st.default_cf.length})`)} bind:value={text.cf_domains}></textarea>
        </label>
        </div>
        <div class="actions">
          <span class="grow"></span>
          <button class="btn sm" disabled={app.busy || !listsDirty} onclick={saveLists}>{t("Сохранить", "Save")}</button>
        </div>
      </div>
    </More>
    {/if}
  {:else}
    <LoadState error={loadError} onretry={load} />
  {/if}
</div>

<style>
  .hero {
    display: flex;
    flex-direction: column;
    align-items: center;
    padding: 16px 18px 18px;
  }
  .prompt {
    align-self: flex-start;
    font-size: 12px;
    color: var(--muted);
  }
  .state-line {
    font-size: 12px;
    height: 16px;
    margin-bottom: 6px;
  }
  .state-line .on {
    color: var(--sage);
  }
  .tg {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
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
  .hint {
    font-size: 11px;
    margin-top: 3px;
  }
  .text {
    margin: 0;
    font-size: 12.5px;
    line-height: 1.55;
  }
  .stats {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 16px;
    font-size: 12px;
    color: var(--muted);
  }
  .stats b {
    color: var(--text);
  }
  .warn {
    color: var(--warn);
  }
  .err {
    font-size: 11px;
    color: var(--danger-text);
    word-break: break-all;
  }
  .actions {
    display: flex;
    gap: 8px;
    align-items: center;
  }
  .grow {
    flex: 1;
  }
  .kv {
    display: grid;
    grid-template-columns: 80px 1fr;
    gap: 6px 10px;
    align-items: center;
    font-size: 12px;
  }
  .k {
    color: var(--muted);
    font-size: 11.5px;
  }
  .port {
    width: 96px;
    height: 28px;
  }
  .secret {
    display: flex;
    align-items: center;
    gap: 4px;
    min-width: 0;
  }
  .val {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    user-select: text;
  }
  .opts {
    padding: 4px 14px;
  }
  .morebody {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 4px 0 8px;
  }
  .opt {
    padding: 10px 0;
  }
  .opt + .opt {
    border-top: 1px solid var(--border-soft);
  }
  .sni-row {
    display: grid;
    grid-template-columns: minmax(0, 320px) auto;
    gap: 6px;
    margin-top: 6px;
  }
  .lists {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 8px;
  }
  .field {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .how summary {
    cursor: pointer;
    font-size: 12px;
    color: var(--accent);
  }
  .how ol {
    padding-left: 20px;
    margin: 8px 0;
  }
  .code-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-top: 6px;
  }
  .code {
    margin: 6px 0 0;
    padding: 10px 12px;
    max-height: 260px;
    overflow: auto;
    background: var(--bg);
    border: 1px solid var(--border-soft);
    border-radius: var(--radius-sm);
    font-size: 11px;
    color: var(--muted);
    user-select: text;
  }
</style>
