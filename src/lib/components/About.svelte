<script lang="ts">
  /** «О программе»: версия, ссылки (браузер или Telegram), лицензия и благодарности. */
  import { api } from "$lib/api";
  import { app, toast } from "$lib/state.svelte";
  import { t } from "$lib/i18n.svelte";
  import { Code, Globe, Megaphone, MessagesSquare, Bug } from "@lucide/svelte";

  const ov = $derived(app.ov!);
  const open = (url: string) => api.openUrl(url).catch((e) => toast(String(e)));
  const links = [
    { url: "https://github.com/digital-bombyx/digital-bypass", label: () => "GitHub", hint: () => t("исходный код и релизы", "source code and releases"), icon: Code },
    { url: "https://digital-bypass.site", label: () => t("Сайт", "Website"), hint: () => "digital-bypass.site", icon: Globe },
    { url: "https://t.me/digital_bypass", label: () => t("Канал", "Channel"), hint: () => t("новые версии", "new releases"), icon: Megaphone },
    { url: "https://t.me/digital_bypass_chat", label: () => t("Чат", "Chat"), hint: () => t("вопросы и идеи", "questions and ideas"), icon: MessagesSquare },
    { url: "https://github.com/digital-bombyx/digital-bypass/issues", label: () => "Issues", hint: () => t("ошибки и предложения", "bugs and suggestions"), icon: Bug },
  ];
  const credits = [
    ["zapret / zapret2", "bol-van"],
    ["zapret-discord-youtube", "Flowseal"],
    ["WinDivert", "basil00"],
    ["Xray-core", "XTLS"],
    ["Tor, lyrebird", "The Tor Project"],
    ["Wintun", "WireGuard LLC"],
    ["anti-dpi-for-russia", "igareck"],
    ["tg-ws-proxy", "Flowseal"],
  ];
</script>

<div class="about fade-in">
  <section class="card blk hero">
    <img src="/favicon.png" alt="" width="48" height="48" />
    <div class="grow">
      <div class="name mono">digital-bypass <span class="chip amber">v{ov.app_version}</span></div>
      <div class="hint faint mono">{t("Бесплатный мультитул для обхода блокировок на Windows: zapret2, прокси-обходчик, Xray, Tor, прокси для Telegram, DNS и проверка «почему не открывается».", "A free censorship-bypass multitool for Windows: zapret2, a bypass proxy, Xray, Tor, a Telegram proxy, DNS and a “why won't it open” check.")}</div>
    </div>
  </section>

  <section class="card blk">
    <div class="label">{t("ссылки", "links")}</div>
    <div class="links">
      {#each links as l (l.url)}
        {@const Icon = l.icon}
        <button class="link" title={l.url} onclick={() => open(l.url)}>
          <Icon size={15} />
          <span class="mono">{l.label()}</span>
          <span class="faint sub">{l.hint()}</span>
        </button>
      {/each}
    </div>
  </section>

  <section class="card blk">
    <div class="label">{t("спасибо", "thanks")}</div>
    <div class="credits mono">
      {#each credits as [what, who] (what)}
        <span><b>{what}</b> <span class="faint">· {who}</span></span>
      {/each}
    </div>
    <div class="hint faint mono">{t("Полный список с лицензиями — в README на GitHub. Сделано вместе с Claude Code.", "The full list with licenses is in the README on GitHub. Built together with Claude Code.")}</div>
  </section>

  <!-- Сведения об авторстве (GPL-3.0, NOTICE: дополнительное условие 7b). Не удалять в форках. -->
  <div class="foot faint mono">
    digital-bypass by digital-bombyx · GPL-3.0<br />
    <span class="url">github.com/digital-bombyx/digital-bypass</span>
  </div>
</div>

<style>
  .about {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .blk {
    padding: 12px 14px;
  }
  .hero {
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 16px 16px;
  }
  .hero img {
    border-radius: 10px;
    flex: none;
  }
  .grow {
    flex: 1;
    min-width: 0;
  }
  .name {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 16px;
    font-weight: 700;
    color: var(--text);
  }
  .hint {
    font-size: 11.5px;
    margin-top: 6px;
  }
  .links {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(190px, 1fr));
    gap: 8px;
    margin-top: 10px;
  }
  .link {
    display: grid;
    grid-template-columns: auto 1fr;
    grid-template-rows: auto auto;
    column-gap: 10px;
    align-items: center;
    padding: 9px 12px;
    text-align: left;
    background: var(--panel);
    border: 1px solid var(--border-soft);
    border-radius: var(--radius-sm);
    color: var(--text);
    cursor: pointer;
    transition: border-color 0.12s, background 0.12s;
  }
  .link:hover {
    border-color: var(--accent-line);
    background: var(--accent-soft);
  }
  .link :global(svg) {
    grid-row: 1 / 3;
    color: var(--accent);
  }
  .link .mono {
    font-size: 12.5px;
    font-weight: 600;
  }
  .sub {
    font-size: 11px;
  }
  .credits {
    display: flex;
    flex-wrap: wrap;
    gap: 6px 18px;
    margin-top: 10px;
    font-size: 12px;
  }
  .credits b {
    font-weight: 600;
  }
  .foot {
    line-height: 1.6;
    text-align: center;
    font-size: 10.5px;
    margin-top: 4px;
  }
  .foot .url {
    user-select: text;
  }
</style>
