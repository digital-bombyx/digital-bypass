<script lang="ts">
  import { api, type UpdateInfo } from "$lib/api";
  import { app, act, toast, applyTheme, type Theme } from "$lib/state.svelte";
  import Switch from "./Switch.svelte";
  import Segmented from "./Segmented.svelte";
  import NetRules from "./NetRules.svelte";
  import McpCard from "./McpCard.svelte";
  import { t, i18n, type Lang } from "$lib/i18n.svelte";
  import { FolderOpen, Power, Download, Upload, RefreshCw, ExternalLink } from "@lucide/svelte";

  const ov = $derived(app.ov!);
  const sourceLabel = $derived(
    ov.dir_source === "bundled" ? t("встроенная", "bundled") : ov.dir_source === "custom" ? t("своя папка", "custom folder") : t("найдена на диске", "found on disk"),
  );
  let timeout = $state(app.ov?.test_timeout ?? 4);
  let parallel = $state(app.ov?.test_parallel ?? 16);

  async function saveTest() {
    await act(() => api.setTestParams(Number(timeout), Number(parallel)), t("Сохранено", "Saved"));
  }

  // Обновления: ручная проверка (автопроверка — в фоне, уведомлением Windows).
  let upd = $state<UpdateInfo | null>(null);
  let updBusy = $state(false);
  async function checkUpdate() {
    updBusy = true;
    try {
      upd = await api.updateCheckNow();
      if (!upd.newer) toast(t(`Установлена последняя версия (${upd.current})`, `You have the latest version (${upd.current})`), "ok");
    } catch (e) {
      toast(t(`Не удалось проверить обновления: ${e}`, `Couldn't check for updates: ${e}`));
    } finally {
      updBusy = false;
    }
  }

  // Экспорт и импорт настроек.
  let withSecrets = $state(false);
  let fileInput = $state<HTMLInputElement | null>(null);
  async function exportSettings() {
    try {
      const path = await api.settingsExport(withSecrets);
      toast(t(`Настройки сохранены: ${path}`, `Settings saved: ${path}`), "ok");
    } catch (e) {
      toast(String(e));
    }
  }
  async function importSettings(e: Event) {
    const input = e.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = "";
    if (!file) return;
    if (!confirm(t("Заменить текущие настройки настройками из файла? Работающие модули перезапустятся.", "Replace the current settings with the ones from the file? Running modules will restart."))) return;
    const ok = await act(async () => api.settingsImport(await file.text()), t("Настройки загружены", "Settings loaded"));
    if (ok !== undefined) location.reload();
  }
</script>

<div class="settings fade-in">
  <section class="card blk">
    <div class="head">
      <div class="label">zapret-discord-youtube</div>
      <span class="chip" class:sage={ov.dir_source === "bundled"} class:amber={ov.dir_source !== "bundled"}>{sourceLabel}</span>
    </div>
    <div class="hint faint mono">
      {ov.dir ? `${t("сборка", "build")} ${ov.version ?? "?"} · ${ov.strategies.length} ${t("стратегий", "strategies")}` : t("сборка не найдена", "build not found")}
      {#if ov.bundled_version}· {t("встроена", "bundled")} {ov.bundled_version}{/if}
    </div>
    <!-- Своя папка больше не выбирается: сборка встроена. У кого она была задана раньше — кнопка возврата. -->
    <div class="dirrow">
      <span class="path mono faint" title={ov.dir ?? ""}>{ov.dir ?? ""}</span>
      <button class="btn sm ghost" disabled={!ov.dir} title={t("Открыть папку", "Open folder")}
        onclick={() => ov.dir && api.openPath(ov.dir).catch((e) => toast(String(e)))}><FolderOpen size={13} /> {t("Открыть", "Open")}</button>
    </div>
    {#if ov.dir_source !== "bundled" && ov.bundled_version}
      <button class="btn sm ghost back" disabled={app.busy}
        onclick={() => act(() => api.setZapretDir(""), t("Используется встроенная сборка", "Using the bundled build"))}
        >← {t("Вернуться к встроенной", "Back to bundled")}</button>
    {/if}
    {#if ov.bundle_error}
      <div class="berr mono">{ov.bundle_error}</div>
    {/if}
  </section>

  <section class="card blk">
    <div class="line">
      <div>
        <div class="t">{t("Язык", "Language")}</div>
        <div class="hint faint mono">{t("интерфейс и меню трея", "interface and tray menu")}</div>
      </div>
      <Segmented
        small
        value={i18n.lang}
        onchange={(l: Lang) => {
          i18n.lang = l;
          api.setLanguage(l);
        }}
        options={[
          { value: "ru", label: "Русский" },
          { value: "en", label: "English" },
        ]} />
    </div>
    <div class="line">
      <div>
        <div class="t">{t("Тема", "Theme")}</div>
        <div class="hint faint mono">{t("«как в системе» следует за темой приложений Windows", "“system” follows the Windows app theme")}</div>
      </div>
      <Segmented
        small
        value={ov.theme}
        onchange={(th: Theme) => {
          applyTheme(th);
          if (app.ov) app.ov.theme = th;
          api.setTheme(th).catch((e) => toast(String(e)));
        }}
        options={[
          { value: "dark", label: t("Тёмная", "Dark") },
          { value: "light", label: t("Светлая", "Light") },
          { value: "system", label: t("Как в системе", "System") },
        ]} />
    </div>
    <div class="line">
      <div>
        <div class="t">{t("Запускать вместе с Windows", "Start with Windows")}</div>
        <div class="hint faint mono">{t("задача планировщика, GUI стартует в трее и включает обход, если он был включён", "scheduled task; the GUI starts in the tray and re-enables the bypass if it was on")}</div>
      </div>
      <Switch checked={ov.autostart} disabled={app.busy || !ov.admin} onchange={(v) => act(() => api.setAutostart(v))} />
    </div>
    <div class="line">
      <div>
        <div class="t">{t("Крестик сворачивает в трей", "Close button hides to tray")}</div>
        <div class="hint faint mono">{t("окно выгружается из памяти, обход работает дальше; иначе крестик завершает приложение", "the window is unloaded from memory, the bypass keeps running; otherwise closing quits the app")}</div>
      </div>
      <Switch checked={ov.close_to_tray} disabled={app.busy} onchange={(v) => act(() => api.setCloseToTray(v))} />
    </div>
    <div class="line">
      <div>
        <div class="t">{t("Предлагать запасной путь", "Offer a fallback route")}</div>
        <div class="hint faint mono">{t("если прокси-обходчик дважды подряд не открыл сайт, Windows покажет уведомление: пустить его через Xray, через Tor или ничего не делать; если соединения Telegram через свой Worker раз за разом замирают — предложит включить zapret2 для Telegram", "if the bypass proxy fails to open a site twice in a row, Windows shows a notification: route it via Xray, via Tor, or do nothing; if Telegram connections through your Worker keep freezing, it offers to turn on zapret2 for Telegram")}</div>
      </div>
      <Switch checked={ov.fallback_notify} disabled={app.busy} onchange={(v) => act(() => api.setFallbackNotify(v))} />
    </div>
    <div class="line">
      <div>
        <div class="t">{t("Служба zapret", "zapret service")}</div>
        <div class="hint faint mono">
          {ov.status.service_installed ? t("установлена", "installed") : t("не установлена", "not installed")} · {t("режим «служба» переключается на вкладке Zapret2 → Bypass", "service mode is switched on the Zapret2 → Bypass tab")}
        </div>
      </div>
      {#if ov.status.service_installed}
        <button class="btn sm danger" disabled={app.busy || !ov.admin} onclick={() => confirm(t("Удалить службу zapret? Обход zapret2 выключится, пока не включите его снова.", "Remove the zapret service? The zapret2 bypass turns off until you turn it on again.")) && act(() => api.disable(), t("Служба удалена", "Service removed"))}
          >{t("Удалить", "Remove")}</button>
      {/if}
    </div>
  </section>

  <NetRules />

  <McpCard />

  <section class="card blk">
    <div class="label">{t("перенос настроек", "move settings")}</div>
    <div class="hint faint mono">{t("Файл JSON со всеми настройками: стратегия, списки, прокси, Tor, Xray, MCP. Состояние этого ПК (что сейчас включено, прежние DNS и прокси Windows) не переносится.", "A JSON file with every setting: strategy, lists, proxy, Tor, Xray, MCP. This PC's state (what is on now, the previous Windows DNS and proxy) is not included.")}</div>
    <div class="line io">
      <label class="chk mono"><input type="checkbox" bind:checked={withSecrets} /> {t("с секретами", "include secrets")}</label>
      <span class="hint faint mono grow">{withSecrets ? t("в файле будут подписки Xray, токен MCP, пароли и ключи — не отправляйте его другим", "the file will contain Xray subscriptions, the MCP token, passwords and keys — don't share it") : t("без подписок Xray, токена MCP, паролей и ключей Worker — при импорте останутся свои", "without Xray subscriptions, the MCP token, passwords and Worker keys — your own are kept on import")}. {t("MCP, раздача в LAN и системный прокси при импорте не меняются", "MCP, LAN sharing and the system proxy are not changed by import")}</span>
    </div>
    <div class="actions">
      <button class="btn sm" disabled={app.busy} onclick={exportSettings}><Download size={13} /> {t("Экспорт", "Export")}</button>
      <button class="btn sm" disabled={app.busy} onclick={() => fileInput?.click()}><Upload size={13} /> {t("Импорт…", "Import…")}</button>
      <input bind:this={fileInput} type="file" accept=".json,application/json" hidden onchange={importSettings} />
    </div>
  </section>

  <section class="card blk">
    <div class="label">{t("обновления", "updates")}</div>
    <div class="line">
      <div>
        <div class="t">{t("Проверять обновления", "Check for updates")}</div>
        <div class="hint faint mono">{t("раз в сутки спрашивать GitHub о новой версии; если она есть — уведомление Windows с кнопками «Обновиться» (откроет страницу релиза) и «Позже». Сама программа ничего не скачивает", "ask GitHub about a new version once a day; if there is one, a Windows notification offers “Update” (opens the release page) or “Later”. The app downloads nothing by itself")}</div>
      </div>
      <Switch checked={ov.update_check} disabled={app.busy} onchange={(v) => act(() => api.setUpdateCheck(v))} />
    </div>
    <div class="line">
      <div class="hint faint mono">
        {t("установлена", "installed")} {ov.app_version}
        {#if upd}· {t("на GitHub", "on GitHub")} {upd.latest}{#if upd.published} ({upd.published}){/if}{/if}
      </div>
      <div class="actions tight">
        {#if upd?.newer}
          <button class="btn sm primary" onclick={() => api.openUrl(upd!.url).catch((e) => toast(String(e)))}><ExternalLink size={13} /> {t(`Обновиться до ${upd.latest}`, `Update to ${upd.latest}`)}</button>
        {/if}
        <button class="btn sm" disabled={updBusy} onclick={checkUpdate}><RefreshCw size={13} /> {t("Проверить сейчас", "Check now")}</button>
      </div>
    </div>
  </section>

  <section class="card blk">
    <div class="label">{t("тесты", "tests")}</div>
    <div class="grid">
      <label class="mono">{t("таймаут, с", "timeout, s")} <input class="input" type="number" min="2" max="30" bind:value={timeout} /></label>
      <label class="mono">{t("потоков", "threads")} <input class="input" type="number" min="1" max="32" bind:value={parallel} /></label>
      <button class="btn sm" disabled={app.busy} onclick={saveTest}>{t("Сохранить", "Save")}</button>
    </div>
  </section>

  <button class="btn ghost quit" onclick={() => api.quit()}><Power size={13} /> {t("Выйти из приложения", "Quit the app")}</button>
  <!-- Сведения об авторстве (GPL-3.0, NOTICE: дополнительное условие 7b). Не удалять в форках. -->
  <div class="foot faint mono">
    digital-bypass by digital-bombyx · GPL-3.0<br />
    <span class="url">github.com/digital-bombyx/digital-bypass</span>
  </div>
</div>

<style>
  .settings {
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .blk {
    padding: 12px 14px;
  }
  .head {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .back {
    margin-top: 6px;
  }
  .berr {
    margin-top: 8px;
    font-size: 11px;
    color: var(--danger-text);
    white-space: pre-wrap;
  }
  .io {
    align-items: flex-start;
    gap: 12px;
    padding-top: 8px;
  }
  .chk {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 12px;
    white-space: nowrap;
  }
  .grow {
    flex: 1;
    min-width: 0;
  }
  .actions {
    display: flex;
    gap: 8px;
    margin-top: 8px;
  }
  .actions.tight {
    margin-top: 0;
    flex-wrap: wrap;
    justify-content: flex-end;
  }
  .dirrow {
    display: flex;
    align-items: center;
    gap: 6px;
    margin-top: 8px;
  }
  .path {
    flex: 1;
    min-width: 0;
    font-size: 11px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .hint {
    font-size: 11px;
    margin-top: 4px;
  }
  .line {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 14px;
    padding: 8px 0;
  }
  .line + .line {
    border-top: 1px solid var(--border-soft);
  }
  .t {
    font-size: 13px;
  }
  .grid {
    display: grid;
    grid-template-columns: 1fr 1fr auto;
    gap: 8px;
    align-items: end;
    margin-top: 8px;
  }
  .grid label {
    display: flex;
    flex-direction: column;
    gap: 4px;
    font-size: 11px;
    color: var(--muted);
  }
  .quit {
    align-self: center;
  }
  .foot .url {
    user-select: text;
  }
  .foot {
    line-height: 1.6;
    text-align: center;
    font-size: 10.5px;
  }
</style>
