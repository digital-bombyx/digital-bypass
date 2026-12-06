import { api, type Overview } from "./api";
import { i18n, t } from "./i18n.svelte";

export const app = $state({
  ov: null as Overview | null,
  busy: false,
  toast: null as { text: string; kind: "error" | "ok" } | null,
  /** Ошибка последнего запроса состояния: пока ov нет, вкладка показывает её с кнопкой «Повторить». */
  ovError: null as string | null,
});

let toastTimer: ReturnType<typeof setTimeout> | undefined;

export function toast(text: string, kind: "error" | "ok" = "error") {
  app.toast = { text, kind };
  clearTimeout(toastTimer);
  // Ошибку читают дольше: 12 с, и её можно закрыть крестиком раньше.
  toastTimer = setTimeout(() => (app.toast = null), kind === "error" ? 12000 : 2500);
}

export function closeToast() {
  clearTimeout(toastTimer);
  app.toast = null;
}

export type Theme = "dark" | "light" | "system";

/** Тема на <html> и в localStorage (оттуда её берёт app.html до первой отрисовки). */
export function applyTheme(theme: Theme) {
  document.documentElement.dataset.theme = theme;
  try {
    localStorage.setItem("theme", theme);
  } catch {}
}

export async function refresh() {
  try {
    app.ov = await api.overview();
    i18n.lang = app.ov.language;
    document.documentElement.lang = app.ov.language;
    applyTheme(app.ov.theme);
    app.ovError = null;
  } catch (e) {
    app.ovError = String(e);
    toast(String(e));
  }
}

/** Выполнить действие с индикатором занятости, ошибкой в тост и обновлением состояния. */
export async function act<T>(fn: () => Promise<T>, okText?: string): Promise<T | undefined> {
  app.busy = true;
  try {
    const r = await fn();
    if (okText) toast(okText, "ok");
    return r;
  } catch (e) {
    toast(String(e));
  } finally {
    app.busy = false;
    await refresh();
  }
}

/** Включить прокси-обходчик с сохранёнными настройками — для кнопок на вкладках Tor, Xray и Check. */
export async function startBypassProxy() {
  return act(async () => api.proxyStart((await api.proxyStatus()).config), t("Прокси-обходчик включён", "The bypass proxy is on"));
}
