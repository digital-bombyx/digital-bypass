// Мок бэкенда для `npm run dev` в обычном браузере (без Tauri): только вёрстка.
const names = [
  "general (ALT)", ...Array.from({ length: 12 }, (_, i) => `general (ALT${i + 2})`), "general (EXP)",
  "general (FAKE TLS AUTO ALT)", "general (FAKE TLS AUTO ALT2)", "general (FAKE TLS AUTO ALT3)", "general (FAKE TLS AUTO)",
  "general (SIMPLE FAKE ALT)", "general (SIMPLE FAKE ALT2)", "general (SIMPLE FAKE)", "general",
];
const blocks = ["Domain Bypass Quic", "Discord Voice", "Discord Media", "Youtube", "Domain Bypass TLS", "IP Bypass TLS"];
const state: any = {
  admin: true,
  dir: "D:\\zapret-discord-youtube",
  version: "1.10.4",
  strategies: names.map((n, i) => ({ file: `${n}.bat`, name: n, blocks, methods: i % 2 ? ["fake", "multisplit"] : ["fake", "fakedsplit", "multisplit"] })),
  selected: "general (ALT).bat",
  status: { running: true, mode: "process", strategy: "general (ALT).bat", service_installed: false, last_error: null },
  game_filter: { mode: "disabled", tcp: "1024-65535", udp: "1024-65535" },
  ipset: "loaded",
  ipset_has_backup: false,
  mode: "process",
  addons: { wireguard: false, lean_udp: false, hide_windivert: false },
  windivert_hidden: false,
  autostart: false,
  fallback_notify: true,
  update_check: true,
  app_version: "0.2.2",
  theme: new URLSearchParams(location.search).get("theme") ?? "dark",
  close_to_tray: true,
  test_timeout: 4,
  test_parallel: 16,
  testing: false,
  dir_source: "bundled",
  bundled_version: "1.10.4 @ aa56e97",
  bundle_error: null,
  language: "ru",
};
const xr: any = {
  port: 10820,
  selected: "auto",
  routing: { ru_direct: true, ads_block: false, direct: [], proxy: [], block: [] },
  fragment: false,
  via_proxy: false,
  tun: false,
  enabled: false,
  subs: [{ id: "s1", name: "sub.example.com", url: "https://sub.example.com/sub/…", info: { upload: 23064, download: 69686, total: 0, expire: 0, update_hours: 12, title: "" }, updated: Math.floor(Date.now() / 1000) - 3600, error: null }],
  servers: [
    { id: "a1", sub: "s1", name: "🇱🇻 Латвия [vless+xhttp+tls]", protocol: "vless", address: "lat.example", port: 8443, transport: "xhttp+tls" },
    { id: "a2", sub: "s1", name: "🇱🇻 Латвия [vless+grpc+reality]", protocol: "vless", address: "lat.example", port: 2052, transport: "grpc+reality" },
    { id: "a3", sub: "s1", name: "🇱🇻 Латвия [vless+ws+tls]", protocol: "vless", address: "lat.example", port: 2086, transport: "ws+tls" },
    { id: "a4", sub: "s1", name: "🇱🇻 Латвия [vless+ws]", protocol: "vless", address: "lat2.example", port: 80, transport: "ws", unusable: "VLESS без TLS и шифрования — Xray такие серверы запрещает, пропущен" },
  ],
  pings: {},
  speeds: {},
  speed_testing: false,
  status: { running: false, ready: false, port: 10820, server: "", error: null, uptime: 0 },
  available: true,
  version: "26.11.9",
  domains: ["chatgpt.com"],
  scope: "list",
  proxy_running: true,
  proxy_system: false,
  proxy_port: 8881,
  testing: false,
};
const tor: any = {
  config: { socks_port: 9055, transport: "auto", bridges: [], found: [], via_proxy: false, enabled: false },
  status: { running: false, ready: false, percent: 0, phase: "", tier: "", tiers: ["bridges", "obfs4", "snowflake", "meek"], socks_port: 9055, error: null, elapsed: 0 },
  available: true,
  version: "16.0.1",
  domains: ["rutracker.org"],
  tor_scope: "list",
  tor_ru_direct: true,
  geo_ready: true,
  proxy_running: true,
  proxy_system: false,
  proxy_port: 8881,
  finding: false,
};
const srv: any = { config: { xray: false, tor: false, tg: false, strategy: 1 }, running: false, strategy: null, targets: 0, error: null, picking: false, pick: [], pick_for: "", admin: true };
xr.srvdpi = srv;
tor.srvdpi = srv;
const srvCatalog = [
  [1, "fake + multisplit", "TS", "TLS-фейк (штатный SNI; TS=-1000) + multisplit (pos=1,midsld)"],
  [14, "multisplit + multisplit", "TS", "Фейковый multisplit (TS=-1000) + multisplit"],
  [21, "fake + multidisorder", "TS", "TLS-фейк + multidisorder (pos=2,midsld; seqovl=1)"],
  [25, "Именованный hostfakesplit", "TS", "hostfakesplit (host=vk.com; TS=-1000)"],
  [33, "Реальный ClientHello + fake + multisplit", "TS", "Реальный ClientHello (sni=google.com) + multisplit"],
  [40, "Реальный ClientHello + fake + multisplit", "MD5", "Реальный ClientHello (MD5) + multisplit"],
].map(([n, family, kind, name]) => ({ n, family, chain: String(family).replace(/^Реальный ClientHello \+ |^Именованный /, ""), kind, name, args: [], init: null }));
const srvSync = () => {
  const on = (srv.config.xray && xr.status.running) || (srv.config.tor && tor.status.running) || (srv.config.tg && tg.config.enabled && tg.config.cf_workers.length > 0);
  Object.assign(srv, { running: on, strategy: on ? srv.config.strategy : null, targets: on ? 2 : 0 });
};
const targets = ["DiscordMain", "DiscordGateway", "YouTubeWeb", "GoogleMain", "CloudflareWeb"];
const mkRes = (file: string, ok: number) => ({
  file,
  started: true,
  error: null,
  targets: targets.map((k, i) => ({
    key: k,
    kind: "url",
    checks: [["HTTP", i < ok ? "OK" : "ERROR"], ["TLS1.2", "OK"], ["TLS1.3", i % 2 ? "UNSUP" : "OK"]],
    ping_ms: 20 + i * 7,
    ping_tried: true,
    detail: null,
  })),
  ok: ok * 2 + 3,
  fail: 5 - ok,
  unsup: 2,
  blocked: 0,
  ping_ok: 5,
  ping_fail: 0,
});
const run = {
  id: 1795340000,
  kind: "standard",
  total: 3,
  index: 3,
  current: null,
  results: [mkRes("general.bat", 2), mkRes("general (ALT).bat", 5), { ...mkRes("general (ALT2).bat", 0), started: false, error: "winws2 сразу завершился", targets: [] }],
  best: "general (ALT).bat",
  finished: true,
  cancelled: false,
  message: null,
};

const dnsPresets = [
  { id: "cloudflare", name: "Cloudflare", note_ru: "без фильтрации, быстрый", note_en: "no filtering, fast", v4: ["1.1.1.1", "1.0.0.1"], v6: ["2606:4700:4700::1111", "2606:4700:4700::1001"], doh: "https://cloudflare-dns.com/dns-query", dot: "cloudflare-dns.com" },
  { id: "google", name: "Google", note_ru: "без фильтрации", note_en: "no filtering", v4: ["8.8.8.8", "8.8.4.4"], v6: ["2001:4860:4860::8888", "2001:4860:4860::8844"], doh: "https://dns.google/dns-query", dot: "dns.google" },
  { id: "quad9", name: "Quad9", note_ru: "блокирует вредоносные домены, DNSSEC", note_en: "blocks malware domains, DNSSEC", v4: ["9.9.9.9", "149.112.112.112"], v6: ["2620:fe::fe", "2620:fe::9"], doh: "https://dns.quad9.net/dns-query", dot: "dns.quad9.net" },
  { id: "adguard", name: "AdGuard", note_ru: "режет рекламу и трекеры", note_en: "blocks ads and trackers", v4: ["94.140.14.14", "94.140.15.15"], v6: ["2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"], doh: "https://dns.adguard-dns.com/dns-query", dot: "dns.adguard-dns.com" },
  { id: "yandex", name: "Яндекс", note_ru: "базовый, доступен при белых списках", note_en: "basic, reachable under whitelists", v4: ["77.88.8.8", "77.88.8.1"], v6: ["2a02:6b8::feed:0ff", "2a02:6b8:0:1::feed:0ff"], doh: "https://common.dot.dns.yandex.net/dns-query", dot: "common.dot.dns.yandex.net" },
  { id: "mullvad", name: "Mullvad", note_ru: "без логов и фильтрации", note_en: "no logs, no filtering", v4: ["194.242.2.2"], v6: ["2a07:e340::2"], doh: "https://dns.mullvad.net/dns-query", dot: "dns.mullvad.net" },
];
const dns: any = {
  doh_supported: true,
  templates: [{ server: "1.1.1.1", template: "https://cloudflare-dns.com/dns-query", autoupgrade: true, fallback: false }],
  adapters: [
    { index: 12, ipv6_index: 12, guid: "{A1}", name: "Ethernet", description: "Realtek PCIe GbE Family Controller", up: true, gateway: true, internet: true, metric: 25, kind: "ethernet", addresses: ["192.168.1.34"], dns_v4: ["1.1.1.1", "1.0.0.1"], dns_v6: [], static_v4: true, static_v6: false, doh: ["1.1.1.1"] },
    { index: 18, ipv6_index: 18, guid: "{B2}", name: "Wi-Fi", description: "Intel(R) Wi-Fi 6 AX201 160MHz", up: true, gateway: false, internet: false, metric: 35, kind: "wifi", addresses: ["10.0.0.12", "2a00:1370:8000::12"], dns_v4: ["192.168.1.1"], dns_v6: ["2a00:1370:8000::1"], static_v4: false, static_v6: false, doh: [] },
    { index: 22, ipv6_index: 22, guid: "{C3}", name: "vEthernet (WSL)", description: "Hyper-V Virtual Ethernet Adapter", up: false, gateway: false, internet: false, metric: 5000, kind: "other", addresses: [], dns_v4: [], dns_v6: [], static_v4: false, static_v6: false, doh: [] },
  ],
};

const stub: any = { running: false, config: null, stats: null };
const proxy: any = {
  config: {
    port: 8881, split: "chunk", unit: "records", chunk: 4, positions: "", disorder: true, oob: false, ipv6: false,
    auto: true, auto_timeout: 4, log: true,
    auto_chain: [
      { split: "chunk", unit: "records", disorder: true, oob: false },
      { split: "sni", unit: "records", disorder: true, oob: false },
      { split: "chunk", unit: "tcp", disorder: true, oob: false },
      { split: "sni", unit: "records", disorder: false, oob: true },
    ],
    rules: { scope: "all", zapret_lists: true, bypass: [], skip: ["sberbank.ru"], block: [], worker: [] },
    worker: { host: "", key: "", fragment: true },
    doh: true, system: true, lan: false, user: "", pass: "", rcvbuf: 0,
  },
  enabled: false,
  stats: { running: false, port: 8881, active: 0, total: 0, failed: 0, system: false, lan: false, auth: false, bypassed: 0, passed: 0, blocked: 0, dns_cached: 0, bypass_domains: 0, auto_retries: 0, auto_sites: 0, last_error: null },
};
const listPresets = [
  { id: "telegram", name: "Telegram", domains: ["telegram.org", "t.me", "telegram.me"], builtin: 0 },
  { id: "meta", name: "Instagram / Facebook / WhatsApp", domains: ["instagram.com", "facebook.com", "whatsapp.com"], builtin: 0 },
  { id: "twitter", name: "X / Twitter", domains: ["x.com", "twitter.com", "twimg.com", "t.co"], builtin: 0 },
  { id: "roblox", name: "Roblox", domains: ["roblox.com", "rbxcdn.com", "rbx.com"], builtin: 0 },
  { id: "soundcloud", name: "SoundCloud", domains: ["soundcloud.com", "soundcloud.cloud", "sndcdn.com"], builtin: 0 },
];
const diagSample = (domain: string) => ({
  domain,
  system: ["127.0.0.1"],
  system_error: null,
  doh: ["157.240.205.174", "2a03:2880:f15c:83:face:b00c:0:3603"],
  doh_error: null,
  system_bogus: true,
  checks: [
    { ip: "127.0.0.1", source: "system", result: "tcp_fail", ms: null, detail: "bogus", stage: null, unstable: false },
    { ip: "157.240.205.174", source: "doh", result: "tls_timeout", ms: null, detail: "os error 10060", stage: "response", unstable: true },
  ],
  verdict: "dpi",
  stage: "response",
  freeze: null,
  via_proxy: { port: 8881, result: "ok", ms: 412, detail: null },
  extra: { ip: "157.240.205.174", split_ok: false, small_buf_ok: true, ip_clean: true, name_anywhere: false, sni_pass: null },
  tls_versions: { ip: "157.240.205.174", tls12: "tls_alert", tls13: "tls_timeout" },
  http: { ip: "157.240.205.174", result: "redirect", status: 302, location: "http://warning.rt.ru/?id=17", detail: null },
  volume: null,
});

const tg: any = {
  config: {
    port: 1443,
    secret: "3f1c0a9b7e5d4c2b1a0f9e8d7c6b5a49",
    dc_ip: ["2:149.154.167.220", "4:149.154.167.220"],
    fragment: true,
    cf_proxy: true,
    cf_domains: [],
    cf_workers: [],
    worker_first: false,
    sni: "",
    enabled: false,
  },
  stats: { running: false, active: 0, total: 0, ws: 0, cf: 0, worker: 0, fronted: 0, tcp: 0, bad: 0, failed: 0, bytes_up: 0, bytes_down: 0, last_error: null },
  link: "tg://proxy?server=127.0.0.1&port=1443&secret=dd3f1c0a9b7e5d4c2b1a0f9e8d7c6b5a49",
  // Тот же объект, что у Xray и Tor: обход zapret2 общий.
  srvdpi: srv,
  default_cf: Array.from({ length: 20 }, (_, i) => `cf${i}.co.uk`),
};

/** `?on` — прокси, Xray, Tor и Telegram уже включены (для скриншотов). */
if (typeof location !== "undefined" && new URLSearchParams(location.search).has("on")) {
  proxy.enabled = true;
  proxy.config.system = true;
  proxy.stats = { running: true, port: 8881, active: 3, total: 41, failed: 1, system: true, lan: false, auth: false, bypassed: 30, passed: 9, blocked: 2, dns_cached: 17, bypass_domains: 1840, auto_retries: 3, auto_sites: 2, last_error: null };
  xr.enabled = true;
  xr.pings = { a1: { id: "a1", ms: 612, error: null }, a2: { id: "a2", ms: 655, error: null }, a3: { id: "a3", ms: null, error: "соединение оборвано — похоже на блокировку по DPI" } };
  xr.status = { running: true, ready: true, port: 10820, server: "авто: лучший из 3", error: null, uptime: 340 };
  tor.config.enabled = true;
  tor.config.found = ["obfs4 78.109.16.83:9938 1EFFC759915A61151D835A26C0BB2E60F5E666CB cert=AbCd iat-mode=0", "obfs4 103.17.153.50:443 E1FE1E1EBF704DB6D9F450895E449D86255DD8DE cert=EfGh iat-mode=0"];
  tor.status = { ...tor.status, running: true, ready: true, percent: 100, phase: "Done", tier: "bridges", elapsed: 41 };
  tg.config.enabled = true;
  tg.stats = { ...tg.stats, running: true, active: 3, total: 12, ws: 9, cf: 3, bytes_up: 182000, bytes_down: 5400000 };
}

/** Пробные изменения ИИ в макете: `?trial` — висит отсчёт. */
let mockTrial: number | null = typeof location !== "undefined" && new URLSearchParams(location.search).has("trial") ? Date.now() + 120000 : null;

const mcp: any = {
  settings: { enabled: false, port: 8899, token: "3b1f0c9e7a5d4c2b1a0f9e8d7c6b5a49e1d2c3b4", allow_changes: false, rollback: true },
  running: false,
  url: "http://127.0.0.1:8899/mcp",
  error: null,
};

const net: any = {
  rules: { enabled: false, mode: "except", networks: [], zapret: true, proxy: true },
  current: ["HomeWiFi"],
  allowed: true,
  paused: false,
};

export async function mockInvoke(cmd: string, args: any = {}): Promise<any> {
  await new Promise((r) => setTimeout(r, 120));
  // Как настоящий invoke: аргументы сериализуются (реактивные прокси Svelte не клонируются).
  args = JSON.parse(JSON.stringify(args ?? {}));
  switch (cmd) {
    case "set_addons":
      state.addons = args.addons;
      state.windivert_hidden = args.addons.hide_windivert;
      return;
    case "rotate_build":
      if (!state.strategies.some((s: any) => s.file === "general (AUTO ROTATE).bat"))
        state.strategies.push({ file: "general (AUTO ROTATE).bat", name: "general (AUTO ROTATE)", blocks: [], methods: ["circular", "fake", "multisplit"] });
      return "general (AUTO ROTATE).bat";
    case "overview":
      return structuredClone(state);
    case "enable":
      state.status = { ...state.status, running: true, mode: state.mode, strategy: state.selected };
      return;
    case "disable":
      state.status = { ...state.status, running: false, mode: "off", strategy: null };
      return;
    case "select_strategy":
      state.selected = args.file;
      if (state.status.running) state.status.strategy = args.file;
      return;
    case "set_mode":
      state.mode = args.mode;
      return;
    case "set_game_filter":
      state.game_filter = args.gf;
      return;
    case "set_ipset":
      state.ipset = args.mode;
      return;
    case "list_read":
      return "# Never leave this file empty\ndomain.example.abc\n";
    case "list_write":
      return { warnings: [] };
    case "test_last":
      return run;
    case "test_history":
      return [run];
    case "log_tail":
      return ["winws2 started", "lua init ok"];
    case "hosts_status":
      return {
        source: state.language === "en" ? "build (.service\\hosts)" : "сборка (.service\\hosts)",
        // Группы и размеры как в настоящем .service\hosts.
        groups: ([["discord.com", 8], ["discordapp.net", 8], ["github.com", 1], ["githubusercontent.com", 36], ["t.me", 1], ["telegram.dog", 1], ["telegram.me", 1], ["telegram.org", 21], ["telegram.space", 1], ["telesco.pe", 8], ["tg.dev", 2]] as [string, number][]).map(
          ([g, n]) => ({ name: g, entries: Array.from({ length: n }, (_, i) => ({ ip: "140.82.121.3", host: i ? `h${i}.${g}` : g, in_block: true, manual: false })) }),
        ),
        custom: [],
        block_present: true,
        outdated: false,
        hosts_path: "C:\\Windows\\System32\\drivers\\etc\\hosts",
      };
    case "dns_info":
      return structuredClone(dns);
    case "dns_presets":
      return dnsPresets;
    case "dns_apply": {
      const a = dns.adapters.find((x: any) => x.index === args.req.index);
      if (args.req.v4) Object.assign(a, { dns_v4: args.req.v4, static_v4: true });
      if (args.req.v6) Object.assign(a, { dns_v6: args.req.v6, static_v6: true });
      a.doh = args.req.doh_template ? [...(args.req.v4 ?? []), ...(args.req.v6 ?? [])] : [];
      return structuredClone(dns);
    }
    case "dns_reset": {
      const a = dns.adapters.find((x: any) => x.index === args.index);
      if (args.v4) Object.assign(a, { dns_v4: ["192.168.1.1"], static_v4: false });
      if (args.v6) Object.assign(a, { dns_v6: [], static_v6: false });
      a.doh = [];
      return structuredClone(dns);
    }
    case "dns_flush":
      return;
    case "dns_stub_status":
      return structuredClone(stub);
    case "dns_stub_enable":
      Object.assign(stub, {
        running: true,
        config: { guid: "{A1}", name: "Ethernet", template: args.template, bootstrap: args.bootstrap, fallback: args.fallback ? args.bootstrap[0] : null, ipv6: true, addr: "127.0.0.53", prev_v4: null, prev_v6: null },
        stats: { queries: 0, cached: 0, errors: 0, last_error: null, ipv6: true, addr: "127.0.0.53", template: args.template },
      });
      return structuredClone(stub);
    case "dns_stub_disable":
      Object.assign(stub, { running: false, config: null, stats: null });
      return structuredClone(stub);
    case "proxy_status":
      return structuredClone(proxy);
    case "proxy_start":
      proxy.config = args.config;
      proxy.enabled = true;
      proxy.stats = { running: true, port: args.config.port, active: 3, total: 41, failed: 1, system: args.config.system, lan: args.config.lan, auth: !!args.config.user, bypassed: 30, passed: 9, blocked: 2, dns_cached: 17, bypass_domains: 1840, auto_retries: 3, auto_sites: 2, last_error: null };
      return structuredClone(proxy);
    case "proxy_test_targets":
      return ["www.youtube.com", "x.com", "discord.com", "www.instagram.com"];
    case "proxy_test": {
      await new Promise((r) => setTimeout(r, 900));
      const hosts = ["www.youtube.com", "x.com", "discord.com", "www.instagram.com"];
      const mk = (split: string, unit: string, disorder: boolean, ok: number, ms: number | null, oob = false) => ({
        variant: { split, unit, disorder, oob },
        ok,
        total: 4,
        avg_ms: ms,
        targets: hosts.map((h, i) => ({ host: h, ok: i < ok, code: i < ok ? 200 : null, ms: i < ok ? ms : null, error: i < ok ? null : "tls reset" })),
      });
      const results = [mk("none", "records", false, 0, null), mk("sni", "records", true, 2, 1360), mk("chunk", "records", true, 4, 1566), mk("chunk", "tcp", true, 3, 1264), mk("random", "tcp", true, 1, 857), mk("sni", "tcp", false, 3, 1039, true)];
      return { results, best: results[2].variant, cancelled: false };
    }
    case "proxy_log": {
      const now = Date.now();
      return [
        { ts: now - 1000, host: "www.instagram.com", port: 443, action: "bypass", method: null, tries: 0, ms: null, ok: false, error: "connection timed out" },
        { ts: now - 3000, host: "discord.com", port: 443, action: "bypass", method: "chunk/records+disorder", tries: 1, ms: 202, ok: true, error: null },
        { ts: now - 5000, host: "online.sberbank.ru", port: 443, action: "pass", method: null, tries: 0, ms: 95, ok: true, error: null },
        { ts: now - 9000, host: "www.youtube.com", port: 443, action: "bypass", method: "chunk/records+disorder", tries: 2, ms: 4660, ok: true, error: null },
        { ts: now - 9500, host: "ads.example.com", port: 443, action: "block", method: null, tries: 0, ms: null, ok: false, error: null },
      ];
    }
    case "proxy_log_clear":
      return;
    case "proxy_test_cancel":
      return;
    case "proxy_set_config":
      proxy.config = args.config;
      return structuredClone(proxy);
    case "proxy_stop":
      proxy.enabled = false;
      proxy.stats = { ...proxy.stats, running: false, active: 0 };
      return structuredClone(proxy);
    case "diag_run":
      await new Promise((r) => setTimeout(r, 700));
      return diagSample(args.domain);
    case "dns_check_defaults":
      return ["rutracker.org", "www.linkedin.com", "www.instagram.com", "www.facebook.com", "x.com", "discord.com"];
    case "dns_check":
      await new Promise((r) => setTimeout(r, 800));
      return {
        nowhere_answered: false,
        resolvers: [
          { name: "Google", server: "8.8.8.8", answered: true, egress: "172.217.33.215", ms: 82 },
          { name: "Cloudflare", server: "1.1.1.1", answered: true, egress: "172.69.50.56", ms: 69 },
          { name: "Quad9", server: "9.9.9.9", answered: true, egress: "103.194.167.233", ms: 120 },
        ],
        system_egress: "178.185.173.115",
        trusted_ok: true,
        trusted_error: null,
        intercepted: false,
        intercept_reasons: [],
        stubs: 2,
        domains: [
          { domain: "rutracker.org", system: ["172.67.182.196", "104.21.32.39"], public: ["172.67.182.196", "104.21.32.39"], trusted: ["104.21.32.39", "172.67.182.196"], verdict: "ok", cert_check: null },
          { domain: "www.linkedin.com", system: ["130.211.32.14"], public: ["104.18.41.41"], trusted: ["104.18.41.41"], verdict: "cdn", cert_check: "130.211.32.14: ok" },
          { domain: "www.instagram.com", system: ["127.0.0.1"], public: ["31.13.72.174"], trusted: ["31.13.72.174"], verdict: "stub_system", cert_check: null },
          { domain: "www.facebook.com", system: ["127.0.0.1"], public: ["57.144.248.1"], trusted: ["31.13.72.36"], verdict: "stub_system", cert_check: null },
          { domain: "nnmclub.to", system: ["172.67.144.20"], public: ["188.114.97.3"], trusted: ["172.67.144.20"], verdict: "differs", cert_check: "188.114.97.3: TcpFail" },
        ],
      };
    case "evolve_last":
      return {
        kind: "standard", round: 2, rounds: 3, done: 17, planned: 40, current: "AUTO 2.9",
        hall: [
          { name: "AUTO 1.3", parent: "general (ALT3).bat", changes: ["multisplit: seqovl=681 → 568", "fake: −tcp_ts=-600000"], ok: 21, fail: 3, score: 20.6, complexity: 8, unstable: false, error: null, seed: false },
          { name: "general (ALT3)", parent: "general (ALT3).bat", changes: [], ok: 19, fail: 5, score: 18.5, complexity: 9, unstable: true, error: null, seed: true },
          { name: "AUTO 2.4", parent: "general (ALT3).bat", changes: ["multisplit → multidisorder"], ok: 18, fail: 6, score: 17.6, complexity: 8, unstable: false, error: null, seed: false },
        ],
        // ?evodone — показать законченный подбор (кнопки сохранения, выбор засева).
        tried: [], finished: new URLSearchParams(location.search).has("evodone"), cancelled: false, message: null, saved: [], baseline: 19, ceiling: 24,
      };
    case "evolve_start":
    case "evolve_save":
      return "general (AUTO 1).bat";
    case "mcp_status":
      return structuredClone(mcp);
    case "mcp_set":
      mcp.settings = { ...mcp.settings, enabled: args.enabled, allow_changes: args.allowChanges, port: args.port };
      mcp.running = args.enabled;
      mcp.url = `http://127.0.0.1:${args.port}/mcp`;
      return structuredClone(mcp);
    case "mcp_set_rollback":
      mcp.settings.rollback = args.on;
      return structuredClone(mcp);
    case "mcp_trial_confirm":
    case "mcp_trial_rollback":
      mockTrial = null;
      return;
    case "mcp_regen_token":
      mcp.settings.token = "9f2c" + Math.random().toString(16).slice(2, 14);
      return structuredClone(mcp);
    case "net_status":
      return structuredClone(net);
    case "net_set":
      net.rules = JSON.parse(JSON.stringify(args.rules));
      net.allowed = !args.rules.enabled || !args.rules.networks.length || (args.rules.mode === "only") === args.rules.networks.includes("HomeWiFi");
      return structuredClone(net);
    case "xray_status":
      srvSync();
      return structuredClone(xr);
    case "srvdpi_catalog":
      return structuredClone(srvCatalog);
    case "srvdpi_set":
      srv.config = { ...args.config };
      srvSync();
      return structuredClone(srv);
    case "srvdpi_pick_stop":
      srv.picking = false;
      return;
    case "srvdpi_pick": {
      srv.picking = true;
      srv.pick = [];
      srv.pick_for = args.which;
      for (const n of [0, ...(args.which === "xray" ? [1000, ...(xr.proxy_running && !xr.tun ? [1001] : [])] : []), ...srvCatalog.map((s) => s.n)]) {
        await new Promise((r) => setTimeout(r, 700));
        if (!srv.picking) break;
        const alive = n === 0 ? 1 : n === 1000 ? 2 : n === 1001 ? 2 : [3, 2, 1, 3, 2, 3][srvCatalog.findIndex((s) => s.n === n)];
        srv.pick.push({ n, alive, total: 3, avg_ms: alive ? 400 + Number(n) * 9 : null, error: n === 40 ? "winws2 сразу завершился" : null });
      }
      const best = srv.pick.filter((r: any) => r.n && r.n < 1000 && !r.error).sort((a: any, b: any) => b.alive - a.alive || a.avg_ms - b.avg_ms)[0];
      if (best && best.alive > srv.pick[0].alive) srv.config = { ...srv.config, strategy: best.n, [args.which]: true };
      srv.picking = false;
      srvSync();
      return structuredClone(srv);
    }
    case "xray_start":
      xr.enabled = true;
      xr.status = { running: true, ready: true, port: xr.port, server: xr.selected === "auto" ? "авто: лучший из 3" : xr.servers.find((s: any) => s.id === xr.selected)?.name, error: null, uptime: 3 };
      return structuredClone(xr);
    case "xray_stop":
      xr.enabled = false;
      xr.status = { ...xr.status, running: false, ready: false };
      return structuredClone(xr);
    case "xray_set":
      Object.assign(xr, { port: args.port, selected: args.selected, routing: args.routing, fragment: args.fragment });
      if (args.viaProxy != null) xr.via_proxy = args.viaProxy;
      return structuredClone(xr);
    case "xray_add":
      if (/^https?:\/\//.test(args.text.trim())) {
        const url = args.text.trim();
        const id = "c" + xr.subs.length;
        xr.subs.push({ id, name: url.split("/").pop(), url, info: { upload: 0, download: 0, total: 0, expire: 0, update_hours: 1, title: "" }, updated: Math.floor(Date.now() / 1000), error: null });
        for (let i = 0; i < 3; i++) xr.servers.push({ id: id + i, sub: id, name: ["🇩🇪 Germany", "🇳🇱 Netherlands", "🇫🇮 Finland"][i], protocol: "vless", address: "free.example", port: 443, transport: "raw+reality" });
        return { status: structuredClone(xr), added: 3, errors: [] };
      }
      xr.servers.push({ id: "m" + xr.servers.length, sub: null, name: "Мой сервер", protocol: "vless", address: "my.example", port: 443, transport: "raw+reality" });
      return { status: structuredClone(xr), added: 1, errors: [] };
    case "xray_sub_update":
      xr.subs[0].updated = Math.floor(Date.now() / 1000);
      return structuredClone(xr);
    case "xray_sub_remove":
      xr.subs = xr.subs.filter((s: any) => s.id !== args.id);
      xr.servers = xr.servers.filter((s: any) => s.sub !== args.id);
      return structuredClone(xr);
    case "xray_server_remove":
      xr.servers = xr.servers.filter((s: any) => s.id !== args.id);
      return structuredClone(xr);
    case "xray_test":
      await new Promise((r) => setTimeout(r, 1200));
      {
        const via = xr.via_proxy && !xr.tun && xr.proxy_running;
        const z = srv.config.xray ? srv.config.strategy : null;
        xr.pings = Object.fromEntries(xr.servers.map((s: any, i: number) => [s.id, { id: s.id, ms: 600 + i * 37, error: null, zapret: i === 2 ? 1 : z, revived: i === 2, proxy: via, fragment: xr.fragment && !via }]));
      }
      return structuredClone(xr);
    case "xray_speed": {
      xr.speed_testing = true;
      const ids = args.ids ?? xr.servers.filter((s: any) => xr.pings[s.id]?.ms != null).map((s: any) => s.id);
      for (const [i, id] of ids.entries()) {
        await new Promise((r) => setTimeout(r, 900));
        if (!xr.speed_testing) break;
        xr.speeds[id] = { id, mbps: i === 1 ? null : +Math.max(1.2, 38.4 - i * 11.7).toFixed(1), error: i === 1 ? "почти ничего не скачалось за 8 с" : null };
      }
      xr.speed_testing = false;
      return structuredClone(xr);
    }
    case "xray_set_tun":
      xr.tun = args.on;
      if (xr.status.running) xr.status = { ...xr.status, tun: args.on };
      return structuredClone(xr);
    case "xray_speed_stop":
      xr.speed_testing = false;
      return null;
    case "xray_log":
      return ["2026/11/24 21:22:45 [Warning] core: Xray 26.11.9 started", "2026/11/24 21:22:46 from tcp:127.0.0.1:18627 accepted tcp:ya.ru:443 [in -> direct]", "2026/11/24 21:22:49 from tcp:127.0.0.1:18637 accepted tcp:ifconfig.me:443 [in -> p3]"];
    case "xray_set_domains":
      xr.domains = args.domains;
      if (args.scope) xr.scope = args.scope;
      return structuredClone(xr);
    case "tor_status":
      srvSync();
      return structuredClone(tor);
    case "tor_start":
      tor.config = { ...args.config, enabled: true };
      tor.status = { ...tor.status, running: true, ready: false, percent: 45, phase: "Asking for relay descriptors", tier: "bridges", error: null, elapsed: 7 };
      setTimeout(() => (tor.status = { ...tor.status, ready: true, percent: 100, phase: "Done" }), 2500);
      return structuredClone(tor);
    case "tor_stop":
      tor.config.enabled = false;
      tor.status = { ...tor.status, running: false, ready: false, percent: 0, phase: "" };
      return structuredClone(tor);
    case "tor_set_config":
      tor.config = args.config;
      return structuredClone(tor);
    case "tor_new_identity":
      return;
    case "tor_log":
      return ["--- bridges (6 bridges) ---", "Nov 24 02:28:35.000 [notice] Bootstrapped 30% (loading_status): Loading networkstatus consensus", "Nov 24 02:28:46.000 [notice] Bootstrapped 100% (done): Done"];
    case "tor_set_domains":
      tor.domains = args.domains;
      if (args.scope) tor.tor_scope = args.scope;
      if (args.ruDirect !== null && args.ruDirect !== undefined) tor.tor_ru_direct = args.ruDirect;
      return structuredClone(tor);
    case "tor_system_proxy":
      // Системный прокси один на всех: Xray видит то же, что Tor.
      tor.proxy_system = xr.proxy_system = args.on;
      if (args.on) tor.proxy_running = xr.proxy_running = true;
      return structuredClone(tor);
    case "tor_find_bridges":
      await new Promise((r) => setTimeout(r, 1500));
      tor.config.found = ["obfs4 78.109.16.83:9938 1EFFC759915A61151D835A26C0BB2E60F5E666CB cert=AbCd iat-mode=0", "obfs4 103.17.153.50:443 E1FE1E1EBF704DB6D9F450895E449D86255DD8DE cert=EfGh iat-mode=0"];
      return { found: tor.config.found.map((line: string, i: number) => ({ line, transport: "obfs4", ms: 242 + i * 3 })), checked: 30, candidates: 305, downloaded: [["obfs4", 223], ["webtunnel", 94]], errors: [], cancelled: false, secs: 41 };
    case "tor_find_cancel":
      return;
    case "modules": {
      const tun = (st: any) => (st.running ? (st.ready ? "on" : "starting") : st.error ? "error" : "off");
      return {
        zapret: state.status.running ? "on" : state.status.last_error ? "error" : "off",
        proxy: proxy.stats?.running ? "on" : "off",
        xray: tun(xr.status),
        tor: tun(tor.status),
        telegram: tg.stats?.running ? "on" : "off",
        trial: mockTrial ? { seconds_left: Math.max(0, Math.round((mockTrial - Date.now()) / 1000)), tools: ["zapret_control", "proxy_set_options"] } : null,
        system_proxy: proxy.stats?.running && proxy.stats?.system ? { port: proxy.config.port, via: tor.proxy_tor_scope === "all" && tor.status.ready ? "tor" : "bypass" } : null,
      };
    }
    case "tg_status":
      return structuredClone(tg);
    case "tg_start":
      tg.config = { ...args.config, enabled: true };
      tg.stats = { ...tg.stats, running: true, active: 3, total: 12, ws: 0, cf: 12, worker: 0, tcp: 0, bytes_up: 182000, bytes_down: 5400000, last_error: "DC2 kws2.web.telegram.org: connection timed out" };
      return structuredClone(tg);
    case "tg_stop":
      tg.config.enabled = false;
      tg.stats = { ...tg.stats, running: false, active: 0 };
      return structuredClone(tg);
    case "tg_set_config":
      tg.config = args.config;
      return structuredClone(tg);
    case "tg_regen_secret":
      return structuredClone(tg);
    case "tg_open_link":
      return;
    case "lan_addresses":
      return ["192.168.0.3"];
    case "sni_defaults":
      return { target: "104.16.132.229:443", snis: ["ya.ru", "vk.com", "gosuslugi.ru", "www.google.com", "www.youtube.com", "discord.com", "github.com", "x.com"] };
    case "sni_scan":
      await new Promise((r) => setTimeout(r, 600));
      return {
        target: args.target,
        items: [
          { sni: "ya.ru", outcome: "pass", ms: 171, detail: null },
          { sni: "vk.com", outcome: "pass", ms: 162, detail: null },
          { sni: "www.google.com", outcome: "pass", ms: 139, detail: null },
          { sni: "www.youtube.com", outcome: "reset", ms: null, detail: "os error 10054" },
          { sni: "discord.com", outcome: "timeout", ms: null, detail: "os error 10060" },
          { sni: "github.com", outcome: "pass", ms: 136, detail: null },
        ],
        passed: 4,
        blocked: 2,
        whitelist_suspected: false,
      };
    case "list_presets":
      return listPresets;
    case "list_add_presets":
      return 7;
    case "set_autostart":
      state.autostart = args.enabled;
      return args.enabled;
    case "set_language":
      state.language = args.lang;
      return;
    case "set_close_to_tray":
      state.close_to_tray = args.enabled;
      return;
    case "set_theme":
      state.theme = args.theme;
      return;
    case "open_url":
      window.open(args.url, "_blank");
      return;
    case "set_update_check":
      state.update_check = args.enabled;
      return;
    case "update_check_now":
      await new Promise((r) => setTimeout(r, 500));
      return { current: state.app_version, latest: "0.2.7", newer: true, url: "https://github.com/digital-bombyx/digital-bypass/releases/tag/v0.2.7", published: "2026-12-10" };
    case "sni_whitelist":
      return ["vk.com", "ya.ru", "gosuslugi.ru", "ozon.ru", "wildberries.ru", "avito.ru", "2gis.ru", "mail.ru"];
    case "volume_check":
      await new Promise((r) => setTimeout(r, 700));
      return [null, ...args.snis].map((sni: string | null, i: number) => ({ target: args.target, sni, result: i === 0 ? "stall" : i === 1 ? "ok" : "cut", at_kb: i === 1 ? 39 : 15, rtt_ms: 48, detail: null }));
    case "volume_scan_as":
      await new Promise((r) => setTimeout(r, 900));
      return volumeAsSample();
    case "volume_stop":
      return;
    case "tg_speed":
      await new Promise((r) => setTimeout(r, 1200));
      return {
        dcs: [1, 2, 3, 4, 5].map((dc) => ({ dc, ip: `149.154.${160 + dc}.50`, ms: dc === 3 ? null : 40 + dc * 9 })),
        download: { status: "ok", bytes: 31457280, secs: 6.4, bps: 4915200, detail: null },
        upload: { status: "stalled", bytes: 917504, secs: 8.1, bps: 113272, detail: "curl: (28) Operation too slow" },
      };
    case "set_fallback_notify":
      state.fallback_notify = args.enabled;
      return;
    case "settings_export":
      return String.raw`C:\Users\user\Downloads\digital-bypass-settings-2026-12-02` + (args.secrets ? "-with-secrets" : "") + ".json";
    case "settings_import":
      if (!args.text.includes('"digital-bypass"')) throw "это не файл настроек digital-bypass";
      return;
    default:
      return null;
  }
}

function volumeAsSample() {
  const rows = [
    ["HE-01", "Hetzner", "24940", "91.98.156.82:443", "stall", 15, "vk.com"],
    ["OVH-01", "OVH", "16276", "51.91.0.1:443", "cut", 19, null],
    ["CF-01", "Cloudflare", "13335", "172.67.70.222:443", "ok", 39, null],
    ["DO-01", "DigitalOcean 1", "14061", "164.90.0.1:443", "stall", 11, "ya.ru"],
    ["AWS-01", "AWS 1", "16509", "3.5.0.1:443", "ok", 39, null],
  ].map(([id, provider, asn, addr, result, at_kb, white]) => ({
    target: { id, provider, asn, addr },
    plain: { target: addr, sni: null, result, at_kb, rtt_ms: 52, detail: null },
    white_pass: white,
    white_tried: result === "ok" ? 0 : white ? 2 : 6,
  }));
  return { rows, ok: 2, limited: 3, rescued: 2 };
}
