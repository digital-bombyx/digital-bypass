<div align="center">

<img src="docs/banner.webp" width="100%" alt="digital-bypass" />

# digital-bypass

**Мультитул для обхода блокировок на Windows**

zapret2 в один клик, прокси-обходчик без прав администратора, Xray со своими серверами, Tor с поиском мостов, прокси для Telegram, DNS и DoH, проверка «почему не открывается» — и MCP-сервер, чтобы ИИ-ассистент сам нашёл причину и починил.

<p align="center">
  <a href="#digital-bypass"><img src="docs/images/lang/ru-active.svg" alt="Русский" height="32"></a>
  <a href="README.en.md"><img src="docs/images/lang/en-inactive.svg" alt="English" height="32"></a>
</p>

![Windows](https://img.shields.io/badge/Windows-10%20%2F%2011-58a6ff?style=flat&labelColor=0f1216)
![Rust](https://img.shields.io/badge/Rust-Tauri%202-58a6ff?style=flat&labelColor=0f1216)
![Svelte](https://img.shields.io/badge/Svelte-5-58a6ff?style=flat&labelColor=0f1216)
![License](https://img.shields.io/badge/license-GPL--3.0-58a6ff?style=flat&labelColor=0f1216)
[![Claude Code](https://img.shields.io/badge/built%20with-Claude%20Code-d97757?style=flat&labelColor=0f1216)](https://claude.com/claude-code)
[![Telegram](https://img.shields.io/badge/Telegram-канал-26A5E4?style=flat&labelColor=0f1216&logo=telegram)](https://t.me/digital_bypass)
[![Chat](https://img.shields.io/badge/Telegram-чат-26A5E4?style=flat&labelColor=0f1216&logo=telegram)](https://t.me/digital_bypass_chat)

</div>

## 📸 Скриншоты

Проверка сайта, обход через zapret2 и через прокси-обходчик:

https://github.com/user-attachments/assets/5298f432-b7dd-4a0d-b7e6-1d6b9afa2764

|  |  |  |  |
|:-:|:-:|:-:|:-:|
| <a href="docs/screenshots/ru/check.png" title="Check — почему не открывается сайт"><img src="docs/screenshots/ru/check.png" alt="Check" /></a><br/><sub><b>Check</b></sub> | <a href="docs/screenshots/ru/zapret2.png" title="Zapret2 — обход в один клик"><img src="docs/screenshots/ru/zapret2.png" alt="Zapret2" /></a><br/><sub><b>Zapret2</b></sub> | <a href="docs/screenshots/ru/tests.png" title="Tests — подбор стратегии"><img src="docs/screenshots/ru/tests.png" alt="Tests" /></a><br/><sub><b>Tests</b></sub> | <a href="docs/screenshots/ru/proxy.png" title="Proxy — без прав администратора"><img src="docs/screenshots/ru/proxy.png" alt="Proxy" /></a><br/><sub><b>Proxy</b></sub> |
| <a href="docs/screenshots/ru/xray.png" title="Xray — свои серверы и подписки"><img src="docs/screenshots/ru/xray.png" alt="Xray" /></a><br/><sub><b>Xray</b></sub> | <a href="docs/screenshots/ru/tor.png" title="Tor — мосты и маршрутизация"><img src="docs/screenshots/ru/tor.png" alt="Tor" /></a><br/><sub><b>Tor</b></sub> | <a href="docs/screenshots/ru/telegram.png" title="Telegram — прокси для Telegram Desktop"><img src="docs/screenshots/ru/telegram.png" alt="Telegram" /></a><br/><sub><b>Telegram</b></sub> | <a href="docs/screenshots/ru/dns.png" title="DNS — DNS адаптера и DoH"><img src="docs/screenshots/ru/dns.png" alt="DNS" /></a><br/><sub><b>DNS</b></sub> |

## 🧩 Модули

### ⚡ zapret2

- **Встроенный zapret-discord-youtube.** Сборка лежит внутри установщика, при обновлении ваши списки и настройки остаются. Можно указать свою папку.
- **Включение в один клик.** `winws2.exe` запускается напрямую, без консоли: процессом (пока открыто приложение) или службой `zapret`, совместимой с `service.bat`.
- **Стратегии без переделок.** Аргументы берутся прямо из `general*.bat`.
- **Тесты стратегий** по образцу `utils\test zapret.ps1`: HTTP / TLS 1.2 / TLS 1.3 + ping и DPI-тест «16-20 КБ», выбор лучшей, история.
- **Автоподбор стратегии** (эксперимент, по мотивам [Geneva](https://geneva.cs.umd.edu/)): лучшие стратегии мутируются (техника, `pos`, `seqovl`, `repeats`, порча пакетов, фейк — значения берутся из стратегий сборки), каждый кандидат проверяется тестером дважды с худшим результатом, при равенстве побеждает более простой. Лучший, если он обошёл исходные, сохраняется как `general (AUTO N).bat`. Это упрощённый локальный поиск, а не полный генетический алгоритм: без скрещивания и популяции.
- **Ещё 38 стратегий** из коллекции [kinlay0](https://github.com/kinlay0/zapret2-discord-youtube-strats) (с префиксом «K-») — тестируются и выбираются вместе со стратегиями Flowseal.
- **Авто-стратегия**: из лучших стратегий теста собирается одна, в которой winws2 сам переключает варианты для каждого сайта при сбоях (`circular` из `zapret-auto.lua`).
- **Дополнения** (из сборки bol-van): разблокировка WireGuard/AmneziaWG, экономный перехват UDP фильтрами в драйвере (меньше нагрузка при видео и звонках), скрытие WinDivert от античитов.
- **Game Filter, IPSet, пользовательские списки** — те же файлы, что пишет `service.bat`.
- **Наборы доменов**: Telegram, Instagram/Facebook/WhatsApp, X, Roblox, SoundCloud добавляются в список одним кликом (YouTube и Discord уже есть во встроенных списках).

### 🌐 DNS

Иногда лёгкие блокировки обходятся одной сменой DNS.

- Выбор сетевого адаптера. Адаптер, через который идёт интернет, выбирается сам.
- Текущие DNS для IPv4 и IPv6: заданы вручную или получены по DHCP, включён ли DoH.
- Пресеты: Cloudflare, Cloudflare Security, Google, Quad9, AdGuard, AdGuard Unfiltered, Яндекс, Яндекс Безопасный, OpenDNS, Mullvad. Или свои адреса.
- **DNS-over-HTTPS** (Windows 11): шаблон регистрируется через `netsh dns add encryption`, на адаптере включается шифрование для выбранных серверов. Откат на обычный DNS — по желанию.
- Возврат к автоматическому DNS (DHCP) и сброс кэша DNS.
- **Локальный резолвер** — шифрованный DNS и на Windows 10: приложение само отвечает на DNS-запросы на `127.0.0.x:53` и пересылает их по DoT (DNS поверх TLS, работает у всех пресетов, кроме OpenDNS) или DoH. Пока оно работает, провайдер не видит и не подменяет DNS; при выходе прежний DNS возвращается. Есть резервный обычный DNS на случай, если приложение закрыто. Резолвер **убирает ключи ECH**: на запросы HTTPS-записей отвечает пусто, и браузер шлёт обычный ClientHello вместо отбрасываемого ТСПУ `cloudflare-ech.com` — сайты за Cloudflare снова обходятся нарезкой (если у браузера выключен собственный «безопасный DNS»).

### 🔀 Прокси-обходчик

Обход DPI **без прав администратора и без драйвера** — для рабочих ПК и случаев, когда антивирус не даёт WinDivert.

- Локальный прокси режет TLS ClientHello: по имени сайта, первый байт, куски заданного размера, в случайной точке или по своим позициям (синтаксис ByeDPI, например `0+sm 1:3:5 -10`); части — отдельными TLS-записями или TCP-сегментами. `disorder` отправляет первую часть с TTL=1.
- **Автоматический режим**: если сайт сбросил соединение или молчит после ClientHello, прокси переподключается запасными способами и запоминает рабочий для этого сайта. **OOB** — к первой части добавляется «срочный» байт, который видит DPI, но не сервер. Идеи — из [ByeDPI](https://github.com/hufrea/byedpi).
- **Журнал соединений** (по желанию): сайт, что сделано, каким способом, сколько попыток и чем кончилось.
- **Подбор способа**: каждый вариант нарезки проверяется на временном прокси по выбранным сайтам, лучший применяется одной кнопкой — как тесты стратегий zapret2.
- **Правила по доменам**: резать всё или только домены из списков (в том числе списков zapret2), «не резать» для банков и капризных сайтов, блокировка.
- Адреса сайтов разрешаются через DoH (Cloudflare и Google параллельно, с кэшем) — подмена DNS не мешает. Подключение идёт сразу к нескольким адресам сайта, побеждает первый ответивший.
- Прокси прописывается в настройки Windows и снимается при выключении.
- HTTP и SOCKS5 на одном порту.
- **Раздача в локальную сеть**: телефон в той же Wi-Fi указывает ПК как прокси. Пускаются только адреса локальной сети, правило брандмауэра добавляется само (с правами администратора). Можно задать логин и пароль — их спрашивают у устройств из сети, но не у самого ПК.
- **Маленький буфер приёма** (эксперимент): сервер присылает ответ мелкими кусками — против DPI, который режет по сертификату в ответе, где нарезка запроса бессильна. Аналог `--wssize` из zapret без драйвера.
- **Разные версии TLS-записей**: первая запись с версией 1.2, остальные 1.0 — ещё один способ сбить DPI, разбирающий только первую запись (по мотивам [CircumVolve](https://doi.org/10.1145/3830454.3846759)).
- **Через свой Cloudflare Worker**: домены из отдельного списка (заблокированные по IP или с геоограничениями — Instagram, Facebook, Spotify, ИИ-сервисы) идут через ваш бесплатный Worker по WebSocket, с нарезкой ClientHello к Cloudflare. TLS с сайтом остаётся сквозным. Сайты, которые сами стоят за Cloudflare, так не открыть.
- Только HTTPS через прокси: UDP, QUIC и голос Discord по-прежнему требуют zapret2.

### ✈️ Telegram

Локальный MTProto-прокси для Telegram Desktop — порт [tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy) (Flowseal, MIT). Трафик идёт через WebSocket к веб-адресам Telegram; если они недоступны — через свой Cloudflare Worker или CF-прокси (домены за Cloudflare), в крайнем случае — напрямую по TCP. TLS к Telegram и Cloudflare открывается с нарезкой ClientHello, как в прокси-обходчике; для прямого маршрута можно подменить SNI (например, на имя из белого списка). Подключение в Telegram — одной кнопкой (ссылка `tg://proxy`). Сообщения остаются зашифрованными MTProto.

- **Свой Worker первым**: соединения идут сразу в свой Worker, без ожидания прямого WebSocket.
- **Telegram через zapret2**: если провайдер замораживает соединения с workers.dev после первого обмена (прокси «online», а сообщения не уходят), на адреса Worker'а ставится стратегия zapret2. «Подобрать» проверяет стратегии настоящими запросами к Telegram через Worker.

### 🧅 Tor

Для того, что не берут zapret и нарезка: сайты, заблокированные по IP, геоограничения, адреса .onion. Внутри — `tor.exe` и `lyrebird` из официального [Tor Expert Bundle](https://www.torproject.org/download/tor/) (16.0.1, SHA-256 сверяется при сборке; сверить самому — [sha256sums-signed-build.txt](https://archive.torproject.org/tor-package-archive/torbrowser/16.0.1/sha256sums-signed-build.txt)).

- **Способы подключения**: obfs4, webtunnel, snowflake, meek, свои мосты или напрямую. «Авто» идёт по очереди: свои и найденные мосты → встроенные obfs4 → snowflake → meek.
- **Поиск мостов** (из [TorBridgeMaster](https://github.com/digital-bombyx/TorBridgeMaster)): свежие obfs4 и webtunnel из API Tor Project и сборщиков BridgeDB ([Tor-Bridges-Collector-v2](https://github.com/scriptzteam/Tor-Bridges-Collector-v2), [OnionHop](https://github.com/center2055/OnionHop-Bridges-Collector), [javadz501](https://github.com/javadz501/Tor-Bridges-Collector), [igareck](https://github.com/igareck/vpn-configs-for-russia)), проверка до ответа реле Tor через lyrebird — меньше минуты. Встроенные мосты Tor Browser в России почти все заблокированы, найденные работают.
- **Сайты через Tor**: прокси-обходчик отправляет в Tor домены из списка и все `.onion`; в режимах «списки zapret» и «весь трафик» — ещё домены списков zapret2 или вообще всё. Любая программа может подключиться к SOCKS5 `127.0.0.1:9055`.
- **Системный прокси**: включается прямо на вкладке Tor. Системным становится прокси-обходчик (системный прокси у Windows один), а Tor работает через него по выбранному режиму.
- **Российские сайты — напрямую** в режимах «списки zapret» и «весь трафик»: geoip:ru, geosite:category-ru и зоны .ru/.su/.рф идут мимо Tor (банки и Госуслуги не пускают его выходы).
- **Мосты через прокси-обходчик**: если провайдер глушит TLS webtunnel, tor идёт к мостам через наш прокси с нарезкой ClientHello.
- «Новая личность», журнал, кэш каталога (со второго запуска — подключение за секунды).

Это обход блокировок, а не анонимность: браузер через прокси узнаваем по отпечатку и кукам. Для анонимности — Tor Browser.

### 🚀 Xray

Клиент для своих серверов VLESS, VMess, Trojan и Shadowsocks — на официальном [Xray-core](https://github.com/XTLS/Xray-core) (26.11.9, SHA-256 сверяется при сборке).

- **Ссылки и подписки**: base64, список ссылок, JSON-конфиги панелей (3x-ui, Marzban, Remnawave). REALITY, пост-квантовое шифрование VLESS, xhttp, gRPC, ws, httpupgrade, raw с HTTP-маскировкой. Трафик и срок подписки, автообновление.
- **Российские сайты — напрямую**: geosite:category-ru, .ru/.su/.рф и geoip:ru идут мимо сервера, банки и Госуслуги видят российский IP. Свои списки «напрямую / через сервер / блок», блокировка рекламы.
- **Задержка** — настоящий запрос через каждый сервер с включённым обходом (нарезка, прокси-обходчик, zapret2 — видно над списком); режим «Авто: самый быстрый» сам переключается при падении сервера.
- **Нарезка ClientHello в xray** — если сам сервер режут по SNI.
- **Xray через прокси-обходчик** — соединения к серверам режет прокси-обходчик, как мосты Tor.
- **Xray и мосты Tor через zapret2** — отдельный winws2 только на адреса серверов Xray и мостов Tor (webtunnel, обычные): фейковые пакеты, которых не умеет нарезка. 45 стратегий Golden из [igareck/anti-dpi-for-russia](https://github.com/igareck/anti-dpi-for-russia). «Проверить задержку» и поиск мостов сами перепроверяют через zapret2 то, что молчит при открытом TCP (похоже на DPI), и включают его, если узлы ожили; «Подобрать» перебирает все стратегии на своих серверах или мостах. Остальной трафик не затрагивается, нагрузки на процессор нет.
- SOCKS5/HTTP на `127.0.0.1:10820` (порт меняется); прокси-обходчик отправляет через Xray выбранные домены, списки zapret или весь трафик.
- **Режим TUN** — весь трафик ПК через Xray, включая UDP, игры и программы без поддержки прокси. Встроенный TUN-вход Xray-core и адаптер [Wintun](https://www.wintun.net/): маршруты и защита от утечек DNS настраиваются сами, российские сайты и локальная сеть остаются напрямую. Нужны права администратора.

### 🩺 Проверка

Введите домен — приложение сравнит системный DNS с DoH, попробует TCP и TLS к каждому адресу и скажет, в чём дело: подмена DNS, DPI по имени сайта или блокировка по IP. И подскажет, какой модуль поможет.

Если прокси-обходчик включён, сайт проверяется и через него: видно, исправляет он сайт или ломает. Отдельно распознаётся **ограничение по сети назначения**, которым с 2025 года режут зарубежные хостинги: TLS к адресу обрывается с любым именем сайта или передача замирает после ~16–33 КБ. Нарезка тут не помогает.

Если режет DPI, проверка уточняет, как именно (методика blockcheck из [zapret](https://github.com/bol-van/zapret)): на запросе (сервер не успел ответить — поможет нарезка) или на ответе сервера (сертификат — поможет маленький буфер приёма или zapret2); открывается ли сайт с нарезкой; режется ли сам адрес с другим именем (частичная блокировка по IP) и режется ли имя на постороннем адресе. Каждый адрес проверяется дважды: расхождение — признак балансировки или нескольких DPI, засчитывается худший результат.

**Подмена DNS**: находит заглушки провайдера (127.0.0.1 и чужие адреса на заблокированные домены) и перехват запросов к 8.8.8.8, 1.1.1.1, 9.9.9.9 — тогда смена DNS не помогает и нужен зашифрованный. Эталон — DoT; отличающиеся адреса проверяются сертификатом сайта (с нарезкой ClientHello, чтобы не мешал DPI).

**Сканер SNI** отправляет к одному адресу TLS-приветствие с разными именами сайтов и показывает, какие имена DPI пропускает. Помогает понять, включены ли белые списки, и подобрать имя для VLESS Reality или поддельный SNI для стратегий. Идея — из [sni-spoofing-rust](https://github.com/therealaleph/sni-spoofing-rust).

### 📄 hosts

Записи из `.service\hosts` добавляются в системный hosts отдельным блоком, который снимается одной кнопкой. Свои записи, обновление с GitHub, бэкап перед записью.

### ⚙️ Общее

**Включение по сети** (как `--ssid-filter` в winws): zapret2 и прокси работают только в выбранных сетях или везде, кроме них. Сеть определяется по имени профиля Windows (для Wi-Fi — имя сети), при смене сети обход останавливается или возвращается.

**MCP для ИИ-ассистентов** (Settings → MCP, выключено по умолчанию): Claude, Cursor и другие клиенты MCP подключаются к приложению по `http://127.0.0.1:8899/mcp` с токеном. Скажите ассистенту «почему не грузится Discord» — он вызовет `diagnose_site` (DNS, TCP, TLS, на чём режет DPI) и, если нужно, `find_zapret_strategy` (перебирает стратегии zapret2 именно для этого сайта). Есть и статус, журналы прокси и winws2, проверка DNS, результаты тестов. Менять настройки (включать zapret2 и прокси, выбирать стратегию, править списки) ассистент может, только если включено «Разрешить изменения».

- **Автооткат.** Изменения ассистента — пробные: если за 2 минуты он не подтвердил (`confirm_changes`), что всё работает, приложение вернёт как было. Так ИИ, сломавший сеть и потерявший связь со своим облаком, не оставит вас без интернета. В окне в это время виден отсчёт и кнопки «Оставить» / «Откатить».
- **Готовые сценарии** (MCP prompts — в Claude Desktop и Claude Code это команды в меню): «сайт не открывается», «не работает голос Discord», «режут мой VPN/Xray-сервер», «первая настройка».
- **Конфликты.** `get_status` сообщает, если рядом работают другой обходчик DPI (GoodbyeDPI, zapret, ByeDPI), VPN-клиент или сторонний антивирус, который может удалить WinDivert.
- **Знания.** Наш сервер действует, а справочник по zapret2 и ТСПУ есть у [zapret2-mcp](https://github.com/rcd27/zapret2-mcp) (45 статей на русском) — его удобно подключить рядом: `"zapret2": {"command": "npx", "args": ["-y", "zapret2-mcp"]}`.

Трей с быстрым включением zapret2 и прокси-обходчика, сменой стратегии и состоянием DoH-резолвера, автозапуск с правами администратора, русский и английский интерфейс.

## 📦 Установка

1. Скачайте `digital-bypass_x.y.z_x64-setup.exe` со страницы [Releases](https://github.com/digital-bombyx/digital-bypass/releases/latest).
2. Сверьте контрольную сумму: SHA-256 указан в описании релиза и в файле `.sha256` рядом с установщиком. Установщик собирает GitHub Actions из открытого кода, сумма считается там же.

   ```powershell
   (Get-FileHash .\digital-bypass_x.y.z_x64-setup.exe -Algorithm SHA256).Hash
   ```

   Строка должна совпасть с суммой из релиза (регистр букв не важен). Не совпала — не запускайте файл.
3. Запустите. Приложение попросит права администратора: они нужны WinDivert, службам, hosts и смене DNS. Устанавливается в Program Files, а сборка zapret, Tor и Xray с правами администратора работают из `%ProgramData%\digital-bypass`, куда без прав администратора не записать.

> [!NOTE]
> Внутри лежат `winws2.exe`, драйвер WinDivert, `tor.exe` и `xray.exe`. Некоторые антивирусы помечают такие файлы как угрозу. Их можно сверить с первоисточниками: `xray.exe` — по [.dgst релиза Xray](https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip.dgst), `winws2` и WinDivert — по контрольным суммам релиза [zapret2](https://github.com/bol-van/zapret2/releases), tor и lyrebird — по [sha256sums-signed-build.txt](https://archive.torproject.org/tor-package-archive/torbrowser/16.0.1/sha256sums-signed-build.txt) (сумма архива Tor Expert Bundle проверяется при сборке).
>
> Сторонних бинарников в репозитории нет: при каждой сборке (локально и в GitHub Actions) скрипты скачивают их из первоисточников и сверяют SHA-256, закреплённую в коде, — при несовпадении сборка падает. Tor — с dist.torproject.org или его архива archive.torproject.org ([`scripts/sync-tor.mjs`](scripts/sync-tor.mjs)), Xray — из релизов XTLS/Xray-core ([`scripts/sync-xray.mjs`](scripts/sync-xray.mjs)), zapret — из закреплённого коммита апстрима со сверкой дерева файлов ([`scripts/sync-zapret.mjs`](scripts/sync-zapret.mjs), [`release.yml`](.github/workflows/release.yml)).

## 🛠️ Сборка из исходников

Нужны Node.js, Rust (MSVC) и git-клон [zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube):

```powershell
npm install
$env:ZAPRET_SRC = "D:\zapret-discord-youtube"   # по умолчанию именно этот путь
npm run tauri build
```

Перед сборкой `scripts/sync-zapret.mjs` берёт чистую копию сборки из git и кладёт её в ресурсы установщика, `scripts/sync-xray.mjs` — Xray-core с GitHub (без сети: `$env:XRAY_ZIP`), а `scripts/sync-tor.mjs` скачивает Tor Expert Bundle с dist.torproject.org (прошлые версии — с archive.torproject.org) и сверяет его SHA-256 (без сети: `$env:TOR_TARBALL = "путь\к\архиву.tar.gz"`). Установщик появится в `src-tauri\target\release\bundle\nsis\`.

Релизы собирает GitHub Actions ([`release.yml`](.github/workflows/release.yml)) при пуше тега `vX.Y.Z`, описание берётся из [CHANGELOG.md](CHANGELOG.md).

## 💬 Новости и обсуждение

- **Канал** [@digital_bypass](https://t.me/digital_bypass) — новые версии и что в них изменилось.
- **Чат** [@digital_bypass_chat](https://t.me/digital_bypass_chat) — вопросы, идеи и помощь с настройкой.

Ошибки и предложения можно оставить и в [Issues](https://github.com/digital-bombyx/digital-bypass/issues).

## 🙏 Благодарности

- **[bol-van](https://github.com/bol-van)** — [zapret](https://github.com/bol-van/zapret) и [zapret2](https://github.com/bol-van/zapret2): движок `winws` / `winws2` и Lua-библиотеки.
- **[kinlay0](https://github.com/kinlay0/zapret2-discord-youtube-strats)** — коллекция стратегий zapret2 (K-*).
- **[igareck/anti-dpi-for-russia](https://github.com/igareck/anti-dpi-for-russia)** (GPL-3.0, Igor Krauch) — стратегии Golden и защита ActualTLS для обхода zapret2 к серверам Xray и мостам Tor (`src-tauri/addons/igareck`, импорт — `scripts/import-igareck-golden.py`).
- **[Flowseal](https://github.com/Flowseal)** и контрибьюторы [zapret-discord-youtube](https://github.com/Flowseal/zapret-discord-youtube) — сборка, стратегии, списки и скрипты.
- Авторы [PR #18202](https://github.com/Flowseal/zapret-discord-youtube/pull/18202) — перевод сборки на zapret2.
- **[basil00/WinDivert](https://github.com/basil00/WinDivert)** — драйвер перехвата пакетов.
- **[hyperion-cs/dpi-checkers](https://github.com/hyperion-cs/dpi-checkers)** — цели для DPI-теста «16-20 КБ».
- **[Flowseal/tg-ws-proxy](https://github.com/Flowseal/tg-ws-proxy)** (MIT) — модуль Telegram портирован с него, скрипт Worker и список CF-доменов взяты оттуда.
- **[Runnin4ik/dpi-detector](https://github.com/Runnin4ik/dpi-detector)** (MIT) — адреса хостингов и CDN для проверки объёмом и белый список SNI; оттуда же идеи проверки 16–20 КБ с таймаутом по RTT, классов ошибок TLS, проверки HTTP :80, теста скорости Telegram и списка конфликтующих программ.
- **[XTLS/Xray-core](https://github.com/XTLS/Xray-core)** (MPL-2.0) — ядро вкладки Xray, базы geoip/geosite из того же релиза.
- **[Wintun](https://www.wintun.net/)** (WireGuard LLC) — виртуальный адаптер для режима TUN, `wintun.dll` из того же архива Xray, без изменений (лицензия — `LICENSE-Wintun` в папке xray). Разбор ссылок сверен с [v2rayN](https://github.com/2dust/v2rayN).
- **[Twemoji](https://github.com/twitter/twemoji)** (CC-BY 4.0) через [country-flag-emoji-polyfill](https://github.com/talkjs/country-flag-emoji-polyfill) (MIT) — флаги стран в названиях серверов: в Windows своих нет.
- **[The Tor Project](https://www.torproject.org/)** — tor и lyrebird (Tor Expert Bundle, BSD-3-Clause и др., тексты лицензий — в папке `tor\docs`).
- **[scriptzteam/Tor-Bridges-Collector-v2](https://github.com/scriptzteam/Tor-Bridges-Collector-v2), [OnionHop-Bridges-Collector](https://github.com/center2055/OnionHop-Bridges-Collector), [javadz501/Tor-Bridges-Collector](https://github.com/javadz501/Tor-Bridges-Collector), [igareck/vpn-configs-for-russia](https://github.com/igareck/vpn-configs-for-russia)** — списки мостов для поиска; настройки Snowflake и часть мостов — из API Tor Project (moat).

### 💡 Идеи

Код ниже — свой, из этих проектов взяты приёмы и подходы:

- **[ByeDPI](https://github.com/hufrea/byedpi)** (hufrea) — автоматический режим прокси, OOB, синтаксис своих позиций разреза.
- **[SpoofDPI](https://github.com/xvzc/spoofdpi)** (xvzc) — способы нарезки, правила по доменам, кэш DNS.
- **[NoDPI](https://github.com/GVCoder09/NoDPI)** (GVCoder09) — проверка домена, прокси без прав администратора, DoH на Windows 10, наборы доменов.
- **[GreenTunnel](https://github.com/SadeghHayeri/GreenTunnel)** (Sadegh Hayeri) — DNS-over-TLS, журнал соединений.
- **[sni-spoofing-rust](https://github.com/therealaleph/sni-spoofing-rust)** (therealaleph) — сканер SNI, раздача в локальную сеть.
- **[SymTCP](https://www.ndss-symposium.org/ndss-paper/symtcp-eluding-stateful-deep-packet-inspection-with-automated-discrepancy-discovery/)** (Wang et al., NDSS 2020) — виды «порчи» пакетов для автоподбора: MD5-опция TCP, плохая контрольная сумма, данные без ACK.
- **[GET /out](https://www.usenix.org/conference/usenixsecurity22/presentation/harrity)** (Harrity et al., USENIX Security 2022) — нарезка обычного HTTP внутри заголовка Host.
- **[DeResistor](https://www.usenix.org/conference/usenixsecurity23/presentation/amich)** (Amich et al., USENIX Security 2023) — случайные паузы в автоподборе, чтобы его труднее было отличить от обычного трафика.
- **[Geneva](https://geneva.cs.umd.edu/)** (Bock et al., ACM CCS 2019) — подход автоподбора: засев известными стратегиями, оценка с повторами, штраф за сложность, зал славы.
- **[B4](https://github.com/DanielLavrushin/b4)** и **[tspu-docs](https://github.com/DanielLavrushin/tspu-docs)** (DanielLavrushin) — удаление ключей ECH из DNS, проверка «напрямую и через обход», поиск SNI для хостингов, подтверждение победителя; сведения о том, как ТСПУ ограничивает хостинги.
- **[Tallow](https://github.com/basil00/Tallow)** (basil00) — Tor для приложений, которые его не умеют (у нас — через прокси-обходчик, а не перехват всего трафика).
- **[zapret](https://github.com/bol-van/zapret)** (bol-van) — методика blockcheck для определения типа блокировки, маленький буфер приёма (аналог `--wssize`), включение по сети (`--ssid-filter`).

Бинарники и Lua-скрипты встроенной сборки распространяются под лицензиями их авторов (см. `LICENSE.txt` в папке сборки).

## 🤝 Сделано вместе с Claude

<img src="docs/claude-code.png" width="72" align="right" alt="Claude Code" />

Большую часть кода, проверок и исследований для этого проекта я делал в паре с [Claude](https://claude.com/claude-code) (Anthropic): от Rust-бэкенда, Tor и Xray до разбора научных статей про DPI, которые легли в автоподбор и прокси. Спасибо, Claude, за помощь в проекте.

## ⚖️ Лицензия

[GPL-3.0](LICENSE) с дополнительными условиями по пункту 7 ([NOTICE](NOTICE)):

- в любой копии и производной версии сохраняются файл NOTICE и копирайт;
- если программа показывает сведения об авторах в интерфейсе («О программе», настройки), там должна быть строка «Based on digital-bypass by digital-bombyx» со ссылкой на репозиторий;
- изменённые версии помечаются как отличные от оригинала (другое название или суффикс версии).

Форки и производные работы остаются открытыми под GPL-3.0.

## 🐐 Supported by GOAT VLESS

<a href="https://t.me/goatvless_bot?start=ref_8840005712"><img src="docs/goatvless-banner-transparent.webp" alt="GOAT VLESS" width="100%"></a>
