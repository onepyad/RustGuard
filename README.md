# RustGuard

RustGuard — система защиты серверов от перебора паролей на Rust: **нативный агент и графический клиент для Windows** (Windows 7–11 и Windows Server 2008 R2–2025) и **центральный сервер управления для Linux** со встроенным веб-интерфейсом. По умолчанию агент работает в безопасном режиме наблюдения (`observe`).

Ключевые свойства Windows-агента:

- **Совместимость от Windows 7 / Server 2008 R2 до Windows 11 / Server 2025** без внешних DLL-зависимостей (статическая сборка, классический COM `ole32.dll` для Windows Firewall, динамический DPI Win7–Win11, нативный WinHTTP для HTTPS-синхронизации).
- **13 модулей мониторинга** в стиле RdpGuard, включая двухканальный RDP (`Security 4625` + `RdpCoreTS/Operational 140` для NLA) и встроенную поддержку Windows-почтовых серверов (hMailServer, MailEnable, Exchange, IIS SMTP).
- **Автопоиск сервисов Windows** при первом запуске и по запросу из CLI/GUI.
- **Централизованное управление парком** через `rustguard-server` на Linux (профили, списки Allow/Deny, сводный журнал атак, обмен блокировками `share_bans`).

## Быстрая установка на Windows (`irm`)

Откройте PowerShell **от имени администратора** и выполните одну команду. Скрипт скачает последний релиз `RustGuard-win-x64.zip`, проверит SHA-256, установит или обновит файлы в `C:\Program Files\RustGuard` (сохраняя `guard.toml` и SQLite), настроит строгие права NTFS и запустит службу `GuardObserver`.

**Windows 10 / 11 и Windows Server 2016–2025:**

```powershell
irm https://raw.githubusercontent.com/onepyad/RustGuard/main/scripts/install-online.ps1 | iex
```

**Windows 7 / Windows Server 2008 R2 / 2012 (с принудительным TLS 1.2):**

```powershell
[Net.ServicePointManager]::SecurityProtocol='Tls12'; irm https://raw.githubusercontent.com/onepyad/RustGuard/main/scripts/install-online.ps1 | iex
```

**Тихая установка с подключением к центральному серверу:**

```powershell
$env:RUSTGUARD_SERVER_URL = "https://guard.example.com"
$env:RUSTGUARD_SERVER_TOKEN = "<agent-token>"
# опционально: $env:RUSTGUARD_AGENT_NAME = "WIN-SRV-01"
irm https://raw.githubusercontent.com/onepyad/RustGuard/main/scripts/install-online.ps1 | iex
```

> На Windows 7 / Server 2008 R2 установщик автоматически включает TLS 1.2 в реестре WinHTTP (`DefaultSecureProtocols`); для HTTPS требуется обновление Windows KB3140245.

## Компоненты проекта

| Файл / скрипт | Назначение |
|---|---|
| `target/release/RustGuard.exe` | Нативный графический клиент Windows (Win32, динамический DPI) |
| `target/release/guard-core.exe` | Служба Windows `GuardObserver`, консольный режим и CLI |
| `target/release/rustguard-server` | Центральный сервер управления (Linux / Windows) со встроенным Web UI |
| `guard.example.toml` | Пример конфигурации агента в режиме наблюдения |
| `scripts/install-online.ps1` | Онлайн-установка/обновление на Windows по `irm` с проверкой SHA-256 |
| `scripts/install.ps1`, `scripts/uninstall.ps1` | Локальная установка и удаление Windows-агента и службы |
| `server/deploy/install-linux.sh` | Установка `rustguard-server` на Linux с `systemd` и проверкой SHA-256 |
| `server/deploy/docker-compose.yml`, `nginx.conf.example` | Развёртывание центрального сервера в Docker и за обратным прокси Nginx |

## Автопоиск сервисов Windows

При первом запуске (на новой базе данных) служба `GuardObserver` автоматически сканирует локальную систему в режиме только для чтения (SCM, реестр и типовые каталоги журналов) и активирует модули мониторинга для обнаруженных служб:

- **Windows Event Log**: RDP (`TermService`), OpenSSH (`sshd`), MS-SQL (`MSSQLSERVER` / именованные экземпляры), MySQL / MariaDB, MS VPN / RRAS (`RemoteAccess`).
- **Файловые журналы и каталоги**: IIS HTTP (`W3SVC`), IIS RD Web Access (`RDWeb`), IIS FTP (`FTPSVC`), FileZilla Server, hMailServer (SMTP/IMAP/POP3), MailEnable (SMTP/IMAP/POP3), IIS SMTP (`SMTPSVC`), Microsoft Exchange (`MSExchangeTransport`), Asterisk / SIP. Для любого файлового протокола можно указать **несколько папок или файлов** (`paths` / кнопки **«+ Добавить папку»**, **«+ Добавить файл»** в GUI) — при указании папки служба автоматически находит актуальный `.log`-файл (включая `u_ex{yyMMdd}.log`).
- **Мониторинг сетевого трафика (Npcap / WinPcap и Raw Sockets)**: для **RDP** (включая Windows Server 2008 / RDP over TLS), **FTP**, **SIP**, **HTTP**, **SMTP**, **IMAP**, **POP3** и **RD Web Access** поддерживается перехват трафика через динамически загружаемый **Npcap/WinPcap (`wpcap.dll`)** или нативные **Raw Sockets (`SIO_RCVALL`)** без установки драйверов, с настройкой портов через запятую (для RDP порт также определяется автоматически из реестра `PortNumber`), диагностикой (`guard-core.exe traffic-info` и кнопка **«Настройка / тест…»** в GUI) и **исключениями на уровне конкретного протокола** (`exclusions`).

Автопоиск выполняется один раз при инициализации, чтобы не перезаписывать последующие ручные изменения администратора. Повторно запустить обнаружение можно в любой момент:

- **CLI**: `guard-core.exe discover` (или `--json`) — только показать найденные сервисы; `guard-core.exe discover --apply` — применить к запущенной службе по IPC.
- **GUI**: меню **Мониторинг → Автопоиск сервисов Windows…**.

## Центральный сервер управления (`rustguard-server`)

`rustguard-server` предназначен для централизованного управления парком Windows-агентов с Linux-сервера. Это один исполняемый файл на Rust со встроенной SQLite и встроенным веб-интерфейсом (без Node.js, внешних баз данных и сторонних библиотек).

### Возможности Web UI

- **Обзор** — сводка по парку (всего агентов, онлайн/офлайн, события и блокировки за 24 часа).
- **Серверы Windows** — регистрация агентов, группировка, готовые однострочники `irm` для подключения, ротация токенов, просмотр статусов и версий.
- **Централизованные списки** — глобальные и групповые списки `Allow` (IP/CIDR) и `Deny` (срок или бессрочно); доверенные сети имеют приоритет и защищают от случайной блокировки.
- **Профили настроек** — единое управление режимом Firewall (`observe` / `enforce` / `cleanup`), параметрами опроса и всеми 13 протоколами, включая флаг **`share_bans`** (автоматическое распространение локальных блокировок на остальные серверы группы/парка).
- **Журнал атак** — единый поток событий авторизации по всем подключённым Windows-серверам с поиском и фильтрацией.

### Установка и запуск на Linux

**Штатная установка с `systemd`:**

```bash
sudo bash server/deploy/install-linux.sh
# Или из локально собранного бинарника:
sudo LOCAL_BIN=./target/release/rustguard-server bash server/deploy/install-linux.sh
```

Скрипт создаёт непривилегированного пользователя `rustguard`, каталог данных `/var/lib/rustguard`, файл конфигурации `/etc/rustguard/server.env` и запускает защищённый сервис `rustguard-server.service`. При первом запуске без заданного `RUSTGUARD_ADMIN_PASS` сгенерированный пароль выводится в `journalctl -u rustguard-server`.

**Сборка и запуск вручную:**

```bash
cargo build --locked --release --bin rustguard-server
./target/release/rustguard-server \
  --listen 127.0.0.1:8080 \
  --db /var/lib/rustguard/server.sqlite3 \
  --admin-user admin \
  --public-url https://guard.example.com
```

Все флаги также задаются через переменные окружения `RUSTGUARD_LISTEN`, `RUSTGUARD_DB`, `RUSTGUARD_ADMIN_USER`, `RUSTGUARD_ADMIN_PASS`, `RUSTGUARD_PUBLIC_URL`.

**Docker и Nginx (HTTPS):**

```bash
cd server/deploy
docker compose up -d --build
```

По умолчанию сервер слушает `127.0.0.1:8080` для публикации за обратным прокси с TLS — см. готовый шаблон [server/deploy/nginx.conf.example](server/deploy/nginx.conf.example).

### Подключение Windows-агента

- **При установке**: через `$env:RUSTGUARD_SERVER_URL` и `$env:RUSTGUARD_SERVER_TOKEN` в `install-online.ps1` либо `guard-core.exe svc install C:\ProgramData\RustGuard\guard.toml --server-url https://guard.example.com --server-token <token>`.
- **В графическом клиенте**: меню **Служба → Центральный сервер…** (URL, токен, имя агента, интервал синхронизации `5–3600 с`, флаги `pull_settings` / `pull_lists` / `push_events` / `share_bans`, статус и кнопка «Синхронизировать сейчас»).
- **Через CLI**:

```powershell
.\guard-core.exe central status
.\guard-core.exe central config --enable --url https://guard.example.com --token <token> --sync-secs 30 --share-bans true
.\guard-core.exe central sync
```

## Графический интерфейс Windows

Для локальной сборки на Windows необходимы Rust (1.88+) и компилятор C (MSVC / Visual Studio C++ Build Tools или MinGW). Соберите программы командой `cargo build --locked --release`. Для локальной проверки откройте PowerShell от администратора в корне проекта и запускайте не более одного сборщика на одну базу данных:

```powershell
.\target\release\guard-core.exe init .\guard.toml
.\target\release\guard-core.exe check .\guard.toml
.\target\release\guard-core.exe probe --all
.\target\release\guard-core.exe discover
.\target\release\guard-core.exe console .\guard.toml
```

Команда `console` остаётся в первом окне и корректно завершается по `Ctrl+C` или закрытию консоли. Во втором повышенном сеансе запустите `.\target\release\RustGuard.exe`. Если уже работает зарегистрированная служба `GuardObserver`, достаточно запустить клиент. Обе программы должны быть одной версии.

- Панель **Monitoring** содержит все 13 модулей: RDP, FTP, HTTP, IMAP, POP3, SMTP, MySQL, MS-SQL, VoIP/SIP, OpenSSH, Web Forms, RD Web Access и MS VPN (RRAS). Светодиоды показывают состояние (`Enabled`, `Error`, `Disabled` / `Unknown`), справа выводятся бейджи событий и блокировок. Щелчок по строке открывает настройки модуля с проверкой парсера («Проверить») и сбросом к TOML («Сбросить»). Меню **Мониторинг → Автопоиск сервисов Windows…** сканирует систему и предлагает включить найденные службы. См. [поддерживаемые журналы и состояние проекта](docs/monitoring.md).
- **Блокировки** показывают активный набор IP, источник (`Автоматически (RDP)`, `Чёрный список`, `Центральный сервер`), срок истечения и текущий режим Firewall. В режиме `enforce` для каждого IP создаются парные правила Windows Firewall **Inbound + Outbound** по всем портам (`Protocol=ANY`, `Profiles=ALL`, `InterfaceTypes=All`) и принудительно разрываются активные TCP-сессии (`SetTcpEntry`). Фактические правила проверяются через **Служба → Аудит Windows Firewall** или `guard-core.exe firewall-audit`.
- **Белый список** принимает IP и сети CIDR; **Чёрный список** — отдельные адреса с пресетами длительности (`▾`) или бессрочно.
- **Журнал** отображает IP-адрес, **имя пользователя** (извлекается из Event Log, текстовых логов и трафика Npcap/WinPcap, включая RDP `Cookie: mstshash`, без сохранения паролей), протокол и решение; таблицы поддерживают сортировку по столбцам (`▲`/`▼`), переключение **Вид → Локальное время** / UTC, размер выборки (`250`, `500`, `1000`), поиск (`Ctrl+F`), обновление (`F5`) и экспорт в CSV (UTF-8 с BOM).
- **Лог службы и режим отладки (Debug)**: 5-я вкладка **«Лог службы»** показывает живой поток `guard.log` (свежие строки сверху); пункт меню **Служба → Режим отладки (Debug)** (и CLI `guard-core.exe debug on|off`, `guard-core.exe logs`, `guard-core.exe traffic-probe`, `console --debug`) включает детальное логирование соединений и попыток входа из WinPcap/Npcap, Event Log и Firewall.
- **Массовые операции**: **Файл → Импорт списка (TXT/CSV)…**, **Файл → Снять все блокировки…**, **Файл → Очистить журнал…**, а также контекстное меню по правому клику на строке.
- **Режим Firewall** переключается на лету (**Файл → Режим Firewall**: `Наблюдение`, `Применение`, `Очистка`) с сохранением в SQLite. Перед включением **«Применение»** в RDP-сеансе клиент проверяет IP текущего RDP-подключения и предлагает добавить его в белый список (защита от самоблокировки).
- **Общие настройки** (**Файл / Служба → Общие настройки…**) меняют `poll_secs` и `retention_secs` без перезапуска, управляют сворачиванием в трей, уведомлениями о новых блокировках, автозапуском (`--tray`) и быстрым открытием `guard.toml` и каталога данных.
- **Служба и центральный сервер**: диалог **«Служба»** управляет Windows SCM (установка/переустановка/удаление/запуск/остановка с UAC), показывает телеметрию и аудит Firewall; диалог **Служба → Центральный сервер…** настраивает синхронизацию с `rustguard-server`.
- **Контроль экземпляра, UAC и трей**: повторный запуск выводит существующее окно на передний план; поддерживается перезапуск от имени администратора в один клик и работа в трее (`RustGuard.exe --tray`). Закрытие клиента не останавливает службу.

Клиент читает состояние атомарным IPC-запросом `Snapshot` каждые 4 секунды в фоновом потоке. Исходный код интерфейса находится в [src/desktop](src/desktop), формат команд — в [src/request.rs](src/request.rs), транспорт — в [src/ipc.rs](src/ipc.rs).

## Архитектура и ядро `guard-core`

Ядро защиты (`guard-core`) реализовано на Rust 2024 без `unsafe` и системных зависимостей — оно полностью отделено от Windows-адаптеров (Event Log, Windows Firewall COM, SCM, WinHTTP, Win32 GUI) и центрального сервера (`rustguard-server`). Для сборки нужен Rust 1.88 или новее.

Проверки из корня проекта:

```sh
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
```

Пример работы ядра в памяти:

```rust
use guard_core::{Decision, Engine, Policy, Protocol, Rule};

let mut policy = Policy::default();
policy.enable(Protocol::Rdp, Rule::new(2, 60, 300).unwrap());
let mut engine = Engine::new(policy, vec!["192.0.2.0/24".parse().unwrap()]);
let ip = "203.0.113.7".parse().unwrap();
assert_eq!(engine.failure(0, Protocol::Rdp, ip), Ok(Decision::Counted(1)));
assert_eq!(engine.failure(30, Protocol::Rdp, ip), Ok(Decision::BlockUntil(330)));
engine.advance(330).unwrap();
assert!(engine.blocked().is_empty());
```

Все модули изначально выключены. Счётчик ведётся отдельно для каждой пары IP и протокола. Попытка перестаёт учитываться ровно через заданное окно в секундах. При достижении порога ядро запрашивает блокировку адреса для всех протоколов и сбрасывает его счётчики; повторные события во время блокировки не продлевают её.

Служба передаёт в `failure` только подтверждённые отказы входа без дублей и регулярно вызывает `advance` для истечения сроков. В режиме `enforce` служба периодически синхронизирует набор `blocked()` с Windows Firewall через `Reconciler::sync`, управляя исключительно собственными правилами.

## GuardObserver для Windows

По умолчанию включено наблюдение (`observe`). В таблице `failures` значение `would_block` означает срабатывание правила ядра. Фактическое состояние правил Windows проверяется через `firewall-audit`.

### Локальная проверка и сборка

```powershell
cargo build --locked --release
.\target\release\guard-core.exe init .\guard.toml
.\target\release\guard-core.exe check .\guard.example.toml
.\target\release\guard-core.exe replay .\guard.example.toml .\tests\fixtures\1.xml .\tests\fixtures\2.xml .\tests\fixtures\3.xml
.\target\release\guard-core.exe probe --all
.\target\release\guard-core.exe discover
```

Команда `init` создаёт стартовый TOML (`--force` для перезаписи), `check` проверяет конфигурацию, `replay` проигрывает XML-события в памяти, `probe --all` проверяет доступ ко всем 6 поддерживаемым каналам Windows Event Log (`--json`), `discover` выводит обнаруженные сервисы Windows (`--json`, `--apply`).

### Установка и управление службой Windows

Помимо онлайн-установки (`scripts/install-online.ps1`), доступна локальная установка из собранных бинарников:

```powershell
.\scripts\install.ps1
.\scripts\uninstall.ps1              # с -PurgeData также удаляет каталог данных
```

Для управления службой Windows `GuardObserver` через SCM встроены подкоманды `svc` (псевдоним `daemon`, требуются права администратора):

```powershell
.\guard-core.exe svc install C:\ProgramData\RustGuard\guard.toml        # автозапуск и старт (--manual / --no-start / --server-url / --server-token)
.\guard-core.exe svc reinstall C:\ProgramData\RustGuard\guard.toml      # обновление конфигурации/пути службы
.\guard-core.exe svc start
.\guard-core.exe svc status --json
.\guard-core.exe svc restart
.\guard-core.exe svc stop
.\guard-core.exe svc uninstall
```

Команды `svc install` и `svc reinstall` регистрируют службу `GuardObserver`, настраивают автоматическое восстановление SCM при сбоях (`5 с / 10 с / 30 с`, сброс через 24 ч) и применяют строгие права NTFS (`SYSTEM` и `Administrators`, без наследования) к каталогу данных. Ключевые события пишутся в `guard.log` с ротацией в `guard.log.1` при 2 МиБ; фатальные ошибки также сохраняются в `guard.last-error.txt`.

### Что сохраняется и как читаются журналы

- Первое подключение устанавливает отдельный курсор на последнюю запись каждого канала или конец файла — старые события не импортируются.
- Для **RDP** одновременно опрашиваются два канала с независимыми курсорами: `Security` (`4625`, `LogonType 10`, `IpAddress`) и `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` (`140`, `IPString`, отказы NLA) со встроенной кросс-канальной дедупликацией.
- Для файловых журналов `OpenSSH`, `FTP` и `Dovecot` подтверждённый успешный вход автоматически сбрасывает счётчик неудачных попыток для этого IP. Поддерживается извлечение временных меток (W3C, ISO-8601/RFC3339, Apache/Nginx CLF, syslog/Postfix, Dovecot, Asterisk).
- В SQLite сохраняются курсор/смещение, время события, IP, протокол, решение и расчётный срок блокировки. Имена пользователей, пароли и исходный XML не сохраняются.

## Windows Firewall и списки

Параметр `firewall` в корне TOML задаёт начальный режим (переопределяется на лету через GUI, CLI или профиль центрального сервера):

| Режим | Действие |
|---|---|
| `observe` | Сохраняет решения и списки в SQLite, правила Windows Firewall не меняет. |
| `enforce` | Создаёт входящие правила блокировки через классический COM API (`ole32.dll` / `HNetCfg.FwPolicy2`, совместимо с Windows 7–11 и Server 2008 R2–2025) и снимает собственные правила при истечении срока или исключении IP. |
| `cleanup` | Удаляет только проверенные правила `GuardObserver`. Списки в SQLite сохраняются. |

Правила Windows сохраняются при остановке процесса; для их снятия переведите службу в `cleanup`, проверьте `firewall-audit` и остановите её. Перед включением `enforce` проверьте доверенные сети администраторов и резервный доступ. Доверенные сети (`trusted` из TOML, локальный `allow` и централизованный `allow`) всегда имеют приоритет над блокировками.

## CLI и локальный IPC

Команды управления работают через локальный именованный канал Windows `\\.\pipe\GuardObserver.v1` (доступ только `SYSTEM` и `Administrators`, сетевой доступ запрещён). Для машиночитаемого вывода добавьте `--json`.

```powershell
.\guard-core.exe status --json
.\guard-core.exe snapshot --limit 50 --json
.\guard-core.exe discover --apply
.\guard-core.exe central status
.\guard-core.exe central config --enable --url https://guard.example.com --token <token>
.\guard-core.exe central sync
.\guard-core.exe mode observe
.\guard-core.exe mode enforce
.\guard-core.exe mode cleanup
.\guard-core.exe reset-protocol rdp
.\guard-core.exe test-pattern openssh --sample "Failed password for root from 203.0.113.9 port 22 ssh2"
.\guard-core.exe history --limit 20 --offset 0 --protocol rdp --decision would_block
.\guard-core.exe set-general --poll-secs 5 --retention-secs 86400
.\guard-core.exe import-list allow .\trusted.txt
.\guard-core.exe import-list deny .\blocklist.csv --seconds 3600
.\guard-core.exe lists
.\guard-core.exe allow add 192.0.2.0/24
.\guard-core.exe allow list
.\guard-core.exe allow remove 192.0.2.0/24
.\guard-core.exe deny add 203.0.113.17 --seconds 3600
.\guard-core.exe deny list
.\guard-core.exe deny remove 203.0.113.17
.\guard-core.exe block 2001:db8::17 --seconds 600
.\guard-core.exe blocked
.\guard-core.exe unblock 2001:db8::17
.\guard-core.exe unblock-all
.\guard-core.exe clear-history
.\guard-core.exe sync
.\guard-core.exe firewall-audit
```

Локальные команды (не требуют запущенной службы): `init`, `check`, `replay`, `probe [--all]`, `discover` (без `--apply`), `svc <install|reinstall|uninstall|start|stop|restart|status>`, `firewall-audit`.
