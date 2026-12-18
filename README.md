# RustGuard

RustGuard — система защиты серверов от перебора паролей на Rust: **нативный агент и графический клиент для Windows** (Windows 7–11 и Windows Server 2008 R2–2025) и **центральный сервер управления для Linux** со встроенным веб-интерфейсом. Для новых установок включены RDP и режим «Применение» (`enforce`). Перед подключением к общему серверу добавьте доверенные административные IP в белый список.

Ключевые свойства Windows-агента:

- **Совместимость от Windows 7 / Server 2008 R2 до Windows 11 / Server 2025** без внешних DLL-зависимостей (статическая сборка, классический COM `ole32.dll` для Windows Firewall, динамический DPI Win7–Win11, нативный WinHTTP для HTTPS-синхронизации).
- **13 модулей мониторинга** в стиле RdpGuard, включая двухканальный RDP (`Security 4625` + `RdpCoreTS/Operational 140` для NLA) и встроенную поддержку Windows-почтовых серверов (hMailServer, MailEnable, Exchange, IIS SMTP).
- **Автопоиск сервисов Windows** при первом запуске и по запросу из CLI/GUI.
- **Централизованное управление парком** через `rustguard-server` на Linux (профили, списки Allow/Deny, сводный журнал атак, обмен блокировками `share_bans`).

## Обновление установленного клиента

Откройте **Служба → Проверить обновления (GitHub)…**. Клиент проверяет последний опубликованный стабильный релиз и устанавливает только более новую версию. Для установки нужны архив Windows и файл `SHA256SUMS.txt`. Обновление кода в ветке main само по себе не запускает установку.

При включённой автопроверке панель опрашивает GitHub через 15 секунд после запуска, затем раз в 6 часов. При ошибке проверки повтор происходит через 15 минут. Для автоматической установки без запроса панель должна работать с правами администратора, а обе опции обновления в общих настройках должны быть включены. В трее проверка продолжается. После выхода пользователя из Windows служба защищает сервер, а проверка обновлений возобновится при запуске панели. Центральный сервер Linux обновляется отдельно.

## Быстрая установка на Windows (`irm`)

Откройте PowerShell **от имени администратора** и выполните одну команду. Скрипт скачает из последнего релиза `RustGuard-win-x64.zip` (для Windows 6.x при наличии выбирается `RustGuard-win7-x64.zip`), проверит SHA-256, установит или обновит файлы в `C:\Program Files\RustGuard` (сохраняя `guard.toml` и SQLite), настроит строгие права NTFS и запустит службу `GuardObserver`.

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
| `guard.example.toml` | Начальная конфигурация с автоматической блокировкой |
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

### Сроки блокировки и хранения

В веб-панели и клиенте Windows для периода подсчёта попыток, срока блокировки и хранения событий выберите число и единицу времени. Доступны секунды, минуты, часы, дни, месяцы (30 дней) и годы (365 дней). Для ручной блокировки также доступен бессрочный вариант. Интервал опроса службы остаётся в пределах 1–60 секунд.

Если для RDP указать период **1 час**, блокировку **1 год** и хранение **7 дней**, панель покажет изменение до сохранения. Служба и сервер автоматически увеличат хранение до **1 года**. Учитывается самый длинный период подсчёта или блокировки среди включённых протоколов. Более длительное хранение сохраняется. Чем дольше хранение, тем больше места может занимать журнал на диске. Формат API и файлов конфигурации остаётся прежним, значения передаются в секундах.

Веб-панель встроена в `rustguard-server`. Для обновления формы настроек установите новую версию центрального сервера и обновите страницу в браузере.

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
### Обмен блокировками между клиентами

1. Обновите центральный сервер, затем агентов. Для каждой машины создайте отдельную запись и используйте её собственный токен. У новых профилей Windows включены **Применение** и **Распространять локальные баны на весь парк**. В существующем профиле проверьте оба параметра и сохраните его. Профиль применяется на клиентах с включённым получением настроек.
2. В панели Windows откройте **Облачные IP → Настройки сервера…**. Укажите адрес сервера и токен. Получение списков и отправка блокировок включены по умолчанию. Проверьте режим «Применение» и белый список на каждом агенте.
3. Для проверки добавьте временный запрет тестового IP 198.51.100.77 на одной машине. Нажмите **Синхронизировать** сначала там, затем на остальных. У отправителя адрес виден в **Мои IP**, у получателей в **Облачные IP** со статусом **Применено**. После проверки снимите запрет на первой машине. В обычной работе опрос автоматический, по умолчанию раз в 30 секунд. Панель Linux показывает данные за последний опрос клиента.

Обмен охватывает все группы этого сервера. Списки, созданные вручную в веб-панели, могут быть ограничены группой. Доверенные адреса имеют приоритет. Агент передаёт только собственные подтверждённые запреты. При снятии блокировки на одной машине другие основания для неё сохраняются. Истечение срока проверяется и локально, в том числе при недоступности сервера. После восстановления связи синхронизация продолжится автоматически. У старых серверов нет поддержки передачи ручных блокировок и их отзыва.

- **В графическом клиенте**: меню **Настройки → Центральный сервер…** (URL, токен, имя агента, интервал синхронизации `5–3600 с`, флаги `pull_settings` / `pull_lists` / `push_events` / `share_bans`, статус и кнопка «Синхронизировать сейчас»).
- **Через CLI**:

```powershell
.\guard-core.exe central status
.\guard-core.exe central config --enable --url https://guard.example.com --token <token> --sync-secs 30 --share-bans true
.\guard-core.exe central sync
```

## Графический интерфейс Windows

Для старых систем используйте отдельную цель [x86_64-win7-windows-msvc](https://doc.rust-lang.org/rustc/platform-support/win7-windows-msvc.html). В PowerShell на компьютере сборки с MSVC и Windows SDK выполните

```powershell
rustup toolchain install nightly --profile minimal --component rust-src
.\scripts\build-bundle.ps1 -Win7 -OutputDir "$PWD\dist\win7"
```

Скрипт собирает стандартную библиотеку для этой цели и проверяет известные несовместимые импорты. Работу пакета нужно отдельно проверить на целевой ОС.

Для локальной сборки на Windows необходимы Rust (1.88+) и компилятор C (MSVC / Visual Studio C++ Build Tools или MinGW). Соберите программы командой `cargo build --locked --release`. Для локальной проверки откройте PowerShell от администратора в корне проекта и запускайте не более одного сборщика на одну базу данных:

```powershell
.\target\release\guard-core.exe init .\guard.toml
.\target\release\guard-core.exe check .\guard.toml
.\target\release\guard-core.exe probe --all
.\target\release\guard-core.exe discover
.\target\release\guard-core.exe console .\guard.toml
```

Команда `console` остаётся в первом окне и корректно завершается по `Ctrl+C` или закрытию консоли. Во втором повышенном сеансе запустите `.\target\release\RustGuard.exe`. Если уже работает зарегистрированная служба `GuardObserver`, достаточно запустить клиент. Обе программы должны быть одной версии.

- **Протоколы**. Нажмите на протокол, чтобы открыть его настройки. Зелёный индикатор означает, что модуль работает, серый — нет данных или мониторинг отключён, красный — ошибка. При наведении видны счётчики событий и срабатываний. Автопоиск доступен через **Мониторинг → Автопоиск сервисов Windows…**. См. [поддерживаемые журналы](docs/monitoring.md).
- **Правила защиты** задают порог неудачных попыток с одного IP, период подсчёта, срок блокировки и исключения. На вкладке **Журналы и проверка** можно выбрать файлы и проверить извлечение адреса. У поддерживаемых модулей есть вкладка **Метод и трафик**. Сохранение применяется ко всем вкладкам открытого протокола.
- **Мои IP** показывают автоматические и ручные блокировки данного компьютера. **Облачные IP** показывают адреса от других агентов и из центрального чёрного списка с учётом белого списка. У облачного адреса указан номер клиента из раздела «Серверы Windows» или центральный сервер. Один IP может иметь несколько независимых оснований блокировки. В каждой вкладке есть срок и состояние правила Windows Firewall. Кнопка **Добавить IP…** открывает чёрный список. Фактические правила проверяются через **Служба → Аудит Windows Firewall** или `guard-core.exe firewall-audit`. В режиме `enforce` для каждого IP создаются парные правила Windows Firewall **Inbound + Outbound** по всем портам и разрываются активные TCP-сессии IPv4.
- В меню **Списки → Белый список** добавляйте отдельные IP и сети CIDR. В меню **Списки → Чёрный список** указывайте отдельные IP. Для временного запрета введите число и выберите единицу времени. Пустое поле означает бессрочный запрет.
- **Журнал** отображает IP-адрес, **имя пользователя** (извлекается из Event Log, текстовых логов и трафика Npcap/WinPcap, включая RDP `Cookie: mstshash`, без сохранения паролей), протокол и решение; таблицы поддерживают сортировку по столбцам (`▲`/`▼`), переключение **Вид → Локальное время** / UTC, размер выборки (`250`, `500`, `1000`), поиск (`Ctrl+F`), обновление (`F5`) и экспорт в CSV (UTF-8 с BOM).
- **Лог службы и режим отладки (Debug)**: вкладка **«Лог службы»** показывает живой поток `guard.log` (свежие строки сверху); пункт меню **Служба → Режим отладки (Debug)** (и CLI `guard-core.exe debug on|off`, `guard-core.exe logs`, `guard-core.exe traffic-probe`, `console --debug`) включает детальное логирование соединений и попыток входа из WinPcap/Npcap, Event Log и Firewall.
- **Массовые операции**: **Файл → Импорт списка (TXT/CSV)…**, **Файл → Снять мои блокировки…**, **Файл → Очистить журнал…**, а также контекстное меню по правому клику на строке.
- **Режим Firewall** переключается на лету (кнопка вверху окна или **Настройки → Режим защиты**: `Наблюдение`, `Применение`, `Очистка`) с сохранением в SQLite. Перед включением **«Применение»** в RDP-сеансе клиент проверяет IP текущего RDP-подключения и предлагает добавить его в белый список (защита от самоблокировки).
- **Общие настройки** (**Настройки → Общие настройки…**) меняют `poll_secs` и `retention_secs` без перезапуска, управляют уведомлениями о новых блокировках, автозапуском (`--tray`) и быстрым открытием `guard.toml` и каталога данных.
- При первом запуске панели без установленной службы и консольного наблюдателя Windows запрашивает повышение прав, если оно необходимо. Панель регистрирует **GuardObserver** с автоматическим запуском и сразу запускает его. В **Служба → Диагностика службы…** доступны запуск, остановка, перезапуск и аудит. Закрытие окна крестиком сворачивает панель в трей. Команда **Выход** завершает панель. При выходе из сеанса Windows служба продолжает работать.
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

В библиотеке все модули изначально выключены. В стандартной конфигурации службы включён RDP. Счётчик ведётся отдельно для каждой пары IP и протокола. Попытка перестаёт учитываться ровно через заданное окно в секундах. При достижении порога ядро запрашивает блокировку адреса для всех протоколов и сбрасывает его счётчики; повторные события во время блокировки не продлевают её.

Служба передаёт в `failure` только подтверждённые отказы входа без дублей и регулярно вызывает `advance` для истечения сроков. В режиме `enforce` служба периодически синхронизирует набор `blocked()` с Windows Firewall через `Reconciler::sync`, управляя исключительно собственными правилами.

## GuardObserver для Windows

В новой конфигурации включено «Применение» (`enforce`). При обновлении служба сохраняет явные настройки TOML, SQLite и действующих профилей. В таблице `failures` значение `would_block` означает срабатывание правила ядра. Фактическое состояние правил Windows проверяется через `firewall-audit`.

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

При переходе из «Применения» в «Наблюдение» через графический клиент можно сразу снять проверенные правила RustGuard. Если очистка завершилась с ошибкой, служба остаётся в режиме `cleanup` для повторной попытки. При сохранении правил сроки в базе продолжают истекать, а правила в брандмауэре остаются до следующего применения или очистки. Прямое переключение через CLI и политику сервера сохраняет правила.

Команды и Webhook выполняются только в `enforce`. Передача автоматических и ручных блокировок требует режима `enforce`, включённого `share_bans` и подтверждённых правил для IP. Сервер учитывает запрет обмена в назначенном профиле. Агент передаёт адреса страницами до 500 записей, продолжая мониторинг во время HTTP-запроса. Журнал отправляется отдельно по настройке `push_events`. При смене URL введите токен заново.

Кнопка включения брандмауэра сохраняет действующие политики. Перед её использованием убедитесь, что разрешён удалённый доступ, иначе RDP может отключиться.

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
