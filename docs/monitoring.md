# RustGuard — состояние проекта и мониторинг

Агент и графический клиент RustGuard ориентированы на **Windows 7–11 и Windows Server 2008 R2–2025** (статическая сборка без внешних DLL, классический COM `ole32.dll` для Windows Firewall, динамический DPI Win7–Win11, нативный WinHTTP). Централизованное управление парком серверов выполняется через **Linux-сервер `rustguard-server`** со встроенным Web UI.

## Быстрое развёртывание и локальная сборка

На целевом сервере Windows рекомендуется установка одной командой (`irm`) из повышенного PowerShell:

```powershell
# Windows 10 / 11 и Windows Server 2016–2025:
irm https://raw.githubusercontent.com/onepyad/RustGuard/main/scripts/install-online.ps1 | iex

# Windows 7 / Windows Server 2008 R2 / 2012:
[Net.ServicePointManager]::SecurityProtocol='Tls12'; irm https://raw.githubusercontent.com/onepyad/RustGuard/main/scripts/install-online.ps1 | iex
```

Для разработки и сборки из исходников на Windows установите Rust (1.88+) и компилятор C, затем выполните в корне проекта:

```powershell
cargo test --locked
cargo build --release --locked
.\target\release\guard-core.exe init .\guard.toml
.\target\release\guard-core.exe check .\guard.toml
.\target\release\guard-core.exe probe --all
.\target\release\guard-core.exe discover
.\target\release\guard-core.exe svc status
```

Подробное описание запуска клиента, службы и центрального сервера см. в [README](../README.md).

## Автопоиск сервисов Windows

При первом запуске службы `GuardObserver` на новой базе данных выполняется однократное сканирование системы в режиме только для чтения (SCM, реестр и типовые каталоги журналов):

- **Event Log**: RDP (`TermService`), OpenSSH (`sshd`), MS-SQL (`MSSQLSERVER` и именованные экземпляры `MSSQL$*`), MySQL / MariaDB, MS VPN / RRAS (`RemoteAccess`).
- **Веб, FTP и почта Windows**: IIS HTTP (`W3SVC`), IIS RD Web Access (`RDWeb`), IIS FTP (`FTPSVC`), FileZilla Server, hMailServer (SMTP/IMAP/POP3), MailEnable (SMTP/IMAP/POP3), IIS SMTP (`SMTPSVC`), Microsoft Exchange (`MSExchangeTransport`), Asterisk / SIP.

Обнаруженные модули автоматически активируются с типовыми путями журналов. Повторно запустить автопоиск можно в любой момент:

- через CLI: `guard-core.exe discover` (поддерживается `--json`) и `guard-core.exe discover --apply`;
- через GUI: меню **Мониторинг → Автопоиск сервисов Windows…**.

## Источники и настройка

Для всех 13 модулей реализованы настройки через **Monitoring → строка протокола**. Укажите порог, окно подсчёта и срок блокировки в секундах. Срок хранения базы должен покрывать сумму максимального окна и максимального срока блокировки. Кнопка **«Сохранить»** передаёт настройки по локальному IPC; служба хранит их в SQLite и проверяет версию настроек при записи. Кнопка **«Проверить»** (и CLI `guard-core.exe test-pattern`) проверяет доступность локального файла журнала и извлечение IP встроенным парсером или пользовательским шаблоном. Кнопка **«Сбросить»** (и CLI `guard-core.exe reset-protocol <protocol>`) возвращает настройки протокола к значениям из TOML.

- [RDP, OpenSSH, MySQL, MS-SQL, MS VPN и VoIP/SIP](events.md). Для первых пяти доступен Windows Event Log при пустом пути. Для RDP одновременно опрашиваются `Security` 4625 (`LogonType 10`) и `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` 140 (NLA) с независимыми курсорами и кросс-канальной дедупликацией; дополнительно можно включить **мониторинг сетевого трафика** (`Npcap/WinPcap` или `Raw Sockets`, с автоопределением порта RDP или списком портов через запятую — актуально для Windows Server 2008 / RDP over TLS). SIP поддерживает как журнал Asterisk, так и перехват трафика (`5060, 5070`).
- [FTP, HTTP, IMAP, POP3, SMTP, Web Forms и RD Web Access](web-mail.md). Можно указать один или **несколько файлов и папок журналов** (`paths`, с автоматическим выбором актуального `.log`-файла в каталоге), выбрать тип сервера, задать **протокольные исключения** (`exclusions`, IP/CIDR) или переключить протокол на **мониторинг сетевого трафика** (`Traffic`: Npcap/WinPcap или Raw Sockets). Поддерживаются ежедневные шаблоны `{yyMMdd}` и `{yyyyMMdd}` по UTC, а также встроенные парсеры для Windows-почтовых серверов (**hMailServer**, **MailEnable**, **Microsoft Exchange**, **IIS SMTP**) наряду с Dovecot и Postfix. Для `OpenSSH`, `FTP` и `Dovecot` подтверждённый успешный вход сбрасывает счётчик неудачных попыток этого IP.
- Пользовательский шаблон заменяет встроенный разбор строк. Для Web Forms, файлового RDP и файлового VPN он обязателен. Пример для строки `FAIL 192.0.2.4` — `^FAIL (?P<ip>\S+)$`.
- Состояние `Error` (красный светодиод) означает ошибку чтения источника; подробности и диагностические примечания (например, работа RDP только по одному из двух каналов) отображаются в настройках модуля. Остальные модули продолжают работу. `Unknown` означает отсутствие актуальных данных службы. Рядом со статусом отображаются компактные бейджи числа событий/блокировок.

Каждый протокол имеет отдельную позицию чтения. При первом подключении, смене пути или повторном включении накопленная история пропускается. При перезапуске чтение продолжается с сохранённой позиции. Замена файла или уменьшение размера запускает чтение с начала. Строки UTF-8 или UTF-16LE с BOM должны завершаться LF или CRLF. Максимальная длина строки составляет 512 КиБ. Для файловых журналов из строк извлекается временная метка (W3C, ISO-8601/RFC3339, CLF, syslog/Postfix, Dovecot, Asterisk) с ограничением в пределах суток относительно текущего времени; при отсутствии метки используется время обработки.

## Централизованная синхронизация

Агент поддерживает двустороннюю HTTPS-синхронизацию через нативный WinHTTP с центральным Linux-сервером `rustguard-server`:

- получение централизованных списков `Allow` / `Deny` (`pull_lists`) и профиля настроек / режима Firewall (`pull_settings`);
- отправка телеметрии и событий атак в единый журнал (`push_events`);
- обмен локальными автоблокировками между серверами парка (`share_bans`).

Настройка выполняется при установке (`$env:RUSTGUARD_SERVER_URL` / `$env:RUSTGUARD_SERVER_TOKEN` в `install-online.ps1`), через GUI **Служба → Центральный сервер…** или через CLI `guard-core.exe central status|config|sync`.

## Текущее состояние

Реализованы и проверены автоматическими тестами:

- Ядро `guard-core` с независимыми правилами для 13 модулей, метаданными активных автоблокировок (срок и протокол) и восстановлением состояния из SQLite.
- Совместимость агента и GUI с **Windows 7 / Server 2008 R2 — Windows 11 / Server 2025** без внешних DLL (классический COM `ole32.dll`, динамический DPI, WinHTTP).
- Автопоиск сервисов Windows при первом старте и по запросу (`discover [--apply]`, GUI **Мониторинг → Автопоиск сервисов Windows…**).
- Двухканальное обнаружение RDP (`Security 4625` + `RdpCoreTS/Operational 140` для NLA) с кросс-канальной дедупликацией, 5 каналов Windows Event Log, разбор 13 файловых журналов (включая hMailServer, MailEnable, Exchange, IIS SMTP) с извлечением временных меток и сбросом счётчиков при подтверждённом успешном входе (`OpenSSH`, `FTP`, `Dovecot`).
- Управление службой Windows SCM (`guard-core svc ...`) с автоматическим восстановлением (`5s / 10s / 30s`), защитой NTFS ACL (`SYSTEM` + `Administrators`), ротируемым журналом аудита `guard.log` (2 МиБ), онлайн-установщиком `scripts/install-online.ps1` и полным CLI.
- Центральный сервер управления `rustguard-server` для Linux со встроенным Web UI, SQLite, установщиком `server/deploy/install-linux.sh` (`systemd`), Docker и Nginx.
- Нативный клиент Windows (`RustGuard.exe`) с контролем единственного экземпляра, UAC, защитой от самоблокировки RDP при включении `enforce`, панелью Monitoring, автопоиском сервисов, настройками центрального сервера, сортировкой, локальным временем/UTC, массовым импортом TXT/CSV и треем.

Рекомендуемый порядок проверки на целевом сервере Windows:

1. Установите агент командой `irm` (`install-online.ps1`) и проверьте `guard-core.exe probe --all`, `guard-core.exe discover` и `guard-core.exe svc status` из повышенного PowerShell.
2. Проверьте обнаружение отказов на реальных журналах приложений в режиме `observe` (включая `test-pattern` для файловых журналов и `snapshot` / `blocked` для сверки срабатываний).
3. Убедитесь, что доверенные адреса администраторов внесены в `trusted` (TOML), локальный или централизованный белый список и есть резервный доступ к серверу, после чего переключите режим в `enforce` (`guard-core.exe mode enforce`, через меню клиента или профиль `rustguard-server`) и сверьте правила командой `guard-core.exe firewall-audit`.
