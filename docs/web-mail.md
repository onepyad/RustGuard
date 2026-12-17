# Журналы веб-серверов, FTP и почты

Обрабатывается одна строка журнала за раз (UTF-8 или UTF-16LE с BOM). Поддерживаются все версии Windows от **Windows 7 / Server 2008 R2 до Windows 11 / Server 2025**. Файлы должны содержать адрес клиента в поле, формируемом доверенным сервером. Если указан пользовательский шаблон, он заменяет встроенный разбор. Именованная группа `ip` должна захватывать адрес IPv4 или IPv6 без порта. Для Web Forms нужен собственный шаблон, поскольку разные приложения регистрируют отказ по-разному.

При первом запуске службы `GuardObserver` (или вручную через `guard-core.exe discover [--apply]` и меню GUI **Мониторинг → Автопоиск сервисов Windows…**) пути к типовым журналам IIS, FileZilla Server, hMailServer, MailEnable, IIS SMTP и Microsoft Exchange определяются автоматически. После онлайн-установки (`scripts/install-online.ps1`) найденные локальные сервисы начинают отслеживаться сразу, а параметры модулей также могут синхронизироваться централизованно с Linux-сервера `rustguard-server`.

## Поддерживаемые встроенные парсеры

| Модуль | Встроенное условие | Типовой путь (автопоиск Windows) |
|---|---|---|
| **FTP** | IIS W3C (`cs-method = PASS`, `sc-status = 530`); FileZilla Server (современный и legacy-формат, ответ `530` с отказом входа); `vsftpd` (`FAIL LOGIN`) | `C:\inetpub\logs\LogFiles\FTPSVC1\u_ex{yyMMdd}.log` или `C:\Program Files\FileZilla Server\Logs\filezilla-server.log` |
| **HTTP** | Apache/Nginx Common или Combined со статусом `401`; IIS W3C со статусом `401` (при наличии `sc-substatus` учитывается только `401.1`) | `C:\inetpub\logs\LogFiles\W3SVC1\u_ex{yyMMdd}.log` |
| **RD Web Access** | То же условие, что для HTTP, дополнительно путь должен начинаться с `/RDWeb/` без учёта регистра | `C:\inetpub\logs\LogFiles\W3SVC1\u_ex{yyMMdd}.log` |
| **IMAP** | **hMailServer** (`"IMAPD"` с `SENT: ... NO Invalid user name or password / LOGIN failed / Authentication failed`); Dovecot (`imap-login` с `auth failed` и `rip=`) | `C:\Program Files (x86)\hMailServer\Logs\hmailserver_{yyyyMMdd}.log`, `Mail Enable\Logging\IMAP\IMAP-Activity-{yyMMdd}.log` |
| **POP3** | **hMailServer** (`"POP3D"` с `SENT: -ERR Invalid user name or password / Authentication failed / Logon failure`); Dovecot (`pop3-login` с `auth failed` и `rip=`) | `C:\Program Files (x86)\hMailServer\Logs\hmailserver_{yyyyMMdd}.log`, `Mail Enable\Logging\POP\POP-Activity-{yyMMdd}.log` |
| **SMTP** | **hMailServer** (`"SMTPD"` с `SENT: 535 Authentication failed / unsuccessful / Invalid user`); **Microsoft Exchange** Receive Connector CSV (`>,535 5.7.3 Authentication unsuccessful` — извлекается адрес клиента, а не сервера); **MailEnable** и **IIS SMTP** (текстовые строки активности с `535 5.7.3 Authentication unsuccessful` / `535 Invalid Username or Password` и IIS W3C `sc-status = 535`); Postfix `smtpd`/`submission` (SASL failed) | `hmailserver_{yyyyMMdd}.log`, `Mail Enable\Logging\SMTP\SMTP-Activity-{yyMMdd}.log`, `C:\inetpub\logs\LogFiles\SMTPSVC1\u_ex{yyMMdd}.log`, `...\Exchange Server\V15\TransportRoles\Logs\FrontEnd\ProtocolLog\SmtpReceive\RECV{yyyyMMdd}-1.LOG` |
| **Web Forms** | Пользовательский шаблон с `(?P<ip>...)` для подтверждённого отказа из журнала приложения | Настраивается вручную |

> Примечание по MailEnable: встроенный парсер покрывает SMTP-отказы `535 Invalid Username or Password` / `535 5.7.3 Authentication unsuccessful`; для нестандартного формата строк IMAP/POP3 MailEnable можно задать собственный `pattern` и проверить его командой `guard-core.exe test-pattern` или кнопкой «Проверить» в настройках модуля.

## Заголовки IIS W3C и пользовательские шаблоны

Для IIS W3C требуется строка `#Fields:` из этого же потока (порядок полей определяется по последнему заголовку). Нужны `c-ip` и `sc-status`, дополнительно `cs-method` для FTP или `cs-uri-stem` для RD Web Access. Заголовок с новым набором полей заменяет предыдущий.

Пример шаблона для приложения, которое пишет `FAIL 192.0.2.4` только после отказа в авторизации:

```text
^FAIL (?P<ip>\S+)$
```

Ответ `401` может быть штатным запросом аутентификации (в IIS начальный challenge обычно имеет подстатус `401.2` и игнорируется). Вход через веб-форму иногда возвращает `200` или `302` даже при ошибке. Проверяйте наблюдения на реальных журналах вашей службы в режиме `observe` (и через `guard-core.exe test-pattern`). Не используйте для блокировки адрес прокси-сервера или недоверенный HTTP-заголовок; при работе за обратным прокси настройте запись реального IP клиента на доверенном сервере. Не включайте один и тот же журнал одновременно для HTTP и RD Web Access без необходимости.
