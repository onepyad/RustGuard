# Источники событий Windows и журналы серверов

| Модуль | Канал Windows, источник и события | Файловый формат |
|---|---|---|
| RDP | `Security` (`Microsoft-Windows-Security-Auditing`, EventID `4625`, `LogonType 10`, `IpAddress`) + `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` (`Microsoft-Windows-RemoteDesktopServices-RdpCoreTS`, EventID `140`, `IPString`, NLA) | Пользовательский шаблон для текстового журнала. Команда `replay` отдельно принимает XML |
| OpenSSH | OpenSSH/Operational, OpenSSH, 4 | Англоязычные сообщения sshd с Invalid user или Failed password, publickey, keyboard-interactive, адресом и портом |
| MS-SQL | Application, MSSQLSERVER или MSSQL$имя, 18456, поле ClientIP либо последняя вставка с CLIENT или КЛИЕНТ | Текст ERRORLOG с Login failed for user или «Ошибка входа пользователя» и конечным маркером адреса клиента |
| MySQL | Application, источник с префиксом MySQL, 0, 100, 1045 или 10926 | Текст ошибки Access denied for user с числовым адресом и признаком using password |
| MS VPN | System, RemoteAccess, 20271, ClientIP, IpAddress, RemoteAddress либо вторая вставка | Пользовательский шаблон для текстового журнала |
| VoIP/SIP | — | Asterisk security, SIP или PJSIP, InvalidPassword, InvalidAccountID и ChallengeResponseFailed, RemoteAddress в форме IPV4/UDP/192.0.2.1/5060 либо IPV6/TCP/2001:db8::1/5060 |

Для RDP оба канала (`Security` 4625 и `RdpCoreTS/Operational` 140) опрашиваются независимо с отдельными курсорами. В поле `IPString` события 140 поддерживаются форматы `IPv4`, `IPv4:port`, `IPv6` и `[IPv6]:port`. Если один из каналов недоступен (например, нет прав на `Security` или отключён журнал `RdpCoreTS/Operational`), модуль продолжает работу по второму каналу и отображает примечание в статусе. Для проверки доступности всех каналов используйте `guard-core.exe probe --all`.

Для каждого сервера проверьте реальные записи в режиме наблюдения. Идентификаторы событий MySQL и порядок вставок RRAS зависят от версии и настроек провайдера. DNS-имена не разрешаются. Программа пропускает строки без подходящего IP. В SSH несколько строк одной сессии могут попасть в счётчик отдельно. Поддерживаются UTF-8 и UTF-16LE с BOM. Источники должны быть доступны на чтение службе и защищены от записи посторонними пользователями.

Описание события SQL Server см. в [Microsoft Learn](https://learn.microsoft.com/en-us/sql/relational-databases/errors-events/mssqlserver-18456-database-engine-error). Примеры журналов RRAS см. в [разборе событий VPN](https://www.synacktiv.com/en/publications/forensic-aspects-of-microsoft-remote-access-vpn).
