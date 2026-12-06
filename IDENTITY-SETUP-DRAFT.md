# Экспериментальная настройка Keycloak

Это пример для **нового выделенного** сервиса, а не инструкция изменения существующего Keycloak. Скрипт отказывается работать, если область `mail` или файл секрета уже существует; при ошибке проверьте частично созданные ресурсы до повторной попытки. Сначала проверьте резервные копии, DNS, правила firewall, действующий HTTPS и доступность портов `15432`, `18080` и `8765` на loopback. Не публикуйте эти внутренние порты. Пример использует Docker с сетевым режимом host на Linux и должен быть адаптирован к вашей инфраструктуре.

## 1. Образ и закрытые секреты

Из каталога исходного кода соберите образ и создайте отдельный защищённый каталог. Скрипт создаёт новые случайные пароли и не выводит их в терминал. Не размещайте созданные файлы в Git или в чате.

```bash
docker build -t yandex-mail-mcp:local .
sudo install -d -m 0700 /etc/yandex-mail-mcp-bootstrap
sudo docker run --rm --network none --user 0:0 --read-only \
  -v /etc/yandex-mail-mcp-bootstrap:/private-parent \
  --entrypoint python yandex-mail-mcp:local /app/setup_identity_secrets.py \
  --destination /private-parent/private
sudo install -d -m 0750 -o root -g 10001 /etc/yandex-mail-mcp
```

Сохраните защищённую резервную копию `/etc/yandex-mail-mcp-bootstrap/private`. Административные учётные данные дают полный доступ к сервису авторизации: ограничьте доступ к файлам и удалите bootstrap-пользователя после создания и проверки другого защищённого администратора согласно документации вашей версии Keycloak. Не удаляйте файлы до завершения настройки владельца.

## 2. Сервис авторизации

Замените `mcp.example.test` собственным полным DNS-именем. Административный интерфейс Keycloak и база данных должны остаться доступными только локально.

Для **нового выделенного сервера** с доступными портами 80 и 443 можно использовать пример прокси ниже. DNS-имя должно указывать на этот сервер, а входящие соединения на эти порты должны быть разрешены для получения сертификата. Пример использует отдельные Docker volumes для сертификатов. Если веб-сервер уже работает, не запускайте второй прокси на тех же портах: вместо этого согласуйте маршруты `deploy/Caddyfile.example` с существующей конфигурацией. Глобальные настройки из примера нельзя без проверки применять поверх работающих сайтов.

```bash
export MCP_DOMAIN=mcp.example.test
sudo --preserve-env=MCP_DOMAIN docker compose -f deploy/edge.compose.example.yaml up -d
```

Пока MCP и Keycloak не запущены, прокси может возвращать ошибку. После запуска сервисов проверьте действительность сертификата и маршруты извне. Публикация порта Keycloak или PostgreSQL в интернет не требуется.

```bash
export IDENTITY_DB_ENV=/etc/yandex-mail-mcp-bootstrap/private/database.env
export IDENTITY_ENV=/etc/yandex-mail-mcp-bootstrap/private/identity.env
sudo --preserve-env=MCP_DOMAIN,IDENTITY_DB_ENV,IDENTITY_ENV \
  docker compose -f deploy/identity.compose.example.yaml up -d
```

Дождитесь готовности Keycloak. Пример использует фиксированные версии образов; перед использованием самостоятельно проверьте обновления, совместимость и подлинность образов. Выполните создание новой области и OAuth-клиентов локально. Для режима чтения уберите `--write-scopes`; с ним права записи создаются как необязательные и выдаются только по запросу и после согласия владельца.

```bash
sudo docker run --rm --network host --user 0:0 --read-only \
  -v /etc/yandex-mail-mcp-bootstrap/private/identity.env:/run/identity.env:ro \
  -v /etc/yandex-mail-mcp:/output \
  --entrypoint python yandex-mail-mcp:local /app/setup_identity.py \
  --public-url "https://$MCP_DOMAIN" --identity-env /run/identity.env \
  --secret-file /output/introspection-secret --write-scopes
```

Скрипт создаёт отдельную область `mail`, закрывает самостоятельную регистрацию, включает защиту от перебора, регистрирует отдельный клиент проверки токенов и публичный клиент ChatGPT с authorization code, PKCE и согласием. Адрес обратного вызова зафиксирован для ChatGPT; проверьте его по интерфейсу клиента и отдельно настройте другие клиенты. Динамическая регистрация клиентов этим примером не включается.

## 3. Владелец и подключение почты

В личном терминале создайте владельца MCP. Пароль, адрес и коды вводятся непосредственно в терминале; не передавайте их в чат. Скрипт создаст новый `/etc/yandex-mail-mcp/server.env`, если файла ещё нет.

```bash
sudo docker run --rm -it --network host --user 0:0 --read-only \
  -v /etc/yandex-mail-mcp-bootstrap/private/identity.env:/run/identity.env:ro \
  -v /etc/yandex-mail-mcp:/output \
  --entrypoint python yandex-mail-mcp:local /app/setup_owner.py \
  --identity-env /run/identity.env --output-env /output/server.env \
  --public-url "https://$MCP_DOMAIN"
```

Для новой установки создайте каталог почтовых данных, предварительно убедившись, что UID и GID `10001` не используются посторонними процессами и каталога ещё нет:

```bash
sudo install -d -m 0700 -o 10001 -g 10001 /var/lib/yandex-mail-mcp
```

Продолжите по [инструкции режима чтения](INSTALL-DRAFT.md), начиная с подключения Яндекс Почты. Не повторяйте создание `server.env` и секрета: они уже созданы на предыдущих шагах. Экспериментальные действия изменения описаны отдельно в [инструкции режима записи](INSTALL-WRITE-DRAFT.md).

Перед использованием проверьте сертификат, OAuth metadata, audience и subject, отказ без токена и с неподходящим токеном, вход разрешённого пользователя и запрос только нужных прав. Проверьте копирование и восстановление базы Keycloak, ключа подписи и базы защиты от повторов. Пример не прошёл независимый аудит и не гарантирует безопасность произвольной конфигурации.
