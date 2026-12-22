# Support Bot HTTP Server

TypeScript-сервер диагностики API-транзакций. Сервис анализа доступен только через HTTP REST API (`POST /api/analyze`). MCP server, transport и SDK удалены; маршрут `/mcp` больше не обслуживается. Публичные `GET /healthz` и `GET /readyz` сохранены.

## WP7.2 — конфигурация при запуске

Соберите приложение один раз. Для локального запуска заполните [пример .env](.env.example) и выполните npm start с готовой сборкой. В OpenShift передавайте настройки через [ConfigMap и Secret](deploy/openshift/README.md). Настройки процесса фиксируются при старте. Для изменения параметров перезапустите процесс с тем же образом.

- APP_ENV принимает local (по умолчанию), debug, dev, test или prod. NODE_ENV не даёт разрешения на отправку данных. В prod режим LLM_MODE=test запрещён.
- Для анализа обязательны SERVER_API_KEY, параметры APIC, адрес Splunk, его токен и два разных индекса. Только local с выключенным LLM и полностью отсутствующей группой Splunk допускает запуск для диагностики процесса. В этом случае /readyz возвращает 503.
- APIC_PAGE_SIZE управляет размером страницы Analytics и Management (10–100, по умолчанию 100). Сохраняются защитные пределы 20 страниц и 200 событий Analytics. UPSTREAM_TIMEOUT_MS действует для Splunk и APIC.
- По умолчанию LLM_MODE=disabled, адрес и ключ не требуются. Для [TEST](docs/vertex-poc.md) теперь обязательно задавать LLM_ALLOWED_URL независимо от LLM_URL. Укажите канонический полный HTTPS-адрес после раскрытия шаблона. Перенос на новый маршрут требует обновить разрешение и ограничить egress в среде развёртывания. Перенаправления запрещены. URL сервисов не должны содержать пользовательские данные, query или fragment.
- При запуске ищите DIAGNOSTIC со status CONFIGURATION_VALIDATED, APPLICATION_CONFIGURATION_SUMMARY или CONFIGURATION_INVALID. Сводка уровня info содержит адреса до уровня origin, окружение и лимиты. Ошибки параметров содержат их имена. Ошибка инициализации логгера выводится в stderr.

## WP7 — Splunk-first для POST /api/analyze

REST сначала ищет транзакцию в индексах API Connect и ACE. Нужны `SPLUNK_HOSTNAME`, `SPLUNK_TOKEN` и два разных индекса `SPLUNK_INDEX_APIC`, `SPLUNK_INDEX_ACE`. Неполная группа Splunk отклоняется при старте. Проверка готовности процесса доступность источников не проверяет. Внутренний Analytics-only вызов сохранён для совместимости отдельно созданного Analyzer без настроек Splunk.

```mermaid
flowchart LR
  Client[HTTP клиент] --> Server[Валидация и окно UTC]
  Server --> Splunk[Splunk error-details]
  Splunk --> Chain[Корреляция APIC и ACE]
  Chain -->|Нужно дополнение| Analytics[APIC Analytics]
  Analytics --> Engine[Детерминированный анализ]
  Chain --> Engine
  Engine -->|По плану| Management[Swagger / OpenAPI]
  Management --> Validation[Локальная проверка]
  Validation --> Report[Markdown]
  Engine --> Report
```

Все поиски используют одно абсолютное окно 14 суток. После первого запроса допускаются ещё четыре поиска по проверенным общим и локальным ACE ID. Связи выводятся от точного глобального ID через `common-transaction-id` и `commonData.transactionId`. Конфликт исключает связь. Наблюдения backend доступны через события ACE ToProvider и FromProvider. Совпадение текста в payload связь не устанавливает. Лимиты числа строк и байтов применяются также к объединённым данным. Поиск сохраняет успешные шаги без подробного _raw. Счётчик WP2 подтверждает доставку строк конкретного поиска. Полнота самой индексации остаётся неизвестной.

Analytics дополняет отсутствующие APIC события и неполные ошибки. Только два успешных пустых поиска дают 404. При отсутствии однозначной связи возвращается 422 CHAIN_INCOMPLETE. Для частичной цепочки с подтверждёнными событиями анализ содержит предупреждения. Источник спецификации выбирается по плану WP5. Ошибка обязательной спецификации даёт 502 SWAGGER_UNAVAILABLE, для необязательной сохраняются наблюдения с предупреждением. При неизвестной идентичности API поле apiId равно UNKNOWN.

WP7 использует исходные данные внутри WP6. REST формирует Markdown из типизированных наблюдений и локальных выводов. Реестр диагностических правил по умолчанию пуст. Доверенный код может передать diagnosticRules в конструктор Analyzer. По умолчанию транспорт LLM отключён, в warnings возвращается LLM_RELEASE_PENDING. Выдача разрешений на отправку требует независимой проверки WP6 и согласования политики. Для косвенных связей исходный глобальный ID отсутствует, и действующий шлюз WP6 не разрешает их отправку.

В режиме `APIC_TRANSACTION_FIELD=transaction_id` первое совпадение проверяется по локальному ID APIC. Другие источники привязываются через однозначно наблюдаемые связи. При совпадении поисковых выдач учитываются физические координаты события Splunk. Если они отсутствуют, используется каноническое представление полей с максимальной кратностью в одной выдаче. Без физических координат невозможно различить одинаковые наблюдения в непересекающихся выборках.

Неполный внутренний анализ не разрешает передачу идентификатора. Перед Management и выдачей API ID проверяются защищённые значения исходных документов. При недостающих деталях ошибки возможен локальный отчёт с UNKNOWN и IDENTITY_WITHHELD. Непроверяемые документы и совпадения с секретами блокируют раскрытие.

[OpenShift и контейнерные проверки WP7](deploy/openshift/README.md). Описания прежних этапов WP1–WP6 ниже сохранены как история. Для REST действует этот раздел WP7.

## Запуск

Node.js 24+ и npm. Репозиторий уже изолирован в cloud environment; отдельный worktree не требуется.

```sh
npm ci
cp .env.example .env
# Заполнить .env реальными URL и credentials, затем:
npm run dev
```

Сборка: `npm run build`, запуск сборки: `npm start`. Проверки: `npm run typecheck` и `npm test`. Публичный `GET /healthz` проверяет только работу HTTP-процесса. Публичный `GET /readyz` возвращает 200 после локальной инициализации и открытия listener, 503 при инициализации или draining. Доступность внешних систем эти endpoints не подтверждают.

### WP7.6 — диагностика и метрики

Для локальной отладки задайте переменные окружения перед запуском процесса.

```dotenv
LOG_LEVEL=debug
LOG_FORMAT=pretty
LOG_DESTINATION=both
LOG_FUNCTION_TRACE=true
LOG_INCLUDE_STACK=true
LOG_HTTP_BODY=none
```

`LOG_FORMAT` принимает `json` (по умолчанию) или `pretty`. Форматирование консоли выполняется после маскирования и ограничения размера записи. Файлы всегда содержат JSON Lines. При отказе файлового назначения резервный stdout использует выбранный формат. Аварийные сообщения самого логгера остаются JSON в stderr. Для OpenShift и Splunk используйте `LOG_FORMAT=json`, `LOG_DESTINATION=stdout`, `LOG_LEVEL=info` и `LOG_HTTP_BODY=none`. Изменения применяются при перезапуске. При `LLM_MODE=test` требуется `LOG_HTTP_BODY=none`.

Сопоставляйте события по серверному `requestId` и вложенным `spanId` / `parentSpanId`. Для полного разбора этапов включите debug. `LOG_FUNCTION_TRACE` управляет трассировкой функций. События задач и решений безопасности формируются независимо от этого флага. Для TASK_FINISHED проверяйте stage, outcome, reasonCode и durationMs. При partial детерминированный отчёт содержит ограничения. Плановое отключение LLM само по себе не делает отчёт частичным. Результат FAILED у проверки контракта означает обнаруженное нарушение, даже если сама проверка выполнена успешно. SWAGGER_CONTEXT_WITHHELD означает отсутствие доступа к контексту контракта. Блокировку отправки определяйте по LLM_GATE_DECISION или LLM_REQUEST_BLOCKED. Для закрытых транспортов UPSTREAM_CAUSE сохраняет известный безопасный код перед преобразованием ошибки, HTTP_UPSTREAM_ERROR содержит mappedCode. Необработанные сообщения приватных транспортов не выводятся.

Метрики доступны внутри процесса через `logger.metrics.snapshot()` и сбрасываются при создании нового экземпляра логгера. Публичного маршрута нет. Уровень логирования не влияет на счётчики.

| Группа | Что учитывается |
| --- | --- |
| http | Входящие запросы, включая probes, отказы парсера и разрывы соединений |
| analysis | Вызовы обработчика после аутентификации, разбора JSON и допуска lifecycle, включая проверку полей |
| upstream | Каждая попытка requestText, включая повторы APIC, до окончания чтения и проверки транспорта |
| llm | Разрешённые попытки коннектора до завершения проверки ответа, также входят в upstream |
| llmSecurityBlocks | Отказы выпуска, исходящей проверки и защиты ответа. Отказ ответа также считается ошибкой вызова |
| uptimeSeconds | Время работы процесса в секундах |

Для каждой группы операций доступны requests, active, completed, partial и failed. В durationMs сохраняются count, sum, min, max и непересекающиеся buckets с верхними границами upperBounds в миллисекундах. Последняя корзина включает значения выше 60000 мс. Снимок не содержит историю запросов, URL или идентификаторы.

### WP3.1: structured logging и lifecycle

По умолчанию центральный Pino logger пишет JSONL одновременно в stdout и `./logs/support-bot.log`. По умолчанию `LOG_LEVEL=debug`, `LOG_FUNCTION_TRACE=true`, `LOG_HTTP_BODY=all`. Записи содержат UTC `timestamp`, строковый `level`, `event`, серверный UUID `requestId`, а вложенные операции — `spanId`/`parentSpanId` и monotonic `durationMs`. Lifecycle/analysis сохраняют `interface`, `outcome`, safe `errorCode`. `X-Request-Id` возвращается клиенту; внешний ID не принимается. AsyncLocalStorage связывает REST, Analytics, Management, sanitization entry points и LLM. Все уровни идут в настроенные destinations; stderr используется только для безопасных диагностик logger. Тела входящих запросов и исходящих запросов к LLM не логируются.

Logging masker использует точные имена чувствительных полей с поддержкой регистра/camelCase/snake_case/kebab-case. Значения `token`, `access_token`, `authorization`, `user`/`username`, `password`, `client_secret`, cookies и других credentials заменяются на `***MASKED***`; защита персональных и банковских полей сохранена. `token_type`, `token_count`, `max_tokens`, `expires_in`, `authorization_status`, `errorCode` и `errorMessage` не скрываются по подстроке имени. URL сохраняют исходные protocol, hostname, явный port, path и безопасные query parameters; меняются только явно чувствительные значения/userinfo. Raw transaction ID остаётся скрытым, `transactionRef` — HMAC с ключом текущего процесса. Pattern-Aware Sanitization не меняется и не используется для логов.

В operational logs видны исходные upstream statuses, error messages, transport codes, causes и полные stack traces (`LOG_INCLUDE_STACK=true`), с точечным маскированием credentials внутри текста. JSON response bodies сохраняют структуру; текстовые/HTML/YAML/form error bodies остаются читаемыми. Неинспектируемая часть получает локальный `omittedReason`, безопасные соседние поля сохраняются. Default body limit — 64 KiB после маскирования; auth bodies, входящие и исходящие request bodies остаются исключены, включая их копии в HTTP exceptions. Все HTTP requests, включая probes и ранние отказы, получают metadata logs; analysis events остаются только у `/api/analyze`. Маскирование не является универсальной DLP-гарантией: **production overrides `LOG_LEVEL=info`, `LOG_HTTP_BODY=none` и согласование body logging по security/data governance остаются рекомендованными**. Политика, примеры и результаты: [targeted diagnostic logging](docs/targeted-logging-masking.md).

Файлы ротируются **до** записи, с учётом UTF-8 JSONL и newline: максимум 5 MiB на файл, 5 файлов включая active, 25 MiB на экземпляр. Очередь асинхронная, ограничена 1 MiB; переполнение безопасно отбрасывает записи с диагностикой. Файловая ошибка не прерывает анализ и включает stdout fallback. LLM generated content проверяется отдельно: максимум 2 MiB UTF-8, `LLM_RESPONSE_TOO_LARGE` (HTTP 502) без обрезки; prompt дополнен ограничением. Новый connector contract не принимает `max_tokens=2500`: generation settings нужно настроить на коннекторе. Остальные upstream limits/timeouts сохранены.

Полная конфигурация, архитектура, примеры корреляции и отчёт WP3.1: [docs/WP3.1-observability.md](docs/WP3.1-observability.md). `.env.example` содержит все defaults. На Linux и Windows `npm start` создаёт `logs` в текущем каталоге; `LOG_DIR` может указывать другой доступный на запись каталог. OpenShift использует отдельный ephemeral `emptyDir` для файлов, сохраняя read-only root filesystem и arbitrary UID.

Lifecycle — injectable instance state: initializing → ready → draining → stopped. Config и sanitization policy проверяются до ready. Readiness не выполняет исходящие запросы к APIC/LLM, не раскрывает их состояние и не меняет существующие sanitization/auth controls. При draining новый REST analysis отклоняется с HTTP 503 и безопасным error envelope (`DRAINING`; до ready — `NOT_READY`). Результаты уже начатых анализов и REST response contracts сохраняются.

SIGINT/SIGTERM синхронно включают draining и вызывают HTTP `server.close()`. Новые соединения перестают приниматься; уже начатые REST analyses, включая обработку после отключения клиента, могут закончить работу. Shutdown ждёт и завершения HTTP responses, и активных обработчиков с их финальными trace events. Повторные сигналы не запускают новый timer и не сокращают deadline. По завершении — `shutdown_completed`, bounded logger flush/close (до 1 секунды дополнительно), exit 0. Только после истечения `SHUTDOWN_TIMEOUT_MS` вызывается `closeAllConnections()`, пишется `shutdown_timeout`, процесс завершается с exit 1 после bounded flush. Uncaught exception/unhandled rejection дают safe FATAL и exit 1 после flush, без продолжения работы процесса.

`SHUTDOWN_TIMEOUT_MS=90000` по умолчанию (целое 1–2147483647 ms); OpenShift `terminationGracePeriodSeconds=105`. Это **best-effort operational budget**, не гарантия завершения любого анализа: pagination и последовательные стадии могут превысить deadline. При изменении budget согласуйте pod grace period, rollout timeout и запас для остановки. `UPSTREAM_TIMEOUT_MS` (20000 по умолчанию), retries, fail-fast provider behavior и бизнес-семантика анализа не изменены. Клиентские disconnects не отменяют analysis; deadline ограничивает ожидание при остановке. Внешний kill/OOM или блокировка event loop могут помешать graceful shutdown.

Тесты WP2.2 используют только synthetic fixtures/mocked upstreams: проверяют отсутствие чувствительных значений в логах, REST outcomes, readiness transitions, запрет новой работы, настоящий SIGTERM во время REST analysis и idempotence/deadline через injectable clock. Container smoke test и OpenShift admission — отдельные проверки, TypeScript build их не заменяет.

Все рабочие маршруты требуют `Authorization: Bearer <SERVER_API_KEY>`; ключ не короче 24 символов. В production используйте HTTPS reverse proxy, ограничение доступа и rate limiting. Общий ключ даёт доступ ко всем настроенным источникам; tenant/user RBAC пока не реализован. Origin-запросы браузера запрещены. URL источников задаются только серверной конфигурацией; клиент передаёт только `transaction_id`.

### APIC dynamic authentication

Вместо статического `APIC_TOKEN` задайте `APIC_TOKEN_URL` (полный HTTPS URL `/api/token`), `APIC_TOKEN_USERNAME`, `APIC_TOKEN_PASSWORD`, `APIC_TOKEN_REALM`, `APIC_TOKEN_CLIENT_ID`, `APIC_TOKEN_CLIENT_SECRET`. Все пять значений обязательны; credentials храните в локальном `.env` вне Git либо OpenShift Secret. `APIC_TOKEN_TTL_SECONDS=28800` используется только при отсутствии `expires_in`; `APIC_TOKEN_EXPIRY_BUFFER_SECONDS=300` задаёт упреждающее обновление. Старый `APIC_TOKEN` удалён из runtime и не является fallback.

Один ленивый `ApicTokenManager` разделяется Analytics и Management на всё время работы production-приложения. Startup и probes не обращаются к `/api/token`. Первый APIC-запрос получает Bearer token через password grant; token остаётся только в памяти. Параллельные cache misses/refreshes ожидают один общий Promise. TTL отсчитывается консервативно от начала authentication request по monotonic clock; для короткого TTL buffer ограничивается половиной TTL. Background timers и `refresh_token` grant не используются.

После APIC resource HTTP 401 условно инвалидируется только использованный token и тот же запрос повторяется один раз. Запоздалый 401 старого token не удаляет новый cached token. Повторный 401 и ошибки `/api/token` дают **HTTP 502 `APIC_AUTHENTICATION_FAILED`**, не consumer HTTP 401. 403/404/5xx и transport errors сами по себе не вызывают refresh. Auth request/response bodies не логируются даже при TRACE/`LOG_HTTP_BODY=all`; остальные logging rules сохранены. Каждая replica имеет свой memory cache; обновление credentials требует restart.

Конфигурация, migration checklist, lifecycle events, тесты и ограничения: [APIC authentication report](docs/APIC-dynamic-authentication.md). Каждый сетевой вызов сохраняет `UPSTREAM_TIMEOUT_MS`; дополнительные auth/retry calls увеличивают общий latency и могут превысить best-effort shutdown budget 90 секунд.

## Пример HTTP-запроса

```sh
curl http://127.0.0.1:3000/api/analyze \
  -H "Authorization: Bearer $SERVER_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
    "transaction_id": "tx-42"
  }'
```

Тело запроса строго содержит только `transaction_id`: 1–128 ASCII букв, цифр или `_.:-`. Старые `transactionId`, `apiId`, `from`, `to`, а также любые дополнительные поля отклоняются с HTTP 400. Авторизация и Origin policy сохранены. Успешный JSON-ответ содержит `transactionId`, `apiId`, `analysis` (Markdown string), `sources`, `warnings`. При обновлении клиента замените чтение прежнего объекта `diagnosis` на строку `analysis`.

### Transaction-only lookup: фиксированное окно и API identity

Сервер один раз фиксирует текущий UTC timestamp для принятого анализа. Analytics получает `end` = этот момент и `start` = ровно на `14 × 24 × 60 × 60 × 1000` ms раньше, в ISO 8601 с `Z` и миллисекундами. Все страницы используют одинаковое окно; DST и локальный часовой пояс на расчёт не влияют. Публичный ключ всегда `transaction_id`, но поле точного поиска остаётся серверным `APIC_TRANSACTION_FIELD`: по умолчанию `global_transaction_id`, опционально `transaction_id`. Используется прежний фильтр `equals:`.

Если Splunk и Analytics успешно завершили поиск без событий, сервер возвращает HTTP 404.

```json
{"error":{"code":"TRANSACTION_NOT_FOUND","message":"Transaction not found within the last 14 days"}}
```

При пустой выборке Management и LLM не вызываются. Connectivity/timeout, HTTP errors и некорректные Analytics responses не превращаются в 404. Сохраняются полная пагинация, повторная проверка transaction ID/времени, агрегирование событий, лимит 200 событий и 20 страниц. Лимиты не снимаются для 14-дневного окна: переполнение даёт существующую ошибку, без частичного анализа.

Подтверждённый формат метаданных:

```json
{"api_ref":"maserviceapi:1.0.0","api_name":"maserviceapi","catalog_id":"j5884j4i98jj","catalog_name":"internal","org_id":"bghs73773gsd","org_name":"dev"}
```

- Валидный `api_ref` формата `name:version` имеет приоритет. `split(':')` даёт ровно два компонента: `{draft-api-name}` и `{draft-api-version}`. Ошибки авторизации, сети, HTTP 404 или несовпадение документа не включают fallback.
- `{org}` для draft document берётся обязательно из transaction `org_name`, даже если `APIC_ORG` содержит ID. `org_id`/`org_name` и `catalog_id`/`catalog_name` сверяются с настроенным Analytics scope (`APIC_ORG`/`APIC_CATALOG`); выход в другую область возвращает `API_SCOPE_MISMATCH`. Конфликтующие refs, версии или scope среди событий одной транзакции дают `API_IDENTITY_AMBIGUOUS`.
- Только при отсутствующем/непригодном `api_ref` используются **оба** поля `api_name` и `api_version` из событий транзакции. При отсутствии точного имени, версии или `org_name` возвращается `API_IDENTITY_UNRESOLVED` (HTTP 422) до запроса Management. Никакого выбора latest или поиска версии в списке опубликованных API для draft endpoint нет.
- Swagger/OpenAPI должен иметь `info.version`, совпадающий с определённой версией; `info.x-ibm-name`, если присутствует, должен совпадать с API name. Нарушение даёт `API_SPEC_IDENTITY_MISMATCH` (HTTP 502) до вызова LLM. API ID в успешном ответе — точный `api_ref`, либо `api_name:api_version` при fallback; схема ответа сохраняется.

Настройте `APIC_SPEC_URL_TEMPLATE` в `.env`/ConfigMap:

```dotenv
APIC_SPEC_URL_TEMPLATE=https://platform.example/api/orgs/{org}/drafts/draft-apis/{draft-api-name}/{draft-api-version}/document
```

Для примера выше запрос будет `GET https://platform.example/api/orgs/dev/drafts/draft-apis/maserviceapi/1.0.0/document`. Все три значения URL-кодируются как отдельные path segments; hostname задаётся только конфигурацией сервера. URL из транзакции или ответов Management не используются, redirects запрещены. Нужен доступ APIC user/client к чтению draft API documents в этой организации; роль проверьте для вашей установки. Draft может отличаться от опубликованной gateway-спецификации даже при том же имени/версии.

При обновлении замените старый template в существующей runtime-конфигурации: автоматического переписывания `.env` нет. Явно заданные legacy templates с `{apiId}` остаются совместимыми с прежним catalog/custom routing и прежним name-list fallback (`APIC_API_LIST_URL_TEMPLATE` с `{apiName}` либо вывод из `/apis/{apiId}/document`). В draft-режиме list template не используется.

Пример структуры ответа HTTP 200 для неполной цепочки

```json
{
  "transactionId": "tx-42",
  "apiId": "payments:1.0",
  "analysis": "### FAILURE_OBSERVED\n- APIC_TRANSACTION HTTP 500 (splunk:1)\n- UNKNOWN (splunk:1, LOW)\n- GENERAL_ERROR_ANALYSIS\n- Contract validation NOT_EVALUATED",
  "sources": { "splunk": 1, "apiConnect": 0, "specification": "Not required" },
  "warnings": ["LLM_RELEASE_PENDING", "NO_ACE", "CHAIN_INCOMPLETE", "UPSTREAM_UNVERIFIED"]
}
```

Ошибки REST: `400` некорректный ввод, `401` авторизация, `403` Origin, `404` транзакция не найдена за последние 14 суток, `422` превышен бюджет контекста/логов или API identity неоднозначна, `429` заняты слоты анализа, `502` ошибка источника, спецификации или LLM, `503` приложение ещё не готово или останавливается. Ответ: `{"error":{"code":"...","message":"..."}}`. Ошибка обязательного источника прерывает анализ; `TRANSACTION_NOT_FOUND` возвращается только после успешных пустых поисков Splunk и Analytics.

## Контракты интеграций и текущие ограничения

- **API Connect Analytics**: нативный `GET /analytics/{service}/catalogs/{org}/{catalog}/events` на `APIC_PLATFORM_URL`, заголовки `Authorization: Bearer <dynamic-access-token>` и `Accept: application/json`. Параметры `start`, `end`, `global_transaction_id=equals:<transaction_id>` (либо `transaction_id`, если настроено `APIC_TRANSACTION_FIELD`), `limit=APIC_PAGE_SIZE`, `offset`. Точное сравнение через `equals:` не позволяет трактовать ID как оператор поиска. Ответ `{total, events: [...]}`; поддерживаются документированный формат `{id, event: {...}}` и плоские события. Повторно проверяются ID транзакции и `datetime`; ID должен соответствовать выбранному полю. По умолчанию используйте `X-Global-Transaction-Id` / `global_transaction_id`, а не произвольный correlation header. Пагинация обрабатывается до полного набора, максимум 200 событий и 20 запросов. Изменение total, дубликаты ID или неполная выборка дают ошибку, а не частичный диагноз. Требуется право `api-analytics:view` в каталоге. API Connect Analytics должен быть настроен на сохранение событий; доступность payload/headers зависит от activity-log policy, retention и задержки ingestion. Это события API-вызовов, а не системный журнал Manager pod. Если нужны именно системные логи Manager, их нужно получать через платформенную систему логирования, например Splunk.
- **API Connect**: GET по `APIC_SPEC_URL_TEMPLATE`; в `.env.example` указан `/api/orgs/{org}/drafts/draft-apis/{draft-api-name}/{draft-api-version}/document`. Organization name, API name и точная версия извлекаются из Analytics metadata, как описано выше. Ожидается сырой Swagger 2.0 или OpenAPI 3.0/3.1 в JSON/YAML, не ZIP или объект-обёртка. Bearer token выдаёт общий APIC Token Manager; нужен доступ к draft documents. Внешние `$ref` не загружаются. Ошибка получения draft document, включая upstream HTTP 404, остаётся upstream-ошибкой HTTP 502; `TRANSACTION_NOT_FOUND` относится только к успешному пустому поиску Analytics.
- **LLM TEST** использует POST и заголовок Authorization со значением LLM_API_KEY без добавления Bearer. Передаются text и два UTF-8 документа text/plain в Base64. При сбое сохраняется детерминированный отчёт с предупреждением. Устаревший транспорт с префиксом Bearer заблокирован.

### LLM connector configuration and payload

```dotenv
LLM_URL=https://requesttoapihost/{org}/{catalog}/{connector_id}
LLM_ORG=connector-organization
LLM_CATALOG=connector-catalog
LLM_CONNECTOR_ID=connector-id
LLM_API_KEY=<store-in-local-env-or-Secret>
```

Все URL selectors задаются серверной конфигурацией и не берутся из транзакции или HTTP request body. При template все три переменные обязательны, значения кодируются как отдельные path segments; host не может быть template. Для custom routing/локального теста допустим уже полный `LLM_URL` без placeholders. Обновите существующие `.env`/ConfigMap при переходе: старый Chat Completions endpoint больше не поддерживает новый wire contract. `LLM_MODEL` больше не обязателен и игнорируется; модель, temperature, JSON-output mode и token limits настраиваются на коннекторе.

```json
{
  "text": "Existing analysis instructions + byte-limit and attachment instructions",
  "files": [
    {"mimeType": "text/plain", "data": "<base64 of UTF-8 JSON logs context>"},
    {"mimeType": "text/plain", "data": "<base64 of UTF-8 JSON API specification>"}
  ]
}
```

Первый файл содержит `logs`, `validationFindings` и `sanitization`; второй — прежнюю безопасную проекцию Swagger/OpenAPI `spec`, без изменения структуры или spec pointers. Используется **существующая Pattern-Aware Sanitization до base64**, исходные логи/specs не отправляются. Base64 не является шифрованием или маскированием. Сохраняются исходный контекстный лимит 160 KB до кодирования и UTF-8 лимит 2 MiB для `response` после JSON decoding; base64 увеличивает размер исходящего payload примерно на треть. Prompt и исходящие request bodies, включая base64, не логируются. Redirects запрещены, в том числе для защиты Bearer token; `curl --location` не переносится в серверную реализацию.

Пример ответа коннектора:

```json
{"success":true,"message":"Ok Success","request":{"connectorId":"example","connectorName":"analysis"},"response":"### Analysis\nExplanation of the error..."}
```

Транспорт читает `response` без trim/JSON parsing её содержимого; analyzer применяет к **всему Markdown**, включая curl/response code blocks, существующую request-local защиту исходных значений и credentials. В HTTP JSON результат находится в `analysis`; остальные metadata fields сохранены. Совпадения с исключёнными полями (в том числе пути/значения) могут маскироваться в примерах. При нехватке разрешённых данных пример остаётся шаблоном с явными ограничениями. Лимит размера проверяется до логирования generated response и после защиты результата; рост текста при маскировании также ограничен. Пустой или whitespace-only `response` — ошибка 502. Gateway должен быть настроен на Markdown output; сервер больше не запрашивает JSON diagnosis.

Внешние запросы используют таймаут (20 секунд по умолчанию), TLS-проверку и запрет redirect. APIC/auth сохраняют предел ответа 1 MiB; отдельные LLM byte limits описаны в WP3.1 выше. Контекст LLM ограничен 160 KB; это предел байтов, а не гарантия соответствия token limit любой модели. Конкурентных анализов по умолчанию 4. Скрипты запуска Node используют `--use-env-proxy` для HTTP_PROXY/HTTPS_PROXY; сохраните корпоративные CA через `NODE_EXTRA_CA_CERTS` и добавьте loopback в NO_PROXY при использовании proxy.

Перед отправкой LLM применяется default-deny политика из `config/sanitization-policy.json`. В контекст попадают только разрешённые диагностические поля, безопасная структура спецификации и findings локальной валидации. Произвольный текст сообщений и полные request/response bodies по умолчанию не передаются. Подробности настройки и ограничения описаны ниже. Логи и спецификации остаются недоверенными данными; prompt запрещает выполнять инструкции из них. Operational response logging отдельно применяет WP3.1 masking/size policy; auth bodies всегда исключены.

Тесты выполняют локальные HTTP-запросы и весь pipeline на имитациях API Connect Analytics, API Connect Management и LLM; реальные системы и качество диагностики реальной модели требуют отдельной интеграционной проверки.

Добавление следующего HTTP endpoint: отдельный сервис обработки и маршрут `app.post(...)` в `src/app.ts`. Общие сетевые ограничения находятся в `src/http.ts`, адаптеры источников — в `src/providers.ts`.

## Источники контракта API Connect

Контракт сверён с [официальными API definitions IBM для ветки 10.0.8](https://github.com/ibm-apiconnect/apidocs/blob/55556848f4adc8b179c54cc6213d88e3245e6b6d/v10/10.0.8.LATEST/apis.js): `events_catalogList`, `EventListResponse`, `start`, `end`, `global_transaction_id`, `transaction_id`, `limit`, `offset`, `api_getDocumentCatalogScope`, `api_listCatalogScope`, `APIList` (`total_results`, `results`). Отдельного опубликованного файла именно для patch 10.0.8.10 в этом источнике нет; совместимость с вашим установленным patch нужно подтвердить живым запросом.

Draft document URL и mapping `org_name` / `api_ref` / `api_name` + `api_version` заданы требованиями проекта. Они проверены на mock upstreams, включая контейнерный smoke; доступ к реальному draft API и соответствие draft опубликованной спецификации требуют отдельной интеграционной проверки.

Пример вызова через Platform API и корреляции по `global_transaction_id` есть в [официальном IBM quick-check](https://github.com/ibm-apiconnect/quick-check/blob/12e04ed9a8c76f096911d4c6309636d60ae6e0fe/api_deploy_check.py#L265). Код примеров не исполняется сервером.

При переходе со старой версии уберите `DATAPOWER_LOGS_URL` / `DATAPOWER_TOKEN` из локального `.env`, добавьте `APIC_PLATFORM_URL`, `APIC_ANALYTICS_SERVICE`, `APIC_ORG`, `APIC_CATALOG`. В HTTP ответе счётчик источника теперь `sources.apiConnect` вместо `sources.datapower`; идентификаторы evidence этого источника имеют префикс `apic:`. Для Analytics и спецификации используется один динамический APIC access token; статический `APIC_TOKEN` нужно заменить конфигурацией authentication выше.

## WP1: policy-based sanitization и локальная диагностика HTTP 400

`src/sanitization/context-builder.ts` заменяет прежнюю отправку отредактированных логов целиком. Провайдеры и REST `POST /api/analyze` сохраняются. Findings добавляются **во внутренний LLM-контекст**, а не в публичную схему ответа. Сохраняются source counts, log IDs (`apic:1`), JSON pointers в findings, сетевые таймауты и concurrency. Проверяются envelope/размер ответа; свободный Markdown не имеет машинно проверяемого массива evidence. Оригинальный документ при этом не отправляется LLM.

Порядок обработки: получить источники → проверить оригинальные значения в памяти → выбрать разрешённые поля → сформировать безопасные shape/validation findings → отправить безопасный контекст LLM в двух base64-файлах → проверить envelope и размер ответа → удалить совпадения с защищёнными значениями из всего Markdown. Оригиналы не заменяются масками до локальной валидации. Request-local таблицы защиты используются только в памяти и очищаются в `finally`; соответствия не записываются в файлы, логи или внешние хранилища. Отдельное WP3.1 response logging использует независимый masker и настройки, описанные выше; исходные LLM request bodies не записываются.

### Политика и загрузка

Встроенный файл: [`config/sanitization-policy.json`](config/sanitization-policy.json). Формат `version: 1`, неизвестные поля/версии, повторяющиеся пути и недопустимые лимиты отклоняются. Политика проверяется при создании Analyzer, до открытия HTTP listener. Ошибочный, отсутствующий или нечитаемый **явно указанный** файл приводит к отказу запуска; автоматического перехода к менее строгой политике нет.

Без `DATA_POLICY_FILE` используется встроенный файл, независимо от текущего рабочего каталога, как в TypeScript dev, так и в собранном приложении. Для альтернативной утверждённой политики:

```sh
DATA_POLICY_FILE=/etc/support-bot/sanitization-policy.json npm start
```

Этот путь можно позднее предоставить через смонтированный OpenShift ConfigMap. Для изменения политики нужен перезапуск процесса; hot reload и deployment manifests в WP1 не входят. Сам конфигурационный файл не должен содержать secrets или реальные клиентские примеры.

По умолчанию действует **default-deny** (`defaultAction` допускает только `exclude`). Разрешены выбранные HTTP statuses/methods и фиксированные диагностические признаки ошибок. Целиком request/response body, transaction/customer identifiers, сообщения, заголовки, schema examples/defaults/enum literals не передаются. Для `accountNumber` и `customerId` настроены минимальные protected-представления и локальная валидация; подробная shape и корреляция отключены. Детали могут быть включены отдельными правилами после оценки раскрываемой информации.

Пути — JSON Pointer с экранированием `~0` и `~1`. Корни: `/logs/<index>/data/...` и `/spec/...`; `*` соответствует одному сегменту, `**` — нулю или нескольким сегментам. Путь и защита имён полей сопоставляются без учёта регистра. Результат валидации с OpenAPI по-прежнему использует **регистрозависимые** имена свойств из исходных данных.

Приоритет: обязательная credential-защита → терминальные `exclude`/`redact` у родителя → правило с большим числом literal-сегментов → меньшим числом wildcard-сегментов (`**` имеет вес 2) → большей длиной пути → первое объявленное правило при равенстве. Отсутствие правила не даёт разрешения на передачу scalar; поиск явно разрешённых потомков возможен. `allow` объекта не разрешает его потомков автоматически. Одинаковые пути без учёта регистра запрещены.

| Action | Поведение |
| --- | --- |
| `allow` | Только выбранный scalar, с размерным лимитом и защитой sensitive keys/credentials; `values` задаёт whitelist технических строк; без него строка защищается. Для выбранных чисел/boolean также можно задать whitelist. Свободный текст не передаётся даже при `allow`. |
| `redact` | Protected-маркер без длины, содержимого и корреляции; потомки не раскрываются. |
| `exclude` | Удалить поле и всё поддерево из контекста. |
| `shape_and_validate` | Проверить оригинал при доступной поддерживаемой схеме; передать только разрешённую shape и findings. Иначе `not_evaluated`. |
| `sanitize_nested` | Разбирать выбранный JSON container/string и применять отдельные правила к потомкам; не разрешает все поля тела автоматически. |

Ключи authorization/cookie/password/passwd/secret/token/API key/private key/credential и PIN/CVV/CVC защищаются обязательно, включая варианты регистра и разделителей. Их нельзя раскрыть или получить их shape через политику. Идентификаторы, account/customer/card/contact/name-поля не раскрываются через `allow`; для них можно явно выбрать `shape_and_validate`. Это консервативные эвристики имён, а не универсальная классификация данных: не добавляйте широкие `allow` для произвольных production-полей. Незнакомые динамические имена полей, отсутствующие в schema metadata и literal policy paths, заменяются безопасными placeholders; finding использует `*` для такого сегмента.

Спецификация передаётся как структурная проекция: названия операций и полей, контейнеры схем, source pointers и явно разрешённые технические annotations из `/spec/...` rules. Произвольные descriptions, примеры, default/enum/const/pattern literals и `$ref` contents заменяются protected-маркерами независимо от разрешающих правил. Enum и pattern проверяются локально. Schema/operation/field names являются техническими metadata и должны быть одобрены для передачи; WP1 не анонимизирует весь API-контракт. Само наличие поля/constraint тоже раскрывает metadata.

### Явное включение подробной shape

Например, **замените** существующее правило для нужного поля (не добавляйте duplicate path):

```json
{
  "path": "/logs/*/data/request_body/accountNumber",
  "action": "shape_and_validate",
  "shape": {
    "length": true,
    "categories": true,
    "positions": true,
    "separators": ["-", "#"],
    "numericFormat": true,
    "correlate": false
  }
}
```

Синтетическое `AB-12#C` даст `UU-DD#U`, длину 7 и категории. Кодировка: `U` — Unicode uppercase, `L` — lowercase, `D` — numeric, `W` — whitespace, `A` — прочие letters, `S` — special. Только явно перечисленные punctuation/symbol separators сохраняются буквально. Буквы, цифры и whitespace нельзя разрешить как literal separators; исходные prefixes/suffixes не сохраняются.

Все параметры shape по умолчанию `false`/пустые. Длина строки — число Unicode code points, не grapheme clusters. `numericFormat` описывает узкий ASCII numeric-string format и наличие знака, decimal/exponent markers и leading zero; это не бизнес-валидация. Для JSON numbers лексическое представление и ведущие нули после разбора восстановить невозможно. Числовые идентификаторы следует логировать как строки.

Подробности дополнительно подавляются для строк короче 4 символов или менее чем с 3 различными символами (`detailSuppressed: low_entropy`). Это простая защитная эвристика, не математическая гарантия анонимности. Shape, длина, позиции и separators сами могут быть чувствительными. Даже одинаковая shape **не гарантирует одинаковый результат regex, enum, checksum или бизнес-валидации**. LLM получает явное напоминание об этом.

`correlate: true` добавляет случайный opaque reference одинаковым значениям только внутри одного анализа. Используется request-local salted HMAC index; references заново генерируются в следующем анализе. Долговременного/reversible token vault нет. Оригинальные scalar-значения временно остаются в памяти только для локальной проверки и защиты ответа, затем коллекции очищаются. Correlation раскрывает факт повторения, поэтому её следует включать только для нужных полей.

### Контракт извлечения и локальная валидация

Поддерживаемый структурированный envelope в API Connect `event` (также поддерживаются плоские Analytics events):

```json
{
  "method": "POST",
  "operation_path": "/payments",
  "request_content_type": "application/json",
  "status": 400,
  "request_body": {"accountNumber": "AB-12#C"}
}
```

`request_body` может быть объектом или JSON-строкой. Допускается `request_method` вместо `method`; при наличии обоих они должны совпадать без учёта регистра. `operation_path` должен **точно** совпадать с ключом в `spec.paths` (включая templated path). Сервис не угадывает операцию из URL, query, correlation ID или похожего API. MIME берётся из `request_content_type`, без parameters, и должен явно соответствовать выбранному JSON media type. Нет надёжного mapping — `not_evaluated`, анализ продолжается. Это не проверка согласованности API с транзакцией.

Для структурированного JSON в поле Analytics `_raw` дополнительно задайте `sanitize_nested` для `/logs/*/data/_raw` и `/logs/*/data/_raw/request_body`, а также `shape_and_validate` для нужных потомков. Providers не меняются. Сломанный JSON или превышение лимита поля даёт protected parsing-marker; сырая строка не используется как fallback. `freeText: classify` передаёт только заранее заданные сигналы required/format/length/enum/type/HTTP 400 для выбранных message-полей. `freeText: exclude` удаляет их. Text-classification — наблюдение над текстом сообщения, не результат детерминированной schema validation.

Поддерживаемый subset:

- OpenAPI 3.0/3.1: operation `requestBody.content[explicit JSON MIME].schema`; Swagger 2.0: ровно один operation-level `in: body` parameter при совпадающем `consumes: application/json`.
- Object properties, вложенные objects, array `items`; внутренние object-schema `$ref` без siblings, с ограничением глубины и обнаружением циклов.
- `type` (включая integer и 3.1 unions), `required`, `minLength`/`maxLength`, `pattern`, bounded primitive `enum`, inclusive `minimum`/`maximum`. OpenAPI 3.0 `nullable` учитывается для единственного явно заданного supported `type`. `readOnly` поля исключаются из missing-request checks с явным `not_evaluated`.
- `pattern` выполняется на оригинальной строке через native ECMAScript RegExp в Unicode mode (`u`), **без добавления anchors**, truncation, case folding или изменения строки. Несовместимый с этим subset синтаксис получает `not_evaluated`. Patterns исполняются в отдельном Node worker с ограничением pattern/input size, heap и wall time; при timeout/ошибке весь pattern batch отмечается `not_evaluated`. Дедлайн запуска worker — 2 секунды, execution deadline — `regexTimeoutMs` на batch.

Findings содержат `logId`, `fieldPath`, исходный `specPointer` или `null`, имя constraint, policy-approved `observed`, `result: pass|fail|not_evaluated` и безопасное объяснение без оригинала и enum/pattern literals. Missing required отличается от пустой строки и null. Pass — результат **конкретного constraint**, не всего запроса.

Не поддерживаются полная OpenAPI/JSON Schema metaschema validation, query/path/header/cookie parameter validation, inherited body parameters Swagger, XML/form/multipart, external `$ref`, `$ref` siblings, boolean schemas, composition/conditionals, `format`, `additionalProperties`, checksums и бизнес-правила. Такие constraints/mappings не объявляются проверенными. Exclusive bounds и nullable extensions вне поддерживаемого subset обрабатываются консервативно, без ложного pass/fail. Неизвестные/некорректные constraints и unmapped fields получают `not_evaluated`. Небезопасные integer values и non-finite numbers не проверяются по уже потерявшему точность JavaScript-представлению; остальные числа ограничены binary64 precision.

### Ресурсные лимиты и защита результата

Встроенные лимиты: 4096 UTF-16 code units на поле/JSON-string parsing, depth 12, 12000 traversal nodes (включая повторные безопасные проходы), 200 findings, pattern 512 code units, execution batch 100 ms. Допускаются только ограниченные диапазоны настроек из policy schema. Oversized scalar не передаётся; pattern/field budget даёт `not_evaluated`. Превышение общего traversal/findings budget возвращает существующий REST error envelope с `CONTEXT_TOO_LARGE` (422), без частично необработанного контекста. Общий лимит LLM context 160 KB остаётся.

Текстовые части диагноза повторно очищаются от известных credentials, protected original scalars и распространённых embedded key/value/email/Bearer fragments. Evidence IDs и безопасные JSON pointers остаются metadata и не переписываются; если pointer сам содержит распознаваемый credential, он заменяется на `null`. Публичный ответ по-прежнему возвращает переданные клиентом `transactionId` и `apiId`; они исключены из outbound LLM context, а не удалены из API-контракта. Exact-value scrub может скрыть также совпавшие технические фрагменты в тексте диагноза. Эта защита не является общей DLP-гарантией против всех преобразований, кодировок, догадок LLM или чувствительных schema metadata. Default-deny и отсутствие raw free text/body — основной барьер.

Все тестовые значения синтетические. Regression suite проверяет HTTP 400 pattern/length/type/enum ошибки, missing required, nested JSON, repeated-value policy, mandatory credentials, output leakage, invalid/missing policy, unsupported schema features, isolated regex timeout, REST calls и отсутствие MCP endpoint. Реальные внешние системы не вызываются.

WP1 не включает Splunk Transaction Verification, Specification Consistency enforcement, ужесточение transaction-to-API matching, новые auth/RBAC, контейнеризацию, OpenShift Deployment, merge или deploy.

## WP7.3 — TLS клиента Splunk

По умолчанию SPLUNK_TLS_VERIFY=true. Для HTTPS проверяются цепочка сертификатов и имя сервера. Пустой SPLUNK_CA_FILE сохраняет обычный транспорт Node.js. Для внутреннего CA задайте путь к PEM-файлу с одним или несколькими сертификатами CA, без ключей и другого текста, до 1 MiB. Используйте абсолютный путь, например C:\certs\splunk-ca.pem или /etc/splunk-ca/ca.pem. Этот набор заменяет стандартные доверенные CA только для Splunk. Он проверяется при запуске и при запросах. Ошибка чтения или разбора блокирует запрос без перехода на менее строгий режим.

Для короткой изолированной отладки укажите в локальном .env следующие параметры вместе с обычной конфигурацией подключения и перезапустите приложение командой npm start.

```dotenv
APP_ENV=debug
SPLUNK_TLS_VERIFY=false
SPLUNK_CA_FILE=
```

Отключение проверки позволяет перехватить токен и данные Splunk. Используйте только синтетические данные и тестовый токен. Проверьте WARN SPLUNK_TLS_VERIFICATION_DISABLED. После проверки верните true и перезапустите процесс. Допустимы только явно заданные local или debug. Если APP_ENV отсутствует, даже значение local по умолчанию не разрешает отключение. В dev, test и prod отключение запрещено. Сочетание false и CA отклоняется.

Обе специальные настройки требуют HTTPS и используют прямое соединение без прокси fetch. Они не меняют доверие APIC, LLM или других клиентов. При ошибке смотрите reason и diagnosticCode события SPLUNK_SEARCH_FAILED. Для проверки на машине разработчика нужен OpenSSL CLI с поддержкой req -addext. Тесты создают временные сертификаты и удаляют их после выполнения.

## WP2 — внутренний клиент Splunk

Метод `Providers.splunkEvents({ transactionId })` ищет Global Transaction ID в двух индексах через `POST /services/search/jobs` (oneshot, JSON). По умолчанию `mode: 'error-details'` сохраняет все строки и оставляет `_raw` при возможных 4xx/5xx, ACE Error или непустых errorCode/errorMessage. Явный режим `full-details` возвращает исходные данные всех событий. Порядок, повторы и многозначные поля сохраняются. Пустой результат — `[]`. Данные не передаются в REST, LLM или журналы приложения. Автоматического повторного поиска и переключения источников нет.

Для вызова нужны четыре настройки из `.env.example`. Укажите в `SPLUNK_HOSTNAME` HTTPS origin с портом Splunk REST API, без пути и учётных данных. HTTP разрешён только на loopback для тестов. В `SPLUNK_TOKEN` передайте готовый токен без префикса Bearer. Храните его вне Git и обновляйте вручную. Клиент не повторяет 401 и не использует токены APIC. Имена `SPLUNK_INDEX_APIC` и `SPLUNK_INDEX_ACE` допускают до 128 латинских букв, цифр, подчёркиваний и дефисов, кроме начального дефиса. Заполненные поля проверяются при запуске. Таймаут задаёт `UPSTREAM_TIMEOUT_MS`. Действуют общие настройки прокси и проверки TLS.

Оба режима используют `SPLUNK_ET=-14d` и `SPLUNK_LT=now`. Допустимы относительные выражения Splunk, например `-2d@d`. Пара ISO-границ `window: transactionSearchWindow(now)` имеет приоритет над обеими настройками и передаётся в секундах Unix с миллисекундами. Окно Analytics не меняется.

Лимиты клиента по умолчанию составляют 5 МиБ и 200 событий. После сортировки SPL выбирает до 201 строки и вычисляет `wp2_count` до команды table. Запрос задаёт max_count=201 и count=201, чтобы обнаружить переполнение без зависимости от стандартного размера выдачи. Клиент отклоняет лишнюю строку, несовпадение переданных счётчиков, HTTP 206, preview, ненулевой offset, признаки неполного ответа и сообщения об усечении. При ошибке поиска даже HTTP 200 не считается успехом. В логах остаются категория ошибки и метаданные запроса без текста сообщений и тела ответа.

Перед эксплуатацией проверьте ограничения oneshot (включая max_count), limits.conf, права на оба индекса и доступность поисковых узлов. Сервер должен разрешать выдачу как минимум на одну строку больше настроенного лимита. Клиент не может обнаружить потерю данных до подсчёта, молчаливое усечение без счётчика или отсутствие событий из-за прав, retention или задержки индексации. Поиск по фразе не подтверждает совпадение конкретного поля ID.

## WP3 — нормализация и корреляция транзакций

Внутренний модуль `src/transaction/context-builder.ts` не обращается к сети. Пример для уже полученного результата WP2

```ts
const { context, evidence } = buildTransactionContext(rows, transactionId, config, mode);
```

Передавайте тот же режим, что и при поиске. По умолчанию используется `error-details`. Пятый аргумент `searchState` принимает UNKNOWN (по умолчанию), CHECKED, INCOMPLETE или TRUNCATED. Сам клиент WP2 по-прежнему отклоняет обнаруженные неполные результаты. Ошибку клиента нельзя подменять пустым массивом.

### Изменения SPL относительно WP2

Оба режима выполняют одинаковые команды rex после spath. С WP3.1 max_match=0 извлекает все совпадения.

```spl
| rex field=_raw max_match=0 "\"status_code\"\s*:\s*\"(?<raw_status_code>[^\"]*)\""
| rex field=_raw max_match=0 "\"returnCode\"\s*:\s*\"(?<raw_return_code>[^\"]*)\""
```
 После прежних вычислений exact_time, caller, service и step применяется общий фрагмент

```spl
| eval ace_transaction_id = 'commonData.transactionId'
| eval global_transaction_id = coalesce(mvdedup(mvappend('commonData.globalTransactionId', global_transaction_id)), 'commonData.globalTransactionId', global_transaction_id)
| eval log_level = 'commonData.logLevel'
| eval error_code = errorCode, error_message = errorMessage, provider = providerSystem
| eval status = mvdedup(mvappend(status_code, raw_status_code, returnCode, raw_return_code))
| eval is_error = if(isnotnull(mvfind(status_code, "^[[:space:]]*[45][0-9][0-9]")) OR isnotnull(mvfind(raw_status_code, "^[[:space:]]*[45][0-9][0-9]")) OR isnotnull(mvfind(returnCode, "^[[:space:]]*[45][0-9][0-9]")) OR isnotnull(mvfind(raw_return_code, "^[[:space:]]*[45][0-9][0-9]")) OR isnotnull(mvfind(log_level, "^Error$")) OR isnotnull(mvfind(error_code, "[^[:space:]]")) OR isnotnull(mvfind(error_message, "[^[:space:]]")), 1, 0)
```

Только в `error-details` следует `| eval _raw = if(is_error=1, _raw, null())`. Сортировка, head, eventstats и окно WP2 сохранены. Итоговая проекция обоих режимов

```spl
| table _time, index, caller, service, step, status, exact_time, global_transaction_id, ace_transaction_id, log_level, error_code, error_message, provider, is_error, status_code, returnCode, raw_status_code, raw_return_code, api_ref, api_name, api_version, org_id, org_name, catalog_id, catalog_name, request_method, http_method, uri_path, transaction_id, latency_info, time_to_serve_request, processTime, duration_ms, _raw, wp2_count
```

mvfind учитывает совпадение на позиции 0 и последующие значения. mvappend сохраняет одновременно наблюдаемые глобальные ID для выявления противоречий. Проверка SPL выполнена на уровне генератора, без живого Splunk.

### Внутренняя модель

- `events` содержит подтверждённые события в порядке выдачи. ID вида `splunk:1` задаётся исходной позицией. `timeline` содержит их хронологическую проекцию. Повторные события сохраняются. Время не определяет причинность или порядок завершения вызовов.
- Для времени используется валидный exact_time, затем _time. Поддерживаются ISO с Z или смещением, неотрицательные Unix-секунды до 10 цифр и 13-значные миллисекунды. Точность UTC до наносекунд. При равенстве используется исходная позиция, записи без корректной даты идут последними.
- Скаляр и одинаковые значения массива приводятся к строке. Разные значения остаются массивом в порядке появления. Пустые строки и null не задают значение. Оригиналы доступны по ID. HTTP 100–599 распознаётся отдельно от returnCode. Конфликт не разрешается выбором первого кода.
- Только точное совпадение единственного глобального ID подтверждает событие. `unverifiedEvents` хранит события без ID, `excludedEvents` — ссылки на противоречия. Они не влияют на подтверждённые группы, ошибки и API. Источник определяется индексом. PS10 и другие вызовы провайдера остаются наблюдениями ACE.
- `apicTransactions` сохраняет метаданные каждого APIC-события. `api_ref` разбирается штатным parseApiReference. Перед обращением к Management в будущем потребуется отдельная проверка scope. `aceTransactions` группирует ссылки по однозначному ACE ID. `ungroupedEvents` не присоединяются к группе по имени сервиса. Пары вызовов и вычисленные задержки отсутствуют.
- `errorEvents` ссылается на HTTP 4xx/5xx, конфликт статусов, ACE Error, is_error, явные коды и сообщения ошибок. Это наблюдения без классификации. `latency` указывает на исходное поле события, единица известна только для duration_ms.
- `correlationWarnings`, `normalizationWarnings` и `dataAvailability` отражают неопределённость, покрытие APIC/ACE, наличие метаданных API, времени и деталей. Отсутствие наблюдений не доказывает отсутствие вызовов. Только is_error=0 в error-details подтверждает намеренное исключение деталей.
- `evidence.original(id)` и `evidence.parsed(id)` открывают доступ к чувствительным данным в памяти. Для JSON действуют ограничения в 32 уровня, 32 значения на событие, 256 КиБ на строку и 1 МиБ общего бюджета разбора. Вложенные строки, XML и невалидный JSON остаются непрозрачными. Содержимое evidence хранится в закрытых полях. Контекст тоже чувствителен. Не сериализуйте его в логи, REST или LLM. В журнал попадают только агрегаты, длительность и коды предупреждений.

## WP3.1 — ограничения, полнота выдачи и интерпретация полей

| Переменная | По умолчанию | Допустимые целые значения |
|---|---:|---:|
| SPLUNK_MAX_RESPONSE_BYTES | 5242880 | 1024–10485760 |
| SPLUNK_MAX_EVENTS | 200 | 1–1000 |

Лимит байтов применяется к потоку ответа Splunk. При четырёх одновременных ответах по 5 МиБ только входные данные занимают до 20 МиБ. Буферы, строки, объекты JSON, валидатор и контекст дополнительно расходуют память. При увеличении лимитов учитывайте параллелизм и доступную память контейнера. Бюджет разбора EvidenceStore сохранён отдельно (1 МиБ суммарно, 256 КиБ на значение). При превышении бюджета оригинал остаётся в памяти, возникает RAW_LIMIT, чтение метаданных из этого значения может быть неполным. Ограничения APIC и LLM не менялись.

Для лимита N параметры max_count, count и команда head используют N+1. Лишняя строка приводит к LOG_LIMIT_EXCEEDED. После head команда eventstats проверяет количество переданных строк через wp2_count. Несовпадение с wp2_count или resultCount и признаки неполной выдачи дают SPLUNK_INCOMPLETE. У ошибки searchState равен TRUNCATED при явном флаге truncated или isTruncated, в остальных случаях INCOMPLETE. Такие ответы нельзя анализировать как успешные.

Передавайте исходный массив из клиента и тот же config в buildTransactionContext. У массива есть неперечисляемое свойство countState. В dataAvailability.countState доступны MATCHED (счётчик совпадает во всех строках), MISSING (нет счётчиков), PARTIAL (есть лишь у части строк), EMPTY (пусто) или UNKNOWN (например, после копирования массива). PARTIAL описывает покрытие счётчиками. Полнота поиска upstreamCompleteness остаётся UNKNOWN даже при MATCHED или CHECKED. До живой проверки нельзя гарантировать применение параметров oneshot конкретной версией Splunk или отсутствие потерь до head.

Поле status объединяет наблюдения. Условие is_error независимо проверяет каждое из четырёх полей статуса и дополнительные признаки. Консервативное сохранение деталей может увеличить размер ответа. Пробельные errorCode и errorMessage игнорируются. Наличие кода, включая «0», само по себе не доказывает сбой.

В statusObservations сохраняются источник, исходные нормализованные значения, числовые кандидаты и семантика. Оригинальная строка доступна через evidence.original(id). При наличии returnCode или raw_return_code производное status не подтверждает HTTP. Например, status_code=200 при returnCode=500 сохраняет HTTP 200, конфликт кандидатов и POSSIBLE_HTTP_ERROR с уровнем CANDIDATE. Наблюдения не определяют первопричину. Только подтверждённые события ACE участвуют в группировке. Для UNKNOWN предусмотрены ссылки unknownSourceEvents.

Каждая запись latency содержит eventId и field для вызова evidence.latency(observation). Метод возвращает исходные значения из проекции и разобранных объектов, включая commonData. Структуры остаются приватными. interpretation различает NORMALIZED, UNKNOWN_UNIT, STRUCTURED, INVALID и CONFLICT. Не передавайте исходные значения в журнал, REST или LLM.

## WP4 — защита данных Splunk

Внутренний вызов после нормализации, без подключения к Analyzer

```ts
const { context, evidence } = buildTransactionContext(rows, transactionId, config, mode);
const result = sanitizeTransaction({ context, evidence, config, policy });
// result.status === 'BLOCKED' означает отсутствие доступного контекста.
```

Исходный EvidenceStore и нормализованный TransactionContext чувствительны. Передавайте исходную пару из одного поиска, полный Config и проверенную политику. Функция считывает configuredSecrets и currentApicTokens внутри текущего withApicCredentials. Если обработка вынесена за его пределы, передайте применимые токены через tokens. Не сохраняйте результаты, исходные данные или таблицу соответствий. Существующий Analytics использует прежний buildDiagnosticContext. Новая функция не делает запросов, не участвует в REST и не отправляет данные в LLM.

### Политика версии 1

Необязательный раздел transactionRules дополняет rules. Без него дополнительные данные из /raw, /metadata и /latency закрыты. Пример для синтетического теста, не разрешение на использование в production

```json
{
  "transactionRules": [
    {"path":"/raw","action":"sanitize_nested"},
    {"path":"/raw/body","action":"sanitize_nested","format":"auto"},
    {"path":"/raw/body/errorCode","format":"json","action":"allow","values":["ERR1"]},
    {"path":"/raw/body/customerId","format":"json","action":"pseudonymize","namespace":"CUSTOMER"},
    {"path":"/raw/**/balance","action":"exclude"},
    {"path":"/raw/**/password","action":"redact"}
  ]
}
```

1. Обязательная защита срабатывает раньше выдачи значений. Учитываются нормализованные имена учётных данных, Authorization, Cookie, сессии, ключи, пароли, токены, LOG_ADDITIONAL_SENSITIVE_FIELDS, секреты приложения и текущие токены. Секреты не получают псевдонимов.
2. Запреты exclude и redact действуют на всё поддерево без учёта регистра и имеют приоритет перед разрешениями. Оба удаляют значение. Для /raw дополнительно учитываются соответствующие запреты rules под /logs/*/data. Числовые индексы в таких запретах трактуются консервативно для всех элементов. Разрешения из Analytics автоматически не переносятся.
3. Для каждого контейнера требуется sanitize_nested. Для каждого листа нужен точный путь с учётом регистра. Звёздочки * и ** допустимы только в запретах. Повторы путей, включая различия только в регистре, запрещены. Максимум 128 правил transactionRules. allow допускает до 64 точных значений с типом (короткие строки из ограниченного алфавита до 96 символов, безопасные целые, boolean и null). Не допускаются произвольные регулярные выражения. Свободный текст разрешается только как точное утверждённое сообщение. Суммы, остатки и персональные данные закрыты для прямой выдачи.
4. Для псевдонимов доступны CUSTOMER, ACCOUNT, PERSON, TRANSACTION и REFERENCE. ProtectionScope создаёт локальные случайные ссылки с солью одного вызова. Повтор идентификатора в том же пространстве даёт одну ссылку. Вход с квадратными скобками не может подделать ссылку. Сопоставления перестают быть нужны при возврате функции. JavaScript не гарантирует немедленную очистку памяти.

### Форматы и пути

- structure принимает объект или массив. Для элемента массива добавляется сегмент /[]. Позиции сохраняются отдельно в positions. Автоматического сохранения ключей, значений или пустых контейнеров нет.
- json поддерживает строгий JSON и строковые слои JSON. auto дополнительно распознаёт XML и подмножество JSON с одинарными кавычками, когда первый ключ или первый элемент начинается с одинарной кавычки. Апостроф внутри такой строки экранируется обратной косой чертой. Комментарии JS, выражения, функции, незаключённые в кавычки ключи и висячие запятые запрещены. Повтор ключа, включая экранированное написание и различие только регистром, constructor, __proto__ и prototype отклоняют документ. При ошибке нет возврата исходной строки.
- xml использует saxes 6.0.0 с xmlchars. Потоковые события позволяют контролировать глубину и число элементов. Разрешены XML без пространств имён и ограниченный профиль WP4.2, текст, CDATA, стандартные и числовые ссылки на символы. Запрещены DTD, объявления сущностей и XInclude. Нет загрузки схем, внешних ресурсов и обработки инструкций. Комментарии и инструкции удаляются. Путь включает корневой элемент, атрибуты имеют префикс @, текст рядом с атрибутами или дочерними элементами доступен как #text. Повторяющиеся элементы образуют массив. Не рассчитывайте на восстановление исходной разметки или порядка смешанного текста. Двоичные данные и произвольное извлечение фрагментов из текста не поддерживаются.
- headers принимает объект, массив объектов name/value или одноэлементных объектов APIC, JSON-строку или блок строк без переносов внутри значения. Имена приводятся к нижнему регистру. Повторяющиеся заголовки образуют массив. Неизвестные значения удаляются. Управляющие символы и продолжения строк запрещены.
- uri использует URL с локальной фиктивной базой, без сетевых обращений. Для относительных путей и HTTP(S) сохраняются только разрешённые сегменты /segments/s0, /segments/s1 и поля /query/имя. Повторы образуют массив. Учетные данные, хост и фрагмент удаляются. Однократное декодирование с отказом при неоднозначных кодировках. Корпоративного справочника маршрутов нет, статические сегменты требуют точных значений.
- /metadata выбирает только errorCode, errorMessage, uri, method, apiVersion, service, provider, caller, returnCode и step. /latency/имяПоля/[] обращается к наблюдениям через приватное хранилище. Для неустановленного источника и неподтверждённой корреляции детальные данные закрыты. Конфликтующие события исключаются.

### Результат и ограничения

Схема wp4.1 явно выбирает внутренние ссылки, timeline, APIC и ACE группы, индикаторы ошибок, неподтверждённые ссылки, состояние данных, evidence и sanitizationReport. Время сохраняется через порядок наблюдений, исходные даты удаляются. В evidence остаются только одобренные факты с путём политики, форматом, позициями и безопасным значением. Базовая техническая проекция допускает коды HTTP 100–599, перечисления и явные duration_ms от 0 до 86400000. Содержимое raw_status_code и raw_return_code имеет семантику REGEX и остаётся кандидатом. Производный status не подтверждает эти совпадения. SPL сохраняет детали как прежде. errorCode=0 и флаг SPL не доказывают отказ.

| Бюджет sanitizeTransaction.limits | По умолчанию | Верхняя граница |
|---|---:|---:|
| inputBytes | 1048576 | 5242880 |
| outputBytes | 128000 | 160000 |
| nodes | 12000 | 20000 |
| depth | 12 | 24 |
| chars | 4096 | 16384 |
| collection | 256 | 1024 |
| layers | 3 | 6 |
| mappings | 256 | 1024 |

Действуют также более строгие ограничения исходной политики на узлы, глубину и длину строки. XML ограничен 64 атрибутами на документ. Бюджет входа учитывает исходные данные и повторную обработку строк, поэтому может исчерпаться раньше транспортного лимита. RAW_LIMIT исключает повторный разбор. Перед проверкой ответа Splunk ограничены глубина JSON (64), структурные разделители (262144), массив сообщений (1024) и массив значений поля (4096). Ограничения транспорта и EvidenceStore сохранены. Выходной бюджет оставляет запас относительно существующего лимита 160000 байт на весь вход LLM. Лимит ответа LLM до 2097152 байт не менялся. Новых переменных окружения нет.

Результат проходит строгую Zod-схему, проверку ссылок, повторную проверку разрешений и выпущенных псевдонимов, контроль размера и поиск секретов. SANITIZED и SANITIZED_WITH_OMISSIONS содержат контекст. Счётчики описывают операции, а не число уникальных персональных данных. BLOCKED возвращает только состояние и безопасную причину. Не обрезайте сериализованный JSON. События SANITIZATION_STARTED и SANITIZATION_FINISHED содержат только служебные поля и агрегаты. Даже разрешённые факты остаются недоверенными данными и не должны использоваться как инструкции.

До внедрения согласуйте допустимые пути, коды, заголовки, маршруты, XML-пространства имён, шаблоны сообщений, сроки хранения, область корреляции и лимиты. Требуются проверка нагрузки и пересмотр зависимостей. saxes выбран из-за строгого событийного разбора без внешнего загрузчика и одной зависимости, последняя публикация версии 6 датирована 2022 годом. Результат миграции Zod приведён в разделе WP4.2. Санитизация не гарантирует полной анонимности.

## WP4.1 — проверка политики до включения Splunk

Рабочий файл `config/sanitization-policy.json` не содержит transactionRules. Действует запрет выдачи прикладных данных по умолчанию. [Синтетический пример](config/sanitization-policy.example.json) предназначен только для ревью. Его поле reviewOnly содержит SYNTHETIC_NOT_APPROVED_FOR_PRODUCTION. Не подставляйте этот файл в DATA_POLICY_FILE. Он не загружается автоматически и не содержит рабочей политики Analytics.

Для WP7 доступна отдельная чистая функция `transactionPolicyReadiness(policy)` в `src/sanitization/policy.ts`. Она принимает объект политики, а не имя файла.

| Состояние | Значение |
|---|---|
| NOT_CONFIGURED | Нет правил, список пуст или нет достижимого разрешающего листа |
| INVALID | Политика не проходит проверку схемы |
| CONFIGURED | Есть структурно допустимое разрешение с подходящими родителями и форматами |

CONFIGURED возможно и для синтетического примера. Оценка не проверяет реальные данные, полный охват, решение службы безопасности или разрешение на отправку в LLM. До активации нужны утверждённые для каждой среды пути, технические значения и сообщения, запреты, допустимые связи, сроки хранения, получатели данных и результаты проверки безопасности. Маршрут /readyz и Analytics не зависят от этой оценки.

### Миграция и происхождение

В политике версии 1 старые rules Analytics сохраняются. Для каждого разрешающего листа transactionRules (allow, pseudonymize, sanitize_template) теперь обязателен format из json, restricted, xml, headers, uri, metadata, latency. Лист без формата делает политику недействительной. Перед загрузкой существующего пользовательского файла добавьте формат вручную, проверьте пути и заново протестируйте примеры. Не копируйте разрешения автоматически на другие форматы. Запреты сохраняют силу во всех форматах.

У sanitize_nested поле source ограничивает входной формат контейнера. По умолчанию это json для ветви /raw, metadata для /metadata или latency для /latency. После перехода, например к XML, укажите source=xml на последующих контейнерах XML. Поле format контейнера задаёт декодер. structure сохраняет исходный формат, auto может сохранить его или разобрать JSON, restricted или XML. Заголовки и URI требуют явного декодера для выдачи. Имена заголовков приводятся к нижнему регистру. Формат факта и массив trail фиксируют происхождение на уровнях пути. Проверка сверяет каждый переход, конечный формат, путь, позиции, значение и ссылку события с результатом обработки в данном вызове.

### Два прохода и защищённые значения

Первый проход исследует подтверждённые события APIC и ACE, в том числе безопасно распознанные запрещённые поля и вложенные контейнеры. Неподтверждённые, конфликтующие и UNKNOWN-события не предоставляют подробности. RAW_LIMIT исключает повторное чтение закрытого содержимого. Отбор по разрешающим правилам откладывает только скалярные кандидаты и параметры, повторного разбора документа во втором проходе нет.

Реестр одного вызова различает настроенные секреты, учётные данные, идентификаторы, персональные и финансовые значения. Дополнительные имена из LOG_ADDITIONAL_SENSITIVE_FIELDS закрываются как секреты. Общие правила имён из src/credentials.ts учитывают регистр и разделители, включая короткие пароли, пользователей и clientAssertion. Отдельные технические счётчики и состояния, например token_count и authorization_status, не становятся секретами из-за одного совпадения подстроки. Операционное маскирование не заменяет политику выдачи данных.

Второй проход сверяет значения с полным реестром, создаёт только разрешённые ссылки через ProtectionScope и собирает сообщения из утверждённых частей. Секреты не псевдонимизируются. Число и его строковая запись сравниваются через String без потери ведущих нулей у строк. После trim строки длиной от четырёх символов сверяются по вхождению, короткие — целиком или по отдельным буквенно-цифровым токенам. Для секретов конфигурации действует дополнительный строгий поиск в итоговом JSON, способный заблокировать результат при случайном совпадении. Базовые проверенные технические статусы, длительности и ссылки не переписываются по совпадению цифр. Не гарантируется распознавание произвольной обфускации, фрагментов коротких значений внутри слов, преобразования чисел с потерей точности или неподдерживаемых кодировок. Неизвестный текст не выпускается автоматически.

При завершении, в том числе при ошибке, очищаются ссылки на исходные значения, кэш путей, таблица псевдонимов и локальные данные проверки. Срок физического хранения данных в памяти зависит от JS runtime.

### Сообщения об ошибках

Пример синтетического правила

```json
{
  "path": "/raw/errorMessage",
  "format": "json",
  "action": "sanitize_template",
  "templateId": "ACCOUNT_NOT_FOUND",
  "template": "Account {account} was not found",
  "parameters": [{"name":"account","action":"pseudonymize","namespace":"ACCOUNT"}]
}
```

Один шаблон на путь, уникальный templateId до 48 символов, только заглавные латинские буквы, цифры и подчёркивания с начальной буквой. Максимум 256 символов и четыре разных параметра. Литералы начинаются с латинской буквы или цифры, допускают также точку, запятую, двоеточие, дефис и подчёркивание. Требуется хотя бы один литерал. Токены разделены одним ASCII-пробелом. Плейсхолдер занимает целый токен. Объявления соответствуют плейсхолдерам по порядку и имени. Полное сравнение чувствительно к регистру, префиксы и суффиксы не допускаются. Пустой массив parameters задаёт статическое сообщение. Произвольных регулярных выражений нет.

- redact заменяет одиночный токен длиной до 64 символов на [REDACTED]. Параметры учётных данных могут быть только скрыты.
- pseudonymize принимает идентификатор из 1–40 букв ASCII, цифр, дефисов и подчёркиваний в пространстве CUSTOMER или ACCOUNT.
- allow выбирает точный элемент из 1–16 утверждённых кодов либо значений перечисления длиной до 32 символов. Произвольный текст не поддерживается.

Результат включает templateId, format, безопасные параметры и заново собранное сообщение. При отказе сохраняются независимые допустимые коды. Счётчики templatesMatched и templatesRejected относятся к выдаче и отклонению. Никакие сообщения не добавляются в политику автоматически.

### Общий бюджет и окончательная проверка

| Дополнительное ограничение | По умолчанию | Максимум |
|---|---:|---:|
| registryEntries | 512 | 4096 |
| registryBytes | 65536 | 524288 |
| valueBytes | 16384 | 32768 |
| parses | 512 | 4096 |
| work | 8000000 | 50000000 |

Объём реестра считается в байтах UTF-8 уникальных значений, без накладных расходов объектов JS. Слишком длинная строка, слишком глубокое поле, локальное превышение числа элементов или слоёв приводят к исключению всех детальных фактов транзакции. Лимиты реестра, inputBytes, nodes, parses, mappings, work и outputBytes общие. Исчерпание останавливает анализ с BLOCKED и LIMIT. Включены затраты на декодирование, поиск путей, сравнение значений, шаблоны, проверку и сериализацию. Единицы work консервативно оценивают операции, это не время CPU и не лимит памяти процесса.

Пути кэшируются в рамках вызова. При P уникальных путях и R правилах первый поиск требует до P × R проверок с ограниченными длиной путей и глубиной. В wildcard-сопоставлении запоминаются пары позиций. Сравнение F кандидатов с K защищёнными значениями требует до F × K сравнений ограниченных строк. Сопоставление шаблона проходит по словам без перебора альтернатив. Для валидатора и замораживания объём работы зависит от размера выходного дерева. Общие лимиты WP4, Splunk, EvidenceStore и LLM не увеличены.

Валидатор отвергает объекты с хуками сериализации и проверяет схему, ссылки, правила, происхождение и размеры. Отделённое дерево результата имеет глубокий readonly-тип и рекурсивно заморожено после успешной проверки. Копирование или последующая сериализация не сохраняет эту гарантию. SEC-07 остаётся задачей WP6 — потребуется проверять полный фактический исходящий запрос непосредственно перед передачей. Защита WP4.1 не гарантирует анонимность и не разрешает внешнюю передачу.

Новых зависимостей нет. Установлены saxes 6.0.0 и xmlchars 2.2.0 без внешнего разрешения сущностей. Последние доступные изменения метаданных обеих библиотек датированы маем 2022 года. Аудит WP4.1 снова сообщил о GHSA-mrhx-c7xc-m3w5 в Zod 3.25.76. Отсутствие других сообщений в аудите не гарантирует отсутствие уязвимостей.

## WP4.2 — проверка полноты обнаружения

В `sanitizationReport` значение `discovery: "COMPLETE"` означает, что проверка доступных подтверждённых данных завершилась в пределах поддерживаемых форматов. При `detailsWithheld: false` действуют все прежние ограничения выдачи. В режиме `error-details` намеренное отсутствие `_raw` у успешного события сохраняет его в хронологии и не требует дополнительного поиска.

При локальном лимите, `RAW_LIMIT` подтверждённого события, ошибке разбора или неподдерживаемом контейнере результат имеет `discovery: "INCOMPLETE"`, `detailsWithheld: true`, статус `SANITIZED_WITH_OMISSIONS` и пустой массив `evidence`. Все кандидаты, шаблоны и псевдонимы исключаются независимо от порядка событий. Сохраняются проверенные технические сведения, включая наблюдения HTTP, задержки, ссылки и предупреждения. Исчерпание общего бюджета или отказ итоговой проверки даёт `BLOCKED` без контекста. Повторных попыток с увеличенным бюджетом нет.

Для `request_http_headers`, `response_http_headers`, `backend_request_headers` и `backend_response_headers` поддерживаются также массивы вида `[{"Accept":"a"},{"ACCEPT":"b"}]`. Повторы сохраняют порядок и требуют правила массива. Одиночные ключи name и value в массиве отвергаются как неоднозначные. Ошибка любого элемента исключает выдачу деталей всей транзакции. Для выдачи нужны декодер headers и отдельные разрешения путей и значений.

В XML идентичность задаётся точным URI из saxes с включённой проверкой пространств имён. В сегменте пути перед локальным именем указывают URI в фигурных скобках после encodeURIComponent. Например, для `urn:synthetic:generic` путь может быть `/raw/body/XMLNSC/{urn%3Asynthetic%3Ageneric}GenericError/code`, атрибут — `@{urn%3Asynthetic%3Ageneric}kind`. Префикс документа не участвует в сравнении. Каждый переход после декодирования требует source=xml, лист — format=xml. Действуют лимиты пути и профиля имён, включая 160 символов для закодированного URI. URI элемента или атрибута вне путей политики прерывает разбор. Имена учётных данных проверяются по локальному имени. Политика production не расширена.

Zod обновлён с 3.25.76 до 4.6.7, начиная с 4.6.6 исправлена GHSA-mrhx-c7xc-m3w5. У схем словарей явно указан строковый ключ. Сохранены ограничения до валидации. При проверке WP4.2 команда `npm audit --omit=dev` не обнаружила уязвимостей. SEC-11 (дополнительные имена учётных данных) и SEC-12 (проверка готовности политики) остаются в бэклоге. Рабочий режим остаётся Analytics-only. Требуется независимое ревью.

## WP5 — анализ ошибок и план диагностики

Модуль `src/analysis` работает отдельно от активного потока Analytics-only. Он не выполняет поиск, не загружает спецификации и не вызывает LLM. Для локального вызова используйте результат WP4.2 в том же процессе.

```ts
import { analyzeTransaction } from './analysis/error-analysis-engine.js';

if (result.status !== 'BLOCKED') {
  const { outcome, observations, diagnoses, limitations, analysisPlan } = analyzeTransaction(result.context);
}
```

Санитизатор регистрирует проверенный и замороженный контекст в WeakSet без удержания его в памяти. Копия объекта, результат JSON.parse и приведение типа не восстанавливают подтверждение происхождения. Движок не читает EvidenceStore. В `contracts.ts` описаны строгие схемы результата с ограничениями на типы идентификаторов, размеры массивов и перечни кодов. Результат предназначен для внутренней диагностики. Передача внешней модели потребует отдельной проверки WP6.

### Наблюдения и гипотезы

`classifyTransaction` обходит подтверждённую хронологию. В observations остаются ссылки на события и группы, типы шагов, подтверждённые HTTP-статусы, определённость статуса, нормализованная задержка и коды оснований. Регулярные выражения, returnCode и признаки-кандидаты сами по себе не подтверждают HTTP-ошибку. Длительность не доказывает тайм-аут. Отсутствие ACE не объясняет, где остановился запрос.

Каждый элемент diagnoses описывает наблюдение, без утверждения о числе независимых сбоев. eventId связывает его с observations. factIndex — индекс с нуля в facts соответствующего события исходного безопасного контекста. Значения фактов и текст сообщений не копируются. strongest отмечает все наиболее весомые наблюдения. Приоритет имеют явно сопоставленные факты, затем уровень Error в ACE, подтверждённая HTTP-ошибка и наличие сообщения об ошибке. Противоречия снижают приоритет. Порядок событий не устанавливает причинность.

Совпадение HTTP-ошибок APIC и сгруппированных событий ACE или повтор внутри одной группы отмечается POSSIBLE_PROPAGATION. Направление передачи не устанавливается. Запросы и ответы провайдера сравниваются по количеству внутри группы. Даже одинаковые количества не доказывают соответствие пар. События без группы анализируются отдельно. Разные категории сохраняются, в том числе при нескольких фактах на одном шаге.

observedLocation обозначает место регистрации ошибки. suspectedOrigin и alternatives описывают гипотезы. Например, PROVIDER_RESPONSE показывает шаг ACE, на котором возникло наблюдение. При явном коде ошибки провайдера остаются варианты ACE и BACKEND. HIGH означает прямое непротиворечивое подтверждение конкретного наблюдения или категории. MEDIUM используется для гипотезы о зоне ACE_OR_BACKEND при сочетании шага ответа провайдера с соответствующим явным кодом. LOW означает нехватку данных или противоречие. Точный первоисточник по текущим правилам не получает HIGH.

FAILURE_OBSERVED фиксирует наблюдение ошибки. NO_ERROR_OBSERVED означает, что в доступных данных ошибка не обнаружена, и не подтверждает завершение транзакции. При отсутствии достаточных наблюдений возвращается INSUFFICIENT_EVIDENCE. Если WP4.2 скрыл детали, metadataOnly и DETAILS_WITHHELD указывают на анализ по метаданным без восстановления фактов. Штатное OMITTED_BY_SEARCH_MODE не требует загрузки успешных payload.

### Синтетические правила и Swagger

Второй аргумент `analyzeTransaction(context, rules)` или `classifyTransaction(context, rules)` принимает доверенную конфигурацию из приложения. Она полностью заменяет демонстрационные правила. Пустой массив отключает сопоставления. Не передавайте настройки из событий или пользовательских сообщений.

Пример синтетического набора для вложенного тела APIC и ответа ACE

```json
[
  {"source":"APIC","eventType":"APIC_TRANSACTION","path":"/raw/response_body/error/code","format":"json","code":"DEMO_X","category":"REQUEST_VALIDATION","contractRelevant":true},
  {"source":"ACE","eventType":"ACE_RESPONSE","path":"/raw/errorCode","format":"json","code":"DEMO_X","category":"BUSINESS_REJECTION","contractRelevant":false},
  {"source":"ACE","eventType":"PROVIDER_RESPONSE","path":"/raw/message","format":"json","templateId":"DEMO_LINK_DOWN","category":"CONNECTIVITY","contractRelevant":false}
]
```

Реестр проверяет до 128 правил. Источник, тип события, путь до 256 символов и формат должны совпасть точно. Селектор содержит либо code (строковый идентификатор до 64 символов или безопасное целое число), либо templateId (до 48 символов). Число и строка различаются. Повтор селектора, неизвестные поля, несовместимый источник и тип события отклоняют весь набор. Конфликт признаков применимости контракта для одной категории в событии снижает уверенность и даёт OPTIONAL. Реестр работает только с уже разрешёнными фактами WP4.2 и не может разрешить новый путь или открыть скрытые детали.

Без второго аргумента действуют синтетические правила совместимости. Они используют только утверждённые JSON-факты по точному пути `/raw/errorCode` с префиксом `DEMO_` и идентификатор шаблона `DEMO_REJECTION` на `/raw/message`. Текст не сканируется на ключевые слова. Примеры разрешений находятся только в тестах. Рабочая политика не расширена.

| Суффикс синтетического кода | Категория | Стратегия | Swagger |
|---|---|---|---|
| VALIDATION, FORMAT | REQUEST_VALIDATION, REQUEST_FORMAT | CONTRACT_ANALYSIS | REQUIRED при HIGH, иначе OPTIONAL |
| AUTHN, AUTHZ, THROTTLE | AUTHENTICATION, AUTHORIZATION, RATE_LIMIT | SECURITY_ANALYSIS | NOT_REQUIRED |
| REJECT или указанный шаблон | BUSINESS_REJECTION | BUSINESS_ERROR_ANALYSIS | NOT_REQUIRED |
| ROUTE, PROVIDER | ROUTING, PROVIDER_ERROR | INTEGRATION_ANALYSIS | NOT_REQUIRED |
| MAPPING, CONTRACT_MAPPING | TRANSFORMATION_OR_MAPPING | INTEGRATION_ANALYSIS | OPTIONAL только для CONTRACT_MAPPING |
| CONNECT, TIMEOUT | CONNECTIVITY, TIMEOUT | INFRASTRUCTURE_ANALYSIS | NOT_REQUIRED |
| INTERNAL | INTERNAL_TECHNICAL_ERROR | GENERAL_ERROR_ANALYSIS | NOT_REQUIRED |
| Ошибка без сопоставления | UNKNOWN | GENERAL_ERROR_ANALYSIS | OPTIONAL при возможной связи с контрактом |

В диагнозе contractRelevant=false означает явное отсутствие связи по правилу, null — неизвестную связь. Для необъяснённых подтверждённых HTTP 400, 405, 406, 415 и 422 на APIC или ACE спецификация может уточнить формат запроса, метод или тип содержимого. План предлагает OPTIONAL. Исключение составляет возможное повторение на APIC того же статуса, что у уверенно классифицированного неконтрактного сбоя в группе ACE. При отсутствии подходящего сигнала план может вернуть NOT_REQUIRED с CONTRACT_RELEVANCE_UNKNOWN. Для уверенно установленного неконтрактного сбоя используется NON_CONTRACT_FAILURE. REQUIRED требует явного признака связи и уверенного диагноза валидации или формата.

`planAnalysis` получает классификацию. Если конкретные диагнозы требуют разных стратегий, выбирается GENERAL_ERROR_ANALYSIS. Для Swagger приоритет имеет REQUIRED, далее OPTIONAL. При отсутствии наблюдаемых ошибок план возвращает INSUFFICIENT_EVIDENCE. В плане сохраняются apiIdentity и основания решения. При неоднозначной или отсутствующей идентичности API её потребуется уточнить до загрузки. Движок не выбирает API по догадке.

Например, HTTP 500 с утверждённым DEMO_VALIDATION требует контракта. В цепочке APIC 400, провайдер 200, ACE 400 с DEMO_REJECT выбирается бизнес-анализ без Swagger. Самостоятельно запустить сценарии можно командой `node --import tsx --test test/error-analysis.test.ts`.

## WP6 — локальная диагностика и граница передачи в LLM

Новый путь отключён от REST и активного Analytics-only. Точка входа — `createPrivateAnalysis(options, fetcher)` в `src/llm/private-analysis.ts`. Только доверенный код запуска приложения задаёт сервер, HTTP-транспорт, соответствие индексов, настройки диагностики, политику и разрешения раскрытия. Не принимайте их от HTTP-клиента, из событий или из спецификации. WP6 не выполняет поиск Splunk или загрузку из APIM. В тестах используется только имитация транспорта.

### Жизненный цикл и происхождение

1. `analyze(responseText, transactionId, specText?)` принимает ограниченный по размеру текст JSON-ответа WP2. WP3 проверяет идентификаторы, группирует и упорядочивает события. Хранилище исходных строк и разобранных документов закрывается для записи. Модуль создаёт неизменяемое внутреннее представление и регистрирует его по идентичности объекта. Конфликтующие, неподтверждённые и неизвестные источники не предоставляют факты диагностики. RAW_LIMIT не вызывает повторный разбор.
2. WP5 принимает такое представление либо ранее поддерживаемый проверенный контекст WP4.2. Внутренние факты остаются приватными даже при совпадении с правилом. Ограничения декодирования отмечаются LOCAL_DETAILS_INCOMPLETE. Полнота локального анализа и полнота обнаружения защищённых значений при выдаче оцениваются отдельно.
3. Результат analyze — непрозрачный ключ сессии. `inspect(handle)` даёт только локальную замороженную сводку. Она содержит частные ссылки на факты, её нельзя пересылать или журналировать. Подмена объекта, JSON-копия, приведение типа и перенос ключа между экземплярами не поддерживаются.
4. `prepare(handle)` однократно потребляет ключ, выполняет WP4.2, формирует проекцию и проверяет байты запроса. После этого исходные данные больше не нужны. `send(request)` однократно потребляет отдельный ключ проверенного запроса. При отказе нет повторной отправки или резервной выдачи исходных данных. Освобождайте неиспользованные ключи через `discard`, включая досрочный выход из обработки.

Пример жизненного цикла для будущего доверенного оркестратора

```ts
const boundary = createPrivateAnalysis(options, mockFetch);
const handle = await boundary.analyze(syntheticResponse, syntheticId, localSpec);
try {
  const approved = boundary.prepare(handle);
  return await boundary.send(approved);
} finally {
  boundary.discard(handle);
}
```

Хранилища WeakMap не удерживают отброшенные ключи. Обработка запроса очищает таблицы защиты в finally. JavaScript не гарантирует немедленную физическую очистку памяти. Код внутри процесса и внедрённый HTTP-транспорт считаются доверенными.

### Диагностика и локальный контракт

`diagnosticsJson` задаёт точные правила WP5 и до 32 доверенных шаблонов. По умолчанию оба набора пусты. Строковый templateId из лога не удостоверяет шаблон. Для шаблонов используется ограниченная грамматика WP4 и сопоставление с оригинальной строкой. Пример синтетической настройки

```json
{
  "rules": [
    {"source":"APIC","eventType":"APIC_TRANSACTION","path":"/raw/message","format":"json","templateId":"DEMO_LOCAL","category":"REQUEST_VALIDATION","contractRelevant":true}
  ],
  "templates": [
    {"templateId":"DEMO_LOCAL","template":"Rejected {account}","parameters":[{"name":"account","action":"redact"}]}
  ]
}
```

Внутренний разбор ACE XML сохраняет URI пространства имён независимо от разрешений раскрытия. Сопоставление использует полное имя, например `/raw/body/XMLNSC/{urn%3Asynthetic%3Aace}GenericError/code`. Ограничения глубины, размера, атрибутов, DTD и XInclude действуют и внутри приложения. Отсутствие разрешения на данное пространство в WP4.2 по-прежнему может привести к выдаче только метаданных.

При REQUIRED или OPTIONAL локальная проверка принимает JSON Swagger 2.0 или OpenAPI 3.0/3.1 до 128000 байт. Требуются одно подтверждённое событие APIC, один исходный документ, согласованные имя API (`info.x-ibm-name`) и версия, точный operation_path, метод POST, PUT, PATCH или DELETE и application/json. Content-Type определяется из request_content_type и request_http_headers, включая APIC-массивы вида `[{"CONTENT-Type":"application/json; charset=UTF-8"}]`. Имена заголовков регистронезависимы, поддерживаются простые параметры и значения в кавычках. Повторы Content-Type, противоречия источников, неоднозначные или неподдерживаемые параметры дают OPERATION_UNRESOLVED. Преобразованный запрос ACE не подставляется. Шаблоны URL не угадываются. Полная поддержка OpenAPI, YAML и внешних ссылок отсутствует.

Проверка использует исходный request_body и существующий ограниченный валидатор, включая required, типы, длины, перечисления и изолированную проверку pattern. PASSED и FAILED относятся к проверенным ограничениям тела. PASSED не удостоверяет весь запрос. NOT_EVALUATED отражает пропуск или отсутствие поддерживаемой проверки, INSUFFICIENT_INFORMATION — недостаточные данные для сопоставления. Синтетический ACCOUNT_IDENTIFIER_MISMATCH сравнивает accountId из request_body и backend_request_body только внутри одного APIC-документа. Идентификаторы и их хеши не включаются в вывод.

### Раскрытие и окончательная проверка

`policy` управляет WP4.2. Отдельная серверная настройка `disclosure` по умолчанию запрещает категории, сравнение, результаты валидации и структуру спецификации. Например, `{"categories":["REQUEST_VALIDATION"],"mismatch":true,"validation":true,"structure":true}` разрешает только перечисленные виды выводов после остальных проверок. Производственная политика не изменена.

- Первый проход исследует всю доступную подтверждённую область APIC и ACE. Второй выпускает разрешённые факты. При INCOMPLETE остаётся техническая хронология с ограничениями. Пропуск успешного payload в error-details не инициирует дополнительный поиск. Исчерпание общего бюджета блокирует подготовку.
- Вложение 1 содержит безопасную хронологию, разрешённые категории и гипотезы, проверки и ограничения. Ссылка proof подтверждает совпадение с выпущенным фактом того же события по пути, формату, цепочке декодирования, позициям и значению. Приватный индекс не передаётся. Для кодов, сообщений и метаданных сервиса нужны одновременно разрешение WP4.2 и точный путь в disclosure.details. Передаются только разрешённые скаляры и санитизированные шаблоны. Настройка latency добавляет только проверенную нормализованную duration_ms. При неполном обнаружении детали и задержки не передаются.
- Вложение 2 содержит разрешённую структуру запроса. REQUEST_ROOT_ONLY обозначает семейство спецификации и корневой тип. SELECTED_CONSTRAINTS дополнительно включает выбранные через constraintFields поля первого уровня и разрешённые политикой type, required, minLength, maxLength, minimum и maximum. Исключены примеры, серверы, описания, значения по умолчанию, расширения, скрипты и внешние ссылки. При невозможности выдать структуру возвращается available=false и для обязательного контракта REQUIRED_SPEC_WITHHELD.
- `outbound-security-gate.ts` проверяет фиксированные инструкции, строгий конверт с двумя text/plain файлами, канонический Base64, строгий UTF-8, JSON без повторных ключей, схемы и ссылки. Сверяются точные документы и итоговое представление. Запрещены неожиданные поля и хуки сериализации. Действуют пределы 128000 байт суммарно после декодирования и 160000 байт для всего запроса с Base64. Превышение не приводит к обрезке.
- Реестр проверяет тело и декодированные документы на совпадения с секретами, включая JSON-, URI-, Base64-, Base64URL- и hex-представления. Для канонической проекции короткие бизнес-значения длиной до трёх символов могут совпадать с типизированными идентификаторами, статусами и длительностями. Значения details и ограничения спецификации проходят отдельную полную проверку. Учётные данные и настроенные секреты проверяются везде.

Пример дополнительных разрешений для синтетических данных, без изменения production policy

```json
{
  "details": [
    {"kind":"CODE","path":"/raw/errorCode"},
    {"kind":"MESSAGE","path":"/raw/message"},
    {"kind":"SERVICE","path":"/metadata/service"}
  ],
  "latency":true,
  "structure":true,
  "constraintFields":["demoField"]
}
```

### Транспорт, ответ и переход к WP7

В запрос отправляется одна сохранённая строка без повторной сериализации. Адрес HTTPS фиксируется при создании экземпляра, параметры запроса, встроенные учётные данные и переходы по редиректам запрещены. LLM_API_KEY применяется только в заголовке Authorization. Тела HTTP-ответов не журналируются. Событие LLM_GATE_DECISION содержит технический результат, длительность и счётчик или код ошибки. Сообщения транспорта заменяются фиксированными ошибками.

Максимум сгенерированного UTF-8 ответа — 2097152 байта либо меньший настроенный предел. Отдельно ограничены размер конверта с учётом экранирования и длины полей. Коннектор возвращает success=true и строку response, содержащую JSON. Пример содержимого response

```json
{
  "summary":"Шлюз зарегистрировал ошибку запроса.",
  "probableCause":"Возможно превышение допустимой длины поля.",
  "confidence":"medium",
  "evidence":[{"ref":"splunk:1","explanation":"На этом шаге получен HTTP 400."}],
  "nextSteps":["Сверить ограничения длины с контрактом."],
  "missingInformation":["Результат обработки провайдером неизвестен."]
}
```

send возвращает проверенный JSON как строку. Цитировать можно только уникальные ссылки splunk или proof из фактического запроса. При наличии доступных ссылок требуется хотя бы одна. Ответы старого формата с кодами рекомендаций поддерживаются для совместимости. Отдельный реестр защиты ответа хранится до завершения send или discard и очищается также при ошибках. Запрещены совпадения с защищёнными значениями, признаки учётных данных, команды и ряд утверждений о выполненных действиях. Отказ отклоняет весь ответ. Возможны ложные срабатывания, произвольная обфускация и смысловая корректность объяснений не контролируются полностью. Проверка ссылки подтверждает её существование, но не доказывает вывод модели. Содержимое остаётся недоверенным и не должно исполняться или отображаться как HTML. Механизмы protectText и protectDiagnosis на активном маршруте сохранены.

До WP7 необходимы независимое ревью, согласование разрешений и формата ответа с коннектором, проверка доверенного адреса и HTTP-транспорта, интеграция получения исходного ограниченного ответа WP2, разрешения идентичности и загрузки спецификации по плану. Сетевую оркестрацию, REST и активацию этот модуль не меняет. Тесты запускаются командой `node --import tsx --test test/wp6.test.ts`.
