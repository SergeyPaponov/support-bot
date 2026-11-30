# WP2: OpenShift deployment

Манифесты и Containerfile подготовлены на основе WP1 (`dff23c3`). В текущей ветке MCP server и transport удалены, Analytics поиск использует transaction-only contract и draft API document endpoint. LLM connector принимает два base64-файла и возвращает Markdown; sanitization и авторизация сохранены. Изменение публичного поля `diagnosis` на `analysis` описано ниже. Команды ниже предназначены для ручного выполнения оператором; никакого автоматического deploy/merge нет.

## Сборка production-образа

Из корня репозитория, Docker с BuildKit:

```sh
npm ci
npm run typecheck
npm run build
npm test
docker build -f Containerfile -t support-bot:wp2 .
node scripts/container-smoke.mjs support-bot:wp2
```

Containerfile использует Node.js 24, отдельные build и production-dependencies stages. Оба `npm ci` используют существующий lockfile; runtime получает только production dependencies, `dist/src`, `package.json` и встроенную `config/sanitization-policy.json`. Исходники, тесты, dev dependencies, `.git`, `.env`, registry credentials и deployment Secret examples не копируются в runtime. `.dockerignore` задаёт allowlist build context.

Runtime запускает напрямую тот же production entrypoint, что и `npm start`:

```text
node --use-env-proxy --env-file-if-exists=.env dist/src/index.js
```

Node является PID 1 и получает SIGTERM. `.env` в образе отсутствует; конфигурация поступает через environment. Сообщение Node о том, что optional `.env` отсутствует, допустимо.

Image USER — `1001:0`. Deployment не фиксирует UID/GID/fsGroup, чтобы OpenShift restricted SCC мог назначить UID из диапазона namespace. Runtime files доступны на чтение произвольному UID и не требуют writable application directory, root, privileged mode, service-account token или PVC. Проверка запускается с UID `1000770001`, read-only root filesystem, drop ALL capabilities, no-new-privileges, лимитом 1 CPU/1 GiB.

WP3.1: для file logging Deployment монтирует отдельный writable `emptyDir` (32 MiB) в `/var/log/support-bot`, `LOG_DIR` задан в ConfigMap. Arbitrary UID получает доступ через volume permissions назначенного SCC; elevated privileges или фиксированный UID не нужны. Smoke harness использует отдельный tmpfs в том же пути. При ручном `docker run --read-only` добавьте `--tmpfs /var/log/support-bot:rw,nosuid,noexec,size=33554432,mode=1777 -e LOG_DIR=/var/log/support-bot` либо явно выберите `LOG_DESTINATION=stdout`. Application directory остаётся read-only.

Smoke UID по умолчанию — `1000770001`. В runtime с ограниченным UID mapping можно явно передать поддерживаемый non-root UID третьим аргументом: `node scripts/container-smoke.mjs support-bot:wp31-review 10000`. Это проверяет другой UID относительно image USER `1001`, но не заменяет admission/назначение UID реальным OpenShift SCC. Точные результаты и ограничения текущей среды — в отчёте WP3.1.

Для воспроизводимого релиза используйте одобренный base digest через `--build-arg NODE_IMAGE=node:24-bookworm-slim@sha256:...`, затем immutable tag/digest готового образа. По умолчанию base tag обновляемый. Этот образ на Debian slim; он совместим с проверенными ограничениями runtime, но не заявляется как Red Hat certified/UBI image. Подмена base на другой дистрибутив требует повторной проверки.

### Build proxy и CA

Docker поддерживает стандартные proxy build arguments; текущие настройки Docker credential store изменять не требуется. Если сборке нужен корпоративный CA, передайте **публичный CA**, а не credentials, как BuildKit secret:

```sh
docker build -f Containerfile \
  --secret id=proxy_ca,src=/secure/pki/company-ca.pem \
  -t support-bot:wp2 .
```

CA монтируется только на время dependency installation и расширяет Node/npm trust. Он не копируется в слои. Не отключайте TLS verification. Не передавайте application credentials через build args или Containerfile ENV.

В этой managed cloud среде использовались предоставленный `CODEX_PROXY_CERT`, существующие Docker proxy defaults и writable cache:

```sh
BUILDX_CONFIG=/tmp/support-bot-buildx docker build -f Containerfile \
  --secret id=proxy_ca,src="$CODEX_PROXY_CERT" -t support-bot:wp2 .
npm ci --cache /tmp/support-bot-wp2-npm --no-audit --no-fund
```

В этой ветке логи извлекаются только через API Connect Analytics. `SPLUNK_*` не нужны; удалите устаревшие поля из локальных overlays/Secrets при следующем согласованном обновлении. Обязательные credentials: `SERVER_API_KEY`, `LLM_API_KEY` и пять APIC auth fields из `secret.example.yaml`. Статический `APIC_TOKEN` удалён, fallback отсутствует. Поле ответа `sources.splunk` сохраняется со значением `0`.

## Dynamic APIC authentication и migration

В ConfigMap задайте реальный `APIC_TOKEN_URL=https://<apic-host>/api/token`, `APIC_TOKEN_TTL_SECONDS=28800`, `APIC_TOKEN_EXPIRY_BUFFER_SECONDS=300`. В Secret добавьте `APIC_TOKEN_USERNAME`, `APIC_TOKEN_PASSWORD`, `APIC_TOKEN_REALM`, `APIC_TOKEN_CLIENT_ID`, `APIC_TOKEN_CLIENT_SECRET`; старый `APIC_TOKEN` удалите при согласованном обновлении Secret. Неполная новая конфигурация отклоняется при startup, даже если старый token ещё присутствует. Deployment уже использует `envFrom.secretRef`, дополнительные credentials mounts не нужны. Обновите локальные/GitOps overlays и выполните контролируемый rollout после обновления Secret/ConfigMap; автоматический deploy не выполняется.

Runtime получает первый token лениво по HTTPS, делит один manager между Analytics и Management, хранит cache только в памяти и дедуплицирует параллельные auth requests. TTL берётся из `expires_in` (fallback только при отсутствии поля), отсчитывается от начала запроса по monotonic clock. Буфер для коротких TTL ограничен половиной срока. Нет refresh timers или `refresh_token` grant. Каждая replica имеет свой cache/single-flight: rollout может создать по одному auth request на pod при первой нагрузке. После restart cached token исчезает; `emptyDir` и stdout не используются для хранения tokens.

Разрешите egress/DNS/TLS к token endpoint дополнительно к Analytics, Management и LLM; предоставьте доверенный CA через существующий `corporate-ca.patch.yaml` при необходимости. TLS verification и proxy configuration сохраняются; HTTP token endpoints, URL credentials/query и redirects запрещены. APIC user/client должны поддерживать password grant и иметь требуемые `api-analytics:view` / `product:view` в настроенном scope. Readiness проверяет локальную конфигурацию, не действительность APIC credentials: неправильный пароль обнаружится на первом анализе как HTTP 502 `APIC_AUTHENTICATION_FAILED`.

Resource HTTP 401 допускает один условный refresh/retry; 403/404/5xx не запускают обновление. Auth bodies никогда не логируются, даже при TRACE. Все исходящие попытки сохраняют `UPSTREAM_TIMEOUT_MS`; дополнительные auth/retry requests увеличивают суммарный latency и могут превысить существующий best-effort shutdown budget. Подробности, результаты и ограничения: [APIC authentication report](../../docs/APIC-dynamic-authentication.md).

## Transaction-ID-only HTTP workflow

`POST /api/analyze` принимает только `{"transaction_id":"abc-123-xyz"}`. Время и API ID клиент не задаёт: сервер рассчитывает единое UTC окно последних 14 суток, читает все подходящие Analytics events и определяет API по `api_ref` (`name:version`), либо по паре `api_name` + `api_version`. Успешный ответ содержит Markdown в `analysis`; остальные metadata fields сохранены. `APIC_TRANSACTION_FIELD` остаётся серверной настройкой: `global_transaction_id` по умолчанию, `transaction_id` для gateway-local ID.

Укажите реальные `APIC_ORG`/`APIC_CATALOG` (имя либо ID той же области, которую возвращает Analytics). В существующей runtime-конфигурации замените `APIC_SPEC_URL_TEMPLATE` на `https://platform.example/api/orgs/{org}/drafts/draft-apis/{draft-api-name}/{draft-api-version}/document` с вашим hostname. `{org}` обязательно берётся из `org_name` транзакции, имя и версия — из `api_ref.split(':')`. Настроенный scope сверяется с transaction metadata; организация из конфигурации не подставляется вместо отсутствующего `org_name`. Несовпадение или конфликт metadata приводит к структурированной ошибке.

При отсутствующем/невалидном `api_ref` проверяются `api_name` и `api_version` из транзакции; оба обязательны. Нет точного имени, версии или `org_name` — HTTP 422 `API_IDENTITY_UNRESOLVED`. Draft-режим делает один document request без catalog list и не использует `APIC_API_LIST_URL_TEMPLATE`. APIC user/client должен иметь доступ к чтению draft API documents; проверьте роль для вашей установки. Ошибки запроса по валидному `api_ref` не приводят к fallback; upstream 404 остаётся HTTP 502. Проверяется совпадение `info.version` полученной спецификации. Draft может отличаться от опубликованного gateway API той же версии.

Для совместимости явно заданные legacy templates с `{apiId}` сохраняют прежний catalog/custom routing и name-list fallback. Новый template уже указан в `configmap.yaml` и `.env.example`; существующие ConfigMaps и `.env` автоматически не изменяются.

Успешный пустой Analytics search даёт `404 TRANSACTION_NOT_FOUND`; ошибки связи/auth/schema источников — upstream errors. Сохраняются 200-event/20-page Analytics limits, timeout и concurrency. Более длинное окно не гарантирует, что любой поиск уложится в 90-секундный shutdown budget; лимит остаётся best effort. Для интеграционной проверки используйте известную транзакцию в последние 14 суток, не передавайте timestamps/API ID в body. Raw transaction ID и untrusted error messages в логах отсутствуют; используйте серверный `X-Request-Id` и process-local `transactionRef`.

## LLM connector

В ConfigMap задайте `LLM_URL=https://requesttoapihost/{org}/{catalog}/{connector_id}`, `LLM_ORG`, `LLM_CATALOG`, `LLM_CONNECTOR_ID`; Bearer token остаётся в существующем Secret `LLM_API_KEY`. Эти selectors независимы от `APIC_ORG`/`APIC_CATALOG` и transaction metadata. Для полного URL без placeholders дополнительные selectors необязательны. Используйте HTTPS с доверенным CA; redirects запрещены.

Новый wire contract — `POST {text, files:[{mimeType:"text/plain",data:"<base64>"},{mimeType:"text/plain",data:"<base64>"}]}`. Первый файл — sanitized logs + validation findings + sanitization metadata, второй — безопасная проекция спецификации. Policy применяется до base64, исходящие тела не логируются. Ответ должен содержать `success: true` и непустую строку Markdown в `response`. `success: false` при HTTP 200 — ошибка, не успешный анализ.

Публичный `/api/analyze` теперь возвращает `analysis` (Markdown string) вместо `diagnosis`; обновите клиентов. Metadata `transactionId`, `apiId`, `sources`, `warnings` и transaction-only input сохранены. Для application errors 4xx prompt запрашивает объяснение, пример исправленного curl-запроса и ожидаемого ответа, с placeholders и оговорками при недостаточной спецификации. Полный Markdown проходит защиту исходных значений/credentials и byte limit, включая code blocks. Свободный текст больше не имеет JSON diagnosis/evidence-pointer validation; ссылки и корректность curl модельные, сервер curl не выполняет. Из-за sanitization часть данных/путей может быть скрыта, поэтому пример может оставаться шаблоном.

Обновите старый Chat Completions URL в существующем ConfigMap. `LLM_MODEL`, `temperature`, `response_format` и `max_tokens` больше не передаются: generation settings, включая прежний лимит 2500 tokens, настройте на коннекторе. Runtime сохраняет 160 KB context budget до base64, `LLM_MAX_RESPONSE_BYTES` (2 MiB UTF-8) и прежний upstream timeout. Base64 увеличивает размер request примерно на треть; проверьте body limit вашего gateway/connector. Контракт и примеры: [README](../../README.md#llm-connector-configuration-and-payload).

## Манифесты и ресурсы

| Файл | Назначение |
| --- | --- |
| `deployment.yaml` | 1 replica, port 3000, restricted security context, probes и env references |
| `service.yaml` | ClusterIP, port/target port 3000; public Route отсутствует |
| `configmap.yaml` | Несекретная runtime конфигурация; URL/org/catalog/connector placeholders нужно заменить |
| `secret.example.yaml` | Только пример с пустыми credentials; не включён в Kustomize base |
| `kustomization.yaml` | Base из ConfigMap, Service и Deployment |
| `policy-mount.patch.yaml` | Optional approved policy ConfigMap mount и `DATA_POLICY_FILE` |
| `corporate-ca.patch.yaml` | Optional public CA ConfigMap mount и `NODE_EXTRA_CA_CERTS` |

| Ресурс | Request | Limit |
| --- | --- | --- |
| CPU | 250m | 1000m |
| Memory | 512Mi | 1Gi |

`HOST=0.0.0.0`, `PORT=3000`. Это начальные значения, не результат load testing. Default RollingUpdate может временно создать второй pod; namespace quota должна это позволять. Concurrency limit действует на pod, а не глобально.

Используйте явные resource files или Kustomize base. Команда `oc apply -f deploy/openshift` для всего каталога не подходит: там также находятся неполные patch-документы и Secret example.

## Ручное развёртывание через oc

Предварительно: авторизованный `oc`, доступный namespace и опубликованный в разрешённом registry образ. Сборка и smoke test сами образ в registry не отправляют.

```sh
export SUPPORT_BOT_IMAGE=registry.example.com/team/support-bot:wp2
export SUPPORT_BOT_NAMESPACE=banking-poc
docker tag support-bot:wp2 "$SUPPORT_BOT_IMAGE"
docker push "$SUPPORT_BOT_IMAGE"
oc project "$SUPPORT_BOT_NAMESPACE"
```

Замените placeholders в `configmap.yaml` реальными **несекретными** настройками до применения. Не добавляйте credentials в ConfigMap. Создайте Secret через принятый в организации secure workflow; пример для защищённого файла вне checkout (`chmod 600`, семь ключей из `secret.example.yaml`):

```sh
oc create secret generic support-bot-secrets \
  --from-env-file=/secure/support-bot/credentials.env \
  --dry-run=client -o yaml | oc apply -f -
oc apply -f deploy/openshift/configmap.yaml
oc set image --local -f deploy/openshift/deployment.yaml \
  "support-bot=$SUPPORT_BOT_IMAGE" -o yaml | oc apply -f -
oc apply -f deploy/openshift/service.yaml
oc rollout status deployment/support-bot --timeout=120s
```

Не применяйте `secret.example.yaml` без заполнения: пустые значения намеренно не проходят startup validation. Минимальная длина `SERVER_API_KEY` — 24. Не передавайте credentials в shell history через `--from-literal`. При private registry настройте namespace/service-account imagePullSecrets согласно процедуре вашей организации; Secret приложения не используется для image pull.

Для GitOps можно использовать локальный Kustomize overlay с base `deploy/openshift`, собственным ConfigMap patch и `images` replacement. Проверка base без cluster access:

```sh
oc kustomize deploy/openshift
```

Base сам по себе содержит placeholder image `support-bot:wp2`. Перед `oc apply -k` задайте разрешённый registry image в overlay. Secret не создаётся Kustomize base автоматически. Server-side admission можно проверить вручную через `oc apply --dry-run=server -f <rendered-file>`; это не выполнялось в данной среде.

## External sanitization policy

Если `DATA_POLICY_FILE` не задан, загружается встроенная policy из образа. Для утверждённого внешнего файла:

```sh
oc create configmap support-bot-policy \
  --from-file=sanitization-policy.json=/secure/support-bot/approved-policy.json \
  --dry-run=client -o yaml | oc apply -f -
oc patch deployment/support-bot --type=strategic \
  --patch-file=deploy/openshift/policy-mount.patch.yaml
oc rollout status deployment/support-bot --timeout=120s
```

Policy доступна read-only по `/etc/support-bot/sanitization-policy.json`, `defaultMode: 0444`, что позволяет произвольному UID читать ConfigMap. Не помещайте secrets или реальные клиентские примеры внутрь policy. Для Docker bind mount нужен аналогичный read permission; host umask может сделать только что созданный файл недоступным UID контейнера.

Изменение ConfigMap не перезагружает policy в работающем Analyzer. После review и обновления ConfigMap нужен контролируемый restart:

```sh
oc rollout restart deployment/support-bot
oc rollout status deployment/support-bot --timeout=120s
```

Неподдерживаемая/нечитаемая policy останавливает приложение до открытия listener; fallback на встроенную policy при явно заданном файле отсутствует. Храните утверждённые версии для rollback: `oc rollout undo` сам по себе не восстанавливает содержимое mutable ConfigMap. Для production GitOps предпочтительны versioned/hashed ConfigMap names.

## Corporate proxy и runtime CA

Приложение сохраняет поддержку `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY` и `NODE_EXTRA_CA_CERTS`. Для authenticated proxy URLs используйте дополнительные ключи в `support-bot-secrets`; для несекретных proxy URLs можно использовать ConfigMap. Не дублируйте один ключ в ConfigMap и Secret. Учитывайте локальные/cluster destinations в NO_PROXY и правила egress вашей сети.

Публичный CA bundle можно смонтировать отдельно, без изменения image/system trust и без root:

```sh
oc create configmap support-bot-corporate-ca \
  --from-file=ca-bundle.pem=/secure/pki/company-bundle.pem \
  --dry-run=client -o yaml | oc apply -f -
oc patch deployment/support-bot --type=strategic \
  --patch-file=deploy/openshift/corporate-ca.patch.yaml
oc rollout status deployment/support-bot --timeout=120s
```

После последующих изменений CA/Secret/config нужен контролируемый restart. Runtime trust file остаётся mounted data, а не image layer. CA patch совместим с policy patch.

## Probes, доступ и остановка

Startup и liveness используют существующий публичный `/healthz` (200, `{"status":"ok"}`). Readiness использует публичный `/readyz`: 200 (`{"status":"ready"}`) после успешной проверки локальной конфигурации/policy и открытия listener; 503 (`{"status":"not_ready"}`) при initializing/draining. Readiness не подтверждает доступность APIC/LLM, действительность credentials или разрешения сети и не вызывает внешние API. После закрытия listener probe может получить connection refusal вместо HTTP 503 — pod всё равно не Ready.

Сервис обслуживает только REST `POST /api/analyze` и публичные `GET /healthz`, `GET /readyz`. MCP endpoint `/mcp` удалён. Для вызовов нужен существующий Bearer key. Public Route/Ingress, новые auth/RBAC и TLS termination не создаются. Доступ для ручной проверки без Route:

```sh
oc port-forward service/support-bot 3000:3000
# В другом терминале:
curl --fail http://127.0.0.1:3000/healthz
curl --fail http://127.0.0.1:3000/readyz
oc logs -f deployment/support-bot
```

Внутренний Service использует HTTP. При необходимости TLS/mTLS или более строгой namespace isolation используйте одобренные ingress/mesh/network policy решения отдельной задачей.

WP3.1 использует Pino JSONL: stdout + локальный rotating file по умолчанию. Все уровни (включая ERROR/FATAL) идут в выбранные destinations; stderr — только нерекурсивная fallback-диагностика logger. AsyncLocalStorage связывает generated requestId, spans и masked transaction context. HTTP metadata логируются на INFO, function traces и masked response bodies — DEBUG. Входящие тела/исходящие request bodies не записываются. До сериализации применяется отдельный logging masker; Pattern-Aware Sanitization не меняется. Полный перечень параметров, событий, примеры поиска и ограничения: [WP3.1 observability](../../docs/WP3.1-observability.md).

Revised masking сохраняет реальные URLs (включая port/path/безопасные query values), upstream statuses, исходные error messages/codes/causes и stack traces. Маскируются точные sensitive field names и распознаваемые credentials внутри текста; `token_type`/`max_tokens`/`authorization_status` и другие диагностические поля остаются видимыми. Неинспектируемые части пропускаются локально с причиной. Auth request/response bodies по-прежнему исключены даже при TRACE, включая копии внутри exceptions; исходящие request bodies также не попадают в error logs. Ротация, volumes, SCC/security context, probes и shutdown budget не меняются. Актуальная политика и validation: [targeted masking](../../docs/targeted-logging-masking.md).

ConfigMap сохраняет запрошенные defaults `LOG_LEVEL=debug`, `LOG_HTTP_BODY=all`. **Перед production рекомендуется явно выбрать `LOG_LEVEL=info`, `LOG_HTTP_BODY=none`**, а body logging включать только по согласованной политике security/data governance. Маскирование не является гарантией отсутствия конфиденциальной информации в любом произвольном тексте. Изменение конфигурации требует restart.

Локальные файлы `/var/log/support-bot/support-bot.log[.1–.4]` ограничены 5 MiB каждый / 5 файлов / 25 MiB на экземпляр. Ротация происходит до превышения размера; лимиты включают JSONL overhead. Очередь 1 MiB ограничивает backpressure; безопасная диагностика сообщает о dropped records и file/stdout failures. `emptyDir` **ephemeral**: переживает container restart внутри того же Pod, удаляется при удалении/пересоздании Pod. PVC не требуется и не вводится; если нужна длительная retention, используйте согласованную platform collection либо отдельный volume на экземпляр. Несколько replicas не должны писать один rotating file set. Retention stdout отдельно управляется платформой и не входит в лимит 25 MiB. `sizeLimit` emptyDir контролируется kubelet; node disk pressure и namespace quotas требуют проверки оператором.

SIGINT/SIGTERM немедленно и idempotently включают draining, закрывают admission новых analyses (`503 DRAINING`) и вызывают `server.close()`. Инициализация использует `503 NOT_READY`. Новые TCP connections не принимаются; уже начатые REST requests получают возможность завершиться, включая analysis после client disconnect. Повторные сигналы не меняют deadline. Shutdown ждёт HTTP close и завершения активных analysis promises; затем `shutdown_completed`, exit 0. Только по истечении `SHUTDOWN_TIMEOUT_MS` вызывается `closeAllConnections()`, пишется `shutdown_timeout`, exit 1. Smoke harness проверяет idle stop; npm tests также проверяют настоящие SIGTERM во время REST calls с mock upstream barrier и deadline/repeated signals через injectable clock.

После финального shutdown event logger закрывает очередь и выполняет bounded flush/fsync/close (до 1 секунды дополнительно); повторных signal handlers нет. Fatal exceptions/rejections дают контролируемый FATAL и exit 1 после такого же flush.

Default `SHUTDOWN_TIMEOUT_MS=90000` задан в ConfigMap; `terminationGracePeriodSeconds=105` даёт дополнительный запас. Это **best-effort operational budget**, не гарантия zero-downtime: pagination и последовательные upstream стадии могут превысить deadline; SIGKILL/OOM/event-loop stalls могут помешать graceful shutdown. При override согласуйте grace period и rollout timeout. Не изменены upstream timeout (20000 ms), fail-fast provider behavior, retries и business/sanitization semantics. ConfigMap/Secret updates требуют restart, как и прежде.

## Проверка текущей ветки

Результаты WP3.1, добавленные проверки и ограничения окружения приведены в [отчёте](../../docs/WP3.1-observability.md#validation). Regression suite сохраняет проверки transaction-only contract, точного 14-дневного UTC окна, Analytics pagination/errors, API identity/version/scope, безопасного name fallback и REST output compatibility. Все upstreams в тестах синтетические; реальные Analytics/Management/LLM не вызываются. Build не заменяет container smoke или OpenShift restricted SCC admission.

## Историческая проверка WP2 и ограничения

- `npm ci` по lockfile (с writable cache в `/tmp`), `npm run typecheck`, `npm run build`, `npm test`: **63 passed, 0 failed**.
- Production image собран Docker/BuildKit с Node.js 24; TLS verification сохранена, build CA передан secret mount.
- `scripts/container-smoke.mjs`: встроенная и custom mounted policies, реальный production entrypoint, UID `1000770001`, read-only filesystem, dropped capabilities и analysis calls. Все внешние API в harness имитируются внутри контейнера; WP1 pattern validation и отсутствие raw sensitive values в LLM body проверяются.
- Invalid mounted policy: startup exit 1 без fallback. SIGTERM для валидных конфигураций: exit 0.
- Runtime metadata/filesystem проверены на отсутствие embedded credential env, `.env`, source/test/dev dependencies и build CA. Дополнительно synthetic canaries из исключённых `.env` и nondefault config файлов не найдены в сохранённых runtime image layers. Это проверка build boundary, не универсальный независимый secrets/vulnerability audit всех upstream dependencies.
- Runtime HTTPS через существующий cloud proxy с read-only CA mount вернул HTTP 200 при включённой проверке TLS.
- Kustomize base и оба strategic patches обработаны локально `kubectl v1.34.1`; Deployment/Service/ConfigMap YAML и image replacement проверены без cluster access.

В среде не было `oc` и OpenShift cluster connection. SCC admission, registry pull, cluster DNS/egress, probes через kubelet и реальные внешние API **не проверялись**. Docker security flags не заменяют проверку реального restricted SCC. Production image signing, SBOM/vulnerability scanning, admission policies и load testing остаются частью release-процесса. Новые auth, business logic, provider changes, transport rewrite, автоматический merge и deploy в WP2 не входят.
