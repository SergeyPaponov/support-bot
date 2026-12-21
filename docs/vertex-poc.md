Use an existing build with the required APIC, Splunk and server settings in [.env.example](../.env.example). For authorized TEST only, replace both example URLs with the exact approved destination. Supply the credential separately and restrict network egress. Restart after changing settings.

```dotenv
APP_ENV=test
LLM_MODE=test
LLM_URL=https://vertex.example.org/route/connector
LLM_ALLOWED_URL=https://vertex.example.org/route/connector
LLM_API_KEY=<operator-issued TEST credential>
LLM_TIMEOUT_MS=60000
LLM_MAX_RESPONSE_MB=2
LOG_HTTP_BODY=none
```

```sh
npm start
```

```http
POST /api/analyze HTTP/1.1
Host: localhost:3000
Authorization: Bearer <SERVER_API_KEY>
Content-Type: application/json

{"transaction_id":"<approved_test_transaction_id>"}
```
