```dotenv
NODE_ENV=test
LLM_MODE=test
LLM_URL=https://aiplatform.connector.local/api/connectors/<connector_id>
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
