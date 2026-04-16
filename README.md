# Presidio PII Middleware

A production-ready middleware layer on top of [Microsoft Presidio](https://github.com/microsoft/presidio) that lets you safely pass user data through LLMs — PII is encrypted before it leaves your infrastructure and decrypted after the model responds.

```
User prompt → [Middleware] → encrypt PII → LLM → [Middleware] → decrypt PII → clean response
```

---

## Why this exists

Presidio detects and anonymizes PII well, but using it with LLMs requires extra plumbing:

- Running Analyzer and Anonymizer together behind a single endpoint
- Keeping encrypted tokens round-trip safe through an LLM response
- Handling multiple languages in one request
- Suppressing false positives and forcing encryption of domain-specific values
- Rotating AES-256 keys without dropping in-flight tokens

This middleware handles all of that.

---

## How it works

Three services communicate over HTTP:

```
Client → Middleware  (FastAPI :8080)  ← only entry point
              ├─→ Analyzer  (Flask :5002)  — detects PII, returns character spans
              └─→ Anonymizer (Flask :5001) — encrypts / decrypts spans
```

**Anonymize flow:**
1. Client sends `POST /anonymize` with the original text
2. Middleware fans out `/analyze` calls to the Analyzer across all requested languages in parallel
3. Detected spans are merged and deduplicated
4. `force_no_encrypt` entries are removed (false-positive suppression)
5. `force_encrypt` entries are injected (domain-specific PII Presidio would miss)
6. Anonymizer encrypts each span with AES-256
7. Each token is prefixed with its entity type: `abc123==` → `PERSON_abc123==`
8. Response includes `anonymized_text` and a `tokens` list for later decryption

**Deanonymize flow:**
1. Client sends `POST /deanonymize` with the LLM's response + the `tokens` list from step 8
2. Middleware strips entity-type prefixes, locates tokens in the text, and calls Anonymizer in decrypt mode
3. Falls back to `PREV_ENCRYPT_KEY` automatically if key rotation happened mid-session

---

## Quick start

**Requirements:** Docker, Docker Compose

```bash
# 1. Clone and enter the repo
git clone <repo-url>
cd presidio

# 2. Create .env and generate an encryption key
cp .env.example .env
python generate_key.py

# 3. Build and start all services (first build takes 10–15 min)
docker compose up --build -d

# 4. Verify everything is up
curl http://localhost:8080/health
# {"status":"ok","key_rotation":"disabled"}
```

The middleware is now running at `http://localhost:8080`.
Interactive API docs: [http://localhost:8080/docs](http://localhost:8080/docs)

---

## API

### `POST /anonymize`

Detect and encrypt PII in text.

**Request**
```json
{
  "text": "Call John Smith at john@example.com or +1-800-555-0100.",
  "languages": ["en"],
  "force_encrypt": [
    "Acme Corp",
    {"value": "Project Phoenix", "entity_type": "PROJECT"}
  ],
  "force_no_encrypt": ["example.com"]
}
```

| Field | Type | Description |
|-------|------|-------------|
| `text` | string | Input text. Max 100 000 chars by default. |
| `languages` | string[] | Languages to analyze. Defaults to `["en"]`. |
| `force_encrypt` | (string \| object)[] | Values to always encrypt, even if Presidio misses them. Pass `{"value": "...", "entity_type": "LABEL"}` to control the token prefix. |
| `force_no_encrypt` | string[] | Values to never encrypt (suppresses false positives). |

**Response**
```json
{
  "anonymized_text": "Call PERSON_abc123== at EMAIL_ADDRESS_def456== or PHONE_NUMBER_ghi789==.",
  "tokens": [
    {"entity_type": "PERSON", "text": "PERSON_abc123=="},
    {"entity_type": "EMAIL_ADDRESS", "text": "EMAIL_ADDRESS_def456=="},
    {"entity_type": "PHONE_NUMBER", "text": "PHONE_NUMBER_ghi789=="}
  ],
  "pii_detected": true
}
```

Store the `tokens` array — you will need it to deanonymize the LLM's response.

---

### `POST /deanonymize`

Decrypt PII tokens back into the original values.

**Request**
```json
{
  "text": "I tried reaching PERSON_abc123== at EMAIL_ADDRESS_def456== but got no reply.",
  "tokens": [
    {"entity_type": "PERSON", "text": "PERSON_abc123=="},
    {"entity_type": "EMAIL_ADDRESS", "text": "EMAIL_ADDRESS_def456=="}
  ]
}
```

**Response**
```json
{
  "text": "I tried reaching John Smith at john@example.com but got no reply."
}
```

---

### `POST /upload-lists`

Upload an XLS/XLSX file to populate persistent `force_encrypt` and `force_no_encrypt` lists. The lists are saved to disk and automatically merged into every `/anonymize` call — no need to re-send the file with each request.

**Spreadsheet format**

| Blacklist | B-Entity | Whitelist |
|-----------|----------|-----------|
| Acme Corp | ORG | example.com |
| Project Phoenix | PROJECT | test |

- **Blacklist** → `force_encrypt` values
- **B-Entity** → entity type label for the corresponding blacklist entry (defaults to `CUSTOM` if blank)
- **Whitelist** → `force_no_encrypt` values

Missing columns are tolerated — a warning is logged for each.

```bash
curl -X POST http://localhost:8080/upload-lists \
  -F "file=@examples/lists_example.xlsx"
```

**Response**
```json
{
  "message": "Lists updated successfully.",
  "force_encrypt_count": 12,
  "force_no_encrypt_count": 5,
  "cache_path": "/app/lists_cache.json"
}
```

---

### `GET /lists`

Inspect the currently cached lists.

```bash
curl http://localhost:8080/lists
```

---

### `DELETE /lists`

Clear the cached lists.

```bash
curl -X DELETE http://localhost:8080/lists
```

---

### `GET /health`

```bash
curl http://localhost:8080/health
# {"status":"ok","key_rotation":"disabled"}
```

---

## Full example: anonymize → LLM → deanonymize

```python
import httpx

MIDDLEWARE = "http://localhost:8080"

# 1. Anonymize before sending to the LLM
anon = httpx.post(f"{MIDDLEWARE}/anonymize", json={
    "text": "Hi, I'm Alice Walker. Reach me at alice@example.com.",
    "languages": ["en"],
}).json()

print(anon["anonymized_text"])
# Hi, I'm PERSON_abc123==. Reach me at EMAIL_ADDRESS_def456==.

# 2. Send anonymized text to your LLM (OpenAI, Anthropic, etc.)
llm_response = "Thank you PERSON_abc123==, we'll reply to EMAIL_ADDRESS_def456==."

# 3. Deanonymize the LLM's response
result = httpx.post(f"{MIDDLEWARE}/deanonymize", json={
    "text": llm_response,
    "tokens": anon["tokens"],
}).json()

print(result["text"])
# Thank you Alice Walker, we'll reply to alice@example.com.
```

---

## Configuration

All settings are controlled via `.env`. Copy `.env.example` to get started.

| Variable | Default | Description |
|----------|---------|-------------|
| `ENCRYPT_KEY` | — | **Required.** 32-byte AES-256 key. Generate with `python generate_key.py`. |
| `PREV_ENCRYPT_KEY` | — | Previous key kept as fallback after rotation. Managed automatically. |
| `KEY_ROTATION` | `disabled` | `daily`, `weekly`, or `disabled`. |
| `SUPPORTED_LANGUAGES` | `en,ru` | Comma-separated list of allowed languages. |
| `ANALYZER_URL` | `http://localhost:5002` | Presidio Analyzer URL. Set automatically by docker-compose. |
| `ANONYMIZER_URL` | `http://localhost:5001` | Presidio Anonymizer URL. Set automatically by docker-compose. |
| `LISTS_CACHE_PATH` | `middleware/lists_cache.json` | Override path for the uploaded XLS cache file. |
| `MAX_TEXT_LENGTH` | `100000` | Maximum input text length in characters. |
| `MAX_LANGUAGES` | `5` | Maximum number of languages per request. |
| `MAX_FORCE_ENCRYPT_ENTRIES` | `20` | Maximum number of `force_encrypt` / `force_no_encrypt` entries per request. |
| `MAX_FORCE_ENCRYPT_ENTRY_LENGTH` | `200` | Maximum character length of each entry. |

---

## Key rotation

Set `KEY_ROTATION=daily` or `KEY_ROTATION=weekly` to enable automatic rotation.

On each rotation:
- A new AES-256 key is generated
- The current key is demoted to `PREV_ENCRYPT_KEY`
- Both keys are atomically written to `.env` (write-then-rename, no data loss on crash)

Tokens encrypted before the rotation are still decryptable — `/deanonymize` automatically tries `PREV_ENCRYPT_KEY` as a fallback.

---

## Adding a new PII recognizer

Recognizers live in the Analyzer service.

1. Create `presidio-analyzer/presidio_analyzer/predefined_recognizers/my_recognizer.py`
2. Register it in `presidio-analyzer/presidio_analyzer/conf/default_recognizers.yaml`
3. Export it from `presidio-analyzer/presidio_analyzer/predefined_recognizers/__init__.py`
4. Restart the analyzer service

---

## Development

### Run middleware locally

```bash
cd middleware
pip install -r requirements.txt
uvicorn app:app --reload --port 8080
```

### Run Analyzer / Anonymizer locally

```bash
cd presidio-analyzer
poetry install --all-extras
poetry run python -m spacy download en_core_web_lg
poetry run pytest -vv

cd ../presidio-anonymizer
poetry install --all-extras
poetry run pytest -vv
```

### Lint

```bash
ruff check .
```

---

## Project structure

```
presidio/
├── middleware/          # FastAPI service — the only client-facing entry point
│   ├── app.py           # All routes: /anonymize, /deanonymize, /upload-lists, /lists, /health
│   └── requirements.txt
├── presidio-analyzer/   # Detects PII — returns character spans
├── presidio-anonymizer/ # Encrypts / decrypts spans — stateless
├── examples/
│   └── lists_example.xlsx
├── docker-compose.yml
├── generate_key.py      # Generates ENCRYPT_KEY and writes it to .env
└── .env.example
```

---

## License

MIT
