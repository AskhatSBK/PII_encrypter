"""Presidio middleware: anonymize PII and deanonymize after LLM response."""

import asyncio
import io
import json
import logging
import os
import re
import secrets
import tempfile
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, File, HTTPException, UploadFile
from pydantic import BaseModel, field_validator

logger = logging.getLogger(__name__)

# --- Service URLs ---
ANALYZER_URL = os.getenv("ANALYZER_URL", "http://localhost:5002")
ANONYMIZER_URL = os.getenv("ANONYMIZER_URL", "http://localhost:5001")
LANGUAGE = os.getenv("LANGUAGE", "en")

# --- Configurable limits (all overridable via .env) ---
MAX_TEXT_LENGTH = int(os.getenv("MAX_TEXT_LENGTH", "100000"))
MAX_LANGUAGES = int(os.getenv("MAX_LANGUAGES", "5"))
MAX_FORCE_ENCRYPT_ENTRIES = int(os.getenv("MAX_FORCE_ENCRYPT_ENTRIES", "20"))
MAX_FORCE_ENCRYPT_ENTRY_LENGTH = int(os.getenv("MAX_FORCE_ENCRYPT_ENTRY_LENGTH", "200"))
SUPPORTED_LANGUAGES = set(os.getenv("SUPPORTED_LANGUAGES", "en,ru").split(","))
LISTS_CACHE_PATH = os.path.normpath(
    os.getenv("LISTS_CACHE_PATH", os.path.join(os.path.dirname(__file__), "lists_cache.json"))
)

# --- Key rotation ---
_ROTATION_INTERVALS = {
    "daily": 86_400,
    "weekly": 604_800,
}

_ENV_SEARCH_PATHS = [
    os.path.join(os.path.dirname(__file__), ".env"),
    os.path.join(os.path.dirname(__file__), "..", ".env"),
]


class KeyManager:
    """Holds the active encryption key and optionally rotates it on a schedule."""

    def __init__(self):
        self.current_key: str = os.getenv("ENCRYPT_KEY", "")
        self.previous_key: str = os.getenv("PREV_ENCRYPT_KEY", "")
        self.rotation: str = os.getenv("KEY_ROTATION", "disabled").lower()
        self._ephemeral: bool = False

        if not self.current_key:
            raise RuntimeError(
                "ENCRYPT_KEY is not set. "
                "Run generate_key.py or set ENCRYPT_KEY in .env before starting the service."
            )

    def rotate(self) -> None:
        """Generate a new key, demote current to previous, persist to .env atomically."""
        new_key = secrets.token_urlsafe(32)[:32]
        self.previous_key = self.current_key
        self.current_key = new_key
        logger.info("Encryption key rotated. Old key kept as fallback for in-flight tokens.")
        self._persist()

    def _persist(self) -> None:
        """Write ENCRYPT_KEY and PREV_ENCRYPT_KEY into .env atomically (write-then-rename)."""
        env_path = self._find_env_file()
        if not env_path:
            logger.warning(
                "No .env file found — rotated key is in-memory only. "
                "Run generate_key.py or update ENCRYPT_KEY manually to persist across restarts."
            )
            return

        with open(env_path) as f:
            content = f.read()

        for var, value in [
            ("ENCRYPT_KEY", self.current_key),
            ("PREV_ENCRYPT_KEY", self.previous_key),
        ]:
            if re.search(rf"^{var}=", content, re.MULTILINE):
                content = re.sub(rf"^{var}=.*$", f"{var}={value}", content, flags=re.MULTILINE)
            else:
                content += f"\n{var}={value}\n"

        # Atomic write: write to temp file in same dir, then rename over original
        dir_ = os.path.dirname(os.path.abspath(env_path))
        with tempfile.NamedTemporaryFile("w", dir=dir_, delete=False, suffix=".tmp") as tmp:
            tmp.write(content)
            tmp_path = tmp.name
        os.replace(tmp_path, env_path)

        logger.info("Rotated keys persisted to %s", env_path)

    @staticmethod
    def _find_env_file() -> str | None:
        for path in _ENV_SEARCH_PATHS:
            resolved = os.path.normpath(path)
            if os.path.isfile(resolved):
                return resolved
        return None

    async def run_rotation(self) -> None:
        interval = _ROTATION_INTERVALS.get(self.rotation)
        if not interval:
            logger.info("Key rotation disabled (KEY_ROTATION=%s)", self.rotation)
            return
        logger.info("Key rotation scheduled: %s (every %ds)", self.rotation, interval)
        while True:
            await asyncio.sleep(interval)
            self.rotate()


key_manager = KeyManager()


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(key_manager.run_rotation())
    yield
    task.cancel()


app = FastAPI(title="Presidio PII Middleware", lifespan=lifespan)


# --- Request / Response models ---

class ForceEncryptEntry(BaseModel):
    value: str
    entity_type: str = "CUSTOM"


class AnonymizeRequest(BaseModel):
    text: str
    languages: list[str] | None = None
    force_encrypt: list[str | ForceEncryptEntry] | None = None
    force_no_encrypt: list[str] | None = None

    @field_validator("text")
    @classmethod
    def text_max_length(cls, v: str) -> str:
        if len(v) > MAX_TEXT_LENGTH:
            raise ValueError(f"text exceeds maximum allowed length of {MAX_TEXT_LENGTH} characters")
        return v

    @field_validator("languages")
    @classmethod
    def validate_languages(cls, v: list[str] | None) -> list[str] | None:
        if not v:
            return v
        if len(v) > MAX_LANGUAGES:
            raise ValueError(f"Too many languages (max {MAX_LANGUAGES})")
        unknown = set(v) - SUPPORTED_LANGUAGES
        if unknown:
            raise ValueError(f"Unsupported language(s): {sorted(unknown)}. Allowed: {sorted(SUPPORTED_LANGUAGES)}")
        return v

    @field_validator("force_encrypt")
    @classmethod
    def validate_force_encrypt(cls, v: list[str] | None) -> list[str] | None:
        if not v:
            return v
        if len(v) > MAX_FORCE_ENCRYPT_ENTRIES:
            raise ValueError(f"Too many force_encrypt entries (max {MAX_FORCE_ENCRYPT_ENTRIES})")
        for entry in v:
            entry_value = entry if isinstance(entry, str) else entry.value
            if len(entry_value) > MAX_FORCE_ENCRYPT_ENTRY_LENGTH:
                raise ValueError(
                    f"force_encrypt entry too long (max {MAX_FORCE_ENCRYPT_ENTRY_LENGTH} chars)"
                )
        return v

    @field_validator("force_no_encrypt")
    @classmethod
    def validate_force_no_encrypt(cls, v: list[str] | None) -> list[str] | None:
        if not v:
            return v
        if len(v) > MAX_FORCE_ENCRYPT_ENTRIES:
            raise ValueError(f"Too many force_no_encrypt entries (max {MAX_FORCE_ENCRYPT_ENTRIES})")
        for entry in v:
            if len(entry) > MAX_FORCE_ENCRYPT_ENTRY_LENGTH:
                raise ValueError(
                    f"force_no_encrypt entry too long (max {MAX_FORCE_ENCRYPT_ENTRY_LENGTH} chars)"
                )
        return v


class AnonymizeResponse(BaseModel):
    anonymized_text: str
    tokens: list[dict]
    pii_detected: bool


class DeanonymizeRequest(BaseModel):
    text: str
    tokens: list[dict]

    @field_validator("text")
    @classmethod
    def text_max_length(cls, v: str) -> str:
        if len(v) > MAX_TEXT_LENGTH:
            raise ValueError(f"text exceeds maximum allowed length of {MAX_TEXT_LENGTH} characters")
        return v


class DeanonymizeResponse(BaseModel):
    text: str


# --- Lists cache helpers ---

def _load_cached_lists() -> dict[str, list]:
    """Load persisted force_encrypt / force_no_encrypt from JSON cache."""
    if not os.path.isfile(LISTS_CACHE_PATH):
        logger.warning("No lists cache found at %s — XLS not uploaded yet. Cached lists will be empty.", LISTS_CACHE_PATH)
        return {"force_encrypt": [], "force_no_encrypt": []}
    try:
        with open(LISTS_CACHE_PATH, encoding="utf-8") as f:
            cache = json.load(f)
        force_encrypt = []
        for entry in cache.get("force_encrypt", []):
            if isinstance(entry, str):
                force_encrypt.append(entry)
            elif isinstance(entry, dict) and "value" in entry:
                force_encrypt.append(ForceEncryptEntry(**entry))
        return {
            "force_encrypt": force_encrypt,
            "force_no_encrypt": [str(v) for v in cache.get("force_no_encrypt", [])],
        }
    except Exception as exc:
        logger.error("Failed to load lists cache from %s: %s", LISTS_CACHE_PATH, exc)
        return {"force_encrypt": [], "force_no_encrypt": []}


def _save_cached_lists(data: dict) -> None:
    """Atomically persist lists to JSON cache."""
    dir_ = os.path.dirname(os.path.abspath(LISTS_CACHE_PATH))
    os.makedirs(dir_, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", dir=dir_, delete=False, suffix=".tmp", encoding="utf-8") as tmp:
        json.dump(data, tmp, ensure_ascii=False, indent=2)
        tmp_path = tmp.name
    os.replace(tmp_path, LISTS_CACHE_PATH)
    logger.info("Lists cache saved to %s", LISTS_CACHE_PATH)


def _parse_xls_file(content: bytes, filename: str) -> dict:
    """Parse .xls/.xlsx bytes and return {force_encrypt, force_no_encrypt}.

    Expected columns (case-insensitive): Blacklist, B-Entity, Whitelist, W-Entity.
    Missing columns are handled gracefully with a warning.
    """
    lower_name = filename.lower()
    try:
        if lower_name.endswith(".xlsx"):
            import openpyxl  # noqa: PLC0415
            wb = openpyxl.load_workbook(io.BytesIO(content), read_only=True, data_only=True)
            ws = wb.active
            rows = [tuple(cell.value for cell in row) for row in ws.iter_rows()]
        elif lower_name.endswith(".xls"):
            import xlrd  # noqa: PLC0415
            wb = xlrd.open_workbook(file_contents=content)
            ws = wb.sheet_by_index(0)
            rows = [tuple(ws.row_values(i)) for i in range(ws.nrows)]
        else:
            raise ValueError(f"Unsupported format '{filename}'. Use .xls or .xlsx.")
    except (ValueError, ImportError):
        raise
    except Exception as exc:
        raise ValueError(f"Failed to read file: {exc}") from exc

    if not rows:
        logger.warning("Uploaded file '%s' is empty.", filename)
        return {"force_encrypt": [], "force_no_encrypt": []}

    # Map column names to indices (case-insensitive)
    header = [str(h).strip().lower() if h is not None else "" for h in rows[0]]
    known = ("blacklist", "b-entity", "whitelist")
    col = {name: header.index(name) for name in known if name in header}

    if "blacklist" not in col:
        logger.warning("'Blacklist' column missing in '%s' — force_encrypt will be empty.", filename)
    if "b-entity" not in col:
        logger.warning("'B-Entity' column missing in '%s' — entity_type defaults to CUSTOM.", filename)
    if "whitelist" not in col:
        logger.warning("'Whitelist' column missing in '%s' — force_no_encrypt will be empty.", filename)
    force_encrypt: list = []
    force_no_encrypt: list[str] = []

    def _cell(row: tuple, idx: int) -> str | None:
        v = row[idx] if idx < len(row) else None
        s = str(v).strip() if v is not None else ""
        return s if s and s.lower() != "none" else None

    for row in rows[1:]:
        if "blacklist" in col:
            value = _cell(row, col["blacklist"])
            if value:
                entity_type = (_cell(row, col["b-entity"]) if "b-entity" in col else None) or "CUSTOM"
                force_encrypt.append({"value": value, "entity_type": entity_type})

        if "whitelist" in col:
            value = _cell(row, col["whitelist"])
            if value:
                force_no_encrypt.append(value)

    logger.info(
        "Parsed '%s': %d force_encrypt, %d force_no_encrypt entries.",
        filename, len(force_encrypt), len(force_no_encrypt),
    )
    return {"force_encrypt": force_encrypt, "force_no_encrypt": force_no_encrypt}


# --- Endpoints ---

@app.get("/health")
def health():
    return {"status": "ok", "key_rotation": key_manager.rotation}


@app.post("/upload-lists")
async def upload_lists(file: UploadFile = File(...)):
    """Upload .xls/.xlsx to populate persistent force_encrypt / force_no_encrypt lists.

    Columns: Blacklist (→ force_encrypt), B-Entity (entity type for blacklist),
             Whitelist (→ force_no_encrypt), W-Entity (parsed but not yet applied).
    Missing columns are tolerated — a warning is logged for each.
    """
    if not file.filename:
        raise HTTPException(status_code=400, detail="No filename provided.")
    content = await file.read()
    try:
        parsed = _parse_xls_file(content, file.filename)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    _save_cached_lists(parsed)
    logger.info(
        "XLS lists applied: %d force_encrypt entries, %d force_no_encrypt entries loaded from '%s'.",
        len(parsed["force_encrypt"]), len(parsed["force_no_encrypt"]), file.filename,
    )
    return {
        "message": "Lists updated successfully.",
        "force_encrypt_count": len(parsed["force_encrypt"]),
        "force_no_encrypt_count": len(parsed["force_no_encrypt"]),
        "cache_path": LISTS_CACHE_PATH,
    }


@app.get("/lists")
def get_lists():
    """Return the currently cached force_encrypt / force_no_encrypt lists."""
    cached = _load_cached_lists()
    return {
        "force_encrypt": [
            e if isinstance(e, str) else e.model_dump()
            for e in cached["force_encrypt"]
        ],
        "force_no_encrypt": cached["force_no_encrypt"],
    }


@app.delete("/lists")
def delete_lists():
    """Clear the cached lists."""
    if os.path.isfile(LISTS_CACHE_PATH):
        os.remove(LISTS_CACHE_PATH)
        logger.info("Lists cache cleared.")
    return {"message": "Lists cache cleared."}


@app.post("/anonymize", response_model=AnonymizeResponse)
async def anonymize(req: AnonymizeRequest):
    """Detect and encrypt PII in text. Analyzes in all provided languages in parallel."""
    languages = list(set(req.languages or [LANGUAGE]))

    # Merge per-request values with the persistent cache from the last /upload-lists call
    cached = _load_cached_lists()
    force_encrypt: list = list(cached["force_encrypt"]) + list(req.force_encrypt or [])
    force_no_encrypt: list[str] = list(cached["force_no_encrypt"]) + list(req.force_no_encrypt or [])

    if cached["force_encrypt"] or cached["force_no_encrypt"]:
        logger.info(
            "Applying cached lists: %d force_encrypt, %d force_no_encrypt entries.",
            len(cached["force_encrypt"]), len(cached["force_no_encrypt"]),
        )

    if force_encrypt and force_no_encrypt:
        encrypt_values = {
            (e if isinstance(e, str) else e.value).lower()
            for e in force_encrypt
        }
        no_encrypt_values = {v.lower() for v in force_no_encrypt}
        conflicts = encrypt_values & no_encrypt_values
        if conflicts:
            logger.warning(
                "Conflicting values found in both force_encrypt and force_no_encrypt: %s. "
                "force_encrypt takes priority.",
                sorted(conflicts),
            )

    async with httpx.AsyncClient(timeout=30.0) as client:

        # Step 1: Analyze in all languages in parallel
        analyze_resps = await asyncio.gather(*[
            client.post(f"{ANALYZER_URL}/analyze", json={"text": req.text, "language": lang})
            for lang in languages
        ])

        analyzer_results = []
        for lang, resp in zip(languages, analyze_resps):
            if resp.status_code != 200:
                logger.error("Analyzer error (%s): %s", lang, resp.text)
                raise HTTPException(status_code=502, detail="Analyzer service error")
            analyzer_results.extend(resp.json())

        analyzer_results = _deduplicate_entities(analyzer_results)

        # Remove entities that overlap with force_no_encrypt values (false-positive suppression)
        if force_no_encrypt:
            text_lower = req.text.lower()
            blocked_spans: list[tuple[int, int]] = []
            for value in force_no_encrypt:
                value_lower = value.lower()
                search_start = 0
                while True:
                    pos = text_lower.find(value_lower, search_start)
                    if pos == -1:
                        break
                    blocked_spans.append((pos, pos + len(value)))
                    search_start = pos + len(value)
            if blocked_spans:
                analyzer_results = [
                    e for e in analyzer_results
                    if not any(
                        bs < e["end"] and e["start"] < be
                        for bs, be in blocked_spans
                    )
                ]

        # Force-encrypt specific values regardless of Presidio detection (case-insensitive)
        text_lower = req.text.lower()
        for entry in force_encrypt:
            value = entry if isinstance(entry, str) else entry.value
            entity_type = "CUSTOM" if isinstance(entry, str) else entry.entity_type
            value_lower = value.lower()
            search_start = 0
            while True:
                pos = text_lower.find(value_lower, search_start)
                if pos == -1:
                    break
                analyzer_results.append({
                    "start": pos,
                    "end": pos + len(value),
                    "score": 1.0,
                    "entity_type": entity_type,
                })
                search_start = pos + len(value)

        analyzer_results = _deduplicate_entities(analyzer_results)

        if not analyzer_results:
            return AnonymizeResponse(anonymized_text=req.text, tokens=[], pii_detected=False)

        # Step 2: Anonymize — encrypt PII with the current key
        anonymize_resp = await client.post(
            f"{ANONYMIZER_URL}/anonymize",
            json={
                "text": req.text,
                "analyzer_results": analyzer_results,
                "anonymizers": {"DEFAULT": {"type": "encrypt", "key": key_manager.current_key}},
            },
        )
        if anonymize_resp.status_code != 200:
            logger.error("Anonymizer error: %s", anonymize_resp.text)
            raise HTTPException(status_code=502, detail="Anonymizer service error")

        data = anonymize_resp.json()
        anonymized_text = data["text"]

        # Prepend entity type: "abc123==" → "PERSON_abc123=="
        items = sorted(data.get("items", []), key=lambda i: i.get("start", 0), reverse=True)
        tokens = []
        for item in items:
            entity_type = item.get("entity_type", "")
            encrypted = item.get("text", "")
            if not encrypted:
                continue
            labeled = f"{entity_type}_{encrypted}"
            anonymized_text = anonymized_text.replace(encrypted, labeled)
            tokens.append({"entity_type": entity_type, "text": labeled})

        return AnonymizeResponse(
            anonymized_text=anonymized_text,
            tokens=tokens,
            pii_detected=True,
        )


@app.post("/deanonymize", response_model=DeanonymizeResponse)
async def deanonymize(req: DeanonymizeRequest):
    """Decrypt PII tokens in LLM response using items returned by /anonymize."""
    if not req.tokens:
        return DeanonymizeResponse(text=req.text)

    # Strip "ENTITY_TYPE_" prefix to recover the raw encrypted value
    stripped_text = req.text
    prefix_map: dict[str, str] = {}
    for item in req.tokens:
        labeled = item.get("text", "")
        entity_type = item.get("entity_type", "")
        if not labeled or not entity_type:
            continue
        prefix = f"{entity_type}_"
        encrypted_only = labeled[len(prefix):] if labeled.startswith(prefix) else labeled
        prefix_map[labeled] = encrypted_only
        stripped_text = stripped_text.replace(labeled, encrypted_only)

    # Find ALL positions of each encrypted token in the stripped text
    deanonymize_results = []
    for item in req.tokens:
        labeled = item.get("text", "")
        encrypted_only = prefix_map.get(labeled, labeled)
        if not encrypted_only:
            continue
        search_start = 0
        while True:
            pos = stripped_text.find(encrypted_only, search_start)
            if pos == -1:
                break
            deanonymize_results.append({
                "start": pos,
                "end": pos + len(encrypted_only),
                "entity_type": item.get("entity_type", ""),
                "operator": "encrypt",
            })
            search_start = pos + len(encrypted_only)

    if not deanonymize_results:
        return DeanonymizeResponse(text=req.text)

    # Try current key first, fall back to previous key if rotation happened mid-session
    keys_to_try = [key_manager.current_key]
    if key_manager.previous_key and key_manager.previous_key != key_manager.current_key:
        keys_to_try.append(key_manager.previous_key)

    async with httpx.AsyncClient(timeout=30.0) as client:
        for key in keys_to_try:
            resp = await client.post(
                f"{ANONYMIZER_URL}/deanonymize",
                json={
                    "text": stripped_text,
                    "anonymizer_results": deanonymize_results,
                    "deanonymizers": {"DEFAULT": {"type": "decrypt", "key": key}},
                },
            )
            if resp.status_code == 200:
                return DeanonymizeResponse(text=resp.json()["text"])
            logger.warning("Deanonymize failed with one key, trying fallback. Error: %s", resp.text)

        logger.error("Deanonymize failed with all available keys")
        raise HTTPException(status_code=502, detail="Deanonymizer service error")


def _deduplicate_entities(entities: list[dict]) -> list[dict]:
    """Remove overlapping entities, keeping the one with the highest score."""
    entities = sorted(entities, key=lambda e: e.get("score", 0), reverse=True)
    result = []
    for entity in entities:
        start, end = entity.get("start", 0), entity.get("end", 0)
        if not any(e["start"] < end and start < e["end"] for e in result):
            result.append(entity)
    return result
