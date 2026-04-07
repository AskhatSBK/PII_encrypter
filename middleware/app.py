"""Presidio middleware: anonymize PII and deanonymize after LLM response."""

import asyncio
import os

import httpx
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Presidio PII Middleware")

ANALYZER_URL = os.getenv("ANALYZER_URL", "http://localhost:5002")
ANONYMIZER_URL = os.getenv("ANONYMIZER_URL", "http://localhost:5001")
ENCRYPT_KEY = os.getenv("ENCRYPT_KEY", "")
LANGUAGE = os.getenv("LANGUAGE", "en")


class AnonymizeRequest(BaseModel):
    text: str
    languages: list[str] | None = None
    force_encrypt: list[str] | None = None


class AnonymizeResponse(BaseModel):
    anonymized_text: str
    tokens: list[dict]
    pii_detected: bool


class DeanonymizeRequest(BaseModel):
    text: str
    tokens: list[dict]


class DeanonymizeResponse(BaseModel):
    text: str


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/anonymize", response_model=AnonymizeResponse)
async def anonymize(req: AnonymizeRequest):
    """Detect and encrypt PII in text. Analyzes in all provided languages in parallel."""
    languages = list(set(req.languages or [LANGUAGE]))

    if not ENCRYPT_KEY:
        raise HTTPException(status_code=500, detail="ENCRYPT_KEY not configured")

    async with httpx.AsyncClient(timeout=30.0) as client:

        # Step 1: Analyze in all languages in parallel
        analyze_resps = await asyncio.gather(*[
            client.post(f"{ANALYZER_URL}/analyze", json={"text": req.text, "language": lang})
            for lang in languages
        ])

        analyzer_results = []
        for lang, resp in zip(languages, analyze_resps):
            if resp.status_code != 200:
                raise HTTPException(status_code=502, detail=f"Analyzer error ({lang}): {resp.text}")
            analyzer_results.extend(resp.json())

        analyzer_results = _deduplicate_entities(analyzer_results)

        # Force-encrypt specific values regardless of Presidio detection (case-insensitive)
        text_lower = req.text.lower()
        for value in req.force_encrypt or []:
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
                    "entity_type": "CUSTOM",
                })
                search_start = pos + len(value)

        analyzer_results = _deduplicate_entities(analyzer_results)

        if not analyzer_results:
            return AnonymizeResponse(anonymized_text=req.text, tokens=[], pii_detected=False)

        # Step 2: Anonymize - encrypt PII
        anonymize_resp = await client.post(
            f"{ANONYMIZER_URL}/anonymize",
            json={
                "text": req.text,
                "analyzer_results": analyzer_results,
                "anonymizers": {"DEFAULT": {"type": "encrypt", "key": ENCRYPT_KEY}},
            },
        )
        if anonymize_resp.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Anonymizer error: {anonymize_resp.text}")

        data = anonymize_resp.json()
        # Only keep entity_type and encrypted text — position is irrelevant for deanonymization
        tokens = [
            {"entity_type": item.get("entity_type", ""), "text": item.get("text", "")}
            for item in data.get("items", [])
            if item.get("text")
        ]
        return AnonymizeResponse(
            anonymized_text=data["text"],
            tokens=tokens,
            pii_detected=True,
        )


@app.post("/deanonymize", response_model=DeanonymizeResponse)
async def deanonymize(req: DeanonymizeRequest):
    """Decrypt PII tokens in LLM response using items returned by /anonymize."""
    if not req.tokens:
        return DeanonymizeResponse(text=req.text)

    if not ENCRYPT_KEY:
        raise HTTPException(status_code=500, detail="ENCRYPT_KEY not configured")

    # Find positions of encrypted tokens in the LLM response
    deanonymize_results = []
    for item in req.tokens:
        token = item.get("text", "")
        if not token:
            continue
        start = req.text.find(token)
        if start != -1:
            deanonymize_results.append({
                "start": start,
                "end": start + len(token),
                "entity_type": item.get("entity_type", ""),
                "operator": "encrypt",
            })

    if not deanonymize_results:
        return DeanonymizeResponse(text=req.text)

    async with httpx.AsyncClient(timeout=30.0) as client:
        resp = await client.post(
            f"{ANONYMIZER_URL}/deanonymize",
            json={
                "text": req.text,
                "anonymizer_results": deanonymize_results,
                "deanonymizers": {"DEFAULT": {"type": "decrypt", "key": ENCRYPT_KEY}},
            },
        )
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Deanonymizer error: {resp.text}")

        return DeanonymizeResponse(text=resp.json()["text"])


def _deduplicate_entities(entities: list[dict]) -> list[dict]:
    """Remove overlapping entities, keeping the one with the highest score."""
    entities = sorted(entities, key=lambda e: e.get("score", 0), reverse=True)
    result = []
    for entity in entities:
        start, end = entity.get("start", 0), entity.get("end", 0)
        if not any(e["start"] < end and start < e["end"] for e in result):
            result.append(entity)
    return result
