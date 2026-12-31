"""Optional, explicitly configured language model. Only structured summaries may leave this process."""

import os

import httpx

from .detection import RULES, SEVERITIES


def analyze(incidents):
    rows = sorted(incidents, key=lambda i: (SEVERITIES.index(i.severity), -i.ts))
    facts = [
        {
            "category": row.kind,
            "severity": row.severity,
            "state": row.status,
            "affected_services": len(row.affected),
        }
        for row in rows[:30]
    ]
    if not facts:
        return {"mode": "Local guidance", "text": "No incidents to review."}
    fallback = []
    for kind in dict.fromkeys(r.kind for r in rows):
        title, _, action = RULES[kind]
        matches = [row for row in rows if row.kind == kind]
        affected = max(len(r.affected) for r in matches)
        impact = (
            f" Up to {affected} dependent services reported failures. Check the shared dependency first."
            if affected
            else ""
        )
        fallback.append(f"{title} ({len(matches)}).{impact} {action}")
    label = "Local guidance"
    model = os.getenv("OLLAMA_MODEL")
    if model:
        try:
            endpoint = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
            response = httpx.post(
                endpoint.rstrip("/") + "/api/generate",
                json={
                    "model": model,
                    "stream": False,
                    "options": {"num_predict": 360, "temperature": 0.15},
                    "prompt": "You are a SOC analyst. Summarize these filtered incidents in concise English. "
                    "Distinguish likely causes from facts and recommend read-only checks. "
                    "No commands or intervention. Do not invent details. " + str(facts),
                },
                timeout=45,
                trust_env=False,
            )
            response.raise_for_status()
            text = response.json()["response"].strip()
            if text:
                return {"mode": "AI · " + model, "text": text}
        except (httpx.HTTPError, KeyError, ValueError, TypeError, AttributeError):
            pass
        label += " · AI unavailable"
    return {"mode": label, "text": "\n\n".join(fallback)}
