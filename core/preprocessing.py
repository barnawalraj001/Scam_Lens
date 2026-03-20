# core/preprocessing.py
# Cleans and normalizes raw user input before feature extraction.
# Rule: this layer only prepares data — it does NOT analyze it.

from urllib.parse import urlparse


def preprocess_url(url: str) -> dict:
    """
    Parse and normalize a raw URL string.

    Returns a dict with:
      - raw: original input
      - normalized: lowercased, stripped
      - parsed: urllib ParseResult (scheme, netloc, path, etc.)
    """
    if not url or not url.strip():
        return {"raw": "", "normalized": "", "parsed": None}

    normalized = url.strip().lower()

    # Add scheme if missing so urlparse works correctly
    if not normalized.startswith(("http://", "https://")):
        normalized = "http://" + normalized

    parsed = urlparse(normalized)

    return {
        "raw": url,
        "normalized": normalized,
        "parsed": parsed,
    }


def preprocess_message(message: str) -> dict:
    """
    Clean and tokenize a raw message string.

    Returns a dict with:
      - raw: original input
      - normalized: lowercased, stripped
      - tokens: list of individual words (split on whitespace)
    """
    if not message or not message.strip():
        return {"raw": "", "normalized": "", "tokens": []}

    normalized = message.strip().lower()

    # Simple whitespace tokenization — sufficient for keyword matching
    tokens = normalized.split()

    return {
        "raw": message,
        "normalized": normalized,
        "tokens": tokens,
    }
