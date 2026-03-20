# core/feature_extraction.py
# Converts preprocessed input into a flat feature dictionary.
# All features are deterministic — same input always yields same output.
# This layer does NOT score or judge; it only measures.

import re
from config.feature_config import (
    URGENT_WORDS,
    OTP_PASSWORD_WORDS,
    FINANCIAL_WORDS,
    VERIFY_LOGIN_WORDS,
    URL_LENGTH_THRESHOLD,
    NUM_DOTS_THRESHOLD,
)


# ---------------------------------------------------------------------------
# URL FEATURES
# ---------------------------------------------------------------------------

def extract_url_features(url_data: dict) -> dict:
    """
    Extract numeric and binary features from a preprocessed URL dict.

    Args:
        url_data: output from preprocessing.preprocess_url()

    Returns:
        dict of URL feature name → value
    """
    if not url_data.get("parsed"):
        # No valid URL provided — all features default to neutral
        return {
            "url_length": 0,
            "has_ip_address": False,
            "has_https": False,
            "num_dots": 0,
        }

    normalized = url_data["normalized"]
    parsed = url_data["parsed"]
    netloc = parsed.netloc  # e.g., "192.168.1.1" or "paypal.com.evil.org"

    return {
        # Total character length of the full URL
        "url_length": len(normalized),

        # True if the host is a raw IP address (IPv4)
        # Legitimate sites almost never use raw IPs
        "has_ip_address": _is_ip_address(netloc),

        # True if scheme is https
        "has_https": parsed.scheme == "https",

        # Count dots in the host — many dots = subdomain abuse
        "num_dots": netloc.count("."),
    }


def _is_ip_address(host: str) -> bool:
    """Return True if host is an IPv4 address (e.g., 192.168.1.1)."""
    # Strip port if present (e.g., "192.168.1.1:8080")
    host = host.split(":")[0]
    ipv4_pattern = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    return bool(ipv4_pattern.match(host))


# ---------------------------------------------------------------------------
# CONTENT FEATURES
# ---------------------------------------------------------------------------

def extract_content_features(message_data: dict) -> dict:
    """
    Check whether the message contains known phishing keyword patterns.

    Args:
        message_data: output from preprocessing.preprocess_message()

    Returns:
        dict of content feature name → bool
    """
    if not message_data.get("normalized"):
        return {
            "contains_urgent_words": False,
            "contains_otp_or_password": False,
            "contains_financial_words": False,
            "contains_verify_or_login": False,
        }

    text = message_data["normalized"]

    return {
        "contains_urgent_words":    _contains_any(text, URGENT_WORDS),
        "contains_otp_or_password": _contains_any(text, OTP_PASSWORD_WORDS),
        "contains_financial_words": _contains_any(text, FINANCIAL_WORDS),
        "contains_verify_or_login": _contains_any(text, VERIFY_LOGIN_WORDS),
    }


def _contains_any(text: str, keywords: list) -> bool:
    """Return True if any keyword from the list appears in the text."""
    for keyword in keywords:
        if keyword in text:
            return True
    return False


# ---------------------------------------------------------------------------
# COMBINED EXTRACTOR
# ---------------------------------------------------------------------------

def extract_all_features(url_data: dict, message_data: dict) -> dict:
    """
    Run all feature extractors and return a single merged feature dict.

    Args:
        url_data: output from preprocess_url()
        message_data: output from preprocess_message()

    Returns:
        Combined feature dict with all URL and content features
    """
    url_features = extract_url_features(url_data)
    content_features = extract_content_features(message_data)

    # Merge both dicts — keys are guaranteed unique across the two
    return {**url_features, **content_features}
