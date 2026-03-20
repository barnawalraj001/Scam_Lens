# core/detection.py
# Applies rules to the feature dict and returns a list of triggered flags.
# This layer answers: "WHAT fired?" — not "how bad is it?"
# Scoring severity is handled by scoring.py.

from config.feature_config import URL_LENGTH_THRESHOLD, NUM_DOTS_THRESHOLD


def run_detection(features: dict) -> list[dict]:
    """
    Evaluate each feature against its detection rule.
    Returns a list of flag dicts for every rule that triggered.

    Each flag dict contains:
      - key:    internal identifier (maps to a weight in SCORING_WEIGHTS)
      - reason: human-readable explanation shown to the user
    """
    flags = []

    # --- URL FEATURES ---

    if features.get("has_ip_address"):
        flags.append({
            "key": "has_ip_address",
            "reason": "URL uses a raw IP address instead of a domain name",
        })

    if not features.get("has_https") and features.get("url_length", 0) > 0:
        # Only flag missing HTTPS when a URL was actually provided
        flags.append({
            "key": "no_https",
            "reason": "URL does not use HTTPS (connection is not encrypted)",
        })

    if features.get("url_length", 0) > URL_LENGTH_THRESHOLD:
        flags.append({
            "key": "long_url",
            "reason": f"URL is unusually long ({features['url_length']} characters), which can hide the true destination",
        })

    if features.get("num_dots", 0) > NUM_DOTS_THRESHOLD:
        flags.append({
            "key": "many_dots",
            "reason": f"URL contains {features['num_dots']} dots — possible subdomain abuse (e.g., paypal.com.evil.org)",
        })

    # --- CONTENT FEATURES ---

    if features.get("contains_urgent_words"):
        flags.append({
            "key": "contains_urgent_words",
            "reason": "Message contains urgent/threatening language (a common social engineering tactic)",
        })

    if features.get("contains_otp_or_password"):
        flags.append({
            "key": "contains_otp_or_password",
            "reason": "Message requests an OTP, password, or verification code",
        })

    if features.get("contains_financial_words"):
        flags.append({
            "key": "contains_financial_words",
            "reason": "Message contains financial bait words (bank, credit card, prize, etc.)",
        })

    if features.get("contains_verify_or_login"):
        flags.append({
            "key": "contains_verify_or_login",
            "reason": "Message asks you to verify, log in, or confirm account details",
        })

    return flags
