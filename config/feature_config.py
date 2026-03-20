# config/feature_config.py
# Central configuration for all keyword lists and scoring weights.
# To tune detection behavior, edit ONLY this file.

# ---------------------------------------------------------------------------
# KEYWORD LISTS
# ---------------------------------------------------------------------------

# Words that create a false sense of urgency
URGENT_WORDS = [
    "urgent", "immediately", "alert", "action required", "act now",
    "limited time", "expires", "expiring", "deadline", "warning",
    "attention", "important notice", "suspended", "suspension",
    "locked", "restricted", "verify now", "respond now",
]

# Words associated with credential/OTP theft
OTP_PASSWORD_WORDS = [
    "otp", "one-time password", "one time password", "passcode",
    "password", "pin", "secret code", "verification code",
    "auth code", "authentication code", "2fa", "two-factor",
]

# Words associated with financial fraud
FINANCIAL_WORDS = [
    "bank", "credit card", "debit card", "account number", "routing number",
    "wire transfer", "transaction", "payment", "invoice", "refund",
    "cashback", "prize", "lottery", "winner", "claim your",
    "bitcoin", "crypto", "wallet", "ssn", "social security",
]

# Words used to lure users into fake login/verification flows
VERIFY_LOGIN_WORDS = [
    "verify", "login", "log in", "sign in", "confirm your",
    "update your", "validate", "authenticate", "re-enter",
    "submit your", "provide your", "enter your",
]

# ---------------------------------------------------------------------------
# URL THRESHOLDS
# ---------------------------------------------------------------------------

# URLs longer than this character count are considered suspicious
URL_LENGTH_THRESHOLD = 75

# More dots than this in a URL is suspicious (subdomain abuse)
NUM_DOTS_THRESHOLD = 3

# ---------------------------------------------------------------------------
# SCORING WEIGHTS
# Each flag maps to the number of points added to the raw risk score.
# Groups: HIGH (20–30), MEDIUM (10–20), LOW (5–10)
# ---------------------------------------------------------------------------

SCORING_WEIGHTS = {
    # HIGH RISK
    "has_ip_address":          25,  # IP in URL = almost always malicious
    "contains_otp_or_password": 25,  # Asking for OTP/password = credential theft

    # MEDIUM RISK
    "contains_urgent_words":    15,  # Urgency is a classic social engineering tactic
    "contains_financial_words": 15,  # Financial bait
    "contains_verify_or_login": 10,  # Fake login/verify flow
    "no_https":                 15,  # Legitimate sites use HTTPS

    # LOW RISK
    "long_url":                  7,  # Long URLs often hide the true destination
    "many_dots":                 8,  # Subdomain abuse (e.g., paypal.com.evil.com)
}

# ---------------------------------------------------------------------------
# CLASSIFICATION THRESHOLDS
# ---------------------------------------------------------------------------

THRESHOLDS = {
    "safe":       (0,  30),   # 0–29  → SAFE
    "suspicious": (30, 70),   # 30–69 → SUSPICIOUS
    "dangerous":  (70, 101),  # 70–100 → DANGEROUS
}
