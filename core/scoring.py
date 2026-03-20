# core/scoring.py
# Takes triggered flags, applies weights, and produces a final risk score + level.
# This layer answers: "HOW BAD is it?" — detection logic lives in detection.py.

from config.feature_config import SCORING_WEIGHTS, THRESHOLDS


def calculate_score(flags: list[dict]) -> dict:
    """
    Sum weights for all triggered flags and classify the result.

    Args:
        flags: list of flag dicts from detection.run_detection()

    Returns:
        dict with:
          - raw_score:   uncapped integer sum of weights
          - score:       clamped to 0–100
          - level:       "SAFE" | "SUSPICIOUS" | "DANGEROUS"
          - reasons:     list of human-readable reason strings
    """
    raw_score = 0
    reasons = []

    for flag in flags:
        key = flag["key"]
        weight = SCORING_WEIGHTS.get(key, 0)
        raw_score += weight
        reasons.append(flag["reason"])

    # Clamp score to valid 0–100 range
    score = min(raw_score, 100)
    score = max(score, 0)

    level = _classify(score)

    return {
        "raw_score": raw_score,
        "score": score,
        "level": level,
        "reasons": reasons,
    }


def _classify(score: int) -> str:
    """Map a numeric score to a threat level string."""
    safe_min,       safe_max       = THRESHOLDS["safe"]
    suspicious_min, suspicious_max = THRESHOLDS["suspicious"]
    dangerous_min,  dangerous_max  = THRESHOLDS["dangerous"]

    if safe_min <= score < safe_max:
        return "SAFE"
    elif suspicious_min <= score < suspicious_max:
        return "SUSPICIOUS"
    else:
        return "DANGEROUS"
