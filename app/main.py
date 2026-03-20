# app/main.py
# Pipeline orchestrator — wires all layers together in order.
# This is the single entry point for analysis logic.
# The UI calls analyze(); it does not touch any core module directly.

import sys
import os

# Allow imports from the project root regardless of where the script is run from
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from core.preprocessing import preprocess_url, preprocess_message
from core.feature_extraction import extract_all_features
from core.detection import run_detection
from core.scoring import calculate_score
from core.recommendation import get_recommendations


def analyze(url: str = "", message: str = "") -> dict:
    """
    Run the full phishing detection pipeline on the given inputs.

    Args:
        url:     Raw URL string from the user (may be empty)
        message: Raw message string from the user (may be empty)

    Returns:
        Result dict with keys:
          - score         (int, 0–100)
          - level         (str: SAFE / SUSPICIOUS / DANGEROUS)
          - reasons       (list of str)
          - recommendations (list of str)
          - features      (dict, for transparency/debugging)
    """
    # 1. Preprocess
    url_data     = preprocess_url(url)
    message_data = preprocess_message(message)

    # 2. Extract features
    features = extract_all_features(url_data, message_data)

    # 3. Run detection rules → list of triggered flags
    flags = run_detection(features)

    # 4. Score and classify
    score_result = calculate_score(flags)

    # 5. Get recommendations based on threat level
    recommendations = get_recommendations(score_result["level"])

    # 6. Assemble final output
    return {
        "score":           score_result["score"],
        "level":           score_result["level"],
        "reasons":         score_result["reasons"],
        "recommendations": recommendations,
        "features":        features,          # exposed for transparency
    }


# ---------------------------------------------------------------------------
# CLI mode — run directly for quick testing: python app/main.py
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    print("=== Phishing Detector — CLI Test ===\n")

    test_cases = [
        {
            "label": "Test 1: Clearly malicious",
            "url":   "http://192.168.1.1/verify-account-login",
            "msg":   "URGENT: Enter your OTP immediately or your account will be suspended.",
        },
        {
            "label": "Test 2: Suspicious email",
            "url":   "http://paypal.com.account-verify.net/login",
            "msg":   "Please verify your account to avoid suspension.",
        },
        {
            "label": "Test 3: Likely safe",
            "url":   "https://github.com",
            "msg":   "Check out this open source project.",
        },
    ]

    for case in test_cases:
        print(f"--- {case['label']} ---")
        print(f"URL: {case['url']}")
        print(f"MSG: {case['msg']}")
        result = analyze(url=case["url"], message=case["msg"])
        print(f"Score: {result['score']}  |  Level: {result['level']}")
        print("Reasons:")
        for r in result["reasons"]:
            print(f"  • {r}")
        print("Recommendations:")
        for rec in result["recommendations"]:
            print(f"  > {rec}")
        print()
