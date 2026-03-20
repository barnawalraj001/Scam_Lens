# core/recommendation.py
# Maps threat level to a list of recommended user actions.
# Pure lookup logic — no analysis, no scoring.

RECOMMENDATIONS = {
    "SAFE": [
        "No immediate threats detected.",
        "Proceed normally, but always stay cautious online.",
    ],
    "SUSPICIOUS": [
        "Do NOT click any links without verifying the source first.",
        "Contact the sender through an official channel to confirm authenticity.",
        "Do not provide any personal information.",
        "Check the URL carefully for misspellings or unusual domains.",
    ],
    "DANGEROUS": [
        "Do NOT click this link.",
        "Do NOT enter any personal, financial, or login information.",
        "Block the sender immediately.",
        "Report this message as phishing to your email/messaging provider.",
        "If you already clicked the link, change your passwords immediately.",
    ],
}


def get_recommendations(level: str) -> list[str]:
    """
    Return a list of action recommendations based on the threat level.

    Args:
        level: "SAFE" | "SUSPICIOUS" | "DANGEROUS"

    Returns:
        List of recommendation strings
    """
    return RECOMMENDATIONS.get(level, ["Unable to determine threat level."])
