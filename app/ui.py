# app/ui.py
# Streamlit UI — input collection and result rendering.
# This layer only handles display. All analysis is delegated to main.analyze().

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import streamlit as st
from app.main import analyze

# ---------------------------------------------------------------------------
# PAGE CONFIG
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="Scam Lens — Phishing Detector",
    page_icon="🔍",
    layout="centered",
)

# ---------------------------------------------------------------------------
# HEADER
# ---------------------------------------------------------------------------
st.title("🔍 Scam Lens")
st.caption("AI-powered phishing & scam detection • MVP v1.0")
st.divider()

# ---------------------------------------------------------------------------
# INPUT SECTION
# ---------------------------------------------------------------------------
st.subheader("Analyze a URL or Message")

url_input = st.text_input(
    label="URL (optional)",
    placeholder="e.g. http://192.168.1.1/verify-account",
)

message_input = st.text_area(
    label="Message (optional)",
    placeholder="e.g. URGENT: Enter your OTP or your account will be locked.",
    height=120,
)

analyze_clicked = st.button("🔎 Analyze", use_container_width=True)

# ---------------------------------------------------------------------------
# ANALYSIS & RESULTS
# ---------------------------------------------------------------------------
if analyze_clicked:
    if not url_input.strip() and not message_input.strip():
        st.warning("Please enter a URL or a message to analyze.")
    else:
        with st.spinner("Analyzing..."):
            result = analyze(url=url_input, message=message_input)

        st.divider()
        st.subheader("Results")

        # --- Threat Level Badge ---
        level = result["level"]
        level_colors = {
            "SAFE":       ("🟢", "green"),
            "SUSPICIOUS": ("🟡", "orange"),
            "DANGEROUS":  ("🔴", "red"),
        }
        icon, color = level_colors.get(level, ("⚪", "gray"))
        st.markdown(
            f"### {icon} Threat Level: :{color}[**{level}**]"
        )

        # --- Risk Score ---
        score = result["score"]
        st.metric(label="Risk Score", value=f"{score} / 100")
        st.progress(score / 100)

        st.divider()

        # --- Reasons ---
        st.subheader("Why was this flagged?")
        if result["reasons"]:
            for reason in result["reasons"]:
                st.markdown(f"- {reason}")
        else:
            st.markdown("- No suspicious signals detected.")

        st.divider()

        # --- Recommendations ---
        st.subheader("What should you do?")
        for rec in result["recommendations"]:
            st.markdown(f"- {rec}")

        # --- Feature Debug Panel (collapsed by default) ---
        with st.expander("🔬 Raw Feature Breakdown (for transparency)"):
            st.json(result["features"])

# ---------------------------------------------------------------------------
# FOOTER
# ---------------------------------------------------------------------------
st.divider()
st.caption("Scam Lens MVP — Rule-based detection only. Not a substitute for professional security tools.")
