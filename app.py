"""
app.py - entry point of PCAP Dashboard V1.

Run with:
    streamlit run app.py

This file is intentionally tiny: all the logic lives in the src/ package.
    src/pcap_analyzer.py - reads the capture and extracts the data
    src/ai_assistant.py  - asks the AI and verifies its evidence
    src/dashboard.py     - the Streamlit user interface
"""

from src.dashboard import main

main()
