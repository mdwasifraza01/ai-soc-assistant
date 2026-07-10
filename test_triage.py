import json
import os
from google import genai

def test_ai_triage():
    # 1. Ensure the API key is present in the environment
    if not os.environ.get("GEMINI_API_KEY"):
        print("Error: GEMINI_API_KEY environment variable is not set.")
        return

    # 2. Load our mock alerts from Phase 1
    try:
        with open("mock_alerts.json", "r") as f:
            alerts = json.load(f)
    except FileNotFoundError:
        print("Error: 'mock_alerts.json' not found. Please run your log generator script first.")
        return

    # Let's grab the critical log (the last one in the file)
    target_alert = alerts[-1]
    
    print("--- Sending Raw Log to Gemini ---")
    print(json.dumps(target_alert, indent=2))
    print("-" * 34)

    # 3. Initialize the GenAI Client (automatically picks up GEMINI_API_KEY)
    client = genai.Client()

    # 4. Craft the query instructions
    prompt = f"""
    You are an expert Tier-1 SOC Security Analyst. Look at this raw alert log:
    {json.dumps(target_alert)}

    Please provide:
    1. A single-sentence summary explaining what happened.
    2. A suggested triage severity (Low, Medium, High, Critical).
    3. The closest matching MITRE ATT&CK Tactic and Technique ID.
    4. Two quick, actionable remediation steps for a human analyst.
    """

    # 5. Get response from Gemini 2.5 Flash (ideal for fast processing and logging tasks)
    response = client.models.generate_content(
        model='gemini-2.5-flash',
        contents=prompt
    )

    print("\n--- AI Analyst Response ---")
    print(response.text)
    print("-" * 27)

if __name__ == "__main__":
    test_ai_triage()