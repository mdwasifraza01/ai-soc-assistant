import json
import os
from google import genai
from pydantic import BaseModel, Field
from typing import List

# 1. Define the strict structure we want the AI to return
class TriageResult(BaseModel):
    severity: str = Field(description="Must be exactly one of: Low, Medium, High, Critical")
    justification: str = Field(description="A brief explanation of why this severity level was chosen.")
    summary: str = Field(description="A 1-to-2 sentence plain English explanation of what happened.")
    mitre_tactic: str = Field(description="The primary MITRE ATT&CK Tactic name (e.g., Execution, Persistence).")
    mitre_technique_id: str = Field(description="The primary MITRE ATT&CK Technique ID (e.g., T1059, T1110).")
    remediation_steps: List[str] = Field(description="A list of 2 or 3 immediate, actionable steps for a human responder.")

def run_structured_triage():
    if not os.environ.get("GEMINI_API_KEY"):
        print("Error: GEMINI_API_KEY environment variable is not set.")
        return

    # Load all mock logs
    with open("mock_alerts.json", "r") as f:
        alerts = json.load(f)

    client = genai.Client()

    # System instruction telling the AI who it is and how to behave
    system_instruction = (
        "You are an expert Tier-1 SOC Incident Responder. Your job is to analyze "
        "raw logs and classify them strictly. You must analyze the data objectively and provide "
        "remediation steps following industry-standard incident response playbooks."
    )

    print(f"Processing all {len(alerts)} alerts with structured AI Triage...\n")

    for index, alert in enumerate(alerts, 1):
        print(f"--- Processing Alert #{index} ({alert.get('event_type')}) ---")
        
        # User prompt providing the raw material
        prompt = f"Analyze this raw security log:\n{json.dumps(alert)}"

        # Request generation with the enforced schema
        response = client.models.generate_content(
            model='gemini-2.5-flash',
            contents=prompt,
            config={
                "system_instruction": system_instruction,
                "response_mime_type": "application/json",
                "response_schema": TriageResult,
                "temperature": 0.1 # Low temperature for consistent, deterministic security analysis
            }
        )

        # The response text is now guaranteed to be valid JSON matching our class schema
        structured_data = json.loads(response.text)
        print(json.dumps(structured_data, indent=2))
        print("-" * 50 + "\n")

if __name__ == "__main__":
    run_structured_triage()