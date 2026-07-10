import json
import os
import ssl  
from google import genai
from pydantic import BaseModel, Field
from typing import List

# GLOBAL OVERRIDE: Bypasses self-signed inspection certificate proxy block roots
ssl._create_default_https_context = ssl._create_unverified_context

class TriageResult(BaseModel):
    severity: str = Field(description="Must be exactly one of: Low, Medium, High, Critical")
    justification: str = Field(description="A brief explanation of why this severity level was chosen.")
    summary: str = Field(description="A 1-to-2 sentence plain English explanation of what happened.")
    mitre_tactic: str = Field(description="The primary MITRE ATT&CK Tactic name (e.g., Reconnaissance, Initial Access, Execution, Persistence, Lateral Movement, Discovery, Exfiltration).")
    mitre_technique_id: str = Field(description="The primary MITRE ATT&CK Technique ID.")
    remediation_steps: List[str] = Field(description="A list of 2 or 3 immediate, actionable steps for a human responder.")
    sigma_rule: str = Field(description="A complete, production-grade SIEM SIGMA rule in standard YAML format matching this specific event log pattern.")

def triage_with_ai(alert_log, threat_intel):
    if not os.environ.get("GEMINI_API_KEY"):
        return None, "MISSING_KEY"
    try:
        client = genai.Client()
        system_instruction = (
            "You are an expert Tier-1 SOC Incident Responder and Senior Detection Engineer. Your job is to analyze "
            "raw logs alongside threat intel data, classify anomalies under MITRE metrics, and build a matching defensive Sigma signature."
        )
        prompt = f"Analyze this raw security telemetry payload:\n{json.dumps(alert_log)}\n\nThreat Metrics Context:\n{json.dumps(threat_intel)}"

        response = client.models.generate_content(
            model='gemini-2.5-flash',
            contents=prompt,
            config={
                "system_instruction": system_instruction,
                "response_mime_type": "application/json",
                "response_schema": TriageResult,
                "temperature": 0.1
            }
        )
        return json.loads(response.text), None
    except Exception as e:
        error_msg = str(e)
        # Catch if Google's servers are overloaded or busy
        if "503" in error_msg or "UNAVAILABLE" in error_msg:
            return None, "SERVER_OVERLOADED"
        if "429" in error_msg or "RESOURCE_EXHAUSTED" in error_msg:
            if "daily" in error_msg.lower() or "per day" in error_msg.lower() or "quota value: '20'" in error_msg.lower():
                return None, "DAILY_LIMIT"
            return None, "RATE_LIMIT"
        return None, error_msg

def chat_with_incident(alert_log, threat_intel, history, user_query):
    try:
        client = genai.Client()
        history_context = "\n".join([f"Human: {q}\nAI: {a}" for q, a in history])
        prompt = f"""
        You are a dedicated cyber security forensics bot assisting an investigator looking at this explicit alert log:
        LOG DATA: {json.dumps(alert_log)}
        INTEL FEED: {json.dumps(threat_intel)}
        PAST DISCUSSION CONTEXT: {history_context}
        NEW INVESTIGATOR QUERY: {user_query}
        Provide a detailed, expert cyber security analysis in plain markdown text. Be precise and technical.
        """
        response = client.models.generate_content(model='gemini-2.5-flash', contents=prompt)
        return response.text
    except Exception as e:
        return f"Investigation thread failed to respond: {str(e)}"