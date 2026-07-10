import streamlit as st
import json
from datetime import datetime
from dotenv import load_dotenv
import os

# Import custom structured modular architecture blocks
import db_manager as db
import threat_intel as intel
import ai_engine as ai

# Load background local secret definitions safely
load_dotenv()

# Instantiate database structures dynamically
db.init_db()

# Universal Cross-Platform Certificate Store Injection
try:
    import truststore
    truststore.inject_into_urllib3()
except ImportError:
    pass

# 1. Page Configuration & Custom Styling
st.set_page_config(page_title="AI SOC Alert Triage Assistant", layout="wide")
st.title("🛡️ Agentic AI SOC Analyst & Detection Platform")
st.markdown("##### *Enterprise-Grade Triage Engine with Dynamic JSON Log Integration*")

# Custom Cyber Security Background, Dashboard Glow, and Smooth Scroll behavior
st.markdown(
    """
    <style>
    html {
        scroll-behavior: smooth;
    }
    .stApp { background: linear-gradient(145deg, #0a0e14 0%, #111622 100%) !important; }
    div[data-testid="stJson"] { background-color: #070a10 !important; border: 1px solid #1e293b !important; border-radius: 8px; padding: 15px; }
    .stChatMessage { background-color: #131926 !important; border: 1px solid #1e293b !important; border-radius: 8px; }
    hr { border-top: 1px solid #1e293b !important; }
    
    /* Metrics Custom Styling */
    .metric-card {
        background-color: #0d1527;
        border: 1px solid #1e293b;
        border-radius: 6px;
        padding: 12px;
        margin-top: 10px;
        font-family: monospace;
    }
    
    /* Sidebar Footer Contact Layout */
    .contact-footer {
        border-top: 1px solid #1e293b;
        margin-top: 40px;
        padding-top: 20px;
        font-family: monospace;
    }
    .icon-container {
        display: flex;
        gap: 15px;
        align-items: center;
    }
    .cyber-icon {
        display: flex;
        justify-content: center;
        align-items: center;
        width: 40px;
        height: 40px;
        border-radius: 50%;
        background-color: #0d1527;
        border: 1px solid #1e293b;
        text-decoration: none !important;
        font-size: 16px;
        transition: all 0.2s ease-in-out;
    }
    .cyber-icon:hover {
        border-color: #00bcff;
        box-shadow: 0 0 8px rgba(0, 188, 255, 0.4);
        background-color: #131926;
    }
    </style>
    """,
    unsafe_allow_html=True
)

# 2. MITRE Matrix Visual Helper Component
def render_mitre_matrix(active_tactic):
    st.markdown("#### 📊 Dynamic MITRE ATT&CK Tactic Alignment")
    tactics = ["Reconnaissance", "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Exfiltration"]
    cols = st.columns(5)
    for index, tactic in enumerate(tactics):
        col_target = cols[index % 5]
        if active_tactic.lower() in tactic.lower() or tactic.lower() in active_tactic.lower():
            col_target.markdown(f"<div style='background-color:#7a1515; color:white; padding:10px; border-radius:5px; text-align:center; border:2px solid #ff4b4b; font-weight:bold; font-size:12px; margin-bottom:10px;'>🎯 {tactic}</div>", unsafe_allow_html=True)
        else:
            col_target.markdown(f"<div style='background-color:#1e242b; color:#85929E; padding:10px; border-radius:5px; text-align:center; border:1px solid #2c3e50; font-size:12px; margin-bottom:10px;'>{tactic}</div>", unsafe_allow_html=True)

# Initialize Core Volatile Session Architecture
if "current_analysis" not in st.session_state: st.session_state.current_analysis = None
if "chat_history" not in st.session_state: st.session_state.chat_history = []
if "last_log_source" not in st.session_state: st.session_state.last_log_source = None
if "active_id" not in st.session_state: st.session_state.active_id = None
if "scroll_trigger" not in st.session_state: st.session_state.scroll_trigger = False

# Sidebar Ingest Storage List Renderer
with st.sidebar:
    st.markdown("### 📜 Permanent Triage History")
    past_alerts = db.get_all_triaged_alerts()
    if not past_alerts:
        st.info("No saved records located in database yet.")
    else:
        for alert_id, ts, host, ev_type in past_alerts:
            if st.button(f"🕒 {ts} | {host}\n↳ {ev_type}", key=f"hist_{alert_id}", use_container_width=True):
                record = db.get_alert_by_id(alert_id)
                if record:
                    st.session_state.current_analysis = {"result": record["triage_result"], "intel": record["intel_feed"]}
                    st.session_state.chat_history = record["chat_history"]
                    st.session_state.last_log_source = f"db_{alert_id}"
                    st.session_state.active_id = alert_id
                    st.session_state.scroll_trigger = True  
                    st.rerun()
                    
    # --- CYBER ICON BADGE CONNECT FOOTER ---
    st.markdown(
        """
        <div class='contact-footer'>
            <div class='icon-container'>
                <a href='mailto:elliota241@gmail.com' title='Send Email' class='cyber-icon'>✉️</a>
                <a href='https://x.com/elliotaaaaaaaa' target='_blank' title='Visit X Profile' class='cyber-icon' style='font-family: sans-serif; font-weight: bold;'>𝕏</a>
            </div>
        </div>
        """, 
        unsafe_allow_html=True
    )

# Dashboard Content Ingestion Form Matrix
st.subheader("📥 Raw Alert Ingestion Hub")
up_col1, up_col2 = st.columns([1, 1])

try:
    with open("mock_alerts.json", "r") as f: mock_alerts = json.load(f)
except FileNotFoundError: mock_alerts = []

with up_col1: uploaded_file = st.file_uploader("📂 Upload Custom Raw SIEM Log (.json)", type=["json"])
with up_col2:
    alert_options = [f"Alert #{i}: {a.get('event_type', 'Unknown')} ({a.get('hostname', 'Unknown')})" for i, a in enumerate(mock_alerts, 1)]
    selected_option = st.selectbox("Or select from Mock Queue:", alert_options, disabled=(uploaded_file is not None))

if uploaded_file is not None:
    try:
        raw_content = uploaded_file.read().decode("utf-8-sig").strip()
        selected_alert = json.loads(raw_content)
        if isinstance(selected_alert, list): selected_alert = selected_alert[0]
        current_source_signature = f"uploaded_{uploaded_file.name}_{uploaded_file.size}"
        alert_id_to_use = f"up_{hash(current_source_signature) & 0xffffffff:x}"
    except Exception as e: st.error(f"JSON Parse Exception: {e}"); st.stop()
else:
    if mock_alerts:
        idx = alert_options.index(selected_option)
        selected_alert = mock_alerts[idx]
        current_source_signature = f"mock_{idx}"
        alert_id_to_use = f"mock_{idx}"
    else: st.warning("Please ingest log data payloads to proceed."); st.stop()

if st.session_state.last_log_source != current_source_signature and not str(st.session_state.last_log_source).startswith("db_"):
    st.session_state.current_analysis = None
    st.session_state.chat_history = []
    st.session_state.last_log_source = current_source_signature
    st.session_state.active_id = alert_id_to_use

col1, col2 = st.columns([1, 1.3])
with col1: 
    st.markdown("#### 📄 Telemetry Log Details")
    st.json(selected_alert)

with col2: 
    st.markdown("#### 🤖 AI Triage Controls")
    trigger_analysis = st.button("🚀 Analyze Alert with AI", type="primary", use_container_width=True)
    
    # Platform Health & Environment Metrics
    st.markdown("### 🖥️ Platform Health & Environment Metrics")
    
    gemini_status = "🟢 ACTIVE" if os.environ.get("GEMINI_API_KEY") else "🔴 OFFLINE"
    abuse_status = "🟢 ACTIVE" if os.environ.get("ABUSEIPDB_API_KEY") else "🔴 OFFLINE"
    total_db_records = len(past_alerts)
    
    m_col1, m_col2 = st.columns(2)
    with m_col1:
        st.markdown(f"""
        <div class='metric-card'>
            <span style='color: #85929E;'>AI ENGINE CORE:</span><br>
            <b style='font-size: 14px; color: #00ff66;'>{gemini_status}</b>
        </div>
        """, unsafe_allow_html=True)
        st.markdown(f"""
        <div class='metric-card'>
            <span style='color: #85929E;'>THREAT INTEL CORE:</span><br>
            <b style='font-size: 14px; color: #00ff66;'>{abuse_status}</b>
        </div>
        """, unsafe_allow_html=True)
        
    with m_col2:
        st.markdown(f"""
        <div class='metric-card' style='height: 102px;'>
            <span style='color: #85929E;'>DB INCIDENT LEDGER:</span><br>
            <b style='font-size: 24px; color: #00bcff;'>{total_db_records}</b> <span style='color: #85929E;'>saved cases</span>
        </div>
        """, unsafe_allow_html=True)

# Operational Analysis Execution Flow
if trigger_analysis or st.session_state.current_analysis is not None:
    if st.session_state.current_analysis is None:
        with st.spinner("Executing structural intelligence validation layers..."):
            intel_data = intel.enrich_ip_data(selected_alert) 
        with st.spinner("Processing expert response schema parameters..."):
            result, error_state = ai.triage_with_ai(selected_alert, intel_data)
        
        if result is not None:
            st.session_state.current_analysis = {"result": result, "intel": intel_data}
            db.save_triage(st.session_state.active_id, datetime.now().strftime("%Y-%m-%d %H:%M"), selected_alert.get("hostname", "Unknown"), selected_alert.get("event_type") or result.get("mitre_tactic") or "Anomaly", selected_alert, intel_data, result, [])
            st.session_state.scroll_trigger = True  
            st.rerun()
        else:
            if error_state == "SERVER_OVERLOADED":
                st.warning("☁️ **Google GenAI API Servers Experiencing High Demand**")
                st.info("The free-tier server infrastructure is temporarily overloaded with global traffic. Wait a few moments for the workload spike to settle down, then click **🚀 Analyze Alert with AI** again.")
                st.stop()
            elif error_state == "DAILY_LIMIT": st.error("🛑 **Daily Quota Ceiling Reached (20 Requests/Day)**"); st.stop()
            elif error_state == "RATE_LIMIT": st.warning("⏳ **API Cooldown Triggered**"); st.info("Free rate limiter limits exceeded. Please wait 45-60 seconds and retry analysis."); st.stop()
            else: st.error(f"⚠️ Core Engine Exception: {error_state}"); st.stop()
            
    result = st.session_state.current_analysis["result"]
    intel_data = st.session_state.current_analysis["intel"]
    
    st.markdown("<div id='triage-results'></div>", unsafe_allow_html=True)
    
    st.markdown("---")
    with st.expander("🌐 Live Threat Intel Feed Data Received", expanded=True): st.write(intel_data)
        
    severity = result.get('severity', 'Low')
    if severity == "Critical": st.error(f"### Severity: {severity}")
    elif severity == "High": st.warning(f"### Severity: {severity}")
    elif severity == "Medium": st.info(f"### Severity: {severity}")
    else: st.success(f"### Severity: {severity}")
    
    st.markdown(f"**Justification:** {result.get('justification')}")
    st.markdown("---")
    render_mitre_matrix(result.get('mitre_tactic', ''))
    st.markdown(f"**Identified Technique Target ID:** `{result.get('mitre_technique_id')}`")
    st.markdown("---")
    st.markdown("#### 📋 Plain-English Summary"); st.info(result.get('summary'))
    st.markdown("#### 🛡️ Playbook Remediation Actions")
    for step in result.get('remediation_steps', []): st.write(f"- [ ] {step}")
    st.markdown("---")
    st.markdown("#### ⚡ Automated Detection Engineering Node")
    
    sigma = result.get('sigma_rule', '')
    if sigma:
        clean_yaml = sigma.replace("```yaml", "").replace("```", "")
        st.code(clean_yaml, language="yaml")
        st.download_button("💾 Download Defensive Sigma Rule (.yml)", data=clean_yaml, file_name=f"sigma_{st.session_state.active_id}.yml", mime="text/yaml", use_container_width=True)

    st.markdown("---")
    st.markdown("#### 💬 Deep Investigation Node Chat")
    for chat_q, chat_a in st.session_state.chat_history:
        st.chat_message("user").write(chat_q)
        st.chat_message("assistant").write(chat_a)
        
    user_query = st.chat_input("Ask a follow-up about this breach...")
    if user_query:
        st.chat_message("user").write(user_query)
        with st.spinner("Analyzing artifacts..."):
            bot_response = ai.chat_with_incident(selected_alert, intel_data, st.session_state.chat_history, user_query)
        st.session_state.chat_history.append((user_query, bot_response))
        db.save_triage(st.session_state.active_id, datetime.now().strftime("%Y-%m-%d %H:%M") if not str(st.session_state.last_log_source).startswith("db_") else past_alerts[0][1], selected_alert.get("hostname", "Unknown"), selected_alert.get("event_type") or "Anomaly", selected_alert, intel_data, result, st.session_state.chat_history)
        st.session_state.scroll_trigger = True  
        st.rerun()

    if st.session_state.scroll_trigger:
        st.session_state.scroll_trigger = False  
        st.components.v1.html(
            """
            <script>
                window.parent.document.getElementById('triage-results').scrollIntoView({behavior: 'smooth'});
            </script>
            """,
            height=0,
            width=0
        )