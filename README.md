# 🛡️ Agentic AI SOC Analyst — Production-Grade Triage Automation Engine

An autonomous, blue-team intelligence layer designed to ingest raw SIEM telemetry logs, dynamically correlate real-time threat indicators, map threat vectors directly to the MITRE ATT&CK framework, and compile production-ready SIEM detection rules.

## 🚀 Key Framework Nodes
* **Dynamic Ingestion Layer:** High-speed processing engine tuned for structural JSON log telemetry pattern isolation.
* **Threat Intelligence Loop:** Real-time background pipelines querying global reputation registries for live risk-confidence score tracking.
* **Structured Reasoning Framework:** Enforces deterministic Pydantic schema logic to completely isolate runtime abstractions and eliminate model drift.
* **Automated Detection Engineering:** Programmatically translates live triage metadata into fully syntax-valid, downloadable YAML **Sigma Rules**.
* **Stateful Investigation Terminal:** Interactive deep-forensics terminal powered by a persistent local relational database architecture.

---

## 🌐 Live Platform — No Complex Setup Required

| Runtime Interface | Setup Protocol | System Dependency |
| :--- | :--- | :--- |
| **Streamlit Web UI** | Fully Automated | Local SQLite Instance |
| **Forensic Core Engine** | Independent Node Modules | Python 3.10+ |

---

## 🛠️ Deep Deployment & Local Inference

### 1. Clone the Architecture Source
Run this command on any operating system to bring the codebase down locally:
```bash
git clone [https://github.com/mdwasifraza01/ai-soc-assistant.git](https://github.com/mdwasifraza01/ai-soc-assistant.git)
cd ai-soc-assistant
```

### 2. Platform Installation Guides
🪟 Windows Setup (CMD / PowerShell)
```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

🐧 Linux Setup (Ubuntu / Debian / Kali)
```
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

🍏 macOS Setup (Intel / Apple Silicon)
```
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 3. Configure Local Environment State
Create an isolated configuration file named .env in your root workspace path:
```
GEMINI_API_KEY=your_gemini_api_key_here
ABUSEIPDB_API_KEY=your_abuseipdb_api_key_here
```

### 4. Execution Sequence
Run this launch command inside your active virtual environment to boot up the platform interface:
```
streamlit run app.py
```

---

## 📦 Technical Architecture Specifications

| Analytical Component | Engine Type | Core Performance Target |
| :--- | :--- | :--- |
| **Triage Parser** | Structural JSON Logic | Asset IP Extraction & Risk Profiling |
| **Reasoning Core** | Gemini GenAI API | Pydantic Enforced Output & Playbook Generation |
| **State Persistence** | SQLite Engine | Multi-Turn Investigative Log Storage |
| **Signature Node** | YAML Compiler | Production SIEM Sigma Rule Engineering |

---

## 🔒 Blue-Team Core Features

* **Zero Data Drift:** Enforces strict parameter boundaries across all analytical nodes to secure predictable outputs during live incident handling.
* **Automated Defense Playbooks:** Instantly compiles high-fidelity isolation instructions for active response teams.
* **Cross-SIEM Rule Portability:** Outputs standard signatures ready for direct deployment across modern enterprise environments.

---

## 🖥️ Operational Workflow & Usage

### Step 1: Ingest Raw Telemetry Logs
Upload or feed raw SIEM alerts into the parser console. The ingestion layer instantly normalizes key-value mappings like source IPs, timestamps, and suspicious process hashes.

### Step 2: Live Forensic Investigation
Interact with the built-in AI triage terminal to dynamically ask deep investigative queries. The system automatically maintains context history inside the local relational database block for comprehensive timeline tracking.

### Step 3: Signature Generation & Export
Click the export action button to instantly generate validated YAML detection signatures tailored for direct enterprise SIEM implementation.
