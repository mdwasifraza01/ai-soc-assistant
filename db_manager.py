import sqlite3
import json
import os

DB_FILE = "soc_triage.db"

def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id TEXT PRIMARY KEY,
            timestamp TEXT,
            hostname TEXT,
            event_type TEXT,
            raw_log TEXT,
            intel_feed TEXT,
            triage_result TEXT,
            chat_history TEXT
        )
    ''')
    conn.commit()
    conn.close()

def save_triage(alert_id, timestamp, hostname, event_type, raw_log, intel_feed, triage_result, chat_history):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT OR REPLACE INTO alerts 
        (id, timestamp, hostname, event_type, raw_log, intel_feed, triage_result, chat_history) 
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (
        alert_id, 
        timestamp, 
        hostname, 
        event_type, 
        json.dumps(raw_log), 
        json.dumps(intel_feed), 
        json.dumps(triage_result), 
        json.dumps(chat_history)
    ))
    conn.commit()
    conn.close()

def get_all_triaged_alerts():
    if not os.path.exists(DB_FILE):
        return []
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('SELECT id, timestamp, hostname, event_type FROM alerts ORDER BY timestamp DESC')
    rows = cursor.fetchall()
    conn.close()
    return rows

def get_alert_by_id(alert_id):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('SELECT raw_log, intel_feed, triage_result, chat_history FROM alerts WHERE id = ?', (alert_id,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return {
            "raw_log": json.loads(row[0]),
            "intel_feed": json.loads(row[1]),
            "triage_result": json.loads(row[2]),
            "chat_history": json.loads(row[3])
        }
    return None