from flask import Flask, jsonify, render_template, request
import pandas as pd
import os
from utils.data_loader import normalize_data
from features.attack_trends import attack_trends
from features.attack_type_trends import attack_type_trends
from features.malicious_ips import top_malicious_ips
from features.application_wise_risk import application_wise_risk
from features.geo_analysis import get_geo_distribution
from core.column_detector import detect_columns
from core.anomaly_engine import detect_anomalies

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 32 * 1024 * 1024
df = None
geo_reader = None

# Optional GeoLite2 database. The app works without it; external IPs then have no map coordinates.
try:
    import geoip2.database
    db_path = os.path.join(os.path.dirname(__file__), "GeoLite2-City.mmdb")
    if os.path.exists(db_path):
        geo_reader = geoip2.database.Reader(db_path)
except Exception:
    geo_reader = None

@app.get("/")
def home():
    return render_template("index.html")

@app.get("/api/health")
def health():
    return jsonify({"status": "ok", "loaded": df is not None, "rows": 0 if df is None else len(df)})

@app.post("/api/upload")
def upload():
    global df
    file = request.files.get("file")
    if file is None or not file.filename:
        return jsonify({"error": "Choose a CSV file."}), 400
    if not file.filename.lower().endswith(".csv"):
        return jsonify({"error": "Only CSV files are supported."}), 400
    try:
        candidate = normalize_data(pd.read_csv(file))
        if candidate.empty:
            return jsonify({"error": "The CSV contains no data rows."}), 400
        df = candidate
        return jsonify({"status": "success", "rows": int(len(df)), "columns": list(df.columns)})
    except Exception as exc:
        return jsonify({"error": f"Could not read CSV: {exc}"}), 400

def current_df():
    return df if df is not None else pd.DataFrame()

@app.get("/api/overview")
def overview():
    data = current_df()
    return jsonify({
        "rows": int(len(data)),
        "unique_ips": int(data["IP_Address"].nunique()) if "IP_Address" in data else 0,
        "applications": int(data["Application"].nunique()) if "Application" in data else 0,
        "high_risk_apps": sum(x["Risk_Level"] == "High" for x in application_wise_risk(data))
    })

@app.get("/api/attack-trends")
def api_attack_trends():
    return jsonify(attack_trends(current_df()))

@app.get("/api/attack-types")
def api_attack_types():
    return jsonify(attack_type_trends(current_df()))

@app.get("/api/malicious-ips")
def api_malicious_ips():
    return jsonify(top_malicious_ips(current_df()))

@app.get("/api/application-risk")
def api_application_risk():
    rows = application_wise_risk(current_df())
    return jsonify({"apps": rows, "summary": {
        "total_apps": len(rows),
        "high": sum(x["Risk_Level"] == "High" for x in rows),
        "medium": sum(x["Risk_Level"] == "Medium" for x in rows),
        "low": sum(x["Risk_Level"] == "Low" for x in rows)
    }})

@app.get("/api/geo")
def api_geo():
    return jsonify(get_geo_distribution(current_df(), reader=geo_reader))

@app.get("/api/anomalies")
def api_anomalies():
    return jsonify(detect_anomalies(current_df()))

@app.get("/api/live-logs")
def live_logs():
    data = current_df()
    if data.empty:
        return jsonify([])
    recent = data.tail(20).copy()
    result = []
    for _, row in recent.iterrows():
        result.append({
            "IP": str(row.get("IP_Address", "N/A")),
            "Attack": str(row.get("Attack_Type", "Other")),
            "Time": row["DateTime"].isoformat() if pd.notna(row.get("DateTime")) else "N/A",
            "Risk": "Unknown"
        })
    return jsonify(result)

@app.errorhandler(413)
def too_large(_):
    return jsonify({"error": "File too large. Maximum upload size is 32 MB."}), 413

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
