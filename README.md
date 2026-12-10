# WAF Log Analyzer

A Flask dashboard for uploading CSV-based Web Application Firewall (WAF) logs and viewing attack trends, attack types, application risk, top source IPs, recent logs, and simple anomaly flags.

## Project structure

```text
waf_log_analyzer/
├── app.py
├── requirements.txt
├── README.md
├── core/
│   ├── __init__.py
│   ├── anomaly_engine.py
│   └── column_detector.py
├── features/
│   ├── __init__.py
│   ├── application_wise_risk.py
│   ├── attack_trends.py
│   ├── attack_type_trends.py
│   ├── geo_analysis.py
│   └── malicious_ips.py
├── utils/
│   ├── __init__.py
│   └── data_loader.py
├── templates/
│   └── index.html
├── static/
│   ├── app.js
│   └── style.css
└── data/
    └── sample_waf_logs.csv
```

## Run on Windows

1. Install Python 3.10 or newer.
2. Open Command Prompt in this folder.
3. Create and activate a virtual environment:

   ```bat
   py -m venv .venv
   .venv\\Scripts\\activate
   ```
4. Install dependencies:

   ```bat
   pip install -r requirements.txt
   ```
5. Start the application:

   ```bat
   python app.py
   ```
6. Open http://127.0.0.1:5000 and upload a CSV file.

## CSV columns

The app detects common column names. Recommended columns are:
- `Date and Time` (or `DateTime`, `timestamp`, `event_time`; alternatively separate `Date` and `Time`)
- `Source IP` / `IP_Address` / another column containing `ip`
- `Application` (optional)
- `Severity Level` (optional: Critical, High, Medium, Low, Info)
- `Event Description` / `Attack_Type` / `Event` / `Message` (optional)

If application or severity columns are absent, application risk is not shown for missing application names and severity defaults to informational score 1. Attack type is inferred from event-description keywords; this is a heuristic, not a validated security classifier.

## Geographic data

For privacy and reliability, the app does not send IP addresses to a third-party geolocation API. Private/internal IPs are grouped as Internal. To geolocate public IPs, place a licensed MaxMind `GeoLite2-City.mmdb` database in the project root. Without that optional file, public IP geolocation is omitted.

## Notes

- Upload data is kept in server memory and is cleared when the app restarts.
- The app has a 32 MB upload limit.
- This is a development/demo dashboard. Add authentication, access controls, secure deployment settings, and retention controls before exposing it to a network.
