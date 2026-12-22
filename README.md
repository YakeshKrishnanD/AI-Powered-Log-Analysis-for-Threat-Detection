# 🛡️ AI-Powered Log Analysis for Threat Detection

An ELK-based real-time log ingestion and machine learning anomaly detection system that streams server telemetry through Logstash into Elasticsearch, scores events using **Isolation Forest** and **Scikit-learn**, indexes alerts for Kibana dashboards, and supports live demonstrations.

---

## ⚡ Quick Start (3 steps)

### Step 1 — Clone the Repository

```bash
git clone [https://github.com/YakeshKrishnanD/elk-threat-detection-system.git](https://github.com/YakeshKrishnanD/elk-threat-detection-system.git)
cd elk-threat-detection-system

```

### Step 2 — Install Dependencies

```bash
pip install -r requirements.txt

```

### Step 3 — Run the Pipeline & Detector

```bash
python elk_project/live_threat_detector.py

```

In a second terminal, stream live server logs:

```bash
python elk_project/generate_live_logs.py

```

Open **http://localhost:5601** in your browser for Kibana. Done!

---

## 🏗️ Build & Evaluation

```bash
# Train the baseline Isolation Forest model on historical logs
python elk_project/train_anomaly_model.py

# Push scored anomaly records to Elasticsearch
python elk_project/push_anomalies_to_es.py

```

---

## 🤖 AI & Model Architecture

| Setting | Value |
| --- | --- |
| **Primary Algorithm** | Isolation Forest (`scikit-learn`) |
| **Monitored Parameters** | `cpu_usage`, `memory_usage`, `failed_logins`, `network_traffic`, `response_time` |
| **Elasticsearch Indices** | `server-threat-logs` (raw) & `server-threat-alerts` (scored) |
| **Core Stack** | Elasticsearch, Logstash, Kibana, Python, Pandas, Scikit-learn |

---

## 📋 Features

| Feature | Description |
| --- | --- |
| **Live Log Generation** | Appends `INFO` and `WARN` server telemetry lines to `server.log` |
| **Structured Ingestion** | Parses log lines via Logstash (`logstash_pipeline.conf`) into Elasticsearch |
| **Real-Time Scoring** | Tracks seen document IDs (`seen_source_ids.json`) and flags `is_threat` with `anomaly_score` |
| **Visual Comparison** | Compares normal (`false`) vs. abnormal (`true`) counts and medians in Kibana |
| **Batch Export** | Saves scored predictions to `threat_predictions.csv` and pushes anomalies |

---

## 🗂️ Project Structure

```text
elk-threat-detection-system/
├── .gitignore                        ← Keeps secrets, certs, and ignored artifacts out of Git
├── README.md                         ← Project documentation
├── requirements.txt                  ← Python dependencies
└── elk_project/
    ├── generate_live_logs.py           ← Generates live INFO/WARN server logs
    ├── live_threat_detector.py         ← Polls Elasticsearch & scores new batches
    ├── logstash_pipeline.conf          ← Logstash input/filter/output configuration
    ├── push_anomalies_to_es.py         ← Pushes anomaly records to Elasticsearch
    ├── train_anomaly_model.py          ← Trains baseline Isolation Forest model
    ├── seen_source_ids.json            ← Deduplication state tracking
    ├── server.log                      ← Server telemetry log stream
    ├── threat_predictions.csv          ← Exported anomaly scoring results
    └── screenshots/
        ├── output1.png
        ├── output2.png
        ├── output3.png
        └── output4.png

```

---

## 🏗️ System Architecture

The following diagram illustrates the complete end-to-end log flow, ML scoring loop, and Kibana visualization pipeline:

```mermaid
flowchart LR
    A["generate_live_logs.py<br/>(INFO / WARN simulator)"] --> B["server.log"]
    B --> C["Logstash<br/>(logstash_pipeline.conf)"]
    C --> D["Elasticsearch<br/>server-threat-logs"]
    D --> E["live_threat_detector.py<br/>(IsolationForest)"]
    E --> F["Elasticsearch<br/>server-threat-alerts"]
    F --> G["Kibana Dashboard<br/>(is_threat false vs. true)"]

```

---

## 🎓 Demo Flow (For Presentation)

1. Start **Elasticsearch**, **Logstash** (`logstash_pipeline.conf`), and **Kibana** (`http://localhost:5601`).
2. Run `python elk_project/live_threat_detector.py` and confirm `Watching for NEW logs...`.
3. Run `python elk_project/generate_live_logs.py` to append live `INFO` and `WARN` entries.
4. Show `NEW batch:` scoring output alongside the `is_threat` (`false` vs. `true`) comparison in Kibana.
5. Press `Ctrl + C` on `generate_live_logs.py` to pause traffic during Q&A.

---

## 🖥️ Screenshots & Visual Interface

### 📊 1. Output 1
![Output](Screenshots/output1.png)

### 📈 2. Output 2
![Output](Screenshots/output2.png)

### 🚨 3. Output 3
![Output](Screenshots/output3.png)

### 🖥️ 4. Output 4
![Output](Screenshots/output4.png)

---

## 👨‍💻 Author

**Yakesh Krishnan D**

AI-Powered Log Analysis for Threat Detection — Real-time telemetry ingestion, anomaly detection, and SOC visualization workflows.

⭐ If you find this project useful, consider giving the repository a star.

```
