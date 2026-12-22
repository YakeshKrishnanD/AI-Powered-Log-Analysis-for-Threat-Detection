import warnings
from elasticsearch import Elasticsearch, helpers
import pandas as pd

warnings.filterwarnings("ignore")

ES_HOST = "https://localhost:9200"
ES_USER = "elastic"
ES_PASS = "oUZj95LSBhbmt6Z=Nuvy"
CA_CERT = (
    "D:/ELK/elasticsearch-9.5.6-windows-x86_64/elasticsearch-9.5.6/config/certs/http_ca.crt"
)
ALERTS_INDEX = "server-threat-alerts"

df = pd.read_csv(r"D:\BIT\3rd sem\elk_project\threat_predictions.csv")

es = Elasticsearch(
    ES_HOST,
    basic_auth=(ES_USER, ES_PASS),
    ca_certs=CA_CERT,
)

if not es.ping():
  raise RuntimeError(
      "Could not connect to Elasticsearch. Check that it is running."
  )

actions = []
for idx, row in df.iterrows():
  doc = {
      "@timestamp": row.get("@timestamp"),
      "log_timestamp": row.get("log_timestamp"),
      "log_level": row.get("log_level"),
      "cpu_usage": float(row["cpu_usage"]),
      "memory_usage": float(row["memory_usage"]),
      "failed_logins": int(row["failed_logins"]),
      "network_traffic": float(row["network_traffic"]),
      "response_time": float(row["response_time"]),
      "anomaly_pred": int(row["anomaly_pred"]),
      "anomaly_score": float(row["anomaly_score"]),
      "is_threat": bool(row["is_threat"]),
  }
  actions.append({
      "_index": ALERTS_INDEX,
      "_id": idx + 1,
      "_source": doc,
  })

success, _ = helpers.bulk(es, actions, refresh=True)
print(f"Indexed {success} scored log documents into '{ALERTS_INDEX}'.")