import warnings
from elasticsearch import Elasticsearch
import pandas as pd
from sklearn.ensemble import IsolationForest

warnings.filterwarnings("ignore")

ES_HOST = "https://localhost:9200"
ES_USER = "elastic"
ES_PASS = "oUZj95LSBhbmt6Z=Nuvy"
CA_CERT = (
    "D:/ELK/elasticsearch-9.5.6-windows-x86_64/elasticsearch-9.5.6/config/certs/http_ca.crt"
)
INDEX_NAME = "server-threat-logs"

es = Elasticsearch(
    ES_HOST,
    basic_auth=(ES_USER, ES_PASS),
    ca_certs=CA_CERT,
)

if not es.ping():
  raise RuntimeError(
      "Could not connect to Elasticsearch. Check that it is running."
  )

response = es.search(
    index=INDEX_NAME,
    size=1000,
    query={"match_all": {}},
)

records = [hit["_source"] for hit in response["hits"]["hits"]]
print(f"Fetched {len(records)} documents from '{INDEX_NAME}'.")

df = pd.DataFrame(records)
features = [
    "cpu_usage",
    "memory_usage",
    "failed_logins",
    "network_traffic",
    "response_time",
]
df = df.dropna(subset=features).copy()

model = IsolationForest(
    n_estimators=100,
    contamination=0.20,
    random_state=42,
)
df["anomaly_pred"] = model.fit_predict(df[features])
df["anomaly_score"] = model.decision_function(df[features])
df["is_threat"] = df["anomaly_pred"] == -1

print("\nAnomaly vs Normal counts (-1 = anomaly, 1 = normal):")
print(df["anomaly_pred"].value_counts())

if "log_level" in df.columns:
  print("\nCross-check with log_level:")
  print(pd.crosstab(df["log_level"], df["is_threat"]))

print("\nSample detected threats:")
cols_to_show = [
    c
    for c in [
        "log_timestamp",
        "log_level",
        "cpu_usage",
        "memory_usage",
        "failed_logins",
        "network_traffic",
        "response_time",
        "anomaly_score",
    ]
    if c in df.columns
]
print(df[df["is_threat"]][cols_to_show].head(10).to_string(index=False))

df.to_csv("threat_predictions.csv", index=False)
print("\nSaved results to D:\\BIT\\3rd sem\\elk_project\\threat_predictions.csv")