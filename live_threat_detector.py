import time
import warnings
from elasticsearch import Elasticsearch, helpers
import pandas as pd
from sklearn.ensemble import IsolationForest

warnings.filterwarnings("ignore")

ES_HOST = "https://localhost:9200"
ES_USER = "elastic"
ES_PASS = "oUZj95LSBhbmt6Z=Nuvy"
CA_CERT = (
    "D:/ELK/elasticsearch-9.5.6-windows-x86_64/elasticsearch-9.5.6/config/certs/http_ca.crt"
)
SOURCE_INDEX = "server-threat-logs"
ALERTS_INDEX = "server-threat-alerts"
FEATURES = [
    "cpu_usage",
    "memory_usage",
    "failed_logins",
    "network_traffic",
    "response_time",
]

es = Elasticsearch(ES_HOST, basic_auth=(ES_USER, ES_PASS), ca_certs=CA_CERT)
if not es.ping():
  raise RuntimeError("Could not connect to Elasticsearch.")

# 1. Load existing logs once at startup to fit IsolationForest and record seen IDs
init_resp = es.search(
    index=SOURCE_INDEX,
    size=5000,
    sort=[{"@timestamp": {"order": "desc"}}],
    query={"match_all": {}},
)

seen_ids = set()
train_rows = []
for h in init_resp["hits"]["hits"]:
  seen_ids.add(h["_id"])
  src = h["_source"]
  if all(k in src and src[k] is not None for k in FEATURES):
    train_rows.append(src)

if len(train_rows) < 10:
  raise RuntimeError(
      "Not enough historical logs in server-threat-logs to train baseline"
      " model."
  )

train_df = pd.DataFrame(train_rows)
model = IsolationForest(n_estimators=100, contamination=0.15, random_state=42)
model.fit(train_df[FEATURES])
print(f"Baseline model trained on {len(train_df)} logs. Watching for NEW logs...")

# 2. Poll continuously for new documents arriving in server-threat-logs
while True:
  resp = es.search(
      index=SOURCE_INDEX,
      size=500,
      sort=[{"@timestamp": {"order": "desc"}}],
      query={"match_all": {}},
  )

  new_rows = []
  for h in resp["hits"]["hits"]:
    doc_id = h["_id"]
    if doc_id not in seen_ids:
      seen_ids.add(doc_id)
      src = h["_source"]
      if all(k in src and src[k] is not None for k in FEATURES):
        new_rows.append(src)

  if new_rows:
    df = pd.DataFrame(new_rows)
    preds = model.predict(df[FEATURES])
    scores = model.decision_function(df[FEATURES])

    actions = []
    for idx, (_, row) in enumerate(df.iterrows()):
      is_threat = bool(preds[idx] == -1)
      actions.append({
          "_index": ALERTS_INDEX,
          "_source": {
              "@timestamp": row.get("@timestamp"),
              "log_timestamp": row.get("log_timestamp"),
              "log_level": row.get("log_level"),
              "cpu_usage": float(row["cpu_usage"]),
              "memory_usage": float(row["memory_usage"]),
              "failed_logins": int(row["failed_logins"]),
              "network_traffic": float(row["network_traffic"]),
              "response_time": float(row["response_time"]),
              "anomaly_pred": int(preds[idx]),
              "anomaly_score": float(scores[idx]),
              "is_threat": is_threat,
          },
      })

    ok, _ = helpers.bulk(es, actions, refresh=True)
    threats_count = int((preds == -1).sum())
    print(f"NEW batch: {ok} logs scored -> {threats_count} threats flagged.")

  time.sleep(2)