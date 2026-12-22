from datetime import datetime
import random
import time

LOG_FILE = r"D:\BIT\3rd sem\elk_project\server.log"


def make_log_line(is_threat: bool) -> str:
  ts = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
  if is_threat:
    level = "WARN"
    cpu = round(random.uniform(78.0, 99.0), 1)
    mem = round(random.uniform(80.0, 97.0), 1)
    logins = random.randint(5, 15)
    net = round(random.uniform(1150.0, 1650.0), 1)
    resp = round(random.uniform(450.0, 820.0), 1)
  else:
    level = "INFO"
    cpu = round(random.uniform(20.0, 58.0), 1)
    mem = round(random.uniform(30.0, 62.0), 1)
    logins = random.randint(0, 2)
    net = round(random.uniform(280.0, 660.0), 1)
    resp = round(random.uniform(100.0, 250.0), 1)

  return (
      f"{ts} {level} CPU={cpu} MEM={mem} LOGINS={logins} NET={net}"
      f" RESP={resp}\n"
  )


if __name__ == "__main__":
  print(f"Appending live logs to {LOG_FILE} (press Ctrl+C to stop)...")
  while True:
    threat_event = random.random() < 0.20
    line = make_log_line(threat_event)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
      f.write(line)
    print("Written:", line.strip())
    time.sleep(3)