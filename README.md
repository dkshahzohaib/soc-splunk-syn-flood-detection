# 🚨 SOC Detection Lab – SYN Flood Detection using Splunk

This project demonstrates how to detect a **SYN Flood attack** using Splunk by analyzing TCP traffic patterns. It focuses on identifying abnormal behavior in network logs, specifically a high number of SYN requests without corresponding ACK responses.

---

## 📌 Overview

A **SYN Flood attack** is a type of Denial-of-Service (DoS) attack where an attacker sends a large number of TCP SYN requests but does not complete the handshake. This exhausts server resources and prevents legitimate connections.

---

## 🌐 Key Concept: TCP 3-Way Handshake

\text{SYN} \rightarrow \text{SYN-ACK} \rightarrow \text{ACK}

* **SYN** → Client initiates connection
* **SYN-ACK** → Server acknowledges
* **ACK** → Client confirms

👉 In a SYN Flood, the final ACK is missing.

---

## 🛠️ Data Source

* Sample dataset: `tutorialdata`
* Logs include TCP traffic with flags such as SYN and ACK
* Ingested into Splunk for analysis

---

## 🔍 Detection Queries

### 1. Basic SYN Flood Detection

```spl
index=tutorialdata tcp_flags="SYN"
| bucket _time span=1m
| stats count by _time, src_ip, dest_ip
| where count > 100
| sort -count
```

🔎 **What it does:**

* Detects high volumes of SYN requests within a short time window (1 minute)

---

### 2. Advanced Detection (SYN vs ACK Analysis)

```spl
index=tutorialdata
| eval is_syn=if(tcp_flags=="SYN",1,0)
| eval is_ack=if(tcp_flags=="ACK",1,0)
| bucket _time span=1m
| stats sum(is_syn) as syn_count sum(is_ack) as ack_count by _time, src_ip
| where syn_count > 100 AND ack_count < 10
| sort -syn_count
```

🔎 **What it does:**

* Compares SYN and ACK packets
* Identifies abnormal behavior where SYN ≫ ACK

---

### 3. SYN/ACK Ratio Detection (SOC-Level)

```spl
index=tutorialdata
| eval is_syn=if(tcp_flags=="SYN",1,0)
| eval is_ack=if(tcp_flags=="ACK",1,0)
| stats sum(is_syn) as syn_count sum(is_ack) as ack_count by src_ip
| eval syn_ack_ratio = syn_count / (ack_count + 1)
| where syn_count > 100 AND syn_ack_ratio > 5
| sort -syn_ack_ratio
```

🔎 **What it does:**

* Calculates SYN to ACK ratio
* Flags potential attacks based on imbalance

---

## 🧠 SOC Analyst Insight

Normal traffic:

* SYN → SYN-ACK → ACK ✅

Attack traffic:

* SYN → ❌ (No ACK)

👉 Detection strategy:

* High SYN volume
* Low ACK response
* Repeated patterns over time

---

## ⚠️ Troubleshooting

If queries return no results:

```spl
index=tutorialdata | head 20
```

✔ Check:

* Field names (e.g., `tcp_flags`, `flags`)
* Correct index name
* Data ingestion status

---

## 🚀 Future Improvements

* Build Splunk dashboards for real-time monitoring
* Add alerts for SYN flood detection
* Map detections to MITRE ATT&CK framework
* Expand to detect DNS tunneling and HTTP attacks

---

## 📁 Repository Structure

```
.
├── README.md
├── queries/
│   └── syn_flood_detection.spl
├── screenshots/
│   └── detection_results.png
```

---

## 💡 Author

Cybersecurity enthusiast building hands-on SOC skills using Splunk, network analysis, and real-world attack detection.