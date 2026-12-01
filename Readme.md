# Network Traffic Baseline & Protocol Investigation (Wireshark)

![Focus](https://img.shields.io/badge/Focus-SOC%20L1%20%2F%20Blue%20Team-blue)
![Tool](https://img.shields.io/badge/Tool-Wireshark-1679A7)
![Protocols](https://img.shields.io/badge/Protocols-ARP%20%7C%20DNS%20%7C%20TCP%20%7C%20TLS%201.3%20%7C%20HTTP-success)
![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red)

## Executive Summary
This investigation establishes a live network traffic baseline on macOS (`en0`) to analyze normal protocol behavior across the OSI and TCP/IP stack. By isolating **ARP, DNS, TCP, TLS 1.3, and HTTP** sessions in Wireshark, this report documents key forensic artifacts and maps them to **SOC triage workflows** and **MITRE ATT&CK** techniques.

| Investigation Parameter | Value |
| :--- | :--- |
| **Analyst Workstation** | macOS (`en0` Wi-Fi Interface) |
| **Monitored Host IP** | `192.168.0.103` |
| **DNS Resolver Observed** | `1.1.1.1` (Cloudflare) |
| **Tools Used** | Wireshark, `dig`, `curl` |

---

## Artifact 01: Local Network Discovery & MAC Resolution (ARP)
* **Display Filter:** `arp`
* **MITRE ATT&CK Relevance:** `T1557.002` (Adversary-in-the-Middle: ARP Cache Poisoning)

### Technical Findings
Captured broadcast ARP requests and unicast replies on the local subnet, confirming how Layer 3 IPv4 addresses resolve to Layer 2 hardware MAC addresses before local frame delivery.

### SOC Triage Value
* **Host Attribution:** Resolves dynamic DHCP IP addresses from SIEM alerts back to permanent hardware MAC addresses for endpoint isolation.
* **Anomaly Detection:** Establishes a baseline to spot rogue devices or conflicting IP-to-MAC mappings indicative of ARP spoofing.

![ARP Local Network Discovery](evidence/01-arp-lan-discovery.png)

---

## Artifact 02: Domain Resolution & Full-Stack Encapsulation (DNS)
* **Display Filter:** `dns`
* **Trigger Command:** `dig google.com`
* **MITRE ATT&CK Relevance:** `T1071.004` (Application Layer Protocol: DNS)

### Technical Findings
Captured a live UDP Port `53` query from `192.168.0.103` (`Src Port: 51135`) to `1.1.1.1`, resolving `google.com` to Google's IPv4 pool (`142.250.143.100+`). Verified full-stack encapsulation in the Packet Details pane:
1. **Layer 1 (Physical):** 81-byte frame on `en0`
2. **Layer 2 (Data Link):** Ethernet II (Host MAC → TP-Link Gateway MAC)
3. **Layer 3 (Network):** IPv4 (`192.168.0.103` → `1.1.1.1`)
4. **Layer 4 (Transport):** UDP (`51135` → `53`)
5. **Layer 7 (Application):** DNS Standard Query (`google.com`)

### SOC Triage Value
* **Threat Hunting:** Provides visibility into external domain lookups prior to connection establishment—critical for investigating phishing clicks, C2 callbacks, and DNS tunneling.

![DNS Encapsulation Trace](evidence/02-dns-encapsulation-trace.png)

---

## Artifact 03: Session Establishment & Encrypted Traffic Analysis (TCP / TLS 1.3)
* **Display Filter:**
