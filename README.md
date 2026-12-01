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

![ARP Local Network Discovery](Wireshark-lab-01/Images/01-ARP-local%20network.png)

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

![DNS Encapsulation Trace](Wireshark-lab-01/Images/02-dns-encapsulation-trace.png)

---

## Artifact 03: Session Establishment & Encrypted Traffic Analysis (TCP / TLS 1.3)
* **Display Filter:** `tcp.flags.syn == 1` → `tcp.stream eq 4`
* **Trigger Command:** `curl https://google.com`
* **MITRE ATT&CK Relevance:** `T1071.001` (Web Protocols), `T1046` (Network Service Discovery)

### Technical Findings
* **TCP 3-Way Handshake:** Verified `SYN` → `SYN, ACK` → `ACK` between `192.168.0.103:51556` and `142.251.106.139:443`.
* **TLS 1.3 Negotiation:** Identified unencrypted **`SNI=google.com`** inside the `Client Hello` packet prior to `Server Hello` and encrypted `Application Data`.

### SOC Triage Value
* **Visibility Without Decryption:** Even when payloads are encrypted, analysts extract the **SNI** field to validate destination domains, inspect outbound byte volume for **data exfiltration**, and monitor interval timing for **C2 beaconing**.
* **Scan & Block Detection:** Unanswered `SYN` floods or high `TCP Retransmission` rates flag potential port scans or firewall drops.

![TCP Handshake and TLS 1.3 SNI](Wireshark-lab-01/Images/03-tcp-tls13-sni-handshake.png)

---

## Artifact 04: Cleartext Payload Inspection & Session Teardown (HTTP)
* **Display Filter:** `http` → `tcp.stream eq 5`
* **Trigger Command:** `curl http://google.com`
* **MITRE ATT&CK Relevance:** `T1040` (Network Sniffing), `T1105` (Ingress Tool Transfer)

### Technical Findings
Captured a complete 10-packet unencrypted HTTP session on Port `80` (`GET / HTTP/1.1` → `301 Moved Permanently`) concluding with a graceful `FIN, ACK` teardown. Unlike TLS 1.3, all HTTP headers and HTML response data were exposed in cleartext.

### SOC Triage Value
* **Credential & Data Exposure:** Demonstrates why cleartext HTTP poses a direct interception risk on shared networks.
* **Payload Extraction:** Enables analysts to inspect raw URLs, User-Agent strings, and staged malware downloads directly from packet captures.

![HTTP Cleartext Payload](Wireshark-lab-01/Images/04-http-cleartext-payload.png)

---

## Detection & Triage Quick Reference

| Protocol | Port / Layer | Key Wireshark Artifact | Primary Threat / Anomaly Indicator |
| :--- | :--- | :--- | :--- |
| **ARP** | Layer 2 | IP ↔ MAC Replies | Duplicate IP/MAC claims (ARP Spoofing), rogue hosts |
| **DNS** | UDP 53 | Query Name & Response IP | Newly registered domains, DGA patterns, long tunneling queries |
| **TCP / TLS** | TCP 443 | `SYN`/`SYN-ACK`, `SNI`, Byte Length | Port scans (no `SYN-ACK`), C2 beaconing, outbound exfiltration |
| **HTTP** | TCP 80 | Full Headers & Body | Cleartext credentials, suspicious User-Agents, file downloads |
