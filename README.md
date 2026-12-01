# 🦈 Wireshark Network Traffic Analysis

Hands-on packet analysis of live traffic captured on a Wi-Fi interface (`wlan0`) using **Wireshark** on Kali Linux. The project inspects five core protocols — **ICMP, ARP, DNS, TCP and HTTP** — and ends with a short security investigation of what the traffic reveals.

---

## 📌 Objectives

- Capture live network traffic and save it as `.pcapng` files
- Apply Wireshark display filters to isolate each protocol
- Understand how ICMP, ARP, DNS, TCP and HTTP behave on the wire
- Observe the TCP three-way handshake
- Identify security-relevant observations (cleartext HTTP, failed connections, IPv6 fallback)

## 🛠️ Tools & Environment

| Item | Detail |
|------|--------|
| Analyzer | Wireshark |
| OS | Kali Linux |
| Interface | `wlan0` (Wi-Fi) |
| Local host | `192.168.34.183` |
| Gateway / DNS server | `192.168.34.160` |
| Capture format | `.pcapng` |

## 📂 Repository Structure

```
Wireshark-Network-Traffic-Analysis/
├── README.md
├── captures/          # Raw packet captures (open in Wireshark)
├── screenshots/       # Annotated evidence for each protocol
├── filters/           # Display filters used
└── reports/           # Written analysis and security findings
```

## 🔍 Summary of Findings

| Protocol | Filter | Key Observation | Evidence |
|----------|--------|-----------------|----------|
| **ICMP** | `icmp` | 5 pings to `8.8.8.8`, all answered (5/5), TTL 64 → 116 | [screenshot](screenshots/icmp-analysis.png) |
| **ARP** | `arp` | Repeated `Who has…?` / `is at…` exchange between host and gateway; 30 ARP packets | [screenshot](screenshots/arp-analysis.png) |
| **DNS** | `dns` | Lookups for `chatgpt.com`, `search.brave.com`, etc. using A, AAAA and HTTPS records; 44 DNS packets | [screenshot](screenshots/dns-analysis.png) |
| **TCP** | `tcp.flags.syn == 1` | 146 SYN/SYN-ACK packets; 82 SYN-only attempts; handshake visible | [screenshot](screenshots/tcp-handshake.png) |
| **HTTP** | `http` | Unencrypted `GET /` requests and `200 OK` responses (cleartext) | [screenshot](screenshots/http-analysis.png) |
| **Conversations** | Statistics → Conversations | Dominant IPv4 flow ≈ 6 MB between `104.17.253.239` and the host | [screenshot](screenshots/network-conversations.png) |

## 🖼️ Screenshots

### ICMP
![ICMP](screenshots/icmp-analysis.png)

### ARP
![ARP](screenshots/arp-analysis.png)

### DNS
![DNS](screenshots/dns-analysis.png)

### TCP Three-Way Handshake
![TCP](screenshots/tcp-handshake.png)

### HTTP
![HTTP](screenshots/http-analysis.png)

### Network Conversations
![Conversations](screenshots/network-conversations.png)

## 📄 Reports

- [`reports/network-analysis.md`](reports/network-analysis.md) — protocol-by-protocol technical analysis
- [`reports/security-investigation.md`](reports/security-investigation.md) — security observations and recommendations

## ▶️ How to Reproduce

1. Open Wireshark and choose the `wlan0` interface.
2. Start a capture and generate traffic:
   ```bash
   ping -c 5 8.8.8.8          # ICMP
   curl http://neverssl.com   # HTTP (cleartext)
   ```
   Browse a few sites to generate DNS, TCP and ARP traffic.
3. Stop the capture and save as `.pcapng`.
4. Apply filters from [`filters/wireshark-filters.txt`](filters/wireshark-filters.txt).
5. Use **Statistics → Conversations** to review traffic flows.

To open an existing capture: `wireshark captures/icmp.pcapng`

## ⚠️ Disclaimer

All captures were taken on my own network for learning purposes. Do not capture traffic on networks you do not own or have explicit permission to monitor.

## 📜 License

Released under the [MIT License](LICENSE).
