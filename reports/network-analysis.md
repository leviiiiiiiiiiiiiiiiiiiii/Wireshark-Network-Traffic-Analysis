# Network Analysis Report

**Capture interface:** `wlan0` · **Tool:** Wireshark (Kali Linux)
**Local host:** `192.168.34.183` · **Gateway / DNS server:** `192.168.34.160`

---

## 1. ICMP Analysis

- **Capture:** `captures/icmp.pcapng` · **Screenshot:** `screenshots/icmp-analysis.png`
- **Filter:** `icmp` — 10 packets displayed out of 6,175 (0.2%)

Five Echo requests were sent from `192.168.34.183` to Google DNS `8.8.8.8`, and five Echo replies came back (sequence 1–5, ICMP id `0x2d91`).

| Field | Request | Reply |
|-------|---------|-------|
| Source → Destination | 192.168.34.183 → 8.8.8.8 | 8.8.8.8 → 192.168.34.183 |
| TTL | 64 | 116 |
| Frame length | 98 bytes | 98 bytes |

**Findings**
- 0% packet loss: every request has a matching reply (Wireshark links them, e.g. "reply in 4336").
- TTL 64 on requests is the Linux default; TTL 116 on replies suggests the remote host started at 128 and traversed about 12 hops.
- Round-trip times ranged roughly from 0.2 s to 1.3 s on the displayed packets, typical of a Wi-Fi link.

---

## 2. ARP Analysis

- **Capture:** `captures/arp.pcapng` · **Screenshot:** `screenshots/arp-analysis.png`
- **Filter:** `arp` — 30 packets displayed out of 13,211 (0.2%)

ARP maps IPv4 addresses to MAC addresses on the local network. The capture shows the host and gateway repeatedly resolving each other:

- `Who has 192.168.34.160? Tell 192.168.34.183`
- `192.168.34.160 is at d6:7a:94:a3:c8:b4`
- `Who has 192.168.34.183? Tell 192.168.34.160`
- `192.168.34.183 is at 2c:db:07:69:a7:99`

**Findings**
- All ARP frames are 42 bytes (standard Ethernet ARP).
- Request/reply pairs repeat every ~10–15 seconds as cache entries expire and are refreshed.
- Each IP maps consistently to a single MAC address — no conflicting replies, so no sign of ARP spoofing.

---

## 3. DNS Analysis

- **Capture:** `captures/dns.pcapng` · **Screenshot:** `screenshots/dns-analysis.png`
- **Filter:** `dns` — 44 packets displayed out of 6,255 (0.7%)

Queries travel over **UDP port 53** from `192.168.34.183` to the resolver at `192.168.34.160`.

| Domain queried | Record types | Example result |
|----------------|--------------|----------------|
| `chatgpt.com` | A, AAAA, HTTPS | 172.64.155.209, 104.18.32.47 |
| `search.brave.com` | A, AAAA, HTTPS | 18.239.153.x addresses |
| `imgs.search.brave.com` | A, AAAA, HTTPS | 108.159.91.x addresses |
| `cdn.search.brave.com` | A, AAAA, HTTPS | 13.227.249.x addresses |

**Findings**
- Browsers send **A, AAAA and HTTPS** queries together (three queries per hostname) — a sign of dual-stack IPv4/IPv6 behaviour.
- Responses arrive in roughly 0.1–0.3 s.
- Queries and answers are in plaintext, so anyone on the network path can see which domains the host visits.

---

## 4. TCP Three-Way Handshake

- **Capture:** `captures/tcp.pcapng` · **Screenshot:** `screenshots/tcp-handshake.png`
- **Filters:** `tcp.flags.syn == 1` (146 of 11,605 packets) and `tcp.flags.syn == 1 && tcp.flags.ack == 0` (82 packets)

The handshake sequence:

```
Client                          Server
  | ---- SYN (Seq=0) ----------> |
  | <--- SYN, ACK (Seq=0,Ack=1)- |
  | ---- ACK ------------------> |
```

Example (frames 478 and 482): `41608 → 443 [SYN]` followed by `443 → 41608 [SYN, ACK]` about 135 ms later.

| Parameter | Client SYN | Server SYN-ACK |
|-----------|-----------|----------------|
| Window size | 64800 | 65535 |
| MSS | 1440 | 1300 |
| Window scale | 1024 | 512 |
| SACK permitted | Yes | Yes |

**Findings**
- Most connections go to **port 443** (HTTPS/TLS 1.2).
- Both IPv6 (`2401:4900:…`) and IPv4 (`192.168.34.183`) are used.
- Several SYNs have no SYN-ACK; some are answered by **ICMPv6 Destination Unreachable (Address unreachable)** — see the security report.

---

## 5. HTTP Analysis

- **Capture:** `captures/http.pcapng` · **Screenshot:** `screenshots/http-analysis.png`
- **Filter:** `http` — 4 packets displayed out of 945 (0.4%)

| Frame | Direction | Info |
|-------|-----------|------|
| 131 | client → server (IPv6) | `GET / HTTP/1.1` |
| 138 | server → client | `HTTP/1.1 200 OK (text/html)` |
| 731 | 192.168.34.183 → 34.223.124.45 | `GET / HTTP/1.1` |
| 733 | 34.223.124.45 → 192.168.34.183 | `HTTP/1.1 200 OK (text/html)` |

Frame 131's bytes show `Host: neverssl.com` and `User-Agent: curl/8.22.0`.

**Findings**
- HTTP is unencrypted: method, host, headers and body are readable in the packet bytes.
- The same request succeeded over both IPv6 and IPv4.

---

## 6. Network Conversations

- **Screenshot:** `screenshots/network-conversations.png` (Statistics → Conversations)

**IPv4 conversations**

| Address A | Address B | Packets | Bytes | Duration |
|-----------|-----------|---------|-------|----------|
| 104.17.253.239 | 192.168.34.183 | 4,596 | ~6 MB | 56.8 s |
| 192.168.34.183 | 192.168.34.160 | 44 | ~6 kB | 13.6 s |
| 192.168.34.183 | 239.255.255.250 | 4 | 856 bytes | 3.0 s |

**Findings**
- The largest flow is a ~6 MB transfer with `104.17.253.239` (3,452 packets towards the host-side, 1,144 back) — a bulk download.
- `192.168.34.160` is the DNS resolver (the 44 packets match the DNS capture).
- `239.255.255.250` is the SSDP/UPnP multicast address; the 4 packets come from device discovery.
- Totals: 4 Ethernet, 3 IPv4, 12 IPv6, 11 TCP and 28 UDP conversations.
