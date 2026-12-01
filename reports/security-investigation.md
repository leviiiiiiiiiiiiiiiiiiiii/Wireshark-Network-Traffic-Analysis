# Security Investigation

**Scope:** Review of the traffic in `captures/` for security-relevant behaviour.
**Environment:** Personal Wi-Fi network, host `192.168.34.183`, gateway `192.168.34.160`.

---

## Summary

| # | Finding | Severity | Protocol |
|---|---------|----------|----------|
| 1 | Cleartext HTTP exposes requests and responses | Medium | HTTP |
| 2 | DNS queries unencrypted and visible to the network | Low–Medium | DNS |
| 3 | Unanswered SYNs and ICMPv6 "Address unreachable" | Low (informational) | TCP / ICMPv6 |
| 4 | ARP has no authentication (spoofing possible); none observed | Low | ARP |
| 5 | Multicast SSDP discovery traffic | Informational | UDP |
| 6 | ICMP responses allowed to external hosts | Informational | ICMP |

---

## 1. Cleartext HTTP

**Evidence:** `http.pcapng` — frames 131/138 and 731/733 (`GET / HTTP/1.1` → `200 OK`).

Anyone on the same network can read the request line, `Host` header, `User-Agent` and response body. Credentials, cookies or form data sent over HTTP would be fully exposed and could be modified in transit.

**Recommendation:** Prefer HTTPS everywhere, enable HTTPS-only mode in the browser, and avoid logging in over HTTP.

## 2. Unencrypted DNS

**Evidence:** `dns.pcapng` — UDP/53 queries for `chatgpt.com` and `*.brave.com`.

DNS reveals browsing activity and can be spoofed or tampered with by an attacker on the path.

**Recommendation:** Use DNS over HTTPS (DoH) or DNS over TLS (DoT) and consider DNSSEC-validating resolvers.

## 3. Failed TCP Connections and ICMPv6 Unreachable

**Evidence:** `tcp.pcapng` — filter `tcp.flags.syn == 1 && tcp.flags.ack == 0` shows 82 SYN-only packets; frames 1767 and 1769 are ICMPv6 *Destination Unreachable (Address unreachable)* replies to IPv6 SYNs.

Some IPv6 destinations are unreachable from this network, so connections fall back to IPv4 (e.g. frames 1644, 1713, 1728 to `5.57.227.x`). This is normal "happy eyeballs" behaviour, but a large number of SYNs without replies is also what a **port scan** looks like. Here the SYNs go to port 443 of varied hosts from the local machine, consistent with ordinary browsing rather than scanning.

**Recommendation:** Monitor for many SYNs to many different ports from one source; confirm IPv6 routing if connectivity problems appear.

## 4. ARP Trust Model

**Evidence:** `arp.pcapng` — consistent IP-to-MAC mappings:
- `192.168.34.160` → `d6:7a:94:a3:c8:b4`
- `192.168.34.183` → `2c:db:07:69:a7:99`

No duplicate-address or conflicting replies were seen (`arp.duplicate-address-detected` returns nothing), so there is no evidence of ARP spoofing or man-in-the-middle activity. ARP itself has no authentication, so this remains a risk on shared Wi-Fi.

**Recommendation:** Enable client isolation on the access point, use static ARP entries for critical hosts, and monitor with tools such as `arpwatch`.

## 5. SSDP Multicast

**Evidence:** `network-conversations.png` — 4 packets to `239.255.255.250`.

SSDP/UPnP discovery can expose device information and has been abused for amplification attacks.

**Recommendation:** Disable UPnP on the router and devices that do not need it.

## 6. ICMP

**Evidence:** `icmp.pcapng` — 5/5 echo replies from `8.8.8.8`.

ICMP is useful for diagnostics but can be used for reconnaissance or tunnelling. The observed traffic is ordinary ping.

**Recommendation:** Rate-limit ICMP on perimeter devices and alert on unusually large or frequent echo traffic.

---

## Conclusion

No malicious activity was identified. The main exposure is the use of cleartext protocols (HTTP and plain DNS) that allow passive eavesdropping on a shared network. Using HTTPS, encrypted DNS and a VPN on untrusted Wi-Fi removes most of the risk found.
