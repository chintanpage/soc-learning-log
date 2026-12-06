# Lab: Detecting a SYN Flood (TCP DoS) with Splunk

**Date:** 2026-11-29
**Analyst:** Chintan
**Goal:** Run a controlled TCP SYN flood in an isolated lab, detect it in the SIEM, and learn the difference between signature detection and volume/behavior detection.

> All testing was done inside my own isolated VMware lab. Indicators are defanged. The attack was packet-capped so it would not crash the host.

## Lab setup

| Role | Host | IP |
|---|---|---|
| Attacker | Kali | 192.168.159[.]130 |
| Target / SIEM | Ubuntu (Splunk + Zeek + Suricata) | 192.168.159[.]128 |

## What is a SYN flood
TCP starts every connection with a three-way handshake: SYN -> SYN-ACK -> ACK. In a SYN flood, the attacker sends a huge number of SYN packets but never sends the final ACK. Each half-open connection ties up server resources. Enough of them and the server runs out of room for real users — a denial of service. It is a **Layer 4 (Transport)** attack.

## The attack
From Kali (capped at 2000 packets, controlled rate):
```
sudo hping3 -S -p 80 -c 2000 -i u500 192.168.159.128
```
- `-S` = SYN flag only (start of a connection, never finished)
- `-p 80` = target port 80
- `-c 2000` = send 2000 packets then stop
- `-i u500` = 500 microseconds between packets

## Detection — Splunk

How a SOC analyst spots it: **many SYN packets, one source, one port, no completed handshakes.**

Suricata / source-and-port view:
```
index=suricata dest_port=80 src_ip="192.168.159.130"
| stats count by src_ip dest_ip dest_port
```

Zeek connection state — half-open connections show as `S0` (SYN seen, never answered):
```
index=zeek dest_port=80
| stats count by id.orig_h conn_state
```

## The key lesson — signature vs volume detection

On the live dashboard during the attack:

| Panel | Reading |
|---|---|
| Suricata **Alerts** tile | **0** |
| Top Alerting Hosts (Suricata hits) | **1117 -> 3629** on siem-server |
| Zeek Connections | **239 -> 2452** |

The alert tile stayed at 0, but connection and hit counts exploded. That gap is the whole lesson.

**A SYN flood usually does not fire a signature alert.** The packets look like normal SYNs — there is no single "this packet is malicious" rule. What exposes the attack is the **volume**: thousands of connections from one source in seconds.

Two kinds of detection:
- **Signature** = "I know this exact thing is bad" (ARP flip-flop, known malware) -> shows up as an alert.
- **Volume / behavior** = "this amount is abnormal" (SYN flood, port scan, brute force) -> shows up as a spike in counts, not an alert.

An analyst who only watches the alert tile misses the flood. You also watch connection and flow counts.

## Incident ticket
```
INCIDENT: TCP SYN Flood / Denial of Service
Detected: Zeek connection count spiking, many S0 (half-open) states to port 80
Source IP: 192.168.159[.]130
Target: 192.168.159[.]128 port 80
Evidence: ~2000 SYN packets from one source in seconds, no completed handshakes;
          Suricata hits 3629, Zeek connections 2452, Suricata alert tile still 0
Impact: target resource exhaustion, service slow/unreachable (DoS)
Severity: High
Action: rate-limit / block source IP at the firewall, enable SYN cookies on target
Escalated: L2
```

## Defences
- **SYN cookies** — server stops holding half-open state, so the table cannot be filled.
- **Firewall rate limiting** — cap SYNs per second from one source.
- **Stateful firewall / IPS** to drop abnormal SYN volume.

## Tools used
Kali (hping3), Ubuntu SIEM (Splunk, Zeek, Suricata), VMware lab.
