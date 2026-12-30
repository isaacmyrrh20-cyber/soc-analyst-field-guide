# SOC Analyst Field Guide

A practical guide to investigating suspicious emails and network traffic, built while working through hands-on SOC training and my own lab work. It focuses on **method**: how to go from an alert or a suspicious item to evidence, conclusions and actions.

> All examples use lab or training data only. No real organisation, user or production data is included.

## Contents

| # | Guide | What it covers |
|---|---|---|
| 1 | [Research first, then filter](01-research-first.md) | Turning threat research into filters and queries before opening any tool |
| 2 | [Phishing email investigation](02-phishing-investigation.md) | Headers, origin, SPF/DKIM/DMARC, attachments and links, scope and response |
| 3 | [Wireshark essentials](03-wireshark-essentials.md) | Interface, filter syntax, statistics, profiles, bookmarks and buttons |
| 4 | [Wireshark detection filters](04-wireshark-detections.md) | Scans, ARP poisoning, host identification, DNS/ICMP tunnelling, FTP, HTTP, Log4j, HTTPS, credentials |
| 5 | [Investigation walkthroughs](05-investigation-walkthroughs.md) | Step-by-step reasoning from anomaly to proof |

## Case studies

Investigations from my own lab, applying the guides above.

| Case study | What it shows |
|---|---|
| [Phishing: overturning an automated "benign" verdict](case-studies/01-phishing-credential-submission.md) | Finding submitted credentials that automation missed, then containing the account and removing the email |

## Related project

Built and configured in my own lab.

| Project | What it shows |
|---|---|
| [Connecting servers to Microsoft Sentinel with Azure Arc](https://github.com/isaacmyrrh20-cyber/Microsoft-Sentinel-with-Azure-Arc) | Collecting Windows, Linux and Docker logs, and finding out why login events were missing |

## The approach in one line

**Know what normal looks like → spot what isn't → narrow it down → look inside → form a hypothesis → prove it → act.**

## How the pieces fit together

```
Alert (SIEM / EDR / IDS)
   → Investigate (logs, email headers, packet captures)
   → Confirm or dismiss
   → Scope (who else is affected?)
   → Respond (isolate, block, reset, remove)
   → Report (evidence, indicators, actions)
```

## Tools referenced

Wireshark, CyberChef, VirusTotal, URLScan, MXToolbox, WHOIS, Microsoft Defender XDR (Threat Explorer, Advanced Hunting), Microsoft Entra ID, Microsoft Sentinel, Azure Arc, Exchange Online PowerShell.

## About

Maintained by Isaac Appiah. Certifications: Microsoft SC-200, CompTIA CySA+, CompTIA Security+, Google IT Support.

Feedback and suggestions are welcome via Issues.
