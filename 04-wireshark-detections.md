# 4. Wireshark detection filters

Filters catch **known** patterns. Some anomalies (like a misspelt user agent) can only be found by **looking**. Combine filters with careful reading.

## Nmap scans

### TCP flags

| Flag | Meaning |
|---|---|
| SYN | "Can I connect?" |
| SYN, ACK | "Yes" (port open) |
| ACK | "Got it" |
| RST | "Go away" / connection cancelled |
| FIN | Close politely |

| What | Filter |
|---|---|
| SYN only | `tcp.flags == 2` or `tcp.flags.syn == 1 and tcp.flags.ack == 0` |
| SYN, ACK | `tcp.flags == 18` |
| RST | `tcp.flags.reset == 1` |
| RST, ACK | `tcp.flags == 20` |
| FIN | `tcp.flags.fin == 1` |

### Scan types

| Scan | Pattern (open port) | Filter |
|---|---|---|
| **TCP Connect** (`nmap -sT`, no admin rights needed) | SYN → SYN,ACK → **ACK** → RST,ACK (handshake completed) | `tcp.flags.syn==1 and tcp.flags.ack==0 and tcp.window_size > 1024` |
| **SYN** (`nmap -sS`, needs admin rights) | SYN → SYN,ACK → **RST** (handshake abandoned) | `tcp.flags.syn==1 and tcp.flags.ack==0 and tcp.window_size <= 1024` |
| **UDP** (`nmap -sU`) | Open: no reply. Closed: ICMP port unreachable | `icmp.type==3 and icmp.code==3` |

- `tcp.flags.ack==0` keeps only the **first** packet of each attempt (excludes SYN,ACK replies).
- Window size separates the two TCP scans: TCP Connect packets come from the operating system (large window); SYN scan packets are crafted by Nmap (small window). It's a rule of thumb, so confirm with the flag sequence.
- An ICMP "port unreachable" contains the **original UDP packet**. Expand it to see which port was closed.

## ARP poisoning / man in the middle

ARP maps IP addresses to MAC addresses on the local network. It has **no authentication**, so anyone can lie.

| What | Filter |
|---|---|
| All ARP | `arp` |
| Requests ("Who has…?") | `arp.opcode == 1` |
| Replies ("…is at…") | `arp.opcode == 2` |
| ARP scanning | `arp.dst.hw_mac == 00:00:00:00:00:00` |
| Conflict (possible poisoning) | `arp.duplicate-address-detected or arp.duplicate-address-frame` |
| Requests from one MAC (flooding) | `arp.opcode == 1 and eth.src == <MAC>` |

**Signs:**
1. **Two MACs claim the same IP** (often the gateway). This tells you an attack is happening.
2. **One MAC claims several IPs**. This tells you who the attacker is.
3. **Victim traffic is delivered to the attacker's MAC**. Add `eth.src`/`eth.dst` as columns, or filter `http and eth.dst == <attacker MAC>`.

**Source or destination?** Read the verb: "sent/crafted by" = `eth.src`; "received by" = `eth.dst`.

## Identifying hosts and users

| Protocol | What it reveals | Filters |
|---|---|---|
| **DHCP** | Hostname, requested IP, client MAC | `dhcp.option.dhcp == 3` (Request), `== 5` (ACK), `== 6` (NAK); `dhcp.option.hostname contains "x"`; `dhcp.option.requested_ip_address == x.x.x.x` |
| **NetBIOS (NBNS)** | Windows computer names | `nbns.name contains "x"`; registrations: `nbns.flags.opcode == 5` |
| **Kerberos** | Usernames, domain, client computer | `kerberos.CNameString contains "x"`; users only: `kerberos.CNameString and !(kerberos.CNameString contains "$")` |

- Names ending in `$` are **computer accounts**.
- `contains` can match **several devices** (two "Galaxy" phones, for example). Always confirm the full name.
- The same device can appear on several IPs over time. Confirm with the MAC: **name → IP → MAC**.

## Tunnelling: ICMP and DNS

Attackers hide data or commands inside trusted protocols that firewalls usually allow.

**ICMP:** normal pings are small (about 74–98 bytes on the wire), count up their sequence numbers and contain repetitive data.

| What | Filter |
|---|---|
| All ICMP | `icmp` |
| Oversized | `data.len > 64 and icmp` |
| A protocol hidden inside | `icmp contains "SSH"` (or search packet bytes with `Ctrl + F`) |

**DNS:** encoded data in long subdomains, for example `<encoded-data>.attacker-domain.com`.

| What | Filter |
|---|---|
| All DNS | `dns` |
| Long query names (excluding local mDNS) | `dns.qry.name.len > 15 and !mdns` (raise the number to cut noise) |
| Known tools | `dns contains "dnscat"` |

Clues: long random-looking names, unusual record types (TXT, MX, CNAME) and many queries to one domain.

## Cleartext protocols: FTP

| Code | Meaning |
|---|---|
| 211 / 212 / 213 | System / directory / file status (213 = size or modification time) |
| 220 | Service ready |
| 227 / 228 / 229 | Passive modes |
| **230** | Login successful |
| **331** | Username OK, send password |
| 430 | Invalid username or password |
| **530** | Login failed |

| Command | Meaning |
|---|---|
| USER / PASS | Username / password |
| LIST, CWD, PWD | List files, change or show directory |
| **RETR** | Download a file |
| **STOR** | Upload a file |
| SITE CHMOD | Change file permissions |

| Hunting | Filter |
|---|---|
| Failed logins (brute force) | `ftp.response.code == 530` |
| Failed logins for one user | `(ftp.response.code == 530) and (ftp.response.arg contains "username")` |
| Password spraying | `(ftp.request.command == "PASS") and (ftp.request.arg == "password")` |
| Empty passwords | `ftp.request.command == "PASS" and !ftp.request.arg` |

**Follow > TCP Stream** on any FTP packet shows the whole session in order.

## Cleartext protocols: HTTP

| What | Filter |
|---|---|
| All requests | `http.request` |
| GET / POST | `http.request.method == "GET"` |
| Response codes | `http.response.code == 404` |
| Server software | `http.server contains "apache"` |
| Host | `http.host == "example.com"` |
| URI | `http.request.uri contains "admin"` |
| Form data | `urlencoded-form` |
| Logins (username and password fields) | `urlencoded-form.key == "uname" and urlencoded-form.key == "pass"` |

### User agent analysis

Never trust or whitelist a user agent. It's written by the software itself.

| Look for | Example |
|---|---|
| Attack tools | Nmap, Nikto, Wfuzz, sqlmap |
| Misspellings | "Mozlila" instead of "Mozilla" |
| Payloads | `${jndi:...}`, base64 text |
| Several user agents from one host in a short time | |

```
(http.user_agent contains "sqlmap") or (http.user_agent contains "Nmap") or (http.user_agent contains "Wfuzz") or (http.user_agent contains "Nikto")
```

Spot imitations of browsers:
```
http.user_agent and !(http.user_agent contains "Mozilla")
```
This misses tools whose user agents contain "Mozilla" (Nmap, Nikto), so combine methods. Not every unusual user agent is malicious (for example `Microsoft-WNS`): research before flagging.

### Log4j

```
http.request.method == "POST" and frame contains "jndi"
```
Decode base64 payloads safely (this only prints the text):
```bash
echo '<base64>' | base64 -d
```

## Encrypted traffic: HTTPS / TLS

| What | Filter |
|---|---|
| All TLS | `tls` |
| Client Hello | `tls.handshake.type == 1` |
| Server Hello | `tls.handshake.type == 2` |
| Site name in the Client Hello (SNI) | `tls.handshake.extensions_server_name contains "example"` |

**Decrypting:** a key log file (created by Chrome or Firefox through the `SSLKEYLOGFILE` environment variable **during** the session) can be loaded in **Edit > Preferences > Protocols > TLS > (Pre)-Master-Secret log filename**. Decrypted traffic often appears as **HTTP/2** (`http2`); `:authority` is the website name.

## Cleartext credentials

**Tools > Credentials** lists credentials found in FTP, HTTP, IMAP, POP and SMTP. Click the packet number to see the password packet. Check other protocols manually.

HTTP Basic Auth is only **base64-encoded**, not encrypted.

## From finding to action

**Tools > Firewall ACL Rules** generates block or allow rules (IP, port or MAC) for iptables, Cisco IOS, ipfilter, ipfw, pf and Windows Firewall. Use them as suggestions; real changes go through change control.
