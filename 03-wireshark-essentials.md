# 3. Wireshark essentials

Wireshark is an **investigation tool**: it shows exactly what happened on the network. It doesn't block anything (that's firewalls, IPS and EDR) and it doesn't raise alerts on its own (that's the SIEM or IDS).

## The three panes

| Pane | Position | Shows |
|---|---|---|
| Packet list | Top | One row per packet (frame) |
| Packet details | Bottom-left | The selected packet broken into layers (Ethernet, IP, TCP, application) |
| Packet bytes | Bottom-right | Raw hex, with readable text on the right |

Clicking a field in the details pane highlights its bytes in the bytes pane.

**Status bar:** `Packets` = total in the file. `Displayed` = how many match the current filter.

## Capture filters vs display filters

| | Capture filter | Display filter |
|---|---|---|
| When | Before capturing | Any time while viewing |
| Effect | Non-matching traffic is **never saved** | Non-matching packets are only **hidden** |
| Syntax | BPF: `tcp port 80`, `host 10.0.0.5` | Wireshark: `tcp.port == 80`, `ip.addr == 10.0.0.5` |

Usual practice: **capture everything, filter while investigating.**

## Display filter syntax

Pattern: `protocol.field operator value`

| Operator | Meaning | Example |
|---|---|---|
| `==` | Equal | `ip.src == 10.10.10.100` |
| `>` `<` `>=` `<=` | Comparisons | `ip.ttl < 10` |
| `and` / `&&` | Both | `http and ip.addr == 10.0.0.5` |
| `or` / `\|\|` | Either | `dns or icmp` |
| `!( )` | Exclude | `!(ip.addr == 10.0.0.1)` |
| `contains` | Text appears in field (case-sensitive) | `http.user_agent contains "sqlmap"` |
| `matches` | Regular expression | `http.host matches "\.(top\|xyz)$"` |
| `in {}` | Any value in a list or range | `tcp.port in {3333 4444 9999}`, `udp.dstport in {55..70}` |

**Avoid `!=` with fields like `ip.addr`.** `ip.addr` checks source **and** destination, so `ip.addr != X` matches almost everything. Use `!(ip.addr == X)`.

**Filter bar colours:** green = valid, red = invalid, yellow = works but may be unreliable.

## Building filters without memorising them

1. **Right-click a field > Apply as Filter > Selected** (fastest)
2. Type a protocol and a **dot** (`http.`) for the **autocomplete** list
3. **Analyze > Display Filter Expression** (field, relation, value builder)
4. Click any field: its filter name appears in the status bar

## Navigation

| Action | How |
|---|---|
| Go to a packet | `Ctrl + G` |
| Find text inside packets | `Ctrl + F` → set **Packet bytes** + **String** |
| Follow a conversation | Right-click > **Follow > TCP / HTTP Stream** |
| Show a field as a column | Right-click the field > **Apply as Column** |
| Export transferred files | **File > Export Objects > HTTP / SMB / IMF / FTP-DATA** |

## Statistics (overview before detail)

| Menu | Use it for |
|---|---|
| Statistics > **Capture File Properties** | File hash, capture times, comments |
| Statistics > **Resolved Addresses** | Hostnames seen in the capture |
| Statistics > **Protocol Hierarchy** | Which protocols make up the traffic |
| Statistics > **Conversations** | Pairs of devices and how much they exchanged (sort by Bytes to spot exfiltration) |
| Statistics > **Endpoints** | Individual devices; with GeoIP, country, city and ASN |
| Statistics > **IPv4 Statistics** | Top destinations and ports |
| Statistics > **DNS** | Query types, response codes, query name length, response times |
| Statistics > **HTTP > Requests** | Requests grouped by host |
| Analyze > **Expert Information** | Warnings and errors (malformed packets, retransmissions) |

> Expert Information counts can differ between Wireshark versions. Note the version when reporting counts.

## Profiles, bookmarks and buttons

- **Profiles** (Edit > Configuration Profiles, or bottom-right of the status bar): saved sets of columns, colours and buttons, for example a *Threat Hunting* profile and a *Troubleshooting* profile.
- **Filter bookmarks** (blue ribbon at the left of the filter bar > Save this filter): reuse complex filters.
- **Filter buttons** (`+` at the right of the filter bar): one-click filters.

**Always sanity-check saved filters.** A button named "gif/jpeg" using `image(gif||jpeg)` actually matches *any* image type because of the empty alternative in the regex. The intended pattern is `image/(gif|jpeg)`.

## Checksums and offloading

Many "bad TCP checksum" warnings on **outgoing** packets from the capturing machine are caused by **checksum offloading** (the network card fills in the checksum after Wireshark captures the packet). Usually harmless. Bad checksums on **incoming** traffic are worth investigating.

## Where packet captures come from

Wireshark only records from the moment capture starts. For past events, pcaps come from IDS/NDR sensors, firewall capture features or full packet capture appliances. EDR and SIEM tools usually hold **events and logs**, not packets.

> Only capture live traffic where you're authorised to. Captures can contain other people's personal data.
