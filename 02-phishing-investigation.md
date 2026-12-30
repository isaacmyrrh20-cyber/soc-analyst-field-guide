# 2. Phishing email investigation

Work through these steps in order when a user reports a suspicious email. Each step builds evidence towards a verdict: **legitimate**, **spam** or **phishing**.

## Safety rules

- Never open attachments or click links on your own or a work device.
- **Search the hash first.** Never upload internal or personal files to public sandboxes.
- Keep suspicious files inside an isolated environment (sandbox or lab).

## Step 1: Headers

Open the message source (Thunderbird: `Ctrl + U`; Outlook: **File > Properties > Internet headers**).

- [ ] Note the **From** display name and address
- [ ] Compare **From** with **Reply-To**. A different domain (often free mail) is a red flag
- [ ] Note the **Return-Path** domain (used for the SPF check)
- [ ] Read the **Subject** and body for urgency, money requests or generic greetings
- [ ] Note the **X-Mailer** (sending software) and the **Message-ID** domain

## Step 2: Origin

- [ ] Find the **bottom-most `Received:` header**. It's closest to the real sender
- [ ] Note the sending **public IP** (ignore 10.x, 172.16–31.x, 192.168.x and redacted values)
- [ ] Run a **WHOIS** lookup on the IP and note the organisation and ASN
- [ ] Flag a mismatch: a hosting provider or unrelated organisation instead of the sender's own mail service

## Step 3: Authentication (SPF, DKIM, DMARC)

- [ ] Read **Authentication-Results** / **Received-SPF** in the headers for spf, dkim and dmarc pass or fail
- [ ] Look up the Return-Path domain's **SPF record** (MXToolbox: `spf:domain.com`)
- [ ] Look up its **DMARC record** (MXToolbox: `dmarc:domain.com`) and note the policy: `none`, `quarantine` or `reject`
- [ ] Confirm whether the sending IP is allowed by the SPF record. A fail points to spoofing

> MXToolbox green ticks mean the **record is valid**, not that the email passed.

| Mechanism | What it proves |
|---|---|
| **SPF** | The sending server is allowed to send for that domain |
| **DKIM** | The message was signed by the domain and not altered |
| **DMARC** | What to do when SPF/DKIM fail, and that they align with the From domain |

## Step 4: Attachments and links

- [ ] Note the attachment's full file name. Watch for double extensions or fake labels (for example "PDF" in a `.CAB` name)
- [ ] In an isolated environment, get the hash: `sha256sum <file>` (Linux) or `Get-FileHash <file>` (PowerShell)
- [ ] Search the hash on **VirusTotal**: detections, threat label, real file type and size
- [ ] If the hash is unknown, detonate it in an approved sandbox (for example Defender Deep analysis)
- [ ] For links, hover to read the real URL and check the domain on VirusTotal or URLScan. Never click it

### HTML attachments and phishing sites

- [ ] Read HTML attachments as text first (`cat file.html`). Look for `meta refresh`, `window.location` or `href` redirects
- [ ] Note the redirect URL and its **root domain** (name + extension). Check whether the victim's email is pre-filled in the URL
- [ ] Open the page only in an isolated lab. Note the brand it impersonates and the real domain in the address bar
- [ ] With approval only, check for exposed directories and phishing kits. Hash any kit and look it up
- [ ] Decode encoded strings with **CyberChef** (From Base64, Reverse or Magic)

## Step 5: Scope and response (Microsoft 365)

- [ ] Find other recipients of the same email: Defender **Threat Explorer**, or `EmailEvents` in Advanced Hunting (sender, subject, IP)
- [ ] Check whether anyone opened the attachment: search the hash in `DeviceFileEvents` and `DeviceProcessEvents`
- [ ] Remove the email from all mailboxes (Threat Explorer > **Take action > Soft delete**)
- [ ] Block the sender, sending IP, URLs and file hash (**Tenant Allow/Block List**, Defender **Indicators**)
- [ ] If it was opened: **isolate the device**, run a full scan and investigate the timeline
- [ ] If credentials may be stolen: **reset the password**, **revoke sessions**, check sign-in logs

### Example KQL (Defender Advanced Hunting)

```kql
// Who else received it?
EmailEvents
| where SenderFromAddress == "attacker@example.com" or Subject has "Invoice overdue"
| project Timestamp, RecipientEmailAddress, Subject, SenderIPv4, DeliveryAction

// Did anyone click the link?
UrlClickEvents
| where Url has "example-phish.com"
| project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough
```

### If users entered their passwords

- [ ] Escalate and follow the incident response process
- [ ] Reset passwords and **revoke sessions** for every affected user (Entra admin centre > Users > Revoke sessions)
- [ ] Check MFA methods for anything the attacker added
- [ ] Look for new **inbox rules** that forward or delete email, and for emails sent from the account
- [ ] Review Entra **sign-in logs** for unfamiliar locations or IPs after the click
- [ ] If personal data may be exposed, involve the data protection lead quickly (UK GDPR: reportable breaches usually go to the ICO within 72 hours)

## Step 6: Report

- [ ] Record the verdict and the evidence (headers, IP, SPF/DMARC result, hash, VirusTotal result)
- [ ] List the indicators: sender, reply-to, IP, domains, URLs, hashes
- [ ] Record the actions taken and the users or devices affected
- [ ] Reply to the reporting user, thank them and confirm what to do next
- [ ] Escalate if anyone opened it or entered credentials

## Common red flags

| Red flag | Example |
|---|---|
| From and Reply-To domains differ | `info@company.com`, replies go to `company@freemail.com` |
| SPF or DMARC fail | `spf=fail` for the claimed domain |
| Sent from a hosting provider | IP owned by a hosting company, not the sender's mail service |
| Disguised attachment | Name says PDF, real type is RAR |
| Urgency or money request | Transfer reference, payment due today |

## Tools

| Task | Tool |
|---|---|
| Read headers and source | Thunderbird (`Ctrl + U`), Outlook message details |
| IP owner and ASN | WHOIS lookups |
| SPF and DMARC records | MXToolbox (`spf:` and `dmarc:` lookups) |
| File hash | `sha256sum` (Linux), `Get-FileHash` (PowerShell) |
| Hash, URL and domain reputation | VirusTotal, URLScan |
| Decode text | CyberChef |
| Emails in packet captures | Wireshark (Follow > TCP Stream, File > Export Objects > IMF) |
| Scope and response in Microsoft 365 | Defender Threat Explorer, Advanced Hunting, Entra admin centre |
| Report phishing (UK) | report@phishing.gov.uk |

## See it in practice

[Case study: overturning an automated "benign" verdict](case-studies/01-phishing-credential-submission.md) applies these steps to a simulated phishing attack in my lab.
