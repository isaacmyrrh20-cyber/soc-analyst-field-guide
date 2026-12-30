# Case write-up: phishing email with credentials submitted

**Skills shown:** phishing triage, log analysis, KQL, account containment, email removal, incident documentation

*Environment: a Microsoft 365 and Sentinel lab that I built and run. The attack was simulated: I sent the email to a test user, and the link led to a WordPress login page on my own Linux server. The credentials entered were made up. I carried out the investigation and response in full. Identifying details have been removed.*

## Summary

A user opened a link in a phishing email, submitted a login form, then reported the email about a minute later.

Microsoft Defender's automated investigation returned **benign**, and the case was closed without an analyst. I reviewed it, found proof in the web server log that the form had been submitted, and reopened it. I then secured the account, checked for misuse, removed the email and notified the user.

- **Verdict within the exercise:** true positive, credentials submitted
- **MITRE ATT&CK:** T1566 Phishing
- **Account misuse:** none found
- **Tools:** Defender XDR, Microsoft Sentinel, Entra ID, Active Directory, Exchange Online PowerShell

## Timeline (UTC)

| Time | Event |
|---|---|
| 22:22 | Email delivered to the Junk folder |
| 22:25 | User opens the link and submits the form |
| 22:26 | User reports the email |
| 22:28 | Defender creates a case, and my Sentinel playbook emails me 7 seconds later |
| 22:34 | Automated investigation returns *benign* |
| 23:29 | I find the form submission in the web server log |
| 23:54 | Password reset |
| 00:39 | Email removed from the mailbox |
| 00:48 | User notified |

## Investigation

**Why I reopened it.** The case had no owner or classification, and Defender had tagged it *Credential Phish* before its automated investigation returned *benign*.

**Did the user submit anything?** My Sentinel search returned nothing, so I checked the web server's own access log:

```text
<user-laptop> [<date>:22:25:40 +0000] "POST /wp-login.php HTTP/1.1" 200
```

**POST** shows the form was submitted, not just viewed.

**Who else received it?** One email, to one user:

```kusto
EmailEvents
| where SenderFromAddress =~ "<sender>"
| project Timestamp, RecipientEmailAddress, Subject, DeliveryLocation, ThreatTypes
```

**Was the account misused?** I found no unfamiliar IP addresses in the sign-ins I reviewed, no suspicious inbox rules or forwarding, and no sign-in methods with a registration date after the email.

I checked the mailbox with Exchange Online PowerShell, including hidden rules:

```powershell
Get-InboxRule -Mailbox <user> -IncludeHidden | Format-List Name, Enabled, ForwardTo, RedirectTo, DeleteMessage, MoveToFolder
Get-Mailbox <user> | Format-List ForwardingAddress, ForwardingSmtpAddress
```

```text
Name          : Junk E-mail Rule
Enabled       : True
ForwardTo     :
RedirectTo    :
DeleteMessage : False
MoveToFolder  :

ForwardingAddress     :
ForwardingSmtpAddress :
```

Only the built-in junk rule was present, and nothing was being forwarded.

## Response

- **Contained:** reset the password in Active Directory, revoked all sessions in Entra ID, and confirmed that Microsoft 365 rejected the old password.
- **Removed:** soft-deleted the email using Defender Explorer.
- **Recovered:** confirmed the user could sign in with the new password and MFA, and told them their report was correct.

## What I learned

1. **"Closed" does not mean "safe".** The automated investigation did not have the web server log, which held the deciding evidence.
2. **No results is not proof.** Check that the logs are being collected before trusting an empty search.
3. **Check where an account is managed before resetting it.** This user was synced from Active Directory, so I reset the password there.

## Improvements

- Find out why the Sentinel search missed the web server log entry, then build a detection for form submissions.
- Manually review user-reported emails tagged *Credential Phish*, even if automation closes them.
- Reset the password as soon as submission is confirmed. Here it took 25 minutes from finding the evidence, and about 90 minutes from the submission itself, as I was working through each step for the first time.

---

Method: [Phishing email investigation guide](../02-phishing-investigation.md)
