# 5. Mail, quarantine and logs

The menu group *Mail & quarantine*.

## Mail routing

*Domains & routing › Mail routing* says which domains eFa-next takes mail for and where it delivers it.

![Mail routing](../images/manual/flow.png)

| Card | What you set | Console |
|---|---|---|
| Domains & destinations | one line per domain with the mail server that receives it (`host` or `host:port`) | `efactl transport-set --domain example.com --action add --destination mail.example.com` |
| Relay networks & smarthost | the networks of your own mail servers that may send out through eFa-next (*Add networks*, then *Apply*), an optional smarthost | `relay-networks-add`, `relay-networks-apply`, `smarthost-set` |
| Submitters | logins that send through port 587, outbound limits, taken-over accounts | `submitter-set`, `outbound-limits-set`, `hijack-list` |
| Header privacy | for which sender domains or submitters internal headers are removed from outgoing mail | `header-privacy-set` |
| Limits & recipient check | maximum message size; check each recipient at your mail server before accepting | `message-size-set`, `recipient-verification-set` |
| TLS with partners | require TLS (and optionally a checked certificate) to named partner domains | `tls-partner-set` |

Guides for a mail platform: [Microsoft 365](../guide-microsoft-365.md), [Google Workspace](../guide-google-workspace.md),
[Exchange Server](../guide-exchange.md).

## Held mail

*Daily › Held mail* is mail eFa-next keeps for its recipients instead of rejecting it. It is off until switched on
under *Settings* at the end of the page (`efactl uq-set`): from which score mail is kept, for how many days, whether each
recipient gets a daily digest with links, and whether users may release alone.

![Held mail](../images/manual/held.png)

- *Release* delivers a mail, *Ask an admin* when the user may not release alone, *Allow sender* / *Block sender* make a rule
  for that one recipient.
- *Text* shows the mail as plain text: links are not clickable, nothing is loaded; attachments are only listed.
- A virus only gets out through a super admin.
- *Spam reports*: mails users reported as spam or not spam wait here for an admin's decision before rspamd learns them.

Users see their own held mail in the **user portal** (`/portal/login`), with the same buttons, their own allow and block
lists, newsletters and their own spam limit where the admin allows it, *Recall my mail* and *Emergency access to my mail*.
Held mail can be stored encrypted per tenant (`efactl uq-encrypt-set --mode on`). Details: [mail-and-quarantine.md](../mail-and-quarantine.md).

## Quarantine

*Daily › Quarantine* holds the spam and viruses kept back in the mail queue. *Deliver* and *Headers* show on the
row under the mouse; all actions are in the "…" menu of the row. Tick several rows to deliver or delete them at once or to
block their senders; every bulk action asks first.

An admin limited to tenants or domains sees only the own recipients of a held mail. *Deliver* and *Delete* act for them
only (6.0.0.11); a mail that also went to another customer of this server stays held for that customer's recipients. Once
every recipient is handled the mail leaves the queue. A super admin delivers or deletes for all recipients left. The audit
log names the recipients handled and those still held.

![Quarantine](../images/manual/quar.png)

<img src="../images/manual/phone-quar-dark.png" alt="Quarantine on a phone, dark scheme" width="300">

*Settings* sets what goes to the quarantine and for how many days it is kept (`quarantine-set`, `quarantine-days-set`);
*Emergency access* lets users and admins read incoming mail while your mail server is down (with the subject, also of mail
waiting in the queue): each mail is shown and its attachments are saved one by one; a whole mailbox goes out as ZIP or mbox (*Export a mailbox*, fetched once within 15 minutes).
The copies and their subjects are sealed; sender, recipient, size and time stay in clear text in the database.

## Mail queue

*Daily › Mail queue* lists the mail Postfix has not delivered yet: hold, release, requeue or delete one mail or all
(`efactl queue-action`), or *try all now* (`queue-flush`). *Spooling* sets how long mail waits for a server that is down
(for example `5d`), *Alarm* from how many waiting mails or hours the admin is told (`queue-alarm-set`).

![Mail queue](../images/manual/queue.png)

## Outage mode

When the mail servers behind eFa-next are down (an outage of Exchange or Microsoft 365, say), *Daily › Mail queue ›
Outage mode* keeps their mail in the queue for 30 days instead of bouncing it after the queue lifetime (5 days by default)
(`efactl continuity-set --mode on`). It can also go on by itself (`--auto on`; on for a new install, off after an upgrade until you switch it on): every minute eFa-next greets each receiving
server of *Mail routing* over SMTP; after 30 minutes without the 220 greeting the mode goes on, and when every server answers
again it goes off. A server that answers again gets its waiting mail at once; Postfix starts with few connections
(*Spooling*, `initial_destination_concurrency`) so it is not flooded.

![Outage mode: status and switch](../images/manual/outage-mode.png)

![The banner of every page while the mode is on](../images/manual/outage-banner.png)

<img src="../images/manual/phone-outage-mode-dark.png" alt="Outage mode on a phone, dark scheme" width="300">

- **Way back without bounces.** Off does not shorten the lifetime at once: Postfix compares the age of each mail with the
  lifetime of now at every try, so mail older than 5 days would bounce. The lifetime goes back only once no mail in the queue is
  older than the lifetime of before; until then the card says "on the way back". A new lifetime set under *Spooling* during the
  outage counts from then on.
- **Space.** The mode goes on only with enough free space in `/var/spool/postfix` (three times a reserve of 5 % of the disk, at
  least 1 GB). While it is on, Postfix refuses new mail for a while (`452 4.3.1`, the sender keeps it and tries again) before the
  free space falls below twice the reserve (`queue_minfree`), and the admin is warned. Switching on by hand shows how many days
  the space lasts at the mail of the last day: an estimate, no promise.
- **Alarms outside.** Every change goes to the admin address and also to an *alarm address* outside your own domains (their mail
  would wait for the server that is down) and to a *webhook*: an https address that gets a POST with JSON (`title`, `text`,
  `host`), for a chat, a push service or an SMS gateway. No redirect is followed; the certificate is checked; never to this host
  or a link-local address. Saving a webhook sends a test alarm; a webhook that fails is shown on the card. With the EU link of
  the setup only services in the EU; otherwise a service not shown to be in the EU needs the typed confirmation (audit log).
- **No backscatter, no notice to senders.** The recipient check stays on: an address without a cached answer of the server
  gets `450` and the sender tries again. Senders get no delay notice.
- **Cluster.** Each node keeps its own queue (never on shared storage). The card of the master shows each node and the free space
  of all as the buffer; a node short of space refuses new mail for a while, so senders take the next MX. Every node needs its own
  MX record for that. The switch goes to all nodes; each node's watch switches by itself. The emergency login of a user is kept
  on the node where it was set up (like a password change): users log in to the portal of that node.

Users read their waiting mail meanwhile in the user portal (*Emergency access to my mail*), and the portal shows a banner.
When their normal login fails with the mail (single sign-on through the provider of the mail), the **emergency login** helps:
set up beforehand under *Emergency login* in the portal (a password of its own and the code of the 2FA app), it works only while
the outage mode is on and opens only the emergency access to the own mail. Every login is in the audit log.

![The banner of the user portal](../images/manual/portal-banner.png)

![Emergency login: set up in the portal](../images/manual/emergency-login.png)

![Emergency login on the login page of the portal](../images/manual/emergency-login-form.png)

![Emergency access: export a mailbox](../images/manual/emergency-export.png)

<img src="../images/manual/phone-portal-outage-dark.png" alt="User portal on a phone during an outage, dark scheme" width="300">

## Mail log

*Daily › Mail log* shows *Mail log: search* with *Check a mail* beside it, and below them the button
*Advanced search*. The quick search takes one search term; its field also takes filters:

| Filter | Finds |
|---|---|
| `from:a@example.com` | mail from that sender |
| `domain:example.com` | mail with that domain as sender or recipient |
| `ip:192.0.2.1` | mail from that sending server |
| `result:reject` | mail with that result (`no_action` for no action) |

![Mail log](../images/manual/log.png)

The table shows the time as its age (exact time on hover), the result and SPF, DKIM and DMARC as badges, and the queue ID.
A click on a row opens the details at the side: overview, the path over the servers with the time per hop, the
authentication results, the DNS evidence and the raw headers. With the right *export*: headers as `.txt` or evidence as JSON.

**Path over the servers** lists the Received lines from the first server to the last: from which server to which, the
protocol (`ESMTPS` means with TLS), the encryption the server wrote down (TLS version and cipher; *unencrypted* for a hop over
the internet without TLS, *outdated* below TLS 1.2), the time and the seconds since the hop before (*slow* from 60 seconds,
*clock wrong* when the time of a server goes back), and under the table the time on the way from the first to the last server.
The lines marked *this server* were written by eFa-next itself; the lines before them come from the earlier servers or from
the sender and can be forged. All of it is read from the stored headers on this server; nothing is looked up outside.

![Path over the servers](../images/manual/mail-path.png)

**Mail program** in the overview shows what the sender names in `User-Agent` or `X-Mailer` (Thunderbird, Outlook, Apple Mail,
Roundcube, mobile apps and others), marked *script* for PHPMailer, PHP `mail()` and the like, often the sign of a hacked web
site. The sender writes this header himself. *Mails from this server* opens the advanced search for the address of the
sending server. Country and network come from the local GeoIP files; there are no links to outside services.

![Overview with the mail program](../images/manual/mail-overview.png)

The search is part of the page address after `#` (bookmarks, links for colleagues); that part never reaches the server.

*Check a mail* takes a saved mail (`.eml`, up to 10 MB) and shows the verdict of rspamd; nothing is kept or learned.

### Advanced search

*Advanced search* opens the message search in a window of its own (without a script, in a new tab). It has every filter:
sender, recipient, words in the subject, IP address, queue ID, result, from and to date, Message-ID and the header fields
From, Reply-To, Return-Path and X-Mailer, and how many results. The mails found are listed right below the filters, the
newest first. *CSV file* and *JSON file* download the result (right *export*). The filters are posted, never part of the
address, so no address or subject lands in a web server log.

*Mails that match* (6.0.0.6.4) joins the filters: *All filters (AND)*, as before, or *At least one filter (OR)*, for example a
sender or an IP address. The date range and the domains of a tenant admin always hold as well, whatever is picked.
*Saved searches* keep the filters (never results) under a name, for the own login only, at most 20: *Save these filters as*
saves the form, *Load search* fills it again and searches, *Delete* removes one. On the console: `efactl search-save --name <name>
--sender '*@example.net' --match any`, `efactl search-saved`, `efactl search-delete --name <name>`.

The switch *Live filtering* adds new mail that matches the filters at the top of the list, every 5 seconds. It asks only
while it is on and the window is in view, and only for the mail after the newest one shown. A tenant admin sees only the
mail of the own domains, as in every search.

![Advanced search with live filtering](../images/manual/advanced-search.png)

*Export headers*, *Data of one person (GDPR)* and *Storage & privacy* are on the page *Privacy & Compliance* (chapter 12).

### Why rejected? Step by step

*Why rejected? The way of a mail step by step* on the mail log page answers why eFa-next rejected a mail, or why it accepted
it and handed it on, step by step: the connection test (postscreen), the SMTP dialog, the content check of rspamd with its
score against the limits, the disarming of efa-cdr, the quarantine and the delivery to each recipient with the answer of the
next server. Each step has its state (green passed, red rejected, amber held, deferred or a notice, grey for information),
one plain sentence in English or German, for a reject the exact answer the sender got, and the raw line of the mail log
folded away under *Log line*. A sentence on top says where the mail ended: for example *Rejected in step 3: The recipient does
not exist here* or *Accepted (score 2.1 below 6), handed to mail.example.com, answer: 250 2.0.0 Ok*.

The card searches by sender, recipient (each a full address or `@domain`), IP address of the sending server and day; or by the
queue ID. It also finds mail that was rejected before any check and is therefore not in the mail log table: blocklists (RBL),
unknown recipients, relay denied, sender domain not found, invalid HELO, TLS required. A reject text eFa-next does not know is
shown as it is (*Postfix rule: ...*), nothing is hidden. The details of a mail (*Why? Step by step* on top) show the same for that
mail.

Limits: the steps come from the mail log of the server (`/var/log/maillog`) and the one rotated before it, so about the last one
to two weeks; for older mail only the content check is shown, with a note. With pseudonyms on (chapter 12) log lines older than
their days are not shown. In a cluster each node has its own mail log: the page names this server when the mail was taken by
another node. A domain admin sees only mail of the own domains, and no lines about other recipients. Every search by address
or IP address is in the audit log, with the pseudonym of the address. On the console: `efactl mail-trace --rcpt office@example.com
--date 2026-12-31`, `efactl mail-trace --qid <queue ID>`, `efactl mail-trace --id <number in the mail log>`.

### Live log

*Live log* on the mail log page shows new mail as it comes, with filters, renewed every 5 seconds while it is open.

![Live log](../images/manual/live-log.png)

### Sender menu: allow, block, search

In the mail log, the live log and the quarantine a click on the sender, its domain or the IP opens a small menu:

- **Allow** puts the entry on the allow list, **Block** on the block list (an IP goes to the own IP blocklist). No new list is
  made; the entries are on *Sender lists* and *IP blocklists* as before.
- A dialog shows the exact entry and list first, and warns on a clash with the other list, on an own domain and on private,
  relay, cluster or own addresses. Addresses that must never be blocked are refused.
- Super admins write global entries and IPs; tenant and domain admins get a rule for their own recipient domain.
- A message with **Undo** follows; every action is in the audit log with the queue ID of the mail.
- **Search all mails** opens the mail log with the filter filled in.

![Sender menu in the live log](../images/manual/sender-menu.png)

Console: `efactl sender-action-check` shows what would happen, `efactl sender-action` does it.

Next: [Spam protection](06-spam.md) · Back: [Manual](README.md)
