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

![Quarantine](../images/manual/quar.png)

<img src="../images/manual/phone-quar-dark.png" alt="Quarantine on a phone, dark scheme" width="300">

*Settings* sets what goes to the quarantine and for how many days it is kept (`quarantine-set`, `quarantine-days-set`);
*Emergency access* lets users and admins read incoming mail while your mail server is down: each mail is shown and its
attachments are saved one by one; a whole mailbox goes out as ZIP or mbox (*Export a mailbox*, fetched once within 15 minutes).
The copies and their subjects are sealed; sender, recipient, size and time stay in clear text in the database.

## Mail queue

*Daily › Mail queue* lists the mail Postfix has not delivered yet: hold, release, requeue or delete one mail or all
(`efactl queue-action`), or *try all now* (`queue-flush`). *Spooling* sets how long mail waits for a server that is down
(for example `5d`), *Alarm* from how many waiting mails or hours the admin is told (`queue-alarm-set`).

![Mail queue](../images/manual/queue.png)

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
