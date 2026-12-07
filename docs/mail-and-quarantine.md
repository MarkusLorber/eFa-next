# Mail & quarantine

## Mail routing

Which domains eFa-next takes mail for and where it delivers it; who may send through eFa-next; size limit and recipient check.

- Add a domain: *Domains and their mail servers*, domain and mail server (`host` or `host:port`).
- Allow your own mail servers to send out: *Add networks*, then *Apply* in the list above.

![Mail routing](images/flow.png)

## Held mail

Mail eFa-next keeps for its recipients instead of rejecting it. Off by default (Settings, at the end of the page). Users get a daily digest with links, or log in with their address.

- *Release* delivers it, *Ask an admin* when the user may not release alone, *Allow sender* / *Block sender* add the sender to the user's lists.
- *Text* shows the mail as plain text: links are not clickable and nothing is loaded. Attachments are only listed.
- A virus only gets out through a super admin.

![Held mail](images/held.png)

A user sees only their own mail:

![Held mail of a user](images/user-held.png)

On a phone each mail is one block:

<img src="images/phone-held.png" alt="Held mail on a phone" width="300">

## Quarantine

Spam held back in the mail queue: deliver, headers, text, delete. Deliver and Headers show on the row under the mouse (or
the keyboard focus), all actions are in the menu "…" of the row. Tick rows to deliver or delete them at once, or to block
their senders; every bulk action asks first in a small dialog. A click on the sender opens its menu (see *Sender menu*
below). The quarantine of the mail queue stores no client IP, so only the address and its domain have a menu there.

![Quarantine](images/quar.png)

## Mail log

Search all mail by sender, recipient, subject, result, date and the header fields From, Reply-To, Return-Path, X-Mailer. *Output: CSV file* downloads the result.

![Mail log](images/log.png)

The search field also takes filters: `from:a@example.com`, `domain:example.com` (the sender or a recipient),
`ip:192.0.2.1` (the sending server, exactly) and `result:reject` (`no_action` for no action); *Domain* and *IP address*
are fields of their own too. The table uses the full width of the window: the time as its age (the exact time when the
mouse is on it), the result and SPF, DKIM and DMARC as coloured badges, queue ID and IP in a fixed-width font, long
senders, recipients and subjects shortened with the full text in the tooltip. Below 900 pixels each mail is a card.
A click on a row opens its details at the side, with the raw values under a fold and a link to the full details.

The search stands in the address of the page after a `#` (for example `…/p/log#q=domain:example.com`), so it can be
bookmarked or sent to a colleague. The part after `#` never goes to the server and is in no log; the search itself is
posted as before.

*Live log* shows new mail as it comes, with filters, in the same look; it adds no polling of its own (every 5 seconds,
as before, and only while it is open). A click on a row opens its details at the side.

![Live log](images/live-log.png)

### Sender menu: allow, block, search all mails

In the mail log, the live log and the quarantine a click on the sender, or on the IP address, opens a small menu at it
(Enter opens it, the arrow keys move, Esc closes it). For an address it offers the address and its domain:

- **Allow** puts the entry on the allow list, **Block** on the block list, through the same commands as the page
  *Sender lists* (`sender-add`; an IP to block goes into the first own list of *IP blocklists* that is on, through
  `blocklist-entry`). No new list is made.
- Before anything changes, a dialog shows the exact entry and its target. It warns when the entry clashes with one on the
  other list, when the domain is one of the own domains of this server (a faked sender of it would get the same
  treatment), and when an IP is private or reserved, a relay network, a cluster node or an own address. With a warning
  the change needs the confirmation in the dialog; addresses that are never blocked (relay networks, allowed admins,
  cluster nodes, own addresses) are refused for the block list in any case.
- A super admin writes the global lists and the IP blocklist. A tenant or domain admin gets a rule for one of its own
  domains among the recipients of the mail (as `sender-rule-set`), never a global entry and never an IP; mail to other
  domains is refused.
- Right after, a message with **Undo** takes out exactly the entry that was added. The lists stay on *Sender lists* and
  *IP blocklists* as before.
- Every action goes into the audit log: who, when, the entry, the list, add or undo, the queue ID of the mail it came
  from, and the warnings that were confirmed.
- **Search all mails** opens the mail log with `from:`, `domain:` or `ip:` filled in.
- In a cluster the master hands the same entry, with the target it chose, to the nodes: a rule of a tenant admin stays
  a rule for that domain there too.

On the console the same is `efactl sender-action-check` (what it would do) and `efactl sender-action` (with
`--confirm yes` after a warning, `--action remove` to undo).

*Held mail* (the page of each mailbox) keeps its own buttons *Allow sender* and *Block sender*: there they make a rule for
that one recipient, which is what a user may decide.

### Details of a mail

Overview, the path over the servers with the time per hop, the authentication results, the DNS evidence (the records the checks used, with TTL and DNSSEC), and the raw headers. With the permission *export*: download the headers as `.txt` or the evidence as JSON.

![Details of a mail](images/mail-detail.png)

### Export headers

*Export headers* (page Privacy & Compliance) writes a ZIP with one file per mail and `index.csv`, with the filters of the message search. Above 5,000 mails it runs in the background; the link works when it is done, for 24 hours. On the console:

```bash
efactl headers-export --rcpt '*@example.com' --date_from 2026-11-01 --out /var/lib/eFa/exports/november.zip
```

Headers of all mail are stored for 30 days by default (*Storage & privacy* on the page Privacy & Compliance, and per tenant or domain under Domain settings).

## Held mail encrypted at rest (D3)

`efactl uq-encrypt-set --mode on` (Held mail, Settings) stores every held mail encrypted: one AES-256-GCM key per mail, wrapped
with X25519 for each tenant of its recipients (and a global key for domains without tenant). The service that stores held mail
(efa-maillog) has only the public keys; the private keys are in `/etc/eFa/quarantine-keys` for root, so only efactl, through
the checks of rights, opens a held mail. Switching on also seals the mails held so far. Off stores new mail as before; sealed
mail stays readable. A new tenant gets its key pair within the hour or when its first domain is added. The keys are part of
every backup: keep backups encrypted (backup password), and keep them, or the sealed mail cannot be read. On for a new install,
off after an upgrade.

## Newsletters (graymail) and the own spam limit (items 2 and 3)

- Graymail: mail with List-Unsubscribe, List-Id or Precedence bulk/list that is not spam. `efactl graymail-set --mode on
  --default mark --subject "[Newsletter]"`; each user chooses in the portal (Held mail, Newsletters): deliver, mark (header
  `X-eFa-Graymail: yes` and the prefix) or keep in the own quarantine (needs the quarantine for users; a mail with recipients
  that chose otherwise is marked). Off by default.
- Own spam limit: `efactl user-spam-set --mode on --low 4 --high 10` opens it; a user then sets in the portal from which score
  on mail to the own address is marked as spam (and goes to the own quarantine where that is on). It is a rule of rspamd for the
  address, below the rules of the admins and above the limits of the domain. Off by default.

## Recall window (P6) and confirmation of attachments to new recipients (P1)

Both hold outgoing mail in the Postfix hold queue for its sender. They are set per domain or tenant and are off by default:

    efactl outbound-hold-set --kind recall --level domain --target example.com --value 2
    efactl outbound-hold-set --kind confirm --level tenant --target customer1 --value 4
    efactl outbound-hold-status

**Recall window (P6).** Each mail of a logged-in user of the domain waits 1 to 5 minutes. In that time the user sees it in the
portal (Recall my mail) and can withdraw it; it is then deleted and never sent. After the window it goes out by itself.

**Confirmation (P1).** A mail with an attachment to a recipient outside the own domains that the sender never wrote to (the pairs
of the BEC check) waits for the sender.

1. Within a minute the sender gets a mail with a link (`/q/...`). Opening the link only asks; the button sends the mail.
2. Without a confirmation within 1, 4 or 24 hours, the mail comes back to the sender as an attachment and is not sent. The pair
   of sender and recipient that the held mail made is forgotten again.
3. If Redis does not answer, every outside recipient counts as new (fail closed). If the hold cannot be noted, the mail gets a
   temporary error and the sending program tries again.

The job `efa-outbound-hold.timer` runs every minute. It does not even start a process while nothing waits. Each confirmation,
return and withdrawal goes into the audit log.

## Emergency access (5n)

When the mail servers behind eFa-next are down, users and admins can still read the mail that came in. There are two sources:

1. **The queue:** mail that waits in the queue of Postfix because its mail server does not answer. This needs no setting.
2. **The emergency copy:** a copy of each delivered mail of a domain or tenant, kept for 1, 3, 7, 14 or 30 days. It is off by
   default:

       efactl emergency-set --level domain --target example.com --days 7

   The copies and their subjects are sealed with the key of the tenant (the key of the encrypted quarantine, D3); only root can
   open them. Sender, recipient, size and time stay in clear text in the database: the list and the rights of the readers need
   them. They go
   after their days, daily. Setting the days to 0 switches the copy off and deletes the copies. When the copies take more than a
   quarter of the free disk, the dashboard says so. A mail larger than 15 MB gets no copy.

**Who can read what:**
- A user sees the mail to their own address in the portal (Emergency access to my mail).
- An admin needs the right `mail.emergency.read` and gives a reason. The admin sees only the own domains.
- Every list, read and download goes into the audit log, with the reason.

**How it is shown:** a mail is shown as text only, never as HTML, and nothing is loaded from outside. Attachments and the whole
mail (`.eml`) are only saved as files. A file of a kind that can run code needs a typed `yes`. There are no replies: this is no
webmail.

**Export of a whole mailbox (6.0.0.7):** *Export a mailbox* asks for all mail of one address as a ZIP (one `.eml` per mail,
named 0001.eml ...) or as mbox (mboxrd); an admin needs the right and a reason, a user only gets the own address. While four
eyes are on, a second admin confirms an export of an admin. It gets a number; *Download the export* fetches it **once, within
15 minutes, by the same login**. The file is made in memory when it is fetched and never lies on the disk; its name is
`emergency-<date>-<number>.zip` or `.mbox`. At most 2000 mails and 200 MB per export. *Tell this address* sends a short note
(who, which mailbox, the reason; no content) to an address of your choice, such as the data protection contact. Asking and
fetching are in the audit log.

    efactl emergency-export --address anna@example.com --format mbox --reason "Ticket 4711, server down"
    efactl emergency-export-fetch --export 261124001


**Subjects of the queue (6.0.0.9):** the list shows the subject of mail waiting in the queue too, read from its headers (the
newest 200 mails of one list).

**Emergency login (6.0.0.9):** a user whose normal login fails with the mail (single sign-on through the provider of the mail)
sets up an emergency login beforehand in the portal (*Emergency login*): the current code of the 2FA app, then a password of its
own twice (not the one of the normal login). It counts only while the outage mode is on (see
[the manual](manual/05-mail.md#outage-mode)), needs the code of the 2FA app at every login and opens nothing but the emergency
access to the own mail; the portal helper holds the session to that and ends it when the outage mode is off. Every failure gets
the same answer and counts like a failed login; every login and change is in the audit log.
