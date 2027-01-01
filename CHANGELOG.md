# Changelog

## 6.0.0.11 (2027-01-01)

Security update (EFA-2026-011): content disarm of active PDFs, HTML links and macros in zips, tenant separation of the mail
log, the search and the quarantine, a change of an HA node only as its login, a wait per login name after failed logins,
security releases installed at once (found within 15 minutes), and the way of a mail step by step (mail-trace).

### Upgrade notes
- Security releases are installed at once, except in mode off: in *notify* (the default) and *auto* a release that fixes a
  CVE or names an eFa-next advisory (EFA-yyyy-nnn) installs at once, outside the maintenance window, with backup, health check
  and rollback, once per version. Set the mode to off to keep every install manual.
- New timer `efa-update-check.timer`: asks the release source every 15 minutes (ETag, no telemetry) and does nothing else;
  in mode off and on members of a cluster it does nothing. The setup enables it.
- Cluster: the urgent rollout is on after the update, also where it was stored as off by the old default; an off set by an
  admin with `--urgent off` stays off. Switch it off with `efactl cluster-update-set --mode on --urgent off`. Security updates
  of the operating system start it too, and members behind a security release the master runs follow it at once.
- Cluster in HA mode: the master runs a change of a node as the login that made it, with its rights and scope, and takes that
  login only with its own ticket (given at the password login on the node). A change by root on the console of a node, by
  single sign-on or from a node older than 6.0.0.11 is refused: make it on the master, and update the nodes soon after it.
- Limited admins (tenants, domains) see in the mail log, the search, the live log, the header export, the mail page and the
  trace only mail of their own: a mail with a sender of their domain to another customer of this server no longer counts as
  theirs (a sender is forgeable). Without the right to see subjects the search does not search them either.
- A limited admin releases or deletes a held mail only for the own recipients; a mail that also went to another customer of
  this server stays held for that customer. The super admin acts for all recipients left.
- Failed logins of the web interface and the portal are counted per login name in the database: from the 5th failure in a row
  each further try waits 2^n seconds, at most 15 minutes, from any address and over a restart; unlocking the user ends it.
- efa-cdr: an unencrypted zip attachment is cleaned one level deep (Office macros removed, active PDFs cleaned, files that
  cannot be cleaned replaced by a note); encrypted zips and archives in archives are only noted in the CDR header.
- `efactl web-harden` (run by the update) writes the nginx include of the rspamd view again (A8 below).

### Security
- Content disarm (A1, high): active PDFs passed uncleaned when a name hid its letters as `#xx` (`/J#61vaScript`), a `%`, `{`
  or `}` followed the name, or the header was not at the very start (readers look in the first 1024 bytes). Every PDF with
  such names, object streams or an active name now goes through qpdf.
- Content disarm (V4): the HTML of a mail is read with html.parser: `&#106;avascript:`, a tab inside the scheme, `ONCLICK`
  and `xlink:href` are disarmed as a mail program reads them; every other byte of the part stays as it was.
- Content disarm (V5): a `.docm` in a zip kept its macros; plain zips are cleaned one level deep (see the upgrade notes).
- Zip bomb (A4): an Office file with macros unpacks to at most 256 MB and 10,000 parts; more is replaced, never let through.
- Tenant separation (A2, A5, V1): see the upgrade notes; the SQL filter of a domain matched `x@a.example-shop.net` of another
  customer, and the limit of the search counted foreign rows before they were left out.
- Subjects (A3): without the right to see subjects a search by words of the subject showed which mails matched.
- Complaint reports (A6): an ARF report counted only with exactly one Authentication-Results header of this host; a second
  forged one put any recipient on the list of bulk mail.
- Cluster port and DKIM API (A7): at most 16 connections per address and 256 in all (a slow client held a thread for ever).
- Admin allowlist (A8): without the proxy key of nginx efa-web counted every browser as 127.0.0.1; it now fails closed, and
  the auth location of the rspamd view has the include too.
- Offline update (A9): a bundle is unpacked within its limit (4 GB) already while it is read.
- Export (A10): a finished export is handed out only while the login still has the right to export.
- HA mode (V2): a node handed changes to the master with the rights of root; see the upgrade notes.
- Logins (V3): password guessing spread over many addresses is slowed per name; see the upgrade notes.

### New and fixed
- Mail trace, the way of a mail step by step: `efactl mail-trace` (a mail by `--id` or `--qid`, or a search by sender,
  recipient, @domain, IP or day; also mail rejected before any check), the section *Why? Step by step* on the page of a mail
  and the card *Why rejected?* on the mail log page. Each step: result, rule, the answer to the sender and the log line.
  Limited admins see only their own domains, subjects only with the right, log lines only within the pseudonym days.
- Staged rollout: a record of an older master without the time of its step installs no node twice, and the master writes
  why it waits (not reachable, its update runs, version X expected Y); `cluster-update-status` and the Update card show it.
- Cluster: a value with a leading `-` of a handed-on change or a command of the master is passed as `--name=value` (B1).
- efa-unlock: a broken Content-Length ends as too large or empty instead of a traceback (B2).

### Compliance file: changes against 6.0.0.10
- No status changed, no control added or removed. Scope reworded with new evidence: CRA Annex I 2(2) (6 -> 7, security
  releases at once), NIS2 Art. 21(2)(e) (10 -> 12, security releases within 15 minutes, urgent rollout of a cluster),
  PCI DSS 8.3.4 (8 -> 9, wait per login name in the database), NIST SP 800-53 AC-3 (7 -> 9, release per recipient of a
  limited admin, HA change as its login), NIST SP 800-53 SI-3 (scope only, CDR of HTML, zips and PDFs).
- Now 143 covered, 9 partial, 0 not covered, 12 out of scope. Made with `scripts/compliance_diff.py` against
  `compliance/eFa-next-6.0.0.10.compliance.json`. No legally binding statement; see DISCLAIMER.md.

## 6.0.0.10 (2026-12-30)

rspamd 4.3.5 (EFA-2026-010), ClamAV 1.4.7 on EL9, the staged update of a cluster (version check, progress bar, urgent update), the threat
feed preset openphish, the hold reason in the mail queue, faster pages, mails to root and the admins only when needed,
`dnf update` with eFa-next and the security contact without bug bounty.

### Upgrade notes
- eFa-next-base requires rspamd 4.3.5 or newer; dnf takes it along with this update, and the major lock of rspamd.repo keeps it
  below 5. rspamd restarts once. 4.3.5 fixes a use after free in fuzzy learning by the controller, a 132-byte 7z archive that
  hung a worker for good (rspamd no longer unpacks 7z), and limits the PDF work per message.
- Changed in rspamd 4.3.5 and checked against eFa-next: controller access without a password is only for local clients and
  not for browser pages of other sites, `X-Forwarded-For` must be fully in `secure_ip`, and learning needs the enable password
  or a local client. eFa-next learns and adds fuzzy hashes with `rspamc` on the host itself; check own scripts that reach
  the controller from elsewhere.
- The read-only rspamd view through eFa-next sends rspamd the name 127.0.0.1:11334 instead of the name in the browser: rspamd
  4.3.5 lets a browser in without a password only for a name it knows. Pages of other sites stay refused (Sec-Fetch-Site).
- On EL9 eFa-next-base requires ClamAV 1.4.7 or newer (clamav, clamd, clamav-freshclam from stable EPEL): it fixes
  CVE-2026-76421 (heap write via a crafted CHM/LZX file), CVE-2026-76430 (UPX) and 8 more flaws of 1.4.6 and older. EPEL for
  EL10.3 has only 1.4.6 so far; there dnf takes 1.4.7 once it is stable, and clamd without network stays the mitigation.
- Base packages checked on 2026-12-30 against the repositories (minor and patch only, the major locks stay): see
  *Base packages* below.
- rspamd since 4.3.3 has its hang blacklist on by default (a message that made workers hang is recognised and not scanned again).
  eFa-next keeps this default and does not set `hang_blacklist_strikes` (0 would switch it off).
- Changed in rspamd 4.3.2 and checked against the settings of eFa-next: a worker that loses its heartbeats is terminated after
  about 4.3 minutes and started again (eFa-next does not set `heartbeats_loss_max`; a mail on that worker gets a soft reject and
  is retried); the HTTP parser takes only well-formed HTTP/1.x, and methods other than GET and POST get 405. The Lua rules of
  eFa-next send only GET and POST to the local services of eFa-next, which answer in plain HTTP/1.1, so nothing changes there.
- Staged update: the fix works on the master. A cluster whose rollout stopped after the first node: update the master, then
  the nodes catch up with the journal by themselves.
- After the upgrade to 6.0.0.10 `dnf repolist` shows `efa-next`. A plain `dnf update` on a single host may then install the next
  eFa-next release outside the maintenance window, with backup and health check; use `dnf update --exclude='eFa-next*'` to keep
  to the window.

- rspamd 4.3.4 takes `File`, `Path` and `Shm` only as request headers (as query arguments: HTTP 400) and ignores
  `message_rewrite` in the settings of a client. eFa-next uses neither; check own scripts that ask rspamd.

### Base packages
- Newest versions in the repositories on 2026-12-30 (EL9 / EL10), which a host gets with this update or with its system
  updates: rspamd 4.3.5 / 4.3.5, ClamAV 1.4.7 / 1.4.6, nginx 1.26.3-10 (stream 1.26) / 1.26.3-16.el10_3.3, MariaDB 10.5.29 /
  10.11.19, Redis 6.2.24 / Valkey 8.1.13, Postfix 3.5.25 / 3.8.5, Unbound 1.26.3 / 1.26.3, Dovecot 2.3.16 / 2.3.21,
  Fail2Ban 1.1.0 / 1.1.0, OpenSSL 3.5.10 / 3.5.10, OpenSSH 9.9p1 / 9.9p1, Python 3.9.25 / 3.12.16. Only rspamd and (on EL9)
  ClamAV get a higher minimum version; the others come from the base repositories without a pin.

### Updates: dnf update takes eFa-next
- `dnf update` also updates eFa-next (Hans 2026-12-09). Setup, upgrade, migration and a new mirror write
  `/etc/yum.repos.d/efa-next.repo` (`efactl efa-repo-heal`): on, `gpgcheck` and `repo_gpgcheck` with the pinned key file,
  `includepkgs=eFa-next eFa-next-base`, the repository of the release of the host. An older file (`enabled=0`, the key as an
  address, a testing section of another release) is written over.
- The dnf plugin `efa_guard` keeps the safety steps of the updater: before the transaction the checks of the updater, the
  verified packages of the installed version for the way back and a backup (`efactl update-dnf-before`, a failure stops dnf);
  after dnf the health check of the updater (`efactl update-dnf-after`), then the record for *Back to the version before*, or
  back to the version before and a mail to the admins. Success sends nothing.
- In a cluster `dnf update` leaves eFa-next out with a note: on the master `efactl update-install --confirm yes` starts the staged
  rollout, on a node the master leads. `dnf-automatic` never installs eFa-next. The updater and its button work as before; both
  share the steps after the install (`_update_after`).
- The release upgrade leaves the repository of eFa-next on after leapp.

### Mails to root and to the admins
- Routine jobs mail root only when they fail. The renewal cron line of Let's Encrypt (`/etc/cron.d/certbotrenew`) keeps the
  output of certbot and its deploy hook and prints it only when certbot exits non-zero, so cron mails a failed renewal and
  nothing after a good one. The upgrade (`efactl cron-quiet-heal`) rewrites the line eFa-next wrote up to 6.0.0.9; a line
  the admin changed stays as it is.
- Cron jobs of eFa 5 that a migration left behind (`learn_new_spam`, `eFa-SAClean`, `trim-txrep`, `cron-dccd`, the DMARC
  reports of eFa 5 and the others efa-migrate removes) and that no package owns move to `/var/lib/eFa/efa5-cron/<date>/`
  at the upgrade, with an audit entry; copied back, they run again. Lines in the crontab of root stay untouched: the dashboard
  names broken ones (check after package updates).
- A test checks that no cron line eFa-next ships or writes can mail on success (MAILTO="", output sent away, or printed only
  on failure). The jobs of eFa-next under systemd timers write to the journal and send no cron mail.
- Admin mails only when action is needed (Hans 2026-12-08): no mail after a good system update, a good reboot after an
  update (a mail still when there are problems or held packages) or a release upgrade whose checks all passed. Failures and
  the mail about a new eFa-next version stay; a good run is in the update log, the audit and on the dashboard.

### Cluster: staged updates
- A staged rollout of eFa-next stopped after the first node with "is not healthy after the update (done)", and the master
  was never updated: it compared the release name ("v6.0.0.9") with the text the node reports ("eFa-6.0.0.9"). It now compares
  the version numbers. When it stops for a wrong version, the reason names both ("version eFa-6.0.0.6.7, expected v6.0.0.9").
- Install on the master (button or `efactl update-install --confirm yes`) after such a stop goes on with the stopped rollout of
  the same release, where it stopped: the nodes already done are not installed again, the master still comes last.
- A node that already runs the newer release series waits for its master before it takes the journal again (as before). The
  dashboard of the master now says so ("journal entries wait: ... finish the staged update") instead of "entries behind".

### Update: progress bar of the staged rollout in a cluster
- "Update system" (and "Install") on the master of a cluster starts the staged rollout. Until now the page showed only a static
  dialog with the raw rollout record. Now the Update card of the master shows one progress bar over the whole rollout: each
  node one part (its install, then its health window), the master last with its own steps. It names the member of now and
  what it does (installs with its step and percentage, restarts, health window with the time left, waits for the hourly
  update check), and lists the members as done, running or to come. The bar is renewed every few seconds while the page is
  seen, like the bar of a single host. A rollout that ends shows its result on the card for a day (done on all members, or
  stopped at which member and why).
- A node now also reports the progress of its rollout step to the master (`/v1/status`, field `progress`, without log lines or
  result texts). An older node without it moves the bar by the time since its step began.
- `efactl update-progress` has `rollout` on the master. `--live=yes` also asks the node of a running step for its progress (at
  most 3 seconds); the page itself reads only local files, the renewed bar asks with `--live=yes`.
- No dialog when a rollout started; "nothing to install" keeps the dialog as before.
- Faster rollout: until now a rollout went one step on only with the hourly update job, so each node waited up to an hour
  before its health window began and up to an hour after it. While a rollout runs, the new `efa-cluster-update-tick.timer`
  now moves it on every 2 minutes (same steps and checks as the hourly job, the same lock, never a new rollout). The health
  window itself stays (see the next point). Without a running rollout the job is not even started (`ConditionPathExists` on
  `/var/lib/eFa/cluster-update.running`, written by the master only while its rollout runs).
- Health window: also 15 or 30 minutes (Hans 2026-12-08), next to 1, 2 and 4 hours (`efactl cluster-update-set --mode on
  --window 15m`, pulldown under Cluster, Staged updates). Default stays 1 hour. A shorter window gives each node less time under
  real mail before the next one installs.
- Urgent update for security fixes (Hans 2026-12-08, "Ja, Knopf + automatisch"): `efactl cluster-update-urgent` and the
  button *Update at once (security)* on the Update card of the master (password and 2FA again). The eFa-next release goes to
  all members at once, also outside the maintenance window and the minutes 20 to 50, without health window; still one member
  after the other, the master last, a backup before each install. Healthy = update done, new version, nothing down, at two
  checks of the 2-minute tick in a row; otherwise (or after an hour) eFa-next goes back on that member (new node command
  `update-staged-rollback`, only for the job and the version of the rollout, through `update-rollback` with the backup of the
  update), the rollout stops, alarm and mail to the admins. Each start: audit entry, event `cluster_update_urgent`, mail.
  The bar of the rollout says *Urgent update* and shows the two checks instead of the health window.
- `efactl cluster-update-set --urgent on` (default off): a release marked as security update starts the urgent update by
  itself when eFa-next updates are on *auto*; the master then checks for releases hourly. Once per release: a stopped urgent
  rollout waits for an admin.
- Both parts work from the rollout after the master runs this version: the rollout is led by the code of the master, which
  installs last. A node of an older version takes part in the urgent update too, but starts its install only in the minutes
  20 to 50 of the hour (it does not know `--urgent` yet); after its install it runs the new version, which can be taken back.

### Threat feeds
- New preset *openphish* (Hans 2026-12-09): the free community feed of OpenPhish, phishing URLs, as a threat feed. Off on new
  installs, upgrades and migrations; added only with its terms accepted. The free feed is for non-commercial use only, a
  company needs the paid feed of OpenPhish. Hits count as EFA_FEED_URL like the other feeds and show in the mail log; the
  hourly job fetches the list only when it changed, in a cluster on the master only.

### Mail queue
- The hold reason of a mail held by the eFa quarantine: Postfix logs a HOLD of milter_header_checks as `milter-header-hold`,
  not `hold`, and 6.0.0.9 read only the second, so every such mail showed "no hold line in the mail log". Both are read now.
  `efactl queue-list` always returns the counts of active, deferred and hold, also when they are 0.

### Web interface: faster pages
- Every page stays within 100 ms on the server (Hans 2026-12-15: the budget stays). The language of the reader is looked up
  once per request instead of at each of about a thousand texts of a page; the threads of the parallel reads of a page are
  started once; more status reads are kept for 30 to 300 s per login like the others (a change through the interface empties
  the cache at once). Not kept: who is logged in with which rights, 2FA and passkeys, break-glass, the idle time of the admin,
  the file integrity check, the update state, the queues, the outage mode and the cluster status.
- The self-test as root (`efactl --self-test`, in its sandbox) has its own time limit of 30 minutes instead of 60 seconds; it
  takes about 70 seconds now and ended with a timeout although every check passed.

### Security
- Virus scan: ClamAV gets the whole mail as before, and in a second scan the parts as rspamd decoded them, all in one tar (one
  more scan per mail, however many attachments). ClamAV decodes some forms of a mail in another way than mail clients (padding
  inside base64, a bare CR as line end, a blank before a soft line break), so a virus in such a mail was not found. The scan
  limits, open or closed on a failed scan, the YARA rules of tenants and the count of viruses are as for the first scan.
- rspamd before 4.3.4: parts of a mail were split or decoded in another way than mail clients do (a bare CR as line break, the
  boundary in other letter case, parameters after the transfer encoding, `uue`, padding inside base64), so a rule could miss
  what the user gets; a text in ISO-2022-CN-CNS crashed a worker with ICU before 78.1; crafted headers held a worker for
  seconds in Lua patterns; a request to the local rspamd could name a file of the host in the address.
- rspamd before 4.3.3: a comment in a MIME address (nested or one after the other) changed the mailbox that DMARC and the
  rules saw, so a sender could get DMARC checked on another domain; a comment after the transfer encoding (`base64 (x)`) left
  a part undecoded for the content rules; a comment in Content-Type or Content-Disposition lost the boundary or the file name;
  a quoted local part was misread. ClamAV decodes the mail itself and finds a virus after such a transfer encoding; the live
  mail test now checks the addresses, the decoding and this virus mail.
- rspamd before 4.3.2: read of freed memory when two HTTP requests came in one TCP segment, request smuggling through ambiguous
  Content-Length and Transfer-Encoding, out-of-bounds reads of the HTTP parser before authentication, query arguments turned into
  privileged ones by the proxy, worker crashes in Lua coroutines and async callbacks, and crafted PDFs that held a worker (many
  fonts) or hid JavaScript and launch actions. eFa-next-base now requires 4.3.4 by its arch-bound name; the major lock stays in
  rspamd.repo. The CVE watch of hosts before 6.0.0.10 names EFA-2026-010.

### Security contact
- `SECURITY.md` and `/.well-known/security.txt`: the contact is security-cra-report@it-status.org; eFa-next has no bug bounty
  program, and requests for a reward are not answered.

### Compliance file: changes against 6.0.0.9
- No status changed, no control added or removed. Scope reworded with new evidence: NIS2 Art. 21(2)(e) (6 -> 10, `dnf update`
  with eFa-next through the signed repository and the steps of the updater, the staged update of a cluster).
- Now 143 covered, 9 partial, 0 not covered, 12 out of scope. Made with `scripts/compliance_diff.py` against
  `compliance/eFa-next-6.0.0.9.compliance.json`. No legally binding statement; see DISCLAIMER.md.

## 6.0.0.9 (2026-12-07)

### Upgrade notes
- The outage mode is new. A new install switches it on by itself after 30 minutes of outage; an upgrade keeps that off, and
  the dashboard recommends switching it on (Mail queue, Outage mode) and asks for an alarm way outside the own mail.
- Post-quantum: the quarantine keys of every tenant get their ML-KEM-768 part within an hour after the upgrade (the hourly
  job); held mail of before stays readable with the same key. `/etc/efa-web/quarantine-keys.json` keeps the X25519 keys under `keys`
  (so a rollback to 6.0.0.8 still seals) and adds `hybrid`. efa-cluster and efa-dkim-api restart with the new groups. An SSH
  profile written by an older version stays as it is until it is set again.
- ClamAV 1.4.7 (CVE-2026-76421, CVE-2026-76430 and 8 more flaws of 1.4.6) is not required by this release: on AlmaLinux 10.3
  EPEL still has 1.4.6. Hosts take 1.4.7 through dnf as soon as it is stable in EPEL (EL9 has it already), without an
  eFa-next update. Until then clamd without network (6.0.0.8) stays the mitigation: a clamd taken over by a crafted
  attachment cannot send anything elsewhere.

### Outage mode (mail continuity)
- `efactl continuity-set --mode on`: while the mail servers behind eFa-next are down, mail waits 30 days in the queue instead of
  the lifetime set (5 days by default). Off goes back to the lifetime of before only once no mail in the queue is older than
  that, so no mail bounces on the way back (Postfix compares the age with the lifetime at every try). A lifetime set under
  Spooling meanwhile counts after the outage.
- `--auto on`: efa-continuity-watch.timer greets each receiving server of the mail routing over SMTP every minute; after 30
  minutes without the 220 greeting the mode goes on, and when every server answers again it goes off (the same safe way back).
  A server that answers again gets its waiting mail at once (`postqueue -s` per domain); Postfix starts with
  `initial_destination_concurrency` connections.
- Space: the mode goes on only with three times a reserve free in `/var/spool/postfix` (5 % of the disk, at least 1 GB and twice
  the largest mail). While it is on, Postfix refuses new mail for a while (`452 4.3.1`, `queue_minfree`) before the free space
  falls below twice the reserve, and the admin is warned. Switching on by hand says how many days the space lasts at the mail of
  the last day, as an estimate without promise.
- Alarms of every change: the admin address, an alarm address outside the own domains (refused inside them, their mail would
  wait for the server that is down) and a webhook (https POST with JSON title, text and host; certificate checked, no redirect
  followed, never to this host or a link-local address; the EU rules for external services apply). Saving a webhook sends a
  test alarm, and a webhook that fails is shown on the card. The webhook address is stored for root only and never shown.
- The recipient check stays on in the outage (no backscatter); senders get no delay notice.
- Cluster: the switch goes to every node through the journal; each node keeps its own queue and its own watch. The card of the
  master shows the free space of each node and the sum as the buffer; a node short of space refuses new mail for a while, so
  senders take the next MX.
- A banner on every page of the admin interface and the user portal while the mode is on; dashboard notices for the mode, little
  space and a missing alarm way outside. New Wazuh event `continuity`.

### Emergency access
- The list of the emergency access shows the subject of mail waiting in the queue too (read from its headers, the newest 200).
- Emergency login of the user portal: set up beforehand by the user (*Emergency login*: the code of the 2FA app, then a password
  of its own twice; not the one of the normal login). It works only while the outage mode is on, needs the 2FA code at every
  login, opens nothing but the emergency access to the own mail and ends when the outage mode is off. One answer for every
  failure; every login and change is in the audit log. For users whose normal login (single sign-on through the provider of the
  mail) fails with the mail.
- The export of a mailbox (ZIP or mbox) and its download now work in the user portal too (the portal refused them before).

### Security self check: solve or ignore every finding
- Each finding has the button *Solve or ignore*: a small wizard in a popup over the Security page (a page of its own without a
  script). Solve asks how, shows the changes (`efactl security-fix --preview yes`), then applies them with one call after the
  password and 2FA code; the check of that finding runs again at once.
- Wizards: interface in a zone that lets everything in (move it into a zone such as public; the ports of eFa-next, SSH and the
  cluster port stay open, chosen extra ports optionally only from chosen networks; taken back after 5 minutes unless kept, the
  same way back and banner as every firewall change); port open to the network (allow only from networks, close in the
  firewall, or name it as not part of eFa-next with a comment, never stopping a foreign service); rules in an unused zone (move
  an interface there, take the drop and reject sources into the blocklist own, or remove them after a copy of the zone file;
  many rules per call, never a reload); clamd/freshclam outside antivirus_t and missing SELinux policy packages (EL10, through
  the platform layer; the virus database is labelled too, so a confined clamd can read it); the signing key of eFa 5 once no eFa 5 package is left. Other findings link to their setting.
- Ignore for 7, 30 or 90 days or for good, with a reason (`efactl security-ignore`); ignored findings count nowhere (level,
  dashboard, banner, admin mail), fold under *Ignored* with reason, time and who, and *Show again*; the tile *Security check* of
  the dashboard says how many are ignored and how many of them are problems. An ignore never hides what is new or worse: it
  holds for the level it was given for, a new advisory of a package or another service that is down is a finding of its own,
  and when a temporary ignore ends, a problem is mailed again. A problem ignored for good, or anything ignored for good on
  other nodes, asks the password and 2FA code, on the form of the command too; an API token cannot do it. Stored per host in `/etc/eFa/security-ignore.json` (backup, settings export part `security`,
  never taken over by the full sync of a node). Every change is in the audit log.
- Each finding has a stable key (its kind and its stable subject, never a count) and a kind; a port that listens on IPv4 and
  IPv6 is one finding now. A port counts as open to the network only when the firewall lets it in from everywhere (a zone that
  lets everything in, or its port, a range, its service or an accept rule without a source in an active zone); a port the
  firewall blocks or opens only for chosen sources is no finding any more. The zone nm-shared, which firewalld ships for
  NetworkManager, is no longer reported as rules that do nothing.
- Closing a port, or allowing it only from networks, takes away every way it is open to everybody; a range or a service that
  opens more ports is named and nothing is changed. When a firewall change of the wizard is taken back, its finding is back at
  once.
- With four eyes on, solving a finding waits for a second admin like the other firewall changes (the preview does not).
- Cluster: on the master the findings of every node (loaded after the page, grouped by key, unreachable nodes named); solve on
  this node, on one node or on all nodes with the finding (the master first, then node by node in the background, `efactl
  cluster-secfix-status`); the master keeps a firewall change of a node only after reaching it again over the cluster channel.
  Nodes take these jobs only from their master (`/v1/secfix`, mutual TLS, a job used once) and name the admin of the master in
  their audit log; a firewall change an admin of the node made is never confirmed by the master. Ignores for all nodes are
  stored on each node that has the finding. A job cut off by a restart is shown as failed and blocks no new one.

### PDF reports: fonts and right-to-left text
- Arabic is set in Noto Sans Arabic and Hebrew in Noto Sans Hebrew (packages google-noto-sans-arabic-fonts and
  google-noto-sans-hebrew-fonts, OFL-1.1, now recommended; on EL9 the Arabic one is in CRB). Each script has its own chain of
  fonts: Arabic Noto Sans Arabic, then DejaVu Sans; Hebrew Noto Sans Hebrew, then DejaVu Sans; Chinese and Japanese Droid
  Sans Fallback; a letter no installed font has becomes `?` as before. Only the glyphs a PDF uses are embedded.
- Noto Sans CJK is not used: on EL9 and EL10 it comes only with CFF outlines, and the PDF writer of eFa-next embeds TrueType
  fonts. Droid Sans Fallback has only a few Hangul syllables, so Korean shows as `?`; the docs of 6.0.0.7 named Korean wrongly.
- Right-to-left text follows the Unicode bidirectional algorithm (UAX #9): paragraph direction, numbers and their signs
  inside Arabic and Hebrew text, brackets, the marks LRM, RLM and ALM, the isolates LRI, RLI, FSI and PDI, and embeddings and
  overrides (LRE, RLE, LRO, RLO, PDF); mirrored brackets in right-to-left runs. A wrapped line keeps the direction of its
  paragraph.
- Arabic shaping by joining type: marks (harakat) no longer break the joining of the letters around them, lam-alef also
  after a mark, tatweel and the zero width joiner join, the zero width non-joiner separates. Arabic marks and Hebrew points are
  drawn over or under the middle of their letter.
- New tests with Chinese, Japanese, Arabic and Hebrew text (`tests/test_pdf_scripts.py`), with the real fonts where they are
  installed and with missing fonts.

### Post-quantum: hybrid key exchange and held mail
- Measured on AlmaLinux 9.9 and 10.3 (OpenSSL 3.5, OpenSSH 9.9, crypto policy DEFAULT): the web interface (443) negotiates
  X25519MLKEM768 on both. Mail (25, 587, 465 and outgoing) cannot yet: Postfix 3.5 (EL9) and 3.8 (EL10) set the groups
  themselves and drop ML-KEM, with every setting and with an own OpenSSL configuration; it needs Postfix 3.10. A client that
  offers only ML-KEM gets a handshake failure there; every classic peer keeps X25519 as before. No own Postfix build.
- Cluster (8460) and provisioning API (8463): efa-cluster and efa-dkim-api read `/usr/share/eFa/openssl-pqc.cnf` (OpenSSL
  `Groups = X25519MLKEM768:X25519:P-256:P-384` on top of the system policy, its providers kept), so they offer the hybrid on
  EL9 too. An older node of a mixed cluster gets X25519.
- Held mail of the quarantine: the key of each tenant is a hybrid of X25519 and ML-KEM-768 (FIPS 203, through the OpenSSL
  library of the system, also on EL9). The wrap key of a mail comes from both secrets (HKDF-SHA256); a mail sealed this way
  needs both parts of the key. An existing key keeps its X25519 part and gets the ML-KEM part added, so held mail of before
  stays readable; the file format is unchanged. Signatures (DKIM, release signing) stay classic; ML-DSA comes later.
- SSH profile `bsi`: sntrup761x25519 is allowed where sshd has no mlkem768x25519 (OpenSSH before 9.9), as a deviation in
  `standards.json`; with mlkem it is left out.
- Hardening report: one post-quantum row each for the web interface, mail, SSH, cluster and provisioning API; mail shows as not
  possible with the Postfix of the platform instead of as a problem.
- `docs/tls-profiles.md`: the measured table per service and platform; the cluster speaks TLS 1.3 only; data at rest.

### Fixes
- The postscreen allowlist and the jails of fail2ban name the loopback network as `127.0.0.0/8`; Postfix skipped
  `127.0.0.1/8` with a warning (`non-null host address bits`).

### Compliance file: changes against 6.0.0.8
- No status changed, no control added or removed. Scope reworded with new evidence: NIS2 Art. 21(2)(c) and SOC 2 A1.2 (7 -> 12,
  the outage mode), HIPAA 164.312(a)(1) (5 -> 8, the emergency login of the portal), GDPR Art. 15 (4 -> 7, PDF reports in every
  script; limits reworded: no Korean), NIS2 Art. 21(2)(f) (3 -> 6, findings of the self check solved by their wizard or ignored
  with a reason).
- Post-quantum: BSI TR-02102-2 (4 -> 7, hybrid per service; limits: mail needs Postfix 3.10), NIST 800-53 SC-28 (5 -> 7, held
  mail hybrid X25519+ML-KEM-768), NIS2 Art. 21(2)(h) (9 -> 10, the mail row; port 25 opportunistic), BSI TR-02102-4 (3 -> 4,
  the SSH row).
- Now 143 covered, 9 partial, 0 not covered, 12 out of scope. Made with `scripts/compliance_diff.py` against
  `compliance/eFa-next-6.0.0.8.compliance.json`. No legally binding statement; see DISCLAIMER.md.

## 6.0.0.8 (2026-11-29)

### Upgrade notes
- Root can no longer log in through SSH, not with an SSH key either. A fresh install switches it off. On an upgrade it goes
  off after the next package change once another admin with full sudo rights (an SSH key or a password) has logged in
  through SSH successfully at least once; until then it stays on and the dashboard shows it in red with that admin's name.
  Log in once as that admin and use `sudo`; root keeps the console.

### Root login through SSH is off
- `efactl ssh-root-set` takes only `--mode off`; `on` and `key-only` are refused. The setup wizard no longer asks: every install,
  also an unattended one, switches root login off through efactl (with the audit log entry).
- The check after a package change (`efa-os-check.path`) switches a root login still on off once another admin with full
  sudo rights has logged in through SSH at least once (a successful login in the journal of sshd, by the fields journald sets
  itself, so a forged log line does not count; or in wtmp or lastlog, which keep a login with a terminal over a reboot (the
  journal of a default install does not)). Until then the dashboard shows a red notice; it also names an sshd setting of
  another file that comes first.
- New hardening check "Root cannot log in through SSH" (passes only with `PermitRootLogin no`); the compliance file names it for
  NIST 800-53 AC-17 and CIS 5.1. See docs/manual/09-security.md.

### clamd without network
- The sandbox of clamd (`efa-hardening.conf`) also has `PrivateNetwork=yes`: clamd answers only on its socket in /run and needs
  no network (freshclam loads the signatures). A clamd taken over by a crafted attachment can no longer send mail it scans
  elsewhere. The drop-in is written again by the next `efactl service-harden` (setup and update).

### Pre-patch mitigation
- For a high or critical hole without a fixed package, a signed hotfix can bring a pre-patch mitigation: a file in
  `/etc/eFa/mitigations.d/<EFA-ID>.conf` with the CVE, the component, the means (feature off, configuration hardened, a rule
  in front of the service, sandbox tightened), the advisory and the lift condition (the fixed package as a fixed version).
  A mitigation never switches off TLS, the virus scan or a signature check. See docs/security/pre-patch-mitigation.md.
- `efactl mitigation-list` and `efactl mitigation-status` (read only). A file that is not owned by root, is writable by others,
  is a symlink or does not follow the schema is refused whole; none of its programs runs, and the dashboard is red.
- After every package change (the same check as above, nothing runs in between) every active mitigation is applied again
  (an update may have replaced the hardened file; the programs are idempotent), lifted ones go off, and each lift condition
  is compared with the installed packages. The dashboard says "Pre-patch protection active for CVE-…"
  and, once the fixed package is installed, "… can be lifted". The release that requires the fixed package lifts it; a
  setting the admin changed stays.
- The CI switches a test mitigation on and off with a mail test before and after, and refuses a malformed file.

### Language of a mail with FastText (G7-12)
- With the content rule *Language* on, rspamd detects the language with the FastText model `lid.176.ftz` that eFa-next now
  ships (Meta, CC BY-SA 3.0; THIRD-PARTY-NOTICES.md and the SBOM name it with its SHA-256). A local file only: nothing is
  loaded from the network. It is used only while the rule is on; switching the rule restarts rspamd. See docs/manual/06-spam.md.
- The CI checks that rspamd loads the model and finds the language of a German mail.
- The public source tree on GitHub leaves the model file out; `build/build-rpms.py` then fetches it from its source and stops
  unless it has the SHA-256 pinned in `third-party/fasttext`. The packages ship it as before.

### Header analysis on the mail page (HA-1 to HA-3)
- **Path over the servers:** the Received lines taken apart from the first server to the last: from which server to which,
  the protocol, the time and the seconds since the hop before (*slow* from 60 seconds, *clock wrong* when the time of a server
  goes back), and the time on the way. The lines this server wrote are marked; the earlier ones can be forged.
- **TLS per hop:** the TLS version and cipher each server wrote down; *unencrypted* for a hop over the internet without TLS,
  *outdated* below TLS 1.2.
- **Mail program:** what the sender names in `User-Agent` or `X-Mailer`, marked *script* for PHPMailer, PHP `mail()` and the
  like. *Mails from this server* opens the advanced search for the sending server.
- All of it is read from the stored headers on this server; country and network come from the local GeoIP files. Nothing is
  looked up outside, there are no links to outside services. See docs/manual/05-mail.md.
- The overview of the mail page is in the language of the reader, the result of rspamd too (*keine Aktion*, *abgewiesen*);
  every page of the web interface says its language (`<html lang>`, WCAG 3.1.1), it said English before.

### Compliance file: technical status, operator share, German texts
- The status of each requirement rates only what eFa-next does technically. What only the operator can do (contracts, processes,
  notifications, restore tests, settings per partner) is in the new field `operator_share`, no longer in `limits`. 23
  requirements went from partial to covered by this alone, without a change in function; with no root login through SSH, CIS
  5.1 is covered as well. Now: 143 covered, 9 partial, 0 not covered, 12 out of scope.
- Every requirement and standard also has its texts in German (`title_de`, `scope_de`, `limits_de`, `operator_share_de`,
  `applies_de`); the German Markdown file uses them. New column "operator share" in both Markdown files; in the OSCAL file it
  is a property of each requirement.
- The build refuses: partial without a technical limit, covered with an operator duty in `limits`, an operator share on out of
  scope, owner operator and covered without an operator share, and a missing German text.
- docs/compliance/EU.md uses the status words of the compliance file (covered, partial, not covered) instead of met and
  partly, and points to DISCLAIMER.md: no legally binding statement.

### Compliance file: changes against 6.0.0.7
- Model change: the status rates only what eFa-next does technically; the share of the operator is in the new field
  `operator_share` (56 controls). 24 statuses changed, all partial -> covered: 23 by the model change alone, without a change in
  function (GDPR Art. 28, 33-34, 35; NIS2 Art. 21(2)(b), (c); DORA Art. 12, 17-19; PCI DSS 4.2.1; HIPAA 164.312(e)(1), 164.314;
  NIST SP 800-53 CP-9, IR-4, RA-5, SC-8; NIST CSF RS.MA, RC.RP; SOC 2 CC6.7, A1.2; ISO/IEC 27001 A.8.13, A.8.24; BSI TR-02102-4,
  TR-03108; RFC 9325 3.9), and CIS 5.1 (SSH server configuration) with no root login through SSH (evidence 6 -> 7).
- New evidence: CRA Annex I 2(1) SBOM (2 -> 3, the FastText model), CRA Annex I 2(2) (4 -> 6, the pre-patch mitigations),
  NIST SP 800-53 AC-17 (3 -> 4, the hardening check "Root cannot log in through SSH"); NIST SP 800-53 SI-8 scope reworded.
- Now 143 covered, 9 partial, 0 not covered, 12 out of scope. No control added or removed. Made with
  `scripts/compliance_diff.py` against `compliance/eFa-next-6.0.0.7.compliance.json`. No legally binding statement; see
  DISCLAIMER.md.

## 6.0.0.7 (2026-11-26)

### Upgrade notes
- DKIM keys in a hardware module (F2): the PIN is now kept in a file of its own, never in the address of the key. A key set up
  with a test build of 6.0.0.7 (PIN in the address) has to be set up again with `efactl dkim-hsm-set`; until then its domain is
  signed by the software key. Hosts without a key in a module are not affected.
- Cluster quarantine (F4): a user who logs in to the portal of a node with a password sees the held mail of all nodes (the
  master checks the password and the 2FA code itself). A login with a passkey or single sign-on sees only the mail of its own
  node; the other nodes follow in a later version. A digest link works as before.
- Emergency access (F11): the subject of an emergency copy is now sealed like the mail. The update blanks the subjects of
  copies made before; the copies themselves, sender, recipient, size and time stay.

### One quarantine for the users of a cluster
- Portal and web interface list the held mail of all nodes of a cluster, on whichever node they run, and release, ask, delete,
  allow or block on the node that holds the mail. The IDs carry the name of the node (`mx-02:17`).
- The node that holds a mail checks the rights of the login itself; it gets only the login name, never a filter.
- Links in a digest carry the name of the node that made them and work on every node.
- One digest per user: only the master sends, with the held mail of all nodes; each node marks its lines as sent when it hands
  them over, so no mail is in two digests. While the master is away, the digests wait.
- A node that does not answer within a few seconds is named above the list; the rest is shown. New cluster request `/v1/uq`
  (mutual TLS, only commands of the users' quarantine), new internal command `uq-digest-claim` (only for the master).
  See docs/cluster.md.
- R7-2: another node only names a login, it is trusted no further: never a request without a login (only digest links carry
  their token), never a super admin, never the release of a virus. The audit names the asking node and the login.
- R7-3: the held mail list of a login is kept 30 seconds in the web interface and the portal (a form clears it), so not every
  view asks all nodes.
- Security review 2026-11-24 (F4): the master no longer takes the login a node names on its word. At a password login on a node
  the master checks the same password and 2FA code itself (`/v1/uq-ticket`) and signs a ticket for that login and node (HMAC
  with a key only the master holds, one hour); `/v1/uq` from a node needs it for every login. Without a ticket only a digest
  link works (by its token). A login is never made because another node names it (the old fallback of the digest link is gone).
### Cluster: a waiting node may only look, take part or leave
- Security review 2026-11-24 (F5): one check at the top of every request of efa-cluster: a node that joined and waits for its
  admin (pending) gets 403 on everything except the preview, the comparison of its hashes, activate and leave. Routes added
  later (the shared store `/v1/shared`, held mail `/v1/uq`) are covered by the same check.
### Cluster: one fuzzy store for all nodes (G7-14)
- `efactl fuzzy-set --mode on --shared on`: the master keeps a fuzzy store for every node of the cluster. Its fuzzy worker also
  listens on port 11336, opened only for the nodes (one firewall rule each); the nodes ask it encrypted with the key pair of
  the master (the private key never leaves it) and count a hit as `EFA_FUZZY_CLUSTER`. Only a super admin's approval and the
  spam traps teach it; what a tenant admin approves stays in the own store of the node. `fuzzy-shared-purge` deletes its
  hashes, in the audit log. Off by default.
- Security review 2026-11-24 (F1): the shared store no longer takes writes by the source address of a node (UDP can be
  forged). Only the master itself writes (loopback, `encrypted_only = true`, its own rules encrypted too); the nodes read only
  (`read_only = true`). What a node teaches is queued (Redis `efa:share:fuzzy`, at most 1 MB per mail) and efa-cluster hands it
  to the master over mutual TLS (`/v1/fuzzy`, nodes of that master only), where it is added.
### Cluster: taken-over accounts on every node (G7-15)
- An account efa-outbound holds as taken over (over a send limit, A1) is now held on every node of the cluster: the hold goes
  through the shared store of efa-cluster to the master and the other nodes (within half a minute); a release newer than the
  hold wins everywhere. Before, the account could go on sending through another node.
- While the master is away, each node holds the send limits at 1/N of the setting (N the nodes of the cluster), as it no
  longer sees the counts of the others (P7-8); the dashboard says so next to the notice of the missing master.

### Content rules (G7-10 to G7-13)
- One card *Content rules* under Protection › Spam filter, four rules, each off by default (also after an update) and with a
  score of 0 until set (the thread bonus -2): replies to own mail (`EFA_REPLY_KNOWN`, `EFA_REPLY_UNKNOWN`), marketing mail
  (`EFA_MARKETING`, header `X-eFa-Marketing`), the language as rspamd finds it (`X-eFa-Language`, `EFA_LANG_UNWANTED`; a
  FastText model is planned for 6.0.0.8, not part of 6.0.0.7), hidden characters (`EFA_OBFUSC_INVISIBLE`, `EFA_OBFUSC_MIXED`).
  `efactl content-rules-status`, `content-rules-set`; also in settings-export (part `content`).
- While one rule is on, every `X-eFa-*` header of incoming mail is removed before eFa-next writes its own.
- The thread rule keeps only a hash of Message-ID and recipient domain; the bonus needs a reply from one of those domains with
  DMARC pass and never comes with a lookalike or BEC hit. In a cluster the hashes are shared through the master (new shared
  store of efa-cluster, `/v1/shared`); with the master down each node goes on with its own.
- CI: `scripts/content_rules_live.py` (forged headers removed, a recorded thread found, Persian ZWNJ not counted).
- Security review 2026-11-24 (F10): the reply hashes in Redis are salted with a secret of this host
  (`/etc/eFa/content-thread.salt`, made once, 0600); the rspamd settings that carry it are readable by rspamd only. The list
  that hands hashes to the cluster is filled only while the host is in a cluster; each node salts the shared hashes again with
  its own secret.
### BIMI: the certificate of the mark is checked (G7-16)
- With a= in the BIMI record, the VMC or CMC is checked: its chain up to the roots of the mark verifying authorities (DigiCert,
  GlobalSign; own ones in /etc/eFa/bimi-roots.pem), its time, the key use of BIMI, the domain among its names and the logo in it.
  Then the logo of the certificate is the one shown, and Authentication-Results names policy.authority=pass.
- P7-3: every fetch is https only, to public addresses only (checked after DNS; the connection goes to that address), without
  redirects (a 3xx is an error, its Location is never asked; security review F9), at most 64 KB in 2 seconds, in the
  background (a mail never waits; the next mail of the domain gets the answer), kept 24 hours. P7-18: switching it on names
  that the sender's server learns its mail arrived.

### Web interface: the Maintenance & update page stays under 100 ms

The page shows the cards of every command without a page of its own and read 13 values anew on every visit; it took up to
101 ms right after an update. Eight of these reads (automatic updates, environment, checks after updates, HTTP/2, legal texts,
recovery by email, cluster snapshot, outbound hold) are now kept 30 seconds like the other slow reads; every change made in the
web interface empties that cache at once. The update state and its progress are still read on every visit.
### Keys in a hardware module: the PIN never on a command line
- `backup-hsm-set` and `crypto-hsm-set` took the PKCS#11 URI with `pin-value` and handed it to openssl as an argument, where
  every user of the host could read the PIN (process list). The PIN now leaves the URI for a file of its own (0400; the backup
  key `/etc/eFa/backup-hsm.pin`, S/MIME keys `pin-smime-own-<id>` in the credential folder of efa-outbound), and openssl gets
  only `pin-source=file:`. A backup key set up before is moved once; `crypto-remove` also removes a key in a module and its PIN
  file. Same approach as the DKIM keys in a module (security review 2026-11-24, F2).

### DKIM keys in a hardware module (G7-17)
- For eFa-next on own hardware: `dkim-hsm-set` puts the DKIM key of a domain into a PKCS#11 module (the module from a list of
  those found here: OpenSC for Nitrokey HSM and SmartCard-HSM, YubiHSM 2, SoftHSM, p11-kit; or a path of your own), with the
  labels of token and key and the PIN. A test signing (signed in the module, checked with its public key) runs first; then
  rspamd no longer signs that domain and efa-cdr signs its outgoing mail last, through OpenSSL 3 and its pkcs11 provider.
- The module does not answer: the mail waits (451) and never leaves unsigned; the dashboard says so (P7-6). `dkim-hsm-fallback`
  switches to the software key for a while, with password and 2FA code. The PIN stays on the host, never in the cluster journal.
- Tested with SoftHSM only; no real device was tested yet. ARC keys stay software keys. Guide: docs/hsm-bare-metal.md (DE/EN).
- Security review 2026-11-24 (F2): the PIN is never on a command line. It is kept in `/etc/eFa/dkim-hsm-pins/<domain>.pin`
  (0400, root), reaches efa-cdr as a systemd credential, and OpenSSL gets only `pin-source=file:` with its path. A key set up
  with an older test build (PIN in the address) has to be set up again.
- Security review 2026-11-24 (F3): an outgoing mail of a domain signed in the module that is larger than the limit of efa-cdr
  (30 MB) is refused with 552 instead of leaving unsigned; the memory of one mail stays below that limit.

### Content disarm: outgoing mail stays signed (G7-25)
- efa-cdr no longer changes mail of the relay networks either (before: only logins on 587 were left alone). rspamd signs
  that mail with DKIM before efa-cdr runs; a disarm, a link rewrite or a cut virus afterwards broke the signature, and DMARC
  failed at the receiver.
- New `efactl cdr-outbound-set --mode on` (off by default, also after an update): content disarm for outgoing mail too, then
  each DKIM signature of this host is made again over the changed mail (same key, selector and headers; RSA and ED25519). A
  mail whose signature cannot be made again goes on unchanged. The keys reach efa-cdr only while it is on (`/etc/eFa/dkim-sign`).
### Bulk sending: own address, a pace per provider, warm-up, complaints (G7-18)
- `bulk-set --address`: bulk mail leaves from an own address (on this server, PTR pointing back, checked), with its PTR name as
  HELO; an address that is gone makes the mail wait, it never leaves from the main address (P7-10).
- One transport each for Google, Microsoft and Yahoo with its own pace, and one for the rest (the mark `X-eFa-Bulk: yes <provider>`).
- `--warmup on`: 50 recipients a day per provider, doubled each day, no limit from day 15; over the limit a 4xx.
- `--arf <address>`: ARF reports of the providers to an own address are counted (efa-arf, Redis); a recipient who complained
  gets no more bulk mail (hash only). No cloud interface of a provider (P7-10).
- `bulk-stats`: sent, deferred, bounced per provider from the delivery log, and the complaints.
- Security review 2026-11-24 (F7): a complaint counts only when this server's Authentication-Results show DKIM or DMARC pass
  for a known feedback loop (Microsoft, Yahoo, AOL, Comcast, Mail.ru, Yandex, Fastmail, GMX/Web.de, Zoho, Rackspace); a report
  that cannot be read is dropped with exit 0 (no backscatter); the sender table of the statistics keeps at most 500 domains.
### Uplinks: failover of outgoing mail (G7-19)
- `efactl uplink-failover-set --mode on --backup <device>`: efa-uplink-watch.timer asks every minute whether the main uplink
  reaches the probe; after three misses outgoing mail leaves over the backup uplink (its own transport bound to its address,
  its routing table), after five good answers again over the main one. Notice by mail and on the dashboard.
- P7-9: it switches only when the backup is fit to send: PTR of its address, the HELO name pointing back to it, and the SPF
  record of each own domain (ip4/ip6, a, mx, include, redirect) letting it send; else nothing switches and the dashboard says
  what is missing. No firewall change, never a reload. Off by default.
- Security review 2026-11-24 (F8): no third party is asked by default. The watch pings the gateway of the main uplink, or
  connects to three host:port probes the admin chose, of which two must answer (`--probe a:443,b:443,c:25`; `-` for the
  gateway). The default probe 1.1.1.1:443 is gone.
### Emergency access: a whole mailbox as ZIP or mbox (G7-20)
- `efactl emergency-export --address --format zip|mbox` asks for an export of one mailbox (an admin with the right and a reason,
  a user only the own address; four eyes for admins while they are on); `emergency-export-fetch --export <number>` downloads it
  once, within 15 minutes, by the same login. Made in memory when fetched, never on disk; the name from date and number, the
  mails as 0001.eml ... or mboxrd. At most 2000 mails and 200 MB. Optional short note to an address such as the data
  protection contact. Audited.
- Security review 2026-11-24 (F11): the subject of an emergency copy is sealed with the key of the tenant like the mail
  (column `subject_sealed`); subjects of older copies are blanked at the update. Sender, recipient, size and time stay in
  clear text (documented): the list and the rights of the readers need them.

### Dashboard: the mail flow picture (G7-21)
- The dashboard shows the way of a mail as the code takes it, compact (two lanes): incoming on port 25 through postscreen, the
  SMTP rules, spam and virus checks, content disarm and delivery, with the branches rejected, user quarantine and admin hold;
  outgoing from logins and relay networks through the outbound checks and rspamd with the DKIM signature. Optional stages that
  are off have a dashed outline; numbers only from today's mail log and the queues; a click opens the mail log with the filter
  (the admin hold: the queue). Upright on a phone. The picture of 6.0.0.5 (nodes and moving letters) is gone.
- Stages and branches are data (`efa_flow.py`), the layout is computed from them; the icons come from a theme folder
  (`/usr/share/eFa/flow/<theme>`, shown as images under a policy without script). `efactl flow-set --theme`; a new theme is a
  new folder, see [docs/flow-themes.md](docs/flow-themes.md).
### Console: mail search in efa-tui (G7-22)
- *Views › Mail search* in efa-tui: the filters of the message search, the mails found as a list, a mail with its details
  (`mail-show`, with a reason where one is asked). Through efactl with the rights of the login; efa-tui logs nothing of it.
- efa-tui asks for the password and 2FA code again before a change the web interface confirms that way (every 5 minutes, not
  for root). The list of these changes now lives in `efa_nav.REAUTH_COMMANDS`, one list for both (P7-14).
### YARA rules of the community through the updater (G7-23)
- `efactl yara-community-set --mode on --accept yes`: once a day the bundle of YARA rules of the community comes from
  repo.efa-next.eu/yara, signed with the eFa-next key (checked with the pinned key, as the advisories). Each bundle is loaded in a
  test with clamscan and measured; rules ClamAV does not take are left out, a bundle that loads too slowly or not at all, or
  whose signature does not fit, keeps the rules of before (P7-11). A hit counts as a virus (quarantine where it is on).
- `scripts/yara_bundle.py` makes the bundle for the project (rules named efc_..., tested), the owner signs and uploads it.
- Security review 2026-11-24 (F6): before the swap the final set must find nothing in a built-in set of clean mails, and its
  real load time is measured (one timed load of that set); the search for refused rules stops after 48 test loads. A bundle
  must carry `// expires <date>` in its signed head, be newer than the one in use and not expired (no replay of an old signed
  bundle); `yara_bundle.py` writes the expiry 45 days ahead.
- In settings-export as the part `yara` (P7-20). Off by default.
### PDF: every script (G7-24)
- PDF reports show Chinese, Japanese and Korean (Droid Sans Fallback, package google-droid-sans-fonts, now recommended) and
  Arabic and Hebrew right to left, Arabic letters in their joined forms. Only the glyphs a PDF uses are embedded (own TrueType
  subsetting, standard library): a report with a few Polish letters is now about 50 KB instead of about 700 KB.
- Limits: a short form of the bidirectional algorithm and the presentation forms of Unicode; see Known limits in FEATURES.md.
- The licence check (L12) counts recommended packages too.

### Virus scan: a reply without a verdict defers the mail on every host
- A reply of clamd without a verdict (rspamd 4.3.1 marks it as a failure, `CLAM_VIRUS_FAIL` with "unhandled response", for
  example while clamd reloads its database) now defers the mail with `451` (`EFA_SCAN_NO_VERDICT`) on every host: also where
  the scan limits fail open and where they were never switched on (an upgrade from before C7). clamd not running or too slow
  still follow the scan limits: closed defers, open lets the mail pass marked `EFA_SCAN_FAIL`, without the limits it passes
  marked `CLAM_VIRUS_FAIL` as before. The update brings the rule to hosts without the limits (`efactl av-apply`).
- The CI checks every case against a made-up clamd (no verdict, clamd down, too slow, a virus) for closed, open and no limits.

### Cluster: the cluster port only for the partner
- `cluster-init --node <address>` and `cluster-token --node <address>` open port 8460 of the master for that node only;
  `cluster-join` opens the port of the node for its master only. One firewalld rich rule per address (a host name: each of
  its addresses), at runtime and permanent, never a reload. `cluster-node-remove` and `cluster-leave` close what was opened.
  Without `--node` nothing opens, as before.
- `cluster-promote` stopped at once ("Type yes ...": it called cluster-init without the confirmation it had); it makes the new master again.
### Single sign-on: critical changes confirmed at the provider
- An admin who logged in with OIDC confirms a critical change (the list that asks other admins for password and 2FA code)
  with a new login at its provider: the button *Confirm at the provider* sends it there with `prompt=login` and `max_age=0`.
  The answer counts only with a new `auth_time` (not before the button) and the same account (issuer and subject); then the
  same five minutes as a password confirmation hold, for this session only. Before, such an admin could not make these
  changes in the dashboard at all. The user portal is unchanged.

### Compliance file: changes against 6.0.0.6.8
- One status changed: NIST SP 800-53 IA-7 (cryptographic module authentication) not covered -> partial: DKIM keys of a domain
  can stay in a PKCS#11 module, the PIN in a file of its own (4 pieces of evidence; tested with SoftHSM only).
- Scope reworded with new evidence: GDPR Art. 15 (3 -> 4), CRA Annex I 1(2)(j) (5 -> 6), NIST SP 800-53 AC-2 (6 -> 7), AC-3
  (5 -> 7), SC-28 (4 -> 5, limits reworded), SI-3 (5 -> 6), SI-4 (3 -> 4), SI-8 (3 -> 4), SOC 2 CC6.1 (6 -> 7), CC6.6 (5 -> 7),
  CC7.2 (2 -> 4), ISO/IEC 27001 A.8.5 (10 -> 11), A.8.24 (7 -> 9), EU sovereignty SOV-2 (1 -> 2); SOC 2 CC6.8 scope reworded.
- No control added or removed. Made with `scripts/compliance_diff.py` against `compliance/eFa-next-6.0.0.6.8.compliance.json`.

## 6.0.0.6.8 (2026-11-23)

### rspamd 4.3.1 is the minimum (EFA-2026-009)
- rspamd before 4.3.1 let a spoofed mail past a DMARC reject policy: a malformed SPF domain chosen by the sender gave
  `DMARC_DNSFAIL` instead of the reject. One DKIM signature with an unresolvable or overlong `d=` or `s=` label hid every DKIM
  result of the mail. A reply of clamd without a verdict (for example during a reload of its database) counted as a clean
  scan. Crafted mail could crash a worker (use-after-free in lua_tcp, timers, html and mime) and slow it down (URL hashes).
- eFa-next-base requires rspamd 4.3.1 by its arch-bound name, so dnf takes it along with this update; the lock to the major
  version 4 stays in rspamd.repo.
- A virus scan without a verdict now sets `CLAM_VIRUS_FAIL`, which the scan limits (C7) handle like any scan failure: a domain
  that fails closed defers the mail with `451`, one that fails open lets it pass unscanned, marked `EFA_SCAN_FAIL`. The CI
  checks it against a made-up clamd (`scripts/scan_fail_live.py`): with rspamd 4.3.0 the same mail passed as scanned.
- Checked against the changes of rspamd 4.3.1 that are not compatible: the time values of eFa-next in the rspamd settings are
  read by UCL, not by the stricter `lua_util.parse_time_interval` (greylisting, fuzzy storage and task timeout unchanged on
  4.3.1); eFa-next writes scores and actions to `local.d` and none through the dynamic configuration; it does not switch
  symbols at run time; `max_dns_requests` of the RBL module and `check_balance` of the Bayes autolearn stay unset.

## 6.0.0.6.7 (2026-11-22)

**Breaking for API clients:** `passkey-reset`, `tls-profile-set`, `tls-min-set`, `backup-target-set`, `gdpr-delete` and
`update-rollback` are no longer done with an API token alone: like the other critical changes they ask for the password and
the 2FA code of an admin again. After the update every admin sets up 2FA at the next login; see the 2FA section below.

### GDPR erasure in full
- `gdpr-delete --accounts yes --lists yes`: also the logins of the address (user name or mail address) with their 2FA,
  passkeys, tokens and sessions, through the checks of a removal, and its entries of the allow and block lists and rules.
- Every erasure goes, as the pseudonym of the address only, into an erasure list outside the backups; a restore of an older
  backup erases those addresses again (also `efactl gdpr-reapply`). The backups stay as they are (signed).

### File check without Wazuh
- `efactl fim-set --mode on` (Privacy & Compliance, File check; off by default): a baseline of /etc/eFa, /etc/postfix,
  /etc/rspamd/local.d and /etc/nginx (SHA-256, size and time of each file), signed with the backup key of this host. Before
  every change through efactl the files are compared with it and after the change it is renewed, so only changes outside
  efactl count; once a day every file is hashed again. A change outside efactl raises `config_file_changed` (Wazuh rule
  108200, the first of the new range 108200-108299) and stays in `fim-status` until `fim-accept`.
- Hardening report: "No configuration file changed outside efactl".

### Restore test
- `efactl backup-restore-test [--name <backup>]` (Backup & restore, Restore test): checks a backup as a restore would, without
  changing this host: signature and manifest, then the database into a throwaway MariaDB (own data folder and socket, no
  network, no events). Every table of the dump must be there. In the background at the lowest CPU and disk priority, after a
  check of load and disk space; encrypted backups with the stored backup password.
- `backup-restore-test-set --monthly on`: once a month (off by default). Result in `backup-restore-test-status`, the events
  `restore_test_ok` and `restore_test_failed` (Wazuh rule 108094), and the hardening check "A restore test of a backup passed in
  the last 35 days".

### TLS with partners: suggestions
- `efactl tls-partner-suggest [--days 7]` (Mail routing, TLS with partners): the most frequent recipient domains of the mail log
  that publish DANE or MTA-STS and have no rule yet, with the level to require (dane-only with DANE here, else verify) and the
  command to add each. Port 25 stays opportunistic for every other domain.
- Hardening report: "Incoming mail on port 25 without TLS: under 5 % (7 days)", for information, from the counts of port 25.

### Incident reports: GDPR and DORA
- `efactl incident-report --stage gdpr` (personal data breach, GDPR Art. 33, 72 hours) and `--stage dora-initial |
  dora-intermediate | dora-final` (major ICT incident, DORA Art. 19, with the classification criteria of Art. 18), from the
  same record as NIS2; `incident-open --personal_data --subjects`. eFa-next never sends a report to an authority itself.
- docs/compliance/incident-response.md: a template of the process around it.

### Compliance: templates and hints
- Templates, not checked by a lawyer: docs/datenschutz/DSFA.md (impact assessment of the mail filtering, Art. 35 GDPR) and
  BAA.md (HIPAA Business Associate Agreement); privacy-evidence and compliance-verify give their technical annex.
- Disk encryption: TOM and the install guide say it is the operator's (LUKS or the virtualisation); the hardening report shows
  "The file systems of the mail data are encrypted (LUKS)" for information.
- After the setup the dashboard leads to the hardening wizard for the SSH profile of BSI TR-02102-4 / CIS until it is set (the
  notice can be hidden); root login off stays a choice of its own.

### Compliance: small packages
- New installs end admin sessions after 15 idle minutes (an upgraded host keeps its value).
- The PCI DSS and HIPAA frameworks also keep the mail log at least 365 days (raise only, only when chosen; it holds personal
  data longer, the setup says so).
- Hardening report, CIS 1.9: the update policy of eFa-next with the operating system (security or all) counts like
  dnf-automatic.
- BSI TR-03116-4 (Stand 2025) complete in the security standards: TLS 1.3 recommended, TLS sessions at most 48 hours, no 0-RTT,
  certificate keys after TR-02102.
- Login banner (NIST SP 800-53 AC-8): `efactl login-banner-set`, text before the admin login and optionally before SSH
  (/etc/issue.net, sshd drop-in); off by default; check in the hardening report.

### Fresh install on EL9: the socket folder of clamd
- A new install on a fresh EL9 stopped at `scan-limits-set`: clamd could not make `/run/clamd.scan` (its tmpfiles.d entry is
  applied only at the end of the rpm transaction, after the setup). The base setup makes it first, as it does the spool of
  Postfix on EL10.

### 2FA required for every admin (behaviour change on upgrade)
- Every admin login (super, tenant, domain, manager, helpdesk, read-only, auditor, the main admin, LDAP logins) needs a second
  factor, TOTP or a passkey. An admin without one sets it up right after the password at the next login and reaches nothing
  else before; nobody is locked out. The console admin sets up its own at its first SSH login (the login shell shows the app
  entry and asks for the first code); the local console asks for nothing, as before.
- **Upgrade:** after the update every admin sets up 2FA at the next login (password, then straight into the setup, which works
  with the password: nobody is locked out). New installs: from the first login. OIDC logins keep the factor of their provider, the user portal and the break-glass admin are unchanged. A 2FA of an
  admin can no longer be switched off; only a development host (dev flag of efa-init) has no such rule.
- In a cluster in master/client mode the web 2FA is set up on the master (the node names it) and reaches every node; the
  console admin of each host sets up its own there.
- **Every confirmation of an admin asks for the code of its 2FA app** (Hans 2026-11-22): the password again of a critical
  change, of a wizard and of My account takes the code always, checked by efactl (`user-verify --strict yes`,
  `admin-2fa-verify --strict yes`), never "if set up". An admin without a 2FA app (also one with a passkey only) is told to set
  one up first; the first app itself is set up with the password. The user portal and OIDC logins are unchanged.
- Password and 2FA code are asked again also for `passkey-reset`, `tls-profile-set`, `tls-min-set`, `backup-target-set`,
  `gdpr-delete` and `update-rollback`; like the other changes of this list they are no longer done with an API token alone.
- Hardening report: "2FA required for every admin role" (PCI DSS 8.4, NIST SP 800-53 IA-2). Compliance file: PCI DSS 8.4,
  NIS2 21(2)(j), NIST IA-2, HIPAA 164.312(d), DORA 9(4)(c), ISO A.8.5 covered; PCI DSS 8.3.4 and NIST AC-7 with the
  compensating control documented in docs/compliance/compensating-controls.md (no lockout per account, on purpose).

### The base system updates with dnf
- Minor and patch updates of the base system (ClamAV, Redis/Valkey, nginx, rspamd, Python and its modules, Fail2Ban, MariaDB,
  Postfix) come with a plain `dnf upgrade` and need no eFa-next release; a new major version still waits for a tested release
  (the exclude lines of the setup stay). The packages of eFa-next require them only with a minimum version.
- After every package change the services of eFa-next that still run a replaced file restart before the check after package
  updates, the base first: libraries by `needs-restarting -s`, Python modules by the install time of the package against the
  start of the service (efa-web and the milters ran old Python code until a reboot). Never firewalld or nginx (after `nginx -t`).
  *Update system* does the same before its health check. Audit log and result of the check name them.
- New CI step `third-party-update`: dnf could take every update of the third-party packages, and with the base packages
  replaced in place the check restarts what ran them and eFa-next stays green.

### DNS for other networks per node
- In a cluster each entry of *DNS resolver for other networks* is for all nodes (the default; entries of before too) or
  for the nodes ticked, and `efactl dns-share-edit` (and its form) changes that later. The list goes to every node through
  the journal of the master; each node answers only the nets of its own entries (unbound and port 53 in the firewall). The
  list shows the nodes of each entry (a node no longer in the cluster as unknown) and the address each node answers on.
  The second resolver of a host stays per host. Outside a cluster nothing changes.
- The (i) help of a tick box no longer asks to type yes (dns-share-add, backup-target-set, restore, cluster-harden,
  pyzor-set); a test keeps it so.
- The tick box *I accept the transfer outside the EU* (Pyzor, SIEM and the other services outside the own networks) sent
  `yes`, which efactl never took as the confirmation: the web form now sends the sentence efactl checks.

### Migration from eFa 5: Let's Encrypt and cron leftovers
- `certbot renew` failed on migrated hosts ("Could not select or initialize the requested installer apache"): the migration
  took over one Let's Encrypt lineage, and any other lineage of eFa 5 still named the apache plugin that went with eFa 5.
  New `efactl letsencrypt-heal` gives every such lineage the renewal settings of the takeover (webroot of nginx, key kept,
  a copy as `.efa-heal.bak`, audit log); efa-migrate runs it after the takeover.
- The check after package updates also names renewal settings of eFa 5 and cron lines that cannot run as meant: a line
  ending in a backslash (cron has no continuation lines), a program that is not there, or software of eFa 5 that is gone.
- efa-migrate lists at its end the cron jobs eFa-next did not bring (root's crontab, files of /etc/cron.d no package
  owns) instead of leaving them silently.

### Compliance file of the release
- First release with a compliance file: `eFa-next-<version>.compliance.json` with `.compliance.md` and `.compliance.de.md`,
  164 controls in 15 standards (GDPR, CRA, NIS2, DORA, PCI DSS 4.0.1, HIPAA, NIST SP 800-53, NIST CSF 2.0, SOC 2, ISO/IEC 27001
  Annex A, BSI, CIS AlmaLinux parts, GPG13, RFC 9325, EU digital sovereignty), each with status (covered, partial, not covered,
  out of scope), owner, scope, limits and evidence. Not a legally binding statement and no certification (DISCLAIMER.md);
  open to independent checks. docs/compliance/README.md.
- `scripts/compliance_build.py` builds and checks it (evidence beyond documents, every reference resolves, every named test
  passed in the same CI run, JSON schema `compliance/compliance.schema.json`); CI step `compliance`; legal rule L16 for its
  notice; `scripts/compliance_diff.py` for the changes between releases.
- `efactl compliance-verify [--standard ID]` (read only, auditors too) checks the claims on an installed host: hardening checks,
  security standards, settings and installed files; *Privacy & Compliance*, *Compliance file*.
- `tests/test_no_telemetry.py`: the code names no analytics or telemetry service.
- OSCAL export `eFa-next-<version>.compliance.oscal.json` (OSCAL 1.1.2 component-definition; official ids for NIST SP 800-53
  Rev. 5, the eFa-next namespace for the others), checked against the pinned official schema in the CI step.
- *Download verification result* (Privacy & Compliance, super admins and auditors of the whole system, audited): the check of
  this host as a zip with `result.json`, an Ed25519 signature with the backup signing key (or the hardware module) and the
  public key; `openssl pkeyutl -verify -rawin` or `efactl compliance-verify-check --file` checks it.

### Compliance: admin idle timeout, NIST SP 800-53, Wazuh compliance groups
- *Security*, *Logins*: admin sessions end after 5, 10, 15, 30 or 60 idle minutes (`efactl admin-idle-set --minutes N`,
  `admin-idle-status`). Default 60, so an upgrade changes nothing. Super admins only; a longer timeout asks the password (and
  2FA) again and, while four eyes is on, waits for a second admin; a shorter one needs nothing more. One value for the whole
  cluster; efa-web reads it again when it changes, also for sessions already open. The user portal stays at 60 minutes.
- Hardening report: *Admin sessions end after at most 15 minutes idle* (PCI DSS 8.2.8, NIST SP 800-53 AC-11), for
  information.
- Setup frameworks: PCI DSS, HIPAA and the new *NIST SP 800-53 (moderate baseline)* suggest an idle timeout of 15 minutes
  (only ever shorter, shown in the Re-Setup preview); NIST SP 800-53 also the daily security self check and the TLS profile
  NIST SP 800-52 Rev. 2. FIPS 140 mode is not supported or tested by eFa-next.
- Wazuh: every eFa-next rule that raises an alert carries the compliance groups of the Wazuh dashboards (PCI DSS, GDPR, HIPAA,
  NIST 800-53, GPG13, TSC), copied from the comparable rules of the Wazuh ruleset; new rules 108060-108099 for events that had
  none (audit anchors and strict audit, four eyes, console 2FA, login lockout, web lockdown, break-glass, CVE alerts, security
  floor, account, credential and policy changes, update and mail-flow problems); the SCA checks of eFa-next name their controls
  (NIST SP 800-53, PCI DSS 4.0, HIPAA, SOC 2, GDPR). Mapping in docs/WAZUH.md.

### Cluster: one update policy, every install staged
- The update settings (eFa-next off/notify/auto, days, time; the operating system off, security only or all) are set on the
  master and handed on to every node, where they are read only; on joining, the master's policy wins (shown in the preview).
- Every install in a cluster, eFa-next and operating system, goes through the staged rollout: one node (with its reboot in the
  same step), its health window from the end of that step, then the next, the master last; dnf-automatic is off on every
  member. With the operating system off only eFa-next releases are installed. A lease (6 h) that expires.
- A node without its master for 48 h plus 6 h per place installs security updates alone, once a day, not while a peer updates,
  with an alarm.
- Update hooks: `/etc/eFa/update-hooks.d/` with `pre.d`, `post.d` and a `wrapper` for the dnf transaction; only run when root
  alone can change them (no symlinks), a pre hook can veto, a refused wrapper refuses the update. Every dnf transaction of
  eFa-next runs inside them (also the automatic install of a release, features, Wazuh, the offline bundle, the tool of the
  release upgrade); only leapp's own transaction after its reboot is not wrapped (its pre hooks run before).
### Own host names (like /etc/hosts)
- New: own host names with up to 4 IPv4/IPv6 addresses each (`efactl hosts-set`, `hosts-list`; card *Own host names* on
  *Network, DNS & certificate*). Written into Unbound, so Postfix and rspamd use them too (A and AAAA only, typetransparent: other
  record types and names below stay as DNS has them; a PTR only for private addresses), and into a block of `/etc/hosts`.
- Names eFa-next needs the real answer for (localhost, `.arpa`, update, certificate and repository servers, blocklist zones),
  the own host name and loopback, link-local, multicast and reserved addresses are refused. A change Unbound refuses leaves
  everything as before; a change in the web interface asks for the password and 2FA again; each change is audited.
- Cluster: `hosts-set` is handed on by the master (journal, and `hosts.json` in the snapshot of a join). `hosts-local-set`
  (`/etc/eFa/local.d/hosts.json`) stays on its node and wins there over the same name of the cluster. The update, a restore and
  a join write Unbound and `/etc/hosts` from the settings (`hosts-apply`).
### Pages by task
- *My account*: the overview and the guided 2FA stay open; name and phone and my settings are folded below their titles like
  the password and the e-mail address (one click opens each).
- *Backup & restore*: the password of the automatic backups is a button in the card *Automatic backup*, the fingerprint of the
  signing key one in the backup list (titles *Automatic backup: password*, *Backup: fingerprint of the signing key*); the
  section *Backups* reads as two cards.
- *Blocklists*: changing one list and your own list are buttons in the table of the blocklists (titles *Blocklists:
  change one*, *Blocklists: your own list*); the page reads as one screen at 1440 px.
- *Tenants*: the limits of a tenant are a button in the card *Tenant usage* (title *Tenant usage: limits*); the section
  *Usage & limits* reads as one card.

### Harden the cluster
- *Cluster & offline*, *Harden the cluster* (master, super admins, with the password and 2FA again): standards, items of the
  operating system, kernel settings, the sandbox, TLS on port 25 and the SSH profile for every host the same way, after a
  preview of each host. The master sends each node a job with these values only (never a command line), from its own
  certificate, with an id and an expiry (15 minutes, no replay); each node checks them against its own lists and applies
  them itself, step by step, never lowering anything; a step that fails stays as it was and the others go on; audited on
  both sides. The firewall stays per host. The SSH profile only on the hosts ticked for it: each waits for its confirmation
  with a new login on that host (or goes back after 10 minutes), and the master shows *waiting for SSH confirmation* until
  the host says confirmed or back. A new node takes the master's choice after its join (not its SSH profile). One run at a
  time, with its progress on the page.

### Break-glass admin
- *Security*, *Break-glass admin*: a local user with a random name (`efa-bg-` and 8 characters) and ten one-time codes of 128
  bits, given once in a PDF ("Notfall - sicher verwahren"); only their scrypt hashes are kept, 0600, under
  `/var/lib/efa-breakglass` (not in backups, exports or the cluster). It has no password, no TOTP and no key. New codes end
  the old ones at once; a lost PDF means new codes.
- SSH takes it only from the admin networks (those of the admin web access) and only with a code (keyboard-interactive);
  from anywhere else it cannot log in at all, and without admin networks not over SSH. Nothing global changes in SSH:
  password and keyboard-interactive stay off for everyone else, the SSH profile still sets the crypto. The local console
  takes a code too, with a faillock counter of its own, so a lock-out over SSH never closes the console. sudo asks a fresh
  code every time (no NOPASSWD). 5 wrong codes in 15 minutes lock it for 15 minutes.
- Every try, right or wrong, and a lock-out raises an alarm: audit, syslog, the event for SIEM, OpenTelemetry and Wazuh, a mail
  to every admin. The code goes to its check on stdin only, never in a command line, a log or the audit.
- The web interface takes the break-glass admin with a code in the password field (no TOTP for this user only), with the rights
  of the main admin; every try raises the alarm, 5 wrong codes in 15 minutes lock it for 15 minutes. After the login a red bar
  says so on every page, with the codes left and *New codes*. The dashboard shows every try of the last day. The security self
  check lists it as the documented exception to MFA (codes left, last use, faillock).
- The web login of the break-glass admin, like SSH, only from the admin networks; without admin networks it is off (the local
  console stays the way in). A try from elsewhere is refused before anything is counted, so nobody outside can lock the
  account; its alarm comes at most once per source in 10 minutes, every try is counted. A wrong code, a try from outside
  and an unknown user get the same answer, in the same time (every failed login takes at least a second).
- In a cluster every host keeps its own break-glass admin: `cluster-init` and confirming a join need it first (the PDF), a join
  never replaces it (the preview says so), and the alarm of a node goes to its master too (a job with id and expiry over the
  channel of the cluster), for the dashboard there.
- An existing cluster (6.0.0.6.6 and older) is never held up by a missing break-glass admin: sync, journal, resync, rolling
  updates and the mode go on. Each host without one shows the red notice *Break-glass admin missing* with the way to make it;
  the master's Cluster page names the nodes without one, and the Cluster card of its dashboard marks each such node in red
  (*Break-glass admin missing*) with the button to the Cluster page. Only a new cluster and a new node (a rejoin too: it goes
  through join and confirmation again) need it first.
- OS packages stay updatable: the lines of the break-glass admin stand only in the files of sshd, sudo and login (never in the
  files of authselect); the self check warns when an update of openssh, sudo, util-linux or authselect changed them or left a
  .rpmnew, and `efactl breakglass-heal` (after every package change and every update of eFa-next) puts them back; a second run
  changes nothing. `scripts/breakglass_check.sh` checks it on a disposable host, before and after reinstalling those packages.

### Cluster wizard
- *Cluster & offline* has a card *Set up a cluster*: on the master *This server becomes the master* and *Token for a node*
  (shown once, valid 30 minutes instead of an hour, with the fingerprint of the master); on the node *Checks before the join*
  with the address of the master and the token: port 8460 to the master, the token, the same eFa-next version and platform
  (a cluster of EL9 and EL10 nodes is refused for now), the time, maintenance mode and a release upgrade. The fingerprint is
  shown to compare; joining needs it. The master answers this check only to a valid token, does not use the token up and
  says only version, platform and time; it limits the checks per address and in total and writes every refusal with its
  source into the audit log.
- A node that joined waits (pending): no traffic from the master, not in the view over all nodes, no rollout, the scrub of the
  journal does not wait for it. *Show what changes* lists the mail settings, files and services the settings of the master
  replace; *Back up and take the settings of the master* makes a backup first (none: nothing taken), lets the master reach
  the node on its port, then takes the settings, in the background with its progress, one run at a time. *Stop and leave*
  removes the waiting node on the master too. `cluster-join`, `cluster-join-check`, `cluster-join-preview`,
  `cluster-activate` and `cluster-join-status` are for super admins only; every step asks for the password and 2FA code.
- The first master is chosen on purpose on its host (there is no default); a box on the master step and in the preview says
  that the master sets the admin logins, users, passwords and 2FA for all nodes and that the node's are replaced, with the
  way back in (root on the console, `efactl admin-password`). The preview lists the logins of the node that go (name and
  role only) and whether the admin who joins exists on the master (asked at the master for that one login, with the token,
  under the limits of the check); confirming needs the box *I understand that logins are taken over from the master*,
  checked by efactl.
- A waiting node gets only a manifest of the settings of the master (names, paths, hashes, sizes): no content, no key, no
  password, no value; the full settings only after its confirmation. Confirming and leaving carry an id, a time and an
  expiry (15 minutes); the master refuses a replay, an old or a future one, counted, limited and in the audit log. The
  progress of the confirmation moves on the page while it runs.

## 6.0.0.6.6.2 (2026-11-19)

### Cluster: a node never stops following its master without a word
- A Fail2Ban that did not answer within 30 seconds ended the loop with which a node follows the journal of its master. The
  service kept running, the node took no change of the master any more (settings, bans, users and their second factors)
  and nothing said so; only a restart helped. Now a fault of one round is logged and the next round runs, and an entry
  whose apply fails is noted and skipped like a failed command instead of holding up every later one.
- The master raises an alarm (event, mail to the admin, audit log, red on its Cluster card) when a node is behind its
  journal for more than 5 minutes or its follow loop has finished no round for more than 2 minutes; it ends by itself
  when the node is in step again.
- In HA mode the answer of a change handed on to the master says that this node takes it over within a minute, and the
  audit log of the master names the node and its login.
- Update every node of a cluster; a node behind its master catches up after the update by itself.

## 6.0.0.6.6.1 (2026-11-18)

### Web interface: HTTP/2 off by default
- Web interface: HTTP/2 is off by default as a precaution against the nginx flaws CVE-2026-123007 (HTTP/2),
  CVE-2026-123633 (HTTP/2 to a backend), CVE-2026-121810 (HTTP/3) and CVE-2026-113425 (mail proxy), CVSS 8.1 (v3.1) / 9.2
  (v4.0), see https://www.cert.at/de/warnungen/2026/11/kritische-sicherheitslucken-in-nginx-plus-und-nginx-open-source-updates-verfugbar.
  CERT.at and F5 name no mitigation besides updating: HTTP/2 off is the precaution of eFa-next, the fix is the nginx update of
  the operating system vendor (install it as soon as it is there; eFa-next takes it with its system updates). eFa-next uses
  neither HTTP/3 (QUIC) nor the mail proxy of nginx; CI checks that the nginx settings have neither. Switch with efactl web-http2.
  `efactl web-http2 --mode on|off` switches it (with an audit entry); `efactl web-http2` shows the setting, the installed nginx
  version and whether the nginx settings have HTTP/2. The update switches it off, also on hosts that switched it off by hand.
- Every writer of the nginx settings of eFa-next keeps the setting: the setup, web-harden, the certificates (also
  `web-cert-set mail`, which puts back the settings of before) and a restore of a backup. nginx -t runs before each reload,
  a setting nginx refuses is taken back.

### Cluster: the status of the nodes
- In 6.0.0.6.6 a node answered the status request of its master (`GET /v1/status`) with an error: the cluster service called
  a function its library does not have. The master showed every node as not reachable, the Cluster card was red and staged
  updates never saw a healthy node. Syncing the settings (the journal) was not affected. A node now answers with its state,
  version and platform again.
- New tests: the status answer runs with the real cluster library, without a fake of it, and a check of the sources makes
  sure every name a program of eFa-next takes from one of its libraries exists there.
- Update every node of a cluster (master and clients); the order does not matter, 6.0.0.6.6 and 6.0.0.6.6.1 are one series.

### Cluster: the second factors of the logins on every node
- Joining a cluster and the sync copied the key of the 2FA secrets from the master, but not the 2FA of the logins (TOTP
  and passkeys). On a node a user with 2FA on the master logged in with the password alone, and a 2FA set up on the node
  before the join could no longer be read there. The master now sends the second factors with the join, every resync and
  every 2FA change; the node takes them in one go. The update brings them to nodes that joined before (in either order of
  updating master and nodes). A 2FA a node cannot read refuses the login with an entry in the audit log, never password only.

### Cluster: settings files with the right owner
- A settings file below /etc/eFa that the master sent to a node (join, snapshot or sync) and that was new there came
  root:root. With the web allowlist this locked the admins out of the node: efa-web could not read web-allowlist.json and
  refused every admin address, and with the login lockout on Fail2Ban banned them. Such a file now gets the owner, group and
  mode of the settings table, also when an earlier sync left it root:root; other files keep the owner they have on the node.
  The update repairs nodes that are affected now.

## 6.0.0.6.6 (2026-11-18)

### Web interface: long pages read as a menu
- From four sections on (or three with eight cards and more) a page opens only its first, most important section; every
  closed section lists the cards it holds, so the page is its own menu. A section opens by itself when it carries a warning,
  holds the card just used or a linked card; *Open all* opens every section. *My account* keeps its groups open.
- Small cards stand two side by side on a wide screen; cards with tables, text areas or wide forms take the whole row. A card
  title drops the part its section already names ("Users: lock" under *Users* reads *Lock*).
- A card that only acts on the card before it ("Users: lock" after "Users") is a button inside that card and opens its form
  below; a link to it and the card just used open it by themselves. Same forms, same checks (CSRF, password confirmation,
  confirmations) as before.
- No fixed line of text under each card title any more; the help stays behind the (i) of the card and of each field.
- Backup & restore in sections (backups, restore, external targets, settings to another host; the hardware signature key in the
  expert view). Tenant logo and backup upload as buttons in their card; the backup list, the update status and both uploads
  are translated.
- Mail pages page by page: the queue-ID forms of quarantine, held mail and queue are buttons in their list card; a section
  that only repeats the page title shows no heading; cards that read the same status show it once; the mail log has Live log
  and Advanced search in its search card and *Results* as a choice from 50 to 1000; empty lists say so.
- *Monitoring* by task: Standard shows one card per way to send data, each with its state in the head (SIEM switches there):
  OpenTelemetry (receiver, last sent, dropped data in red), SIEM over syslog (target, protocol), the Wazuh agent (version,
  connection to its manager, or the way to install it), then where metrics and reports are (API tokens for Prometheus, mail
  report, DMARC and TLS reports). The full cards are in Expert.
- *Cluster & offline* by task: the page no longer looks empty in Standard. It shows the state of the cluster (this node,
  master or client, mode, nodes with the ones not reachable in red and the ones behind, the node certificate), the staged
  updates, operation without internet (where updates come from, the trusted key of signed bundles, the age of the virus
  signatures) and, on a master, mail log, quarantine and queue of all nodes. The full cards are in Expert.
- *Domain settings* by task: Standard shows every own domain in one table (the light of its domain check, role addresses,
  job applications) with *Check all now* and buttons to the values of a domain, the role addresses and the job applications;
  then the EU relation and the domain check. The cards per domain are in Expert (13 cards in Standard before).

### Cluster: super admins only
- Making, joining, changing and ending a cluster (`cluster-init`, `cluster-token`, `cluster-join`, `cluster-mode-set`,
  `cluster-leave`, `cluster-promote`, `cluster-node-remove`) is for super admins only, decided by efactl: the permission
  *settings.edit* of another group is no longer enough. The web interface asks for the password and the 2FA code again for each
  of them, joining included. Reading the cluster is unchanged.
### Cluster: which role this host has, on every page
- Every admin page says, in both views, whether this host is the cluster master or a client of which master and in which mode.
  A client adds that shared settings are changed on the master (in HA: that its changes go to the master) and has a button
  that opens the dashboard of the master (only https to a host name or an IP address). The line comes from the local state
  only, no call per page; when the master has not answered for 15 minutes or the state cannot be read, it says so.
- On the master the dashboard has a *Cluster* block (it can be hidden and moved like the others): each node with version and
  platform, last contact, how far it is behind, its sync state, and the result of the MX check, from the poll the cluster
  service makes once a minute; an old poll shows in amber, a problem with a button to the Cluster page. A client shows only
  the line.

### Stored secrets of list rows: stored or not, and Remove
- The secrets of one row of a list show *stored* or *not set*, as the single secret fields do since 6.0.0.6.4: the bind
  password and client secret of the login directory of each tenant, the API key of each STIX/MISP threat feed, the secret
  key of each S3 backup target and the password of the IMAP master login of the pull-back. The value never reaches the
  browser; the read commands give only a yes/no.
- *Remove* next to it while the setting that needs it is off (`efactl secret-remove --target "feed-set api_key NAME"`,
  `"tenant-ldap-set bind_password TENANT-ID"`, `"tenant-oidc-set client_secret TENANT-ID"`, `"retro-imap-set password"`):
  with the rights of the setter and inside the tenant scope, every removal in the audit log. An S3 target needs its key: it
  goes with the target.
- Removing a threat feed now also deletes its API key file.

### Migration: a host name in capitals
- A migrated eFa 5 host whose name is written in capitals no longer fails at the Let's Encrypt takeover ("Invalid domain."):
  DNS names are case-insensitive, so efa-apply sets the host name, `myhostname`, `mydomain` and the certificate in small
  letters, efa-migrate writes them so into eFa-Config, and the Let's Encrypt, TLSA, MTA-STS and passkey checks read the name
  of Postfix in small letters. On a host already migrated: `efactl letsencrypt-takeover` (or with `--domain` in small letters).
- `efactl status` no longer writes a CryptographyDeprecationWarning to stderr: certificate dates are read timezone-aware.
### 2FA: a guided first setup
- Without 2FA, *My account* shows one card: two steps, the password and *Show the QR code*. The page of the QR code asks for
  the first code of the app right there; the recovery codes follow once. No 2FA code field while 2FA is off, no second card
  to switch it on (it is folded into the setup card, for a QR code scanned before).
- The first app now needs the password too (web interface and API; the console unchanged): a taken-over session can no
  longer bind an authenticator of its own and lock the login out. Logins of a login provider have no password here.

### Release upgrade to EL10: leapp vendor maps in the format of the installed leapp
- The current ELevate/leapp (leapp-upgrade-el9toel10 0.25) takes vendor maps only in format 2.0.0 (data stream 5.0, the
  targets per distribution under "default"); eFa-next wrote 1.3.0, so leapp rejected the map of eFa-next, did not take its
  repository and would have removed eFa-next. The preupgrade stopped safely. The maps now follow the format that the
  installed leapp names in its repository map (`/etc/leapp/files/repomap.json`): 1.3.0 for leapp 0.24, 2.0.0 for 0.25. A
  format eFa-next does not know stops the preupgrade with the reason.
- After the preupgrade, a vendor map that leapp rejected (in its log or report) is a stop with the reason, besides the
  checks that eFa-next stays in the upgrade and nothing it needs is removed.
- The signing keys of the eFa-next and rspamd repositories go where leapp 0.25 trusts them before it runs: each only with its
  pinned fingerprint, to `/etc/pki/rpm-gpg`, into the package database and into leapp's trusted folder
  (`/etc/leapp/files/vendors.d/rpm-gpg`); the repositories of the upgrade name the local key files. A host migrated from
  eFa 5 lacked the key of eFa-next and stopped at "Detected unknown GPG keys for target system repositories".
  `efactl repo-keys-heal` (run by every install, update and migration) puts the keys in place; the security check names the
  signing key of eFa 5 when it is still trusted (it is not removed).
- With CRB enabled the upgrade takes `selinux-policy-targeted-extra` along, and always `fail2ban-selinux`, so ClamAV and
  fail2ban keep their SELinux domains on EL10; without CRB the preflight says so.

### Release upgrade to EL10: the checks after the first EL10 boot
- Port 587 comes back exactly as it was before the upgrade: AUTH, the SASL backend and its socket (from master.cf or
  main.cf) and the login services as they were enabled. The finish no longer chooses efa-sasl itself and never turns on AUTH
  that was off; the settings compare looks at what port 587 uses, not at where it is written.
- The other nft tables (the mail block of the blocklists) are compared by their chains, rules and set definitions, not by the
  addresses in their sets, which the feeds change while the upgrade runs; a table not recorded before is a note.
- The guided upgrade card (Maintenance & update): prepare and check, the reasons when it cannot run, the start with the VM
  snapshot and the host name, a progress bar; a second click or tab never queues a step twice, also in efactl.

### Cluster: EL9 and EL10 nodes, one node updated at a time
- A node takes the Postfix values of the master as its own platform takes them: lookup tables as its table type (hash on
  EL9, lmdb on EL10), caches as btree beside hash; a value naming a table type its Postfix lacks is not written, it is named
  in the result and the audit log.
- Nodes of one release series only (6.0.0.6): join, snapshot and journal are refused with the reason for another series;
  a node of 6.0.0.6.5 and one of 6.0.0.6.6 follow each other, so a cluster can be updated one node at a time. A new node
  names its version, platform and host names at the join; the master answers with its mode, which the node keeps at once.
- The parameters of port 587 come from the master only where the node's master.cf uses them (no "unused parameter" any
  more); the MX check also knows a node by its host names behind NAT or split DNS; the security floor check, the CVE watch,
  the hold of outbound mail and the other jobs of each host are never refused on a client, DKIM rotation is the master's.

### Mail log: a mail in a popup
- A mail of the mail log opens over the page. Where a reason is asked for before its content shows, the form is in the
  same popup; the reason is still checked by efactl and kept in the audit log, and the downloads post it along.

### SELinux module 1.4.1: loads where a policy module is missing (AlmaLinux 10.3)
- On a host upgraded to AlmaLinux 10.3 the module of eFa-next did not load ("Failed to resolve typeattributeset
  statement"): the type of ClamAV (`antivirus_t`) is in EL10 in the extra modules of the policy
  (`selinux-policy-targeted-extra`, repository CRB), which the host did not have. Every rule for a type outside the core
  policy (ClamAV, fail2ban, Postfix smtpd, nginx) is now in an optional block: without that type only its rule is left out,
  the rest of the module loads.
- eFa-next-base recommends `selinux-policy-targeted-extra` on EL10 (without it ClamAV runs unconfined); the release upgrade
  to EL10 brings `fail2ban-selinux` along. The CI loads the module into copies of the SELinux store of the EL9 and EL10 hosts,
  also without the ClamAV and fail2ban modules; the live policy is not touched.

## 6.0.0.6.5 (2026-11-18)

### 2FA: a reset means a new 2FA at the next login
- `user-2fa-reset` (web interface, API, console) no longer only deletes the 2FA: the login has to set up a new app at its
  next login and reaches nothing else before; it cannot switch 2FA off instead, and a setup left half way keeps the mark.
- The reset ends all open web sessions of that login and sends a note to its confirmed address; a used recovery code sends
  a note too. Without an address the audit log has it.
- Over the web interface and the API only an admin with an own 2FA (app or passkey) resets, and the 2FA of an admin login
  only a super admin; portal logins by the admins of their scope. The console of root stays as it was. docs/two-factor.md
  describes the ways for a new and for a lost phone.

### Let's Encrypt behind split-horizon DNS
- The name check before a request no longer refuses a public name only because the resolver of the host answers with an
  internal address: the public DNS decides, asked from the root servers down as Let's Encrypt does. A name that is not a
  public DNS name, or one without a public address in the public DNS, is refused as before. When the public DNS cannot be
  asked from the host, the check says so and Let's Encrypt decides (dry run on staging first, a pause after a failure).
  The ignored internal address is named in the result and in the audit log.

### Migration from eFa 5
- A running host name that eFa-next would refuse (localhost, *.localdomain, a single label, an invalid label) no longer
  replaces the names of eFa-Config; a real rename still wins.
- efa-migrate checks all converted settings with the rules of the setup right after reading the old system, also before
  `--resume`, and stops with the value it refuses; nothing is downloaded, backed up or removed then.

## 6.0.0.6.4 (2026-11-17)

### Environment of a host: production, test or development
- *System › Maintenance › Environment* (`efactl environment-set --env prod|test|dev`, super admin, audited, only this host in
  a cluster) marks a host as test (the host name in amber) or development (in red) under the logo of every page, the login
  page too, as other enterprise products do. Production, the default, shows no mark. A host with the dev flag of the setup
  wizard is always development. While that flag counts, the environment cannot be set to test or production (efactl
  refuses with the reason); the dashboard line about the flag is red only when the host is not set to development.
- On a development host the hint "Your login has no 2FA" has a *Confirm* button: per user, only for the own login, audited,
  and void as soon as the host is test or production again. Test and production hosts have no button.

### Development hosts: setup wizard without setup code
- A root-only file `/etc/eFa/dev-no-setup-code` (regular file, `root:root`, not writable for group or others, made by hand)
  lets the setup wizard open without the setup code. Any other file there is ignored with a reason in the journal. While it
  counts, the wizard shows a red note on every page; `efactl status` and `efactl security-check` warn as long as the file
  exists. eFa-next never creates it. For development hosts only (docs/install.md).

### Known issue: VirtualBox and the EL10 kernel 6.12.0-211.74.x
- Under VirtualBox 7.2 the AlmaLinux 10.2 kernel 6.12.0-211.74.x freezes early at boot (`evm: HMAC attrs: 0x1`); 6.12.0-211.7.3
  boots. Not a fault of eFa-next; workaround in the install guide (older kernel in GRUB, `grubby --set-default`).

### Stored secrets: stored or not set, and Remove
- Next to the fields of stored secrets a chip says "stored" or "not set": OpenTelemetry token, single sign-on client secret,
  LDAP service account password, sandbox API token, the Spamhaus DQS key ("not set (free public mirrors)") and the SecuriteInfo
  account ID. The value never goes to the browser, not even a part of it; the read commands give only yes or no.
- *Remove* deletes a stored secret (`efactl secret-remove`), with the rights of its setting and an entry in the audit log; it is
  refused while the feature that needs it is on. Without its DQS key a Spamhaus list asks the free public mirrors again.

### Fixed: system update and domain check
- The system update (Maintenance & update, Update system) no longer stops when one upgrade cannot be installed, for example
  an EPEL package that needs a newer library than the distribution ships ("nothing provides ..."). dnf leaves such upgrades
  out (`best=False`, `--skip-broken`) and installs the rest; it never removes or downgrades a package for it. The held-back
  packages are listed in the progress of the Update card, the update log, the mail to the admin and a dashboard notice; a
  security update among them is named first and marked, and so is one that eFa-next requires. The next update tries again.
- dnf errors are shown with their whole problem lines; the first characters of the message were cut off before.
- Domain check: on a host without an IPv6 route the IPv6 resolvers are left out of the run after one question; before, every
  IPv6 question waited 3 seconds, a domain took over half a minute and "Check now" failed from about four domains on.

### Fixed: new installs
- A new install no longer starts with the notice "Security minimum: settings under the limit were set back": the setup sets
  the Postfix cipher grades to high and the cipher list of the default TLS profile (BSI TR-02102-2) from the start, only while
  unset (an updated host keeps its TLS profile).
- A new install keeps clamd@scan in the systemd sandbox. The setup applied the sandbox before clamd@scan was configured, and
  the check took its failed start for a fault of the sandbox. A unit that is not running gets the sandbox without a start
  (it runs in it from its next start); for a running one, one failed start is tried once more, a unit goes back without the sandbox only when it then runs without it, and
  one that runs neither way keeps the sandbox. The event keeps the last journal lines of the unit.
- The milter health service no longer logs every service DOWN on each boot (it starts before Postfix): within 120 seconds
  of its start no DOWN line; what is still down after that is logged once.
- No attack alert "service down: efa-web (skipped)" at the end of the first boot: the wizard stops and efa-web starts right
  after; the milter health service names a skipped efa-web only when two checks in a row see it.
- The attack alert counts a service as down only when the check a minute before saw it down too: a restart (rspamd right
  after the first boot of a new install) is no alarm any more; a real outage alarms a minute later. A service in a restart
  loop alarms at once, even when it is up at every check: 3 automatic restarts within 10 minutes (systemd NRestarts).
- New installs work again: rspamd 4.3.0 (el9) no longer creates its user `_rspamd`, so the setup stopped at the blocklists
  (every new install since 6.0.0.6.2). eFa-next-base now creates the user itself (`/usr/lib/sysusers.d/efa-rspamd.conf`) and
  gives it the folders of rspamd. Updated hosts already have the user.
- EL10: a new install no longer stops at Postfix ("chdir(/var/spool/postfix): No such file or directory"). On EL10 Postfix makes
  its spool through tmpfiles.d, whose trigger runs only after the setup of eFa-next; the setup now makes it first.
- EL10: eFa-next-base requires postfix-lmdb. It was only a weak dependency of postfix, and without it every Postfix table of
  the setup failed ("unsupported dictionary type: lmdb").
- A new install no longer greets the admin with false alarms: while the setup wizard runs, the check after package updates and
  the attack alert wait (the setup stops and starts services on purpose), so the dashboard showed "After a package update:
  efa-web is not running" and "Problem on this server: ... services down" after a clean setup. The fresh install of the CI
  checks that a new host shows no red banner, no attack alert and no failed check after packages.
- `efactl user-2fa-reset --username @admin` works on the console again (it is the only place for it); it said "Not your own".
- The setup with the standard *Mozilla modern* no longer stops and takes the whole variant step back when Let's Encrypt fails
  (2026-11-16: a name that is not public, no account): the setup never sets the own web certificate, the web interface keeps
  its certificate and the item stays open under Security standards. A security standards run no longer stops at the web
  certificate either; it lists it as not set and keeps the rest. eFa-next never asks Let's Encrypt for a name that is not
  public (`.local`, `.test`, ..., or one without a public address).
- No false alarms after the setup, second part (2026-11-17, found on a real new install): the checks now wait until the
  first boot after the setup is done (efa-init enabled or the first-boot marker, not only efa-init running: the package scripts
  restart it); the first boot drops check results from before; and right after any boot (5 minutes) services that are still
  starting are no "Problem on this server" (efa-web checked before clamd, unbound and nginx were up).
- Content disarm is on after the first boot at any time: qpdf is now a dependency of eFa-next (EL9 and EL10 AppStream) and
  comes with the package. Before, the first boot installed it on its own and only between minute 20 and 50, so a host whose
  first boot fell outside that window kept content disarm off. Updated hosts get qpdf with the next update of eFa-next.
- The red attack banner shows the name of the service list and its button "Dashboard" again: both had white text on their
  white field (since the links became chips on 2026-11-13).
- Dashboard: *Confirm*, *Hide* and *Show again* of a notice keep the page where it is again. They never did: the form has a
  field named "action", which hides form.action, so the background post went to a wrong address and the page was loaded anew
  at the top. Found with a browser test.
- Long forms: the action bar that stays in sight no longer covers the last fields (the sticky footer covered the end of the
  page, so the form could not scroll far enough; since 2026-11-11). Focused fields scroll above bar and footer. *Network*:
  the address and gateway fields for manual show only while IPv4 or IPv6 is set to manual; they keep their values.
- OpenTelemetry export: the fields for the token and the API key header show only for the authentication that needs them;
  the signals are three tick boxes (events, mail log, metrics) instead of free text; the switch "Check the certificate" is
  gone: the certificate of the receiver is always checked (it already was), an own CA goes into *Own CA file*.
- A field that belongs to another choice (OpenTelemetry authentication, the long forms) is really hidden now: the form style
  kept such a row visible, only disabled.
- The dashboard no longer fails (500) when a read answers in another form (an older or half answer): it shows the notices
  and a line that some values could not be read; the reason goes to the log of efa-web.
- The eFa-next logo of the web interface and the portal opens the website https://efa-next.eu/ (new tab, no referrer) instead
  of the repository; the footer pill *Source code* still leads to the repository.
- Setup wizard: the time servers come pre-filled with the NTP pool of the server's country, from its time zone (tzdata,
  offline): Europe/Vienna gives at.pool.ntp.org, Europe/Berlin de.pool.ntp.org. A zone without a country gives the continent
  (europe.pool.ntp.org), then pool.ntp.org. A name of the NTP pool goes to chrony as a pool line (up to four of its servers),
  any other name or address as a server line. Servers an admin set (Re-Setup, migration) stay; the pool of the distribution
  counts as not set.
- Setup wizard, page Security standards: a short line at the standards whose part the setup leaves for later (the SSH
  profile of BSI TR-02102-4 and CIS; the web certificate of Mozilla modern), made from the list of what the setup skips, so
  it stays true. The long text stays on the check page.
  (a name that is not public, no account): the setup never sets the own web certificate as part of the standards. For a
  public name the wizard asks in its own step *Let's Encrypt* for the e-mail and the accepted Subscriber Agreement and checks
  that the name resolves to a public address; then one request at the end of the setup. Without it, for a name that is not
  public, or on a development host with `/etc/eFa/dev-no-setup-code`, the self-signed certificate stays and the check page says so.
- Let's Encrypt is never overdone: each request first runs against the staging server (`--dry-run`), then once for real,
  keeps a certificate that is not due yet, and never retries. After a failure no new request for an hour (dashboard notice),
  unless the admin gives `force=yes`. A security standard run no longer stops at the web certificate; it lists it as not set.
- Setup wizard: *Start over* on every page and on the error page (with a question first) forgets every entry of this run and
  goes back to the start; after a failed setup the next run no longer comes with the choices of the failed one ticked.
  What the setup already set on the system stays, the next run sets it again; the setup code stays valid.
- Setup wizard: *Start over* is a quiet link in the step row, no longer under Back like a second way back.
- The self-test of the setup wizard no longer writes into the state of a wizard that waits on the same host.
- A manual setup after a failed guided one no longer sends the frameworks of the guided run: efa-apply keeps the answers of
  an earlier run and the wizard left empty keys out, so they stayed. The wizard now always sends the frameworks, their note,
  the standards and the typed confirmation, empty too; frameworks and note only with guided.
- *Security* page by task (Hans 2026-11-17): Standard shows four tasks: state of this server (self check, security minimum,
  CVE watch, attack alert), admin access (root login through SSH, web allowlist), logins (lockout) and TLS (the profile in
  effect). Every other switch and tool moved to Expert, grouped. Address harvesting moved to *Spam filter* (Expert); its old
  link still lands there. Every setting on the pages Security, Security standards, Firewall and Privacy keeps the page where
  it is; only the ones whose answer is a page of their own (firewall rules, SSH profile, standards, web lockdown, password
  step-up) load the page.
- Every setting on every page keeps the page where it is (stay.js), not only on the Security pages: the card is swapped in
  place with a short note (the command's own, else "Saved."). Excepted, as before, the ones whose answer is a page of its
  own or that change more than the card: password step-up, firewall rules, SSH profile, standards, web lockdown, language,
  environment, network, interface, host name, uplink route, cluster mode, Let's Encrypt and the web certificate.
- *Maintenance & update* by task (Hans 2026-11-17): Standard shows the Update card (versions, pending updates, automatic updates,
  restart), then maintenance mode (its switch in the card head) and power (reboot, shut down); every other card in Expert.
- *Viruses, attachments & links* by task: Standard shows four cards, each with its state and its switch in the head: Virus
  signatures (Sanesecurity, signature count, last check, the extra sources in use, update now), Attachments (what happens to
  dangerous endings, encrypted archives and Office macros), Link check with the warning banner, Content disarm (originals
  kept, a stopped service shows). Every other card is in Expert. The task cards keep their two-column layout on every page
  (the style was only on the Security page).
- *Spam filter* by task: Standard shows four cards: when mail counts as spam (the three limits and the subject marking),
  greylisting (its switch in the head, the wait and the exceptions), how the filter learns (Bayes, own model, neural
  network) and the extra checks (newsletters, outbreak filter, Pyzor, fuzzy stores), each on or off. Every other card is in
  Expert. The task cards keep their two-column layout on every page (the style was only on the Security page).
- *Network, DNS & certificate* by task: Standard shows four cards: this server (host name, IPv4, gateway, IPv6), DNS (the
  resolver, where names go, with Fix when they go to public resolvers, internal domains), certificate (Let's Encrypt or own)
  and the resolver for other networks. The cards that change the network, which ask first, are in Expert. The task cards keep
  their two-column layout on every page (the style was only on the Security page).
- More forms show only the fields of the chosen method: *Interfaces* (address, gateway and DNS only for static) and *Backup
  targets* (the S3 fields for S3, the SFTP fields for SFTP, the EU confirmation only for an own server).
- A new install keeps Pyzor off: the setup no longer starts its service, which failed without its settings every 5 seconds
  and made the status *down*.

### EL9: support until 2027-05-31
- eFa-next on EL9 (AlmaLinux, Rocky Linux and RHEL 9): support and security updates until 2027-05-31, then no more updates,
  only the migration to eFa-next 6.x on version 10 (release upgrade); SECURITY.md, manual chapter 14. The dashboard of an EL9 host
  warns from 2026-12-01 (yellow, to the release upgrade card; it can be confirmed or hidden) and is red from 2027-06-01 (a
  banner without a button). The notice also names the dates of the OS itself (security updates until 2032-05-31). EL10
  hosts never show it; the dates never lock the release upgrade or a migration.
- README and the feature list say what EL10 takes: fresh installs on AlmaLinux, Rocky Linux and RHEL 10 (G7-4), the release
  upgrade from 9 to 10 on AlmaLinux only.

### Dashboard: confirm or hide a notice
- Each notice under *Needs attention* has *Confirm* and *Hide*. Confirmed: away for 30 days, back earlier when its text changes
  (another domain, another count). Hidden: away until shown again, also when only a number in it changes. *Confirmed or hidden
  notices* below lists them with *Show again*. Per server (`/var/lib/eFa/notice-ack.json`, not in the backup, not sent to
  cluster nodes), for admins with *settings.edit*, each step in the audit log; `efactl notice-ack`. A stopped service, the
  queues and problems of the security check have no buttons: they go only once their cause is fixed.
- The page stays where it is: the buttons post in the background and only the list of notices is drawn anew.

### Blocklists and virus signature sources: the page no longer jumps
- *Confirm the terms*, the on/off switches and the Spamhaus DQS key post in the background; the page keeps its place and the
  row shows the new state with a short confirmation. Without JavaScript the form posts as before.

### Menu by use
- Menu by use: daily work on top, no duplicate categories, *My account* in the user menu at the top right. New pages
  *Viruses, attachments & links* and *Firewall*; old pages and card links lead to the new place (301).

### Mail routing page by task
- Mail routing page: reorganised by task (inbound, outbound, relays, transports), with a short explanation per section.

### Impersonation & BEC page by task
- Impersonation & BEC page: arranged by task, one card per protection, status at a glance; expert options folded away.

### Sender lists: the dialog stays open
- Sender lists: removing, adding or moving entries keeps the dialog open and shows the result in it (before, the page reloaded
  and the dialog closed).

### Hardening wizard: web certificate with several HTTPS blocks
- A host migrated from eFa 5 can have two HTTPS server blocks in `/etc/nginx/conf.d/efa.conf` (the default server and one of the
  certbot installer of eFa 5). The web certificate stopped with "unknown form" after the SSH profile and the kernel settings
  had changed. Now every HTTPS block gets the web certificate; going back puts each block's own certificate back.
- The wizard checks the nginx file before it changes anything, and a stop halfway takes back what that run changed at once
  ("Taken back: ..."), instead of leaving the host half hardened.
- Going back (rollback and the stop) puts the SSH profile and the kernel settings back as they were. A file of an older version
  ("outdated") counted as off, so going back removed the SSH profile file and kept the new kernel settings file.

### 2FA code fields
- The fields for a 2FA code are as wide as a code (login, password confirmation, wizards, Re-Setup); recovery codes still fit.

### Maintenance & update: one Update card with a progress bar
- The page starts with one card *Update*: installed and available version, operating system updates pending, restart
  needed, last check (*Check now*), the mode of the automatic updates, and one button *Update now*.
- While an update runs the card shows a progress bar with the percentage, the step (*Step 4 of 5: Operating system, 27 of 46
  packages*), the time left and the last line of dnf. Only that part renews, every 3 seconds while the page is in view; the
  whole page no longer reloads every 10 seconds. When the web interface restarts during the update the card says so and tries
  again; afterwards it shows the result, its duration and *Back to the version before*.
- The same card shows the install of an eFa-next release alone (*Install now*, or *auto* in the window).
- The other update cards are folded below it; *Check now* and *Install now* as single cards are in the expert view.
- New: `efactl update-progress` (versions, pending, step, percentage, time left; reads only small files).
Nine additions from the comparison with efa-project.org (EFA-NG), chosen on 2026-11-15. Everything new that talks to the
outside is off by default and needs an explicit opt-in.

### Mail log: Any (OR) or All (AND) of the filters, and saved searches (G7-1)
- The advanced search combines its filters with *All* (AND) or *Any* (OR). The scope of the login (the domains of a tenant)
  and the date range always stay AND around the filters, so an OR can never widen what a tenant sees (tested).
- Saved searches per login: name and filters, at most 20, in the database (`efactl search-save`, `search-list`,
  `search-delete`). The filters stay in the POST body, never in the address or the nginx log.

### Greylisting: own exceptions (G7-2)
- Networks (IP/CIDR) and domains of sending servers that never wait (`efactl greylisting-exception-set`, card *Greylisting
  exceptions*). A domain matches the reverse DNS name of the sending server, never the forgeable sender address. In a
  cluster the master hands the maps to every node.

### Dashboard: swap gauge, and an own layout per login (G7-3, G7-7)
- A *Swap* gauge next to CPU, RAM and disk, from `/proc/meminfo`: amber from 50 %, red from 80 %, grey with "no swap". Also in
  `/metrics` and in the resource check.
- *Customize dashboard*: show or hide blocks, change their order and width (half/full), with up/down buttons (keyboard,
  phone) and native drag and drop (HTML5, no library); *Reset* brings the standard layout back. Mandatory cards (attack
  banner, Needs attention) always stay. Kept per login in the database.

### Reports: mail history, calendar and course over 30/90/365 days (G7-8)
- Daily numbers (processed, spam, virus, held, rejected) in the small table `maillog_daily`, filled by the hourly job, not
  counted on each page view, without any address; kept as long as the mail log retention says.
- A month calendar with the numbers per day (a click opens the search for that day) and a course over 30, 90 or 365 days as
  SVG from the server, without a JavaScript library. Tenants see their domains.
- A mail between two own domains of the same tenant or admin counts once in their history, not once per domain (R7-6).
- The history page is in the language of the reader (German and English) and has a link back to the mail report (R7-8).
- The first count of the kept mail log goes 30 days per hourly run, newest first, instead of up to 400 days in one run, so
  the other hourly jobs no longer wait for it (R7-7).

### GeoIP with country and network, only local (G7-6)
- Own reader for the MMDB format (Python standard library). The DB-IP Lite Country and ASN files (CC BY 4.0) are fetched once a
  month when GeoIP is on, checked for size and format and only then swapped in; or imported from a file or the signed offline
  bundle. No address is ever sent anywhere.
- Country (flag, code) and network in the hop table, the mail log and the mail details; report *Countries of the delivering
  servers*. The credit line of DB-IP stands under every table with countries. Off by default; turning it on confirms the terms.

### Take over selected settings from another host (G7-9)
- `efactl settings-export --parts <list>` writes a signed, encrypted file with only the chosen parts (spam values and
  greylisting, attachment rules, sender allow/block lists, disclaimers, reports); `settings-import --preview` shows the
  difference per value, `--confirm yes` takes it over, with a full revert on any failure.
- Never taken over: host name, keys, certificates, database passwords, users and 2FA, cluster role. Domains and tenants live
  in the database and are not part of it. Super admin only, with the second factor again in the web (System › Backup &
  restore); every take-over is in the audit log and the config history (`history-undo`).
- The import reads the file once into a root-only folder (a symbolic link, for example in /tmp, is refused) and checks only
  that copy; a file that unpacks to more than 256 MB is refused (R7-12).

### Rocky Linux 10 and RHEL 10 for fresh installs (G7-4)
- `build.bash` accepts AlmaLinux, Rocky Linux and RHEL 10 (CRB name per distribution, EPEL 10, Valkey); security notices per
  distribution (OVAL). Checked by unit tests only, not yet on a real Rocky 10 or RHEL 10 machine.
- Rocky Linux 10 and RHEL 10 publish no OVAL file (the addresses answered 404): the CVE watch there uses the eFa-next feed and
  EUVD and says on the dashboard that the OVAL source is missing. A failing OVAL feed (HTTP 4xx or a broken file at once, a
  network or server error after a day) is named on the dashboard and in the security check, and no longer stops the job (R7-1).
- The release upgrade 9 → 10 stays AlmaLinux only; on Rocky and RHEL the button says why it is off.

### Pyzor as opt-in (G7-5)
- `efactl pyzor-set` (card *Spam filter › Pyzor*, off by default): only a checksum of each incoming mail goes to the Pyzor
  server (public.pyzor.org or your own), never the mail or its addresses. Turning it on asks for a typed yes per server, with EU
  relation also the typed transfer confirmation; super admin only, second factor again in the web, strict audit log.
- The sandboxed service efa-pyzor runs `pyzor check` (EPEL) as a separate program and keeps answers 10 minutes; a hit gives
  `EFA_PYZOR` with 2.0 points (0 to 20). Off stops the service; the package stays.
- Each mail waits at most 3 seconds for Pyzor (rspamd 3 s, the server 2 s); after 3 failures in a row efa-pyzor pauses for
  5 minutes, and the pause is shown in `pyzor-status` and on the dashboard (R7-5).

## 6.0.0.6.3 (2026-11-15)

### Behaviour change: attachment settings take effect as saved
- Where the attachment checks are on, *Hiding file names* now works as saved; until 6.0.0.6.2 it counted nothing. A host
  migrated from eFa 5 has it on *Reject the mail*: from this update it rejects mail with a file name of over 150 characters,
  with a CLSID `{...}` or with ten or more spaces in a row, also inside archives. The rule of the dangerous endings of the
  setup runs again too and rejects such a file, and a program found by its content, before any score. To mark such mail as
  spam instead: *Protection > Spam & virus > Attachments*, set *Dangerous endings* and *Hiding file names* to *Mark as spam*,
  or `efactl attachment-set --mode on --action mark --names mark`.
- *Dangerous endings* on *Mark as spam* stays a mark: the rule of the setup, which runs again now, then scores the spam mark
  (6) instead of rejecting, counted once with MIME_BAD_EXTENSION. *Reject the mail* rejects before any score. With the
  attachment checks off, the rule of the setup rejects such files as before.

### Attachment checks: two rules with one name
- The check of file names that hide what the file is was named EFA_BAD_FILENAME like the rule of the dangerous endings of the
  setup. With the attachment checks on, rspamd kept only one of the two: the check of the names, with a score of 0, and the
  rule of the endings never ran. The check is now EFA_HIDDEN_FILENAME and counts with the score chosen at *Hiding file names*
  (off: 0). A mail with it, over the limit, is released by a super admin only, as with the other attachment checks. The
  update writes the attachment settings again as saved, only where the attachment checks are on.
- The results of the sender rules (EFA_SENDER_RULE_ALLOW, EFA_SENDER_RULE_BLOCK) belong to their rule; rspamd warned at every
  configtest.

### Mail log: advanced search in its own window, and the page Privacy & Compliance
- Mail log shows *Mail log: search* with *Check a mail* beside it, and below them the button *Advanced search*.
- *Advanced search* opens the message search in a window of its own (without a script, a new tab): every filter, and the
  mails found right below them, with CSV and JSON download. The filters are posted, never part of the address.
- *Live filtering* (a switch) adds new mail that matches the filters at the top, every 5 seconds, only while it is on and the
  window is in view, and only the mail after the newest one shown (`efactl message-search --after_id`). Tenant admins see the
  mail of their domains only, as in every search.
- New page *Mail & quarantine › Privacy & Compliance* with *Data of one person (GDPR)*, *Export headers* and
  *Storage & privacy*, moved there from Mail log and now in the standard view. Bookmarks of the old cards
  (`/p/log#gdpr-export` and the others) lead to the new page.

### Web interface: one language pill, no plain text links
- The login page, the setup wizard and the user menu at the top right share one language switch: a pill with the flag and
  DE / EN, the language in effect in lime. In the user menu it keeps the language in My settings (as the Language field
  there); in the user portal it holds for the session.
- No plain underlined text link is left in the web interface: links are buttons, small pills (footer, terms of use,
  websites of lists, legal texts, search hits) or menu entries. The addresses stay the same. The self-test fails for a page
  with a link that has no class.
- A switch that is on (Live filtering, the sources of ClamAV and others) shows its text at a contrast of at least 4.5:1
  (WCAG AA), in the light and the dark scheme; the text of Live filtering was grey on green.

### Dashboard: what needs a hand first
- "Needs attention" stands right under the title, before the lamps and gauges, with the number of notices. Each notice has a
  button to its card instead of an underlined text link; the title of the button names the page and the card. Without a
  notice and with all services running the dashboard says so in one green line.
- The lamps of the status board are compact pills: two rows instead of three.
- The tiles come right after the status board; the load table is folded under "Load" (it opens by itself when a limit is
  exceeded for longer) with a button to Limits and alerts; the whole card is no longer one link.
- The DKIM rotation check is one tile (last run, next run below it) instead of two.
- The values of the tiles, the queue and mail counts, the legend of the chart and the texts of the load card follow the
  language of the reader (they were English in German too). The tile Today shows the mails as value and the size and shares
  below; the tile Queues shows active and deferred, the held mails below.

### Every page: the footer takes less room
- The footer is one or two small lines (about 40 px at 1440 px width instead of about 95 px), so it covers less of every page;
  the sentence "eFa-next is a private open source project" only from 1800 px. All links and the disclaimer stay. The sticky
  buttons of long forms sit right above it.

## 6.0.0.6.2 (2026-11-15)

### Security: rspamd 4.3.0 is the minimum (CVE-4)
- eFa-next-base requires rspamd 4.3.0 or newer (by its arch-bound name: the rspamd packages also provide a plain "rspamd"
  without a version, which met a plain "rspamd >= 4.3.0" with 4.2.3 too), so the update takes 4.3.0 along; the lock against a
  new major version (rspamd 5) stays. The CVE watch names a host before 6.0.0.6.2-2 (EFA-2026-005). rspamd 4.3.0 fixes:
  a worker abort on an HTTP header without colon and on an empty Deliver-To header; use-after-free and reads out of bounds in
  the milter (CONNECT, MACRO and ESMTP arguments, a second end of body); DKIM keys of another type than k= declares and RSA keys
  under 1024 bits; ARC forwarders trusted only for what they vouched for, ARC sets chosen by their i= tag; sender text in
  Authentication-Results escaped, so it cannot add a result of its own; SPF records evaluated in the order of their terms.
- The link check counts only PHISHING itself as phishing: PHISHING_REWRITE_ALLOWED (an allowed URL wrapper), PHISHING_QUERY
  (score 0) and PHISHED_EXCLUDED no longer block a link. The new URL_DISPLAY_MISMATCH (score 0) has a German text in the
  mail details.
- The live test checks the ARC chain after efa-cdr changed a mail with dkimpy: i=1 by rspamd, i=2 by efa-cdr, the DMARC result
  of rspamd carried into i=2.
- efa-sasl (port 587): a login name or address with a NUL character is logged with a placeholder instead of breaking the
  connection (syslog refuses NUL; found by the fuzz test under Python 3.12 on EL10).

## 6.0.0.6.1 (2026-11-14)

### Security: the 2FA of the main admin (S38)
- The clean-up of left-over rows of removed logins (part of every package update) took the accounts that are no row of the user
  table on purpose for left-overs: the second factor of the main admin (login admin) was deleted, and the login took the
  password alone from then on. Accounts that start with @ (the main admin, the console admins) are never touched now; the
  clean-up first lists the removed logins and names each one in the audit log.
- A missing table of the second factors no longer counts as "no 2FA": the login is refused with a clear error
  (on the console: `sudo efactl maillog-setup`).
- An update and the release upgrade compare the number of second factors switched on before and after; a difference fails the
  update (with its way back) or the check of the release upgrade.
- The dashboard warns in red when the audit log shows that the main admin switched 2FA on and it is gone without being switched
  off or reset. Set it up again under My account.

## 6.0.0.6 (release date: pending)

### Release upgrade: new mail held for every sender
- While the release upgrade holds new mail (421), the maintenance entry stays first in every list of client restrictions, also
  after the heal of the sender allow list ran during a package update: an allowed sender gets the 421 too. On the way back only
  the own entry goes; the list of before, with its order, stays (S36).
### Cluster: shared bans no longer count as repeat offences
- A ban another node of the cluster found is set in its own jail, efa-cluster (every port, as long as the master keeps it), not
  in the jail of the node that found it. recidive does not count these bans, so one event on one node no longer becomes a week
  on every node, and no node reports a shared ban again as its own (CL-RECIDIVE).

### Security standards and the hardening wizard: the strict lists, said plainly
- The SSH profile `bsi` takes the tables of BSI TR-02102-4 from standards.json, the same lists the check uses: ECDH over the
  NIST curves and DH group exchange, AES-GCM and AES-CTR, HMAC-SHA2 with encrypt-then-MAC first, ECDSA host keys only. The
  quantum-safe hybrid mlkem768x25519-sha256 stays in front. Not in it any more: curve25519, sntrup761, ChaCha20-Poly1305,
  Ed25519 and RSA host keys. Every client then sees the ECDSA host key on its next login (the preview says so); without an
  ECDSA host key the profile is refused. PermitRootLogin is never touched.
- The kernel settings add the sysctl values of CIS (rp_filter, log_martians, no source routing, no secure redirects); the
  status counts them as on only while the values are in effect.
- An SSH profile or kernel settings written by an older version show as outdated in the status, the check and the wizard;
  an update never rewrites them, the admin applies them again on purpose.
- A value outside the list of a standard counts as fulfilled only when the table `equivalents` in standards.json names it,
  with its source: the check then says "fulfilled through a stronger or equal standard" (X25519MLKEM768: NIST FIPS 203,
  RFC 10024; X25519: RFC 7748, RFC 8446, NIST SP 800-186; mlkem768x25519-sha256: NIST FIPS 203, RFC 10042; brainpool: RFC 5639,
  7027, 8734, BSI TR-03116-4). `"deliberate": {"on": false}` makes the check and the SSH profile strictly BSI.
- Mail offers brainpoolP256r1 (and brainpoolP256r1tls13 from Postfix 3.6), the web brainpoolP256r1tls13 where OpenSSL has it.
  Mail keeps X25519MLKEM768 out: Postfix 3.5 and 3.8 do not take its name.
- Mozilla modern: `efactl web-cert-set --mode ecdsa` (or the wizard item) gives the web interface its own Let's Encrypt
  certificate with an ECDSA P-384 key; the certificate of mail and its TLSA record stay.
- The preview names each chosen standard that stays not fulfilled, and why (an item not chosen); the dialog after Apply
  lists what stays open. An item that is on already is not named.
- DANE: with TLS required for all outgoing mail (encrypt), the wizard keeps it and explains why instead of stopping: Postfix
  has no "DANE where TLSA records exist, else TLS required". Switching to DANE anyway is a box of dane-set (audited).
- Crypto policy FUTURE: the warning says not on a mail server in production without a test (RSA 2048 partners, DKIM).
- The sandbox of the services: on EL10 the default also takes Valkey and nginx (they ran without a SELinux denial).

### Job applications for all domains
- One rule for all domains (`application-set --domain=*`, super admins only): its addresses are the parts before the @
  (jobs, karriere), each at the domain of the recipient. A domain with its own setting keeps it.

### Mail queue: why a mail is held
- Held mail shows its reason, from the hold line of the mail log (for the quarantine: "eFa quarantine: header X-Spam-Status:
  Yes, score=…"); postqueue gives none.

### Release upgrade to EL10: repository keys, settings files, services
- The finish takes the signing keys of the rspamd and eFa-next repositories only with their fingerprint, keeps them as local
  files and fetches the metadata without a question; a repository that does not answer fails a check (a production host
  stopped rspamd updates with "Signing key not found"). Every address form of the repository files is moved to EL10.
- The check after the upgrade names every service that ran before and not after it, the units of the host too (a warning).

### Settings files no longer readable by everyone
- The files below /etc/eFa are 0640 with the group of the service that reads them (the new group efa-conf for the web
  interface and the portal; efa-mailconf for the mail services, outbound.json and milter-health.json; efa-dkim-api) or root
  only; a stricter 0600 stays. The update heals existing hosts (`conf-modes-heal`). The security self-check no longer suggests
  `chmod o-r` for them (S32).
- The secrets of the web interface (admin password, session key, key of nginx) in /etc/efa-web are readable only for the web
  interface and the first-run wizard (group efa-websecret), no longer for the mail services; the update heals them (S37).

### Updates and pre-releases
- A host with a pre-release (6.0.0.6-alpha2) is offered the release of the same numbers only from an answer that says it is
  no pre-release, never a pre-release of the same numbers again; the display marks a pre-release. The way back of an update
  is the installed version itself, for a pre-release its own packages (testing channel or GitHub), no longer the release.
  The updater of 6.0.0.6-alpha2 itself still builds its way back from the release packages: take a VM snapshot before the
  update from the alpha to the release.

### 2FA and names in the interface
- The banner of the guided setup names which account has no 2FA: the main admin of the web interface (login admin) or the
  console admin over SSH, each with the way to set it up; the dashboard links to My account, 2FA. A code typed in for a login
  without active 2FA is said to be unchecked.
- The update display reads eFa-next installed, latest, update available.

### Fixes
- The dashboard of a domain admin failed when a notice named a domain outside its scope (only the text was filtered away);
  such a notice now goes as a whole.
- `efactl --self-test` refuses on a set-up host; only in CI (EFA_CI=yes) or with `--allow-service-changes`. As root it runs
  in a mount namespace of its own: settings, state, logs and the quarantine are overlays that are thrown away, and the
  commands that change services or the firewall do nothing there. It no longer restarts efa-cdr, switches freshclam or
  writes ARC keys, allow maps or state files on the host (S33).

### A dialog after the steps that change the system
- After Apply of a wizard (the hardening wizard of the security standards among them) and after the long steps (release
  upgrade, update, rollback, OS update, standards, OS hardening, the sandbox of the services, restore) a dialog says what
  happened: per setting before and now, or the names of what changed; when a step stopped, its reason, what it had changed
  already and what it took back, as efactl names them. A native dialog of the browser: the button has the focus, Esc
  closes it, the page behind stays as it was. No library, the script comes from the server itself (content security policy).

### Release upgrade to EL10: start with only a VM snapshot
- The start of the release upgrade may leave out the encrypted external backup (owner, 2026-11-12): only a super admin with
  password and 2FA, besides the snapshot box and the host name, with the sentence `without backup, snapshot only` (or
  `ohne Backup, nur Snapshot`) typed in (`efactl release-upgrade --action=start --snapshot=yes --hostname=... --no_backup=...`).
  The audit log names who started so and on which host, the page warns that the VM snapshot is then the only way back. Each
  start asks again; the default stays the backup, and the check "Backup works" after the first EL10 boot stays.

### Release upgrade and migration: findings of the acceptance
- The check "Settings unchanged" after the upgrade to EL10 took package files whose mode, owner or time differed (a host
  migrated from eFa 5) for changed settings, and the EL10 package's own sample files then failed it (postfix canonical,
  generic, relocated, virtual; unbound example.com.conf, remote-control.conf). Only the content counts now (rpm -V size,
  digest, link); a changed content still fails the check.
- A check that is no condition (leftover packages kept on purpose) is logged as a warning, not as FAILED.
- MIG-587: SMTP AUTH on port 587 of an eFa 5 host (Dovecot) is not taken over when its submission block is replaced; the
  audit log and the dashboard say so, the migration guide tells how to switch it on (submitters with a login, or the system
  accounts). New CI step efa5-587-auth.

### Version file /etc/eFa-next-Version
- The version of eFa-next is now in `/etc/eFa-next-Version`. `/etc/eFa-Version` stays as a symlink to it: the updater and
  the scripts of 6.0.0.5.x and older read that name. Every reader of eFa-next takes the new name first, the old one after.

### Legal texts: checked in CI, one new confirmation
- CI checks the legal texts (`scripts/legal_check.py`, called by `scripts/license_check.py`): DISCLAIMER.md in English
  and German with intended use, warranty and liability and the severability clause, every exclusion qualified by the law,
  LICENSE the unchanged AGPL-3.0, every package the RPMs require in THIRD-PARTY-NOTICES.md, and the references to the
  disclaimer in the setup, the web interface, efa-migrate and the blocklist confirmation.
- The confirmation of a blocklist excludes liability to the maximum extent permitted by law and refers to DISCLAIMER.md
  with its severability clause; the footer of the web interface says the same. THIRD-PARTY-NOTICES.md names the operating
  system packages eFa-next requires, with their licenses from the CentOS Stream 9 spec files.
- THIRD-PARTY-NOTICES.md is one of the legal texts, so their digest changes: after the update the first admin login, the
  setup and efa-migrate ask once to confirm the legal texts again.
- The confirmation text of the blocklists changed too (state of the terms 2026-11-13): the dashboard asks the admins once to
  confirm each active blocklist again; active lists stay active until then.
- Mailspike links its terms of use (mailspike.io/ip_verify/usage); its note says what they allow: free via public DNS for
  low-volume sites, up to 100,000 messages and 100,000 DNS queries per day, larger sites contact Mailspike.
### Tests of the functions with real mail, rspamd modules watched
- Every CI run with an install (scripts/ci.sh --install) now sends real mail through Postfix, rspamd and the milters and
### Sending limits for the whole cluster, tests for the open functions
- The sending limits (recipients and target domains per sender, per sender domain and per tenant) now hold for the cluster
  as a whole, not per node (8g): the nodes report their counts of the hour to the master every half minute over the cluster
  connection (mutual TLS) and take the counts of the others into their Redis. A target domain reached through two nodes
  counts once. Without a cluster nothing changes; while the master is not reached each node counts its own mail. See
  docs/cluster.md. The Redis protocol of efa-outbound is now the library efa_redis, which also reads bulk answers and lists.
- New tests for functions that had none (TST-1, SSO-1, M1-1, 5s, N6): the 53 writing efactl commands without a test of their
  own; single sign-on (oidc-set, oidc-start, oidc-finish, tenant-oidc-set) end to end against a test provider with a real
  RSA key, PKCE and signed ID tokens, including forged, unsigned, expired and foreign tokens; the ARC set of efa-cdr checked by
  an independent verifier (dkimpy) after a change of the mail (CI step arc-independent, needs python3-dkim from EPEL); passkeys
  in Chromium with its virtual authenticator, registration and login without a password, replay and foreign keys (CI step
  passkey-browser, the Python of the live-test venv); taking mail back over IMAP against a Dovecot of the test with a master
  login, move and delete (CI step retro-imap, the Dovecot of the host is not touched).

### Tests of the functions with real mail, rspamd modules watched
- Every CI run with installation (scripts/ci.sh --install) now sends real mail through Postfix, rspamd and the milters and
  checks the result, one check per function: BEC VIP names, programs as attachments, graymail, own SHA-256 blocks, job
  applications, warning banner, link check, tracking protection, DLP of outgoing mail, header privacy and DKIM signing
  (scripts/live_features.py, step live-features), and the mail paths clean, spam, virus, quarantine and release (step
  live-mail, before only in the manual live test). Incoming mail comes through XCLIENT as a client outside the own networks.
  Nothing leaves the host: every transport waits for the time of the test, every mail of the run is deleted afterwards, and
  each function switched on for its check is switched off again.
- rspamd only logs an own module that fails to load and goes on without it. eFa-next now checks after every package change,
  in the daily mail check and in CI that each switched-on module (BEC, attachments, graymail, own blocks, applications, QR
  codes and the others) is loaded: one that is not is red on the dashboard, in `efactl status` and mailed to the admin. The
  self-test compiles the Lua of every module, the user quarantine logs its load error like the others.

### SecuriteInfo: account tier and URLs
- The row of SecuriteInfo (Spam & virus, Virus signatures) has a choice of the account tier and a field for the
  DatabaseCustomURL lines of the SecuriteInfo setup page. Tier Basic: at most one round of downloads every 30 minutes and at
  most 300 kB/s, kept by the job itself (the time is written before the first request and holds across restarts and manual
  runs; the download is read at the rate). The row shows the tier in effect and when SecuriteInfo was last asked.
- The lines are checked strictly (https, securiteinfo.com only, a ClamAV database file, at most 40) and hold the
  subscription key: stored for root only (0600), sent on stdin, never shown, logged or in the audit log. The page only says
  how many URLs are stored; replace or delete them. Super admins only; `efactl clam-securiteinfo-set`.
- Cluster: the key of SecuriteInfo stays on the master. Tier and URLs are set there only; the account ID no longer goes into
  the cluster journal or the snapshot for a new node. A node never asks SecuriteInfo; its row says "waiting for the master"
  until it has the checked signature files from the master, then "Signatures from the master, last received <time>". The
  upgrade takes the account ID and URL lines out of older journal entries (audited, without the key) and off the nodes.
  Older backups of a cluster master or node can still hold the key in the journal or the node settings: if a cluster was
  used with SecuriteInfo, renew the key at SecuriteInfo.
- Cluster: only the master downloads the ClamAV signatures of Sanesecurity, URLhaus, InterServer and SecuriteInfo. It lists
  them with size and SHA-256 in a manifest and tells the nodes through the cluster journal; each node fetches what it lacks
  over the cluster port with mutual TLS, checks size, SHA-256 and that clamscan loads it, swaps it in atomically and keeps
  the old file when a check fails. The master serves only the names of its manifest (no links, nothing outside the folder).
  Docs: docs/cluster.md.
- Cluster, also from the master: the RDAP list, the lookalike domains of crt.sh, the exploited list of EUVD and the threat
  feeds; the nodes ask none of them themselves. The API keys of threat feeds stay on the master (also removed from older
  journal entries and from the nodes on upgrade).
- Cluster: the IP blocklists too. Only the master fetches the feeds; a node checks the lists it gets (public networks only)
  and loads them into its own table efa_block in one nft transaction; the firewall stays host-local, the loaded lists stay
  when nft refuses.
- Cluster: the official ClamAV databases too. A node stops freshclam while its master answers and gets main, daily and
  bytecode from it, checked by clamscan; freshclam runs again in fallback and after leaving the cluster (only if eFa-next
  turned it off). Large transfers run on their own and are tried again every ten minutes when they fail.
- Cluster: lookalike alerts are mailed once. Only the master sends; a node in fallback notes its findings, the first node
  of the list sends after a day without the master, and the master takes the findings of its nodes on their return and
  alerts once per domain.
- Cluster, master out of reach: after a grace time per source (at least two hours) a node downloads the public sources
  itself with the same checks, never SecuriteInfo or keyed feeds; it says so on the dashboard and in the audit log, and goes
  back to the files of the master as soon as the master answers.

### Attack alert: banner on every page, lamps and gauges on the dashboard
- Once a minute eFa-next checks the host for attacks and problems: SMTP connection floods (possible DDoS), SYN floods,
  password guessing on SMTP AUTH and web logins, many rejects or Fail2Ban bans, spam and virus waves, a filling mail queue,
  stopped services, a full disk, little free memory and very high load. A flood counts only above a fixed floor and well
  above the normal value of the last hour, so a busy server stays green at its usual load.
- Whatever is found shows as a banner right under the top bar of every admin page (red for an attack or a fault, amber for
  something unusual), with since when, a link to the page that helps and, for super admins, the addresses that caused most of
  it. An alert stays for five minutes after the value fell back (marked as easing), so it does not flicker.
- The dashboard starts with *Status at a glance*: a lamp per service (mail server, spam filter, virus scanner, database,
  cache, DNS, web server, Fail2Ban, firewall, milters) and for attacks, spam and viruses, the queue and the resources, and
  gauges for CPU, RAM, disk, mails and spam share of the last 10 minutes, SMTP connections per minute and failed logins.
  Banner and board renew themselves every 30 seconds while the page is visible.
- Resource-light: no new service or timer. efa-web runs `efactl threat-run` once a minute in its load thread; it reads only
  the new journal lines of Postfix, Fail2Ban and efa-web, the TCP counters of the kernel, two counts of the mail log (the
  normal value of the day before is renewed every 15 minutes) and the queue folders. A page reads only the kept answer.
- *Security > Attack alert*: the last result and the sensitivity (low: twice the limits, normal, high: half the limits).
  Tenant admins see the alert without addresses. Docs: docs/dashboard.md.

### Forms without console rules, password once per five minutes (UI-M4, UI-M5)
- Field labels no longer carry the rules of the console: "empty keeps it" and the like are the grey text in the empty
  field, "- for none" is a tick box Clear next to the field (it sends the - of the console), "type yes" is a tick box.
  The labels of efactl stay as they are for the console.
- Cards that need your password show the password and 2FA fields only when the last confirmation is over; for the
  five minutes after it, the card says how long it still holds. The check on the server is unchanged.

### Package upgrade: the submission service is left alone
- Each package upgrade rewrote master.cf with the same content and left a master.cf.efa-submission-<time>.bak, because the
  submission service was compared with its -o options inline. A rewrite now only happens when a field or an option really
  differs. After the EL10 release upgrade this had made the check "Settings unchanged" fail and kept the maintenance mode on.

### Security standards
- New page *Security standards* (superadmin, step-up 2FA): choose BSI TR-02102-1/-2/-4, TR-03116-4, TR-03108, RFC 9325,
  Mozilla modern or intermediate, NIST SP 800-52 Rev. 2 or CIS (sshd, sysctl, crypto policy). A preview shows each setting
  now and after; applying it needs `--apply yes` (and `--confirm yes` with warnings), writes a rollback point and an audit
  entry. The strictest value of the chosen standards is applied, never below the limit of eFa-next, never weaker than now.
- Mozilla modern sets TLS 1.3 only for the web interface; port 587 stays at TLS 1.2. Port 25 stays opportunistic unless TLS
  there is required on purpose.
- `efactl standards-check` checks every standard against the settings in effect: fulfilled, over-fulfilled, not fulfilled
  or needs DNS records, with the reason of each finding. On the dashboard, in the PDF of the hardening report, and a notice
  for a chosen standard that is not fulfilled.
- HSTS now with max-age 63072000 (two years), as Mozilla asks.
### More ClamAV signatures: the card
- Each source (URLhaus, InterServer, SecuriteInfo) has its own switch with the state in effect. Switching one on with terms not
  yet accepted opens the terms first: the link of the provider ("no published terms" for InterServer) and a tick box. The terms
  are accepted once; switching a source off and on again does not ask again. The account ID of SecuriteInfo has its field in
  its row; it goes to efactl on stdin and is never shown. Super admins only; each change is in the audit log.
- Fixed column widths: headers and badges no longer break letter by letter; on a phone the rows stack.
- The live UI test flags any table header, pill, badge or switch narrower than its longest word, at 1280 and 390 px.

### Dashboard notices open their setting
- Each notice links to the page and the card that holds its setting, named in the link ("Domain settings → Job
  applications"), in the expert view where only that view shows the card. Before, every notice opened Maintenance, Last
  system update. Job applications open with the first domain that still needs an answer.
### Web interface: 2026 look, search with suggestions
- The search of the menu suggests while typing: pages, actions and settings with a one-line explanation (the help text of
  the card), synonyms in English and German ("whitelist" finds the sender lists), and the mail log with a filter for an
  address, domain, IP or queue ID. One index per login and language, only what the login may open; matched in the
  browser, nothing per keystroke. Keyboard: / focuses, arrow keys, Enter, Esc.
- One look for all pages: cards, tables, buttons, the menu and the sections in the style of the mail views; list tables
  become cards on a phone; dangerous buttons ask in a small dialog of the page.
- The lists without arguments (users, groups, tenants, sessions, tokens, blocklists and the others) show in the Standard
  view too, not only in the Expert view; the rights of each login stay the same.

### Mail log, live log and quarantine
- Allow, block or search all mails from the sender of a mail: a click on the sender, its domain or the IP in the mail log,
  the live log or the quarantine opens a small menu. Allow and Block write through `sender-add` and the own IP blocklist
  (`blocklist-entry`), no new list. A dialog shows the exact entry and list first and warns on a clash with the other list,
  on an own domain and on private, relay, cluster or own addresses (these need the confirmation; never-blocked addresses
  stay refused). Super admins only for global entries and IPs; tenant and domain admins get a rule for an own recipient
  domain. A message with Undo follows; every action is in the audit log with the queue ID of the mail.
  New commands: `sender-action-check`, `sender-action`.
- Mail log search: filters `from:`, `domain:`, `ip:`, `result:` in the search field, and the fields Domain and IP.
- Readable tables: full width, the time as its age with the exact time on hover, badges for the result and SPF, DKIM and
  DMARC, queue ID and IP in a fixed-width font, no wrapping of time, queue ID, IP, result and score, long values shortened
  with the full text in the tooltip, sticky table heads, cards below 900 pixels. Details of a mail open at the side.
- The search stands in the page address after `#` (bookmarks, links to colleagues); that part never reaches the server.
- Quarantine: actions on the row under the mouse and in a "…" menu; tick several mails to deliver, delete or block their
  senders at once.
### Help for every card and field, German throughout (UI-HELP)
- Every card of the admin interface explains in one sentence under its title what it does; an (i) next to the title opens
  the whole explanation, and an (i) next to each field explains that field. The popups use the popover of the browser, no
  script. The texts are in efa_help.py (444 cards, 789 fields), English and German.
- One title per card: the second heading with the command name (": switch", ": settings") is gone.
- German interface without English left over: the choices of every pulldown, the switch labels (Active, On/Off), Help,
  none, Tenant, Domain and Groups are translated (de.po 3433 of 3433 texts).
- The Admin email card no longer points to efactl admin-password for the web password: that is under My account.
- tests/test_ui_texts.py fails for a card or field without help, for help of a command or field that does not exist, and
  for a shown text without German translation; scripts/i18n_extract.py collects the help, card titles, labels and choices.

### Wazuh agent installed by someone else
- The release upgrade to EL10 leaves a Wazuh agent exactly as it is (the same build serves EL9 and EL10; its package scripts
  would stop, restart or unmask it): no update, kept by leapp; if leapp would change it, the upgrade stops before the
  reboot. After the upgrade its package, ossec.conf, client.keys and its enabled and running state must be as before, or
  maintenance stays on. Preflight shows the agent and lists packages from other repositories.
- The hint for an agent eFa-next did not install named a command that does not exist ("wazuh-config", without efactl and
  without the confirmation). It now names `efactl wazuh-config --adopt yes --confirm yes`, and the status shows what
  eFa-next finds in its ossec.conf. A missing confirmation on the console says "Add --confirm yes to confirm.".
- Taking it over changes nothing: the settings are read from ossec.conf into wazuh.json (a copy of ossec.conf beside it),
  no password prompt, ossec.conf and client.keys stay byte for byte, the agent is not started, stopped, restarted or
  enrolled; an agent that is off stays off. Before, the take-over rewrote ossec.conf with the settings of eFa-next and
  turned active response off. `--adopt no` gives it back.
- The upgrade of eFa-next, the migration from eFa 5 and the release upgrade take an existing agent over the same way and
  say so in their report; if its ossec.conf cannot be read, the agent stays untouched and the upgrade goes on.
- A setting changed through eFa-next keeps what the agent had (enrollment name, groups and other values, its own blocks,
  active response unless the admin turns it off) and restarts a taken-over agent only if it runs.
- Ctrl+C at a password prompt ends with "aborted, nothing changed" (exit 130), without a traceback.

### EL10 support
- Tested on a fresh AlmaLinux 10 host and on an upgrade of an AlmaLinux 9 host to 10 (EL10 gate); the release upgrade in the
  web interface stays locked until the signed repository repo.efa-next.eu/el10 exists.
- A platform module for EL10 (AlmaLinux, Rocky, RHEL 10): Valkey instead of Redis (service, CLI, config, account), lmdb
  instead of Berkeley DB for every Postfix table and cache, update sources from repo.efa-next.eu/el10. On EL9 nothing changes:
  the tables stay hash, Redis stays.
- build.bash takes AlmaLinux 10 as well as EL9: the repositories by the major version of the host (EPEL 9 or 10, rspamd
  centos-9 or centos-10, eFa-next from repo.efa-next.eu/el9 or /el10, the GitHub mirror only for EL9) and the nginx module
  stream only on EL9. RHEL 10 stays closed until it is tested, Rocky Linux 10 and others are refused. build-rpms.py finds the
  packages also where mock puts them (RPMS/ without noarch/).
- The release upgrade also switches the options in master.cf to lmdb, moves the Redis data to Valkey, switches efa-next.repo
  and rspamd.repo to EL10, and compares the settings exported before `leapp upgrade` with those after the first EL10 boot: any
  difference keeps the maintenance mode on. `nginx -t` is one of the checks.
- After every change of the installed packages a check runs (efa-os-check): the configuration tests of Postfix, nginx,
  rspamd, Unbound and fail2ban, the mail services running, and .rpmnew/.rpmsave files beside managed files. A failure is red on
  the dashboard and mailed to the admin. The health service watches nginx, MariaDB, Unbound, fail2ban and firewalld too.
- dnf keeps ClamAV, flask, werkzeug, waitress, pymilter and fail2ban on their tested major versions, as rspamd already.
- Backups also hold rspamd override.d, the fail2ban jails, the ClamAV daemon settings and the SSH profile; the held mail and
  the Redis/Valkey data are kept as data, a restore does not write them back.

### Release upgrade to EL10
- Maintenance & update has a section Release-Upgrade for super admins (API: 403 for everyone else): AlmaLinux 9 to 10 with
  ELevate in fixed steps (`efactl release-upgrade --action=preflight|preupgrade|start|abort|status`). Preflight checks EL9,
  eFa-next 6.0.0.6, the EL10 repository of eFa-next (missing for now, so the upgrade cannot start yet), x86-64-v3, free space (/boot: 400 MB, a warning below 600 MB, leapp decides),
  pending updates, keyfiles and time, and warns of network drivers EL10 no longer maintains and of Postfix hash:/btree: maps.
  Preupgrade installs ELevate with leapp vendor files for the eFa-next and rspamd repositories and stops at any inhibitor.
  Start asks for the password, the 2FA code, a confirmed VM snapshot and the typed host name, makes an encrypted backup that
  must reach every external target with the same checksum and pass a test extract, gives new mail 421, then runs leapp
  upgrade. After the first EL10 boot `efa-release-upgrade-finish.service` runs mariadb-upgrade, switches the Postfix maps to
  lmdb:, sets SELinux enforcing, removes ELevate and checks the system; mail is accepted again only when every check passes.
  The test mails of the checks (a clean one, GTUBE, EICAR) never leave the host: the delivering transports wait while they are
  sent, and an accepted one is deleted from the queue by its id.
  The checks after the first EL10 boot keep their mark until they have run to their end, so a crash or power cut in between
  runs them again at the next boot (the mail block stays on meanwhile).
  The 421 during the upgrade also holds for the smtpd services with a client list of their own in master.cf (such as
  submission), which the setting in main.cf did not reach; the lists of before come back with the mail.
- leapp no longer removes eFa-next: the eFa-next repository is enabled while leapp runs (leapp takes its vendor files only
  then), and preupgrade as well as start stop before the reboot when the leapp log shows the vendor not taken, eFa-next not
  in the upgrade, or eFa-next or a package it needs removed. A safety net outside the packages installs eFa-next again at
  the first EL10 boot if it is missing anyway, or keeps the maintenance mode on with a note on the console.
  For the leapp run nginx, sendmail-milter and python3-pytz are kept (the package data of leapp-data-almalinux drops them,
  EL10 has them), eFa-next and its direct needs come from the target repositories, and EPEL is that of the target release
  (10.2), through leapp's own customisation files, which are put back as shipped afterwards.
  Preflight stops on network teaming (team connections or links): EL10 has no teamd, so the host would have no network after
  the upgrade; convert to a bond first.
- After the first EL10 boot the checks wait for leapp's own last phase (leapp_resume.service), take leapp's names off the
  exclude= line of dnf.conf, remove ELevate, leapp and the el9 kernels (verified afterwards), move the .rpmnew/.rpmsave files
  beside the files eFa-next writes itself to /var/lib/eFa/release-upgrade/rpmnew/, allow perl-locale (EL10 split of
  perl-POSIX), and no longer count unchanged files of a package as changed settings; what an admin changed still counts.
  Once every check passed, what leapp leaves on disk goes (/etc/leapp/files, /var/lib/leapp, /root/tmp_leapp_py3; its logs
  stay). Before the upgrade the queue drain waits only for mail on its way; deferred mail stays queued and is counted in the
  log, it goes out on its next try after the upgrade.
- The release upgrade is in the standard view for super admins (other logins never see it), with a red warning above the
  form: no way back except a VM snapshot, 30 to 60 minutes without mail. Its status card shows the state, the waiting step,
  the time of the last change and the last message first; the whole record is folded under Details.
  See docs/release-upgrade.md.

### Security
- DNS resolver for other networks: the Unbound of this host can answer listed networks too (the second MX), IPv4 and IPv6,
  each in Unbound and as two firewall rules for port 53 from that network only (runtime and permanent, no reload); never
  0.0.0.0/0, nothing wider than /8 or /32, outside the private ranges only with a typed yes; rate limits on; password and
  2FA code asked. Optional second resolver of the host (the other MX). Kept in the backup, written again on every update.
- SELinux: no denial of fail2ban at boot on hosts without IPv6 (it asked the kernel for the IPv6 module); the request stays
  denied, only its log entry goes, as for freshclam.
- Migration from eFa 5: the submission service (port 587) of eFa 5 stayed in master.cf after a migration: SASL through
  dovecot, which the migration removes, checks of its own (also a placeholder blocklist), no TLS towards relays. The
  migration now puts the submission service of eFa-next in its place, and the update does the same on hosts migrated
  before (master.cf kept as .bak, audited); what efactl itself sets on 587 (SASL, milters) stays. An smtps service
  (465) of eFa 5 with the placeholder blocklist goes too.
- Network form: IPv6 can be set to disabled, and the form shows the IPv6 that is in effect (the method of the connection,
  or disabled with a note when the kernel has IPv6 off) instead of a default; sent unchanged, IPv6 stays as it is. The
  consistency check finds every form field with a default or a pulldown whose current value may be missing.
- My account (top right, every login): name and phone, a new email address (it counts once a link to it is clicked, the
  old address gets a note), the own password, 2FA with a QR code, a new app (the old one counts until the new one is
  confirmed), new recovery codes and 2FA off. Address, password and 2FA ask the password again, with the current 2FA code
  if one is set up, every time; a wrong one counts as a failed login. Each change is in the audit log. A login without
  2FA sees a warning on the dashboard. `efactl totp-setup --qr` shows the QR code on the console.
- The top right of the web interface and the user portal always shows who is logged in (login name and role); its menu
  holds My account and Log out. Log out is no longer at the end of the sidebar.
- The timer jobs that start again on their own (firewall guard, CVE watch, IP blocklists, events, mail report, outbound hold,
  Sanesecurity, reboot check) no longer stay "failed" when an update restarts the units of eFa-next in the middle of a run;
  the automatic update and the DKIM key rotation still show such an end as a failure.
- Removing a user now removes everything bound to it in one transaction: its 2FA secret and recovery codes, passkeys, API
  tokens, groups and login links of the portal; its sessions end at once, and the audit log names what went. Before, the 2FA
  secret and the passkeys stayed in the database. The update deletes such left-over rows of users removed before, once,
  with their count in the audit log.
- A restore that was killed (power cut, kill -9) left /etc/eFa/restore-running behind, and every update said "A restore is
  running." for good. The marker now names its process; an update removes a marker whose process is gone (or one of an older
  version after 2 hours), with an entry in the audit log.
- Migration from eFa 5: after sender_access moved to the sender lists, Postfix no longer reads that file (its OK lines let a
  faked envelope sender past every check); the report says which restriction lists changed. The allowed senders from it are
  named on the dashboard until they are checked, with the advice to keep only exact addresses.
- SELinux: no denials on hosts without IPv6. Redis listens on 127.0.0.1 only there (its default tried ::1), and the
  attempt of freshclam to use IPv6 is no longer logged as a denial.
- Test installation from the source: the command in docs/install.md and `build.bash source` take a tag as well as a branch
  (a tag is fetched and checked out, only a branch is pulled; `git pull` failed on a tag).
- Migration: docs/migration.md says where efa-migrate comes from (the source of the release) and what the legal
  confirmation accepts. `efa-migrate --legal-digest` shows the texts, their digest, how to check it with sha256sum and the
  command line of an unattended run; the prompt names the digest correctly (it is no hash of the PDF). Nothing is accepted
  without the person.
- efa-cluster and efa-dkim-api are not started on a host without their certificate (no cluster, no provisioning API);
  before, a new install started them again and again every few seconds.
- Security advisories of eFa-next (advisories/advisories.json) are published signed with each release at
  https://repo.efa-next.eu/advisories/; the CVE watch of the hosts takes them only with a valid signature of the repository
  key and keeps the last good copy otherwise. The first entries are the fixes of 6.0.0.5.1.
- The advisories are published by the release step itself, signed and checked online, and name the fixed release without
  the platform (one entry for EL9 and EL10).
- The dashboard names an eFa-next service that failed or starts again and again (the health service reports it), instead
  of a quiet restart loop.
- An update of the packages on a set-up host is never taken for a first install, also when /etc/eFa-Version is missing:
  the first-install steps would have replaced its nginx, rspamd and Postfix settings.
- The admin web interface has no sudo rule any more: it reaches efactl only through efactl-runner, also for the backup
  download and the backup and logo upload (as pipes handed over the socket). The rule of 6.0.0.5 and older is removed on the
  update. `efa-web.service` now runs with `NoNewPrivileges`, a read-only file system, no capabilities, a system call filter and
  no access to the private keys of the host.
- Restore: the SQL of a backup runs with the database client in sandbox mode (no client commands). An unsigned backup (6.0.0.4
  and older, efa5-export) may only be restored by the main admin. A backup with two entries of the same name is refused, and a
  restore never writes through a link that is already on the host.
- Single sign-on (OIDC): an account is bound to the issuer and subject of its login, no longer to the name the provider sends;
  an e-mail address counts only when the provider marks it as checked (`email_verified`), also for the login directory of a
  tenant. Accounts of 6.0.0.5 are bound on their next login. ID tokens that are not valid yet (`nbf`, `iat`) are refused.
- Login directories (LDAP, OIDC, also those of tenants) are never reached at this host itself, its loopback, link-local
  addresses (cloud metadata) or other special addresses; their connection errors stay in the log instead of the answer.
- The web interface and the portal take the address of the browser (X-Real-IP) only from nginx, which sends a key of its own
  with it: another local process can no longer forge an address for the audit, the login lockout and the admin allowlist.
- efactl takes from the provisioning API (efa-dkim-api) only its two calls, word for word.
- efactl-runner takes a pipe from the web interface, and with it the long time limit of a download, only for the backup
  download and upload and the logo upload; any other call with a pipe is refused.
- A settings file that is no valid JSON is named in a clear error instead of a traceback; it never counts as the default.
- Two writers of the same settings file at once no longer take each other's temporary file (a service start could fail).
- The outbound milter (DLP, disclaimers, PDF encryption) and the sandbox service always find the files systemd hands them,
  also after a restore from a host without these features; before, they did not start then, and with DLP or PDF encryption on, mail on port 587 waited.
- Files with keys are created with their final rights, never readable by everyone for a moment.
- The header export is streamed instead of read into memory.
- The hourly job runs each of its steps on its own: a step that fails, or a mail log that cannot be read, is logged and
  named in the event `hourly_job_failed`; the other steps still run, the daily check of the security minimum and the EU lock
  too.
- The mail log service takes scan results and mail for the quarantine only from rspamd: a post from any other local
  process is refused, so it can no longer write log entries or put mail into the quarantine.
- Sending limits and taken-over accounts (A1, 9j): the counts per sender, sender domain and tenant are kept in Redis for the
  running hour, so a restart of the outbound service no longer starts them from zero; if Redis does not answer they are
  counted in memory as before. One notice per sender and hour, also after a restart.
- Require TLS on port 25 (5t), as docs/tls-profiles.md describes it: a switch on the card TLS profile, off by default and
  after an update, on only after the warning is confirmed (RFC 3207: a public mail server normally accepts mail without TLS);
  the card shows the sessions on port 25 of the last 7 days and the senders without TLS. Only the SMTP service on port 25
  requires it, never submission or the internal ports; audited.
- Documentation says only what is built: docs/bulk.md (the pace is one per transport; own sender IP, a pace per provider,
  warm-up and campaign statistics are planned), the known limits of 6.0.0.5 completed (docs/STATUS-6.0.0.5.md), the cluster
  journal is AES-256-GCM, no IMAP service, internal DNS servers only for their domains (README, docs/tls-profiles.md,
  docs/security-model.md).
- systemd sandbox (5v h, D-1) for rspamd, clamd, freshclam and unbound, on by default for new installs and migrations from
  eFa 5: a read-only system with only the folders each daemon writes, no /home, an own /tmp, read-only kernel tunables and
  control groups, nothing that needs NoNewPrivileges (it blocks the SELinux domain of these daemons). Each unit is restarted
  with it and must stay up, else it runs without and the dashboard says so. redis and nginx stay without by default (OV-1b:
  on a real host redis met SELinux denials and nginx did not stay up); `efactl service-harden --mode on` adds them, with the
  same fallback. An update keeps what was chosen; a host without the sandbox gets a dashboard notice that links to the card,
  where *default* switches it on. The drop-ins live in /etc/systemd/system, so updates of the packages keep them. The
  provisioning API and the setup wizard get the limits that leave their sudo call working.
- ClamAV unpacks archives to a depth of 17 at most, now set by eFa-next (`MaxRecursion`, the default of ClamAV).
- Cloned hosts (S29): `efactl clone-reset --confirm yes [--hostname NAME]`, as root on the console only and never on a member of a
  cluster, makes new what belongs to one host only (SSH host keys, machine id and its boot entries, host name, the keys of the web
  interface, the portal and nginx, SRS and link check keys; the backup and offline signing keys again on first use, their old
  fingerprints shown) and names what it keeps because it encrypts existing data or belongs to the domains (docs/system.md).
- Root login through SSH has one place, 00-efa-root.conf, written by the switch for every mode (on writes yes); the SSH hardening
  file no longer names it. On the update the value sshd takes now goes into that file first, so no host changes its root login.
  Other files that set PermitRootLogin (such as the one of the installer) stay and are named as overridden in the status and the
  hardening report.
- A fresh install no longer turns root login through SSH off on its own: the wizard asks for it (off, with an SSH key only,
  on), prefilled with the value in effect, with the recommendation and the warning; the choice goes through the switch of
  efactl (audited). Without a choice, as in an unattended install, it stays as it was (`ROOTSSH` in the answers sets it).
- Single sign-on (OIDC) in the user portal: with its own redirect address at the provider (`/portal/login/oidc/callback`), for
  the global provider and those of tenants; a checked mail address of an own domain logs in as a user of the role user, bound
  to issuer and subject; an address an admin account has as its name or e-mail (any case) is refused there, also for a login
  link, and portal users at the admin interface. The portal reaches the
  provider only through efa-portal-helper, which always asks for the portal login. Off until the redirect address is set
  (docs/users-and-access.md).
- ARC after a change of the content milter (M1): rspamd seals a mail before efa-cdr changes it (tracking protection, links,
  banner), so its seal no longer fit. efa-cdr now adds the next ARC set (ARC-Authentication-Results with the results of rspamd,
  ARC-Message-Signature over the changed mail, ARC-Seal) with the domain and key rspamd sealed with, rsa-sha256 after RFC 8617;
  the order of the milters stays. Mail it does not change, or that rspamd did not seal, stays as it is. The keys reach efa-cdr
  as systemd credentials (/etc/eFa/arc-seal, root only, kept in step with the ARC settings).
- Reports as PDF (5h): the daily and weekly report also as a PDF attachment of its mail (`efactl report-set --pdf on`, off
  until switched on) and as a PDF to download from the report page (`report-show --format pdf`), each reader with the domains
  it may see; made with the own PDF code of the hardening report (A4, page X / Y), no extra library.
- Retention per tenant (9h) for every kind of data: besides the mail log and the reports also the audit log, the held mail of
  the admins, the originals of disarmed attachments, reported phishing mails and the DKIM selectors seen
  (`efactl retention-set --data ... --tenant ...`). Headers, held mail for users and emergency copies have their days per tenant in
  their own settings; the statistics hold counts only. A mail or original of several tenants goes when the longest of their
  days ends. Tenant admins may set shorter days only, longer ones a super admin. Every purge and change in the audit log;
  nothing changes until days are set.
- CI: the Forgejo job runs ci.sh in a unit of its own, so a cancelled job no longer stops it in the middle of the fresh test.
- The rspamd repository is used only over https (its file names http for packages and key; dnf could take a new key
  unasked); existing hosts are changed on the update.
- A plain dnf update keeps rspamd on its major version 4; a new major version comes only with an eFa-next release
  tested with it.
- DKIM provisioning: the client certificate of a source must be a file with certificates only, never one with a key.
- The web interface takes multipart bodies only for its four uploads and only after a login, before it parses them, and
  other forms up to 4 MB: Werkzeug 2.0 of EL9 parses multipart without a limit on its parts (CVE-2023-25577, CVE-2023-46136,
  CVE-2024-49767).

### Fixes
- PDF reports, the hardening report, legal texts and encrypted mail as PDF show every letter (Polish, Czech, Greek, Cyrillic
  and others) instead of '?' (PDF-1): such text is set in DejaVu Sans (new dependency dejavu-sans-fonts), embedded only into
  a PDF that needs it; a PDF in Western European letters stays as small as before. Names and titles of the document as UTF-16.
- Submitter logins for Dovecot (SHA512-CRYPT, while PAM is on) no longer need the crypt module of Python, which is gone from
  Python 3.13 on (PY-1): efa_shacrypt makes and checks them in plain Python, tested against the vectors of the scheme.
- The hourly count of the sessions on port 25 (Require TLS on port 25) counts each line for the day of its time stamp, so
  the lines before midnight stay on their day; after a rotation of the mail log the hourly job first reads the rest of the
  rotated file, so no lines are lost between the last run and the rotation (JOB-2).
- Migration from eFa 5: the forward-zone "." it left in unbound (all names to 8.8.8.8 or a router) goes when the root servers
  answer over UDP and TCP; its forwarders for internal zones stay under Internal DNS. Before, the free blocklists did not
  filter and every mail domain went to that resolver. Hosts migrated before get a dashboard notice and the one-click fix
  dns-forward-fix (same test; if no name resolves without the forwarder, it is put back).
- Blocklists page: one switch per list that shows the state in effect (On/Off), not the action; switching on a list with
  unconfirmed terms opens its terms with the tick box; the Spamhaus DQS key sits in the Spamhaus rows; ID, type, score, hits
  and errors no longer wrap, and on a phone the rows stack.
- DNS: the local unbound resolving through the root servers is the default. The setup offers own DNS servers only as an
  exception (servers of the own network, and only when the root servers do not answer), never a public resolver; the
  system asks its own unbound (NetworkManager dns=none, resolv.conf 127.0.0.1), and a host that asks others gets the hint
  and the one-click fix. An update changes nothing by itself.
- Greylisting and BEC: a new install greylists (5 minutes, 7 days), a migration from eFa 5 switches on greylisting and the
  BEC checks (named in the report); an update keeps what was set. The dashboard names a gap (greylisting off with its score
  below the spam marking: mail in between got no action) and recommends both when they are off, each with its card.
- Web interface: efactl-runner takes up to 128 waiting connections (the default was 5), and the web interface tries again
  when the backlog is full for a moment; a page with many reads at once showed "Unknown" tiles before.
- Hardening report: the key check reads the certificates nginx and Postfix use now (nginx -T, smtpd_tls_chain_files or
  smtpd_tls_cert_file) and shows both when they differ; the check of the certificate end shows the date and the days left
  instead of a number of seconds.
- Sender lists: an allowed address or domain always gets through (owner: "immer, überall"): Postfix lets it past the RBL,
  HELO and DNS checks (OK right after permit_mynetworks/permit_sasl_authenticated in the client, helo, sender and data
  checks; in the recipient and relay checks only after reject_unauth_destination, never an open relay). Each pass is
  logged and in the audit log; the page warns that sender addresses can be forged. A virus in its mail is cut out by
  efa-cdr and the mail goes on (a note in its place, X-eFa-next-Removed, the original kept and audited); in the text itself
  the mail is held and the recipients are told. The update takes a table efa-sender-skip-domaincheck (by hand or of the
  first 6.0.0.6 version) over into the allow list and removes it; efa-migrate takes the OK entries of sender_access over.
- Migration from eFa 5: a valid Let's Encrypt certificate of the host is taken over for nginx and Postfix as it is (same
  lineage, key and key type, no new request), so a TLSA record stays right; renewals keep the key and run through the
  webroot of nginx (the apache settings of eFa 5 go). eFa-next writes the paths itself, without the installer of certbot. Before, nginx kept the
  self-signed certificate. New command `efactl letsencrypt-takeover`, and a dashboard notice on hosts migrated before.
- After an update with a reboot, the post-boot check (maintenance off, health check, mail to the admin) now also runs on
  hosts set up fresh; before, only hosts migrated from eFa 5 had it.

## 6.0.0.5.2 (release date: pending)

Fix of the migration from eFa 5 on top of 6.0.0.5.1; an update keeps all settings.

- Migration from eFa 5: after sender_access moved to the sender lists, Postfix no longer reads that file (its OK lines let a
  faked envelope sender past every check); the report says which restriction lists changed. The allowed senders from it are
  named on the dashboard until they are checked, with the advice to keep only exact addresses.
- SELinux: no denials on hosts without IPv6. Redis listens on 127.0.0.1 only there (its default tried ::1), and the
  attempt of freshclam to use IPv6 is no longer logged as a denial.
- Migration: docs/migration.md says where efa-migrate comes from (the source of the release) and what the legal
  confirmation accepts. `efa-migrate --legal-digest` shows the texts, their digest, how to check it with sha256sum and the
  command line of an unattended run; the prompt names the digest correctly (it is no hash of the PDF). Nothing is accepted
  without the person.
- Migration: files that a MailScanner worker left behind when it was gone (a crash) no longer hold the migration up while
  it waits for MailScanner; they are kept in the backup and named in the report. Before, the migration stopped after
  10 minutes with "MailScanner still holds ... files".
- Migration: a host of eFa 5 without IPv6 (`IPV6ADDRESS:--` in eFa-Config) is migrated with IPv6 off; before, the step
  "configuring" stopped with "invalid value for IPV6ADDRESS" after the old system was removed (`--resume` continues).
- Migration: efa-migrate checks first, also when it only lists, that the root password of the database in
  /etc/eFa/MySQL-Config still works, and stops with a clear message if not; before, it failed with an SQL error while
  reading the old system. docs/migration.md has the check to run before a migration.
- Migration: `efa-migrate --execute-i-have-a-snapshot --reset-db-root-password` sets MariaDB to the root password of
  /etc/eFa/MySQL-Config when it refuses it (over the socket of root, else a short start without grant tables and network),
  and /root/.my.cnf with it; the password goes only through stdin and the environment.

## 6.0.0.5.1 (release date: pending)

Security update of 6.0.0.5; an update keeps all settings.

- An update of the packages on a set-up host is never taken for a first install, also when /etc/eFa-Version is missing:
  the first-install steps would have replaced its nginx, rspamd and Postfix settings.
- The web interface takes multipart bodies only for its four uploads and only after a login, before it parses them, and
  other forms up to 4 MB. Werkzeug 2.0 of EL9 parses multipart without a limit on its parts (CVE-2023-25577, CVE-2023-46136,
  CVE-2024-49767), which was reachable without a login.
- The rspamd repository is used only over https: its file names http for packages and key, and dnf could take a new key
  unasked. Existing hosts are changed on the update.
- A plain dnf update keeps rspamd on its major version 4; a new major version comes only with an eFa-next release
  tested with it.
- Two writers of the same settings file at once no longer take each other's temporary file (a service start could fail).
- The outbound milter (DLP, disclaimers, PDF encryption) and the sandbox service always find the files systemd hands them,
  also after a restore from a host without these features; before, they did not start then, and with DLP or PDF encryption on, mail on port 587 waited.

## 6.0.0.5 (release date: pending)

**Hosts on 6.0.0.4 take this release once by hand.** The packages are now `eFa-next` and `eFa-next-base` (first published
release with the new names). The update of 6.0.0.4 looks only for `eFa` and `eFa-base` and does not offer it:

    sudo curl -fsSL -o /etc/yum.repos.d/efa-next.repo https://repo.efa-next.eu/el9/efa-next.repo
    sudo dnf --enablerepo=efa-next upgrade eFa-next eFa-next-base

The command replaces `eFa` and `eFa-base` as an upgrade; the settings stay. After that the update display and the automatic
update work again.

### Setup variant (guided or manual)
- Setup wizard: a note on presets and recommendations to confirm (Text A), then the setup variant. **Guided** asks for the EU
  link and the frameworks (chips, several at once) and raises the settings to match; **manual** asks the EU question only.
  English by default, German as the alternative. Each confirmation is kept with its time and the SHA-256 digest of the text as
  shown, handed to efa-apply (SETUPVARIANT, EULINK, EULINKCONFIRM, FRAMEWORKS, NOTICEACCEPTED) and in the audit log.
- EU link: with it the EU rules apply hard (no typed exception for services outside the EU, the fields greyed out with the
  reason); without it only after a tick and the typed phrase `at my own risk` / `auf eigenes Risiko`, a yellow note on the
  dashboard, and a new EU link (an answer yes, an own domain under an EU ending) locks the EU settings again.
- Guided: 2FA (TOTP of 5r) for the main admin set up in the wizard (QR code, first code, ten recovery codes), and for the
  console admin by SSH with the same code through the login shell `efa-console-2fa` (fail closed; local console without).
- Frameworks (docs/compliance/frameworks.md): NIS2, DORA, BSI, ISO 27001 and others raise 2FA for all admins, the days of the
  audit log, the TLS profile or the daily security check, never lower; a framework without a setting in eFa-next shows a note.
- Re-Setup (Security, Setup variant, `/resetup`, `efactl resetup`): the same questions for a running system, old and new first,
  a backup, then raise only; guided to manual with password and 2FA code, 2FA stays on. After an update or migration nothing
  changes; the dashboard offers Re-Setup once.
- Security minimum guard (docs/security-model.md): a path unit on the TLS settings of postfix, nginx and dovecot, a check before
  each start of them, in efa-apply and once a day. A value under the limit goes back to the TLS profile; if that fails the
  service stays stopped (fail closed) and the dashboard shows red. Audit log and event with file, values, digest, owner,
  `rpm -V` and the logins of the journal; a copy of the file in `/var/lib/eFa/tamper/`; a mail to the admin.

### Setup wizard
- In the look of the web interface: logo bar with the English/Deutsch switch, "Step n of m", a progress bar and the groups
  (Start, Server, Network, DNS, Admins, System, Mail server, 2FA, Check), Back on the left and Next on the right on every page
  after the first. Each step has a title, one sentence, an example and its error below the field; values are prefilled with
  those in effect on the host; long legal texts scroll in a box. Checks while typing (/wizard.js), every page works without it.
  Every text translated (the i18n check covers the wizard).
- The language can be switched on every page and stays; it keeps the step, the values and the confirmations given, and becomes
  the language of the main admin and of the login page. Fixed: a switch dropped the confirmations, and the admin had to go
  through the whole wizard twice to reach 2FA.
- Netmask as a list (/24 (255.255.255.0)); 255.255.255.0, /24 and 24 are taken, only a mask that is not contiguous is refused.
- The answers survive a restart of the wizard (/run/efa-init/answers.json, 0600, removed after the setup); after the setup code
  the walk goes on where it was. Each step is logged in the journal, without values.
- Each user its own 2FA (owner's rule): the guided wizard sets up the main admin (web) and then the console admin (SSH), each
  with its own QR code, code, recovery codes and PDF; the app entries name user and host. SSH asks the console admin for the
  code of its own 2FA only, never the one of the main admin; no 2FA set up means no code asked, the login noted, and in the
  guided setup a red dashboard line until it is set up. The console admin's 2FA is a root file (/etc/eFa/console-2fa,
  0600), not in the database, so SSH works while MariaDB is down (`sudo efactl console-2fa-enroll`, or a reset by a super admin with
  re-authentication). Five wrong codes lock that user, not the others.
- 2FA: the ten recovery codes in a grid with Copy and Download as PDF (made in memory, not stored, gone once confirmed); Next
  only after "I have saved the codes". A wrong code shows the time of the server and, more than 30 s off against the browser,
  the minutes and a button to set the clock now.
- New step Time servers after the time zone: the NTP servers of chrony.conf, editable; Next sets the clock (efa-apply
  --time-sync: sources, burst, makestep, waitsync) and shows the offset, or why not (UDP 123, DNS, network).
- Check page grouped with Edit per group. After the start the page shows the new address in large letters, checks it and opens
  it once it answers (CSP only that origin); hints after 5 minutes. The self-signed certificate carries the static IP addresses.
- Fixed: after the setup code the page seemed to hang. An older Werkzeug made the redirect absolute with http (what waitress
  sees behind nginx), and form-action 'self' blocked it; redirects are relative now, in the wizard and the web interface.
- Fixed: after a wrong 2FA code the wizard showed the server time in UTC only, which read as an hour off. It now shows the
  local time with its zone, then UTC.

### Web interface
- Login: an expired or missing form token leads back to the login with a note and the user name (never password or code),
  audited as csrf_expired, not counted as a failed login. Error pages (400, 403, 404, 405, 500) in the look of the interface,
  translated, without details. Before the login the language of the setup, else the browser; English/Deutsch switch.
- Own cookie names for the wizard, the admin interface and the portal (__Host-efa-init, __Host-efa-admin, __Host-efa-portal):
  the cookie of the wizard no longer meets the login on the same address. Logged-in sessions end once with the update.
- Page times: postconf answers are kept in /run/efa-postconf.json until main.cf or postconf changes (settings read 140 ms →
  a few ms, the users page was 171 ms); efactl settings asks postconf once instead of six times; the status reads of the held
  mail page are kept 30 s like the others.
- Security page: the reads of postconf, sshd -T and fail2ban-client are kept like the other slow reads (30 to 60 s), and the
  TLS profile asks postconf once instead of once per value, so the page stays within its 100 ms budget after a restart.
- Dashboard: the notes on the disk use of the emergency copies and on own S/MIME certificates that end soon come from the
  daily job; the status call reads only its result (no database query, no openssl per certificate).
- Accessibility (P5): own WCAG 2.1 AA checks in the self-tests (labels, names, language, heading, tab order, focus, contrast
  light and dark) over the portal, the login, the link pages and the Outlook task pane; borders, the warning colour and the focus
  ring of fields darker for 3:1, a heading on the login and link pages (docs/faq.md).
- Search in the admin interface (9f): a field at the top of the menu (key `/`) over pages, cards, fields, help texts and
  pulldown values, English and translated; umlauts, ß, parts of words and a few synonyms; only what the rights show; posted, so
  the terms stay out of the logs; suggestions while typing (docs/faq.md).
- Web interface (UI-2): the content follows the dark mode of the system as well (cards, forms, tables, notes, the live log, the
  footer); the light colours stay as before. This lifts the known limit of 6.0.0.4.
- Web interface (UI-1): the notices and warnings efactl builds with values (new interface found, update available, terms of a
  blocklist not confirmed, DKIM keys, SSH root, cluster master, SIEM, harvesting) are in the language catalog as templates and
  show translated with their values (`_text` in efactl, `efa_i18n.runtime`).

### Protection
- More ClamAV signatures (5v a): URLhaus, InterServer and SecuriteInfo as sources in the job of the Sanesecurity signatures,
  each off by default and on only with its terms confirmed, each file loaded by clamscan before it counts.
- Office macros (5v b): olevba of oletools (EPEL) reads the VBA macros of Office files in the sandboxed service efa-unlock;
  macros that start on opening and suspicious calls count as rspamd symbols; off by default.
- Spamhaus error codes (5v i): the blocklist page names what 127.255.255.254 and 127.255.255.255 mean and what helps.
- Check after delivery (5v j): hashes of the links, hosts and attachments of delivered mail kept for 72 hours (never the links)
  and compared after each feed update; hits to the admins, as event and audit, optionally warned to the recipients; off by
  default.
- Taking mail back (N6): a hit can also be moved or deleted in the mailboxes over IMAP with TLS and a master login of the own
  mail server; no cloud API; off by default (docs/protection.md).
- Lookalike watch (M4): new certificates (Certificate Transparency, crt.sh, once a day) of domains that imitate own or partner
  domains (homoglyph, IDN, typo, other ending, own name in front); hits on the dashboard, by mail, as event, and into a map
  scored EFA_LOOKALIKE_CT; off by default, with EU relation only after the typed confirmation (docs/protection.md).
- Tracking protection (M1): tracking pixels (1x1 and known tracking hosts) and tracking parameters of links (utm_*, fbclid,
  gclid, mc_eid ...) out of incoming mail in the content milter, per domain, tenant or all; sender exceptions and own hosts;
  local lists only; off by default (docs/privacy-and-reason.md).
- Sandbox (14): suspicious attachments to the own CAPEv2 sandbox (HTTPS, token as systemd credential); verdicts kept by hash
  for 7 days in the sandboxed service efa-sandbox; a new file defers its mail until the verdict is there (30 minutes at most,
  then marked); malicious rejects; off by default.
- Extra virus scanners (7): ICAP and the engines of rspamd external_services (operator's scanner and licence), each rejecting or
  marking; a scanner outside the own networks with EU relation only after the typed confirmation; none by default.
- Spam traps (M6): trap addresses per domain; their mail teaches Bayes and the own fuzzy store and is dropped; the sending
  servers of the last 7 days score EFA_TRAP_IP; only the address of the server is kept, for 30 days.
- Community fuzzy store (P7): a fuzzy store run by the operators (for example in the EU) asked encrypted with its key; with
  sharing on, the hashes of approved spam go there too, never content or addresses; opt-in after the EU rule.
- Own fuzzy store (N4): the fuzzy worker of rspamd on 127.0.0.1 with Redis, fed with the spam admins approve from the reports;
  variants count as EFA_FUZZY_LOCAL; nothing goes out; off by default. A store shared by the nodes of a cluster is not built yet.
- Outbreak filter (11): a new wave (the same attachment or text to many recipients within minutes) is deferred with a
  temporary error until it is 15, 30 or 60 minutes old, then checked again with fresh signatures; known senders (BEC pairs)
  and exceptions pass; counters in Redis for a day; off by default.
- Encrypted archives (10): encrypted ZIP archives (ZipCrypto) opened with a password found in the subject or text (up to 10
  candidates, 5 s) in the sandboxed service efa-unlock and each file scanned by clamd in memory; a virus rejects, an opened clean
  archive takes back the mark, one that stays shut is marked as before; off by default (docs/protection.md).
- QR codes (5x, 9): links in QR codes of pictures and PDF files, read by zbar in a sandboxed local service, count as rspamd
  symbols, more in mail almost without text and when a threat feed names them; off by default.
- BIMI (5w): the logo of a sender with DMARC pass and quarantine or reject, checked as SVG Tiny PS, as BIMI headers and a bimi result;
  headers of the sender removed; certificates not checked; off by default.
- Threat feeds (12, N1, 5v c): abuse.ch URLhaus and ThreatFox, STIX 2.1/TAXII 2.1, MISP and plain lists into four local lists for
  rspamd (URLs, domains, SHA-256, IPs), fetched hourly and only when changed; terms per feed; off by default (docs/threat-feeds.md).
- More protection (5v): postscreen on port 25 with pregreet and weighted blocklists (new installs); active HTML out of mail per
  domain; young-domain days as dropdown; systemd sandbox for rspamd, clamd, freshclam, redis, unbound and nginx with a check and
  a way back per service; docs/design-decisions.md names what is not built.
- Link check (item 4): the warning page gives short hints how to spot dangerous links, and an own text per tenant; the tenant is
  signed into the link token.
- Newsletters and own spam limits (items 2, 3): graymail detected by its list headers, per user delivered, marked or kept in the own
  quarantine; users set their own spam limit within the limits of the admin. Both off by default.
- BEC patterns: the habits of a known sender (hours, mails a day, recipients here) are kept in Redis; a known sender that writes at a
  new hour, much more than usual or to new recipients gets EFA_BEC_PATTERN. Score 2 on new installs, 0 (off) after an upgrade.
- Taken-over accounts (A1): a sender over a sending limit is held with all its further mail until an admin releases it; the admin
  gets a mail (docs/hijacked-accounts.md). Off by default.
- Greylisting and sending limits (9j): delay and expiry of greylisting as dropdowns; the sending limits of the outbound check
  also per sender domain and per tenant over all their senders, with the same notice and action (Mail routing, Submitters).
- Own blocks (M5): SHA-256 of attachments and YARA rules, each for only one tenant (default) or for all tenants (super admin
  or security.rules.global); a tenant rule counts only for mail to that tenant; YARA through ClamAV after a test load with
  clamscan; every change and scope switch in the audit log (docs/own-blocks.md).
- Virus scan limits (C7): seconds and size per mail for clamd, seconds for all checks of rspamd, and fail open or closed when
  the scan fails, globally and per tenant. Fail closed defers the mail (451), one too large to scan is rejected. On for new
  installs with fail closed; an upgrade keeps the old behaviour.

### Mail handling
- S/MIME and PGP at the gateway (15): sign, encrypt (always or if possible) and decrypt with keys of addresses or whole domains
  (domain certificates between gateways); own keys made on the host (S/MIME with CSR, PGP Ed25519), partner certificates and
  keys imported or collected from signed mail; a recipient without a key under "always" is refused, never sent in clear;
  keys for efa-outbound only, as systemd credentials; off by default (docs/smime-pgp.md).
- Journal format of the archive handover (6/8h): a journal report per mail with the envelope (sender, all recipients with BCC,
  time, queue ID) and the mail as message/rfc822, made after the verdict of rspamd and before a quarantine hold, sent through a
  local port of Postfix without filters; fail closed (docs/archive.md).
- Outlook add-in for reports (13): manifest per report address; a static task pane under /outlook/ (nginx, no own service)
  opens a new message to the report address with the open mail attached (docs/protection.md).
- AD signatures: placeholders {{name}}, {{title}}, {{phone}} ... in the disclaimer templates, filled per sender from LDAP or
  Active Directory (read hourly, paged, handed to efa-outbound as a systemd credential); escaped in HTML; lines of empty
  fields left out; off by default (docs/api-disclaimer.md).
- Emergency access (5n): received mail readable while the mail servers behind are down, from the queue and (per domain or
  tenant, 1 to 30 days, off by default) from a copy sealed with the key of the tenant; users see their own mail in the portal,
  admins with the right mail.emergency.read and a reason; text only, attachments as files, dangerous ones after a typed yes;
  every access audited (docs/mail-and-quarantine.md).
- Recall window (P6): outgoing mail of logged-in users waits 1 to 5 minutes and can be withdrawn in the portal; per domain or
  tenant, off by default.
- Misdirected-mail protection (P1): a mail with attachment to a recipient the sender never wrote to waits for a confirmation by
  link; not confirmed within 1, 4 or 24 hours it goes back to the sender; fail closed; per domain or tenant, off by default
  (docs/mail-and-quarantine.md).
- Role addresses (6b): postmaster@, abuse@, security@, hostmaster@, webmaster@, noc@, the report addresses and the CRA and NIS2
  contacts per domain sent on to set targets with own SRS (bounces back through the hash check); on/off and targets per domain,
  tenant and all, off by default; postmaster@ and abuse@ never refused as spam; targets outside the EU only with the typed
  confirmation; security.txt generator (docs/role-addresses.md).
- Domain check (6a): MX, SPF (syntax, 10 lookups, end), DKIM against the own keys, DMARC, MTA-STS, TLS-RPT, DNSSEC, DANE,
  BIMI, PTR/HELO and what public resolvers (DNS4EU, Quad9) see differently, as a light per domain with the ready DNS records;
  every 6 hours and on demand; dashboard note and weekly mail while SPF, DMARC, MTA-STS or TLS-RPT are missing; on for new
  installs, off after an upgrade (docs/domain-check.md).
- MTA-STS (9p): eFa-next only writes the policy of each domain (mx from the real MX, to copy or download as mta-sts.txt) and
  checks the one served on the own web server once a day (strict HTTPS, no redirect, 64 KB): differences, expired certificate,
  enforce with a missing MX, missing or old TXT id warn on the dashboard. The update removes the nginx server of the policies
  of 6.0.0.4; the policies stay (docs/dmarc-dane-mta-sts.md).
- Job applications (8j): per domain with EU relation allowed to all (confirmed) or only to listed addresses; others refused at DATA
  with the approved text, nothing stored; exceptions for recruiters (docs/job-applications.md).
- DKIM selectors seen (6c): every selector in and out with first/last time, results and key length, warnings for new selectors of own
  domains, weak keys and failures; CSV/JSON export.
- TLS with partner domains (A2): per partner, TLS required for mail to it (encrypt, verify or DANE) and/or for mail from it
  (450 without TLS), under Mail routing (docs/tls-partners.md).

### Privacy and EU
- Privacy evidence (M3): a draft of the record of processing and the TOM from the real settings, for all or one tenant, as
  Markdown or PDF (docs/datenschutz/README.md).
- NIS2 incident reports (O3): incident records with the deadlines of 24 h, 72 h and a month, and the report text (Markdown or
  PDF) with the timeline of audit entries and warnings of the server (docs/nis2-incident.md).
- EU conformity (S2): docs/compliance/EU.md maps GDPR, CRA, NIS2, ePrivacy/TKG to the functions with their status; part of
  the release checklist.
- EU relation (EU): per server and domain; with it no DMARC failure reports, report services outside the EU or of unknown seat
  only after a typed confirmation, strictly audited; a new install answers yes, an update asks on the dashboard (docs/eu-relation.md).
- Backup targets only in the EU (5z): Hetzner, Scaleway, IONOS, STACKIT or an own server confirmed in the EU; providers outside
  the EU refused by name and CNAME; existing ones locked by the update with a notice; a backup password is needed (docs/backup-eu.md).
- Held mail encrypted at rest (D3): AES-256-GCM per mail, the key wrapped per tenant with X25519; the storing service has only the
  public keys, root the private ones. On for new installs, off after an upgrade.
- GDPR requests (D1): access to and erasure of all data of one mail address (mail log, headers, quarantine, spam reports, BEC
  relations), audited with its pseudonym and the reason (docs/gdpr-requests.md).
- Pseudonyms in the mail log (D2): after the set days the addresses keep only their domain and an HMAC pseudonym, the subject goes;
  exact searches of admins still find them. On for new installs after 14 days, off after an upgrade.
- Retention (9h): a tenant keeps its mail log and its reports for own days; every purge and every change of days is in the audit
  log; the retention list names the GDPR templates.
- Header privacy (M2): outgoing mail of all senders, of chosen sender domains or submitters leaves without Received lines, client
  addresses and mail program headers; headers covered by a DKIM signature of the sender stay (docs/header-privacy.md).

### Security
- Quarantine for users: mail with an attachment the attachment checks block (program, dangerous ending, encrypted archive,
  macro) or with a failed virus scan is admin-only like a virus. With such an attachment the virus scan did not run, so a virus
  in it could be released by its recipient alone. An upgrade writes the rule anew where the quarantine for users is on.
- Audit: an action in the user portal (release, delete, request) names the portal user (`user portal (<user>)`) in the audit
  log and in the quarantine, not only the portal.
- No systemd sandbox on the services of the distribution (5v h): with NoNewPrivileges, unbound, redis and freshclam could not
  enter their SELinux domains (unbound did not start, and the host had no DNS). An install or upgrade removes such sandbox files
  of test builds; a unit put on the list later must stay active after its restart, else it runs without and the dashboard says so.
- Keys in a hardware module (P3): the signing key of the backups and own S/MIME keys optionally in an HSM through PKCS#11 (pkcs11
  provider of OpenSSL 3); software keys by default. DKIM and ARC stay software keys: rspamd has no PKCS#11 (docs/hsm.md).
- Four eyes (P2): critical changes of admin logins (rules, releases, switching protection, rights) wait for a second admin;
  emergency path for a super admin with a reason; per tenant or all, off by default (docs/config-history.md).
- CVE watch (9o): every 15 minutes and after each package change, the OVAL data (with CVSS vector and CWE), the signed advisory
  feed of eFa-next and the exploited list of ENISA (EUVD) against the installed packages; holes reachable over the network in
  listening or mail packages warn at once (red dashboard banner, mail to the super admins, event, audit), the rest weekly;
  mute with a reason; cluster view on the master; only GETs; on by default.
  Self-lockdown of the web services (9o-b) at an unpatched web-stack hole without login named by the distribution or the
  signed feed: off by default, super admin only; Let's Encrypt renews standalone during the lock (docs/cve-watch.md).
- Passkeys and security keys (5s): WebAuthn as second factor or passwordless per role, several keys per login, own script and
  checks (CBOR with limits, ES256/EdDSA/RS256, one-time challenges, origin, counter), only with a trusted certificate for the
  host name (docs/two-factor.md).
- Two-factor login (5r): TOTP after RFC 6238 for admins, users of the portal and the main admin, set up with a QR code of an own
  encoder; ten recovery codes; required per role if set; reset by a higher admin; re-auth of critical changes asks for the
  code too; secrets encrypted per user (docs/two-factor.md).
- TLS reports and certificate keys (P8): failed TLS sessions of the TLS reports on the dashboard; Let's Encrypt keeps the key at
  renewal, and `letsencrypt-rollover` changes it DANE-safe (prepare, publish the new TLSA record, switch only when DNS shows it).
- Signed backups (C2): a manifest with the SHA-256 of each file, signed with an Ed25519 key of the host, inside every backup;
  the restore checks signature, signer and every file before it changes anything. A backup of another host needs its
  fingerprint, an unsigned one (6.0.0.4 or older, efa5-export) a typed yes, logged (docs/backup-signature.md).
- Strict audit log (B2): a daily anchor signed with an own Ed25519 key (last MAC, entries, SHA-256 of the closed files, link
  to the anchor before), sent out as the event `audit_anchor`; `efactl audit-anchor-verify` and a check in the hardening report
  (docs/audit-anchor.md).
- Failed logins (B6): one lockout for the web interface, the user portal, the API and port 587 by Fail2Ban per address, with
  tries, minutes and ban time as dropdowns and a week for repeat offenders; relay networks, allowlist and cluster nodes are never
  banned. On for new installs; an upgrade keeps the old jails (docs/login-lockout.md).
- SECURITY.md: the address for vulnerability reports, security-cra-report.efa-next.eu@it-status.org, also the contact after
  Art. 13 of the Cyber Resilience Act; `docs/security.txt` (RFC 9116) for the project website.

### Operation
- Internal DNS servers and domains (docs/dns-forwarding.md): the internal DNS servers are set once, then the domains they answer
  for, mail domains or not (git, update, proxy or directory servers eFa-next reaches); a domain may name its own servers. Ports,
  DNS over TLS with a checked certificate, at most 64 domains and 8 servers, never "." for all names, a note per domain, a test
  (SOA through the own Unbound) and an audit entry. DNSSEC stays on for a new domain unless it is turned off for it; existing
  domains and the one of the wizard keep it off. Unbound has to stay up after a change, else the settings of before come back.
- Operation without internet (M7 = P4): updates from a local mirror of the repository (the same signature check); signed bundles
  of packages, ClamAV signatures and threat maps for isolated networks, applied only when the Ed25519 signature of a trusted key
  and every checksum fit, packages checked by rpm too; dashboard note when the virus signatures get old (docs/offline.md).
- Staged cluster updates (O2): the master has one node install first, waits a health window of 1, 2 or 4 hours, then the
  rest one by one and itself last; an unhealthy node stops the rollout and alerts; off by default (docs/cluster.md).
- Configuration history (O1): each change through efactl keeps the configuration files it changed (old and new, never
  secrets) with a diff; one change can be taken back after the checks of Postfix, rspamd and nginx, else nothing changes.
- SIEM export in EVE-JSON style (E1): one object per line for every mail (queue id, direction, verdict, symbols, tenant) and
  every eFa-next event, over TLS; pseudonyms when D2 is on; off by default (docs/eve-export.md).
- More interfaces (5l-b): when the last interface leaves the internal firewall zone, the zone gets back the services it had
  before eFa-next first set them.

### Build and CI
- Fixed: on a fresh minimal AlmaLinux 9 nginx came as 1.20 of AppStream, which does not know "http2 on;": nginx refused its
  files and the setup failed. The installer enables the module stream nginx:1.26 by name (the newest stream where 1.26 is
  missing), moves an older nginx there and stops before the install when nginx is older than 1.25.1; nginx-config.sh writes
  the HTTP/2 line in the form of the installed nginx. A reinstall after a failed first setup runs the first setup again (no
  version file yet). Before the wizard the audit log does not report the missing database as an error.
- Install in one command: `build.bash source` sets up a test installation from a clone (build tools, `dnf builddep`, the packages built
  and installed, a second run installs the newest commit again); build-rpms.py names missing build tools and the builddep
  command instead of a traceback. The released installer is to be published as https://repo.efa-next.eu/build.bash.
- The installer installs its own tools first on a minimal EL9 (curl, gnupg2, dnf-plugins-core, the SELinux tools, tar,
  chrony, git-core for source) and names what was missing; it checks DNS, starts chronyd and sets the clock (burst, makestep,
  up to 30 s waitsync, the offset before and after), with a clear warning when it stays unsynchronized. The first install of
  the package does the same (efa-configure step time-sync); an upgrade leaves chrony alone. install.md: a test installation from
  source in one line, again to update.
- The installer runs as the systemd unit efa-install when started by hand: a lost SSH connection does not stop it, the shell
  only follows its progress (Ctrl-C ends the display), a second call attaches. The system update comes right before the install.
- Fixed: on a host without IPv6 (ipv6.disable=1) Postfix kept inet_protocols=all and tried IPv6 sockets, and SELinux denied
  sendmail_t loading the module (newaliases). IPv6 is now read from the kernel switches (/proc/cmdline, /proc/sys/net/ipv6,
  disable_ipv6) without opening a socket; install and upgrade set inet_protocols=ipv4 on such a host, a host with IPv6 keeps
  its value. The setup keeps 127.0.0.1 localhost in /etc/hosts, so localhost never goes to DNS. ci.sh checks the fresh host
  before it restores the saved one, and checks inet_protocols.
- Fixed: a line of /etc/hosts with a foreign address that also named localhost let localhost resolve there. The setup takes the
  localhost names off lines whose address is not loopback (the other names stay, the file before in /etc/hosts.efa-bak, a log
  line). The dashboard warns when the own host name has an address in /etc/hosts that no interface has; it changes nothing.
- Fixed: reports, headers, the backup manifest, the cluster and the login labels took socket.getfqdn(), which is the first name
  of 127.0.0.1 in /etc/hosts or an answer of DNS: an old name there showed in the hardening report. They take one value now,
  myhostname of Postfix, else the name of the kernel (efa_host). The dashboard warns of another full name on the loopback lines.
- Fixed: after an upgrade a changed module could run as its old bytecode. The build clamps all file times, so a module of
  the same size kept the bytecode of the version before. Both packages now compile /usr/lib/eFa/python by the hash of the
  source before their setup runs, and remove __pycache__ when they are erased; ci.sh plants such bytecode before the install
  and checks that the new code runs.
- SBOM (SBOM-1): the older Fedora license names of the EL9 packages become SPDX expressions (unclear ones such as BSD or
  Public Domain as LicenseRef-), only texts without a clear SPDX form stay names (9 of 248 in the 6.0.0.4 SBOM); rspamd gets
  the purl namespace rspamd; build/sbom.py checks the CycloneDX 1.5 fields, purls, refs and expressions and, with
  python3-jsonschema, against the official CycloneDX 1.5 schema (pinned files in third-party/cyclonedx-1.5), and fails on a problem.
- CI: a step checks that every script with `#!` is executable (a checkout from Windows loses the bit); ci.sh installs
  python3-jsonschema for the schema check of the SBOM when it is missing. The SBOM check knows the main package as a component
  that others depend on.

## 6.0.0.4.1

**Not published as packages**: 6.0.0.4.1 has no published packages. They are not signed and are not in the signed
repository or on GitHub; the repository stays at 6.0.0.4. The next published release is 6.0.0.5, with everything below.
Hosts on 6.0.0.4 take 6.0.0.5 once by hand (their update looks only for the old package names):

    sudo curl -fsSL -o /etc/yum.repos.d/efa-next.repo https://repo.efa-next.eu/el9/efa-next.repo
    sudo dnf --enablerepo=efa-next upgrade eFa-next eFa-next-base

The repository file is off by default and checks the signatures (gpgcheck, repo_gpgcheck).

**Packages renamed**: `eFa` is now `eFa-next` and `eFa-base` is now `eFa-next-base`, so the product is not mixed up with the
eFa project. On a 6.0.0.4 host that command replaces the two old packages with the new ones in one step; it runs as an
upgrade: every setting, login and service stays, and no first-install step runs. Paths (`/etc/eFa`, `/var/lib/eFa`), units,
users, the database and `efactl` keep their names. `rpm -q eFa-next eFa-next-base` shows the installed version from now on.

- Impersonation & BEC: a fresh install turns the checks on (after the setup, when the domain is known); an upgrade keeps the
  setting. The lookalike check also catches the same name under another ending (`example.net` for `example.com`) and an own
  domain in front of a foreign one (`example.com.evil.net`); own subdomains never count. Domains added later (transport,
  tenants) reach the protected list at once. A self-test runs the check in the Lua of rspamd.
- Update check: the last result says that the release source answered, instead of an older "not reachable".
- Update check: versions with five parts (6.0.0.4.1) are compared in full; before, 6.0.0.4.1 counted as 6.0.0.4 and was never
  offered as an update.
- Spam and viruses page: the content disarm status (about 70 ms) is kept for 30 s like the other slow reads, so the page stays
  within its 100 ms budget.
- CI: a Forgejo Actions runner runs `scripts/ci.sh --install` (upgrade and fresh-install test) on each push
  to master; `EFA_CI_LOCK_WAIT` lets a run wait for the one before it.
- Texts: the product is called eFa-next everywhere (web interface, mails, help texts, docs); a CI check stops a bare "eFa"
  from coming back. Mentions of eFa 5 and of the eFa project stay.
- CHANGELOG: "Fixed during the release check" and the known limit of 6.0.0.4 under 6.0.0.4, no longer under "Moved to 6.0.0.5".

## 6.0.0.4

### Web interface
- Fast pages: efactl runs through efactl-runner (loaded once, one fork per call) instead of a new Python behind sudo per call; the
  reads of a page run at the same time; slow or seldom changing reads are kept briefly per login and emptied by every change;
  the templates are compiled once. The median page went from 2.7 s to 33 ms, the slowest from 23 s to under 0.2 s. CI
  measures every page (`scripts/page_times.py`, median per page at most 100 ms).
- Opening a page no longer runs jobs or slow checks (Sanesecurity download, mail report, cluster apply, form check, security
  self check): they run from their button only.
- DKIM: one form for new keys, the domain once, RSA, Ed25519 or both (`efactl dkim-create`); the old commands stay for the command
  line and the API.
- The animated mail flow picture of the start page is off until a better drawing exists.
- Standard and Expert view: a switch at the top right, always visible, kept per login in My settings (new logins: Standard).
  Standard shows what can be set and the warnings that ask for an action; values without a setting, advanced sections and fine
  tuning are in Expert. CI checks that every card of the standard view has a control or is a warning or a list of every day.
- The On/Off badge in the head of a card is a switch: one click turns it on or off (the form of the card with only the switch
  changed). Cards that ask for a password, a confirmation or show a risk first keep their form. No second line for the same
  value; long lists such as file endings as chips, from 12 on folded.
- Slow reads (Bayes statistics of rspamd, pending updates) never hold up a page: from the cache, else loaded by their button.
- efactl-runner: time limit and umask of sudo per call; CI checks who may use it after every install.
- The view only hides: both views read the same values, so the tiles of the start page show the mail system in Standard
  too. CI renders every page in both views and compares the values of every card and tile. The user portal reads in
  parallel and keeps what a session may do: 60 ms a page instead of 0.8 s. Templates are compiled at the start.
- IP blocklists (new page): feeds such as Cisco Talos (off until its terms are accepted) and own lists with entries for
  hours or for good, ports per list, in the nftables table efa_block of eFa-next; a reload of firewalld keeps it. Feeds are
  fetched over https with ETag and honour 429/503 with Retry-After. Relay networks, allowed admins, cluster nodes and the
  own addresses are never blocked. Package updates of eFa take the same lock, so no list is loaded while dnf runs.
- efa-migrate takes over other blockers: firewalld rich rules with a source address and reject or drop become eFa-next IP
  blocklists (one per port set, runtime-only rules for 2 hours), and it names the cron jobs that keep them up. Only with
  --disable-foreign-blockers are those cron jobs commented out and the imported rules removed, never with a reload, and
  restore-blockers.sh in the backup puts them back. Rules such as "source NOT address" for a service stay.
- rspamd web interface: only reading, only for the main admin and only for 15 minutes to 4 hours, then it closes by itself;
  full access is gone (an update turns it into one hour of reading, with a notice). In eFa-next instead: own scores of rspamd
  symbols (expert view, checked by rspamd before loading, audit, cluster) and "Check a mail" (one .eml through rspamd with
  no_log and no_stat, nothing stored or learned). See docs/rspamd-access.md.
- efa-migrate: the usual MailScanner rule files become eFa-next settings: sender lists, and for single senders "spam filter
  off, the virus scan stays" or "encrypted archives allowed" as rules that stay on and are listed on the dashboard until
  checked; signatures, size limits and other kinds go into the report with a hint. Wildcards and IP keys of sender_access are
  taken over too. A migration that stops before the removal turns mail intake back on, and a stopped intake is never carried
  over; dovecot is only enabled when it is installed. CI checks every program for names that are used but never defined.
- Hardening report as PDF: a button "Download PDF" on its card, `efactl hardening-report --pdf FILE` (or `--pdf -`). Date, host,
  version, mode, a summary and every check of the table with its result, the failed ones first; A4, page X / Y on every page,
  colored marks, Producer and Creator eFa-next; no secrets, only results. The PDF code is plain Python (efa_pdf.report) for
  the other reports to come.
- efa-migrate also reads the MailScanner rule sets in /etc/MailScanner itself (filename, filetype, archives, numeric
  phishing); a sender with the attachment filter off ("allowall") is named in the report, as eFa-next checks attachments of
  every sender.
- efa-migrate never leaves eFa less strict than eFa 5 for attachments: when the attachment filter of eFa 5 was active, the
  eFa-next filter goes on with reject (also inside archives), with the endings eFa 5 blocked added to its own, the name rules
  of eFa 5 (over 150 characters, CLSID names, 10 or more spaces) and programs by their content (Windows, self-extracting, ELF).
  Endings eFa 5 allowed but eFa-next blocks (such as url, reg) stay blocked and are named in the report with the command to
  allow them. New options of the attachment filter for both: hiding file names, programs by content (off unless set).
- New network interfaces stay unused until they have a role: no automatic DHCP profile of NetworkManager (it could take an
  address or a default route from an unknown network); the dashboard names them, the hardening report names automatic
  profiles that exist already (docs/network.md).
- More network interfaces (5l): mail of a sender domain can leave over an extra uplink (`efactl uplink-route-set`), through an
  own Postfix transport bound to the address of that uplink; its answers come back through the routing table of the uplink.
- No insecure ways (S1): the rules in docs/SECURITY-DESIGN.md; a unit test keeps passwords and tokens off command lines and the
  install check of CI fails on a file readable by everyone that holds a secret. Audit of part 2 (file permissions, secrets in
  logs and arguments): nothing found.
- Legal texts (5y): LICENSE, DISCLAIMER.md and THIRD-PARTY-NOTICES.md come with the package in /usr/share/eFa/legal, each also
  as PDF and all together, made at build time with the own PDF code, with version and digest in them; open without a login
  under /legal. A new version of the texts (a new digest) is confirmed once: by any admin before the first admin page (a box:
  qualified administrator, no consumer, texts read), in the setup wizard, or in efa-migrate by typing ja or yes (unattended
  --accept-legal=<digest>); without it efa-migrate changes nothing. The user portal and the mail flow never wait for it. Each
  confirmation goes into the audit log with time, admin, address and version (efactl legal-status, legal-accept).
- Disclaimers (8k): templates for all domains, a tenant, a domain or groups of senders in a domain (eFa-next groups or
  directory groups, read when saved, so mail never waits), as text or as HTML with pictures (cid:) and attachments (png, jpg,
  gif, pdf, vcf). Each mail gets one, the most specific that fits; "which one does a sender get" on the page. Import and export
  as ZIP (manifest.json, body.html, body.txt, media/, attachments/), checked whole before anything changes: no paths out of
  the folder, no links, size, file count and packing limits, file types by content, HTML without scripts, event handlers or
  outside resources. The last three versions stay for the way back. Other systems deliver ZIPs over the provisioning API on
  port 8463 (mTLS and token as for DKIM) with their own right "disclaimer"; a source sets only disclaimers of its own
  domains. Cluster nodes get the disclaimer folder. The older text per domain keeps working. See docs/api-disclaimer.md.
- ci.sh: packages of a failed or older run are removed; a green run leaves its packages in /var/tmp/efa-ci-green with the
  hash of the source tree, and only those are used for test installs.
- ci.sh `--fresh` (also part of `--install`): the fresh-install path on the CI host, with the wizard and the first boot,
  checked and then put back as it was (`--fresh-restore` after an interrupted run).
- efa-migrate: the entries of /etc/postfix/sender_access go to the eFa-next sender lists (marked "migrated from sender_access";
  OK entries, which let mail past every filter, marked for checking and listed in the report); wildcards, IP keys and broken
  lines are reported, not guessed. Every map of the old main.cf the new setup does not read any more is named in the report.
- Security self check: an interface with the default route in a zone that lets everything in (such as trusted) is a
  problem, rules in a zone without interface or source are a warning; nothing is changed automatically.
- Tenants, domains and users: a data model with tenants (a customer, its domains, its users), from the start for MSPs
  (`tenant-*`, `user-*`). The main admin in `admin.pw` keeps all rights. Empty after an upgrade.
- Roles and permissions: super, tenant, domain, helpdesk and user as predefined groups, a permission per command; `efactl
  --as <user>` holds the rights of the login and limits every result to its domains, so the web forms and the API cannot
  differ. A second check in efactl, a scope and IDOR check per call; a rights change ends the sessions.
- REST API: `/api/v1/<command>` and `/api/v1/schema`, bearer tokens kept as hashes, per user and time-limited; the web uses the
  same dispatcher, not HTTP. Accounts of the role user get no token. Off by default.
- Single sign-on (OIDC): code flow with PKCE, RS256 only, checks of issuer, audience, expiry and nonce; the login state has its
  own Lax cookie while the session stays SameSite=Strict. Off by default.
- Directory login (LDAP/AD): `ldaps://` or `ldap://` with STARTTLS, an empty password never binds; groups map to roles, a login
  without a mapped group is refused. Off by default.
- Prometheus endpoint `/metrics` with a token of a global role, cached a few seconds.
- Message search: a lasting, indexed search over the whole mail log (MariaDB), with filters and CSV/JSON export up to 50,000
  rows; spreadsheet formulas in CSV cells are defused.
- Daily and weekly reports (`report-set`, `report-show`): mail flow and threats as a page the browser prints to PDF and by mail
  to the admins and tenant admins. Off by default.
- Rule engine (`rule-set`): policies and routing by sender, sender domain, recipient, domain, tenant or directory group, carried
  out in rspamd and Postfix.
- User quarantine (`uq-set`): rspamd moves mail from a set score, and viruses, instead of rejecting; a daily digest with signed
  one-time links; self-service release, allow or block a sender, a login link. Off by default.
- Impersonation and BEC (`bec-set`): forged display names against a VIP list, lookalike and cousin domains (Levenshtein,
  homoglyphs, IDN), the sender-recipient relation in Redis with an expiry. A score, nothing rejected on it alone. Off by default.
- Attachments and content disarm (`attachment-set`, `cdr-set`): a type and archive filter with real type detection, encrypted
  archives marked, Office macros and PDF active content removed; a file it cannot clean is replaced, the original kept for the
  admin; a mail it cannot read waits (4xx), never delivered unchecked. Off by default.
- Link check on click (`links-set`): links rewritten to a signed redirect behind nginx, checked again against rspamd on the
  click, a warning page on a hit; exceptions per domain. Off by default.
- DMARC aggregate reports, DANE and MTA-STS: a RUA mailbox read (zip/gz, XML, no DOCTYPE or entities), shown per domain and
  source; DANE outbound (`dane-set`, DNSSEC over Unbound) with a TLSA generator; MTA-STS generated and checked daily.
- Phishing reports and warning banner (`phish-set`, `banner-set`): a report address per domain feeding Bayes and Fuzzy after a
  release; a banner on incoming mail, by default only without a valid DKIM signature. Off by default.
- Mail queue (`queue-list`, `queue-action`): a page for the Postfix queue (view, hold, release, delete, re-send), each with a
  confirmation and the audit log, an alarm on size or age.
- Spooling (`spool-set`): queue and bounce lifetime in the web (5 days by default), per destination "reachable since /
  unreachable since", an alarm on an outage and return, staggered delivery after return.
- External backup targets (`backup-target-*`): the encrypted backups uploaded over S3 or SFTP after each backup, with a
  bandwidth limit; credentials for root only, never in a log; retention and a checksum per target. Off by default.
- Outbound DLP (`dlp-set`, `dlp-rule-set`): IBAN (check digits), credit card (Luhn), AT/DE tax and social numbers and own
  keywords; per rule log, quarantine, reject or encrypt. Off by default.
- Password PDF (`pdf-set`): mail and attachments as an AES-256 PDF (qpdf), the password kept apart; triggered by a subject
  keyword or a rule. Off by default.
- Archive forwarding (`archive-set`): a copy of each mail to an external archive (MailStore, piler) over SMTP with TLS, global
  or per domain; a failure stays in the queue, an alarm on a backlog. Off by default.
- Bulk/newsletter sending (`bulk-set`): a bulk mode per sender, domain or submitter and on `Precedence: bulk` or
  `List-Unsubscribe`, throttled per destination provider. Off by default.
- Cluster (`cluster-*`): a master with clients or an HA cluster, connected only by mutual TLS from the master's CA; settings,
  blocks, quarantine and queue state shared. Operating mode (`cluster-mode-set`): single host (default), HA or master/client.
  Manual master takeover (`cluster-promote`) when the old master cannot be reached, with a confirmation and the audit log.
- Config migration across hosts (`efa-migrate export`/`import`, `efa5-export`): the settings of an eFa 5.0 host exported as an
  encrypted, signed file and imported on a fresh eFa-next host with a preview (taken over / adjusted / not possible).
- DKIM provisioning API (`dkim-provision-*`, port 8463): PUT/POST/GET/DELETE over HTTPS (TLS 1.2+), a client certificate and a
  bearer token per source, an address allowlist and a rate limit; a source sets only its own domains. Off by default.
- Address harvesting (`harvest-set`): one source probing many unknown recipients gets a dashboard note and an automatic Fail2Ban
  ban with an allowlist, on every host in a cluster. On by default on a new install, off after an upgrade.
- Milter health (A5): efa-milter-health marks mail with `X-Milter-Failed`, feeds the dashboard, the metrics and the
  service_down events, and shows a hardening finding when a milter or service is down. Per milter `milter-health-set` chooses
  accept (let mail pass when it is down, the default and what `milter_default_action=accept` gives) or tempfail (turn the mail
  away with a retryable 451). Default and upgrade keep accept.

### Security
- Encryption: only modern, secure encryption (TLS 1.2/1.3, ECDHE with AEAD ciphers, following RFC 9325 and BSI TR-02102-2), see
  [docs/tls-profiles.md](docs/tls-profiles.md).
- TLS profiles for the web interface and mail (Security, TLS profile): BSI TR-02102-2 (default), RFC 9325, Mozilla modern
  (TLS 1.3 for web and logins) or a custom list checked against the limit; ciphers, curves and protocols for nginx and
  Postfix, each checked before loading. An update sets BSI where no profile is set yet and raises weaker settings, with a
  notice. TLS 1.0 and 1.1 can no longer be switched back on.
- Post-quantum: the web interface offers the hybrid key exchange X25519MLKEM768 first where OpenSSL has it (OpenSSL 3.5 on EL9),
  X25519, P-256 and P-384 behind it. Postfix 3.5 and the Python services keep the classic groups for now (docs/tls-profiles.md).
- BSI TR-02102-1/-4 in the hardening report: key lengths of the certificate, the SSH host key and the DKIM keys (RSA from
  3000 bits), the SSH key exchange, ciphers, MACs and host key algorithms, and whether the hybrid key exchange is available.
  New `efactl ssh-profile-set --mode bsi`: SSH after TR-02102-4, back by itself after 10 minutes unless confirmed.
  Let's Encrypt certificates are requested as ECDSA P-256. DKIM keys below 3000 bits get a BSI note.
- Postfix: the TLS minimum is written in the form Postfix 3.5 (EL9) understands; `>=TLSv1.2` before Postfix 3.6 is a finding of the
  security self check.
- The user portal runs as a process of its own without sudo, behind a helper with a fixed set of commands
  ([docs/security-model.md](docs/security-model.md)).
- Admin access to the web interface can be limited to allowed networks; the user portal stays open.
- Changes to users, groups, the firewall, root SSH, the admin allowlist and other critical settings ask for the password again.
- A change of the rights of an account ends its sessions; accounts of the role user get no API token.
- The root SSH switch checks with `sshd -T` that its value takes effect, and names the file that overrules it.
- Forms show the values that are set now, never the first choice of a pulldown.
- Logins of mail systems on port 587 are checked by the new efa-sasl, a small hardened service of eFa-next, in place of Dovecot,
  which is no longer a dependency. Hosts that still let system accounts log in on 587 keep Dovecot until they switch to
  submitter logins.
- Blocklists: their terms of use are linked, and switching one on needs the confirmation of its terms.
- No readable exports (S1): the SIEM export runs only over TLS (syslog over TLS, port 6514), the OpenTelemetry export only to an https:// receiver with its certificate always checked. Setups of before over plain TCP/UDP or http:// stop sending with the upgrade, with a dashboard notice how to switch.
- Releases: installer, `efa-migrate` and the update check take a release only when its `SHA256SUMS` carry a valid signature of the eFa-next repository key `1823 D6D3 BB7D 5AEA 286E 836D CFE7 E079 16CC 8046`, from the own repository `repo.efa-next.eu` or the GitHub mirror.
- Hardening (A1): every external call in efactl has a time limit (60 s by default, longer for dnf, rpm, ssh, systemd-run), so a
  hung program cannot block a timer or the CLI.
- Hardening (A2): the services that parse untrusted mail (efa-cdr, efa-maillog, efa-milter-health, efa-outbound, efa-sasl,
  efa-portal) run under a systemd lockdown drop-in (CapabilityBoundingSet=, a @system-service syscall filter,
  RestrictAddressFamilies, kernel and proc protections, NoNewPrivileges) and as users that efactl-runner does not answer, so a
  parser bug cannot reach root efactl.
- Hardening (A3): the backup upload has a hard size cap (`MAX_CONTENT_LENGTH`) and streams to efactl instead of reading the
  whole file into memory; backup download and upload name the acting admin in the audit log.
- Hardening (A4): one safe ZIP reader (`efa_zip.safe_unzip`) for the report and disclaimer imports, with limits on members,
  unpacked size, compression ratio (ZIP bombs), path traversal, absolute paths, links and encryption.
- Hardening: the in-memory rate-limit and notify tables of efa-dkim-api, efa-maillog and efa-sasl are bounded, so a flood of
  changing addresses cannot grow them without end. A DOCTYPE in a UTF-16 DMARC report is caught (the check reads the decoded
  text). efa-apply uses the same password minimum as the wizard (12).
- Fuzzing the parsers (Q2): CDR (OOXML, OLE, PDF, links), MIME, DMARC XML, DLP and disclaimers, standard library only, a fixed
  seed and limits on size, depth and time; runs in CI (`scripts/fuzz.py`).
- SECURITY.md (Q3): a report address (placeholder until 6.0.0.6), response times, coordinated disclosure, CVE assignment and the
  supported versions.
- Reproducible builds and SBOM (Q4): the same source gives the same RPMs; an SBOM per release (JSON) with every component and
  its license.
- Secure by default: a new install checks attachments (dangerous endings, also in archives, file names that hide what the
  file is, programs by their content) and disarms Office macros and active PDF content. An upgrade keeps what was set; a
  migration from eFa 5 turns the checks on only where eFa 5 had attachment rules.
- The files efactl writes for other services (SMTP-AUTH logins, the mail log password, the event log, the Wazuh enrollment
  password) keep their group read right under a strict umask (077): before, every login on port 587 failed there.
- Privacy by default (Q7): sparing defaults on a new install (short log retention, no content in the log, an EU-only update
  check without personal data) and a reason required to open the content of a mail in the strict audit mode
  (`content-reason-set`).
- GDPR papers (Q6): templates for the record of processing, the technical and organisational measures and the data processing
  agreement, as drafts for a lawyer (docs/datenschutz/). SUPPORT.md (Q8): the community way.
- Guides (Q9): Microsoft 365, Google Workspace and Exchange, inbound and outbound through eFa-next, SPF/DKIM/DMARC and a DKIM
  import/export so mail is not signed twice. Detection rate (Q10, `scripts/detection_benchmark.py`) and a load and performance
  test (Q11, `scripts/load_test.py`) with a size recommendation in the docs and a small run in CI.

### Fixed during the release check
- The secure defaults of a fresh install switched content disarm on before any milter ran, and the first-install step failed.
  Content disarm now goes on at the first boot; ci.sh also tests the fresh-install path.

### Known limit

Known limit of 6.0.0.4: the web interface has no dark theme for its content yet; only the logo and the mail flow picture
follow the dark mode of the system. It comes with 6.0.0.5.

## Moved to 6.0.0.6

These are not built in 6.0.0.5: AlmaLinux 10 and FreeBSD as platforms. The animated mail flow picture (9l) stays deferred
behind `FLOW_PICTURE = False`.

## Moved to 6.0.0.5 (done)

These were planned for 6.0.0.4 and moved out by the scope freeze; 6.0.0.5 builds them: emergency read access (5n),
2FA/TOTP (5r), passkeys/WebAuthn (5s), extra protection sources (5v), BIMI (5w), QR codes (5x), EU-only backup targets (5z),
EU relation / external services (EU), domain check (6a), role addresses (6b), DKIM selector inventory (6c), application mails
per domain (8j), search in the web interface (9f), retention periods per data kind (9h), the greylisting and rate-limit UI
(9j), CVE watch (9o), web self-lockdown (9o-b), MTA-STS generate-and-check-only (9p) and the EU conformity document (S2).
