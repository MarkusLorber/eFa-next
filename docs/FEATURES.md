# eFa-next features (6.0.0.6)

Everything eFa-next 6.0.0.6 contains. "Off by default" means the function is there and switched on by the admin. Every
function is a command of `efactl` and, where it has settings, a page of the web interface, with the same checks and the same
audit log. Deutsch: [FEATURES.de.md](FEATURES.de.md). How to use them, chapter by chapter: the [manual](manual/README.md).

## Mail filter and detection

- **rspamd with Redis** checks every mail: spam score, SPF, DKIM, DMARC (the policy of each sender), ARC, greylisting. [Protection](protection.md)
- **ClamAV** scans for viruses, with the Sanesecurity signatures (low-risk files, checked by their GPG signature). [Protection](protection.md)
- **More ClamAV signatures**: URLhaus, InterServer, SecuriteInfo (with its account tier and own download lines, the key never shown), each after its terms are confirmed. Off by default.
- **Extra virus scanners** over ICAP and the external services of rspamd (the operator's scanner and licence). Off by default.
- **DNS blocklists** through the own resolver (Spamhaus with DQS key, SpamCop, PSBL and more), terms linked and confirmed. [Blocklists](rbl.md)
- **IP blocklists** of feeds and own lists, applied in the firewall. [Protection](protection.md)
- **Postscreen** on port 25 with pregreet check and weighted blocklists.
- **Sender lists and rules** for addresses, domains, IP addresses and patterns; an allowed sender always gets through, never as an open relay. [Protection](protection.md)
- **Allow or block a sender** right from the mail log, the live log or the quarantine, with a check first and Undo. [Mail & quarantine](mail-and-quarantine.md)
- **Rule engine**: policies and routing by sender, domain, recipient, tenant or directory group. [Protection](protection.md)
- **Bayes and the neural network** of rspamd, trained by the spam reports admins approve.
- **Own fuzzy store**: variants of approved spam recognised again; nothing leaves the host. Off by default.
- **Community fuzzy store**: an encrypted fuzzy store run by operators, opt-in. Off by default.
- **Threat feeds**: abuse.ch URLhaus and ThreatFox, STIX/TAXII, MISP and plain lists into local lists. Off by default. [Threat feeds](threat-feeds.md)
- **Outbreak filter**: a new wave of the same attachment or text is held back for 15 to 60 minutes, then checked again. Off by default.
- **Check after delivery**: hashes of delivered mail compared with each feed update; hits reported. Off by default.
- **Spam traps**: trap addresses teach Bayes and the fuzzy store and score the sending servers. Off by default.
- **Content rules** (6.0.0.7): replies to own mail, marketing mail, the language of a mail (rspamd with the FastText language model, 6.0.0.8), hidden characters; each off by default, one card. [Spam](manual/06-spam.md)
- **Newsletters (graymail)**: detected by their list headers, per user delivered, marked or held. Off by default.
- **Own spam limits** per user within the limits of the admin. Off by default.
- **Young domains** score higher; the days as a choice.
- **Address harvesting**: a source probing many unknown recipients is noted and banned. [Address harvesting](address-harvesting.md)
- **Greylisting and sending limits** per sender, sender domain and tenant.
- **The DNS resolver for other networks** (the second MX), only for the networks listed, never open.

## Phishing and impersonation

- **Impersonation and BEC**: forged display names against a VIP list, lookalike and cousin domains, sender and recipient relations. [BEC](bec.md)
- **BEC patterns**: a known sender writing at a new hour, much more than usual or to new recipients scores higher.
- **Lookalike watch**: new certificates of domains that imitate your own or your partners' (Certificate Transparency). Off by default.
- **Link check on click**: links rewritten to a signed redirect and checked again when clicked, with hints on dangerous links. [Link check](link-check.md)
- **QR codes** in pictures and PDF files are read and their links checked. Off by default.
- **Phishing reports and warning banner**: a report address per domain, a banner in suspicious mail. [Phishing & banner](phishing-and-banner.md)
- **Outlook add-in** to report a mail with one click. [Protection](protection.md)
- **BIMI**: the logo of a sender with a strict DMARC policy, checked as SVG Tiny PS, and its certificate of the mark (VMC or CMC) against the roots of the mark verifying authorities. Fetched in the background, public HTTPS addresses only. Off by default.
- **Taken-over accounts**: a sender over its sending limit is held until an admin releases it. Off by default. [Taken-over accounts](hijacked-accounts.md)

## Attachments and sandbox

- **Attachment filter** with real type detection, also inside archives, and dangerous file names. [Attachments & CDR](attachments-and-cdr.md)
- **Content disarm (CDR)** of Office and PDF files; the original kept for the admin. [Attachments & CDR](attachments-and-cdr.md)
- **Office macros** read by olevba; auto-start macros and suspicious calls score. Off by default.
- **Encrypted ZIP archives** opened with a password found in the mail and scanned. Off by default.
- **Sandbox**: suspicious attachments to the own CAPEv2 sandbox; the mail waits for the verdict. Off by default.
- **Own blocks**: SHA-256 of attachments and YARA rules, per tenant or for all. [Own blocks](own-blocks.md)
- **YARA rules of the community** (6.0.0.7): signed by the eFa-next project, fetched daily, tested with ClamAV before they load; a hit counts as a virus. Off by default. [Own blocks](own-blocks.md)
- **Virus scan limits**: time and size per mail, fail open or closed, per tenant.

## Quarantine, portal and mail handling

- **Quarantine** with release and delete; **held mail** for users with a daily digest. [Mail & quarantine](mail-and-quarantine.md)
- **User portal** (own process) for the own quarantine, sender lists, spam limit, 2FA and passkeys.
- **Mail log** in MariaDB, kept by age or size, with an indexed **message search**, filters (`from:`, `domain:`, `ip:`, `result:`), a live log, the details of a mail at the side, and CSV/JSON export.
- **Mail queue** page: view, hold, release, delete, re-send.
- **Spooling** while the mail server behind is down, with reachability per destination. The **outage mode** (6.0.0.9) keeps mail 30 days, goes on by itself after 30 minutes of outage when set, guards the disk of the queue, alarms outside the own mail and goes back without bounces; users get an emergency login of the portal for that time. [Spooling](spooling.md), [Outage mode](manual/05-mail.md#outage-mode)
- **Emergency access**: received mail readable while the mail servers behind are down. Off by default.
- **Recall window**: outgoing mail of users waits 1 to 5 minutes and can be withdrawn. Off by default.
- **Misdirected-mail protection**: an attachment to a new recipient waits for a confirmation. Off by default.
- **Role addresses** (postmaster@, abuse@, security@ ...) sent on per domain, and a security.txt generator. [Role addresses](role-addresses.md)
- **Job applications** per domain accepted from all or from listed addresses only. [Job applications](job-applications.md)
- **Disclaimers and signatures** per domain, tenant or group, with fields from LDAP/AD. [Disclaimer API](api-disclaimer.md)
- **Outbound DLP**: IBAN, credit card, tax and social numbers and own patterns. Off by default.
- **Password PDF**: mail and attachments as an AES-256 PDF on request. Off by default.
- **Archive forwarding** and **journal reports** to an external archive. [Archive](archive.md)
- **Newsletter-friendly sending** for bulk senders. [Bulk](bulk.md)
- **Taking mail back** out of mailboxes over IMAP after a late hit. Off by default.
- **Mail reports** for a day, a week or a month, as a page or a PDF; by mail daily and weekly, also as a PDF attachment.

## Encryption

- **TLS 1.2 and 1.3 only**, forward secrecy with AEAD ciphers, after RFC 9325 and BSI TR-02102-2, for all services. [TLS profiles](tls-profiles.md)
- **TLS profiles** (BSI, RFC 9325, Mozilla modern) and a post-quantum hybrid key exchange where OpenSSL has it.
- **TLS with partners**: TLS, verification or DANE required per partner domain. [TLS partners](tls-partners.md)
- **S/MIME and PGP** at the gateway: sign, encrypt, decrypt per address or domain. Off by default. [S/MIME & PGP](smime-pgp.md)
- **DKIM** with RSA (2048 bits and more) and Ed25519, rotation, a provisioning API. [DKIM API](api-dkim-provisioning.md)
- **DMARC reports, DANE and MTA-STS**: reports read and shown, MTA-STS policy written and checked. [DMARC, DANE, MTA-STS](dmarc-dane-mta-sts.md)
- **Domain check**: MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, DANE, BIMI and PTR as a light per domain. [Domain check](domain-check.md)
- **Let's Encrypt** with a key that stays at renewal and a DANE-safe rollover.
- **Keys in a hardware module** (PKCS#11) for the backup signature and S/MIME. Off by default. [HSM](hsm.md)
- **Held mail encrypted at rest** (AES-256-GCM per mail, keys per tenant).

## Login, roles and tenants

- **Two-factor login** (TOTP) for every user, each with an own secret and recovery codes; none asked where none is set up. [Two-factor](two-factor.md)
- **Passkeys and security keys** (WebAuthn) as second factor or alone, per role. [Two-factor](two-factor.md)
- **Single sign-on** with OIDC (admin interface, tenants and user portal) and **directory login** with LDAP/AD, groups mapped to roles. [Users & access](users-and-access.md)
- **My account** at the top right of every page: own contact, address, password, 2FA and sessions.
- **Roles and permissions**: super, tenant, domain, helpdesk, user, and own groups with a permission per command. [Users & access](users-and-access.md)
- **Tenants** for service providers: customers with their domains, users and settings in three levels. [Domains & tenants](domains-and-tenants.md)
- **Sessions** listed and ended; a rights change ends the sessions of that account.
- **Failed logins**: one lockout for web, portal, API and port 587. [Login lockout](login-lockout.md)
- **Admin access by network** and the password asked again for critical changes. [Security model](security-model.md)
- **Four eyes** for critical changes. Off by default. [Config history](config-history.md)
- **REST API** with tokens per user and **Prometheus** metrics.

## Privacy and EU

- **EU relation**: report services outside the EU only after a typed confirmation, strictly audited. [EU relation](eu-relation.md)
- **Backup targets in the EU only**, with a backup password. [Backup in the EU](backup-eu.md)
- **GDPR requests**: access to and erasure of all data of one address. [GDPR requests](gdpr-requests.md)
- **Pseudonyms in the mail log** after the set days. On for new installs.
- **Retention** per kind of data and per tenant (mail log, reports, audit log, held mail, originals, phishing reports), every purge audited. [Privacy](privacy-and-reason.md)
- **Header privacy**: outgoing mail without internal Received lines and client headers. [Header privacy](header-privacy.md)
- **Tracking protection**: tracking pixels and tracking parameters out of incoming mail. Off by default. [Privacy](privacy-and-reason.md)
- **Privacy evidence**: drafts of the record of processing and the TOM from the real settings. [Templates](datenschutz/README.md)
- **NIS2 incident reports** with deadlines and the report text. [NIS2](nis2-incident.md)
- **EU conformity** map of GDPR, CRA, NIS2 and ePrivacy to the functions. [EU conformity](compliance/EU.md)
- **Privacy by default**: short retention, no content in the log on new installs.

## Operation

- **Cluster**: a master with clients or an HA cluster over mutual TLS, staged updates. [Cluster](cluster.md)
- **Backups** encrypted (OpenPGP AES-256) and signed (Ed25519), to S3 or SFTP targets. [Backup targets](backup-targets.md), [Signed backups](backup-signature.md)
- **Configuration history**: each change kept with a diff, one change taken back. [Config history](config-history.md)
- **Operation without internet**: local mirror and signed offline bundles. [Offline](offline.md)
- **Updates** only from releases with a valid signature, automatic if wanted; **back to the version before** the last update in one step; a check of the configuration after every change of the installed packages. [Upgrade](upgrade.md)
- **Monitoring**: dashboard, milter health, events, load display. [Monitoring](monitoring-and-reports.md)
- **SIEM export** over TLS (syslog), **EVE-JSON** export, OpenTelemetry. [EVE export](eve-export.md)
- **Wazuh agent** setup, or an existing agent taken over unchanged. [Wazuh](WAZUH.md)
- **Attack alert**: a banner on every admin page and lamps and gauges on the dashboard for floods, password guessing, spam and virus waves, stopped services and full disks. [Dashboard](dashboard.md)
- **Internal DNS servers** and the domains they answer, with DNSSEC per domain. [DNS forwarding](dns-forwarding.md)
- **More network interfaces** and extra uplinks per sender domain. [Interfaces](interfaces.md)
- **Migration from eFa 5** with all Postfix settings and the sender lists. [Migration](migration.md)

## Install and setup

- **One command** installs on a minimal AlmaLinux, Rocky Linux or RHEL 9: repositories with checked keys, tools, clock. [Install](install.md)
- **Setup wizard** in English and German: legal notice, guided or manual setup, EU link, frameworks, network, 2FA, check. [First steps](first-steps.md)
- **Guided setup**: frameworks (NIS2, DORA, BSI, ISO 27001 ...) raise the settings, 2FA for main and console admin required.
- **Re-Setup** on a running system, only raising.
- **Security standards in the setup**: the wizard asks which standards the server should meet and applies the strictest value of all chosen.
- **Standard and Expert view**, English and German interface throughout, search with suggestions over pages, settings and the mail log, help for every card and field, dark mode.
- **Wizards** for the most common setups (domain and mail server, DKIM key, disclaimer, mail archive, hardening), next to the full cards. [Manual](manual/04-dashboard.md)
- **Request or improve a feature**: a link in the web interface to the feature form of the project.

## Security of the system

- **SELinux enforcing**, own policy module; **systemd sandbox** for the services that parse mail (rspamd, ClamAV, unbound), on by default for new installs and migrations; redis and nginx on request; the web interface reaches efactl without sudo.
- **Security minimum guard**: TLS settings under the limit go back or the service stays stopped. [Security model](security-model.md)
- **CVE watch** of the installed packages with a red banner for reachable holes, optional self-lockdown of the web services. [CVE watch](cve-watch.md)
- **Hardening report** (also as PDF) after BSI TR-02102. [Hardening report](hardening-report-pdf.md)
- **Security standards**: choose BSI, RFC 9325, Mozilla, NIST or CIS, preview the change, apply it with a rollback point, and a daily check of all standards against the settings in effect. [Security standards](tls-profiles.md#security-standards-choose-apply-check)
- **Audit log** with a strict mode and a daily signed anchor. [Audit anchor](audit-anchor.md)
- **Hardening wizard**: the standards, the items of the operating system and of eFa-next, a preview and one rollback point; foreign services and ports only reported. [Manual](manual/09-security.md)
- **Require TLS on port 25** on purpose, with the count of sessions without TLS of the last 7 days.
- **Root SSH** warning and switch; the console admin with own 2FA over SSH.
- **No Apache, PHP or Perl** of its own; reproducible builds.

## Dedicated server

eFa-next needs a server or VM of its own. Only eFa-next and the operating system run on it: no other server services, no other
open ports. Monitoring or backup agents of the admin (such as Wazuh) are possible, at your own risk. eFa-next hardens and checks
the server as a whole; the hardening wizard reports services and open ports that do not belong to eFa-next or the operating
system. It never stops or removes them.

## Known limits

- In a cluster, held mail and the mail queue stay on the node that took the mail; the users' quarantine shows and handles the held mail of all nodes (6.0.0.7). While the master is away, the digests wait. [Cluster](cluster.md#held-mail-of-the-users-on-all-nodes-6007)
- BIMI knows the roots of DigiCert and GlobalSign; others an admin puts into /etc/eFa/bimi-roots.pem.
- DKIM keys in a hardware module (PKCS#11): tested with SoftHSM only; no real device was tested yet. ARC keys stay software keys. [HSM on bare metal](hsm-bare-metal.md)
- On EL10 fresh installs on AlmaLinux 10, Rocky Linux 10 and RHEL 10; Rocky Linux and RHEL 10 are not yet tested on a real host and have no OVAL security advisories yet (the CVE watch says so). The release upgrade from AlmaLinux 9 to 10 runs with the signed EL10 repository since 6.0.0.6 (AlmaLinux only). [Release upgrade](release-upgrade.md)
- In a cluster, the send limits count across the nodes with up to half a minute of delay; while the master is away each node holds them at 1/N.
- Single sign-on (OIDC) is not yet tested against a live provider; the ARC seal after content disarm not yet against an outside ARC checker.
- Uplink failover for outgoing mail only; incoming mail follows the MX records.
- PDF files (reports, hardening report): Chinese and Japanese need the package google-droid-sans-fonts (recommended, installed by default), else they become `?`. Korean becomes `?`: Droid Sans Fallback has only a few Hangul syllables, and the Korean fonts of EL9 and EL10 (Noto Sans CJK) have CFF outlines, which the PDF writer does not embed. Arabic and Hebrew use Noto Sans Arabic and Noto Sans Hebrew where installed (recommended; on EL9 the Arabic one is in CRB), else DejaVu Sans. Right-to-left text follows the Unicode bidirectional algorithm; Arabic uses the joined forms of Unicode (presentation forms, lam-alef ligatures), not the ligatures of the font (OpenType GSUB), and marks are centred over or under their letter at the height the font gives, not at the anchors of the font (GPOS). A right-to-left paragraph starts at the left margin. Complex scripts such as Devanagari or Thai are not shaped.
- Perl comes at runtime only with MariaDB and rspamd, which need it themselves.

Changes and known limits per release: [CHANGELOG.md](../CHANGELOG.md).
