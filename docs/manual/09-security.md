# 9. Security and security standards

The pages *Security & privacy › Security standards*, *Security & privacy › Security* and *Security & privacy › Firewall*.

## Security standards

*Security standards* (super admins only, with a fresh second factor) applies and checks recognised standards:

| Standard | What applying it sets |
|---|---|
| BSI TR-02102-2 (TLS) | TLS profile `bsi` |
| BSI TR-02102-1 (key lengths) | nothing: existing keys are reported, not replaced |
| BSI TR-02102-4 (SSH) | SSH profile `bsi` (ECDSA host keys only: clients see a new host key; mlkem768x25519 as a deliberate deviation, sntrup761x25519 where sshd has no ML-KEM), with the automatic way back after 10 minutes |
| BSI TR-03116-4 (TLS in federal agencies) | TLS profile `bsi` |
| BSI TR-03108 (secure mail transport) | TLS profile `bsi`, DANE for outgoing mail |
| RFC 9325 (BCP 195) | TLS profile `rfc9325` (or `bsi` if set now) |
| Mozilla modern | web interface TLS 1.3 only; port 587 stays at TLS 1.2 |
| Mozilla intermediate | TLS profile `rfc9325` |
| NIST SP 800-52 Rev. 2 | TLS profile `rfc9325` |
| CIS AlmaLinux OS 9/10 (sshd, sysctl, crypto policy) | SSH profile `bsi`, kernel hardening |

![Security standards](../images/manual/standards.png)

How it works:

1. **Choose** one or more standards. A **preview** shows each setting with its value now and after, and the warnings.
   Nothing changes yet.
2. **Apply.** Of the chosen standards the strictest value of each setting is applied, never below the limit of eFa-next and
   never weaker than now. A rollback point and an audit entry are written first.
3. **Back** to the settings before with *Security standards: back to the settings before*.
4. **Check.** Daily and on demand every standard, chosen or not, is checked against the settings in effect: *fulfilled*,
   *over-fulfilled*, *not fulfilled* or *needs DNS records or a mailbox*, with the reason of each finding. The result is on the
   dashboard and in the PDF of the hardening report.

```bash
sudo efactl standards-set --select "bsi-02102-2 moz-modern"            # preview
sudo efactl standards-set --select "bsi-02102-2 moz-modern" --apply yes  # apply (add --confirm yes with warnings)
sudo efactl standards-check
sudo efactl standards-rollback
```

Port 25 stays opportunistic (TLS when the sender offers it) unless *Require TLS on port 25* is chosen on purpose. eFa-next keeps
X25519 and the quantum-safe hybrid X25519MLKEM768 and reports them as a deviation where a standard does not list them yet.
Details and the table of deviations: [tls-profiles.md](../tls-profiles.md#security-standards-choose-apply-check).
The hardening report shows per service whether it offers the hybrid (web, mail, SSH, cluster, provisioning API); mail cannot yet
with the Postfix of EL9 and EL10 ([tls-profiles.md](../tls-profiles.md#post-quantum-hybrid-key-exchange)).

### The hardening wizard

The page starts with the wizard **Harden this server** (super admins; *Security* links to it as *Hardening wizard*), in six steps:

1. **Standards:** tick the standards, prefilled with the choice in effect, each with the state of the last check.
2. **Port 25:** keep it opportunistic (recommended, RFC 3207) or require TLS, with the number of sessions without TLS in the
   last 7 days.
3. **Operating system:** per item its state and *harden* or *leave*, preselected where a chosen standard asks for it: SSH
   profile BSI, kernel settings, auditd, chronyd, sshd options after CIS, password hashing, rights of `/etc/shadow`, crypto
   policy, firewall guard. Hints only, never automatic: SELinux enforcing, OS updates, new host keys. Foreign services and open
   ports are listed, never stopped.
4. **eFa-next:** the own switches (service sandbox, login lockout, strict audit, password breach check, TLS minimum, DANE,
   automatic updates and more) with their state.
5. **Preview:** every change (setting, now, after, why), the warnings, and what the wizard does not change (certificate key,
   DKIM key length, DNS records, root login).
6. **Check and apply:** password and 2FA code once, one rollback point for everything, then the new check per standard. If the
   SSH profile changed: log in again by SSH within 10 minutes and confirm, or it goes back by itself.

Only stricter, never weaker; `PermitRootLogin` is not set here (root login through SSH is always off, see below). `efactl os-harden-status` and
`os-harden-set` do the operating system items on the console.

## Service sandbox (systemd)

The third-party daemons get a systemd sandbox: a read-only system with only the folders each daemon writes, no /home, an own
/tmp, read-only kernel tunables and control groups.

| Mode | Sandboxed | Set by |
|---|---|---|
| `default` | rspamd, clamd, freshclam, Unbound | a new install and a migration from eFa 5 |
| `on` | the same plus Redis (Valkey on EL10) and nginx | the admin, on purpose |
| `off` | none | the admin; the dashboard then shows a hint |

```bash
sudo efactl service-harden --mode default
sudo efactl service-harden-status
```

Each unit is restarted with its sandbox and must stay up for 10 seconds; one that does not runs without it again, and the
event says so. An update keeps the mode that was set. Postfix and MariaDB never get a sandbox.

## TLS profiles

*Security › TLS profile* chooses the TLS settings of all services at once: **bsi** (default), **rfc9325**, **mozilla-modern**
or **custom**. The lower limit holds for every profile and cannot be lowered: TLS 1.2 or 1.3 only, ECDHE, AEAD ciphers.

## Admin access

*Security › Admin access*:

- **Root login through SSH:** always off from eFa-next 6.0.0.8 (`00-efa-root.conf`: `PermitRootLogin no`), also for the SSH
  keys of root. Log in as an admin with sudo rights; root keeps the console. On an upgrade root login stays on until another
  admin with full sudo rights has logged in through SSH successfully at least once (the journal of sshd, wtmp or lastlog shows it), so a forgotten
  password never locks you out: the dashboard is red until then and names the admin to log in as once; the check after the
  next package change then switches it off (or `sudo efactl ssh-root-set --mode off --confirm yes` at once).
- **Web allowlist:** only these networks reach SSH and the web interface. A change reverts after 5 minutes unless you confirm
  it, so a mistake does not lock you out.
- **Fail2Ban**, the **admin address** for notifications, single sign-on to the rspamd web interface, web hardening.

![Admin access: root login through SSH](../images/manual/root-ssh.png)

On an upgrade, until the other admin has logged in once:

![Red notice on the dashboard](../images/manual/root-ssh-notice.png)

## Firewall

*Security › Firewall* shows and changes the open ports. Every change waits for *Confirm* and is taken back after 5 minutes
without it (`efactl firewall-confirm`, `firewall-revert`). The **firewall guard** checks regularly that the rules are still as
set; the **firewall test** checks the ports and SMTP, optionally through an outside probe address of your own.

![Security](../images/manual/sec.png)

## Findings of the security self check: solve or ignore

Each finding of the self check (*Security › State of this server*, in Expert also on the card *Security self check*) has the
button **Solve or ignore**. It opens a small wizard over the page:

- **Solve it** (where eFa-next has a wizard for that kind of finding): it asks how, shows exactly what will change, and applies it
  with one call after your password and 2FA code. The check of that finding runs again at once and says whether it is clean.
  - *Interface in a zone that lets everything in* (`trusted`): the interface moves into a zone such as `public`. eFa-next keeps
    its own ports (mail, web, SSH) and the cluster port for the other nodes open; you tick what else that listens now stays
    reachable, optionally only from chosen networks. Like every firewall change it is taken back after 5 minutes unless you
    keep it (*Keep the change* in the wizard, or *Confirm* in the firewall banner).
  - *Port open to the network* (it listens, and the firewall lets it in from everywhere): allow it only from chosen networks,
    close it in the firewall, or name the service as not part of eFa-next with a comment
    (`/etc/eFa/security-check.d/local.conf`). A foreign service is never stopped or removed. If a range or a firewall service
    opens more ports than this one, the wizard names it and changes nothing: split it in the firewall first.
  - *Rules in a zone that no traffic reaches*: move an interface into that zone, take the addresses of its drop and reject
    rules into the eFa-next blocklist `own` (which works for every interface), or remove the rules; the zone file is copied to
    `/var/lib/eFa/firewall-zone-backup` first. There is never a firewall reload.
  - *clamd/freshclam not in antivirus_t* and *missing SELinux policy package* (EL10): install the package if it is
    missing, label the programs and the virus database again, then restart what runs in that domain. If a service does not come
    up, the wizard says so.
  - *Signing key of eFa 5*: removed only when no package of eFa 5 is left.
  - Other findings (TLS, SSH, updates, certificate, relay): *Open the setting* leads to the card that changes it.
- **Ignore for a while** (7, 30 or 90 days) or **Ignore for good**, each with a reason (at least 5 characters). An ignored finding
  counts nowhere (level, dashboard, banner, admin mail) and is listed under *Ignored* with reason, time and who, with *Show
  again*. The tile *Security check* of the dashboard says how many findings are ignored and how many of them are problems. An
  ignore never hides what is new or worse: a warning that became a problem, a new advisory for the same package or another
  service that is down shows again, and when a temporary ignore ends, a problem is mailed again. Ignoring a *problem* for good,
  or anything for good on other nodes, asks your password and 2FA code; an API token cannot do it. Ignores are stored per host in
  `/etc/eFa/security-ignore.json` (in the backup and in the settings export, part `security`; kept by updates).

![The wizard of a finding: solve or ignore](../images/manual/secfix-start.png)

![What will change, before anything is applied](../images/manual/secfix-preview.png)

Every change goes into the audit log (`efactl security-ignore`, `security-fix`; super admins solve, `settings.edit` may ignore).
With four eyes on, solving a finding waits for a second admin. A firewall change that is taken back brings its finding back.

**Cluster**: on the master, *Findings of all nodes* lists the findings of every node, loaded after the page; the same finding on
several nodes is one row with its nodes, unreachable nodes are named. The wizard there applies *on this node*, *on node X* or *on
all nodes with this finding*: the master first, then node by node in the background, each node with its own way back. The
master keeps a firewall change of a node only after it reached that node again over the cluster channel; a node that fails
stops nothing else. Ignores for all nodes are stored on each node that has the finding. Nodes take these jobs only from their
master (mutual TLS, a job that is used once) and name the admin of the master in their audit log. A node shows its own findings
only.

## More on the Security page

| Card | What it does |
|---|---|
| Attack alert | last result and sensitivity of the attack check (chapter 4) |
| Address harvesting | bans senders that try many unknown recipients within some minutes |
| Failed logins | lockout after failed logins at the web interface, the portal, the API and port 587 |
| Admin idle timeout | admin sessions end after 5, 10, 15, 30 or 60 idle minutes (default 60; the user portal keeps 60). Longer asks your password again |
| Security self check | checks the host daily; optionally new passwords against known data breaches (Have I Been Pwned, k-anonymity: only a hash prefix leaves the host) |
| CVE watch | matches the installed packages against published vulnerabilities |
| Configuration history | every change with old and new value; *Undo* takes one back |
| Four eyes | chosen changes need the approval of a second admin |
| Milter health | watches the milters and what happens to mail when one is down |
| Setup variant | guided or manual, Re-Setup, the console 2FA (chapter 2, 3) |
| Security minimum | the lower limits that no setting goes below, and their check |
| SSH profile | the SSH algorithms (`bsi`), with the automatic way back after 10 minutes |
| Hardening report | the state of all hardening switches, also as PDF (`/hardening.pdf`) |

All changes from the web and the console go into the audit log (*Users › Audit log*).

## File check without Wazuh

*File check: on or off* on the page Privacy & Compliance (`efactl fim-set --mode on`, off by default) keeps a baseline of
/etc/eFa, /etc/postfix, /etc/rspamd/local.d and /etc/nginx: SHA-256, size and time of every file, signed with the backup key
of this host. Before every change through efactl (web interface, console, timers) the files are compared with it, and after
the change the baseline is renewed: only a change outside efactl counts, such as an editor or another program. The check
before a change trusts size and time; once a day every file is hashed again. A change outside efactl raises the event
`config_file_changed` (Wazuh rule 108200) and stays under *File check: status* until an admin accepts it
(`efactl fim-accept --file <path>` or `all`). The package setup renews the baseline at the end of an update; an update through eFa-next (automatic or *Update system*) is checked before dnf runs, an update by hand with dnf is not. A new run of the setup wizard changes files outside efactl: accept them
afterwards. With the Wazuh agent, its file integrity monitoring (rule 108050) watches the same folders as well.

## Security policy

How vulnerabilities are reported and handled, which versions get fixes, and the advisories: [SECURITY.md](../../SECURITY.md).
The design behind it: [security-model.md](../security-model.md) and [SECURITY-DESIGN.md](../SECURITY-DESIGN.md).

Next: [Network, DNS and certificate](10-network-dns.md) · Back: [Manual](README.md)
