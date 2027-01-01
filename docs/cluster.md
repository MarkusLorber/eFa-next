# Cluster

One master, any number of nodes. What is set on the master applies to all nodes, automatically.

## Modes

| Mode | Settings | When the master is down |
|---|---|---|
| Single host | not in a cluster (default) | – |
| `master-client` | only on the master; a client refuses a change and shows "Managed by &lt;master&gt;" | the clients filter on with the last settings |
| `ha` | on every node: a node hands the change to the master, which runs it and hands it to all; the order of the master decides, so the last change wins, each one in the audit log of the master with the node and user; the master runs it as that login, with its rights and scope, and takes the login only with its own ticket (6.0.0.11) | the nodes filter on with the last settings; changes wait until the master is back |

In both modes bans, the overview of mail log, queues and quarantine, and the actions on a mail of a node go through the master; in
`ha` a node shows them too. Set the mode with `efactl cluster-init --mode ha` or later on the master:

```
efactl cluster-mode-set --mode ha --confirm yes
```

Each node sees the new mode within a minute and takes all settings anew (`cluster-resync`).

## Setting up

On the master:

```
efactl cluster-init --name mx-01 --mode ha --node 192.0.2.12 --confirm yes
efactl cluster-token --node 192.0.2.12
```

`--node` opens the cluster port 8460 of the master for that node only (6.0.0.7): one firewalld rich rule per address, at
runtime and permanent, without a reload. Give it at `cluster-init` for the first node or at `cluster-token` for each further
one. `cluster-join` opens the port of the node for its master only; `cluster-node-remove` and `cluster-leave` close the rules
again. Without `--node` the port stays as it is, and you open it yourself.

The token is shown once and valid for 30 minutes. On each node, with the token and the CA fingerprint of `cluster-token`
(the token is read from the prompt, never from an argument):

```
efactl cluster-join-check --master mx-01.example.org:8460
efactl cluster-join --master mx-01.example.org:8460 --name mx-02 --address 192.0.2.12 --ca_fingerprint <fingerprint>
efactl cluster-join-preview
efactl cluster-activate --understood yes --confirm yes
efactl cluster-join-status
```

`cluster-join-check` checks port 8460 to the master, the token (the master answers only to a valid token and does not use it
up), the same eFa-next version, the platform (EL9 or EL10: a mix is a note, no refusal, see below), the time, maintenance mode and a release upgrade;
`cluster-join` does the same checks again and refuses when one fails. The node then waits (pending): the master sends it no
traffic and it takes no settings yet. The master answers a waiting node only for the preview, the comparison of its hashes,
`cluster-activate` and `cluster-leave`; every other request of it gets 403. `cluster-join-preview` lists what the settings of the master replace;
`cluster-activate` makes a backup first (no settings without it), lets the master reach the node on its port, then takes the
settings. `cluster-leave` on a waiting node removes it on the master too. The first master is chosen on purpose on its host (`--confirm yes`): its admin logins, users, passwords and 2FA count for
every node; on joining, those of the node are replaced (the preview lists them, `--understood yes` confirms that), and whoever
had an account only on the node loses that access. The way back in stays root on the console (`efactl admin-password`). A
waiting node gets only a manifest of the master's settings (names, paths, hashes, sizes), never their content or a secret;
the full settings follow its confirmation. All of it is for super admins only, and the web
interface (*Cluster & offline*, card *Set up a cluster*) asks for the password and 2FA code for each step.

**EL9 and EL10 in one cluster.** A cluster of EL9 and EL10 nodes was tested for setup, join, sync and the login lockout (an
EL9 master with an EL10 node): each node takes the settings of the master as its own platform needs them. Run it like this only
for a while, during the release upgrade from EL9 to EL10 one node at a time (see [release-upgrade.md](release-upgrade.md)), and
keep every node on the same eFa-next version: `cluster-join` refuses another version, and a node of another release series
takes no settings of the master until it is updated.

Joining takes a snapshot of the master once. After that the node follows the journal of the master over mutual TLS (port 8460).

## What is shared

- The eFa settings in `/etc/eFa` (except the files of the host below), rspamd `local.d` and `override.d`, DKIM and ARC keys.
- The Postfix tables: access, helo_access, sender_canonical, transport, relay domains, header checks and the other rule tables.
- The rule parts of `main.cf` and the eFa-next services in `master.cf`.
- The content rules (`/etc/efa-web/content.json`), the users, groups, roles and scoped settings.
- Bans of Fail2Ban, in both directions. Protected networks are never banned.
- The sending limits (A1, 8g): every half minute each node reports to the master how many recipients and which target domains
  each sender, sender domain and tenant had in the running hour, and takes the counts of all other nodes back into its Redis.
  A sender whose mail is spread over the nodes is counted as one: the limit holds for the cluster, at most half a minute late.
  A target domain reached through two nodes counts once (up to 150 target domains per sender and node are sent by name). A
  report older than two minutes no longer counts; while the master is not reached, each node counts only its own mail, as
  without a cluster. Which senders are held stays per node: each node holds a sender over the limit when it next sends there.

## Downloads only on the master (6.0.0.6)

Download-only data is fetched by the master alone; the nodes never download it themselves. In 6.0.0.6 this covers the
ClamAV signatures of Sanesecurity, URLhaus, InterServer and SecuriteInfo (the job of the Sanesecurity signatures).

- **Master:** the job runs as on a single host (with the limits of the SecuriteInfo tier). After each round it lists the files
  with size and SHA-256 in `/var/lib/eFa/cluster-manifest.json` (root, 0600) and, when something changed, writes one entry
  into the cluster journal. The manifest has file names, sizes and hashes only: no address, no account ID, no key.
- **Transfer:** a node takes the entry within half a minute and fetches the files it lacks from the master over the cluster
  port with mutual TLS (`GET /v1/manifest`, `GET /v1/file?kind=clamav&name=...`). The master serves only names of its current
  manifest, plain names in the signature folder, regular files and no links; other requests and members without a
  certificate of the cluster are refused. After its start a node asks once for what it lacks.
- **Node:** a file is swapped in only when its size and SHA-256 match the manifest and clamscan loads it; it is written next
  to the others and replaced atomically, then clamd reloads. A failed file keeps the old one. Files the master no longer
  lists go. The page says "Signatures from the master, last received <time>", or "waiting for the master" until the first
  complete transfer; the dashboard names a node that waits or whose last transfer failed. The download settings of
  SecuriteInfo (tier, URLs, account ID) are set on the master only.
- **Also from the master:** the RDAP list of IANA (BEC, young domains), the lookalike domains of crt.sh (only the master asks
  crt.sh for the own names), the exploited list of EUVD (CVE watch) and the threat feeds (the four rspamd maps). A map is
  checked line by line, a JSON file must load; the files are replaced atomically and rspamd reads them as on the master.
  The cards of a node say "From the master, last received <time>" or "waiting for the master". OVAL and the signed CVE feed
  of eFa-next stay on each host.
- **IP blocklists:** only the master fetches the feeds. A node gets the lists (public addresses and networks only, checked
  line by line) and loads them into its own table `efa_block` in one nft transaction, as the master does; the firewall
  itself stays on each host and is never reloaded. If nft refuses, the loaded lists stay.
- **Official ClamAV databases:** while the master answers, a node stops and disables freshclam (marked in
  `/var/lib/eFa/freshclam-off-in-cluster`) and gets `main`, `daily` and `bytecode` (`.cvd`/`.cld`) from the master, each
  checked by clamscan before it is swapped in; clamd reloads as before. The master tells the nodes within half a minute
  after freshclam changed a file. An official database is removed on a node only when the master has it in its other form.
  In fallback, after leaving the cluster or as master, freshclam runs again, but only if eFa-next had turned it off.
  Transfers run on their own, so the poll of the journal goes on; a failed one is tried again every ten minutes.
- **Master out of reach:** after a grace time per source (`SYNC_SOURCES` in efactl: twice the interval, at least two hours)
  a node downloads the public sources itself, with the same code and the same checks as the master, and the dashboard says
  "Master not reachable since <time>: this node downloads the public sources itself". Never SecuriteInfo or threat feeds of
  kind STIX or MISP (they may need a key): their last files stay. Once the master answers again the node stops, takes the
  files of the master at once and notes it in the audit log, as it noted the start.
- **Lookalike alerts once:** while the master answers, only the master asks crt.sh and mails the admins. A node in fallback
  notes what it finds (with the time) and shows it on its dashboard, but sends nothing. After a day without the master the
  first node of the list the master last handed on (`/v1/manifest`) sends the alerts alone; the nodes cannot reach each
  other (each knows only the certificate of the master), so if that node is down too the findings stay on the dashboards.
  Back with the master, a node hands its findings to it (`POST /v1/lookalike`); the master keeps them and alerts once per
  domain, only for domains it did not know and no node had sent.
  Timeline of a master outage: for the first two days (the grace time of crt.sh) no node asks crt.sh, so there are no new
  findings and no mail; the lookalike map of the master stays in use. From then on the nodes ask crt.sh themselves and show
  new findings on their dashboards; the first warning mail comes from the first node of the list, so about two days after
  the master went away.
- **Keys:** the API keys of threat feeds stay on the master too: `feed-set` goes into the journal without them, and the
  upgrade removes them from older journal entries and from the nodes.

## What stays on each host

Only the identity of the host: host name and HELO name, own addresses and `inet_interfaces`, certificates and keys of TLS, the cluster role, the machine ID, the SSH host keys and session secrets. Firewall, network, update, backup and Wazuh commands always run on their own host only.

A shared Postfix table that names the master (for example `helo_access` with the own host name) names the node on the node: the snapshot replaces the host name of the master with the host name of the node.

## Values for one node only

A value that must differ on one node goes into `/etc/eFa/local.d/`. Nothing in that folder is shared, and a resync does not touch it.

- `/etc/eFa/local.d/content.json`: placed over the shared content settings, key by key. Example, the address of the checked links on this node:

```
{"links": {"base": "https://mx-02.example.org/l"}}
```

The node applies it after each snapshot and after each change of the content settings from the master.

## When the master is gone

The nodes go on filtering with the last settings and count sending limits on their own; each one shows "Cluster master … not reachable since …" on its dashboard. No node
takes over by itself: with two nodes, both would become master. When the master is gone for good:

1. On one node: `efactl cluster-promote --confirm yes`. It checks three times that the old master does not answer, keeps its old
   cluster folder, and becomes the master of a new cluster with a new CA of its own (the CA key stays in one place).
2. On each other node: `efactl cluster-leave --confirm yes`, then `efactl cluster-join` with a token of the new master.
3. The old master, once it is back: `efactl cluster-leave --confirm yes` before it joins the new master. Until then it sees itself as
   master of a cluster without nodes.

## Security

TLS 1.3 with mutual certificates between the nodes, an own key per node, the certificate of each peer pinned, the journal
encrypted with AES-256-GCM on the master, no shared secret. Details in [security-model.md](security-model.md#cluster-own-key-per-host).

## Checking and repairing

- `efactl cluster-status` on the master: each node, whether it answers, how far it is behind, and its failed entries.
- `efactl cluster-resync` on a node: takes all shared settings of the master anew. Failed entries that the snapshot covers are closed.
- `efactl cluster-mx-check`: whether the MX records of the own domains point to the nodes.
- `efactl cluster-unban --address <ip>`: lifts a ban on all nodes.

## Staged updates (O2)

`efactl cluster-update-set --mode on --window 2 [--first node1]` on the master staggers the eFa-next updates of the cluster:

1. The nodes no longer install updates by themselves. The master switches this on each node (`update-staged-set`).
2. In the maintenance window of the master, the first node installs the update.
3. The master waits the health window (1, 2 or 4 hours). The node must answer, show the new version and report no service down.
4. Then the next node installs, one by one. The master installs last.
5. A node that is not healthy within the window (at least 2 hours) stops the rollout. The other nodes keep their version, and
   the admins get a mail and the event `cluster_update_stopped`. After the check, `cluster-update-set --mode on` starts the
   rollout again with the next window.

The master goes one step on with its hourly update job. Off by default.

## Held mail of the users on all nodes (6.0.0.7)

A held mail stays on the node that took it; nothing is copied between nodes. Still the users' quarantine is one for the whole
cluster:

- **Portal and web interface** list the held mail of all nodes, on whichever node they run. Each mail carries the name of its
  node in its ID (`mx-02:17`). Release, ask an admin, delete, allow or block the sender and the headers and text go to the node
  that holds the mail.
- **The node that holds a mail checks the rights itself.** It gets only the login name, loads that login from its own users
  table and applies its own permissions; a filter of the asking node is never taken over.
- **The master does not take a login on the word of a node** (security review 2026-11-24). When a user logs in with the
  password on a node, the master checks the same password and 2FA code itself and signs a ticket for that login and that node
  (one hour). A node asks the master for the held mail of a login only with that ticket. Without one (a login by passkey,
  single sign-on or digest link, or after the hour) the portal shows the held mail of the own node, and digest links still
  work by their token. No node makes a login because another node names it. Tickets for logins by passkey or single sign-on
  are planned for a later version (decision of 2026-11-24).
- **Links in a digest** start with the name of the node that made them and work on every node: the node that opens the link asks
  the node that made it.
- **One digest per user.** Only the master sends digests, with the held mail of all nodes. A node hands its lines to the master and
  marks them as sent at once, so no mail is in two digests, also not when the master comes back after a break. While the master
  is away no digest goes out; the held mail waits for the next digest of the master.
- **A node that does not answer** within 3 seconds (6 seconds through the master) is named above the list ("Not reachable now"),
  the others are shown. Its held mail waits there until the node is back.

How it travels: the master asks every node at the same time over the cluster connection (`/v1/uq`, mutual TLS); a client asks
its master, which asks the nodes. Only the master asks the nodes; a node that was asked asks no one. Without a cluster nothing
changes.

What another node may ask for is limited: a request always names a login (only a digest link comes with its own token
instead), never a super admin (super admins work on the web interface of the node that holds the mail), and a virus is
released only on the web interface of its own node. The audit line names the asking node and the login
(`cluster node mx-02 (a@example.com)`). The list of a login is kept 30 seconds (web interface and portal); any form clears it.

## Limits

The mail queue stays on the node that took the mail. For admins the master shows and acts on all nodes (`cluster-quarantine`,
`cluster-queue`, `cluster-mail-action`). While the master is away, the digests wait.
