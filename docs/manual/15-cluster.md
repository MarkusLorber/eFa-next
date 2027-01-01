# 15. Cluster and offline operation

*System › Cluster & offline*.

![Cluster & offline](../images/manual/cluster.png)

## Cluster

One master, any number of nodes. What is set on the master applies to all nodes.

| Mode | Settings | When the master is down |
|---|---|---|
| single host | not in a cluster (default) | – |
| `master-client` | only on the master; a node refuses a change and shows "Managed by …" | the nodes filter on with the last settings |
| `ha` | on every node: a node hands the change to the master, which runs it and hands it to all | the nodes filter on; changes wait until the master is back |

In `ha` the master runs a change of a node as the login that made it, with its rights and scope (6.0.0.11). It takes that login
only with its own ticket, which a node gets when the login signs in there with its password. A change by root on the console of
a node, by single sign-on or from a node older than 6.0.0.11 is refused: make it on the master.

Set it up:

```bash
# on the master
sudo efactl cluster-init --name mx-01 --mode ha --confirm yes
sudo efactl cluster-token
# on each node, with the token and the CA fingerprint of cluster-token
sudo efactl cluster-join-check --master mx-01.example.com:8460   # checks first, the token stays valid
sudo efactl cluster-join --master mx-01.example.com:8460 --name mx-02 --address 192.0.2.12 --ca_fingerprint <fingerprint>
sudo efactl cluster-join-preview        # what the settings of the master replace here (a waiting node may only look, take part or leave)
sudo efactl cluster-activate --understood yes --confirm yes   # backup, then the settings of the master
```

The nodes follow the journal of the master over mutual TLS (port 8460), each with its own key. Shared: the eFa-next settings,
rspamd rules, DKIM and ARC keys, the Postfix tables, the users, groups and scoped settings, and the Fail2Ban bans. Each host
keeps its identity: host name, addresses, TLS certificates, SSH host keys; firewall, network, update, backup and Wazuh always act
on their own host. Values for one node only go into `/etc/eFa/local.d/`.

*Cluster: all nodes* shows the mail log, quarantine and queue of all nodes and acts on a mail of any node.

Users see the held mail of all nodes in the portal (6.0.0.7), for one hour after a login with the password: the master checks that password itself and signs a ticket; with a passkey, single sign-on or a digest link the portal shows the held mail of its own node, and digest links work on every node (tickets for passkey and single sign-on: a later version). Another node asks only for a named login with that ticket, never for a super admin, and never releases a virus; super admins and the release of a virus work on the web interface of the node that holds the mail.
The fuzzy store is shared (6.0.0.7): the nodes read it and send what they learn to the master over the mutual TLS of the
cluster; only the master writes it. An account held as taken over (over a send limit) is held on every node within half a
minute, and a release made later wins everywhere. While the master is away, each node counts only its own mail and holds
the send limits at 1/N (N the nodes of the cluster); the dashboard says so.
`efactl cluster-status` shows each node and how far it is behind, `cluster-resync` takes all settings anew, `cluster-mx-check`
checks the MX records. When the master is gone for good, `cluster-promote` makes a node the master of a new cluster.

The second MX can use this host as its DNS resolver (chapter 10).

**Staged updates:** in a cluster every install is staged (6.0.0.6.7): the master updates one node at a time, the first node
installs in the maintenance window, the master waits a health window (`efactl cluster-update-set --mode on --window 2`), then the
next follows, the master last; an unhealthy node stops the rollout. The update settings are those of the master, also for the
operating system; chapter 14, *Updates in a cluster*.
Details: [cluster.md](../cluster.md).

## Operation without internet

- **A local mirror:** `efactl update-mirror-set --url https://mirror.example.lan/el9` takes updates only from a copy of the
  eFa-next repository. The signature is checked exactly as with the repository itself.
- **Signed bundles** for a network without any connection: `offline-bundle-make` on a host with internet packs the packages of
  the newest release, the ClamAV signatures and the threat feed maps into one file signed with its own key; the isolated host
  trusts that key once (`offline-trust-set`) and applies the file (`offline-bundle-apply`).

Details: [offline.md](../offline.md).

Next: [Migration from eFa 5](16-migration.md) · Back: [Manual](README.md)
