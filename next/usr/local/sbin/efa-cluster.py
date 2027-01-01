#!/usr/bin/python3
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
# SPDX-License-Identifier: AGPL-3.0-or-later
"""eFa-next cluster service (9): HTTPS on the cluster port, only TLS 1.2+ with certificates on both sides from the CA of the master.
Without a certificate only two requests are open: the CA (public anyway) and, on the master, the join with a one-time token.
Every other request needs the certificate of a known member: the master of a client, a node of the master.

    efa-cluster.py [--port N]     EFA_ETC moves the folder of the cluster files (a second node on one host)
"""
import base64
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import syslog
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

for _folder in ('/usr/lib/eFa/python', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'lib', 'eFa', 'python')):
    if os.path.isdir(_folder) and _folder not in sys.path:
        sys.path.insert(0, _folder)
import efa_cluster  # noqa: E402
import efa_redis  # noqa: E402

ETC = os.environ.get('EFA_ETC', '/etc')
BASE = efa_cluster.folder(ETC)
MAX_BODY = 64 * 1024
RATES_BODY = 4 * 1024 * 1024
# F1: mails for the shared fuzzy store, a few per request (each at most 1 MB, base64).
FUZZY_BATCH = 4
FUZZY_BODY = 6 * 1024 * 1024
FUZZY_TEACH_LIST = 'efa:share:fuzzy'
FUZZY_SHARED_FLAG = 13
JOIN_TRIES = 10  # per address and minute
CONTACT_SECONDS = 300  # how often a client notes that its master answered, for the line on every page
HEALTH_SECONDS = 60  # how often the master asks its nodes, for its dashboard (the page itself never calls a node)
MX_SECONDS = 900  # how often the master checks the MX records of the domains for that card
PRECHECK_TOTAL = 30  # checks before a join per minute from all addresses together
FETCH_SECONDS = 30
STATUS_SECONDS = 4  # efactl status for /v1/status: below the 5 s of the master's poll and of efactl cluster-status
# Handshake and request of one connection: snapshots and journals of the master are larger.
CONNECTION_SECONDS = 120
# What the master may run on a node, for the view over all nodes (9c): mail log, quarantine, queue, and their actions.
MASTER_RUNS = {'maillog-search', 'quarantine-list', 'quarantine-show', 'quarantine-release', 'quarantine-delete',
               'queue-list', 'queue-show', 'queue-action', 'status', 'cve-watch-status', 'update-install', 'update-staged-set', 'update-staged-run',
               'update-staged-rollback',  # the urgent rollout (Hans 2026-12-08): eFa-next back on the node it stopped at; only its own job
               'ssh-profile-status',  # read only: whether a node confirmed its SSH profile after the hardening of the cluster
               'security-status'}  # read only: the findings of the security self check for the view of the master
ARG_CHARS = set('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@._-:+ ')
JOURNAL_PAGE = 200
# 6.0.0.7: the quarantine of the users over all nodes. Any member may ask about held mail; the login comes along, and efactl
# loads it here and checks its rights itself. Only the master collects the lines of the digests.
UQ_RUNS = {'uq-list', 'uq-show', 'uq-content', 'uq-release', 'uq-request', 'uq-delete', 'uq-sender', 'uq-link-view', 'uq-link-use'}
UQ_MASTER_ONLY = {'uq-digest-claim'}
UQ_LINKS = {'uq-link-view', 'uq-link-use'}
UQ_LOGIN = re.compile(r'[A-Za-z0-9@._+][A-Za-z0-9@._+-]{0,99}')
UQ_TOKEN = re.compile(r'[a-z0-9-]{1,40}\.[A-Za-z0-9_-]{20,100}')
EFACTL = os.environ.get('EFA_EFACTL', '/usr/sbin/efactl')


class Throttle:
    def __init__(self):
        self.lock, self.seen = threading.Lock(), {}

    def allow(self, who, now=None, most=JOIN_TRIES):
        now = time.time() if now is None else now
        with self.lock:
            recent = [moment for moment in self.seen.get(who, []) if now - moment < 60]
            recent.append(now)
            self.seen[who] = recent
            return len(recent) <= most


def member(state, fingerprint):
    """Whose certificate it is: the master for a client, a node for the master; None for anyone else."""
    if state.get('role') == 'master':
        return next((name for name, node in state.get('nodes', {}).items() if node.get('fingerprint') == fingerprint), None)
    master = state.get('master', {})
    return 'master' if master.get('fingerprint') == fingerprint else None


# Security review 2026-11-24 (F5): a node that joined and waits for its admin (pending) may only look at what it would take and
# then take part or go: the preview (GET), the comparison of its own hashes (POST /v1/preview), activate and leave. Every other
# request of a pending node gets 403, in one place for all routes (also those added later, such as /v1/shared and /v1/uq).
PENDING_ALLOWED = {('GET', '/v1/ca'), ('GET', '/v1/preview'), ('POST', '/v1/preview'), ('POST', '/v1/activate'), ('POST', '/v1/leave')}


def pending_refused(state, who, method, path):
    """True when the peer is a pending node of this master and the request is not one PENDING_ALLOWED lets through."""
    if state.get('role') != 'master' or not who or who == 'master':
        return False
    if not (state.get('nodes', {}).get(who) or {}).get('pending'):
        return False
    return (method, path.split('?', 1)[0]) not in PENDING_ALLOWED


def join(state, body, now=None):
    """A node joins with a one-time token: its request is signed and it is listed. Returns the answer and the changed state."""
    now = time.time() if now is None else now
    tokens = {key: until for key, until in state.get('tokens', {}).items() if until > now}
    key = efa_cluster.token_hash(str(body.get('token', '')))
    name = str(body.get('name', ''))
    if key not in tokens:
        raise PermissionError('unknown or expired token')
    if not efa_cluster.valid_name(name) or name in state.get('nodes', {}) or name == state.get('name'):
        raise ValueError('name: small letters, digits and dashes, not taken yet')
    # 6.0.0.6.6: nodes of one release series only; EL9 and EL10 may mix (the node makes the Postfix values fit its platform).
    problem = efa_cluster.version_problem(efa_cluster.own_version(), str(body.get('version', '')), 'the node', strict=True)
    if problem:
        raise ValueError(problem)
    cert = efa_cluster.sign(BASE, str(body.get('csr', '')), name)
    del tokens[key]
    nodes = dict(state.get('nodes', {}))
    # Pending until the admin of the node saw what it takes over and confirmed (/v1/activate): no traffic to it before.
    nodes[name] = {'host': str(body.get('host', ''))[:255], 'port': int(body.get('port', efa_cluster.PORT)),
                   'fingerprint': efa_cluster.fingerprint_pem(cert), 'joined': time.strftime('%Y-%m-%d %H:%M:%S'),
                   'version': str(body.get('version', ''))[:40], 'platform': str(body.get('platform', ''))[:20],
                   # Its host names (myhostname, certificate): the MX check knows the node by them behind NAT or split DNS.
                   'names': [item for item in (str(entry).lower()[:253] for entry in (body.get('names') or [])[:20])
                             if re.fullmatch(r'[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+', item)], 'pending': True}
    with open(os.path.join(BASE, 'ca.crt')) as f:
        ca = f.read()
    with open(os.path.join(BASE, 'node.crt')) as f:
        master_fingerprint = efa_cluster.fingerprint_pem(f.read())
    return ({'cert': cert, 'ca': ca, 'master': state.get('name'), 'master_fingerprint': master_fingerprint, 'mode': state.get('mode', 'master-client'),
             'version': efa_cluster.own_version(), 'platform': efa_cluster.own_platform()}, {**state, 'tokens': tokens, 'nodes': nodes})


BREAKGLASS_NODE_EVENTS = ('login-ok', 'login-failed', 'refused-network', 'locked-out', 'web-ok', 'web-failed')


def node_alarm_text(who, body):
    """The line the master notes for a node's alarm: only known events, the source and service cleaned."""
    if body.get('event') not in BREAKGLASS_NODE_EVENTS:
        return None
    source = re.sub(r'[^A-Za-z0-9.:/_-]', '', str(body.get('source', '')))[:64] or 'unknown'
    service = re.sub(r'[^a-z-]', '', str(body.get('service', '')))[:16]
    return f"node {who}: break-glass admin {body['event']} ({service} from {source})"


def take_job(body, kind, now=None):
    """A job of the cluster (a step of a node, later the master's), checked and noted in the store of seen ids on disk."""
    with Handler.lock:
        try:
            with open(efa_cluster.seen_jobs_file(ETC)) as f:
                seen = json.load(f)
        except (OSError, ValueError):
            seen = {}
        problem = efa_cluster.job_problem(body, kind, seen, now=now)
        if problem is None:
            path = efa_cluster.seen_jobs_file(ETC)
            fd = os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as f:
                json.dump(seen, f)
            os.replace(path + '.new', path)
    return problem


def precheck(state, body, now=None, run=subprocess.run):
    """Before a join (cluster wizard): is the token valid? It is not used up. Then only what the node compares: the
    eFa-next version, the platform and the time; no host names, no settings. With one login name (user): whether it exists
    here, yes or no; one name per call, under the limits of this check."""
    now = time.time() if now is None else now
    if state.get('tokens', {}).get(efa_cluster.token_hash(str(body.get('token', ''))), 0) <= now:
        raise PermissionError('unknown or expired token')
    answer = {'version': efa_cluster.efa_version(), 'platform': efa_cluster.own_platform(), 'time': int(now)}
    user = body.get('user')
    if isinstance(user, str) and re.fullmatch(r'@admin|[A-Za-z0-9._@+-]{1,64}', user):
        done = run([EFACTL, '--client', 'cluster-node', 'cluster-user-exists', '--name', user], capture_output=True, text=True, timeout=30,
                   env={**os.environ, 'EFA_ETC': ETC})
        try:
            answer['user_exists'] = json.loads(done.stdout).get('exists') is True
        except (ValueError, AttributeError):
            answer['user_exists'] = False
    return answer


def audit_refusal(source, reason, run=subprocess.run):
    """A refused check before a join into the audit log of eFa-next, with its source; in the background."""
    line = [EFACTL, 'audit-note', '--action', 'cluster_precheck_refused', '--object', f'{source}: {reason}'[:200], '--result', 'refused']
    threading.Thread(target=run, args=(line,), kwargs={'capture_output': True, 'timeout': 30, 'env': {**os.environ, 'EFA_ETC': ETC}},
                     daemon=True).start()


def journal_after(seq, entries=None):
    """The entries of the master after a number, at most a page."""
    entries = efa_cluster.journal_read(BASE) if entries is None else entries
    return [entry for entry in entries if entry['seq'] > seq][:JOURNAL_PAGE]


def confirm(state, name, seq):
    """A node confirms what it applied; returns the changed state and the number all nodes have, for the scrub."""
    nodes = dict(state.get('nodes', {}))
    nodes[name] = {**nodes[name], 'applied': max(int(nodes[name].get('applied', 0)), int(seq))}
    # A pending node takes the snapshot when it is confirmed: it does not hold the scrub of the journal back.
    taking_part = [int(node.get('applied', 0)) for node in nodes.values() if not node.get('pending')]
    return {**state, 'nodes': nodes}, min(taking_part, default=int(seq))


def below(relative, etc=None):
    """A path of the journal below the /etc of this node; nothing outside it, whatever the entry says."""
    etc = os.path.realpath(etc or ETC)
    path = os.path.realpath(os.path.join(etc, relative))
    if not path.startswith(etc + os.sep):
        raise ValueError(f'a path outside {etc}: {relative}')
    return path


def command_line(entry):
    line = [EFACTL, entry['command']]
    for name, value in sorted(entry.get('args', {}).items()):
        line += [f'--{name}', str(value)]
    return line


def apply(entry, run=subprocess.run):
    """One entry on a client: the command with its secrets on stdin, or the files (a mirrored folder loses what the master no
    longer has) and the command after them. Returns an error text, or None."""
    env = {**os.environ, 'EFA_ETC': ETC, 'EFA_CLUSTER_REPLAY': '1'}
    if entry['type'] == 'command' and entry['command'] == 'cluster-sync-apply':
        # 6.0.0.6: large signature files must not hold up the poll of the journal: the transfer runs on its own.
        subprocess.Popen(command_line(entry), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, start_new_session=True)
        return None
    if entry['type'] == 'command':
        done = run(command_line(entry), input=''.join(secret + '\n' for secret in entry.get('secrets', [])), capture_output=True,
                   text=True, timeout=600, env=env)
        return None if done.returncode == 0 else (done.stdout or done.stderr)[-300:]
    keep, settings = set(), False
    for item in entry['files']:
        path = below(item['path'])
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path + '.new', 'wb') as f:
            f.write(base64.b64decode(item['data']))
        os.chmod(path + '.new', item['mode'])
        if os.path.exists(path):
            # 6.0.0.6.6.1: the owner of the file here stays (a service reads it with its group), as in snapshot_apply of efactl.
            owner = os.stat(path)
            os.chown(path + '.new', owner.st_uid, owner.st_gid)
        os.replace(path + '.new', path)
        keep.add(path)
        settings = settings or (os.path.dirname(path) == os.path.join(os.path.realpath(ETC), 'eFa') and path.endswith('.json'))
    healed = None
    if settings:
        # A settings file below /etc/eFa, new here or left root:root: the owner, group and mode of the table of efactl.
        done = run([EFACTL, 'conf-modes-heal'], capture_output=True, text=True, timeout=120, env=env)
        healed = None if done.returncode == 0 else 'conf-modes-heal: ' + (done.stdout or done.stderr)[-250:]
    for top in entry.get('mirror', []):
        for root, _dirs, names in os.walk(below(top)):
            for name in names:
                if os.path.join(root, name) not in keep:
                    os.remove(os.path.join(root, name))
    if entry.get('then'):
        done = run([EFACTL, entry['then']], capture_output=True, text=True, timeout=300, env=env)
        return healed if done.returncode == 0 else (done.stdout or done.stderr)[-300:]
    return healed


def protected_networks(state):
    """Relay networks, the firewall allowlist, the admin networks of the web allowlist and the nodes: never banned through it."""
    networks = []
    for path, key in ((os.path.join(ETC, 'eFa', 'outbound.json'), 'networks'), (os.path.join(ETC, 'eFa', 'firewall.json'), 'allowlist')):
        try:
            with open(path) as f:
                networks += json.load(f).get(key, [])
        except (OSError, ValueError):
            pass
    try:
        # Hans 2026-11-18: the admin networks of the web allowlist (while it is on) are never banned, here neither.
        with open(os.path.join(ETC, 'eFa', 'web-allowlist.json')) as f:
            networks += efa_cluster.admin_exempt_networks(json.load(f))
    except (OSError, ValueError):
        pass
    networks += [node.get('host', '') for node in state.get('nodes', {}).values()] + [state.get('master', {}).get('host', '')]
    return [item for item in networks if item]


def apply_bans(bans, state, banned=None, unbanned=()):
    """The bans of the cluster that this node lacks, banned here, and the addresses an admin unbanned, unbanned here.
    Returns how many were banned."""
    have = efa_cluster.f2b_banned() if banned is None else banned
    held = {address for _jail, address in have}
    for address in sorted(set(unbanned) & held):
        efa_cluster.f2b_unban(address)
    networks, count = protected_networks(state), 0
    for address in sorted({item['address'] for item in bans} - held):
        # CL-RECIDIVE: in the jail of the cluster (every port, not counted by recidive); an address banned here already stays as it is.
        if not efa_cluster.protected(address, networks):
            efa_cluster.f2b_ban(efa_cluster.SHARED_JAIL, address)
            count += 1
    return count


def share_bans(state):
    """Every half minute: the master takes its own bans into the table; a client reports its bans and takes those of the others."""
    own = {(jail, address) for jail, address in efa_cluster.f2b_banned()
           if jail != efa_cluster.SHARED_JAIL and not efa_cluster.protected(address, protected_networks(state))}
    if state.get('role') == 'master':
        with Handler.lock:
            state = efa_cluster.read_state(ETC)
            state['bans'] = efa_cluster.merge_bans(state.get('bans', {}), own, state['name'], unbanned=state.get('unbans', {}))
            efa_cluster.write_state(state, ETC)
        apply_bans(list(state['bans'].values()), state, unbanned=live_unbans(state))
    elif state.get('role') == 'client':
        master = state['master']
        answer = efa_cluster.call(BASE, master['host'], master['port'], '/v1/bans', {'bans': sorted(own)}, timeout=30)
        apply_bans(answer.get('bans', []), state, unbanned=answer.get('unbans', []))


def share_rates(state, call=None, now=None):
    """8g, every half minute: the own send counts of the hour to the master, the counts of the other nodes into the own Redis.
    The master keeps the reports in memory only: they are absolute and come again within half a minute."""
    call, now = call or efa_redis.call, time.time() if now is None else now
    hour = int(now // 3600)
    own = efa_cluster.rate_report(call, hour)
    if state.get('role') == 'master':
        with Handler.lock:
            Handler.rates = efa_cluster.merge_rates(Handler.rates, state['name'], hour, own, now)
            peers = efa_cluster.peer_rates(Handler.rates, state['name'], hour, now)
        size = len(efa_cluster.active_nodes(state)) + 1
    elif state.get('role') == 'client':
        master = state['master']
        try:
            answer = efa_cluster.call(BASE, master['host'], master['port'], '/v1/rates', {'hour': hour, 'rates': own}, timeout=30)
        except (OSError, ValueError):
            # P7-8: the master away, each node counts its own mail only: the limits then hold at 1/N here.
            efa_cluster.alone_mark(call, alone=True)
            raise
        peers, size = answer.get('rates', {}), answer.get('nodes')
    else:
        return 0
    efa_cluster.alone_mark(call, size if isinstance(size, int) and 0 < size < 1000 else None)
    return efa_cluster.rate_apply(call, hour, peers)


def fuzzy_mails(body):
    """F1: the mails a node sent for the shared fuzzy store: bytes, each at most 1 MB, at most FUZZY_BATCH; [] for anything else."""
    found = []
    for item in (body.get('mails') if isinstance(body, dict) and isinstance(body.get('mails'), list) else [])[:FUZZY_BATCH]:
        try:
            raw = base64.b64decode(item, validate=True) if isinstance(item, str) else b''
        except ValueError:
            continue
        if 0 < len(raw) <= 1024 * 1024:
            found.append(raw)
    return found


def fuzzy_add_local(mails, run=subprocess.run):
    """F1, on the master: each mail into the shared store through the own rspamd (loopback, encrypted); how many it took."""
    taken = 0
    for raw in mails:
        done = run(['rspamc', '-f', str(FUZZY_SHARED_FLAG), '-w', '10', 'fuzzy_add'], input=raw, capture_output=True, timeout=60)
        taken += done.returncode == 0
    return taken


def share_fuzzy(state, call=None, run=subprocess.run, ask=None):
    """F1, every half minute: what this host taught the shared fuzzy store: on the master added here, on a node handed to the
    master over mutual TLS. A failure keeps them for the next round."""
    if state.get('role') not in ('master', 'client') or state.get('pending'):
        return 0
    call = call or efa_redis.call
    lines = call([('LRANGE', FUZZY_TEACH_LIST, 0, FUZZY_BATCH - 1)])[0] or []
    if not lines:
        return 0
    if state['role'] == 'master':
        taken = fuzzy_add_local(fuzzy_mails({'mails': [str(line) for line in lines]}), run)
    else:
        master = state['master']
        ask = ask or (lambda body: efa_cluster.call(BASE, master['host'], master['port'], '/v1/fuzzy', body, timeout=60))
        taken = int(ask({'mails': [str(line) for line in lines]}).get('taken', 0))
    call([('LTRIM', FUZZY_TEACH_LIST, len(lines), -1)])
    return taken


def share_keys(state, memo, call=None):
    """P7-7, every half minute: the new keys of the shared store of this node to the master, those of the other nodes back.
    Master down: the keys stay in the list and go with the next round; each node works with its own meanwhile."""
    call = call or efa_redis.call
    own, taken = efa_cluster.shared_take(call)
    if state.get('role') == 'master':
        with Handler.lock:
            Handler.shared, Handler.shared_seq = efa_cluster.shared_merge(Handler.shared, Handler.shared_seq, state['name'], own)
        efa_cluster.shared_drop(call, taken)
        return 0
    if state.get('role') != 'client':
        return 0
    master = state['master']
    answer = efa_cluster.call(BASE, master['host'], master['port'], '/v1/shared', {'after': memo.get('shared_after', 0), 'keys': own}, timeout=30)
    efa_cluster.shared_drop(call, taken)
    memo['shared_after'] = int(answer.get('seq', 0))
    return efa_cluster.shared_apply(call, answer.get('keys', []))


def live_unbans(state):
    return [address for address, until in state.get('unbans', {}).items() if until > time.time()]


def sync_pull(popen=subprocess.Popen):
    """6.0.0.6, a client after its start, after the master is back, and again while a transfer failed: the download-only files
    of the master it lacks. Started on its own, so the poll of the journal goes on."""
    popen([EFACTL, 'cluster-sync-pull'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
          env={**os.environ, 'EFA_ETC': ETC}, start_new_session=True)


SYNC_RETRY_SECONDS = 600
SYNC_RECEIVED = '/var/lib/eFa/cluster-received.json'


def sync_failed():
    """True if the last transfer of a kind failed: then the node asks again every ten minutes."""
    try:
        with open(SYNC_RECEIVED) as f:
            received = json.load(f)
    except (OSError, ValueError):
        return False
    return any(isinstance(item, dict) and item.get('errors') and item.get('files') for name, item in received.items() if name != 'fallback')


def sync_signature(dirs=None):
    """On the master: name, size and time of the files in the folders of the kinds, to notice a change (freshclam) cheaply."""
    found = []
    for kind, folder in sorted((dirs or efa_cluster.SYNC_DIRS).items()):
        try:
            for name in sorted(os.listdir(folder)):
                info = os.stat(os.path.join(folder, name))
                found.append((kind, name, info.st_size, info.st_mtime_ns))
        except OSError:
            continue
    return found


FOLLOW_ROUND = {'at': 0}  # the heartbeat of the follow loop: when it finished its last round (in /v1/status)


def follow():
    """Every half minute: the bans of the cluster; on a client the new entries of the master, applied in order. A failed one is
    noted and skipped. A fault of one round never ends the loop (2026-11-19: on a node the loop ended without a word at entry 86
    and the node took no change of the master for a day while the service still ran): it goes to the log, the next round
    tries again."""
    memo = {'pulled': False, 'retry_at': 0, 'seen': None, 'polled': 0}
    while True:
        time.sleep(FETCH_SECONDS)
        try:
            follow_step(memo)
        except Exception as err:  # noqa: BLE001  any fault: logged, the loop goes on
            syslog.syslog(syslog.LOG_ERR, f'efa-cluster follow round failed, next try in {FETCH_SECONDS} s: {type(err).__name__}: {str(err)[:300]}')
        FOLLOW_ROUND['at'] = int(time.time())


def follow_step(memo):
    """One round of follow()."""
    state = efa_cluster.read_state(ETC)
    if state.get('role') == 'master' and time.time() - memo['polled'] > HEALTH_SECONDS:
        memo['polled'] = time.time()
        try:
            poll_health(state)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as err:
            syslog.syslog(syslog.LOG_WARNING, f'efa-cluster health of the nodes not written: {err}')
    if state.get('role') == 'master':
        # A change in a folder of the kinds (freshclam, a job): the manifest anew and, if it changed, a journal entry.
        now_seen = sync_signature()
        if memo['seen'] is not None and now_seen != memo['seen']:
            subprocess.run([EFACTL, 'cluster-sync-publish'], capture_output=True, text=True, timeout=600, env={**os.environ, 'EFA_ETC': ETC})
        memo['seen'] = now_seen
    try:
        share_bans(state)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as err:
        syslog.syslog(syslog.LOG_WARNING, f'efa-cluster bans not shared: {err}')
    try:
        share_rates(state)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as err:
        # Each node then counts its own mail only, as without a cluster.
        syslog.syslog(syslog.LOG_WARNING, f'efa-cluster send counts not shared: {err}')
    try:
        share_fuzzy(state)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as err:
        syslog.syslog(syslog.LOG_WARNING, f'efa-cluster shared fuzzy store not taught: {err}')
    try:
        share_keys(state, memo)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as err:
        # P7-7: each node works with its own keys meanwhile (the reply hashes of G7-10).
        syslog.syslog(syslog.LOG_WARNING, f'efa-cluster shared store not reached: {err}')
    if state.get('role') != 'client':
        return
    master = state['master']
    try:
        reply = efa_cluster.call(BASE, master['host'], master['port'], f"/v1/journal?after={state.get('applied', 0)}", timeout=30)
        entries = reply['entries']
    except (OSError, ValueError, KeyError) as err:
        syslog.syslog(syslog.LOG_WARNING, f'efa-cluster master not reached: {err}')
        # 9g-b: since when, for the dashboard; a node never takes over by itself (two nodes would both become master).
        if not state.get('master_down_since'):
            state['master_down_since'] = int(time.time())
            efa_cluster.write_state(state, ETC)
        return
    if state.get('master_down_since'):
        state.pop('master_down_since')
        efa_cluster.write_state(state, ETC)
        memo['pulled'] = False  # 6.0.0.6: the master is back: its files replace what the node fetched itself meanwhile
    # 6.0.0.6.6: entries of a master of another release series are not applied (they may name what this node lacks).
    problem = efa_cluster.version_problem(efa_cluster.own_version(), reply.get('version', ''))
    if problem != state.get('version_problem', ''):
        state['version_problem'] = problem
        efa_cluster.write_state(state, ETC)
        if problem:
            syslog.syslog(syslog.LOG_ERR, f'efa-cluster: journal not followed: {problem}')
    if problem:
        return
    if time.time() - (efa_cluster.read_view(ETC).get('contact') or 0) > CONTACT_SECONDS:
        efa_cluster.write_view(state, ETC, contact=time.time())  # the line on every page: the master answers
    if not memo['pulled'] or (time.time() > memo['retry_at'] and sync_failed()):
        memo['pulled'], memo['retry_at'] = True, time.time() + SYNC_RETRY_SECONDS
        sync_pull()
    # 9g: a new mode of the master: all settings anew, then the journal from there.
    if reply.get('mode') in ('master-client', 'ha') and reply['mode'] != state.get('mode', 'master-client'):
        state['mode'] = reply['mode']
        efa_cluster.write_state(state, ETC)
        done = subprocess.run([EFACTL, 'cluster-resync'], capture_output=True, text=True, timeout=600, env={**os.environ, 'EFA_ETC': ETC})
        syslog.syslog(syslog.LOG_NOTICE, f"efa-cluster mode {reply['mode']}: resync {'done' if done.returncode == 0 else 'failed'}")
        return
    for entry in entries:
        try:
            error = apply(entry)
        except Exception as err:  # noqa: BLE001  a time limit, a bad path or file of one entry: noted and skipped like a failed command
            error = f'{type(err).__name__}: {str(err)[:250]}'
        state = efa_cluster.read_state(ETC)
        state['applied'] = entry['seq']
        if error:
            state.setdefault('failed', []).append({'seq': entry['seq'], 'command': entry.get('command') or entry.get('then'), 'error': error})
            state['failed'] = state['failed'][-20:]
            syslog.syslog(syslog.LOG_ERR, f"efa-cluster entry {entry['seq']} failed: {error}")
        efa_cluster.write_state(state, ETC)
    if entries:
        try:
            efa_cluster.call(BASE, master['host'], master['port'], '/v1/ack', {'seq': entries[-1]['seq']}, timeout=30)
        except (OSError, ValueError) as err:
            syslog.syslog(syslog.LOG_WARNING, f'efa-cluster confirm failed: {err}')


def read_manifest():
    try:
        with open(efa_cluster.SYNC_MANIFEST) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def sync_file(role, who, path):
    """(None, manifest) for /v1/manifest, (open file, size) for /v1/file?kind=..&name=..: only on the master, only for its nodes."""
    if role != 'master' or who in (None, 'master'):
        raise PermissionError('only a node of this master fetches its files')
    if path == '/v1/manifest':
        # The names of the nodes too: after a day without the master the first of them alone sends the lookalike alerts.
        nodes = efa_cluster.read_state(ETC).get('nodes', {})
        # 6.0.0.6.7: their addresses and certificates too, so a node without its master asks the others whether they update.
        peers = {name: {'host': node.get('host'), 'port': node.get('port'), 'fingerprint': node.get('fingerprint')}
                 for name, node in nodes.items() if not node.get('pending')}
        return None, {'kinds': read_manifest().get('kinds', {}), 'nodes': sorted(nodes), 'peers': peers}
    query = urllib.parse.parse_qs(path.split('?', 1)[1], keep_blank_values=True)
    kind, name = query.get('kind', [''])[0], query.get('name', [''])[0]
    if len(query.get('kind', [])) != 1 or len(query.get('name', [])) != 1 or kind not in efa_cluster.SYNC_DIRS:
        raise PermissionError('not a file of the manifest')
    return efa_cluster.served_file(read_manifest(), kind, name, efa_cluster.SYNC_DIRS[kind])


def run_for_master(body, run=subprocess.run):
    """One command of the master's list on this node, as the master: the answer of efactl as JSON."""
    command, args = str(body.get('command', '')), body.get('args', {})
    if command not in MASTER_RUNS or not isinstance(args, dict):
        raise PermissionError('not a command the master may run here')
    line = [EFACTL, '--client', 'cluster-master', command]
    for name, value in sorted(args.items()):
        value = str(value)
        if not name.isidentifier() or len(value) > 200 or not set(value) <= ARG_CHARS:
            raise ValueError(f'argument {name} not allowed')
        line.append(f'--{name}={value}')  # audit 2026-12-31: a value that starts with - stays a value
    done = run(line, capture_output=True, text=True, timeout=120, env={**os.environ, 'EFA_ETC': ETC})
    try:
        return json.loads(done.stdout)
    except ValueError:
        return {'error': (done.stderr or done.stdout)[-300:]}


def forwarded_line(body, who, key=None, now=None):
    """The efactl call for a change a node hands on in HA mode. efactl itself refuses commands that are not shared.
    V2 (audit 2026-12-31): the change runs as the login that made it on the node (--as), with its rights and scope checked here
    again; the master takes that login only with its own ticket (F4), never on the word of the node. Without a login efactl
    takes no change (only reads and the jobs of the timers)."""
    command, args = str(body.get('command', '')), body.get('args', {})
    login, limit = str(body.get('as', '') or ''), str(body.get('limit_tenant', '') or '')
    if not re.fullmatch(r'[a-z0-9][a-z0-9-]{1,40}', command) or not isinstance(args, dict) or not isinstance(body.get('stdin', ''), str) \
            or (login and not UQ_LOGIN.fullmatch(login)) or (limit and not limit.isdigit()):
        raise ValueError('not a command')
    if login and not efa_cluster.ticket_ok(uq_ticket_key() if key is None else key, body.get('ticket'), login, who, now):
        raise PermissionError('a ticket of the master is needed for this login (log in with the password again)')
    line = [EFACTL, *([f'--as={login}'] if login else []), *([f'--limit-tenant={limit}'] if limit else []),
            '--client', f'cluster-node {who} ({str(body.get("user", ""))[:60]})', command]
    for name, value in sorted(args.items()):
        value = str(value)
        if not name.isidentifier() or len(value) > 4000 or '\x00' in value:
            raise ValueError(f'argument {name} not allowed')
        line.append(f'--{name}={value}')  # audit 2026-12-31: a value that starts with - stays a value
    return line


def run_forwarded(body, who, run=subprocess.run):
    done = run(forwarded_line(body, who), input=body.get('stdin', ''), capture_output=True, text=True, timeout=170,
               env={**os.environ, 'EFA_ETC': ETC, 'EFA_CLUSTER_FORWARDED': who})
    try:
        return json.loads(done.stdout)
    except ValueError:
        return {'error': (done.stderr or done.stdout).strip()[-300:] or 'no answer'}


UQ_TICKET_KEY = os.path.join(BASE, 'uq-ticket.key')


def uq_ticket_key(path=None):
    """The key of the tickets, made once on the master (0600 root); b'' where there is none and none can be made."""
    path = path or UQ_TICKET_KEY
    try:
        with open(path, 'rb') as f:
            key = f.read()
        if len(key) == 32:
            return key
    except OSError:
        pass
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError:
        return b''
    key = os.urandom(32)
    with os.fdopen(fd, 'wb') as f:
        f.write(key)
    return key


def uq_ticket(body, who, run=subprocess.run, key=None):
    """F4, on the master: a ticket for a login whose password (and 2FA code) the master checked itself; PermissionError otherwise."""
    login, password, code = str(body.get('login', '')), body.get('password', ''), body.get('code', '')
    if not UQ_LOGIN.fullmatch(login) or not isinstance(password, str) or not isinstance(code, str) or not password or len(password) > 1000 \
            or len(code) > 20 or '\n' in password + code:
        raise ValueError('bad request')
    done = run([EFACTL, f'--client=cluster-{who}', 'user-verify', f'--username={login}'], input=f'{password}\n{code}\n\n',
               capture_output=True, text=True, timeout=60, env={**os.environ, 'EFA_ETC': ETC})
    try:
        answer = json.loads(done.stdout) if done.returncode == 0 else {}
    except ValueError:
        answer = {}
    if str(answer.get('username', '')).lower() != login.lower():
        raise PermissionError('login not confirmed by the master')
    return {'ticket': efa_cluster.ticket_make(key if key is not None else uq_ticket_key(), login, who), 'seconds': efa_cluster.TICKET_SECONDS}


def uq_line(body, who, state, key=None, now=None):
    """The efactl call for held mail of the cluster, and its environment. 'cluster' (only on the master, asked by a node) also
    asks the other nodes; 'local' only this one."""
    command, args, mode = str(body.get('command', '')), body.get('args', {}), body.get('mode')
    login, limit, token = str(body.get('as', '')), str(body.get('limit_tenant', '')), body.get('token', '')
    if command not in UQ_RUNS | UQ_MASTER_ONLY or (command in UQ_MASTER_ONLY and who != 'master'):
        raise PermissionError('not a command of the quarantine of the cluster')
    if mode not in ('local', 'cluster') or (mode == 'cluster' and (state.get('role') != 'master' or who == 'master' or command in UQ_MASTER_ONLY)):
        raise PermissionError('only the master asks the other nodes')
    if not isinstance(args, dict) or (login and not UQ_LOGIN.fullmatch(login)) or (limit and not limit.isdigit()) or \
            not isinstance(token, str) or (token and not UQ_TOKEN.fullmatch(token)):
        raise ValueError('bad request')
    line = [EFACTL, *([f'--as={login}'] if login else []), *([f'--limit-tenant={limit}'] if limit else []), f'--client=cluster-{who}', command]
    for name, value in sorted(args.items()):
        value = str(value)
        if not name.isidentifier() or len(value) > 400 or '\x00' in value or '\n' in value:
            raise ValueError(f'argument {name} not allowed')
        line.append(f'--{name}={value}')
    if not login and command not in UQ_MASTER_ONLY and not (command in UQ_LINKS and token):
        raise PermissionError('a login is needed')  # R7-2: without --as efactl would act as root; a link has its token
    if login and who != 'master' and not efa_cluster.ticket_ok(uq_ticket_key() if key is None else key, body.get('ticket'), login, who, now):
        # F4: the master does not take the login a node names on its word; a link (token, no login) needs no ticket.
        raise PermissionError('a ticket of the master is needed for this login (log in with the password again)')
    return line, {'EFA_CLUSTER_UQ': who, **({'EFA_UQ_LOCAL': '1'} if mode == 'local' else {})}


def run_uq(body, who, run=subprocess.run):
    line, extra = uq_line(body, who, efa_cluster.read_state(ETC))
    token = body.get('token', '')
    done = run(line, input=token + '\n' if token else '', capture_output=True, text=True, timeout=60, env={**os.environ, 'EFA_ETC': ETC, **extra})
    try:
        return json.loads(done.stdout)
    except ValueError:
        return {'error': (done.stderr or done.stdout).strip()[-300:] or 'no answer'}


def poll_health(state, call=None, mx=None, now=None):
    """The master: every node asked once (5 s each), the MX check now and then; the result for the dashboard card."""
    now = time.time() if now is None else now
    call = call or (lambda node: efa_cluster.call(BASE, node['host'], node['port'], '/v1/status', timeout=5))
    answers = {}
    for name, node in state.get('nodes', {}).items():
        if node.get('pending'):  # a node that joined and waits for its admin (6.0.0.6.7): not asked
            continue
        try:
            answers[name] = call(node)
        except (OSError, ValueError) as err:
            answers[name] = err
    before = {}
    try:
        with open(efa_cluster.health_file(ETC)) as f:
            before = json.load(f)
    except (OSError, ValueError):
        pass
    journal = efa_cluster.journal_read(BASE)
    seq = journal[-1]['seq'] if journal else 0
    mx_check = before.get('mx') if isinstance(before.get('mx'), dict) else {}
    if now - (mx_check.get('checked') or 0) > MX_SECONDS:
        found = (mx or run_mx_check)()
        if found is not None:
            mx_check = {'checked': int(now), 'ok': bool(found.get('ok')), 'problems': [str(item.get('text', ''))[:160] for item in found.get('findings', [])
                                                                                    if item.get('level') in ('problem', 'warning')][:5]}
    health = {'written': int(now), 'mode': state.get('mode', 'master-client'), 'name': state.get('name', ''), 'seq': seq,
              'nodes': efa_cluster.health_rows(state, answers, before, seq, now), 'mx': mx_check}
    efa_cluster.write_public(efa_cluster.health_file(ETC), health)
    # A new alarm once (an event, a mail to the admin, the audit log); it ends by itself when the node is back in step.
    was = {row.get('name'): row.get('alarm') for row in before.get('nodes', [])} if isinstance(before.get('nodes'), list) else {}
    for row in health['nodes']:
        if row.get('alarm') and not was.get(row['name']):
            syslog.syslog(syslog.LOG_ERR, f"efa-cluster ALARM node {row['name']}: {row['alarm']}")
            subprocess.run([EFACTL, 'cluster-alarm', '--node', row['name'], '--text', row['alarm']], capture_output=True, text=True, timeout=60,
                           env={**os.environ, 'EFA_ETC': ETC})
    return health


def run_mx_check():
    done = subprocess.run([EFACTL, 'cluster-mx-check'], capture_output=True, text=True, timeout=300, env={**os.environ, 'EFA_ETC': ETC})
    try:
        return json.loads(done.stdout)
    except ValueError:
        return None


def snapshot_of_master():
    done = subprocess.run([EFACTL, '--client', 'cluster-node', 'cluster-snapshot'], capture_output=True, text=True, timeout=300,
                          env={**os.environ, 'EFA_ETC': ETC})
    return json.loads(done.stdout)


def node_status():
    try:
        # Below the 5 s the master waits for this answer (efactl status takes well under a second).
        done = subprocess.run([EFACTL, 'status'], capture_output=True, text=True, timeout=STATUS_SECONDS, env={**os.environ, 'EFA_ETC': ETC})
        status = json.loads(done.stdout)
    except (OSError, subprocess.SubprocessError) as err:
        # 2026-11-19: a busy Fail2Ban held efactl status, and the master's request ended without an answer; the node still
        # answers in time (its heartbeat and its journal place), with the state of its services unknown.
        status = {'status': 'unknown', 'error': f'efactl status: {type(err).__name__}'}
    except ValueError:
        status = {'status': 'unknown', 'error': (done.stderr or done.stdout)[-200:]}
    version = ''
    for path in ('/etc/eFa-next-Version', '/etc/eFa-Version'):  # the old name: nodes of 6.0.0.5.x
        try:
            with open(path) as f:
                version = f.read().strip()
            break
        except OSError:
            continue
    state = efa_cluster.read_state(ETC)
    try:  # whether this node has its own break-glass admin (6.0.0.6.7), for the master's view
        with open('/var/lib/efa-breakglass/state.json') as f:
            breakglass = bool(json.load(f).get('user'))
    except (OSError, ValueError):
        breakglass = False
    system = read_json(os.path.join(ETC, 'eFa', 'update-system.json'))
    return {'breakglass': breakglass, 'status': status.get('status'), 'down': status.get('down', []), 'version': version, 'platform': efa_cluster.own_platform(), 'time': int(time.time()),
            'round': FOLLOW_ROUND['at'],
            'applied': state.get('applied', 0), 'failed': state.get('failed', [])[-5:],
            # 6.0.0.6.7: the step of the staged rollout on this node, and what the update policy would install here
            'update': {'job': system.get('job'), 'state': system.get('state'), 'result': str(system.get('result') or '')[:200]},
            # Hans 2026-12-08: and how far that step is, for the progress bar of the rollout on the master
            'progress': progress_part(read_json(UPDATE_PROGRESS)),
            'os_pending': read_json(UPDATE_PENDING).get('policy_count'), 'busy': update_busy(),
            # Hans 2026-12-31: the security updates of the operating system here, for the urgent rollout of the master
            'os_security': read_json(UPDATE_PENDING).get('security_count'), 'os_security_key': read_json(UPDATE_PENDING).get('security_key') or ''}


UPDATE_PENDING = '/var/lib/eFa/update-pending.json'
UPDATE_PROGRESS = '/var/lib/eFa/update-progress.json'
PROGRESS_KEYS = ('state', 'kind', 'steps', 'step', 'step_started', 'packages', 'verifying', 'started', 'finished')


def progress_part(record):
    """The part of this node's update progress the master needs for its bar (no log line, no result text)."""
    return {key: record[key] for key in PROGRESS_KEYS if key in record} if isinstance(record, dict) else {}
UPDATE_LEASE = '/var/lib/eFa/update-lease.json'
RECEIVED = '/var/lib/eFa/cluster-received.json'


def read_json(path):
    try:
        with open(path) as f:
            value = json.load(f)
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def update_busy(now=None):
    """Whether this node updates now: a system update runs or reboots, or a lease of the rollout holds it."""
    now = time.time() if now is None else now
    return read_json(os.path.join(ETC, 'eFa', 'update-system.json')).get('state') in ('running', 'rebooting') or \
        read_json(UPDATE_LEASE).get('until', 0) > now


def peer_node(fingerprint):
    """A node of the same cluster as the manifest of the master listed it (for /v1/busy alone), or None."""
    peers = read_json(RECEIVED).get('peers', {})
    return next((name for name, peer in peers.items() if isinstance(peer, dict) and fingerprint and peer.get('fingerprint') == fingerprint), None)


class Handler(BaseHTTPRequestHandler):
    throttle = Throttle()
    lock = threading.Lock()
    precheck_refused = 0
    rates = {}
    # P7-7: the ring of the shared store (in memory: the nodes hand their keys on again after a restart of the master).
    shared = []
    shared_seq = 0
    server_version = 'efa-cluster'

    def log_message(self, fmt, *args):
        syslog.syslog(syslog.LOG_INFO, 'efa-cluster ' + (fmt % args)[:300])

    def answer(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def peer(self):
        der = self.connection.getpeercert(binary_form=True)
        return member(efa_cluster.read_state(ETC), efa_cluster.fingerprint_der(der)) if der else None

    def do_GET(self):
        if self.path == '/v1/ca':
            with open(os.path.join(BASE, 'ca.crt')) as f:
                return self.answer(200, {'ca': f.read()})
        who = self.peer()
        if pending_refused(efa_cluster.read_state(ETC), who, 'GET', self.path):
            return self.answer(403, {'error': 'a waiting node gets the preview only, the rest after its confirmation'})
        if self.path == '/v1/busy':
            # 6.0.0.6.7: whether this node updates now, for a peer without its master; only that one answer, nothing else.
            der = self.connection.getpeercert(binary_form=True)
            if who is None and not (der and peer_node(efa_cluster.fingerprint_der(der))):
                return self.answer(403, {'error': 'a certificate of a cluster member is needed'})
            return self.answer(200, {'busy': update_busy()})
        if who is None:
            return self.answer(403, {'error': 'a certificate of a cluster member is needed'})
        if self.path == '/v1/status':
            return self.answer(200, {**node_status(), 'name': efa_cluster.read_state(ETC).get('name')})
        if self.path in ('/v1/snapshot', '/v1/preview') and efa_cluster.read_state(ETC).get('role') == 'master':
            # A node that waits for its admin gets only the preview manifest: no secret, no content (efa_cluster.PREVIEW_NEVER).
            pending = bool(efa_cluster.read_state(ETC).get('nodes', {}).get(who, {}).get('pending'))
            if self.path == '/v1/snapshot' and pending:
                return self.answer(403, {'error': 'a waiting node gets the preview only, the settings after its confirmation'})
            done = subprocess.run([EFACTL, '--client', 'cluster-node', 'cluster-snapshot'], capture_output=True, text=True, timeout=300,
                                  env={**os.environ, 'EFA_ETC': ETC})
            try:
                snapshot = json.loads(done.stdout)
            except ValueError:
                return self.answer(500, {'error': (done.stderr or done.stdout)[-200:]})
            return self.answer(200, efa_cluster.preview_manifest(snapshot) if self.path == '/v1/preview' else snapshot)
        if self.path == '/v1/manifest' or self.path.startswith('/v1/file?'):
            return self.sync_answer(who)
        if self.path.startswith('/v1/journal?after=') and efa_cluster.read_state(ETC).get('role') == 'master':
            after = self.path.split('=', 1)[1]
            return self.answer(200, {'entries': journal_after(int(after) if after.isdigit() else 0),
                                     'mode': efa_cluster.read_state(ETC).get('mode', 'master-client'),
                                     'version': efa_cluster.own_version(), 'platform': efa_cluster.own_platform()})
        return self.answer(404, {'error': 'unknown'})

    def sync_answer(self, who):
        """6.0.0.6: the manifest, or one file of it, for a node of this master; the file streamed as it is on the disk."""
        try:
            fd, size = sync_file(efa_cluster.read_state(ETC).get('role'), who, self.path)
        except PermissionError as err:
            return self.answer(403 if 'node' in str(err) else 404, {'error': str(err)})
        if fd is None:
            return self.answer(200, size)
        with os.fdopen(fd, 'rb') as f:
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Content-Length', str(size))
            self.end_headers()
            shutil.copyfileobj(f, self.wfile, 65536)
        return None

    def do_POST(self):
        if pending_refused(efa_cluster.read_state(ETC), self.peer(), 'POST', self.path):
            return self.answer(403, {'error': 'a waiting node may only compare, take part or leave'})
        value = (self.headers.get('Content-Length') or '0').strip()
        # -1 would read to the end: the join is open without a certificate.
        if not (value.isascii() and value.isdigit()):
            return self.answer(400, {'error': 'bad Content-Length'})
        length = int(value)
        # 8g: the send counts of a node are larger than the other requests; only a member may send that much.
        limit = MAX_BODY
        if self.path in ('/v1/rates', '/v1/shared', '/v1/fuzzy') and self.peer() not in (None, 'master'):
            limit = FUZZY_BODY if self.path == '/v1/fuzzy' else RATES_BODY
        if length > limit:
            return self.answer(413, {'error': 'too large'})
        try:
            body = json.loads(self.rfile.read(length) or b'{}')
        except ValueError:
            return self.answer(400, {'error': 'no JSON'})
        if self.path == '/v1/run':
            if self.peer() != 'master':
                return self.answer(403, {'error': 'only the master runs commands here'})
            try:
                return self.answer(200, run_for_master(body))
            except PermissionError as err:
                return self.answer(403, {'error': str(err)})
            except ValueError as err:
                return self.answer(400, {'error': str(err)})
        if self.path == '/v1/uq-ticket':
            who, state = self.peer(), efa_cluster.read_state(ETC)
            if state.get('role') != 'master' or who in (None, 'master'):
                return self.answer(403, {'error': 'only nodes of this master ask for tickets'})
            if not self.throttle.allow('ticket ' + who, most=30):
                return self.answer(429, {'error': 'too many tries'})
            try:
                return self.answer(200, uq_ticket(body, who))
            except PermissionError as err:
                return self.answer(403, {'error': str(err)})
            except ValueError as err:
                return self.answer(400, {'error': str(err)})
        if self.path == '/v1/uq':
            who = self.peer()
            if who is None:
                return self.answer(403, {'error': 'a certificate of a cluster member is needed'})
            try:
                return self.answer(200, run_uq(body, who))
            except PermissionError as err:
                return self.answer(403, {'error': str(err)})
            except ValueError as err:
                return self.answer(400, {'error': str(err)})
            except subprocess.TimeoutExpired:
                return self.answer(504, {'error': 'no answer in time'})
        if self.path == '/v1/forward':
            who, state = self.peer(), efa_cluster.read_state(ETC)
            if state.get('role') != 'master' or who in (None, 'master') or state.get('mode') != 'ha':
                return self.answer(403, {'error': 'changes from the nodes only in HA mode, on the master'})
            try:
                return self.answer(200, run_forwarded(body, who))
            except PermissionError as err:
                return self.answer(403, {'error': str(err)})
            except ValueError as err:
                return self.answer(400, {'error': str(err)})
        if self.path == '/v1/bans':
            who = self.peer()
            if efa_cluster.read_state(ETC).get('role') != 'master' or who is None or not isinstance(body.get('bans'), list):
                return self.answer(403, {'error': 'only nodes report bans to their master'})
            reported = {(str(item[0]), str(item[1])) for item in body['bans'] if isinstance(item, list) and len(item) == 2}
            with self.lock:
                state = efa_cluster.read_state(ETC)
                state['bans'] = efa_cluster.merge_bans(state.get('bans', {}), reported, who, unbanned=state.get('unbans', {}))
                efa_cluster.write_state(state, ETC)
            return self.answer(200, {'bans': list(state['bans'].values()), 'unbans': live_unbans(state)})
        if self.path == '/v1/lookalike':
            # 6.0.0.6: what a node found alone while the master was away; the master alerts once per domain.
            who, state = self.peer(), efa_cluster.read_state(ETC)
            if state.get('role') != 'master' or who in (None, 'master') or not isinstance(body.get('hits'), list):
                return self.answer(403, {'error': 'only nodes report lookalikes to their master'})
            done = subprocess.run([EFACTL, '--client', 'cluster-node', 'lookalike-report'], input=json.dumps({'hits': body['hits'][:50]}),
                                  capture_output=True, text=True, timeout=120, env={**os.environ, 'EFA_ETC': ETC})
            try:
                return self.answer(200, json.loads(done.stdout))
            except ValueError:
                return self.answer(500, {'error': (done.stderr or done.stdout)[-200:]})
        if self.path == '/v1/rates':
            who, state = self.peer(), efa_cluster.read_state(ETC)
            if state.get('role') != 'master' or who in (None, 'master') or not isinstance(body.get('hour'), int):
                return self.answer(403, {'error': 'only nodes report send counts to their master'})
            with self.lock:
                Handler.rates = efa_cluster.merge_rates(Handler.rates, who, body['hour'], body.get('rates'))
                peers = efa_cluster.peer_rates(Handler.rates, who, body['hour'])
            return self.answer(200, {'rates': peers, 'nodes': len(efa_cluster.active_nodes(state)) + 1})
        if self.path == '/v1/fuzzy':
            # F1: only a node of this master (its certificate), never over UDP by its address.
            who, state = self.peer(), efa_cluster.read_state(ETC)
            if state.get('role') != 'master' or who in (None, 'master'):
                return self.answer(403, {'error': 'only nodes teach the shared fuzzy store of their master'})
            mails = fuzzy_mails(body)
            return self.answer(200, {'taken': fuzzy_add_local(mails)})
        if self.path == '/v1/shared':
            who, state = self.peer(), efa_cluster.read_state(ETC)
            if state.get('role') != 'master' or who in (None, 'master') or not isinstance(body.get('after'), int):
                return self.answer(403, {'error': 'only nodes share keys with their master'})
            keys = efa_cluster.shared_clean(body.get('keys'))
            with self.lock:
                Handler.shared, Handler.shared_seq = efa_cluster.shared_merge(Handler.shared, Handler.shared_seq, who, keys)
                found, seq = efa_cluster.shared_since(Handler.shared, body['after'], who, Handler.shared_seq)
            try:
                efa_cluster.shared_apply(efa_redis.call, keys)
            except OSError as err:
                syslog.syslog(syslog.LOG_WARNING, f'efa-cluster keys of {who} not stored on the master: {err}')
            return self.answer(200, {'keys': found, 'seq': seq})
        if self.path == '/v1/ack':
            who = self.peer()
            state = efa_cluster.read_state(ETC)
            if state.get('role') != 'master' or who is None or not str(body.get('seq', '')).isdigit():
                return self.answer(403, {'error': 'only nodes confirm to their master'})
            with self.lock:
                state, everyone = confirm(efa_cluster.read_state(ETC), who, body['seq'])
                efa_cluster.write_state(state, ETC)
                efa_cluster.journal_scrub(BASE, everyone)
            return self.answer(200, {'confirmed': int(body['seq'])})
        if self.path == '/v1/preview':
            # A node, pending or not: the hashes of its own files and settings; the master answers changed or not, no hash back.
            who, state = self.peer(), efa_cluster.read_state(ETC)
            if state.get('role') != 'master' or who in (None, 'master'):
                return self.answer(403, {'error': 'only a node of this master'})
            try:
                return self.answer(200, efa_cluster.preview_compare(snapshot_of_master(), body))
            except ValueError:
                return self.answer(500, {'error': 'no snapshot'})
        if self.path == '/v1/precheck':
            source = self.client_address[0]
            if not self.throttle.allow('precheck ' + source) or not self.throttle.allow('precheck', most=PRECHECK_TOTAL):
                return self.answer(429, {'error': 'too many tries'})
            state = efa_cluster.read_state(ETC)
            if state.get('role') != 'master':
                return self.answer(404, {'error': 'not a master'})
            try:
                return self.answer(200, precheck(state, body))
            except PermissionError as err:
                with self.lock:
                    Handler.precheck_refused += 1
                    count = Handler.precheck_refused
                syslog.syslog(syslog.LOG_WARNING, f'efa-cluster check before a join refused from {source}: {err} ({count} since the start)')
                audit_refusal(source, str(err))
                return self.answer(403, {'error': str(err)})
        if self.path == '/v1/harden':
            # The CURRENT master only (its fingerprint in the state of this node), a job never seen before; the node checks the
            # values against its own lists (efactl cluster-harden-apply) and applies them itself.
            state = efa_cluster.read_state(ETC)
            if self.peer() != 'master' or state.get('role') != 'client' or state.get('pending') or state.get('mode', 'master-client') not in ('ha', 'master-client'):
                return self.answer(403, {'error': 'only the master of this node, which takes part'})
            problem = take_job(body, 'harden')
            if problem:
                if not self.throttle.allow('job ' + self.client_address[0]):
                    return self.answer(429, {'error': 'too many tries'})
                syslog.syslog(syslog.LOG_WARNING, f'efa-cluster /v1/harden refused: {problem}')
                audit_refusal(self.client_address[0], f'/v1/harden: {problem}')
                return self.answer(409, {'error': problem})
            if not isinstance(body.get('values'), dict):
                return self.answer(400, {'error': 'no values'})
            done = subprocess.run([EFACTL, 'cluster-harden-apply'], input=json.dumps({key: body.get(key) for key in ('values', 'preview', 'ssh')}),
                                  capture_output=True, text=True, timeout=600, env={**os.environ, 'EFA_ETC': ETC})
            try:
                return self.answer(200, json.loads(done.stdout))
            except ValueError:
                return self.answer(200, {'error': (done.stderr or done.stdout)[-300:]})
        if self.path == '/v1/secfix':
            # 2026-12-01: a finding of the security check solved or ignored for all nodes. Like /v1/harden: the current master
            # only, a job never seen before; efactl cluster-secfix-apply checks every value as for its own web interface.
            state = efa_cluster.read_state(ETC)
            if self.peer() != 'master' or state.get('role') != 'client' or state.get('pending') or state.get('mode', 'master-client') not in ('ha', 'master-client'):
                return self.answer(403, {'error': 'only the master of this node, which takes part'})
            problem = take_job(body, 'secfix')
            if problem:
                if not self.throttle.allow('job ' + self.client_address[0]):
                    return self.answer(429, {'error': 'too many tries'})
                syslog.syslog(syslog.LOG_WARNING, f'efa-cluster /v1/secfix refused: {problem}')
                audit_refusal(self.client_address[0], f'/v1/secfix: {problem}')
                return self.answer(409, {'error': problem})
            if body.get('what') not in ('fix', 'ignore', 'confirm') or not isinstance(body.get('values'), dict):
                return self.answer(400, {'error': 'not a job of the security check'})
            done = subprocess.run([EFACTL, 'cluster-secfix-apply'], input=json.dumps({key: body.get(key) for key in ('what', 'values')}),
                                  capture_output=True, text=True, timeout=600, env={**os.environ, 'EFA_ETC': ETC})
            try:
                return self.answer(200, json.loads(done.stdout))
            except ValueError:
                return self.answer(200, {'error': (done.stderr or done.stdout)[-300:]})
        if self.path == '/v1/alarm':
            # A node of this master: a try of its break-glass admin, for the dashboard here. Its cert, a job not seen before.
            who, state = self.peer(), efa_cluster.read_state(ETC)
            if state.get('role') != 'master' or who in (None, 'master'):
                return self.answer(403, {'error': 'only a node of this master'})
            problem = take_job(body, 'alarm')
            if problem:
                return self.answer(409, {'error': problem})
            text = node_alarm_text(who, body)
            if text is None:
                return self.answer(400, {'error': 'not an alarm of a break-glass admin'})
            subprocess.run([EFACTL, 'breakglass-node-alarm'], input=text, capture_output=True, text=True, timeout=30, env={**os.environ, 'EFA_ETC': ETC})
            return self.answer(200, {'noted': True})
        if self.path in ('/v1/activate', '/v1/leave'):
            who, state = self.peer(), efa_cluster.read_state(ETC)
            if state.get('role') != 'master' or who in (None, 'master'):
                return self.answer(403, {'error': 'only a node of this master'})
            problem = take_job(body, self.path[4:])
            if problem:
                if not self.throttle.allow('job ' + self.client_address[0]):
                    return self.answer(429, {'error': 'too many tries'})
                syslog.syslog(syslog.LOG_WARNING, f'efa-cluster {self.path} of {who} refused: {problem}')
                audit_refusal(self.client_address[0], f'{self.path} of {who}: {problem}')
                return self.answer(409, {'error': problem})
        if self.path == '/v1/activate':
            # The pending node, after its admin confirmed: the master reaches it on its port, then it takes part. Again: no change.
            who, state = self.peer(), efa_cluster.read_state(ETC)
            node = state['nodes'][who]
            if node.get('pending'):
                try:
                    efa_cluster.call(BASE, node['host'], node['port'], '/v1/status', timeout=10)
                except (OSError, ValueError) as err:
                    return self.answer(409, {'error': f"the master does not reach this node on {node['host']}:{node['port']}: {err}"[:240]})
                with self.lock:
                    state = efa_cluster.read_state(ETC)
                    state['nodes'][who].pop('pending', None)
                    efa_cluster.write_state(state, ETC)
                syslog.syslog(syslog.LOG_INFO, f'efa-cluster node {who} takes part now')
            return self.answer(200, {'active': who})
        if self.path == '/v1/leave':
            # A pending node whose admin stopped at the preview: the master forgets it (the join used the token up).
            who, state = self.peer(), efa_cluster.read_state(ETC)
            if state.get('role') != 'master' or who in (None, 'master') or not state['nodes'][who].get('pending'):
                return self.answer(403, {'error': 'only a pending node of this master leaves this way'})
            with self.lock:
                state = efa_cluster.read_state(ETC)
                state['nodes'].pop(who, None)
                efa_cluster.write_state(state, ETC)
            syslog.syslog(syslog.LOG_INFO, f'efa-cluster pending node {who} left')
            return self.answer(200, {'removed': who})
        if self.path == '/v1/join':
            if not self.throttle.allow(self.client_address[0]):
                return self.answer(429, {'error': 'too many tries'})
            with self.lock:
                state = efa_cluster.read_state(ETC)
                if state.get('role') != 'master':
                    return self.answer(404, {'error': 'not a master'})
                try:
                    result, changed = join(state, body)
                except PermissionError as err:
                    syslog.syslog(syslog.LOG_WARNING, f'efa-cluster join refused from {self.client_address[0]}: {err}')
                    return self.answer(403, {'error': str(err)})
                except (ValueError, RuntimeError) as err:
                    return self.answer(400, {'error': str(err)[:200]})
                efa_cluster.write_state(changed, ETC)
            syslog.syslog(syslog.LOG_INFO, f'efa-cluster node {body.get("name")} joined from {self.client_address[0]}')
            return self.answer(200, result)
        return self.answer(404, {'error': 'unknown'})


class TLSServer(ThreadingHTTPServer):
    """The TLS handshake of each connection in its own thread and with a time limit, which stays for the request: a client
    that connects and says nothing cannot stop the accept loop, nor keep a thread."""
    ssl_context = None
    # Audit 2026-12-31: the time limit holds for each read, so a client that sends a byte now and then keeps its thread; this
    # many connections per address and in all, the rest is closed at once (no thread, no memory without end).
    per_source, total = 16, 256
    open_count, count_lock = {}, threading.Lock()

    def finish_request(self, request, client_address):
        source = str(client_address[0])
        with self.count_lock:
            if self.open_count.get(source, 0) >= self.per_source or sum(self.open_count.values()) >= self.total:
                return
            self.open_count[source] = self.open_count.get(source, 0) + 1
        try:
            request.settimeout(CONNECTION_SECONDS)
            try:
                connection = self.ssl_context.wrap_socket(request, server_side=True)
            except OSError:  # no TLS, a failed handshake or the time limit
                return
            try:
                self.RequestHandlerClass(connection, client_address, self)
            finally:
                connection.close()
        finally:
            with self.count_lock:
                left = self.open_count.get(source, 1) - 1
                if left > 0:
                    self.open_count[source] = left
                else:
                    self.open_count.pop(source, None)


def main(port):
    syslog.openlog('efa-cluster', 0, syslog.LOG_DAEMON)
    server = TLSServer(('0.0.0.0', port), Handler)
    server.ssl_context = efa_cluster.context(BASE, server=True)
    efa_cluster.drop_old_files(ETC)
    efa_cluster.write_view(efa_cluster.read_state(ETC), ETC)  # a cluster of before this line exists: it shows at once
    threading.Thread(target=follow, daemon=True).start()
    server.serve_forever()


def self_test():
    # Hans 2026-12-08: the progress of a rollout step goes to the master without its log line or result.
    assert progress_part({'state': 'running', 'step': 'os', 'packages': [3, 9], 'line': 'Upgrading x', 'result': 'r', 'pid': 7}) == \
        {'state': 'running', 'step': 'os', 'packages': [3, 9]} and progress_part(None) == {} and progress_part([]) == {}
    # F1 (security review 2026-11-24): the shared fuzzy store learns only over mutual TLS; bad or large mails are dropped.
    ok_mail = base64.b64encode(b'Subject: x\r\n\r\nspam').decode()
    assert fuzzy_mails({'mails': [ok_mail, 'not base64!', 7, base64.b64encode(b'x' * (1024 * 1024 + 1)).decode()]}) == [b'Subject: x\r\n\r\nspam']
    assert fuzzy_mails({'mails': [ok_mail] * 9}) == [b'Subject: x\r\n\r\nspam'] * FUZZY_BATCH and fuzzy_mails('x') == [] and fuzzy_mails({}) == []
    sent, added, trimmed = [], [], []

    class Done:
        returncode = 0
    queue = lambda commands: [[ok_mail] if c[0] == 'LRANGE' else trimmed.append(c) for c in commands]
    assert share_fuzzy({'role': 'client', 'master': {'host': 'm', 'port': 1}}, queue, ask=lambda body: sent.append(body) or {'taken': 1}) == 1
    assert sent == [{'mails': [ok_mail]}] and trimmed == [('LTRIM', FUZZY_TEACH_LIST, 1, -1)]
    assert share_fuzzy({'role': 'master'}, queue, run=lambda *a, **k: added.append(a[0]) or Done()) == 1 and added[0][:3] == ['rspamc', '-f', '13']
    assert share_fuzzy({'role': 'client', 'pending': True, 'master': {}}, queue) == 0 and share_fuzzy({}, queue) == 0
    throttle = Throttle()
    assert all(throttle.allow('a', 100) for _ in range(JOIN_TRIES)) and not throttle.allow('a', 100) and throttle.allow('a', 200)
    state = {'role': 'master', 'name': 'm1', 'nodes': {'mx-2': {'fingerprint': 'AA'}}, 'tokens': {efa_cluster.token_hash('t1'): 1000}}
    assert member(state, 'AA') == 'mx-2' and member(state, 'BB') is None
    # F5 (security review 2026-11-24): a pending node gets 403 on everything but preview, compare, activate and leave.
    waiting = {'role': 'master', 'nodes': {'mx-2': {'fingerprint': 'AA', 'pending': True}, 'mx-3': {'fingerprint': 'CC'}}}
    for method, path in (('GET', '/v1/status'), ('GET', '/v1/snapshot'), ('GET', '/v1/manifest'), ('GET', '/v1/file?x'), ('GET', '/v1/journal?after=0'),
                         ('GET', '/v1/busy'), ('POST', '/v1/shared'), ('POST', '/v1/uq'), ('POST', '/v1/rates'), ('POST', '/v1/bans'), ('POST', '/v1/forward'),
                         ('POST', '/v1/ack'), ('POST', '/v1/lookalike'), ('POST', '/v1/alarm'), ('POST', '/v1/join'), ('POST', '/v1/precheck'), ('POST', '/v1/new')):
        assert pending_refused(waiting, 'mx-2', method, path), (method, path)
    for method, path in (('GET', '/v1/preview'), ('POST', '/v1/preview'), ('POST', '/v1/activate'), ('POST', '/v1/leave'), ('GET', '/v1/ca')):
        assert not pending_refused(waiting, 'mx-2', method, path), (method, path)
    assert not pending_refused(waiting, 'mx-3', 'POST', '/v1/shared') and not pending_refused(waiting, None, 'POST', '/v1/join')
    assert not pending_refused({'role': 'client', 'pending': True}, 'master', 'POST', '/v1/run'), 'on a node: its own state rules'
    src = open(__file__, encoding='utf-8').read()
    assert src.count("\n        if pending_refused(efa_cluster.read_state(ETC), ") == 2, 'checked at the top of GET and POST'

    assert member({'role': 'client', 'master': {'fingerprint': 'CC'}}, 'CC') == 'master'
    for body, error in (({'token': 'nope', 'name': 'mx-3'}, PermissionError), ({'token': 't1', 'name': 'mx-2'}, ValueError),
                        ({'token': 't1', 'name': 'BAD NAME'}, ValueError),
                        # 6.0.0.6.6: a node of another release series (or naming none) does not join.
                        ({'token': 't1', 'name': 'mx-3', 'version': '5.0.0.1'}, ValueError), ({'token': 't1', 'name': 'mx-3'}, ValueError)):
        try:
            join(state, body, now=10)
            raise AssertionError(body)
        except error:
            pass
    try:
        join(state, {'token': 't1', 'name': 'mx-3'}, now=2000)
        raise AssertionError('expired token')
    except PermissionError:
        pass
    with tempfile.TemporaryDirectory() as temp:
        journal = [{'seq': n, 'type': 'command', 'command': 'rbl-set', 'args': {'list': 'x'}} for n in range(1, 6)]
        assert [entry['seq'] for entry in journal_after(3, journal)] == [4, 5] and journal_after(9, journal) == []
        class Out:
            stdout, stderr = '{"quarantine": []}', ''
        seen = []
        assert run_for_master({'command': 'quarantine-list', 'args': {}}, lambda line, **kw: seen.append(line) or Out()) == {'quarantine': []}
        assert seen[-1][1:4] == ['--client', 'cluster-master', 'quarantine-list']
        for bad, error in (({'command': 'cluster-leave', 'args': {}}, PermissionError), ({'command': 'queue-action', 'args': {'id': 'x;rm -rf'}}, ValueError),
                           ({'command': 'queue-action', 'args': {'bad name': 'x'}}, ValueError)):
            try:
                run_for_master(bad, lambda line, **kw: Out())
                raise AssertionError(bad)
            except error:
                pass
        banned = []
        efa_cluster.f2b_ban, kept_ban = (lambda jail, address: banned.append((jail, address))), efa_cluster.f2b_ban
        count = apply_bans([{'jail': 'sshd', 'address': '203.0.113.7'}, {'jail': 'sshd', 'address': '192.0.2.10'}, {'jail': 'sshd', 'address': '127.0.0.1'},
                            {'jail': 'sshd', 'address': '198.51.100.4'}],
                           {'nodes': {'mx-2': {'host': '192.0.2.10'}}}, banned={('sshd', '198.51.100.4')})
        assert count == 1 and banned == [('efa-cluster', '203.0.113.7')], banned
        # CL-RECIDIVE: banned here in any jail (own or shared before): no second ban, so no second Ban line for recidive.
        banned.clear()
        assert apply_bans([{'jail': 'postfix-sasl', 'address': '203.0.113.7'}], {}, banned={('efa-cluster', '203.0.113.7')}) == 0 and not banned
        assert efa_cluster.merge_bans({}, {('efa-cluster', '203.0.113.8'), ('sshd', '203.0.113.9')}, 'mx-2', now=1) == {
            'sshd 203.0.113.9': {'jail': 'sshd', 'address': '203.0.113.9', 'until': 1 + efa_cluster.BAN_SECONDS, 'from': 'mx-2'}}, 'shared bans are never reported again'
        lifted = []
        efa_cluster.f2b_unban, kept_unban = lifted.append, efa_cluster.f2b_unban
        apply_bans([], {}, banned={('sshd', '198.51.100.4')}, unbanned=['198.51.100.4', '203.0.113.99'])
        efa_cluster.f2b_ban, efa_cluster.f2b_unban = kept_ban, kept_unban
        assert lifted == ['198.51.100.4'], lifted
        line = forwarded_line({'command': 'subject-set', 'args': {'text': '[A B]; rm -rf /'}, 'user': 'admin'}, 'mx-2')
        assert line[-2:] == ['subject-set', '--text=[A B]; rm -rf /'] and 'mx-2' in line[2], 'values are arguments, never a shell'
        assert forwarded_line({'command': 'subject-set', 'args': {'text': '-x'}}, 'mx-2')[-1] == '--text=-x', 'a value with a leading - stays a value'
        for bad in ({'command': '--self-test'}, {'command': 'x y'}, {'command': 'subject-set', 'args': {'te xt': '1'}}, {'command': 'subject-set', 'args': []}):
            try:
                forwarded_line(bad, 'mx-2')
                raise AssertionError(bad)
            except ValueError:
                pass
        seen = {}
        def fake_run(line, **kw):
            seen.update(kw)
            return subprocess.CompletedProcess(line, 0, '{"ok": 1}', '')
        assert run_forwarded({'command': 'subject-set', 'args': {}, 'stdin': 'pw\n'}, 'mx-2', fake_run) == {'ok': 1}
        assert seen['input'] == 'pw\n' and seen['env']['EFA_CLUSTER_FORWARDED'] == 'mx-2'
        # V2: the login of the node with a ticket of the master, else no --as and no change (efactl refuses it).
        key, now = b'k' * 32, 1000.0
        ticket = efa_cluster.ticket_make(key, 'anna@kunde.example', 'mx-2', now)
        line = forwarded_line({'command': 'subject-set', 'args': {}, 'as': 'anna@kunde.example', 'limit_tenant': '7', 'ticket': ticket}, 'mx-2', key, now + 1)
        assert line[1:3] == ['--as=anna@kunde.example', '--limit-tenant=7'], line
        for bad_ticket, node in ((ticket, 'mx-3'), ('forged', 'mx-2'), ('', 'mx-2')):
            try:
                forwarded_line({'command': 'subject-set', 'args': {}, 'as': 'anna@kunde.example', 'ticket': bad_ticket}, node, key, now + 1)
                raise AssertionError('no login on the word of the node')
            except PermissionError:
                pass
        assert not any(part.startswith('--as') for part in forwarded_line({'command': 'subject-set', 'args': {}}, 'mx-2', key, now))
        two = {'nodes': {'a': {'applied': 4}, 'b': {'applied': 2}}}
        changed, everyone = confirm(two, 'b', 5)
        assert changed['nodes']['b']['applied'] == 5 and everyone == 4 and confirm(changed, 'b', 3)[0]['nodes']['b']['applied'] == 5
        assert command_line({'command': 'rbl-set', 'args': {'mode': 'on', 'list': 'x'}})[1:] == ['rbl-set', '--list', 'x', '--mode', 'on']
        calls = []

        class Done:
            returncode, stdout, stderr = 0, '', ''

        def fake(line, **kw):
            calls.append((line, kw.get('input')))
            return Done()
        keyfolder = os.path.join(temp, 'dkim')
        os.makedirs(keyfolder)
        with open(os.path.join(keyfolder, 'old.key'), 'w') as f:
            f.write('old')
        global ETC
        kept, ETC = ETC, temp
        files = {'type': 'files', 'files': [{'path': 'dkim/new.key', 'mode': 0o640, 'data': base64.b64encode(b'new').decode()}],
                 'mirror': ['dkim'], 'then': 'cluster-dkim-apply'}
        assert apply(files, fake) is None and os.listdir(keyfolder) == ['new.key'] and calls[-1][0][1] == 'cluster-dkim-apply'
        for bad in ('../etc/passwd', '/etc/passwd'):
            try:
                below(bad, temp)
                raise AssertionError(bad)
            except ValueError:
                pass
        ETC = kept
        assert apply({'type': 'command', 'command': 'user-set', 'args': {}, 'secrets': ['pw', 'pw']}, fake) is None and calls[-1][1] == 'pw\npw\n'
    tls_self_test()
    sync_self_test()
    started = []
    kept_popen, subprocess.Popen = subprocess.Popen, lambda line, **kw: started.append((line, kw.get('start_new_session')))
    try:
        def waited(*_args, **_kw):
            raise AssertionError('the poll waited for the transfer')
        assert apply({'type': 'command', 'command': 'cluster-sync-apply', 'args': {'kind': 'clamav'}}, waited) is None
    finally:
        subprocess.Popen = kept_popen
    sync_pull(lambda line, **kw: started.append((line, kw.get('start_new_session'))))
    assert started == [([EFACTL, 'cluster-sync-apply', '--kind', 'clamav'], True), ([EFACTL, 'cluster-sync-pull'], True)], started
    with tempfile.TemporaryDirectory() as temp:
        global SYNC_RECEIVED
        kept_received, SYNC_RECEIVED = SYNC_RECEIVED, os.path.join(temp, 'r.json')
        assert not sync_failed()
        with open(SYNC_RECEIVED, 'w') as f:
            json.dump({'clamav': {'errors': ['x'], 'files': 3}, 'fallback': {'since': 1}}, f)
        assert sync_failed()
        SYNC_RECEIVED = kept_received
        os.makedirs(os.path.join(temp, 'c'))
        before = sync_signature({'clamav': os.path.join(temp, 'c')})
        with open(os.path.join(temp, 'c', 'daily.cld'), 'w') as f:
            f.write('x')
        assert sync_signature({'clamav': os.path.join(temp, 'c')}) != before and sync_signature({'gone': os.path.join(temp, 'none')}) == []
    print('self-test ok')


def sync_self_test():
    """6.0.0.6: what the master serves (only names of its manifest, no link, nothing outside), and a real transfer over mutual
    TLS between a master and a node made here, each with its own folder (two cluster instances on one host)."""
    import hashlib
    global ETC, BASE
    kept = (ETC, BASE, dict(efa_cluster.SYNC_DIRS), efa_cluster.SYNC_MANIFEST)
    with tempfile.TemporaryDirectory() as temp:
        # Hermetic: never the cluster of this host (2026-11-19: a CI host left in a two-node test made the answer name its nodes).
        ETC, BASE = os.path.join(temp, 'no-cluster-etc'), os.path.join(temp, 'no-cluster-base')
        served = os.path.join(temp, 'served')
        os.makedirs(served)
        data = b'EFA-SAMPLE-SIGNATURE:0:*:414243\n' * 1000
        with open(os.path.join(served, 'efa-securiteinfo-test.hdb'), 'wb') as f:
            f.write(data)
        with open(os.path.join(temp, 'secret.txt'), 'w') as f:
            f.write('outside')
        os.symlink(os.path.join(temp, 'secret.txt'), os.path.join(served, 'efa-securiteinfo-link.hdb'))
        manifest = {'kinds': {'clamav': {'efa-securiteinfo-test.hdb': {'size': len(data), 'sha256': hashlib.sha256(data).hexdigest()},
                                         'efa-securiteinfo-link.hdb': {'size': 7, 'sha256': '0' * 64}, '../secret.txt': {}, '/etc/passwd': {}}}}
        efa_cluster.SYNC_MANIFEST = os.path.join(temp, 'manifest.json')
        efa_cluster.SYNC_DIRS['clamav'] = served
        with open(efa_cluster.SYNC_MANIFEST, 'w') as f:
            json.dump(manifest, f)
        fd, size = sync_file('master', 'mx-2', '/v1/file?kind=clamav&name=efa-securiteinfo-test.hdb')
        os.close(fd)
        assert size == len(data) and sync_file('master', 'mx-2', '/v1/manifest')[1] == {**manifest, 'nodes': [], 'peers': {}}
        for role, who, path in (('master', None, '/v1/manifest'), ('master', 'master', '/v1/manifest'), ('client', 'master', '/v1/manifest'),
                                ('master', 'mx-2', '/v1/file?kind=clamav&name=../secret.txt'), ('master', 'mx-2', '/v1/file?kind=clamav&name=%2e%2e%2fsecret.txt'),
                                ('master', 'mx-2', '/v1/file?kind=clamav&name=/etc/passwd'), ('master', 'mx-2', '/v1/file?kind=clamav&name=%2Fetc%2Fpasswd'),
                                ('master', 'mx-2', '/v1/file?kind=clamav&name=secret.txt'), ('master', 'mx-2', '/v1/file?kind=clamav&name=efa-securiteinfo-link.hdb'),
                                ('master', 'mx-2', '/v1/file?kind=other&name=efa-securiteinfo-test.hdb'),
                                ('master', 'mx-2', '/v1/file?kind=clamav&name=efa-securiteinfo-test.hdb&name=x')):
            try:
                sync_file(role, who, path)
                raise AssertionError(path)
            except PermissionError:
                pass
        # Two cluster instances: a master with its CA and a node with a certificate from it; a stranger with another CA.
        master_etc, node_etc, other = os.path.join(temp, 'm'), os.path.join(temp, 'n'), os.path.join(temp, 'o')
        for etc in (master_etc, node_etc, other):
            os.makedirs(efa_cluster.folder(etc))
        mbase, nbase, obase = efa_cluster.folder(master_etc), efa_cluster.folder(node_etc), efa_cluster.folder(other)
        efa_cluster.make_ca(mbase, 'm1')
        with open(os.path.join(mbase, 'node.crt'), 'w') as f:
            f.write(efa_cluster.sign(mbase, efa_cluster.make_request(mbase, 'm1'), 'm1'))
        node_cert = efa_cluster.sign(mbase, efa_cluster.make_request(nbase, 'mx-2'), 'mx-2')
        with open(os.path.join(nbase, 'node.crt'), 'w') as f:
            f.write(node_cert)
        shutil.copy(os.path.join(mbase, 'ca.crt'), os.path.join(nbase, 'ca.crt'))
        efa_cluster.make_ca(obase, 'x1')
        with open(os.path.join(obase, 'node.crt'), 'w') as f:
            f.write(efa_cluster.sign(obase, efa_cluster.make_request(obase, 'mx-9'), 'mx-9'))
        shutil.copy(os.path.join(mbase, 'ca.crt'), os.path.join(obase, 'ca.crt'))  # trusts the master, shows a foreign certificate
        # A certificate from the right CA whose node is not (or no longer) listed, such as a removed node.
        gone_etc = os.path.join(temp, 'g')
        os.makedirs(efa_cluster.folder(gone_etc))
        gbase = efa_cluster.folder(gone_etc)
        with open(os.path.join(gbase, 'node.crt'), 'w') as f:
            f.write(efa_cluster.sign(mbase, efa_cluster.make_request(gbase, 'mx-7'), 'mx-7'))
        shutil.copy(os.path.join(mbase, 'ca.crt'), os.path.join(gbase, 'ca.crt'))
        efa_cluster.write_state({'role': 'master', 'name': 'm1', 'nodes': {'mx-2': {'fingerprint': efa_cluster.fingerprint_pem(node_cert)}}}, master_etc)
        ETC, BASE = master_etc, mbase
        server = TLSServer(('127.0.0.1', 0), Handler)
        server.ssl_context = efa_cluster.context(mbase, server=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        with open(os.path.join(mbase, 'node.crt')) as f:
            expected = efa_cluster.fingerprint_pem(f.read())
        port = server.server_address[1]
        try:
            got = os.path.join(temp, 'got.hdb')
            answer = efa_cluster.call(nbase, '127.0.0.1', port, '/v1/manifest', expected=expected)
            assert {key: value for key, value in answer.items() if key != 'peers'} == {**manifest, 'nodes': ['mx-2']} and sorted(answer['peers']) == ['mx-2']
            assert efa_cluster.fetch_file(nbase, '127.0.0.1', port, '/v1/file?kind=clamav&name=efa-securiteinfo-test.hdb', got, len(data),
                                          expected=expected) == (len(data), hashlib.sha256(data).hexdigest())
            for path in ('/v1/file?kind=clamav&name=%2e%2e%2fsecret.txt', '/v1/file?kind=clamav&name=efa-securiteinfo-link.hdb'):
                try:
                    efa_cluster.fetch_file(nbase, '127.0.0.1', port, path, got + '.x', len(data), expected=expected)
                    raise AssertionError(path)
                except OSError as err:
                    assert 'HTTP 404' in str(err), err
            try:
                efa_cluster.fetch_file(nbase, '127.0.0.1', port, '/v1/file?kind=clamav&name=efa-securiteinfo-test.hdb', got + '.x', 100, expected=expected)
                raise AssertionError('more than the limit')
            except OSError:
                pass
            try:
                efa_cluster.call(obase, '127.0.0.1', port, '/v1/manifest', expected=expected)
                raise AssertionError('a foreign certificate')
            except OSError:  # the handshake fails: the certificate is not from the CA of this cluster
                pass
            plain = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            plain.check_hostname, plain.verify_mode = False, ssl.CERT_NONE
            import http.client
            connection = http.client.HTTPSConnection('127.0.0.1', port, timeout=10, context=plain)
            connection.request('GET', '/v1/file?kind=clamav&name=efa-securiteinfo-test.hdb')
            assert connection.getresponse().status == 403, 'no certificate, no file'
            try:
                efa_cluster.call(gbase, '127.0.0.1', port, '/v1/manifest', expected=expected)
                raise AssertionError('a node that is not listed got the manifest')
            except OSError as err:
                assert getattr(err, 'code', None) == 403, err
            try:
                efa_cluster.fetch_file(gbase, '127.0.0.1', port, '/v1/file?kind=clamav&name=efa-securiteinfo-test.hdb', got + '.g', len(data), expected=expected)
                raise AssertionError('a node that is not listed got a file')
            except OSError as err:
                assert 'HTTP 403' in str(err) and not os.path.exists(got + '.g'), err
            # POST /v1/lookalike: a certificate of the CA that is not listed gets 403, so does a list that is no list; a body over
            # MAX_BODY gets 413 before it is read (only its length is sent: the server closes without reading it).
            for who, body, code in ((gbase, {'hits': []}, 403), (nbase, {'hits': 'no list'}, 403)):
                try:
                    efa_cluster.call(who, '127.0.0.1', port, '/v1/lookalike', body=body, expected=expected)
                    raise AssertionError(('lookalike', code))
                except OSError as err:
                    assert getattr(err, 'code', None) == code, (code, err)
            big = http.client.HTTPSConnection('127.0.0.1', port, timeout=10, context=efa_cluster.context(nbase))
            big.putrequest('POST', '/v1/lookalike')
            big.putheader('Content-Type', 'application/json')
            big.putheader('Content-Length', str(MAX_BODY + 1))
            big.endheaders()
            assert big.getresponse().status == 413, 'a body over MAX_BODY'
            big.close()
            connection.close()
        finally:
            server.shutdown()
            server.server_close()
            ETC, BASE, dirs, efa_cluster.SYNC_MANIFEST = kept
            efa_cluster.SYNC_DIRS.clear()
            efa_cluster.SYNC_DIRS.update(dirs)


def tls_self_test():
    """A client that connects to 8460 and says nothing must not stop the next one."""
    global CONNECTION_SECONDS
    saved, CONNECTION_SECONDS = CONNECTION_SECONDS, 1
    server = TLSServer(('127.0.0.1', 0), BaseHTTPRequestHandler)
    server.ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    silent = socket.create_connection(server.server_address, timeout=5)
    try:
        started = time.time()
        with socket.create_connection(server.server_address, timeout=5) as other:
            other.sendall(b'no TLS\r\n\r\n')
            try:
                other.recv(100)  # closed after the failed handshake
            except OSError:
                pass
        assert time.time() - started < 4, 'the second client waited for the silent one'
    finally:
        silent.close()
        server.shutdown()
        server.server_close()
        CONNECTION_SECONDS = saved


if __name__ == '__main__':
    if '--self-test' in sys.argv:
        self_test()
    else:
        main(int(sys.argv[sys.argv.index('--port') + 1]) if '--port' in sys.argv else efa_cluster.read_state(ETC).get('port', efa_cluster.PORT))
