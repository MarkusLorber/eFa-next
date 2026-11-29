# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""Pre-patch mitigations (6.0.0.8): the protection eFa-next ships in a signed hotfix for a high or critical CVE that has no
fixed package yet, and the check that tells when the fixed package is installed. The pure parts, without a system call;
efactl reads the files, runs the hooks and writes the state (python3 efa_mitigations.py --self-test).

One file per mitigation, /etc/eFa/mitigations.d/<EFA-ID>.conf, root:root, not writable by group or others, "key = value":

    id           = EFA-2099-901                      the advisory the hotfix ships with; also the file name
    cve          = CVE-2026-12345, CVE-2026-12346   one to ten
    component    = nginx                             the package the hole is in
    means        = 1                                 1 feature off, 2 configuration hardened, 3 rule in front of the service,
                                                     4 sandbox tightened (5, the runtime shield, is not available)
    advisory     = https://efa-next.eu/...           the published advisory (https)
    active_since = 2026-12-01
    lift         = nginx >= 2:1.26.3-16.el10_3       the fixed package; [epoch:]version[-release], only >=
    apply        = /usr/lib/eFa/mitigations/EFA-2099-901-apply
    revert       = /usr/lib/eFa/mitigations/EFA-2099-901-revert
    lifted       = 2026-12-20 6.0.0.9               set by the release that lifts it: the revert hook runs, the entry stays

A file that fails a check is refused whole: none of its hooks runs and the dashboard says so. A hook is a program of the
package under /usr/lib/eFa/mitigations, run from the open, checked file (efa_update_hooks.open_checked). Its contract: apply
changes only what the advisory names and is idempotent: it runs again after every package change while the mitigation is
not lifted, because an update can replace the hardened file (6.0.0.8 pre-check); revert puts back only what is still the value
apply set (an admin change stays) and never a default that is less secure than the mitigation."""
import posixpath
import re
import stat

DIR = '/etc/eFa/mitigations.d'
HOOK_DIR = '/usr/lib/eFa/mitigations'
STATE = '/var/lib/eFa/mitigations.json'
MAX_SIZE = 4096
HOOK_TIMEOUT = 300
MEANS = {1: 'feature off', 2: 'configuration hardened', 3: 'rule in front of the service', 4: 'sandbox tightened'}
REQUIRED = ('id', 'cve', 'component', 'means', 'advisory', 'active_since', 'lift', 'apply', 'revert')
OPTIONAL = ('lifted',)
EFA_ID = re.compile(r'EFA-\d{4}-\d{3,4}\Z')
CVE_ID = re.compile(r'CVE-\d{4}-\d{4,7}\Z')
PACKAGE = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,99}\Z')
LIFT = re.compile(r'(?P<package>[A-Za-z0-9][A-Za-z0-9._+-]{0,99}) >= (?:(?P<epoch>\d{1,9}):)?(?P<version>[A-Za-z0-9._+~^]{1,64})'
                  r'(?:-(?P<release>[A-Za-z0-9._+~^]{1,64}))?\Z')
DATE = re.compile(r'20\d\d-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])\Z')
LIFTED = re.compile(r'(?P<date>20\d\d-\d\d-\d\d) (?P<release>\d+(\.\d+){2,5})\Z')
ADVISORY = re.compile(r'https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~/%#?=&+-]*)?\Z')
SKIPPED = ('.rpmnew', '.rpmsave', '~')


def mode_problem(info):
    """Why a mitigation file with this (l)stat result is not taken, or None: root:root, a regular file, no write or execute
    bit for group or others, no execute bit at all."""
    if not stat.S_ISREG(info.st_mode):
        return 'not a regular file (a symlink?)'
    if (info.st_uid, info.st_gid) != (0, 0):
        return 'not owned by root:root'
    if info.st_mode & 0o7133:
        return f'mode {info.st_mode & 0o7777:04o}, wanted 0644, 0640 or 0600'
    return None


def parse(text, name):
    """(entry, None) for a valid file text, else (None, why). name is the file name, which must be <id>.conf."""
    if len(text.encode()) > MAX_SIZE:
        return None, f'larger than {MAX_SIZE} bytes'
    values = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, sep, value = line.partition('=')
        key, value = key.strip(), value.strip()
        if not sep or key not in REQUIRED + OPTIONAL:
            return None, f'line {number}: not "key = value" with a known key'
        if key in values:
            return None, f'line {number}: {key} twice'
        if not value or not value.isprintable():
            return None, f'line {number}: {key} empty or with control characters'
        values[key] = value
    missing = [key for key in REQUIRED if key not in values]
    if missing:
        return None, 'missing: ' + ', '.join(missing)
    if not EFA_ID.match(values['id']) or name != values['id'] + '.conf':
        return None, 'id is no EFA-YYYY-NNN or not the file name'
    cves = [item.strip() for item in values['cve'].split(',')]
    if not 1 <= len(cves) <= 10 or not all(CVE_ID.match(item) for item in cves) or len(set(cves)) != len(cves):
        return None, 'cve: one to ten CVE-YYYY-NNNN, comma separated'
    if not PACKAGE.match(values['component']):
        return None, 'component is no package name'
    if values['means'] not in [str(key) for key in MEANS]:
        return None, 'means: 1, 2, 3 or 4 (5, the runtime shield, is not available)'
    if not ADVISORY.match(values['advisory']):
        return None, 'advisory is no https address'
    if not DATE.match(values['active_since']):
        return None, 'active_since is no date YYYY-MM-DD'
    lift = LIFT.match(values['lift'])
    if not lift:
        return None, 'lift: "<package> >= [epoch:]version[-release]"'
    for key in ('apply', 'revert'):
        if posixpath.dirname(values[key]) != HOOK_DIR or posixpath.normpath(values[key]) != values[key] or \
                not PACKAGE.match(posixpath.basename(values[key])):
            return None, f'{key}: a program directly in {HOOK_DIR}'
    lifted = LIFTED.match(values.get('lifted', '')) if 'lifted' in values else None
    if 'lifted' in values and not (lifted and DATE.match(lifted['date'])):
        return None, 'lifted: "YYYY-MM-DD <release>"'
    return {'id': values['id'], 'cves': cves, 'component': values['component'], 'means': int(values['means']),
            'advisory': values['advisory'], 'active_since': values['active_since'], 'lift': values['lift'],
            'lift_package': lift['package'], 'lift_evr': [lift['epoch'] or '0', lift['version'], lift['release']],
            'apply': values['apply'], 'revert': values['revert'], 'lifted': values.get('lifted', '')}, None


def lift_check(entry, installed, older):
    """(met, the installed version or ''): met when the newest installed package of the lift condition is not older than it.
    installed {name: [(epoch, version, release)]}, older(a, b) the comparison of the platform. Without a release in the
    condition only epoch and version count."""
    versions = [tuple(str(part) for part in item) for item in installed.get(entry['lift_package'], [])]
    if not versions:
        return False, ''
    newest = versions[0]
    for item in versions[1:]:
        if older(newest, item):
            newest = item
    epoch, version, release = entry['lift_evr']
    want = (epoch, version, release if release is not None else newest[2])
    shown = (f'{newest[0]}:' if newest[0] not in ('', '0', '(none)') else '') + f'{newest[1]}-{newest[2]}'
    return not older(newest, want), shown


def plan(entry, before):
    """What the run does with an entry: 'apply', 'revert' or None. before is its state of the last run (or {})."""
    if entry['lifted']:
        return 'revert' if before.get('applied') else None
    # Every run while not lifted: an update may have replaced what apply hardened (the hooks are idempotent).
    return 'apply'


def step(entry, before, installed, older, run_hook, now):
    """The new state of one entry: its hook run if the plan says so (run_hook(path, action) -> (code, output)), the lift check."""
    state = {key: before[key] for key in ('applied', 'applied_at', 'reverted_at') if key in before}
    state.setdefault('applied', False)
    action = plan(entry, before)
    if action:
        code, output = run_hook(entry[action], action)
        if code == 0:
            if action == 'apply':
                state['applied_at'] = state.get('applied_at') if state.get('applied') else now  # the first switch-on
                state['applied'] = True
            else:
                state.update(applied=False, reverted_at=now)
            state.pop('error', None)
        else:
            state['error'] = {'action': action, 'output': f'exit {code}: {str(output).strip()[-200:]}', 'at': now}
    met, have = lift_check(entry, installed, older)
    state.update(lift_met=met, installed=have, id=entry['id'], cves=entry['cves'], component=entry['component'],
                 means=entry['means'], advisory=entry['advisory'], active_since=entry['active_since'], lift=entry['lift'],
                 lifted=entry['lifted'])
    return state


def run(entries, refused, before, installed, older, run_hook, now):
    """The state of all: entries the valid files, refused [(file name, why)]. An entry still applied whose file is gone keeps
    its state with an error: closing a mitigation is "lifted" in its file, never a removal."""
    old = before.get('entries', {})
    found = {entry['id']: step(entry, old.get(entry['id'], {}), installed, older, run_hook, now) for entry in entries}
    refused_ids = {name[:-5] for name, _why in refused if name.endswith('.conf')}
    for ident, item in old.items():
        if ident not in found and item.get('applied'):
            found[ident] = {**item, 'error': item.get('error') or {'action': 'missing', 'at': now,
                            'output': 'the file is gone or refused while the mitigation is applied'}} if ident not in refused_ids \
                else {**item, 'error': {'action': 'refused', 'at': now, 'output': 'the file was refused while the mitigation is applied'}}
    return {'checked': now, 'entries': found, 'refused': [list(item) for item in refused]}


def self_test():
    import types

    def older(a, b):  # the test versions compare as numbers part by part; the platform uses rpm.labelCompare
        key = lambda evr: [[int(part) if part.isdigit() else part for part in re.split(r'[._]', str(item))] for item in evr]  # noqa: E731
        return key(a) < key(b)
    good = ('# a test\nid = EFA-2099-901\ncve = CVE-2026-12345, CVE-2026-12346\ncomponent = nginx\nmeans = 1\n'
            'advisory = https://efa-next.eu/advisories/EFA-2099-901\nactive_since = 2026-12-01\nlift = nginx >= 2:1.26.3-16.el10\n'
            'apply = /usr/lib/eFa/mitigations/EFA-2099-901-apply\nrevert = /usr/lib/eFa/mitigations/EFA-2099-901-revert\n')
    entry, why = parse(good, 'EFA-2099-901.conf')
    assert why is None and entry['cves'] == ['CVE-2026-12345', 'CVE-2026-12346'] and entry['lift_evr'] == ['2', '1.26.3', '16.el10'], why
    bad = {'no file name': (good, 'EFA-2099-902.conf'), 'means 5': (good.replace('means = 1', 'means = 5'), None),
           'unknown key': (good + 'shell = rm\n', None), 'twice': (good + 'means = 2\n', None), 'missing': (good.replace('component = nginx\n', ''), None),
           'bad cve': (good.replace('CVE-2026-12346', 'CVE-26-1'), None), 'http': (good.replace('https://', 'http://'), None),
           'lower op': (good.replace('>=', '<='), None), 'hook outside': (good.replace('/usr/lib/eFa/mitigations/EFA-2099-901-apply', '/tmp/x'), None),
           'hook dotdot': (good.replace('mitigations/EFA-2099-901-revert', 'mitigations/../x'), None), 'date': (good.replace('2026-12-01', '2026-13-01'), None),
           'lifted': (good + 'lifted = soon\n', None), 'size': (good + '#' * MAX_SIZE, None), 'control': (good.replace('nginx\n', 'ngi\x1bnx\n', 1), None),
           'no equals': (good + 'means\n', None)}
    for label, (text, name) in bad.items():
        assert parse(text, name or 'EFA-2099-901.conf')[0] is None, label
    assert parse(good.replace('lift = nginx >= 2:1.26.3-16.el10', 'lift = eFa-next >= 6.0.0.9'), 'EFA-2099-901.conf')[0]['lift_evr'] == ['0', '6.0.0.9', None]
    fake = lambda mode, uid=0, gid=0: types.SimpleNamespace(st_mode=mode, st_uid=uid, st_gid=gid)  # noqa: E731
    assert mode_problem(fake(stat.S_IFREG | 0o644)) is None and mode_problem(fake(stat.S_IFREG | 0o600)) is None
    for info in (fake(stat.S_IFREG | 0o664), fake(stat.S_IFREG | 0o646), fake(stat.S_IFREG | 0o755), fake(stat.S_IFREG | 0o644, uid=1000),
                 fake(stat.S_IFREG | 0o644, gid=48), fake(stat.S_IFLNK | 0o777), fake(stat.S_IFREG | 0o4644)):
        assert mode_problem(info), oct(info.st_mode)
    # The lift: older installed is not met, the fixed one or newer is; epoch counts; no package is not met.
    assert lift_check(entry, {'nginx': [('2', '1.26.3', '15.el10')]}, older) == (False, '2:1.26.3-15.el10')
    assert lift_check(entry, {'nginx': [('2', '1.26.3', '15.el10'), ('2', '1.26.3', '16.el10')]}, older)[0]
    assert not lift_check(entry, {'nginx': [('1', '9.0', '1')]}, older)[0] and lift_check(entry, {}, older) == (False, '')
    version_only = parse(good.replace('lift = nginx >= 2:1.26.3-16.el10', 'lift = nginx >= 2:1.26.3'), 'EFA-2099-901.conf')[0]
    assert lift_check(version_only, {'nginx': [('2', '1.26.3', '1.el10')]}, older)[0]
    # The run: apply on every run while not lifted (an update may have replaced the hardened file), the time of the first
    # switch-on kept; revert once when lifted; a failed hook is an error and runs again next time.
    calls = []
    hook = lambda path, action: (calls.append(action) or (0, ''))  # noqa: E731
    first = run([entry], [], {}, {'nginx': [('2', '1.26.3', '15.el10')]}, older, hook, 1)
    assert calls == ['apply'] and first['entries']['EFA-2099-901']['applied'] and not first['entries']['EFA-2099-901']['lift_met']
    second = run([entry], [], first, {'nginx': [('2', '1.26.3', '16.el10')]}, older, hook, 2)
    assert calls == ['apply', 'apply'] and second['entries']['EFA-2099-901']['lift_met'] and second['entries']['EFA-2099-901']['applied_at'] == 1
    lifted = dict(entry, lifted='2026-12-20 6.0.0.9')
    third = run([lifted], [], second, {}, older, hook, 3)
    assert calls == ['apply', 'apply', 'revert'] and not third['entries']['EFA-2099-901']['applied'] and third['entries']['EFA-2099-901']['reverted_at'] == 3
    assert run([lifted], [], third, {}, older, hook, 4) and calls == ['apply', 'apply', 'revert'], 'lifted: nothing more'
    failing = run([entry], [], {}, {}, older, lambda path, action: (1, 'postfix reload failed'), 5)['entries']['EFA-2099-901']
    assert failing['error']['action'] == 'apply' and not failing['applied']
    assert run([entry], [], {'entries': {'EFA-2099-901': failing}}, {}, older, hook, 6)['entries']['EFA-2099-901']['applied'] and calls[-1] == 'apply'
    # Gone or refused while applied: kept with an error, never forgotten.
    assert run([], [], first, {}, older, hook, 7)['entries']['EFA-2099-901']['error']['action'] == 'missing'
    assert run([], [('EFA-2099-901.conf', 'not owned by root:root')], first, {}, older, hook, 7)['entries']['EFA-2099-901']['error']['action'] == 'refused'
    return True


if __name__ == '__main__':
    import sys
    if '--self-test' in sys.argv:
        print('self-test ok' if self_test() else 'self-test failed')
