# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""Hans 2026-12-01: every finding of the security self check has a stable key and a kind; it can be ignored for 7, 30 or 90 days
or for good with a reason (it then counts nowhere), and solved by its wizard: a preview first, then one efactl call, firewall
changes with the way back armed. On the master the same for all nodes."""
import argparse
import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_notice_ack import TOP, load  # noqa: E402


def ns(**values):
    base = {'key': '', 'mode': '', 'days': '', 'reason': '', 'nodes': '', 'action': '', 'zone': '', 'interface': '', 'ports': '',
            'sources': '', 'comment': '', 'remove': '', 'preview': ''}
    return argparse.Namespace(**{**base, **values})


class FakeFw:
    """firewall-cmd with permanent zones in memory: the calls are kept, --list-* and --query-* answered from the zones."""

    def __init__(self, zones, iface_zone):
        self.zones, self.iface_zone, self.calls = zones, iface_zone, []
        self.services = {'cockpit': ['9443/tcp'], 'bundle': ['9443/tcp', '9444/tcp']}

    def __call__(self, *args):
        self.calls.append(args)
        out, rc = '', 0
        zone = next((arg.split('=', 1)[1] for arg in args if arg.startswith('--zone=')), None)
        z = self.zones.get(zone, {})
        for arg in args:
            if arg == '--get-zones':
                out = ' '.join(self.zones)
            elif arg == '--get-active-zones':
                out = ''.join(f'{name}\n  interfaces: {iface}\n' for iface, name in self.iface_zone.items())
            elif arg == '--list-rich-rules':
                out = '\n'.join(z.get('rules', []))
            elif arg == '--list-services':
                out = ' '.join(z.get('services', []))
            elif arg == '--get-ports':
                out = ' '.join(self.services.get(next(a.split('=', 1)[1] for a in args if a.startswith('--service=')), []))
            elif arg == '--list-ports':
                out = ' '.join(z.get('ports', []))
            elif arg == '--get-target':
                out = z.get('target', 'default')
            elif arg.startswith('--get-zone-of-interface='):
                out = self.iface_zone.get(arg.split('=', 1)[1], '')
            elif '--permanent' in args and arg.startswith('--add-port='):
                z.setdefault('ports', []).append(arg.split('=', 1)[1])
            elif '--permanent' in args and arg.startswith('--remove-port='):
                z['ports'].remove(arg.split('=', 1)[1])
            elif '--permanent' in args and arg.startswith('--add-service='):
                z.setdefault('services', []).append(arg.split('=', 1)[1])
            elif '--permanent' in args and arg.startswith('--remove-service='):
                z['services'].remove(arg.split('=', 1)[1])
            elif '--permanent' in args and arg.startswith('--add-rich-rule='):
                z.setdefault('rules', []).append(arg.split('=', 1)[1])
            elif '--permanent' in args and arg.startswith('--remove-rich-rule='):
                z['rules'].remove(arg.split('=', 1)[1])
            elif '--permanent' in args and arg.startswith('--change-interface='):
                self.iface_zone[arg.split('=', 1)[1]] = zone
        return argparse.Namespace(returncode=rc, stdout=out, stderr='')


class SecurityFix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e = load('efactl_security_fix', os.path.join(TOP, 'next', 'usr', 'sbin', 'efactl'))

    def setUp(self):
        e = self.e
        self.tmp = tempfile.mkdtemp(prefix='efa-secfix-')
        self.audit, self.scheduled = [], []
        self.fw = FakeFw({'public': {'target': 'default', 'ports': ['25/tcp']}, 'trusted': {'target': 'ACCEPT'},
                          'blocked': {'target': 'default', 'rules': ['rule family="ipv4" source address="198.51.100.7" drop',
                                                                      'rule family="ipv4" source address="203.0.113.0/24" reject',
                                                                      'rule family="ipv4" source address="10.0.0.0/8" port port="22" protocol="tcp" accept']}},
                         {'eth0': 'trusted'})
        paths = {'SECURITY_FILE': 'check.json', 'SECURITY_IGNORE_FILE': 'ignore.json', 'STATE_LOCK': 'lock', 'FIREWALL_FILE': 'firewall.json',
                 'SECURITY_EXCLUDE_DIR': 'security-check.d', 'SECURITY_LOCAL_EXCLUDE': 'security-check.d/local.conf',
                 'SECURITY_SETTINGS': 'settings.json', 'CLUSTER_SECFIX_JOB': 'secfix-job.json', 'SECURITY_ZONE_BACKUP': 'zone-backup',
                 'FIREWALL_LOG': 'firewall.log'}
        self.patches = [mock.patch.object(e, name, os.path.join(self.tmp, value)) for name, value in paths.items()]
        self.patches += [mock.patch.object(e, '_audit', self.audit.append), mock.patch.object(e, '_dmarc_who', lambda: 'admin'),
                         mock.patch.object(e, '_fw', self.fw), mock.patch.object(e, '_cluster_role', lambda: 'none'),
                         mock.patch.object(e, '_firewall_schedule_revert', lambda: self.scheduled.append(1)),
                         mock.patch.object(e, '_firewall_ports', lambda state: ['25', '80', '443', '22']),
                         mock.patch.object(e, '_firewall_load', lambda state: None), mock.patch.object(e, '_admin_notify', lambda *a: None),
                         mock.patch.object(e, '_firewall_state', self.fw_state), mock.patch.object(e, 'breakglass_status', lambda _a: {}),
                         mock.patch.object(e, '_firewall_zones', lambda: (self.zones(), ['eth0'])),
                         mock.patch.object(e, '_platform', lambda: self.platform),
                         mock.patch.object(e.subprocess, 'run', lambda *a, **k: argparse.Namespace(returncode=0, stdout='', stderr=''))]
        self.platform = argparse.Namespace(listening=lambda: [{'address': '0.0.0.0', 'port': 9443, 'proto': 'tcp', 'process': 'python3', 'package': 'python3'}],
                                           package_installed=lambda name: False, unschedule=lambda name: None, service_is_active=lambda name: False)
        for patch in self.patches:
            patch.start()
        self.store([e.finding('problem', 'Interface eth0 in zone trusted, which lets everything in', 'd', 'f', kind='zone-accept',
                              subject='trusted|eth0', zone='trusted', interfaces=['eth0']),
                    e.finding('warning', 'Port 9443/tcp is open to the network', 'python3 (python3)', 'f', kind='port-open',
                              subject='9443/tcp|python3', port=9443, proto='tcp', process='python3', package='python3'),
                    e.finding('warning', '3 firewall rules in zone blocked do nothing', 'd', 'f', kind='zone-empty-rules', subject='blocked',
                              zone='blocked', rules=3),
                    e.finding('warning', 'Postfix still allows TLS 1.0 and 1.1', 'd', 'f', kind='tls')])

    def fw_state(self):
        state = self.e._json_read(self.e.FIREWALL_FILE, {})
        return {'allowlist': [], 'submission': False, 'guard': True, 'pending': None, 'owned_ports': {}, 'probe_url': '', **state}

    def zones(self):
        return {name: {'target': zone.get('target', 'default'), 'interfaces': [i for i, z in self.fw.iface_zone.items() if z == name],
                       'sources': [], 'rules': len(zone.get('rules', []))} for name, zone in self.fw.zones.items()}

    def store(self, findings):
        self.e._json_write(self.e.SECURITY_FILE, {'checked': '2026-12-01 08:00:00', 'level': 'problem', 'findings': findings})

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        shutil.rmtree(self.tmp)

    def key(self, kind):
        return next(item['key'] for item in self.e._security_findings() if item['kind'] == kind)

    def test_keys_are_stable(self):
        e = self.e
        a = e.zone_findings({'x': {'target': 'default', 'interfaces': [], 'sources': [], 'rules': 1580}}, [])[0]
        b = e.zone_findings({'x': {'target': 'default', 'interfaces': [], 'sources': [], 'rules': 12}}, [])[0]
        self.assertEqual((a['key'], a['kind']), (b['key'], 'zone-empty-rules'), 'a count is not part of the key')
        ports = e.port_findings([{'address': '0.0.0.0', 'port': 7000, 'proto': 'tcp', 'process': 'java', 'package': ''},
                                 {'address': '::', 'port': 7000, 'proto': 'tcp', 'process': 'java', 'package': ''},
                                 {'address': '0.0.0.0', 'port': 7001, 'proto': 'tcp', 'process': 'java', 'package': ''}])
        self.assertEqual(len(e._security_dedupe(ports)), 2, 'IPv4 and IPv6 of one port: one finding')
        self.assertNotEqual(ports[0]['key'], ports[2]['key'])
        self.assertEqual(ports[0]['data'], {'port': 7000, 'proto': 'tcp', 'process': 'java', 'package': ''})
        self.assertEqual(e.finding('ok', 'Update 6.0.0.9 waits', '')['key'], e.finding('ok', 'Update 6.0.0.10 waits', '')['key'])

    def test_the_zone_of_networkmanager_is_no_finding(self):
        zone = {'target': 'ACCEPT', 'interfaces': [], 'sources': [], 'rules': 1}
        self.assertEqual([item['data']['zone'] for item in self.e.zone_findings({'nm-shared': zone, 'dmz': zone}, ['eth0'])], ['dmz'])

    def test_ignore_temp_permanent_remove(self):
        e = self.e
        port, tls = self.key('port-open'), self.key('tls')
        with self.assertRaises(e.EfaError):
            e.security_ignore(ns(key=port, mode='temp', days='7', reason='no'))
        with self.assertRaises(e.EfaError):
            e.security_ignore(ns(key=port, mode='temp', days='8', reason='monitoring agent of the site'))
        with self.assertRaises(e.EfaError):
            e.security_ignore(ns(key='0' * 16, mode='permanent', reason='monitoring agent of the site'))
        done = e.security_ignore(ns(key=port, mode='temp', days='7', reason='monitoring agent of the site'))
        self.assertEqual((done['findings'], done['ignored']), (3, 1))
        if os.name == 'posix':
            self.assertEqual(oct(os.stat(e.SECURITY_IGNORE_FILE).st_mode & 0o777), '0o600')
        e.security_ignore(ns(key=tls, mode='permanent', reason='old partner needs TLS 1.0 until March'))
        status = e.security_status(None)
        self.assertEqual(sorted(item['key'] for item in status['ignored']), sorted([port, tls]))
        self.assertEqual(status['level'], 'problem')
        self.assertTrue(any('ignored (temp 7 days) by admin' in line for line in self.audit))
        # Expired temp ignores drop out by themselves.
        later = e.time.time() + 8 * 86400
        with mock.patch.object(e.time, 'time', lambda: later):
            self.assertEqual([item['key'] for item in e.security_status(None)['ignored']], [tls])
        e.security_ignore(ns(key=tls, mode='remove'))
        self.assertEqual([item['key'] for item in e.security_status(None)['ignored']], [port])
        with self.assertRaises(e.EfaError):
            e.security_ignore(ns(key=tls, mode='remove'))

    def test_ignored_problem_does_not_count(self):
        e = self.e
        e.security_ignore(ns(key=self.key('zone-accept'), mode='permanent', reason='own decision of the site'))
        self.assertEqual(e.security_status(None)['level'], 'warning')

    def test_ignore_never_hides_what_is_new_or_worse(self):
        e = self.e
        listening = [{'address': '0.0.0.0', 'port': 443, 'proto': 'tcp', 'process': 'nginx', 'package': 'nginx'}]
        first = e.update_findings([{'package': 'nginx', 'severity': 'Low', 'ids': ['A-1']}], listening)[0]
        self.store([first])
        e.security_ignore(ns(key=first['key'], mode='permanent', reason='waits for the next window'))
        self.assertEqual(e.security_status(None)['level'], 'ok')
        # A new advisory of the same package is a new finding.
        self.store(e.update_findings([{'package': 'nginx', 'severity': 'Critical', 'ids': ['A-1', 'A-2']}], listening))
        self.assertEqual((e.security_status(None)['level'], e.security_status(None)['ignored']), ('problem', []))
        # The same finding, but a problem now: the ignore was given for a warning.
        self.store([{**first, 'level': 'problem'}])
        self.assertEqual(e.security_status(None)['level'], 'problem')

    def test_texts_of_one_title_are_findings_of_their_own(self):
        e = self.e
        with open(os.path.join(TOP, 'next', 'usr', 'sbin', 'efactl'), encoding='utf-8') as f:
            source = f.read()
        for part in ("kind='ssh', subject=text)", "subject='breakglass|' + text)", "subject=','.join(sorted(failed))", "subject=str(update['latest'])"):
            self.assertIn(part, source)
        found = [e.finding('warning', 'x', text, kind='ssh', subject=text) for text in ('a', 'b', 'a')]
        self.assertEqual(len(e._security_dedupe(found)), 2)

    def test_reachable_ranges_services_and_rules(self):
        e, public = self.e, self.fw.zones['public']
        self.fw.iface_zone['eth0'] = 'public'

        def found():
            return [item['data']['port'] for item in e.port_findings(self.platform.listening(), (), None, e._firewall_reachable())]
        self.assertEqual(found(), [], 'the firewall blocks it')
        for name, value in (('ports', '9400-9500/tcp'), ('services', 'cockpit'), ('rules', 'rule family="ipv4" port port="9443" protocol="tcp" accept'),
                            ('rules', 'rule family="ipv4" source NOT address="10.0.0.1" port port="9443" protocol="tcp" accept')):
            public.setdefault(name, []).append(value)
            self.assertEqual(found(), [9443], value)
            public[name].remove(value)
        public['rules'] = ['rule family="ipv4" source address="10.0.0.0/8" port port="9443" protocol="tcp" accept']
        self.assertEqual(found(), [], 'only from a network')
        self.assertTrue(e._port_in('80/tcp', ['80/tcp']) and not e._port_in('80/udp', ['80/tcp']) and not e._port_in('8/tcp', ['80-90/tcp']))

    def test_close_takes_every_opening_or_refuses(self):
        e, public, key = self.e, self.fw.zones['public'], self.key('port-open')
        self.fw.iface_zone['eth0'] = 'public'
        rule = 'rule family="ipv4" port port="9443" protocol="tcp" accept'
        public.update(services=['cockpit'], rules=[rule])
        public['ports'].append('9443/tcp')
        self.assertTrue(e.security_fix(ns(key=key, action='close'))['solved'])
        self.assertEqual((public['services'], public['rules'], public['ports']), ([], [], ['25/tcp']))
        e.firewall_revert(None)
        self.assertEqual((public['services'], public['rules'], sorted(public['ports'])), (['cockpit'], [rule], ['25/tcp', '9443/tcp']))
        # Taken back: the last check shows the finding again at once.
        self.assertIn(key, [item['key'] for item in e.security_status(None)['findings']])
        for name, value in (('services', 'bundle'), ('ports', '9400-9500/tcp')):
            before = list(public[name])
            public[name].append(value)
            with self.assertRaisesRegex(e.EfaError, 'opens more ports too'):
                e.security_fix(ns(key=key, action='close'))
            public[name] = before

    def test_job_without_its_unit_has_failed(self):
        e = self.e
        e._json_write(e.CLUSTER_SECFIX_JOB, {'state': 'running', 'hosts': [], 'values': {}})
        self.assertEqual(e.cluster_secfix_status(None)['state'], 'failed', 'a reboot during the job must not block the next one')
        self.platform.service_is_active = lambda name: name == 'efa-cluster-secfix'
        self.assertEqual(e.cluster_secfix_status(None)['state'], 'running')

    def test_four_eyes_for_the_fix_not_for_its_preview(self):
        e = self.e
        admin, state = {'username': 'a', 'role': 'admin', 'tenant_id': None, 'grants': {}}, {'all': True, 'tenants': []}
        with mock.patch.object(e, '_main_admin_id', lambda identity: None):
            self.assertTrue(e.four_eyes_needed('security-fix', admin, state, ns(preview='')))
            self.assertFalse(e.four_eyes_needed('security-fix', admin, state, ns(preview='yes')))

    def test_zone_accept_preview_and_move_with_way_back(self):
        e = self.e
        key = self.key('zone-accept')
        with self.assertRaises(e.EfaError):
            e.security_fix(ns(key=key, action='move', zone='trusted', preview='yes'))
        preview = e.security_fix(ns(key=key, action='move', zone='public', ports='9443/tcp', sources='198.51.100.0/24', preview='yes'))
        self.assertIn('interface eth0: zone trusted -> public', preview['changes'])
        self.assertIn('zone public: port 443/tcp opened (eFa-next needs it)', preview['changes'])
        self.assertFalse(any(call for call in self.fw.calls if any(str(a).startswith('--change-interface') for a in call)), 'a preview changes nothing')
        done = e.security_fix(ns(key=key, action='move', zone='public', ports='9443/tcp', sources='198.51.100.0/24'))
        self.assertTrue(self.scheduled, 'the way back is armed')
        self.assertEqual(self.fw.iface_zone['eth0'], 'public')
        self.assertIn('rule family="ipv4" source address="198.51.100.0/24" port port="9443" protocol="tcp" accept', self.fw.zones['public']['rules'])
        self.assertTrue(done['solved'] and done['confirm_until'])
        # Not confirmed: firewall-revert takes every step back.
        e.firewall_revert(None)
        self.assertEqual(self.fw.iface_zone['eth0'], 'trusted')
        self.assertEqual(self.fw.zones['public']['ports'], ['25/tcp'])
        self.assertEqual(self.fw.zones['public']['rules'], [])

    def test_port_wizard(self):
        e = self.e
        key = self.key('port-open')
        with self.assertRaises(e.EfaError, msg='the zone that lets everything in comes first'):
            e.security_fix(ns(key=key, action='close', preview='yes'))
        self.fw.iface_zone['eth0'] = 'public'
        self.fw.zones['public']['ports'].append('9443/tcp')
        with self.assertRaises(e.EfaError):
            e.security_fix(ns(key=key, action='allow', preview='yes'))
        allowed = e.security_fix(ns(key=key, action='allow', sources='192.0.2.0/24'))
        self.assertTrue(allowed['solved'], 'only from a network: no longer open to everybody')
        self.assertNotIn('9443/tcp', self.fw.zones['public']['ports'])
        self.assertEqual(self.fw.zones['public']['rules'], ['rule family="ipv4" source address="192.0.2.0/24" port port="9443" protocol="tcp" accept'])
        e.firewall_confirm(None)
        # The same listener again open to everybody (a zone that lets everything in): named as not part of eFa-next.
        self.fw.iface_zone['eth0'] = 'trusted'
        e._secfix_recheck('port-open', key)
        done = e.security_fix(ns(key=key, action='exclude', comment='monitoring of the site'))
        self.assertTrue(done['solved'])
        with open(e.SECURITY_LOCAL_EXCLUDE) as f:
            self.assertIn('9443/tcp python3 monitoring of the site', f.read())
        with open(e.SECURITY_LOCAL_EXCLUDE) as f:
            self.assertEqual(e.security_excludes([f.read()]), [(9443, 'tcp', 'python3', 'monitoring of the site')])
        self.assertEqual(done['action'], 'exclude')
        for bad in (ns(key=key, action='exclude', comment='x; rm -rf /'), ns(key=key, action='allow', sources='0.0.0.0/0'),
                    ns(key=key, action='allow', sources='10.0.0.1', ports='99999/tcp'), ns(key=key, action='relabel')):
            with self.assertRaises(e.EfaError, msg=str(bad)):
                e.security_fix(bad)

    def test_empty_zone_rules(self):
        e = self.e
        key = self.key('zone-empty-rules')
        self.assertEqual(e.zone_rule_sources(self.fw.zones['blocked']['rules']), ['198.51.100.7/32', '203.0.113.0/24'])
        added = []
        with mock.patch.object(e, '_blocklist_allow', lambda: []), mock.patch.object(e, '_blocklist_state', lambda: {'lists': {'own': {}}}), \
                mock.patch.object(e, 'blocklist_entry', lambda args: added.append(args.addresses)):
            preview = e.security_fix(ns(key=key, action='blocklist', remove='yes', preview='yes'))
            self.assertTrue(preview['changes'][0].startswith('2 addresses or networks of 3 rules'))
            e.security_fix(ns(key=key, action='blocklist', remove='yes'))
        self.assertEqual(added, ['198.51.100.7/32 203.0.113.0/24'])
        self.assertEqual(self.fw.zones['blocked']['rules'], [], 'removed after the copy')
        self.assertFalse(any(arg == '--reload' for call in self.fw.calls for arg in call), 'never a reload')

    def test_cluster_job_master_first_then_nodes(self):
        e = self.e
        sent = []
        cluster = argparse.Namespace(active_nodes=lambda state: {'b': {'host': 'b', 'port': 8460}, 'c': {'host': 'c', 'port': 8460}},
                                     job_envelope=lambda kind, **values: {'job': kind, **values})

        def call(node, body, timeout=600):
            sent.append((node['host'], body['what']))
            if node['host'] == 'c':
                raise OSError('unreachable')
            return {'confirm_until': 'x'} if body['what'] == 'fix' else {'confirmed': True}
        e._json_write(e.CLUSTER_SECFIX_JOB, {'state': 'queued', 'values': {'key': self.key('selinux-domain') if False else self.key('tls'),
                                                                          'action': 'move'}, 'nodes': 'all', 'by': 'admin'})
        with mock.patch.object(e, '_cluster_parts', lambda: (cluster, '/x', {'role': 'master', 'name': 'a'})):
            job = e.cluster_secfix_run(None, call=call)
        self.assertEqual([row['host'] for row in job['hosts']], ['a', 'b', 'c'], 'the master first, a failing node stops nothing')
        self.assertIn('error', job['hosts'][0], 'tls has no wizard: refused on the master')
        self.assertTrue(job['hosts'][1]['confirmed'])
        self.assertEqual(sent, [('b', 'fix'), ('b', 'confirm'), ('c', 'fix')])
        self.assertEqual(job['state'], 'done')

    def test_node_job_checks_values(self):
        e = self.e
        with mock.patch.dict(os.environ, {'SUDO_USER': 'efa-web'}):
            with self.assertRaises(e.EfaError):
                e.cluster_secfix_apply(None)
        service = {name: value for name, value in os.environ.items() if name != 'SUDO_USER'}
        body = {'what': 'ignore', 'values': {'key': self.key('tls'), 'mode': 'permanent', 'reason': 'decided by the site', 'by': 'web interface (anna)'}}
        with mock.patch.dict(os.environ, service, clear=True), mock.patch.object(e.sys, 'stdin', argparse.Namespace(read=lambda n: json.dumps(body))):
            self.assertEqual(e.cluster_secfix_apply(None)['mode'], 'permanent')
        self.assertTrue(any('by web interface (anna), master of the cluster' in line for line in self.audit), self.audit)
        # A change an admin of the node made waits for that admin, whatever the master sends.
        e._json_write(e.FIREWALL_FILE, {'pending': {'previous': {'allowlist': [], 'submission': False}, 'until': '2026-12-01 09:00:00'}})
        confirm = argparse.Namespace(read=lambda n: json.dumps({'what': 'confirm', 'values': {}}))
        with mock.patch.dict(os.environ, service, clear=True), mock.patch.object(e.sys, 'stdin', confirm):
            self.assertFalse(e.cluster_secfix_apply(None)['confirmed'])
        self.assertTrue(self.fw_state()['pending'])
        body = {'what': 'ignore', 'values': {'key': 'f' * 16, 'mode': 'permanent', 'reason': 'decided by the site'}}
        with mock.patch.dict(os.environ, service, clear=True), mock.patch.object(e.sys, 'stdin', argparse.Namespace(read=lambda n: json.dumps(body))):
            self.assertEqual(e.cluster_secfix_apply(None)['skipped'], 'no such finding here')

    def test_cluster_view_groups_by_key(self):
        e = self.e
        rows = [{'key': 'k1', 'kind': 'zone-accept', 'level': 'problem', 'title': 'Interface eth0 in zone trusted', 'detail': 'd', 'node': 'a'},
                {'key': 'k1', 'kind': 'zone-accept', 'level': 'problem', 'title': 'Interface eth0 in zone trusted', 'detail': 'd', 'node': 'b'},
                {'key': 'k2', 'kind': 'tls', 'level': 'warning', 'title': 'TLS', 'detail': 'd', 'node': 'b'}]
        with mock.patch.object(e, '_cluster_each', lambda *a, **k: (rows, ['c: unreachable'])):
            view = e.cluster_security(None)
        self.assertEqual([(item['key'], item['nodes']) for item in view['findings']], [('k1', ['a', 'b']), ('k2', ['b'])])
        self.assertEqual(view['unreachable'], ['c: unreachable'])

    def test_registration(self):
        e = self.e
        self.assertTrue({'security-fix', 'cluster-secfix-run', 'cluster-secfix-apply'} <= e.SUPER_COMMANDS)
        self.assertTrue({'security-ignore', 'security-fix'} <= e.CLUSTER_LOCAL and not e.cluster_replicated('security-ignore'))
        self.assertEqual(e.command_permission('security-ignore', True), 'settings.edit')
        self.assertIn('security-ignore.json', e.SNAP_SKIP_EFA)
        self.assertIn(e.SECURITY_IGNORE_FILE, e.settings_parts()['security']['files'])
        self.assertTrue(any(path == '/etc/eFa' for path in e.BACKUP_PATHS), 'the ignores are in the backup with /etc/eFa')


if __name__ == '__main__':
    unittest.main()
