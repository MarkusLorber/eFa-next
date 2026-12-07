# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""6.0.0.9: mail continuity (Hans 2026-11-23). The outage mode keeps mail 30 days in the queue while the receiving servers are
down and refuses new mail for a while (queue_minfree, 4xx) before the disk is full; the watch switches it on after 30 minutes of
outage, tries the waiting mail of a server that is back at once and goes back to the lifetime of before only once no mail is
older than that. Alarms go outside too (an address outside the own domains, a webhook). The emergency login of the portal counts
only while the outage mode is on, with the 2FA code. The emergency list shows the subjects of mail in the queue."""
import argparse
import collections
import importlib.machinery
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import types
import unittest
from unittest import mock

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(TOP, 'src', 'eFa-base', 'root', 'usr', 'lib', 'eFa', 'python'))
sys.path.insert(0, os.path.join(TOP, 'next', 'usr', 'lib', 'eFa', 'python'))
GB = 1 << 30
Usage = collections.namedtuple('Usage', 'total used free')


def load(name, path):
    for module in ('grp', 'pwd', 'fcntl', 'syslog', 'termios', 'resource'):
        sys.modules.setdefault(module, __import__(module) if importlib.util.find_spec(module) else types.ModuleType(module))
    loader = importlib.machinery.SourceFileLoader(name, path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


def ns(**values):
    base = {'mode': '', 'auto': '', 'alarm_email': '', 'confirm_eu': '', 'username': ''}
    return argparse.Namespace(**{**base, **values})


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e = load('efactl_continuity', os.path.join(TOP, 'next', 'usr', 'sbin', 'efactl'))
        cls.webhook = staticmethod(cls.e.continuity_webhook)
        cls.address_check = staticmethod(cls.e.webhook_address_problem)

    def setUp(self):
        e = self.e
        self.tmp = tempfile.mkdtemp(prefix='efa-continuity-')
        self.conf = {'maximal_queue_lifetime': '5d', 'queue_minfree': '0', 'message_size_limit': str(50 << 20),
                     'smtpd_recipient_restrictions': 'permit_mynetworks, reject_unverified_recipient'}
        self.sets, self.alarms, self.audit, self.runs, self.secrets = [], [], [], [], []
        self.space = Usage(100 * GB, 20 * GB, 80 * GB)

        def postconf_set(name, value):
            self.sets.append((name, value))
            self.conf[name] = value

        def run(cmd, **_kwargs):
            self.runs.append(list(cmd))
            return types.SimpleNamespace(returncode=0, stdout='', stderr='')
        fake_subprocess = types.SimpleNamespace(run=run, CalledProcessError=Exception)
        self.patches = [mock.patch.object(e, 'CONTINUITY_FILE', os.path.join(self.tmp, 'continuity.json')),
                        mock.patch.object(e, 'CONTINUITY_RUN', os.path.join(self.tmp, 'continuity-run.json')),
                        mock.patch.object(e, 'CONTINUITY_LOCK', os.path.join(self.tmp, 'continuity.lock')),
                        mock.patch.object(e, 'QUEUE_SUBJECTS', os.path.join(self.tmp, 'subjects.json')),
                        mock.patch.object(e, 'webhook_address_problem', lambda host: ''),
                        mock.patch.object(e, 'STATE_LOCK', os.path.join(self.tmp, 'lock')),
                        mock.patch.object(e, '_postconf', lambda name: self.conf.get(name, '')),
                        mock.patch.object(e, '_postconf_set', postconf_set),
                        mock.patch.object(e, '_read_transports', lambda: {'example.org': 'exch.example.org', 'example.net': 'exch.example.org',
                                                                          'other.example': '192.0.2.5:2525'}),
                        mock.patch.object(e, '_local_domains', lambda: ['example.org', 'example.net', 'other.example']),
                        mock.patch.object(e, '_admin_notify', lambda subject, text: self.alarms.append(('admin', subject))),
                        mock.patch.object(e, '_send_text', lambda to, subject, text: self.alarms.append((to, subject))),
                        mock.patch.object(e, 'continuity_webhook', lambda url, subject, text: self.alarms.append((url, subject))),
                        mock.patch.object(e, '_audit', self.audit.append),
                        mock.patch.object(e, '_event', lambda *a, **k: None),
                        mock.patch.object(e, '_dmarc_who', lambda: 'admin'),
                        mock.patch.object(e, 'own_hostname', lambda: 'mx.example.org'),
                        mock.patch.object(e, 'cluster_role', lambda: 'none'),
                        mock.patch.object(e, '_platform', lambda: types.SimpleNamespace(service_enable=lambda *a, **k: None,
                                                                                         service_disable=lambda *a, **k: None)),
                        mock.patch.object(e.shutil, 'disk_usage', lambda path: self.space),
                        mock.patch.object(e, '_secrets', lambda count, prompt: [self.secrets.pop(0) if self.secrets else '' for _ in range(count)]),
                        mock.patch.object(e, 'subprocess', fake_subprocess)]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        shutil.rmtree(self.tmp)

    def state(self):
        return self.e.continuity_state()


class Pieces(Base):
    def test_postfix_hours(self):
        e = self.e
        self.assertEqual([e.postfix_hours(v) for v in ('5d', '12h', '30m', '2w', '5', '30d')], [120, 12, 0.5, 336, 120, 720])
        self.assertIsNone(e.postfix_hours('soon'))

    def test_space_levels(self):
        e = self.e
        # 5 % of 100 GB is the reserve; refused below twice that, warned below three times.
        found = e.continuity_space(Usage(100 * GB, 0, 80 * GB), 50 << 20)
        self.assertEqual((found['reserve'], found['refuse_below'], found['level']), (5 * GB, 10 * GB, 'ok'))
        self.assertEqual(e.continuity_space(Usage(100 * GB, 0, 12 * GB), 0)['level'], 'low')
        self.assertEqual(e.continuity_space(Usage(100 * GB, 0, 9 * GB), 0)['level'], 'full')
        self.assertEqual(e.continuity_space(Usage(10 * GB, 0, 9 * GB), 0)['reserve'], GB, 'at least 1 GB')
        self.assertEqual(e.continuity_space(Usage(10 * GB, 0, 9 * GB), 1 * GB)['reserve'], 2 * GB, 'twice the largest mail')

    def test_volume_and_estimate(self):
        e = self.e
        now = 1_000_000
        volume = [[now - 3600 * hour, 100 << 20] for hour in range(24)]
        self.assertEqual(e.continuity_per_day(volume, now), 24 * (100 << 20))
        self.assertEqual(e.continuity_per_day([[now - 3600, 50 << 20], [now, 50 << 20]], now), 24 * (100 << 20) // 2, 'two hours scaled up')
        self.assertEqual(e.continuity_per_day([[now - 90000, 1]], now), 0, 'older than a day does not count')
        self.assertEqual(e.continuity_days_left(70 * GB, 10 * GB, 10 * GB), 6.0)
        self.assertIsNone(e.continuity_days_left(70 * GB, 10 * GB, 0))
        lines = ['Nov 30 01:00:00 mx postfix/qmgr[12]: 4ABC123: from=<a@example.com>, size=2048, nrcpt=1 (queue active)',
                 'Nov 30 01:00:01 mx postfix/smtpd[13]: connect from x[192.0.2.1]',
                 'Nov 30 01:00:02 mx postfix/qmgr[12]: 4ABC124: from=<>, size=1000, nrcpt=1 (queue active)']
        e.continuity_volume_store(lines, now)
        self.assertEqual(self.state()['volume'], [[now, 3048]])
        self.assertFalse(os.path.exists(e.CONTINUITY_FILE), 'the hourly job changes no settings')

    def test_watch_writes_its_state_outside_the_settings(self):
        e = self.e
        e._continuity_write({**e.continuity_state(), 'auto': True})
        with open(e.CONTINUITY_FILE) as f:
            before = f.read()
        stamp = os.stat(e.CONTINUITY_FILE).st_mtime_ns
        e.continuity_watch_run(None, probe=lambda target: True, now=1000, rows=[])
        with open(e.CONTINUITY_FILE) as f:
            self.assertEqual((f.read(), os.stat(e.CONTINUITY_FILE).st_mtime_ns), (before, stamp))
        self.assertIn('exch.example.org', self.state()['hosts'])

    def test_may_return(self):
        e = self.e
        rows = [{'queue': 'deferred', 'age_hours': 100}, {'queue': 'hold', 'age_hours': 500}]
        self.assertTrue(e.continuity_may_return(rows, 120), 'held mail gets a new arrival time when released')
        self.assertFalse(e.continuity_may_return(rows + [{'queue': 'deferred', 'age_hours': 119.5}], 120))

    def test_subject_of_headers(self):
        self.assertEqual(self.e.header_subject(b'From: a@example.com\nSubject: =?utf-8?q?Gr=C3=BC=C3=9Fe?=\n aus Wien\n\nbody'), 'Grüße aus Wien')
        self.assertEqual(self.e.header_subject(b'From: a@example.com\n\n'), '')

    def test_webhook_no_redirect(self):
        e = self.e
        sent = []

        class Opener:
            def open(self, request, timeout):
                sent.append((request.full_url, request.get_method(), json.loads(request.data), timeout))
                return mock.MagicMock(__enter__=lambda s: types.SimpleNamespace(status=204), __exit__=lambda *a: False)
        self.assertEqual(self.webhook('https://push.example.eu/t', 'eFa-next: outage mode on', 'text', Opener()), 204)
        self.assertEqual(sent, [('https://push.example.eu/t', 'POST', {'title': 'eFa-next: outage mode on', 'text': 'text', 'host': 'mx.example.org'}, 10)])
        self.assertIsNone(e._NoRedirect().redirect_request(None, None, 302, 'Found', {}, 'https://elsewhere.example'))


class WebhookAddress(Base):
    def test_this_host_and_link_local_refused(self):
        e = self.e
        check = type(self).address_check
        resolve = lambda *addresses: (lambda host, port, proto: [(2, 1, 6, '', (a, port)) for a in addresses])  # noqa: E731
        self.assertIn('169.254.169.254', check('meta.example', resolve('169.254.169.254')))
        self.assertIn('127.0.0.1', check('local.example', resolve('192.0.2.10', '127.0.0.1')))
        self.assertTrue(check('six.example', resolve('fe80::1%eth0')))
        self.assertEqual(check('gw.example', resolve('10.0.2.3')), '', 'a gateway in an own network is allowed')
        self.assertIn('cannot be resolved', check('none.example', mock.Mock(side_effect=OSError('no'))))
        with mock.patch.object(e, 'webhook_address_problem', lambda host: 'points to 127.0.0.1'), self.assertRaises(ValueError):
            self.webhook('https://127.0.0.1/hook', 'x', 'y')


class Watch(Base):
    def test_auto_on_flush_back_and_return(self):
        e = self.e
        e._continuity_write({**e.continuity_state(), 'auto': True, 'alarm_email': 'oncall@mobile.example', 'webhook': 'https://push.example.eu/t'})
        down = {'exch.example.org'}
        probe = lambda target: target not in down  # noqa: E731
        start = 1_000_000
        e.continuity_watch_run(None, probe=probe, now=start, rows=[])
        self.assertEqual(self.state()['mode'], 'off', 'not before 30 minutes down')
        found = e.continuity_watch_run(None, probe=probe, now=start + 1800, rows=[])
        self.assertEqual((found['mode'], found['by'], found['down']), ('on', 'automatic', ['exch.example.org']))
        self.assertIn(('maximal_queue_lifetime', '30d'), self.sets)
        self.assertIn(('queue_minfree', str(10 * GB)), self.sets)
        self.assertEqual(self.state()['old_lifetime'], '5d')
        self.assertEqual({to for to, subject in self.alarms if subject.endswith('outage mode on')},
                         {'admin', 'oncall@mobile.example', 'https://push.example.eu/t'}, 'never only through the server that is down')
        down.clear()
        found = e.continuity_watch_run(None, probe=probe, now=start + 1900, rows=[{'queue': 'deferred', 'age_hours': 150}])
        self.assertEqual(found['mode'], 'returning')
        self.assertIn(['postqueue', '-s', 'example.net'], self.runs, 'the waiting mail of the server that is back at once')
        self.assertIn(['postqueue', '-s', 'example.org'], self.runs)
        self.assertEqual(self.conf['maximal_queue_lifetime'], '30d', 'old mail would bounce: the lifetime stays')
        found = e.continuity_watch_run(None, probe=probe, now=start + 2000, rows=[{'queue': 'deferred', 'age_hours': 2}])
        self.assertEqual(found['mode'], 'off')
        self.assertEqual((self.conf['maximal_queue_lifetime'], self.conf['queue_minfree']), ('5d', '0'))

    def test_auto_refused_without_space(self):
        e = self.e
        self.space = Usage(100 * GB, 0, 12 * GB)
        e._continuity_write({**e.continuity_state(), 'auto': True})
        e.continuity_watch_run(None, probe=lambda target: False, now=1000, rows=[])
        e.continuity_watch_run(None, probe=lambda target: False, now=1000 + 1800, rows=[])
        self.assertEqual(self.state()['mode'], 'off')
        self.assertEqual(self.sets, [])
        self.assertTrue(any('NOT on' in subject for _to, subject in self.alarms))
        count = len(self.alarms)
        e.continuity_watch_run(None, probe=lambda target: False, now=1000 + 1900, rows=[])
        self.assertEqual(len(self.alarms), count, 'the same warning at most every 6 hours')

    def test_cluster_node_goes_on_and_refuses_new_mail(self):
        e = self.e
        self.space = Usage(100 * GB, 0, 12 * GB)
        with mock.patch.object(e, 'cluster_role', lambda: 'client'):
            self.assertEqual(e._continuity_enter(e.continuity_state(), 'by hand', 1000), '')
        self.assertIn(('queue_minfree', str(10 * GB)), self.sets, 'below this the node answers 4xx: senders take the next MX')

    def test_values_of_before_are_saved_before_postfix_changes(self):
        e = self.e

        def broken(name, value):
            if name == 'queue_minfree':
                raise e.EfaError('postfix check failed')
            self.conf[name] = value
        with mock.patch.object(e, '_postconf_set', broken):
            with self.assertRaises(e.EfaError):
                e._continuity_enter(e.continuity_state(), 'by hand', 1000)
        state = self.state()
        self.assertEqual((state['mode'], state['old_lifetime'], state['old_minfree']), ('on', '5d', '0'), 'the way back restores 5d, never 30d')

    def test_manual_off_is_not_undone_at_once(self):
        e = self.e
        e._continuity_write({**e.continuity_state(), 'auto': True})
        e.continuity_watch_run(None, probe=lambda target: False, now=1000, rows=[])
        self.assertEqual(e.continuity_watch_run(None, probe=lambda target: False, now=2800, rows=[])['mode'], 'on')
        with mock.patch.object(e.time, 'time', lambda: 3000), mock.patch.object(e, 'continuity_status', lambda _a: {}):
            e.continuity_set(ns(mode='off'))
        self.assertEqual(e.continuity_watch_run(None, probe=lambda target: False, now=3060, rows=[{'queue': 'deferred', 'age_hours': 200}])['mode'],
                         'returning', 'switched off by hand: not on again in the next minute')
        self.assertEqual(e.continuity_watch_run(None, probe=lambda target: False, now=3000 + 1800, rows=[])['mode'], 'on',
                         'still down 30 minutes later: on again')

    def test_no_server_left(self):
        e = self.e
        e._continuity_write({**e.continuity_state(), 'auto': True, 'mode': 'on', 'by': 'automatic', 'old_lifetime': '5d'})
        with mock.patch.object(e, '_read_transports', lambda: {}):
            self.assertEqual(e.continuity_watch_run(None, probe=lambda target: True, now=1000, rows=[{'queue': 'deferred', 'age_hours': 200}])['mode'],
                             'returning')

    def test_flush_timeout_does_not_stop_the_round(self):
        e = self.e

        def slow(cmd, **_kwargs):
            raise TimeoutError(cmd)
        e._continuity_write({**e.continuity_state(), 'mode': 'on', 'by': 'by hand', 'hosts': {'exch.example.org': {'state': 'down', 'since': 1}}})
        with mock.patch.object(e, 'subprocess', types.SimpleNamespace(run=slow)):
            e.continuity_watch_run(None, probe=lambda target: True, now=1000, rows=[])
        self.assertEqual(self.state()['hosts']['exch.example.org']['state'], 'up', 'the round is saved')

    def test_off_without_auto_does_nothing(self):
        e = self.e
        stopped = []
        with mock.patch.object(e, '_platform', lambda: types.SimpleNamespace(service_disable=lambda *a, **k: stopped.append(a))):
            self.assertEqual(e.continuity_watch_run(None, probe=lambda target: self.fail('no probe'), now=1), {'mode': 'off', 'auto': False})
        self.assertEqual(stopped, [(e.CONTINUITY_TIMER,)], 'a timer left on stops itself')

    def test_down_again_on_the_way_back(self):
        e = self.e
        e._continuity_write({**e.continuity_state(), 'auto': True, 'mode': 'returning', 'by': 'automatic', 'old_lifetime': '5d', 'old_minfree': '0',
                             'hosts': {'exch.example.org': {'state': 'down', 'since': 1000}, '192.0.2.5:2525': {'state': 'up', 'since': 1000}}})
        self.conf['maximal_queue_lifetime'] = '30d'
        found = e.continuity_watch_run(None, probe=lambda target: target != 'exch.example.org', now=1000 + 1800, rows=[{'queue': 'deferred', 'age_hours': 200}])
        self.assertEqual(found['mode'], 'on')
        self.assertEqual(self.state()['old_lifetime'], '5d', 'the lifetime of before is kept, never the 30 days')


class Settings(Base):
    def test_alarm_address_outside_and_webhook_https(self):
        e = self.e
        with self.assertRaisesRegex(e.EfaError, 'outside your own domains'):
            e.continuity_set(ns(alarm_email='admin@example.org'))
        self.secrets = ['http://push.example.eu/t']
        with self.assertRaisesRegex(e.EfaError, 'https'):
            e.continuity_set(ns())
        with mock.patch.object(e, 'eu_transfer_check', lambda *a: []), mock.patch.object(e, 'continuity_status', lambda _a: {}):
            self.secrets = ['https://push.example.eu/t']
            e.continuity_set(ns(alarm_email='oncall@mobile.example', auto='on'))
            self.assertIn(('https://push.example.eu/t', 'eFa-next mx.example.org: test of the outage alarm'), self.alarms, 'a test alarm at once')
            with mock.patch.object(e, 'continuity_webhook', mock.Mock(side_effect=OSError('certificate verify failed'))):
                self.secrets = ['https://push.example.eu/t']
                done = e.continuity_set(ns())
                self.assertIn('certificate verify failed', done['note'])
                self.assertIn('certificate verify failed', self.state()['webhook_error'])
            with mock.patch.object(e, 'webhook_address_problem', lambda host: 'points to 169.254.169.254'):
                self.secrets = ['https://metadata.example/t']
                with self.assertRaisesRegex(e.EfaError, '169.254'):
                    e.continuity_set(ns())
        state = self.state()
        self.assertEqual((state['alarm_email'], state['webhook'], state['auto']), ('oncall@mobile.example', 'https://push.example.eu/t', True))
        self.assertEqual(oct(os.stat(e.CONTINUITY_FILE).st_mode & 0o777), '0o600', 'the webhook holds a token')
        self.assertFalse(any('push.example.eu' in line for line in self.audit), 'the webhook address is not in the audit log')

    def test_manual_on_estimate_and_off(self):
        e = self.e
        with mock.patch.object(e, 'continuity_status', lambda _a: {}):
            self.space = Usage(100 * GB, 0, 12 * GB)
            with self.assertRaisesRegex(e.EfaError, 'too little free space'):
                e.continuity_set(ns(mode='on'))
            self.space = Usage(100 * GB, 0, 80 * GB)
            e._continuity_write({**e.continuity_state(), 'volume': [[int(e.time.time()), 10 * GB]]})
            done = e.continuity_set(ns(mode='on'))
            self.assertIn('about', done['note'])
            self.assertIn('no promise', done['note'])
            self.assertEqual(self.state()['by'], 'by hand')
            e.continuity_set(ns(mode='off'))
        self.assertEqual(self.state()['mode'], 'returning')
        self.assertIn(['postqueue', '-f'], self.runs)

    def test_spool_set_in_outage_keeps_the_new_lifetime_for_later(self):
        e = self.e
        e._continuity_write({**e.continuity_state(), 'mode': 'on', 'old_lifetime': '5d'})
        with mock.patch.object(e, 'spool_status', lambda _a: {}):
            e.spool_set(argparse.Namespace(maximal_queue_lifetime='30d', bounce_queue_lifetime='', initial_destination_concurrency=''))
            self.assertEqual(self.state()['old_lifetime'], '5d', 'the form sent back as it is')
            e.spool_set(argparse.Namespace(maximal_queue_lifetime='7d', bounce_queue_lifetime='', initial_destination_concurrency=''))
        self.assertEqual(self.state()['old_lifetime'], '7d')
        self.assertNotIn(('maximal_queue_lifetime', '7d'), self.sets)
        with mock.patch.object(e, 'spool_status', lambda _a: {}):
            e.spool_set(argparse.Namespace(maximal_queue_lifetime='40d', bounce_queue_lifetime='', initial_destination_concurrency=''))
        self.assertIn(('maximal_queue_lifetime', '40d'), self.sets, 'longer than the 30 days of the mode: at once')

    def test_upgrade_keeps_it_off_and_recommends_it(self):
        # An upgraded host has no settings file of the outage mode (the first boot of a new install switches automatic on).
        e = self.e
        self.assertFalse(os.path.exists(e.CONTINUITY_FILE))
        self.assertEqual(e.continuity_state()['auto'], False)
        self.assertEqual(e.continuity_status(None)['auto'], 'off')
        self.assertTrue(any('on is recommended' in text for text in e.continuity_notices()))
        self.assertEqual(e.continuity_watch_run(None, probe=lambda target: self.fail('no probe'), now=1)['auto'], False)

    def test_notices(self):
        e = self.e
        self.assertTrue(any('does not go on by itself' in str(text) for text in e.continuity_notices()))
        e._continuity_write({**e.continuity_state(), 'mode': 'on', 'since': 1000, 'by': 'automatic'})
        texts = [str(text) for text in e.continuity_notices()]
        self.assertTrue(any('Outage mode on since' in text for text in texts) and any('no alarm way outside' in text for text in texts), texts)
        self.assertEqual(e.continuity_banner(None)['continuity_banner']['mode'], 'on')
        e._continuity_write({**e.continuity_state(), 'mode': 'off'})
        self.assertIsNone(e.continuity_banner(None)['continuity_banner'])


class EmergencyLogin(Base):
    def setUp(self):
        super().setUp()
        e = self.e
        normal, sos = 'h:normal', 'h:help-me-now'  # the stored hashes of the fake web_password_hash below
        self.users = {'anna@example.org': {'password': normal, 'emergency_password': sos, 'role': 'user', 'disabled': 0},
                      'boss@example.org': {'password': 'h:x', 'emergency_password': sos, 'role': 'super', 'disabled': 0}}
        self.totp = {'anna@example.org': '123456', 'boss@example.org': '123456'}

        def query(sql, params=()):
            row = self.users.get(params[-1]) if params else None
            if sql.startswith('UPDATE users SET emergency_password'):
                row['emergency_password'] = params[0] if len(params) > 1 else ''
                return []
            if sql.startswith('SELECT emergency_password') or sql.startswith('SELECT password'):
                return [dict(row)] if row else []
            raise AssertionError(sql)

        def check(username, code):
            if code != self.totp.get(username):
                raise e.EfaError('Wrong 2FA code.')
            return True
        self.patches2 = [mock.patch.object(e, '_admin_query', query), mock.patch.object(e, 'totp_check', check),
                         mock.patch.object(e, '_totp_row', lambda username: {'active': 1} if username in self.totp else None),
                         mock.patch.object(e, 'web_password_hash', lambda password: 'h:' + password),
                         mock.patch.object(e, 'web_password_ok', lambda stored, password: stored == 'h:' + password)]
        for patch in self.patches2:
            patch.start()

    def tearDown(self):
        for patch in self.patches2:
            patch.stop()
        super().tearDown()

    def verify(self, username, password, code):
        self.secrets = [password, code]
        return self.e.emergency_login_verify(ns(username=username))

    def test_only_in_the_outage_mode_with_the_code(self):
        e = self.e
        with self.assertRaisesRegex(e.EfaError, 'not open'):
            self.verify('anna@example.org', 'help-me-now', '123456')
        e._continuity_write({**e.continuity_state(), 'mode': 'on'})
        self.assertEqual(self.verify('anna@example.org', 'help-me-now', '123456'), {'username': 'anna@example.org', 'role': 'user', 'emergency': True})
        failures = set()
        for args in (('anna@example.org', 'help-me-now', '000000'), ('anna@example.org', 'normal', '123456'), ('anna@example.org', 'help-me-now', ''),
                     ('nobody@example.org', 'help-me-now', '123456'), ('boss@example.org', 'help-me-now', '123456')):
            with self.assertRaises(e.EfaError) as caught:
                self.verify(*args)
            failures.add(str(caught.exception))
        self.assertEqual(failures, {e.EMERGENCY_LOGIN_FAILED}, 'one answer for every failure')
        e._continuity_write({**e.continuity_state(), 'mode': 'returning'})
        self.assertTrue(self.verify('anna@example.org', 'help-me-now', '123456')['emergency'], 'still on the way back')

    def test_set_up_needs_a_user_the_app_and_an_own_password(self):
        e = self.e
        with mock.patch.object(e, 'identity_now', {'username': 'boss@example.org', 'role': 'super'}):
            with self.assertRaisesRegex(e.EfaError, 'break-glass'):
                e.emergency_login_set(ns(mode='on'))
        with mock.patch.object(e, 'identity_now', {'username': 'anna@example.org', 'role': 'user'}), \
                mock.patch.object(e, 'password_problem', lambda password, username: '' if len(password) >= 12 else 'At least 12 characters.'):
            self.secrets = ['000000', 'a-long-emergency-pw', 'a-long-emergency-pw']
            with self.assertRaisesRegex(e.EfaError, 'Wrong 2FA code'):
                e.emergency_login_set(ns(mode='on'))
            self.users['anna@example.org']['password'] = 'h:a-long-emergency-pw'
            self.secrets = ['123456', 'a-long-emergency-pw', 'a-long-emergency-pw']
            with self.assertRaisesRegex(e.EfaError, 'of its own'):
                e.emergency_login_set(ns(mode='on'))
            self.secrets = ['123456', 'another-long-pw-1', 'another-long-pw-2']
            with self.assertRaisesRegex(e.EfaError, 'not the same'):
                e.emergency_login_set(ns(mode='on'))
            self.secrets = ['123456', 'another-long-pw-1', 'another-long-pw-1']
            self.assertEqual(e.emergency_login_set(ns(mode='on'))['emergency_login'], 'set')
            self.assertEqual(self.users['anna@example.org']['emergency_password'], 'h:another-long-pw-1')
            self.secrets = ['']
            self.assertEqual(e.emergency_login_set(ns(mode='off'))['emergency_login'], 'not set')
        self.assertIn('emergency login of anna@example.org set up by admin', self.audit)


class Subjects(Base):
    def test_emergency_list_has_the_subjects_of_the_queue(self):
        e = self.e
        queue = json.dumps({'queue_name': 'deferred', 'queue_id': '4ABC123', 'arrival_time': 1000, 'sender': 'a@example.com', 'message_size': 10,
                            'recipients': [{'address': 'anna@example.org'}]})

        def run(cmd, **_kwargs):
            if cmd[:2] == ['postqueue', '-j']:
                return types.SimpleNamespace(returncode=0, stdout=queue + '\n', stderr='')
            if cmd[:2] == ['postcat', '-hq']:
                return types.SimpleNamespace(returncode=0, stdout=b'Subject: =?utf-8?b?QW5nZWJvdA==?=\n\n', stderr=b'')
            raise AssertionError(cmd)
        with mock.patch.object(e, 'subprocess', types.SimpleNamespace(run=run)), \
                mock.patch.object(e, 'identity_now', {'username': 'anna@example.org', 'role': 'user'}), \
                mock.patch.object(e, '_admin_query', lambda *a: []):
            rows = e.emergency_list(argparse.Namespace(address='', reason=''))['mails']
        self.assertEqual([(row['id'], row['subject']) for row in rows], [('q:4ABC123', 'Angebot')])

    def test_subjects_are_kept_per_queue_id(self):
        e = self.e
        calls = []

        def run(cmd, **_kwargs):
            calls.append(cmd[2])
            return types.SimpleNamespace(returncode=0 if cmd[2] != 'GONE1' else 1, stdout=b'Subject: ' + cmd[2].encode() + b'\n\n')
        with mock.patch.object(e, 'subprocess', types.SimpleNamespace(run=run)):
            self.assertEqual(e._queue_subjects(['AAA1', 'BBB2', 'GONE1']), {'AAA1': 'AAA1', 'BBB2': 'BBB2', 'GONE1': ''})
            self.assertEqual(e._queue_subjects(['BBB2', 'CCC3']), {'BBB2': 'BBB2', 'CCC3': 'CCC3'})
        self.assertEqual(sorted(calls), ['AAA1', 'BBB2', 'CCC3', 'GONE1'], 'one postcat per mail, not per page')
        with open(e.QUEUE_SUBJECTS) as f:
            self.assertEqual(json.load(f), {'BBB2': 'BBB2', 'CCC3': 'CCC3'}, 'only the mail still listed')


if __name__ == '__main__':
    unittest.main()
