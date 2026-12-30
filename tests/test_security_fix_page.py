# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""Hans 2026-12-01: each finding of the security self check has a button that opens a small wizard in a popup: solve (it asks
how, shows what changes, then one efactl call), ignore for a while, ignore for good. Ignored findings fold away; the master
shows the findings of every node, loaded after the page."""
import re
import time
import unittest

import page_budget

from test_bec_page import SCHEMA, load_web

import efa_nav  # noqa: E402  (path set by test_bec_page)

ZONE = {'level': 'problem', 'title': 'Interface eth0 in zone trusted, which lets everything in', 'detail': 'Every port ...', 'fix': 'Move it',
        'kind': 'zone-accept', 'key': 'a' * 16, 'data': {'zone': 'trusted', 'interfaces': ['eth0']}}
PORT = {'level': 'warning', 'title': 'Port 9443/tcp is open to the network', 'detail': 'python3 (python3)', 'fix': 'Stop it',
        'kind': 'port-open', 'key': 'b' * 16, 'data': {'port': 9443, 'proto': 'tcp', 'process': 'python3'}}
TLS = {'level': 'warning', 'title': 'Postfix still allows TLS 1.0 and 1.1', 'detail': 'x', 'fix': 'tls-min-set', 'kind': 'tls', 'key': 'c' * 16}
FIXABLE = {'zone-accept': ['move'], 'zone-empty-rules': ['move', 'blocklist', 'remove'], 'port-open': ['allow', 'close', 'exclude']}


class SecurityFixPage(unittest.TestCase):
    https = {'base_url': 'https://localhost'}

    @classmethod
    def setUpClass(cls):
        cls.web = load_web()

    def setUp(self):
        names = {name for section in efa_nav.PAGES['sec']['sections'] for name in section[1]} | {'settings', 'security-ignore', 'security-fix',
                                                                                                  'security-fix-options', 'cluster-security'}
        self.schema = {name: SCHEMA[name] for name in names if name in SCHEMA}
        self.calls = []
        self.status = {'security-status': {'checked': '2026-12-01 08:00', 'level': 'problem', 'findings': [ZONE, PORT, TLS], 'fixable': FIXABLE,
                                           'cluster_role': 'none',
                                           'ignored': [{**TLS, 'key': 'd' * 16, 'title': 'Old one', 'ignore': {'mode': 'permanent', 'reason': 'site decision',
                                                                                                               'by': 'admin', 'at': '2026-12-01 08:00'}}]},
                       'security-fix-options': {'zones': ['public', 'internal'], 'interfaces': ['eth0'], 'needed': ['25/tcp', '443/tcp'],
                                                'listening': [{'port': '9443/tcp', 'process': 'python3', 'needed': False}]}}
        self.web.reauth_ok = lambda form: True

        def fake(*args, secrets_in=None, who=None):
            self.calls.append(args)
            if args[0] == 'schema':
                return True, self.schema
            if args[0] == 'session-check':
                return True, {'active': True}
            if args[0] == 'security-fix' and '--preview=yes' in args:
                return True, {'changes': ['interface eth0: zone trusted -> public'], 'warnings': []}
            if args[0] == 'security-fix':
                return True, {'action': 'move', 'solved': True, 'done': ['--zone=public --change-interface=eth0'], 'confirm_until': '2026-12-01 08:10:00'}
            if args[0] == 'security-ignore':
                return True, {'mode': 'temp', 'level': 'problem'}
            if args[0] == 'cluster-security':
                return True, {'findings': [{**ZONE, 'nodes': ['mx1', 'mx2'], 'details': {'mx1': 'a', 'mx2': 'b'}}], 'unreachable': ['mx3: timeout'],
                              'job': {'state': 'running', 'values': {'action': 'move'}, 'hosts': [{'host': 'mx1', 'result': {'solved': True}}]}}
            return True, self.status.get(args[0], {})
        self.web.efactl = fake
        self.web.efactl_read = fake
        self.client = self.web.app.test_client()
        with self.client.session_transaction(**self.https) as sess:
            sess.update(admin=True, csrf='token', sid='secfix', lang='en', view='standard')
        self.web.active_sessions['secfix'] = time.time() + 600
        self.web.session_checked['secfix'] = time.time()

    def post(self, data):
        reply = self.client.post(f"/secfix/{ZONE['key']}", data={'csrf': 'token', **data}, **self.https)
        self.assertEqual(reply.status_code, 200)
        return reply.get_data(as_text=True)

    def test_every_finding_has_the_button_and_ignored_fold(self):
        for view in ('standard', 'expert'):
            with self.client.session_transaction(**self.https) as sess:
                sess['view'] = view
            html = self.client.get('/p/sec', **self.https).get_data(as_text=True)
            self.assertEqual(len(re.findall(r'href="/secfix/[0-9a-f]{16}" data-secfix', html)), 3, view)
            self.assertIn('<details class="fold secign">', html)
            self.assertIn('site decision', html)
            self.assertIn('name="mode" value="remove"', html, 'show again')

    def test_solve_steps_preview_then_one_call(self):
        start = self.client.get(f"/secfix/{ZONE['key']}", **self.https).get_data(as_text=True)
        for value in ('solve', 'temp', 'permanent'):
            self.assertIn(f'name="choice" value="{value}"', start)
        self.assertIn('class="secfix-form"', start)
        self.assertIn("form.getAttribute('action')", self.web.COPY_JS, 'a field named action hides form.action')
        how = self.post({'step': 'start', 'choice': 'solve'})
        self.assertIn('name="action" value="move"', how)
        self.assertIn('9443/tcp python3', how, 'what listens now')
        values = self.post({'step': 'how', 'choice': 'solve', 'action': 'move'})
        self.assertIn('name="zone" value="internal"', values)
        self.assertIn('name="ports" value="9443/tcp"', values)
        preview = self.post({'step': 'values', 'choice': 'solve', 'action': 'move', 'zone': 'public', 'ports': '9443/tcp', 'sources': '10.0.0.0/8'})
        self.assertIn('interface eth0: zone trusted -&gt; public', preview)
        self.assertFalse([call for call in self.calls if call[0] == 'security-fix' and '--preview=yes' not in call], 'nothing applied before the preview')
        done = self.post({'step': 'preview', 'go': 'apply', 'choice': 'solve', 'action': 'move', 'zone': 'public', 'ports': '9443/tcp', 'sources': '10.0.0.0/8'})
        applied = [call for call in self.calls if call[0] == 'security-fix' and '--preview=yes' not in call]
        self.assertEqual(applied, [('security-fix', f"--key={ZONE['key']}", '--action=move', '--zone=public', '--sources=10.0.0.0/8', '--ports=9443/tcp')])
        self.assertIn('data-secfix-done', done)
        self.assertIn('name="go" value="confirm"', done, 'keep the change')
        # Solved: the finding is gone from the check, Keep the change still confirms the firewall change.
        self.status['security-status']['findings'] = [PORT, TLS]
        kept = self.post({'step': 'done', 'go': 'confirm'})
        self.assertIn(('firewall-confirm',), self.calls)
        self.assertIn('The firewall change is kept.', kept)

    def test_ignore_needs_a_reason_and_days_from_the_list(self):
        page = self.post({'step': 'start', 'choice': 'temp'})
        self.assertIn('name="days" value="90"', page)
        self.assertIn('A reason of at least 5 characters.', self.post({'step': 'ignore', 'choice': 'temp', 'days': '30', 'reason': 'no'}))
        self.post({'step': 'preview', 'go': 'apply', 'choice': 'temp', 'days': '30', 'reason': 'monitoring of the site'})
        self.assertIn(('security-ignore', f"--key={ZONE['key']}", '--mode=temp', '--reason=monitoring of the site', '--days=30'), self.calls)

    def test_permanent_ignore_of_a_problem_asks_the_password(self):
        page = self.post({'step': 'ignore', 'choice': 'permanent', 'reason': 'decided by the site'})
        self.assertIn('name="reauth"', page)
        self.web.reauth_ok = lambda form: False
        self.post({'step': 'preview', 'go': 'apply', 'choice': 'permanent', 'reason': 'decided by the site'})
        self.assertFalse([call for call in self.calls if call[0] == 'security-ignore'])

    def test_permanent_ignore_asks_on_every_way_in(self):
        self.web.reauth_ok = lambda form: False
        body = {'key': TLS['key'], 'mode': 'permanent', 'reason': 'decided by the site'}
        self.client.post('/run/security-ignore', data={'csrf': 'token', **body}, **self.https)
        self.web.api_schema_for_user = lambda: self.schema
        reply = self.client.post('/api/v1/security-ignore', json=body, **self.https)
        self.assertEqual(reply.status_code, 403, 'a token alone never hides a finding for good')
        self.assertFalse([call for call in self.calls if call[0] == 'security-ignore'], 'no way around the password')
        # A warning here may be a problem on another node.
        self.assertTrue(self.web.secfix_reauth(TLS, {'choice': 'permanent', 'nodes': 'all'}))
        self.assertFalse(self.web.secfix_reauth(TLS, {'choice': 'permanent', 'nodes': ''}))

    def test_dashboard_names_ignored_findings(self):
        with self.web.app.test_request_context(base_url='https://localhost'):
            self.assertIsNone(self.web.ignored_note([]))
            self.assertEqual(self.web.ignored_note([TLS]), '1 ignored')
            self.assertEqual(self.web.ignored_note([TLS, ZONE]), '2 ignored, 1 of them problems')

    def test_forged_values_are_dropped(self):
        page = self.post({'step': 'how', 'choice': 'solve', 'action': 'rm -rf'})
        self.assertIn('Choose a value from the list.', page)
        self.assertEqual(self.client.get('/secfix/zzzz', **self.https).status_code, 404)
        self.assertEqual(self.client.get('/secfix/' + 'e' * 16, **self.https).status_code, 404)

    def test_cluster_section_on_the_master(self):
        self.status['security-status']['cluster_role'] = 'master'
        html = self.client.get('/p/sec', **self.https).get_data(as_text=True)
        self.assertIn('data-secfix-cluster="/sec-cluster"', html)
        part = self.client.get('/sec-cluster', **self.https).get_data(as_text=True)
        self.assertIn('>mx2</span>', part)
        self.assertIn('nodes=mx1,mx2', part.replace('%2C', ','))
        self.assertIn('data-running', part)
        self.assertIn('mx3: timeout', part)
        self.assertIn('Last job: Move the interface into a zone that allows only what is needed (running', part)
        start = self.client.get(f"/secfix/{ZONE['key']}?nodes=mx1,mx2", **self.https).get_data(as_text=True)
        self.assertIn('name="nodes" value="all"', start)
        self.assertIn('name="nodes" value="mx2"', start)

    def test_page_time(self):
        for view in ('standard', 'expert'):
            with self.client.session_transaction(**self.https) as sess:
                sess['view'] = view
            self.client.get('/p/sec', **self.https)
            started = time.perf_counter()
            self.client.get('/p/sec', **self.https)
            self.assertLess(time.perf_counter() - started, page_budget.SECONDS, view)


if __name__ == '__main__':
    unittest.main()
