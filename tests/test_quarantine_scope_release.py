# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""V1 (audit 2026-12-31): a held mail to a@kunde-a and b@kunde-b. The limited admin of kunde-a releases it: only a gets it, it
stays held for b; the admin of kunde-a does not see b. A super admin then releases the rest: b gets it, the queue file goes."""
import argparse
import unittest
from unittest import mock

from test_threat import load_efactl

MAIL = {'id': 'ABC123DEF', 'sender': 'x@sender.example', 'recipients': ['a@kunde-a.example', 'b@kunde-b.example'], 'arrived': 1, 'size': 10}


class ScopedRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.efactl = load_efactl()

    def setUp(self):
        e, self.state, self.runs, self.audit = self.efactl, {}, [], []
        self.queue = {MAIL['id']}

        def run(cmd, **kwargs):
            self.runs.append(list(cmd))
            if cmd[0] == 'postsuper' and cmd[1] == '-d':
                self.queue.discard(cmd[2])
            return mock.Mock(returncode=0, stdout=b'Subject: x\n\nbody\n')

        def held():
            return [{**MAIL, 'handled': (self.state.get(MAIL['id']) or {}).get('rcpts') or {}}] if MAIL['id'] in self.queue else []
        for patch in (mock.patch.object(e.subprocess, 'run', side_effect=run), mock.patch.object(e, '_held_mail', side_effect=held),
                      mock.patch.object(e, '_json_read', side_effect=lambda path, default: dict(self.state)),
                      mock.patch.object(e, '_json_write', side_effect=lambda path, data: (self.state.clear(), self.state.update(data))),
                      mock.patch.object(e, '_audit', side_effect=self.audit.append), mock.patch.object(e, '_dmarc_who', return_value='admin-a')):
            patch.start()
            self.addCleanup(patch.stop)

    def as_(self, domains):
        return mock.patch.object(self.efactl, 'identity_now', {'username': 'x', 'role': 'domain', 'domains': domains, 'tenant_id': 1})

    def test_the_admin_of_a_releases_only_for_a(self):
        e = self.efactl
        with self.as_(['kunde-a.example']):
            out = e.quarantine_release(argparse.Namespace(id=MAIL['id']))
        self.assertEqual(out, {'released': MAIL['id'], 'delivered_to': ['a@kunde-a.example'], 'still_held_for': 1})
        self.assertIn(['sendmail', '-G', '-i', '-f', 'x@sender.example', '--', 'a@kunde-a.example'], self.runs)
        self.assertFalse([r for r in self.runs if r[0] == 'postsuper'], 'the queue file stays for b')
        self.assertEqual(self.state, {MAIL['id']: {'rcpts': {'a@kunde-a.example': 'released'}}})
        self.assertIn('still held for b@kunde-b.example', self.audit[-1])
        with self.as_(['kunde-a.example']):
            listing = e.scoped_result(e.identity_now, 'quarantine-list', {'quarantine': e._held_mail()})
            self.assertEqual(listing['quarantine'], [], 'handled for a: gone from the list of A')
            with self.assertRaises(e.EfaError):
                e.quarantine_release(argparse.Namespace(id=MAIL['id']))
        with self.as_(['kunde-b.example']):
            listing = e.scoped_result(e.identity_now, 'quarantine-list', {'quarantine': e._held_mail()})
            self.assertEqual(listing['quarantine'][0]['recipients'], ['b@kunde-b.example'], 'B sees only b')
        self.runs.clear()
        with self.as_(None):
            out = e.quarantine_release(argparse.Namespace(id=MAIL['id']))
        self.assertEqual(out['delivered_to'], ['b@kunde-b.example'])
        self.assertEqual([r[0] for r in self.runs[:2]], ['postcat', 'sendmail'])
        self.assertIn(['postsuper', '-d', MAIL['id']], self.runs, 'all handled: the queue file goes, a is not delivered twice')
        self.assertEqual(self.state, {})

    def test_a_super_admin_releases_the_whole_mail_as_before(self):
        with self.as_(None):
            self.efactl.quarantine_release(argparse.Namespace(id=MAIL['id']))
        self.assertEqual(self.runs, [['postsuper', '-r', MAIL['id']]])

    def test_delete_by_the_admin_of_a_keeps_it_for_b(self):
        with self.as_(['kunde-a.example']):
            out = self.efactl.quarantine_delete(argparse.Namespace(id=MAIL['id'], confirm='yes'))
        self.assertEqual((out['deleted_for'], out['still_held_for']), (['a@kunde-a.example'], 1))
        self.assertFalse([r for r in self.runs if r[0] in ('postsuper', 'sendmail')])


if __name__ == '__main__':
    unittest.main()
