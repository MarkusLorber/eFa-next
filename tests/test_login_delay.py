# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""V3 (audit 2026-12-31): failed logins are counted per name in the database, not per address in the memory of efa-web.
From the 5th one each try waits 2^n seconds, at most 15 minutes; an unknown name waits the same; a good login or unlocking
the user sets it back; the table holds a hash of the name, never the name."""
import argparse
import re
import time
import unittest
from unittest import mock

from test_threat import load_efactl


class LoginDelay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.efactl = load_efactl()

    def setUp(self):
        self.rows, self.audit = {}, []

        def query(sql, params=()):
            sql = ' '.join(sql.split())
            if sql.startswith('SELECT wait_until'):
                return [{'wait_until': self.rows[params[0]][1]}] if params[0] in self.rows else []
            if sql.startswith('SELECT fails'):
                return [{'fails': self.rows[params[0]][0]}] if params[0] in self.rows else []
            if sql.startswith('REPLACE INTO login_delay'):
                self.rows[params[0]] = (params[1], params[2])
            elif sql.startswith('DELETE FROM login_delay WHERE name_sha256'):
                self.rows.pop(params[0], None)
            return []
        e = self.efactl
        patches = [mock.patch.object(e, '_admin_query', side_effect=query), mock.patch.object(e, '_audit', side_effect=self.audit.append)]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def login(self, name, good, now):
        e = self.efactl
        verify = (lambda args: {'username': name, 'role': 'user'}) if good else mock.Mock(side_effect=e.EfaError('Wrong user name or password.'))
        with mock.patch.object(e, '_user_verify', verify), mock.patch.object(e.time, 'time', return_value=now):
            try:
                return e.user_verify(argparse.Namespace(username=name))
            except e.EfaError as err:
                return str(err)

    def test_waits_grow_per_name_and_a_good_login_sets_back(self):
        e = self.efactl
        self.assertEqual([e.login_delay_seconds(n) for n in (1, 4, 5, 6, 7, 20)], [0, 0, 2, 4, 8, 900])
        now = 1000.0
        for _ in range(4):
            self.assertEqual(self.login('Anna@Kunde.example', False, now), 'Wrong user name or password.')
        self.assertEqual(self.login('anna@kunde.example', False, now), 'Wrong user name or password.', 'the 5th: its wait starts now')
        self.assertEqual(self.login('anna@kunde.example', True, now + 1), e.LOGIN_DELAYED, 'within the wait even the right password waits')
        self.assertTrue(self.audit and 'waits' in self.audit[0])
        self.assertEqual(self.login('anna@kunde.example', True, now + 3)['username'], 'anna@kunde.example', 'after the wait: no hard lock')
        self.assertEqual(self.rows, {}, 'a good login sets it back')
        self.assertTrue(all(re.fullmatch('[0-9a-f]{64}', key) for key in self.rows))

    def test_an_unknown_name_waits_the_same_and_no_name_is_stored(self):
        for _ in range(6):
            self.login('nobody@x.example', False, 50.0)
        self.assertEqual(self.login('nobody@x.example', False, 51.0), self.efactl.LOGIN_DELAYED)
        (key, (fails, until)), = self.rows.items()
        self.assertEqual((fails, until), (5, 52.0), 'a try within the wait is refused and not counted')
        self.assertNotIn('nobody', key)

    def test_unlocking_the_user_ends_the_wait(self):
        e = self.efactl
        for _ in range(5):
            self.login('bob', False, time.time())
        with mock.patch.object(e, '_load_identity', return_value={'grants': {}, 'memberships': []}), \
             mock.patch.object(e, '_check_user_change'), mock.patch.object(e, 'user_show', return_value={}), \
             mock.patch.object(e, '_admin_query', side_effect=lambda sql, params=(): [{'1': 1}] if sql.startswith('SELECT 1') else self.rows.pop(e._login_key('bob'), None) and []):
            e.user_state(argparse.Namespace(username='bob', mode='on'))
        self.assertEqual(self.rows, {})


if __name__ == '__main__':
    unittest.main()
