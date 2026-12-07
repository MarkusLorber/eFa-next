# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""The platform per release of Enterprise Linux: detect() by /etc/os-release (fixtures for EL9 and EL10), the EL10
differences (Valkey, lmdb tables), and the Postfix table type in the setup steps."""

import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import types
import unittest
from unittest import mock

from efa_testlib import RootTestCase, c

import efa_platform
import efa_platform_el10
import efa_platform_el9
import efa_services as s

OS_RELEASE = {
    'el9': 'NAME="AlmaLinux"\nVERSION_ID="9.8"\nID="almalinux"\nID_LIKE="rhel centos fedora"\n',
    'el10': 'NAME="AlmaLinux"\nVERSION_ID="10.1"\nID="almalinux"\nID_LIKE="rhel centos fedora"\n',
    'rocky10': 'NAME="Rocky Linux"\nVERSION_ID="10.0"\nID="rocky"\nID_LIKE="rhel centos fedora"\n',
    'rhel10': 'NAME="Red Hat Enterprise Linux"\nVERSION_ID="10.1"\nID="rhel"\nID_LIKE="centos fedora"\n',
    'el8': 'NAME="AlmaLinux"\nVERSION_ID="8.10"\nID="almalinux"\nID_LIKE="rhel centos fedora"\n',
    'debian': 'NAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n',
}


def load_efactl():
    """efactl as a module, as tests/test_efactl_calls.py loads it."""
    for name in ('grp', 'pwd', 'fcntl', 'syslog', 'termios', 'resource'):
        sys.modules.setdefault(name, __import__(name) if importlib.util.find_spec(name) else types.ModuleType(name))
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'next', 'usr', 'sbin', 'efactl')
    loader = importlib.machinery.SourceFileLoader('efactl_el10', path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader('efactl_el10', loader))
    loader.exec_module(module)
    return module


class Detect(RootTestCase):
    def detect(self, name):
        self.write('etc/os-release', OS_RELEASE[name])
        return efa_platform.detect()

    def test_releases(self):
        self.assertIs(type(self.detect('el9')), efa_platform_el9.EL9)
        self.assertIs(type(self.detect('el10')), efa_platform_el10.EL10)
        self.assertIs(type(self.detect('rocky10')), efa_platform_el10.EL10)
        self.assertIs(type(self.detect('rhel10')), efa_platform_el10.EL10)
        for name in ('el8', 'debian'):
            with self.assertRaises(c.StepError):
                self.detect(name)


class Differences(unittest.TestCase):
    def test_oval_of_the_10_releases(self):
        # G7-4: the CVE watch of an EL10 host reads the advisories of its own release, never those of 9.
        url = efa_platform_el10.EL10.OVAL_SOURCES['almalinux']
        self.assertIn('10', url.rsplit('/', 1)[1])
        self.assertNotIn('-9', url)
        # R7-1: Rocky 10 and RHEL 10 publish no OVAL file (404): no feed rather than a dead address, and never the one of 9.
        self.assertIsNone(efa_platform_el10.EL10.OVAL_SOURCES['rocky'])
        self.assertIsNone(efa_platform_el10.EL10.OVAL_SOURCES['rhel'])
        self.assertEqual(set(efa_platform_el10.EL10.OVAL_SOURCES), set(efa_platform_el9.EL9.OVAL_SOURCES))

    def test_valkey_on_el10(self):
        el9, el10 = efa_platform_el9.EL9(), efa_platform_el10.EL10()
        self.assertEqual(el9.service('redis'), 'redis')
        self.assertEqual(el10.service('redis'), 'valkey')
        self.assertEqual(el9.path('redis_conf'), '/etc/redis/redis.conf')
        self.assertEqual(el10.path('redis_conf'), '/etc/valkey/valkey.conf')
        self.assertEqual(el10.path('redis_dir'), '/var/lib/valkey')
        # Everything else stays as on EL9.
        self.assertEqual(el10.service('mta'), 'postfix')
        self.assertEqual(el10.path('cert_file'), el9.path('cert_file'))

    def test_release_data(self):
        el10 = efa_platform_el10.EL10()
        self.assertIn('centos-10', el10.REPOSITORIES['rspamd'])
        self.assertIn('EPEL 10', el10.REPOSITORIES['clamav'])
        self.assertEqual(el10.VERSIONS['python'], '3.12')
        self.assertFalse(el10.SHA1_SIGNATURES)
        self.assertTrue(efa_platform_el9.EL9.SHA1_SIGNATURES)


class Valkey(RootTestCase):
    def test_redis_calls_reach_valkey_on_el10(self):
        efa_platform_el10.EL10().service_restart('redis')
        efa_platform_el9.EL9().service_restart('redis')
        restarts = [call for call in self.runner.calls if call[:2] == ['systemctl', 'restart']]
        self.assertEqual(restarts, [['systemctl', 'restart', 'valkey'], ['systemctl', 'restart', 'redis']])

    def test_sandbox_of_valkey(self):
        """efactl service-harden on EL10: the drop-in for valkey.service with its folders, none for redis (an alias there)."""
        efactl = load_efactl()
        text = efactl.sandbox_text('valkey')
        self.assertIn('ReadWritePaths=/run /var/lib/valkey -/var/log/valkey', text)
        # Valkey runs as its own user: no option that implies NoNewPrivileges (its SELinux domain change).
        for option in ('NoNewPrivileges', 'ProtectKernelTunables', 'ProtectControlGroups', 'RestrictSUIDSGID'):
            self.assertNotIn(option, text)
        written = []
        el10 = efa_platform_el10.EL10()
        fake = mock.Mock(UNIT_ALIASES=el10.UNIT_ALIASES, service_exists=lambda name: True, service_is_active=lambda name: True,
                         service_hardening=lambda name, on: False, _dropin=lambda name, file, text: written.append(name) or True)
        with mock.patch.object(efactl, '_platform', return_value=fake), mock.patch.object(efactl, '_json_write'), \
                mock.patch.object(efactl, '_audit'), mock.patch.object(efactl, '_stays_active', return_value=True):
            efactl.service_harden(types.SimpleNamespace(mode='on'))
        self.assertIn('valkey', written)
        self.assertNotIn('redis', written)

    def test_cli_and_account(self):
        self.assertEqual(efa_platform_el10.EL10().path('redis_cli'), '/usr/bin/valkey-cli')
        self.assertEqual(efa_platform_el9.EL9().path('redis_cli'), '/usr/bin/redis-cli')
        self.assertEqual(efa_platform_el10.EL10().account('redis_user'), 'valkey')
        self.assertEqual(efa_platform_el9.EL9().account('redis_user'), 'redis')


class ActiveZones(unittest.TestCase):
    def test_firewalld_2_default_suffix(self):
        efactl = load_efactl()
        el9 ='public\n  interfaces: ens192\ntrusted\n  sources: 10.0.0.0/8\n'
        # firewalld 2 (EL10) marks the default zone on its line.
        el10 = 'public (default)\n  interfaces: enp0s3\ntrusted\n  sources: 10.0.0.0/8\n'
        self.assertEqual(efactl.active_zone_names(el9), ['public', 'trusted'])
        self.assertEqual(efactl.active_zone_names(el10), ['public', 'trusted'])
        self.assertEqual(efactl.active_zone_names(''), [])


class MapType(RootTestCase):
    def test_default_per_release(self):
        # The fake postconf answers hash for default_database_type, as EL9 does.
        self.assertEqual(efa_platform_el9.EL9().map_type(), 'hash')
        self.runner.explicit['default_database_type'] = 'lmdb'
        self.assertEqual(efa_platform_el9.EL9().map_type(), 'lmdb')
        self.runner.explicit['default_database_type'] = ''
        self.assertEqual(efa_platform_el10.EL10().map_type(), 'lmdb')
        self.runner.explicit['default_database_type'] = 'nonsense'
        self.assertEqual(efa_platform_el9.EL9().map_type(), 'hash')

    def test_setup_tables_follow_the_type(self):
        el9 = s.postfix_fixed('hash')
        self.assertEqual(el9['transport_maps'], 'hash:/etc/postfix/transport')
        self.assertTrue(el9['smtpd_tls_session_cache_database'].startswith('btree:'))
        el10 = s.postfix_fixed('lmdb')
        self.assertEqual(el10['transport_maps'], 'lmdb:/etc/postfix/transport')
        self.assertTrue(el10['smtpd_tls_session_cache_database'].startswith('lmdb:'))
        self.assertTrue(el10['smtp_tls_session_cache_database'].startswith('lmdb:'))
        self.assertNotIn('hash:', ' '.join(el10.values()))
        self.assertNotIn('btree:', ' '.join(el10.values()))


class OvalNotices(unittest.TestCase):
    """R7-1: a missing or failing OVAL feed is said on the dashboard, never silently blind."""

    @classmethod
    def setUpClass(cls):
        cls.efactl = load_efactl()

    def notices(self, status, ok_age):
        return self.efactl.oval_notices(status, 1000000 - ok_age, 1000000)

    def test_good_feed_is_quiet(self):
        for status in ('', 'loaded', 'unchanged'):
            self.assertEqual(self.notices(status, 10 * 86400), [], status)

    def test_no_feed_for_the_distribution(self):
        found = self.notices('no OVAL data for this system', 0)
        self.assertEqual(len(found), 1)
        self.assertIn('publishes no OVAL', found[0])

    def test_refused_address_and_broken_file_at_once(self):
        for status in ('not loaded: HTTP 404', 'parse failed: not a bzip2 file'):
            found = self.notices(status, 60)
            self.assertEqual(len(found), 1, status)
            self.assertIn(status, found[0])

    def test_network_error_only_after_a_day(self):
        status = 'not loaded, the last copy is used: timed out'
        self.assertEqual(self.notices(status, 3600), [])
        self.assertEqual(self.notices('not loaded: HTTP 503', 3600), [])
        self.assertEqual(len(self.notices(status, 86400 + 60)), 1)


class SelinuxDomains(RootTestCase):
    """2026-11-18: on EL10 the policy of ClamAV (CRB) and fail2ban come in packages of their own; the security check names the
    command of the platform, and the enabled repositories decide whether leapp takes the extra modules along."""

    def test_the_commands_name_crb_and_the_packages(self):
        fix = efa_platform_el10.EL10.SELINUX_DOMAIN_FIX
        self.assertIn('--enablerepo=crb install selinux-policy-targeted-extra', fix['selinux-policy-targeted-extra'])
        self.assertIn('install fail2ban-selinux', fix['fail2ban-selinux'])
        self.assertIn('restorecon', fix['antivirus_t'])

    def test_the_database_is_labelled_before_clamd_starts_confined(self):
        import subprocess
        for name in ('selinux-policy-targeted-extra', 'antivirus_t'):
            ran = []
            with mock.patch.object(c, 'run', lambda cmd, **kw: ran.append(cmd) or subprocess.CompletedProcess(cmd, 0, 'active', '')),                     mock.patch.object(efa_platform_el10.EL10, 'manager_running', lambda self: True):
                efa_platform_el10.EL10().selinux_domain_fix(name)
            label = next(i for i, cmd in enumerate(ran) if cmd[0] == 'restorecon' and '/var/lib/clamav' in cmd and '-R' in cmd)
            self.assertGreater(ran.index(['systemctl', 'restart', 'clamd@scan']), label)

    def test_repos_enabled_reads_the_ids(self):
        import subprocess
        listed = "repo id    repo name\nbaseos     AlmaLinux 10 - BaseOS\ncrb        AlmaLinux 10 - CRB\n"
        with mock.patch.object(c, 'run', lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, listed, '')):
            self.assertEqual(efa_platform_el9.EL9().repos_enabled(), ['baseos', 'crb'])


class SshLoginSeen(RootTestCase):
    """Hans 2026-11-29: root login through SSH goes off on an upgrade only after the other admin logged in through SSH once.
    The journal of sshd, wtmp (also rotated) and lastlog; a console login, root's own login and a forged line do not count."""

    W = efa_platform_el9.EL9.WTMP
    L = efa_platform_el9.EL9.LASTLOG

    def wtmp(self, name, *records):
        data = b''.join(self.W.pack(kind, 1, line, b'', user, host, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'')
                        for kind, line, user, host in records)
        with open(self.path('var/log/' + name), 'wb') as fh:
            fh.write(data)

    def seen(self, user='admin'):
        with mock.patch('pwd.getpwnam', return_value=types.SimpleNamespace(pw_uid=3)):
            return efa_platform_el9.EL9().ssh_login_seen(user)

    def test_no_record_no_login(self):
        os.makedirs(self.path('var/log'), exist_ok=True)
        self.assertFalse(self.seen())
        journal = [call for call in self.runner.calls if call[0] == 'journalctl'][0]
        self.assertIn('_COMM=sshd', journal)   # fields journald sets itself: logger -t sshd does not count
        self.assertIn('_COMM=sshd-session', journal)

    def test_journal(self):
        self.runner._journalctl = lambda cmd, _: subprocess.CompletedProcess(cmd, 0, 'Accepted password for admin from 192.0.2.7 port 5 ssh2' + chr(10), '')
        self.assertTrue(self.seen())

    def test_wtmp(self):
        os.makedirs(self.path('var/log'), exist_ok=True)
        self.wtmp('wtmp', (7, b'tty1', b'admin', b''), (7, b'pts/0', b'root', b'192.0.2.7'), (8, b'pts/1', b'admin', b'192.0.2.7'))
        self.assertFalse(self.seen(), 'console, root and a dead process do not count')
        with open(self.path('var/log/wtmp-20261101.gz'), 'wb') as fh:
            fh.write(bytes([31, 139]) + b'x' * 100)
        self.wtmp('wtmp-20261101', (7, b'pts/2', b'admin', b'192.0.2.7'))
        self.assertTrue(self.seen(), 'a login in the rotated wtmp')
        self.assertFalse(self.seen('admin2'))

    def test_lastlog(self):
        os.makedirs(self.path('var/log'), exist_ok=True)
        with open(self.path('var/log/lastlog'), 'wb') as fh:
            fh.write(b'\0' * self.L.size * 3 + self.L.pack(1700000000, b'tty1', b''))
        self.assertFalse(self.seen(), 'a console login')
        with open(self.path('var/log/lastlog'), 'wb') as fh:
            fh.write(b'\0' * self.L.size * 3 + self.L.pack(1700000000, b'pts/0', b'192.0.2.7'))
        self.assertTrue(self.seen())
        with mock.patch('pwd.getpwnam', side_effect=KeyError('admin')):
            self.assertFalse(efa_platform_el9.EL9().ssh_login_seen('admin'))


if __name__ == '__main__':
    unittest.main()
