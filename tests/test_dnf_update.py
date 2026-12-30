# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""6.0.0.10 (Hans 2026-12-09): dnf update takes eFa-next from its repository, with the safety steps of the updater. The
repository file is on, signed and pinned; the dnf plugin efa_guard leaves eFa-next out in a cluster and for dnf-automatic,
takes a backup and the way back before, and after dnf checks the health and goes back to the version before when it fails."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

from test_threat import load_efactl, TOP  # noqa: E402

EFACTL = load_efactl()
sys.path.insert(0, os.path.join(TOP, 'next', 'usr', 'lib', 'eFa', 'python'))
import efa_dnf_guard as guard  # noqa: E402


class RepoFile(unittest.TestCase):
    def test_text(self):
        text = EFACTL.efa_repo_text('el10')
        for line in ('[efa-next]', 'baseurl=https://repo.efa-next.eu/el10/', 'enabled=1', 'gpgcheck=1', 'repo_gpgcheck=1',
                     'gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-efa-next', 'includepkgs=eFa-next eFa-next-base'):
            self.assertIn(line + '\n', text)
        self.assertIn('baseurl=https://mirror.example.org/efa/el9/\n', EFACTL.efa_repo_text('el9', 'https://mirror.example.org/efa/el9'))

    def test_heal_writes_over_an_old_file(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        path = folder + '/efa-next.repo'
        with open(path, 'w') as f:
            f.write('[efa-next]\nbaseurl=https://repo.efa-next.eu/el10/\nenabled=0\n\n[efa-next-testing]\nbaseurl=https://repo.efa-next.eu/el9/testing/\n')
        with mock.patch.object(EFACTL, 'EFA_REPO_FILE', path), mock.patch.object(EFACTL, 'MIRROR_FILE', folder + '/mirror.json'), \
                mock.patch.object(EFACTL, 'EL_RELEASE', 'el10'), mock.patch.object(EFACTL, '_audit'):
            self.assertTrue(EFACTL.efa_repo_heal()['changed'])
            self.assertFalse(EFACTL.efa_repo_heal()['changed'])
        with open(path) as f:
            text = f.read()
        self.assertIn('enabled=1', text)
        self.assertNotIn('testing', text)


class Plugin(unittest.TestCase):
    def test_left_out(self):
        self.assertEqual(guard.leave_out('none', False, {}), '')
        self.assertIn('update-install --confirm yes', guard.leave_out('master', False, {}))
        self.assertIn('master leads', guard.leave_out('client', False, {}))
        self.assertIn('maintenance', guard.leave_out('none', True, {}))
        self.assertEqual(guard.leave_out('client', True, {'EFA_DNF_GUARD': 'off'}), '', 'efactl itself passes')

    def test_touches_only_the_repository_packages(self):
        pkg = lambda name, repo: types.SimpleNamespace(name=name, reponame=repo)
        self.assertTrue(guard.touches([pkg('postfix', 'baseos'), pkg('eFa-next', 'efa-next')]))
        self.assertFalse(guard.touches([pkg('eFa-next', '@commandline'), pkg('rspamd', 'rspamd')]))

    def test_cluster_role(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        self.assertEqual(guard.cluster_role(folder), 'none')
        os.makedirs(folder + '/eFa/cluster')
        with open(folder + '/eFa/cluster/cluster.json', 'w') as f:
            json.dump({'role': 'client'}, f)
        self.assertEqual(guard.cluster_role(folder), 'client')

    def test_before_answer(self):
        done = lambda code, out: (lambda *a, **k: subprocess.CompletedProcess(a, code, out, ''))
        self.assertEqual(guard.run_before(done(0, '{"ok": true}')), '')
        self.assertEqual(guard.run_before(done(1, '{"error": "Maintenance mode is on."}')), 'Maintenance mode is on.')
        seen = {}
        guard.run_before(lambda argv, **k: seen.update(k) or subprocess.CompletedProcess(argv, 0, '{"ok": true}', ''))
        self.assertEqual(seen['env']['EFA_DNF_GUARD'], 'off')

    def test_after_step_starts_in_its_own_unit(self):
        platform = mock.MagicMock()
        platform.job_start.return_value = True
        self.assertTrue(guard.start_after(4711, platform))
        platform.job_start.assert_called_once_with('efa-update-dnf-after', ['/usr/sbin/efactl', 'update-dnf-after', '--pid', '4711'])


class Steps(unittest.TestCase):
    def setUp(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        self.folder = folder
        for name, value in (('UPDATE_DNF', folder + '/dnf.json'), ('UPDATE_PREVIOUS', folder + '/prev.json'), ('UPDATE_FILE', folder + '/au.json')):
            patcher = mock.patch.object(EFACTL, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        for name in ('_audit', '_event', '_version_file_after_downgrade'):
            patcher = mock.patch.object(EFACTL, name)
            patcher.start()
            self.addCleanup(patcher.stop)
        EFACTL._json_write(EFACTL.UPDATE_DNF, {'version': 'v6.0.0.9', 'packages': ['/r/a.rpm', '/r/b.rpm'], 'backup': 'b.tar.gz', 'totp': 2})

    def after(self, installed, health, undone_version='eFa-6.0.0.9'):
        versions = iter([installed, undone_version])
        notify, calls = mock.MagicMock(), []
        with mock.patch.object(EFACTL, '_update_installed', lambda: next(versions)), mock.patch.object(EFACTL, '_update_health', lambda: health), \
                mock.patch.object(EFACTL, 'totp_active_count', lambda: 2), mock.patch.object(EFACTL, '_admin_notify', notify), \
                mock.patch.object(EFACTL, '_dnf_transaction', lambda argv, kind, **k: calls.append(argv) or subprocess.CompletedProcess(argv, 0, '', '')), \
                mock.patch.object(EFACTL.subprocess, 'run'):
            result = EFACTL.update_dnf_after(types.SimpleNamespace(pid=''))
        return result, notify, calls

    def test_good_update_is_recorded_and_silent(self):
        result, notify, calls = self.after('eFa-6.0.0.10', [])
        self.assertTrue(result['update'].startswith('Installed v6.0.0.10'))
        self.assertEqual(EFACTL._json_read(EFACTL.UPDATE_PREVIOUS, {})['version'], 'v6.0.0.9')
        notify.assert_not_called()
        self.assertEqual(calls, [])
        self.assertFalse(os.path.exists(EFACTL.UPDATE_DNF))

    def test_failed_health_goes_back_and_mails(self):
        result, notify, calls = self.after('eFa-6.0.0.10', ['rspamd config test failed'])
        self.assertIn('Rolled back to v6.0.0.9', result['update'])
        self.assertEqual(calls, [['dnf', '-y', 'downgrade', '/r/a.rpm', '/r/b.rpm']])
        notify.assert_called_once()

    def test_nothing_changed(self):
        self.assertEqual(self.after('eFa-6.0.0.9', [])[0], {'update': 'eFa-next unchanged'})

    def test_before_refuses_on_a_cluster(self):
        with mock.patch.object(EFACTL, 'cluster_role', lambda: 'master'):
            with self.assertRaises(EFACTL.EfaError) as refused:
                EFACTL.update_dnf_before(None)
        self.assertIn('update-install', str(refused.exception))

    def test_efactl_dnf_passes_the_guard(self):
        seen = {}
        with mock.patch.object(EFACTL.subprocess, 'run', lambda argv, **k: seen.update(k)):
            EFACTL._dnf_transaction(['dnf', '-y', 'upgrade', '/x.rpm'], 'efa', capture_output=True)
        self.assertEqual(seen['env']['EFA_DNF_GUARD'], 'off')


if __name__ == '__main__':
    unittest.main()
