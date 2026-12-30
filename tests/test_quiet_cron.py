# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""Hans 2026-12-08: routine jobs of eFa-next mail root only when they fail. cron mails whatever a job prints, so every cron
line eFa-next ships or writes either runs under MAILTO="", sends stdout and stderr away, or prints only on a non-zero exit.
cron-quiet-heal takes the certbot line of before to the quiet one and moves the cron jobs of eFa 5 a migration left behind.
Admin mails of updates and release upgrades only when the admin has to act (Hans 2026-12-08), never after a good run."""
import ast
import glob
import importlib.machinery
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from test_threat import load_efactl, TOP  # noqa: E402

sys.path.insert(0, os.path.join(TOP, 'src', 'eFa-base', 'root', 'usr', 'lib', 'eFa', 'python'))

EFACTL = load_efactl()
_loader = importlib.machinery.SourceFileLoader('efa_migrate_cron', os.path.join(TOP, 'migration', 'efa-migrate'))
migrate = importlib.util.module_from_spec(importlib.util.spec_from_loader('efa_migrate_cron', _loader))
_loader.exec_module(migrate)

ENV = re.compile(r'^[A-Za-z_]\w*\s*=')
# stdout to a file or /dev/null and stderr after it (2>&1), or the output printed only when the job fails.
QUIET = re.compile(r'>>?\s*\S+\s+2>&1\s*$|^.*\bout=\$\(.*2>&1\)\s*\|\|\s*\{.*\}\s*$')


def mail_on_success(text):
    """The job lines of a cron file that could mail root after a good run."""
    found, mailto = [], None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        if ENV.match(line):
            if line.startswith('MAILTO'):
                mailto = line.split('=', 1)[1].strip()
            continue
        if mailto in ('""', "''", '') or QUIET.search(line):
            continue
        found.append(line)
    return found


class ShippedCron(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.efactl = EFACTL

    def shipped(self):
        import efa_monitor  # after load_efactl: it stands in for fcntl where there is none
        with mock.patch.object(efa_monitor, 'P', lambda name: '/usr/sbin'):
            monitor_text = efa_monitor.cron_text()
        files = glob.glob(os.path.join(TOP, 'next', 'etc', 'cron.d', '*')) + glob.glob(os.path.join(TOP, 'src', '*', 'root', 'etc', 'cron.d', '*'))
        texts = {}
        for path in files:
            with open(path) as f:
                texts[os.path.relpath(path, TOP)] = f.read()
        texts.update({'efactl CERTBOT_RENEW_CRON': self.efactl.CERTBOT_RENEW_CRON, 'efactl MONITOR_CRON_TEXT': self.efactl.MONITOR_CRON_TEXT,
                      'efa_monitor.cron_text': monitor_text})
        return texts

    def test_no_cron_line_mails_on_success(self):
        texts = self.shipped()
        self.assertGreaterEqual(len(texts), 6, texts.keys())
        for name, text in texts.items():
            self.assertEqual(mail_on_success(text), [], name)

    def test_the_check_finds_a_noisy_line(self):
        self.assertEqual(mail_on_success('0 3 * * * root certbot renew --quiet\n'), ['0 3 * * * root certbot renew --quiet'])
        self.assertEqual(mail_on_success('MAILTO=root\n0 3 * * * root job >/dev/null\n'), ['0 3 * * * root job >/dev/null'], 'stderr still mails')
        self.assertEqual(mail_on_success(self.efactl.CERTBOT_RENEW_CRON_OLD[0]), [self.efactl.CERTBOT_RENEW_CRON_OLD[0]])

    def test_no_periodic_scripts_shipped(self):
        # anacron mails every line a script of cron.daily/weekly/monthly prints: eFa-next uses cron.d with MAILTO or timers.
        for kind in ('hourly', 'daily', 'weekly', 'monthly'):
            self.assertEqual(glob.glob(os.path.join(TOP, '*', '**', 'etc', f'cron.{kind}', '*'), recursive=True), [], kind)

    def test_efactl_writes_only_known_cron_files(self):
        with open(os.path.join(TOP, 'next', 'usr', 'sbin', 'efactl')) as f:
            source = f.read()
        written = set(re.findall(r"_write\(ETC \+ '/cron\.d/([\w.-]+)'", source))
        self.assertEqual(written, {'certbotrenew'})
        self.assertEqual(self.efactl.MONITOR_CRON, self.efactl.ETC + '/cron.d/eFa-Monitor.cron')

    @unittest.skipUnless(shutil.which('sh'), 'no sh')
    def test_certbot_line_prints_only_on_failure(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        command = self.efactl.CERTBOT_RENEW_CRON.split(' root ', 1)[1].strip()
        for code, printed in ((0, ''), (1, 'certbot renew failed (exit 1):\nSaving debug log\nrenewal failed\n')):
            with open(os.path.join(folder, 'certbot'), 'w', newline='\n') as f:
                f.write(f'#!/bin/sh\necho "Saving debug log"\necho "renewal failed" >&2\nexit {code}\n')
            os.chmod(os.path.join(folder, 'certbot'), 0o755)
            done = subprocess.run(['sh', '-c', command], capture_output=True, text=True, env={**os.environ, 'PATH': folder + os.pathsep + os.environ.get('PATH', '')})
            self.assertEqual((done.stdout, done.stderr), (printed, ''), code)


class Heal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.efactl = EFACTL

    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.audit = []
        names = ('ETC', 'CRON_HEAL_KEEP', '_audit')
        saved = {name: getattr(self.efactl, name) for name in names}
        self.addCleanup(lambda: [setattr(self.efactl, name, value) for name, value in saved.items()])
        self.efactl.ETC, self.efactl.CRON_HEAL_KEEP, self.efactl._audit = self.root + '/etc', self.root + '/keep', self.audit.append

    def put(self, rel, text):
        path = self.root + '/etc' + rel
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w') as f:
            f.write(text)
        return path

    def test_heal_quiets_certbot_and_moves_efa5_jobs(self):
        renew = self.put('/cron.d/certbotrenew', self.efactl.CERTBOT_RENEW_CRON_OLD[0] + '\n')
        spam = self.put('/cron.daily/learn_new_spam', '#!/bin/sh\nwget http://example.org/spam.tgz\n')
        psl = self.put('/cron.weekly/opendmarc-psl', '#!/bin/sh\n')
        other = self.put('/cron.daily/logrotate', '#!/bin/sh\n')
        result = self.efactl.cron_quiet_heal(owned=lambda path: path == psl)
        self.assertEqual(result['certbot_renew'], 'quiet on success')
        self.assertEqual(result['moved'], [spam])
        with open(renew) as f:
            self.assertEqual(f.read(), self.efactl.CERTBOT_RENEW_CRON)
        self.assertFalse(os.path.exists(spam))
        with open(result['kept_in'] + '/cron.daily/learn_new_spam') as f:
            self.assertIn('wget', f.read(), 'kept, so it can be put back')
        self.assertTrue(os.path.exists(psl), 'a file a package owns stays')
        self.assertTrue(os.path.exists(other), 'a job not of eFa 5 stays')
        self.assertEqual(len(self.audit), 1)
        self.assertEqual(self.efactl.cron_quiet_heal(owned=lambda path: path == psl), {'certbot_renew': 'as it was', 'moved': []}, 'a second run changes nothing')
        self.assertEqual(len(self.audit), 1)

    def test_admin_line_and_no_file_stay(self):
        self.assertEqual(self.efactl.cron_quiet_heal(owned=lambda path: False), {'certbot_renew': 'as it was', 'moved': []})
        self.assertFalse(os.path.exists(self.root + '/etc/cron.d/certbotrenew'), 'no certificate of Let\'s Encrypt: no cron line')
        own = '0 4 * * * root certbot renew -q >/dev/null 2>&1\n'
        renew = self.put('/cron.d/certbotrenew', own)
        self.efactl.cron_quiet_heal(owned=lambda path: False)
        with open(renew) as f:
            self.assertEqual(f.read(), own)
        self.assertEqual(self.audit, [])


class AdminMail(unittest.TestCase):
    def run_with(self, func, **values):
        mails = []
        names = {'_admin_notify': lambda subject, text: mails.append(subject), '_admins_notify': lambda subject, text: mails.append(subject),
                 '_audit': lambda text: None, '_event': lambda *a, **k: None, **values}
        patches = [mock.patch.object(EFACTL, name, value) for name, value in names.items()]
        for patcher in patches:
            patcher.start()
        try:
            func()
        finally:
            for patcher in patches:
                patcher.stop()
        return mails

    def post_boot(self, problems, held):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        mark = folder + '/post-boot'
        open(mark, 'w').close()
        return self.run_with(lambda: EFACTL.update_post_boot(None), POST_BOOT_MARK=mark, UPDATE_SYSTEM_FILE=folder + '/system.json',
                             UPDATE_PROGRESS=folder + '/progress.json', _maintenance=lambda mode: None, _update_health=lambda: problems,
                             _system_state=lambda: {'held': held} if held else {}, _update_lease_drop=lambda job: None,
                             _system_log=lambda text: None, held_text=lambda held: 'x')

    def test_reboot_after_update(self):
        self.assertEqual(self.post_boot([], []), [], 'a good reboot: no mail')
        self.assertEqual(self.post_boot(['postfix down'], []), ['eFa-next: system update and reboot'])
        self.assertEqual(self.post_boot([], ['kernel']), ['eFa-next: system update and reboot'], 'held packages need the admin')

    def release_upgrade(self, func, ok):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        mark = folder + '/finish'
        open(mark, 'w').close()
        found = {'ok': ok, 'failed': [] if ok else ['dkim']}
        return self.run_with(func, RU_FINISH_MARK=mark, _ru_save=lambda current, **k: current, _ru_state=lambda: {}, _ru_after_upgrade=lambda state: None,
                             _ru_checks=lambda state, before: found, _ru_mail_start=lambda state: None, _ru_leapp_leftovers=lambda: None,
                             _ru_finish_done=lambda: None, _ru_log=lambda text: None)

    def test_release_upgrade(self):
        for func in (lambda: EFACTL.release_upgrade_finish(None), lambda: EFACTL._ru_recheck({})):
            self.assertEqual(self.release_upgrade(func, True), [], 'every check passed: no mail')
            self.assertEqual(self.release_upgrade(func, False), ['eFa-next: release upgrade'])

    def test_system_update_mails_only_a_failure(self):
        # finish() inside update_system_run: its only mail is under "if not ok".
        with open(os.path.join(TOP, 'next', 'usr', 'sbin', 'efactl'), encoding='utf-8') as f:
            tree = ast.parse(f.read())
        run = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'update_system_run')
        finish = next(node for node in ast.walk(run) if isinstance(node, ast.FunctionDef) and node.name == 'finish')
        guarded = [node for node in ast.walk(finish) if isinstance(node, ast.If) and ast.unparse(node.test) == 'not ok']
        calls = [node for node in ast.walk(finish) if isinstance(node, ast.Call) and ast.unparse(node.func) in ('_admin_notify', '_admins_notify')]
        self.assertEqual(len(calls), 1)
        self.assertTrue(guarded and calls[0] in list(ast.walk(guarded[0])), 'the mail of a system update only when it failed')
        self.assertIn('failed', ast.unparse(calls[0]))


class Migrate(unittest.TestCase):
    def test_heal_list_is_the_migrate_list(self):
        # efa-migrate removes these on a new migration; the heal does it for hosts migrated before. Both lists stay the same.
        efactl = EFACTL
        kept = {'/etc/cron.d/eFa-Monitor.cron', '/etc/cron.d/certbotrenew', '/etc/cron.d/checkreboot'}
        self.assertEqual(set(migrate.OLD_CRON) - kept, {'/etc' + rel for rel in efactl.EFA5_CRON_LEFTOVERS})
        self.assertIn('/etc/cron.daily/learn_new_spam', migrate.OLD_CRON)
        self.assertIn('/etc/cron.d/certbotrenew', migrate.EFA_CRON, 'the line of eFa-next is not a leftover')


if __name__ == '__main__':
    unittest.main()
