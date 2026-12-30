# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski

"""6.0.0.10: eFa-next-base requires rspamd 4.3.5 (EFA-2026-010) on every platform and ClamAV 1.4.7 only on EL9, where stable
EPEL has it; EL10 keeps plain ClamAV requirements until EPEL 10 ships 1.4.7, so an install there still resolves."""

import os
import re
import unittest

SPEC = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'rpm', 'eFa-base.spec')


class BaseMinimums(unittest.TestCase):
    def setUp(self):
        with open(SPEC, encoding='utf-8') as f:
            self.spec = f.read()

    def test_rspamd_4_3_5(self):
        self.assertRegex(self.spec, r'(?m)^Requires:\s+\(rspamd\(x86-64\) >= 4\.3\.5 or rspamd\(aarch-64\) >= 4\.3\.5\)$')

    def test_clamav_1_4_7_on_el9_only(self):
        block = re.search(r'(?ms)^%if 0%\{\?rhel\} == 9\n(.*?)^%else\n(.*?)^%endif', self.spec)
        self.assertTrue(block, 'EL9 block for ClamAV missing')
        el9, other = block.groups()
        for name in ('clamav', 'clamd', 'clamav-freshclam'):
            self.assertRegex(el9, rf'(?m)^Requires:\s+\({re.escape(name)}\(x86-64\) >= 1\.4\.7 or {re.escape(name)}\(aarch-64\) >= 1\.4\.7\)$', name)
        for name in ('clamav', 'clamd', 'clamav-update'):
            self.assertRegex(other, rf'(?m)^Requires:\s+{re.escape(name)}$', name)
            self.assertRegex(el9, rf'(?m)^Requires:\s+(\(|){re.escape(name)}', name)


if __name__ == '__main__':
    unittest.main()
