# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""The threat feed preset openphish (Hans 2026-12-09): off until an admin adds it and accepts its terms (the free community
feed is for non-commercial use only), its lines are phishing URLs, and a node in fallback may fetch it (no key)."""
import os
import sys
import tempfile
import shutil
import types
import unittest
from unittest import mock

from test_threat import load_efactl, TOP  # noqa: E402

sys.path.insert(0, os.path.join(TOP, 'next', 'usr', 'lib', 'eFa', 'python'))
import efa_feeds  # noqa: E402

EFACTL = load_efactl()


class OpenPhish(unittest.TestCase):
    def test_preset(self):
        preset = EFACTL.FEED_PRESETS['openphish']
        self.assertEqual(preset['kind'], 'list')
        self.assertTrue(preset['url'].startswith('https://'))
        self.assertIn('non-commercial', preset['note'].lower())
        self.assertEqual(preset['terms'], 'https://openphish.com/phishing_feeds.html')

    def test_off_until_added(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        with mock.patch.object(EFACTL, 'FEEDS_FILE', folder + '/feeds.json'), mock.patch.object(EFACTL, 'FEEDS_STATE', folder + '/state.json'), \
                mock.patch.object(EFACTL, 'FEED_MAPS', {kind: f'{folder}/{kind}.map' for kind in ('url', 'domain', 'sha256', 'ip')}), \
                mock.patch.object(EFACTL, 'sync_card', lambda kind: {}):
            status = EFACTL.feed_status(None)
            self.assertEqual(status['feeds'], [])
            self.assertIn('openphish', [item['name'] for item in status['presets']])
            args = types.SimpleNamespace(name='openphish', action='add', kind='', url='', accept_terms='')
            with self.assertRaises(EFACTL.EfaError) as refused:
                EFACTL.feed_set(args)
            self.assertIn('openphish.com/phishing_feeds.html', str(refused.exception), 'the terms are named before it can go on')
            self.assertFalse(os.path.exists(folder + '/feeds.json'), 'nothing written without the terms')

    def test_lines_are_urls_and_a_node_may_fetch_it(self):
        found = efa_feeds.parse('list', b'https://login.example.com/verify/index.html\nhttp://198.51.100.7/bank/\n\n')
        self.assertEqual(found['url'], {'https://login.example.com/verify/index.html', 'http://198.51.100.7/bank/'})
        item = {'kind': 'list', 'url': EFACTL.FEED_PRESETS['openphish']['url'], 'enabled': True}
        self.assertIn('openphish', EFACTL.fallback_feeds({'openphish': item}))


if __name__ == '__main__':
    unittest.main()
