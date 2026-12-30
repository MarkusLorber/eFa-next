# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""6.0.0.10: a staged rollout compares versions by their numbers (the release "v6.0.0.9", the node "eFa-6.0.0.9"), says
which version it expected when it stops, goes on where it stopped when started again for the same release, and a node of
the newer series waiting for its master is named as such, not as a node that fell behind."""
import os
import sys
import unittest

from test_threat import load_efactl, TOP  # noqa: E402

EFACTL = load_efactl()
sys.path.insert(0, os.path.join(TOP, 'next', 'usr', 'lib', 'eFa', 'python'))
import efa_cluster  # noqa: E402  after load_efactl: it provides fcntl where the OS has none


def rollout(version='v6.0.0.9'):
    return {'job': 'r-1', 'version': version, 'order': ['node-a', 'node-b'], 'index': 0, 'started': 0, 'healthy_since': None}


def node(version, state='done'):
    return {'version': version, 'down': [], 'status': 'ok', 'update': {'job': 'r-1', 'state': state}}


class Rollout(unittest.TestCase):
    nodes = {'node-a': {}, 'node-b': {}}

    def test_release_tag_and_version_file_match(self):
        state = rollout()
        self.assertEqual(EFACTL.cluster_update_next(state, self.nodes, {'node-a': node('eFa-6.0.0.9')}, 1800, 1), ('wait', 'node-a'))
        self.assertEqual(EFACTL.cluster_update_next(state, self.nodes, {'node-a': node('eFa-6.0.0.9')}, 1800 + 3600, 1), ('install', 'node-b'))

    def test_cross_series_rollout_reaches_the_master(self):
        # The node goes from 6.0.0.6.7 to 6.0.0.9 first, the master (still 6.0.0.6.7) last.
        state = {**rollout(), 'order': ['node-a']}
        self.assertEqual(EFACTL.cluster_update_next(state, {'node-a': {}}, {'node-a': node('eFa-6.0.0.9')}, 1800, 1), ('wait', 'node-a'))
        self.assertEqual(EFACTL.cluster_update_next(state, {'node-a': {}}, {'node-a': node('eFa-6.0.0.9')}, 1800 + 3600, 1), ('self', None))

    def test_stop_names_the_versions(self):
        action, why = EFACTL.cluster_update_next(rollout(), self.nodes, {'node-a': node('eFa-6.0.0.6.7')}, 4 * 3600, 1)
        self.assertEqual(action, 'stop')
        self.assertIn('version eFa-6.0.0.6.7, expected v6.0.0.9', why)

    def test_resume_same_release(self):
        stopped = {**rollout(), 'phase': 'stopped', 'reason': 'node-a is not healthy after the update (done)', 'started': 5}
        resumed = EFACTL.rollout_resume(stopped, {'efa': True, 'os': 'off'}, {'latest': 'v6.0.0.9'}, 100)
        self.assertEqual((resumed['phase'], resumed['started'], resumed['job'], resumed['index']), ('running', 100, 'r-1', 0))
        self.assertNotIn('reason', resumed)
        self.assertIsNone(EFACTL.rollout_resume(stopped, {'efa': True, 'os': 'off'}, {'latest': 'v6.0.0.10'}, 100))
        self.assertIsNone(EFACTL.rollout_resume({**stopped, 'phase': 'done'}, {'efa': True, 'os': 'off'}, {'latest': 'v6.0.0.9'}, 100))
        self.assertIsNone(EFACTL.rollout_resume(stopped, {'efa': False, 'os': 'security'}, {'latest': 'v6.0.0.9'}, 100))


class LagAlarm(unittest.TestCase):
    def test_newer_node_waits_for_the_master(self):
        row = {'behind': 787, 'version': 'eFa-6.0.0.9'}
        _since, text = efa_cluster.health_alarm(row, {'lag_since': 1}, {}, 3601, own='6.0.0.6.7')
        self.assertIn('wait', text)
        self.assertIn('finish the staged update', text)
        _since, text = efa_cluster.health_alarm({'behind': 5, 'version': 'eFa-6.0.0.9'}, {'lag_since': 1}, {}, 3601, own='6.0.0.9')
        self.assertIn('journal entries behind for 60 min', text)


if __name__ == '__main__':
    unittest.main()
