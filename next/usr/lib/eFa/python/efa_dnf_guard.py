# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""6.0.0.10 (Hans 2026-12-09): dnf update also updates eFa-next, with the safety steps of the updater. A dnf plugin (dnf 4,
EL9 and EL10), loaded as efa_guard from the dnf-plugins folder of the system Python:

- sack: in a cluster and for dnf-automatic the packages of eFa-next in the repository efa-next are left out, with a line
  that says why and what to run instead. The other packages update as before.
- resolved: a transaction that takes eFa-next from that repository first runs `efactl update-dnf-before` (the blockers of the
  updater, the verified packages of the installed version for the way back, a backup); when it says no, dnf ends with that.
- transaction: `efactl update-dnf-after` in its own unit once dnf has ended: health check, then the record of the update,
  or back to the version before and a mail to the admins.

Installs of efactl itself (local files of the updater, a rollback) pass untouched: they set EFA_DNF_GUARD=off."""
import json
import logging
import os
import subprocess
import sys

NAMES = ('eFa-next', 'eFa-next-base')
REPO = 'efa-next'
EFACTL = '/usr/sbin/efactl'
ETC = os.environ.get('EFA_ETC', '/etc')


def cluster_role(etc=ETC):
    """master, client or none, from the state file of the cluster (no efactl run for every dnf call)."""
    try:
        with open(os.path.join(etc, 'eFa', 'cluster', 'cluster.json')) as f:
            return json.load(f).get('role') or 'none'
    except (OSError, ValueError):
        return 'none'


def leave_out(role, automatic, environ=os.environ):
    """Why the repository packages of eFa-next stay out of this dnf run, '' when they may come in."""
    if environ.get('EFA_DNF_GUARD') == 'off':
        return ''
    if automatic:
        return ('eFa-next is not installed by dnf-automatic: the automatic update of eFa-next installs it in its maintenance '
                'window, with backup and health check.')
    if role == 'master':
        return ('eFa-next is not updated by dnf on the master of a cluster: run efactl update-install --confirm yes, it updates '
                'the nodes first and this master last.')
    if role == 'client':
        return 'eFa-next is not updated by dnf on a node of a cluster: the master leads the updates (staged rollout).'
    return ''


def touches(packages):
    """Whether a set of packages of the transaction holds eFa-next from the repository."""
    return any(p.name in NAMES and getattr(p, 'reponame', '') == REPO for p in packages)


def run_before(run=subprocess.run):
    """'' when the update may go on, else why not (the answer of efactl update-dnf-before)."""
    done = run([EFACTL, 'update-dnf-before'], capture_output=True, text=True, env={**os.environ, 'EFA_DNF_GUARD': 'off'})
    try:
        answer = json.loads(done.stdout or '{}')
    except ValueError:
        answer = {}
    if done.returncode == 0 and answer.get('ok'):
        return ''
    return str(answer.get('error') or (done.stderr or done.stdout or 'efactl update-dnf-before failed').strip()[-300:])


def start_after(pid, platform=None):
    """The check after the update, in its own unit (the platform layer): it waits until this dnf (pid) has ended."""
    if platform is None:
        sys.path.insert(0, '/usr/lib/eFa/python')
        import efa_platform
        platform = efa_platform.detect()
    return platform.job_start('efa-update-dnf-after', [EFACTL, 'update-dnf-after', '--pid', str(pid)])


try:
    import dnf
    import dnf.exceptions
except ImportError:  # the tests, and a Python without dnf
    dnf = None

LOG = logging.getLogger('dnf.plugin')

if dnf is not None:
    class EfaGuard(dnf.Plugin):
        name = 'efa_guard'

        def __init__(self, base, cli):
            super().__init__(base, cli)
            self.armed = False

        def sack(self):
            automatic = os.path.basename(sys.argv[0] or '') == 'dnf-automatic'
            reason = leave_out(cluster_role(), automatic)
            if not reason:
                return
            found = self.base.sack.query().available().filter(name=list(NAMES), reponame=REPO)
            if found:
                self.base.sack.add_excludes(found)
                LOG.warning('efa_guard: %s', reason)

        def resolved(self):
            if os.environ.get('EFA_DNF_GUARD') == 'off' or not touches(self.base.transaction.install_set):
                return
            problem = run_before()
            if problem:
                raise dnf.exceptions.Error('efa_guard: eFa-next not updated: ' + problem)
            self.armed = True

        def transaction(self):
            if self.armed and not start_after(os.getpid()):
                LOG.warning('efa_guard: the check after the update did not start; run efactl update-dnf-after')
