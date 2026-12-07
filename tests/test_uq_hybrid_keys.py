# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski

"""6.0.0.9, post-quantum held mail (P6): the hourly key refresh gives a tenant key of before its ML-KEM-768 part, publishes the
hybrid public key, and the mails sealed with the old X25519 key stay readable; new mails are sealed hybrid."""

import base64
import importlib.machinery
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
sys.path.insert(0, os.path.join(ROOT, 'next', 'usr', 'lib', 'eFa', 'python'))
import efa_qcrypt  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import x25519  # noqa: E402


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, os.path.join(ROOT, *path.split('/')))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


@unittest.skipIf(efa_qcrypt.kem() is None, 'this OpenSSL has no ML-KEM-768')
class HybridKeyRefresh(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.efactl = load('efactl_uq_hybrid', 'next/usr/sbin/efactl')

    def test_old_key_gets_ml_kem_and_old_mail_stays_readable(self):
        efactl = self.efactl
        folder = tempfile.mkdtemp()
        keys, public_file = folder + '/keys', folder + '/quarantine-keys.json'
        os.makedirs(keys, mode=0o700)
        classic = x25519.X25519PrivateKey.generate().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                    serialization.NoEncryption())
        with open(keys + '/global.pem', 'wb') as f:
            f.write(classic)
        old_public = efa_qcrypt.public_of(classic)
        with open(public_file, 'w') as f:
            json.dump({'domains': {}, 'keys': {'global': old_public}}, f)
        old_mail = efa_qcrypt.encrypt(b'Subject: before\r\n\r\n', {'global': old_public})
        with mock.patch.multiple(efactl, UQ_KEY_DIR=keys, UQ_PUBLIC=public_file, _tenant_domains_or_none=lambda: {}), \
                mock.patch.object(efactl.shutil, 'chown', lambda *a: None):
            self.assertTrue(efactl._uq_keys_refresh(force=True))
            with open(keys + '/global.pem', 'rb') as f:
                upgraded = f.read()
            self.assertTrue(efa_qcrypt.is_hybrid(upgraded))
            self.assertEqual(os.stat(keys + '/global.pem').st_mode & 0o777, 0o600)
            with open(public_file) as f:
                written = json.load(f)
            published = written['hybrid']['global']
            self.assertEqual(len(base64.b64decode(published)), 32 + efa_qcrypt.KEM_PUBLIC)
            # A version of before (update-rollback) reads "keys": still the X25519 key, so it keeps sealing.
            self.assertEqual(written['keys']['global'], old_public)
            self.assertEqual(efa_qcrypt.decrypt(old_mail, {'global': upgraded}), b'Subject: before\r\n\r\n')
            new_mail = efa_qcrypt.encrypt(b'Subject: after\r\n\r\n', {'global': published})
            self.assertEqual(efa_qcrypt.decrypt(new_mail, {'global': upgraded}), b'Subject: after\r\n\r\n')
            with self.assertRaises(ValueError):
                efa_qcrypt.decrypt(new_mail, {'global': classic})
            # A second run changes nothing: the key stays as it is.
            efactl._uq_keys_refresh(force=True)
            with open(keys + '/global.pem', 'rb') as f:
                self.assertEqual(f.read(), upgraded)
            self.assertFalse(os.path.exists(keys + '/global.pem.new'))


if __name__ == '__main__':
    unittest.main()
