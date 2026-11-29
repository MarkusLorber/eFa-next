# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""G7-12 step 2 (6.0.0.8): the FastText model in the package is the pinned file, named in the SBOM and the notices."""
import hashlib
import importlib.machinery
import importlib.util
import os
import tempfile
import sys
import unittest

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
sys.path.insert(0, os.path.join(ROOT, 'build'))
import sbom  # noqa: E402

MODEL = os.path.join(ROOT, 'next', 'usr', 'share', 'eFa', 'fasttext', 'lid.176.ftz')


def build_rpms():
    loader = importlib.machinery.SourceFileLoader('build_rpms', os.path.join(ROOT, 'build', 'build-rpms.py'))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader('build_rpms', loader))
    loader.exec_module(module)
    return module


class FastTextModel(unittest.TestCase):
    @unittest.skipUnless(os.path.exists(MODEL), 'the public tree leaves the model out; build-rpms.py fetches it with the pin')
    def test_the_model_is_the_pinned_file(self):
        with open(MODEL, 'rb') as f:
            data = f.read()
        self.assertEqual(data[:4], bytes.fromhex('ba164f2f'), 'FastText magic number')
        self.assertEqual(hashlib.sha256(data).hexdigest(), sbom.FASTTEXT_SHA256)

    def test_sbom_and_notices_name_it(self):
        [item] = [item for item in sbom.BUNDLED if item['name'] == 'lid.176.ftz']
        self.assertEqual(item['licenses'], [{'expression': 'CC-BY-SA-3.0'}])
        self.assertEqual(item['hashes'], [{'alg': 'SHA-256', 'content': sbom.FASTTEXT_SHA256}])
        bom = {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'serialNumber': 'urn:uuid:00000000-0000-0000-0000-000000000000', 'version': 1,
               'metadata': {'timestamp': '2026-01-01T00:00:00Z', 'component': sbom.own_component()},
               'components': [sbom.own_component(), item], 'dependencies': []}
        self.assertEqual(sbom.sbom_problems(bom), [])
        with open(os.path.join(ROOT, 'THIRD-PARTY-NOTICES.md'), encoding='utf-8') as f:
            notices = f.read()
        self.assertIn(sbom.FASTTEXT_SHA256, notices)
        self.assertIn('CC BY-SA 3.0', notices)
        with open(os.path.join(ROOT, 'third-party', 'fasttext', 'SHA256SUMS'), encoding='utf-8') as f:
            self.assertEqual(f.read().split(), [sbom.FASTTEXT_SHA256, 'lid.176.ftz'], 'third-party/fasttext pins the same file')

    def test_the_build_fetches_a_missing_model_only_with_the_pin(self):
        build = build_rpms()
        with tempfile.TemporaryDirectory() as tmp:
            asked = []
            with self.assertRaises(SystemExit):
                build.fasttext_part(tmp + '/tree', tmp + '/work1', fetch=lambda url: asked.append(url) or b'not the model')
            self.assertEqual(asked, ['https://dl.fbaipublicfiles.com/fasttext/supervised-models/lid.176.ftz'])
            if os.path.exists(MODEL):
                with open(MODEL, 'rb') as f:
                    data = f.read()
                folder, sub = build.fasttext_part(tmp + '/tree', tmp + '/work2', fetch=lambda url: data)
                self.assertEqual((sub, open(os.path.join(folder, build.FASTTEXT), 'rb').read() == data), ('next', True))
                self.assertIsNone(build.fasttext_part(os.path.join(ROOT, 'next'), tmp + '/work3', fetch=lambda url: self.fail('fetched')))


if __name__ == '__main__':
    unittest.main()
