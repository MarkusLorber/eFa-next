# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""The finished export route must re-check the current export permission."""
import ast
import os
import unittest


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB = os.path.join(ROOT, 'next', 'usr', 'local', 'sbin', 'efa-web.py')


class ExportAuthorization(unittest.TestCase):
    def test_export_file_checks_whoami_before_opening_metadata(self):
        with open(WEB, encoding='utf-8') as source_file:
            source = source_file.read()
        tree = ast.parse(source, WEB)
        function = next(node for node in ast.walk(tree)
                        if isinstance(node, ast.FunctionDef) and node.name == 'export_file')
        function_source = ast.get_source_segment(source, function)
        self.assertIn("efactl('whoami')", function_source)
        self.assertIn("get('export') is None", function_source)
        self.assertLess(function_source.index("efactl('whoami')"),
                        function_source.index("open(f'/var/lib/efa-exports/{job}.json')"))
