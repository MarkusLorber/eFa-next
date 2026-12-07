# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
"""6.0.0.9: the GeoIP download has a deadline for the whole file. The socket timeout ends only a silent connection; a server that
sent a few bytes now and then kept efa-geoip (and a CI step) waiting for good on 2026-11-30."""
import gzip
import importlib.machinery
import importlib.util
import io
import os
import sys
import tempfile
import types
import unittest

TOP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(TOP, 'src', 'eFa-base', 'root', 'usr', 'lib', 'eFa', 'python'))
sys.path.insert(0, os.path.join(TOP, 'next', 'usr', 'lib', 'eFa', 'python'))


def load(name, path):
    for module in ('grp', 'pwd', 'fcntl', 'syslog', 'termios', 'resource'):
        sys.modules.setdefault(module, __import__(module) if importlib.util.find_spec(module) else types.ModuleType(module))
    loader = importlib.machinery.SourceFileLoader(name, path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(module)
    return module


class Reply:
    def __init__(self, data, size=10):
        self.status, self.data, self.size = 200, io.BytesIO(data), size

    def read1(self, _count):
        return self.data.read(self.size)

    def read(self, *_args):
        return self.data.read()


class Connection:
    def __init__(self, reply):
        self.reply = reply

    def request(self, *_args, **_kwargs):
        pass

    def getresponse(self):
        return self.reply


class GeoipDeadline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.e = load('efactl_geoip_deadline', os.path.join(TOP, 'next', 'usr', 'sbin', 'efactl'))

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='efa-geoip-')
        self.target = os.path.join(self.tmp, 'country.mmdb')

    def test_whole_file(self):
        body = b'MMDB' * 1000
        self.assertTrue(self.e._geoip_fetch(Connection(Reply(gzip.compress(body))), 'country', '2026-11', self.target))
        with open(self.target, 'rb') as f:
            self.assertEqual(f.read(), body)
        self.assertFalse(os.path.exists(self.target + '.gz'), 'the packed file goes')

    def test_two_files_over_one_connection(self):
        # A real connection: the second request goes out only after the first reply was read to its end.
        import http.server
        import socketserver
        import threading
        body = gzip.compress(b'MMDB' * 50000)

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass
        server = socketserver.TCPServer(('127.0.0.1', 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            import http.client
            connection = http.client.HTTPConnection('127.0.0.1', server.server_address[1], timeout=10)
            for kind in ('country', 'asn'):
                self.assertTrue(self.e._geoip_fetch(connection, kind, '2026-11', self.target))
            connection.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_a_trickle_ends_at_the_deadline(self):
        ticks = iter(range(0, 100000, 30))
        with self.assertRaisesRegex(OSError, 'slower than 600 seconds'):
            self.e._geoip_fetch(Connection(Reply(gzip.compress(b'x' * 100000), size=1)), 'country', '2026-11', self.target,
                                clock=lambda: next(ticks))
        self.assertFalse(os.path.exists(self.target + '.gz'))


if __name__ == '__main__':
    unittest.main()
