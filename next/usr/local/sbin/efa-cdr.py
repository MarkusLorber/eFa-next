#!/usr/bin/python3
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
# SPDX-License-Identifier: AGPL-3.0-or-later
"""eFa-next content milter on 127.0.0.1:8907 after rspamd: content disarm and link rewriting, each switched on its own.
Content disarm: Office files lose their macros, PDF files their active content
(JavaScript, open and launch actions, embedded files), Office files with macros it cannot clean are replaced by a note.
The original mail is kept for the admin, who can still deliver it. Mail it cannot read passes unchanged: mail flow first."""
import base64
import email
import html
import html.parser
import email.policy
import email.utils
import io
import json
import os
import re
import secrets
import subprocess
import sys
import syslog
import tempfile
import time
import zipfile
import zlib

# Installed, or next to this file in the source tree.
# The copy next to this program first (a checkout in CI), then the installed one: insert(0) puts the last one in front.
for _folder in ('/usr/lib/eFa/python', os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'lib', 'eFa', 'python')):
    if os.path.isdir(_folder) and _folder not in sys.path:
        sys.path.insert(0, _folder)
from efa_links import link_target, link_token  # noqa: E402
import efa_arc  # noqa: E402
import efa_bimi  # noqa: E402
import efa_clamd  # noqa: E402
import efa_dkim  # noqa: E402
import efa_pkcs11  # noqa: E402
import efa_host  # noqa: E402
from efa_mime import BROKEN, Unwritable, hand_back, mime_header_changes, to_bytes  # noqa: E402

PORT = 8907
# Written by efactl cdr-set and links-set, readable by this service only (root:efa-web 0640): it holds the key of the links.
SETTINGS = os.environ.get('EFA_CONTENT_SETTINGS', '/etc/efa-web/content.json')
LINK_RE = re.compile(r'https?://[^\s<>"\'\)\]]+', re.I)
HREF_RE = re.compile(r'''(href\s*=\s*)(["'])(https?://[^"']+)\2''', re.I)
MAX_URL = 2000
STORE = os.environ.get('EFA_CDR_STORE', '/var/lib/efa-cdr')
MAX_MAIL = 30 * 1024 * 1024
HEADER = 'X-eFa-CDR'
# M1-1: the ARC keys of the domains rspamd seals for (systemd credentials arc-seal_<domain>.key and .selector, written by efactl).
ARC_KEYS = os.environ.get('CREDENTIALS_DIRECTORY', '/nonexistent')
ARC_DOMAIN = re.compile(r'^[a-z0-9.-]{1,253}$')


def arc_reseal_headers(headers, changed, keys=ARC_KEYS, host=None, now=None):
    """M1-1: rspamd sealed the mail (ARC instance n) before this milter changed it: the headers of instance n+1 over the changed
    mail, with the domain and selector of that seal and the results rspamd wrote. [] when rspamd did not seal or no key is here."""
    sets = efa_arc.arc_sets(headers)
    if not sets:
        return []
    domain = efa_arc.tag(sets[max(sets)]['as'], 'd').lower()
    if not ARC_DOMAIN.match(domain):
        return []
    try:
        with open(os.path.join(keys, f'arc-seal_{domain}.key'), 'rb') as f:
            key = f.read()
        with open(os.path.join(keys, f'arc-seal_{domain}.selector')) as f:
            selector = f.read().strip()
    except OSError:
        return []
    host = host or efa_host.own_hostname()
    results = next((value.split(';', 1)[1].strip() for name, value in headers
                    if name.lower() == 'authentication-results' and value.strip().split(';', 1)[0].strip() == host and ';' in value), '')
    body = changed.split(b'\r\n\r\n', 1)[1] if b'\r\n\r\n' in changed else changed.split(b'\n\n', 1)[1]
    return efa_arc.seal(headers, body, domain, selector, key, host, results, now)


def dkim_key(domain, selector, keys=ARC_KEYS):
    """G7-25: the DKIM key rspamd signs with for this domain and selector (credential dkim-sign_<domain>.<selector>.key), or None."""
    if not efa_dkim.DOMAIN_RE.match(domain) or not efa_dkim.SELECTOR_RE.match(selector):
        return None
    try:
        with open(os.path.join(keys, f'dkim-sign_{domain}.{selector}.key'), 'rb') as f:
            return f.read()
    except OSError:
        return None


# G7-17: the keys of a hardware module (credential dkim-hsm, domains.json: {domain: {module, uri, selector, algorithm}}) and the
# last state of the module for the dashboard (written only when it changes).
HSM_STATE = os.path.join(STORE, 'hsm-state.json')


def hsm_keys(keys=ARC_KEYS, cache={}):
    path = os.path.join(keys, 'dkim-hsm_domains.json')
    try:
        stamp = os.stat(path).st_mtime_ns
    except OSError:
        return {}
    if cache.get('stamp') != stamp:
        with open(path) as f:
            cache.update(stamp=stamp, value=json.load(f))
    return cache['value']


def hsm_note(ok, error='', path=None, seen={}):
    """The state of the module for the dashboard; written only when it changes."""
    path = path or HSM_STATE
    if seen.get('ok') == ok and seen.get('path') == path:
        return
    seen.update(ok=ok, path=path)
    try:
        with open(path + '.tmp', 'w') as f:
            json.dump({'ok': ok, 'since': time.strftime('%Y-%m-%d %H:%M'), 'error': error[:200]}, f)
        os.replace(path + '.tmp', path)
    except OSError:
        pass


def hsm_signature(raw, headers, keys=None):
    """(header value or None, error): a DKIM-Signature of the domain of From through its module; (None, '') for another domain."""
    found = hsm_keys(keys or ARC_KEYS)
    sender = next((value for name, value in headers if name.lower() == 'from'), '')
    domain = email.utils.parseaddr(sender)[1].rpartition('@')[2].lower()
    spec = found.get(domain)
    if not spec:
        return None, ''
    # F2: the PIN comes from the credential dkim-hsm_pin_<domain>; openssl gets only the path of that file.
    spec = {**spec, 'pin_file': os.path.join(keys or ARC_KEYS, f'dkim-hsm_pin_{domain}')}
    try:
        return efa_dkim.hsm_header(raw, domain, spec['selector'], efa_pkcs11.signer(spec), spec['algorithm'])[1], ''
    except (OSError, ValueError, subprocess.SubprocessError) as err:
        return None, str(err) or 'the module did not answer'


def hsm_domain_of(headers, keys=None):
    """F3: the domain of From when its DKIM key is in a hardware module, else ''."""
    sender = next((value for name, value in headers if name.lower() == 'from'), '')
    domain = email.utils.parseaddr(sender)[1].rpartition('@')[2].lower()
    return domain if domain and domain in hsm_keys(keys or ARC_KEYS) else ''


def from_inside(address, networks):
    """G7-25: whether the connecting server is one of the own networks (loopback and the relay networks): it sends out."""
    import ipaddress
    try:
        ip = ipaddress.ip_address((address or '').split('%', 1)[0])
    except ValueError:
        return False
    for item in networks:
        try:
            if ip in ipaddress.ip_network(item, strict=False):
                return True
        except ValueError:
            continue
    return False
# Macro-enabled OOXML: the parts and content types to drop or turn into those of the plain format.
VBA_PARTS = re.compile(r'(^|/)(vbaProject\.bin|vbaData\.xml|_rels/vbaProject\.bin\.rels)$', re.I)
MACRO_TYPES = {
    'application/vnd.ms-word.document.macroEnabled.main+xml': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml',
    'application/vnd.ms-word.template.macroEnabledTemplate.main+xml': 'application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml',
    'application/vnd.ms-excel.sheet.macroEnabled.main+xml': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml',
    'application/vnd.ms-excel.template.macroEnabled.main+xml': 'application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml',
    'application/vnd.ms-powerpoint.presentation.macroEnabled.main+xml': 'application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml',
}
RENAMED = {'docm': 'docx', 'dotm': 'dotx', 'xlsm': 'xlsx', 'xltm': 'xltx', 'pptm': 'pptx', 'potm': 'potx', 'ppsm': 'ppsx'}
OLE_MAGIC = b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'
OLE_VBA = '_VBA_PROJECT'.encode('utf-16-le')
# The names of active PDF content; renamed to a name of the same length, so no offset in the file moves.
PDF_ACTIVE = re.compile(rb'/(JavaScript|JS|OpenAction|AA|Launch|EmbeddedFiles|EmbeddedFile|RichMedia|XFA|SubmitForm|ImportData)(?=[\s/<>\[\]()%{}]|$)')
# Audit 2026-12-31: a name may hide its letters as #xx (/J#61vaScript is /JavaScript to a reader), so any name with #xx goes
# through qpdf too, which writes every name plainly; % { } end a name as well. Readers find the header in the first 1024 bytes.
PDF_ESCAPED_NAME = re.compile(rb'/[^\s/<>\[\]()%{}]*#[0-9A-Fa-f]{2}')
PDF_HEADER_WITHIN = 1024


OOXML_MAX_PARTS = 10000
OOXML_MAX_UNPACKED = 256 * 1024 * 1024


class Uncleanable(ValueError):
    """An attachment with active content that cannot be cleaned: it is replaced, never let through."""


def clean_ooxml(data):
    """An OOXML file without its macro parts and with the content types of the plain format. None if it had no macros.
    Raises Uncleanable for a broken file with macro parts (found by scripts/fuzz.py)."""
    try:
        source = zipfile.ZipFile(io.BytesIO(data))
        names = source.namelist()
    # No zip Office could open either (found by scripts/fuzz.py).
    except (zipfile.BadZipFile, ValueError, NotImplementedError, RuntimeError, EOFError, OSError, zlib.error):
        return None
    if not any(VBA_PARTS.search(name) for name in names):
        return None
    try:
        return _clean_ooxml(source)
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, NotImplementedError, RuntimeError, ValueError) as err:
        raise Uncleanable(f'broken Office file with macros: {err}')


def _clean_ooxml(source):
    # Audit 2026-12-31: a zip bomb with a macro part must not fill the memory of the milter. zipfile stops each part at its
    # stated size (a longer one fails its CRC), so the stated sizes are the limit; more is replaced, never let through.
    infos = source.infolist()
    if len(infos) > OOXML_MAX_PARTS or sum(info.file_size for info in infos) > OOXML_MAX_UNPACKED:
        raise Uncleanable('the Office file unpacks to too much')
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as target:
        for info in infos:
            if VBA_PARTS.search(info.filename):
                continue
            content = source.read(info.filename)
            if info.filename == '[Content_Types].xml':
                text = content.decode('utf-8', 'replace')
                for old, new in MACRO_TYPES.items():
                    text = text.replace(old, new)
                text = re.sub(r'<Default[^>]*vnd\.ms-office\.vbaProject[^>]*/>', '', text)
                text = re.sub(r'<Override[^>]*vbaProject[^>]*/>', '', text)
                content = text.encode('utf-8')
            elif info.filename.endswith('.rels'):
                content = re.sub(rb'<Relationship[^>]*vbaProject[^>]*/>', b'', content)
            target.writestr(info, content)
    return out.getvalue()


ARCHIVE_ENDINGS = ('zip', '7z', 'rar', 'gz', 'tgz', 'tar', 'bz2', 'xz', 'cab', 'arj', 'lzh', 'iso', 'jar')


def clean_zip(data, name, qpdf='qpdf'):
    """V5 (audit 2026-12-31): a plain zip one level deep: Office files with macros and PDFs with active content in it are
    cleaned as outside, the zip packed again. An encrypted zip, a nested archive or one beyond the limits of an Office file
    is only noted, never unpacked. (new zip or None, notes)."""
    try:
        source = zipfile.ZipFile(io.BytesIO(data))
        infos = source.infolist()
    except (zipfile.BadZipFile, ValueError, NotImplementedError, RuntimeError, EOFError, OSError, zlib.error):
        return None, []
    if _office_zip(data):
        return None, []  # an Office, OpenDocument or Java file is no archive of files
    if any(info.flag_bits & 0x1 for info in infos):
        return None, [f'{name}: encrypted archive, not checked']
    if len(infos) > OOXML_MAX_PARTS or sum(info.file_size for info in infos) > OOXML_MAX_UNPACKED:
        return None, [f'{name}: archive too large to check']
    notes, members, changed = [], [], False
    for info in infos:
        inner = info.filename.rsplit('/', 1)[-1]
        ending = inner.rsplit('.', 1)[-1].lower() if '.' in inner else ''
        if info.is_dir():
            members.append((info, None))
            continue
        try:
            content = source.read(info)
        except (zipfile.BadZipFile, zlib.error, EOFError, OSError, NotImplementedError, RuntimeError, ValueError):
            return None, [f'{name}: archive cannot be read, not checked']
        new, note = None, None
        try:
            if content[:2] == b'PK':
                new = clean_ooxml(content)
                if new is not None:
                    note = f'macros removed from {name}/{inner}'
                    if ending in RENAMED:
                        info = _renamed(info, info.filename[:-len(ending)] + RENAMED[ending])
                elif not _office_zip(content):
                    note = f'{name}/{inner}: nested archive, not checked'
            elif ole_macros(content):
                raise Uncleanable('an Office file with macros that cannot be cleaned')
            elif pdf_needs_clean(content):
                new = clean_pdf(content, qpdf)
                note = f'active content removed from {name}/{inner}' if new is not None else None
            elif ending in ARCHIVE_ENDINGS:
                note = f'{name}/{inner}: nested archive, not checked'
        except (Uncleanable, OSError) as err:
            info = _renamed(info, info.filename + '.removed.txt')
            new = f'eFa-next removed {inner}: it had active content that could not be cleaned. Ask your admin for the original.\n'.encode()
            note = f'{name}/{inner} replaced: active content that cannot be cleaned ({str(err)[:80]})'
        if note:
            notes.append(note)
        changed = changed or new is not None
        members.append((info, content if new is None else new))
    if not changed:
        return None, notes
    out = io.BytesIO()
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as target:
        for info, content in members:
            if content is None:
                target.writestr(info, b'')
            else:
                target.writestr(info, content, compress_type=zipfile.ZIP_DEFLATED)
    return out.getvalue(), notes


def _office_zip(data):
    try:
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
    except (zipfile.BadZipFile, ValueError, NotImplementedError, RuntimeError, EOFError, OSError, zlib.error):
        return False
    return '[Content_Types].xml' in names or 'mimetype' in names or 'META-INF/MANIFEST.MF' in names


def _renamed(info, filename):
    copy = zipfile.ZipInfo(filename, info.date_time)
    copy.external_attr, copy.compress_type = info.external_attr, zipfile.ZIP_DEFLATED
    return copy


def ole_macros(data):
    return data[:8] == OLE_MAGIC and OLE_VBA in data


def is_pdf(data):
    return b'%PDF-' in data[:PDF_HEADER_WITHIN]


def pdf_active(data):
    return is_pdf(data) and bool(PDF_ACTIVE.search(data))


def pdf_needs_clean(data):
    """Active content, object streams (names inside are compressed) or escaped names: qpdf opens and normalises the file."""
    return is_pdf(data) and (bool(PDF_ACTIVE.search(data)) or b'/ObjStm' in data or bool(PDF_ESCAPED_NAME.search(data)))


def clean_pdf(data, qpdf='qpdf'):
    """A PDF without active content: qpdf opens all object streams, the names are renamed, qpdf writes a clean file again.
    None if it had none, raises OSError if qpdf fails."""
    if not is_pdf(data):
        return None
    with tempfile.TemporaryDirectory() as folder:
        source, open_copy, result = (os.path.join(folder, name) for name in ('in.pdf', 'open.pdf', 'out.pdf'))
        with open(source, 'wb') as f:
            f.write(data)
        done = subprocess.run([qpdf, '--qdf', '--object-streams=disable', '--stream-data=uncompress', source, open_copy], capture_output=True, timeout=60)
        # qpdf exits 3 for warnings, the file is written anyway.
        if done.returncode not in (0, 3):
            raise OSError(done.stderr.decode('utf-8', 'replace')[-200:])
        with open(open_copy, 'rb') as f:
            opened = f.read()
        if not PDF_ACTIVE.search(opened):
            return None
        with open(open_copy, 'wb') as f:
            f.write(PDF_ACTIVE.sub(lambda match: b'/' + match.group(1)[:-1] + b'_', opened))
        done = subprocess.run([qpdf, '--object-streams=generate', '--compress-streams=y', open_copy, result], capture_output=True, timeout=60)
        if done.returncode not in (0, 3):
            raise OSError(done.stderr.decode('utf-8', 'replace')[-200:])
        with open(result, 'rb') as f:
            return f.read()


def _replace(part, *args, **kwargs):
    """The cleaned content in place of the part. Raises Unwritable if the part takes none: never the original instead."""
    try:
        part.set_content(*args, **kwargs)
    except BROKEN as err:
        raise Unwritable(f'the attachment cannot be replaced: {err}')


def disarm(raw, qpdf='qpdf'):
    """The mail with clean attachments and what was done, or (None, []) if nothing had to change. Raises Unwritable for a mail
    the email library cannot read: its attachments cannot be checked, so the milter rejects it rather than let it pass."""
    try:
        message = email.message_from_bytes(raw, policy=email.policy.default)
        parts = list(message.walk())
    except BROKEN as err:
        raise Unwritable(f'the mail cannot be read: {err}')
    done = []
    for part in parts:
        if part.is_multipart() or part.get_content_disposition() not in ('attachment', 'inline') and not part.get_filename():
            continue
        if part.get_content_maintype() == 'multipart':
            # A multipart without its parts (broken boundary) still holds the data: it cannot be checked (found by scripts/fuzz.py).
            raise Unwritable('an attachment in a multipart part without parts')
        name = part.get_filename() or 'attachment'
        data = part.get_payload(decode=True) or b''
        ending = name.rsplit('.', 1)[-1].lower() if '.' in name else ''
        cleaned, note = None, None
        try:
            if data[:2] == b'PK':
                cleaned = clean_ooxml(data)
            elif pdf_needs_clean(data):
                cleaned = clean_pdf(data, qpdf)
        except (Uncleanable, OSError) as err:
            note = f'{name} replaced: active content that cannot be cleaned ({str(err)[:80]})'
            _replace(part, f'eFa-next removed the attachment {name}: it had active content that could not be cleaned. Ask your admin for the original.\n',
                     disposition='attachment', filename=name + '.removed.txt')
            done.append(note)
            continue
        if data[:2] == b'PK':
            if cleaned is not None:
                note = f'macros removed from {name}'
                if ending in RENAMED:
                    name = name[:-len(ending)] + RENAMED[ending]
            else:
                inside, notes = clean_zip(data, name, qpdf)
                if inside is not None:
                    _replace(part, inside, maintype='application', subtype='zip', disposition='attachment', filename=name)
                done.extend(notes)
                continue
        elif ole_macros(data):
            note = f'{name} replaced: an Office file with macros that cannot be cleaned'
            _replace(part, f'eFa-next removed the attachment {name}: it contained macros. Ask your admin for the original.\n',
                     disposition='attachment', filename=name + '.removed.txt')
            done.append(note)
            continue
        elif pdf_needs_clean(data):
            if cleaned is not None:
                note = f'active content removed from {name}'
        if cleaned is not None:
            kind = part.get_content_type()
            if ending in RENAMED:
                kind = 'application/vnd.openxmlformats-officedocument.' + {'doc': 'wordprocessingml.document', 'dot': 'wordprocessingml.template',
                                                                         'xls': 'spreadsheetml.sheet', 'xlt': 'spreadsheetml.template',
                                                                         'ppt': 'presentationml.presentation', 'pot': 'presentationml.template',
                                                                         'pps': 'presentationml.slideshow'}[RENAMED[ending][:3]]
            main, sub = kind.split('/', 1)
            _replace(part, cleaned, maintype=main, subtype=sub, disposition='attachment', filename=name)
            done.append(note)
    if not done:
        return None, []
    return to_bytes(message), done


# 5v (e): active content in HTML mail: scripts, frames, plugins, forms, event handlers, script links and redirects. A mail client
# should not run them; this takes them out for the domains that ask for it, after rspamd checked DKIM and ARC of the original.
# V4 (audit 2026-12-31): the HTML is read by html.parser, so attributes count as a mail program reads them: entities decoded
# (&#106;avascript:), names in any case (ONCLICK), tabs and control characters in a scheme (java&#x09;script:). Only the tags
# that carry active content are written anew; every other byte of the part stays as it was.
ACTIVE_BLOCKS = ('script', 'iframe', 'object', 'embed', 'applet', 'frameset')  # gone with their content
ACTIVE_TAGS = ('frame', 'base', 'form', 'input', 'button', 'select', 'textarea')  # the tag goes, its text stays
URL_ATTRS = ('href', 'src', 'action', 'formaction', 'xlink:href')
SCRIPT_SCHEMES = ('javascript:', 'vbscript:', 'data:text/html')


class _Disarm(html.parser.HTMLParser):
    def __init__(self, text):
        super().__init__(convert_charrefs=False)
        self.text, self.edits, self.skip, self.lines = text, [], None, [0]
        for found in re.finditer('\n', text):
            self.lines.append(found.end())

    def _at(self):
        line, column = self.getpos()
        return self.lines[line - 1] + column

    def _start(self, tag, attrs, empty):
        start = self._at()
        raw = self.get_starttag_text() or ''
        end = start + len(raw)
        if self.skip:
            self.skip[2] += self.skip[1] == tag and not empty
            return
        if tag in ACTIVE_BLOCKS and not empty:
            self.skip = [start, tag, 1, end]
            return
        if tag in ACTIVE_BLOCKS or tag in ACTIVE_TAGS or (tag == 'meta' and any(n == 'http-equiv' and (v or '').strip().lower() == 'refresh' for n, v in attrs)):
            self.edits.append((start, end, ''))
            return
        kept, changed = [], False
        for name, value in attrs:
            if name.startswith('on'):
                changed = True
                continue
            if name in URL_ATTRS and re.sub('[\x00-\x20]', '', value or '').lower().startswith(SCRIPT_SCHEMES):
                value, changed = '#', True
            kept.append(name if value is None else f'{name}="{html.escape(value, quote=True)}"')
        if changed:
            self.edits.append((start, end, '<' + ' '.join([tag, *kept]) + ('/>' if raw.rstrip().endswith('/>') else '>')))

    def handle_starttag(self, tag, attrs):
        self._start(tag, attrs, False)

    def handle_startendtag(self, tag, attrs):
        self._start(tag, attrs, True)

    def handle_endtag(self, tag):
        start = self._at()
        close = self.text.find('>', start)
        end = len(self.text) if close < 0 else close + 1
        if self.skip:
            if tag == self.skip[1]:
                self.skip[2] -= 1
                if not self.skip[2]:
                    self.edits.append((self.skip[0], end, ''))
                    self.skip = None
            return
        if tag in ACTIVE_BLOCKS or tag in ACTIVE_TAGS:
            self.edits.append((start, end, ''))


def html_disarmed(text):
    """HTML without active content, and whether something was taken out."""
    reader = _Disarm(text)
    try:
        reader.feed(text)
        reader.close()
    except (AssertionError, ValueError):
        return text, False
    if reader.skip:  # an active block that is never closed: its tag goes, as a mail program ends it with the part
        reader.edits.append((reader.skip[0], reader.skip[3], ''))
    new, at = [], 0
    for start, end, replacement in sorted(reader.edits):
        if start < at:
            continue
        new.append(text[at:start] + replacement)
        at = end
    new = ''.join(new) + text[at:]
    return new, new != text


def disarm_html(raw):
    """The mail with its HTML parts disarmed, or None if there was nothing; signed or encrypted mail stays as it is."""
    message = email.message_from_bytes(raw, policy=email.policy.default)
    if message.get_content_type() in ('multipart/signed', 'multipart/encrypted', 'application/pkcs7-mime'):
        return None
    changed = False
    for part in message.walk():
        if part.get_content_type() != 'text/html' or part.get_content_disposition() == 'attachment':
            continue
        try:
            text = part.get_content()
        except (LookupError, ValueError):
            continue
        new, done = html_disarmed(text)
        if done:
            part.set_content(new, subtype='html', charset='utf-8')
            changed = True
    if not changed:
        return None
    message['X-eFa-HTML-Disarmed'] = 'scripts, forms and event handlers removed'
    return to_bytes(message)


def _host(url):
    found = re.match(r'https?://([^/?#:]+)', url, re.I)
    return found.group(1).lower() if found else ''


# M1: tracking protection of incoming mail. Tracking pixels (pictures of 1x1 or from known tracking hosts) go, and so do the
# tracking parameters of links (utm_*, fbclid, gclid, mc_eid ...). The lists are local; nothing is asked outside.
TRACK_PARAM = re.compile(r'^(utm_[a-z_]+|fbclid|gclid|gclsrc|dclid|gbraid|wbraid|msclkid|mc_eid|mc_cid|_hsenc|_hsmi|__hssc|__hstc|mkt_tok|yclid|'
                         r'igshid|oly_anon_id|oly_enc_id|vero_id|vero_conv|wickedid|_kx|ss_source|s_cid|trk_[a-z]+|ml_subscriber|ml_subscriber_hash)$', re.I)
TRACK_HOSTS = ('mailtrack.io', 'mixmax.com', 'yesware.com', 'bananatag.com', 'getnotify.com', 'streak.com', 'mailtag.io', 'superhuman.com',
               'track.hubspot.com', 'pixel.mailchimp.com', 'open.convertkit-mail.com', 'mandrillapp.com', 'sendgrid.net', 'mailjet.com',
               'emltrk.com', 'cmail19.com', 'cmail20.com', 'createsend1.com', 'list-manage.com', 'exacttarget.com', 'returnpath.net')
IMG_RE = re.compile(r'<img\b[^>]*>', re.I | re.S)
SRC_RE = re.compile(r'''\bsrc\s*=\s*["']?([^"'\s>]+)''', re.I)
TINY_RE = re.compile(r'''\b(?:width|height)\s*=\s*["']?[01](?:px)?["'\s/>]|(?:width|height)\s*:\s*[01]px''', re.I)


def untracked_url(url):
    """The link without its tracking parameters, and how many went."""
    head, sep, query = url.partition('?')
    if not sep:
        return url, 0
    query, hash_sep, fragment = query.partition('#')
    pairs = [pair for pair in query.split('&') if pair]
    kept = [pair for pair in pairs if not TRACK_PARAM.match(pair.split('=', 1)[0])]
    if len(kept) == len(pairs):
        return url, 0
    return head + ('?' + '&'.join(kept) if kept else '') + (hash_sep + fragment), len(pairs) - len(kept)


def is_pixel(tag, hosts):
    src = SRC_RE.search(tag)
    host = _host(src.group(1)) if src else ''
    return len(TINY_RE.findall(tag)) >= 2 or any(host == item or host.endswith('.' + item) for item in hosts)


def strip_tracking(raw, hosts=TRACK_HOSTS):
    """The mail without tracking pixels and tracking parameters: (mail, pixels, parameters), or (None, 0, 0) if there were none.
    Signed or encrypted mail stays as it is."""
    message = email.message_from_bytes(raw, policy=email.policy.default)
    if message.get_content_type() in ('multipart/signed', 'multipart/encrypted', 'application/pkcs7-mime'):
        return None, 0, 0
    pixels = params = 0

    def link(url):
        nonlocal params
        new, count = untracked_url(url)
        params += count
        return new
    for part in message.walk():
        kind = part.get_content_type()
        if part.is_multipart() or part.get_content_disposition() == 'attachment' or kind not in ('text/plain', 'text/html'):
            continue
        try:
            text = part.get_content()
        except (LookupError, ValueError):
            continue
        new = text
        if kind == 'text/html':
            before = len(IMG_RE.findall(new))
            new = IMG_RE.sub(lambda m: '' if is_pixel(m.group(0), hosts) else m.group(0), new)
            pixels += before - len(IMG_RE.findall(new))
            new = HREF_RE.sub(lambda m: m.group(1) + m.group(2) + link(m.group(3).replace('&amp;', '&')).replace('&', '&amp;') + m.group(2), new)
        else:
            new = LINK_RE.sub(lambda m: link(m.group(0)), new)
        if new != text:
            part.set_content(new, subtype=kind.split('/')[1], charset='utf-8')
    if not pixels and not params:
        return None, 0, 0
    return to_bytes(message), pixels, params


def rewrite_links(raw, base, key, exceptions, tenant=''):
    """Each http and https link in the text and HTML parts goes over the check of this server. Signed or encrypted parts stay as
    they are, and so do links to the exceptions and to this server itself. Returns the mail and the number of links, or (None, 0)."""
    message = email.message_from_bytes(raw, policy=email.policy.default)
    if message.get_content_type() in ('multipart/signed', 'multipart/encrypted', 'application/pkcs7-mime'):
        return None, 0
    own = _host(base)
    count = 0

    def keep(url):
        host = _host(url)
        return len(url) > MAX_URL or host == own or any(host == item or host.endswith('.' + item) for item in exceptions)

    def wrapped(url):
        nonlocal count
        if keep(url):
            return url
        count += 1
        return f'{base}/l/{link_token(url, key, tenant)}'
    for part in message.walk():
        kind = part.get_content_type()
        if part.is_multipart() or part.get_content_disposition() == 'attachment' or kind not in ('text/plain', 'text/html'):
            continue
        try:
            text = part.get_content()
        except (LookupError, ValueError):
            continue
        if kind == 'text/html':
            new = HREF_RE.sub(lambda m: m.group(1) + m.group(2) + wrapped(m.group(3).replace('&amp;', '&')).replace('&', '&amp;') + m.group(2), text)
        else:
            new = LINK_RE.sub(lambda m: wrapped(m.group(0)), text)
        if new != text:
            part.set_content(new, subtype=kind.split('/')[1], charset='utf-8')
    if not count:
        return None, 0
    return to_bytes(message), count


BANNER_TEXT = ('Caution: this mail comes from outside your organization. Do not open links or attachments unless you know the sender.')
DKIM_PASS = re.compile(r'\bdkim=pass\b', re.I)


def add_banner(raw, text, unsigned_only, exceptions, auth_results):
    """A warning at the top of the text and HTML parts of incoming mail. Mail with a valid DKIM signature is left alone unless
    unsigned_only is off, and so are signed or encrypted mails and senders of the exceptions. Returns the mail, or None."""
    message = email.message_from_bytes(raw, policy=email.policy.default)
    if message.get_content_type() in ('multipart/signed', 'multipart/encrypted', 'application/pkcs7-mime'):
        return None
    if unsigned_only and any(DKIM_PASS.search(value) for value in auth_results):
        return None
    sender = str(message.get('From', '')).lower()
    if any(sender.rstrip('>').endswith('@' + domain) or sender.rstrip('>').endswith('.' + domain) for domain in exceptions):
        return None
    changed = False
    for part in message.walk():
        kind = part.get_content_type()
        if part.is_multipart() or part.get_content_disposition() == 'attachment' or kind not in ('text/plain', 'text/html'):
            continue
        try:
            body = part.get_content()
        except (LookupError, ValueError):
            continue
        if kind == 'text/plain':
            body = f'[{text}]\n\n' + body
        else:
            note = ('<div style="border:1px solid #c0a000;background:#fff8d6;color:#3f444a;padding:8px 12px;margin:0 0 12px;'
                    f'font:13px sans-serif">{html_escape(text)}</div>')
            found = re.search(r'<body[^>]*>', body, re.I)
            body = body[:found.end()] + note + body[found.end():] if found else note + body
        part.set_content(body, subtype=kind.split('/')[1], charset='utf-8')
        changed = True
    return to_bytes(message) if changed else None


# 6/8h: the journal of the archive handover. A report around each mail with its envelope (sender, all recipients with the BCC
# ones, time, queue id) and the mail itself as message/rfc822, sent after the verdict of rspamd and before a quarantine hold,
# through the port of Postfix without filters, so the journal never waits for a release and is never filtered itself.
JOURNAL_PORT = 10031


def journal_report(raw, sender, rcpts, queue_id, to, host, now=None):
    report = email.message.EmailMessage()
    stamp = email.utils.formatdate(now, localtime=True)
    report['From'], report['To'] = f'eFa-next journal <postmaster@{host}>', to
    subject = ' '.join(str(email.message_from_bytes(raw.split(b'\r\n\r\n', 1)[0] + b'\r\n\r\n', policy=email.policy.default).get('Subject', '')).split())
    report['Subject'] = f'Journal: {subject[:200]}'
    report['Date'], report['Message-ID'] = stamp, email.utils.make_msgid(domain=host)
    report['X-eFa-Journal-Sender'] = sender or '<>'
    report['X-eFa-Journal-Recipients'] = ', '.join(rcpts)
    report['X-eFa-Journal-Queue-ID'] = queue_id
    report.set_content(f'Sender: {sender or "<>"}\nRecipients: {", ".join(rcpts)}\nReceived: {stamp}\nQueue-ID: {queue_id}\n')
    # As an embedded message (RFC 2046: never base64); parsed with compat32, so its headers are written back as they came.
    report.add_attachment(email.message_from_bytes(raw, policy=email.policy.compat32))
    return report


def journal_targets(journal, sender, rcpts):
    """The journal addresses a mail goes to: by the domains of its recipients (in) and of its sender (out)."""
    found = {journal.get('in', {}).get(rcpt.rpartition('@')[2].lower()) for rcpt in rcpts}
    found.add(journal.get('out', {}).get(sender.rpartition('@')[2].lower()))
    return sorted(found - {None, ''})


def journal_send(report, to):
    import smtplib
    with smtplib.SMTP('127.0.0.1', JOURNAL_PORT, timeout=30) as server:
        server.send_message(report, from_addr='', to_addrs=[to])


def html_escape(text):
    return text.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace('"', '&quot;')


def settings(path=SETTINGS, cache={}):
    """The switches and the link key, read again only when the file changed."""
    try:
        stamp = os.stat(path).st_mtime_ns
    except OSError:
        return {}
    if cache.get('stamp') != stamp:
        with open(path) as f:
            cache.update(stamp=stamp, value=json.load(f))
    return cache['value']


# MIG-ALLOW (owner, 2026-11-11): a virus in mail of an allowed sender is cut out and the mail goes on, with a note in the body and
# a header; the original is kept (cdr-list, cdr-release). A virus that is not in a part of its own (in the text) cannot be cut
# out: the mail is held and its recipients are told. rspamd lets such a mail through only while this milter is in the chain.
ALLOW_MAP = os.environ.get('EFA_SENDER_ALLOW_MAP', '/etc/rspamd/local.d/maps.d/efa-sender-allow.map')
REMOVED_HEADER = 'X-eFa-next-Removed'


def allowed_sender(sender, path=ALLOW_MAP):
    """Whether the sender is on the allow list (an exact address, or its domain), as rspamd looks it up."""
    sender = (sender or '').strip().lower()
    try:
        with open(path) as f:
            entries = {line.split('#', 1)[0].strip().lower() for line in f}
    except OSError:
        return False
    return bool(sender) and (sender in entries or sender.rpartition('@')[2] in entries)


def strip_viruses(raw, scan):
    """(the mail without its infected parts or None, [(part name, virus)], virus that cannot be cut out or ''). scan(bytes) gives
    the name of a virus or ''; OSError when the scanner does not answer."""
    message = email.message_from_bytes(raw, policy=email.policy.compat32)
    removed = []
    for part in message.walk():
        if part.is_multipart():
            continue
        found = scan(part.get_payload(decode=True) or b'')
        if not found:
            continue
        name = part.get_filename() or ''
        if not name and part.get_content_maintype() == 'text':
            return None, removed, found  # in the text itself: not a part to cut out
        name = re.sub(r'[\s,;=]+', '_', name or part.get_content_type())[:100]
        removed.append((name, found))
        for header in ('Content-Type', 'Content-Disposition', 'Content-Transfer-Encoding', 'Content-ID', 'Content-Description'):
            del part[header]
        part['Content-Type'] = 'text/plain'
        part.set_payload(f'eFa-next removed the attachment "{name}": the virus scanner found {found}. The original is kept for '
                         'the administrator.\n', charset='utf-8')
    if not removed:
        found = scan(raw)
        return None, [], found
    cut = to_bytes(message)
    found = scan(cut)
    return (None, removed, found) if found else (cut, removed, '')


def virus_notice(sender, rcpts, found):
    """Tells the recipients that a mail for them is held: its virus could not be cut out."""
    import smtplib
    from email.message import EmailMessage
    for rcpt in rcpts:
        note = EmailMessage()
        note['From'], note['To'] = f'postmaster@{efa_host.own_hostname()}', rcpt
        note['Subject'] = 'Mail held: virus / Mail angehalten: Virus'
        note.set_content(f'A mail from {sender} to you is held: the virus scanner found {found} and it could not be cut out. '
                         f'Your administrator can look at it.\n\nEine Mail von {sender} an Sie ist angehalten: Der Virenscanner fand '
                         f'{found}, und es ließ sich nicht herausschneiden. Ihr Administrator kann sie ansehen.\n')
        with smtplib.SMTP('127.0.0.1', JOURNAL_PORT, timeout=30) as server:
            server.send_message(note, from_addr='', to_addrs=[rcpt])


def store_original(raw, sender, rcpts, done, folder=STORE):
    """The original, for the admin: efactl cdr-list shows it, cdr-release delivers it unchanged."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    key = time.strftime('%Y%m%d%H%M%S-') + secrets.token_hex(6)
    fd = os.open(os.path.join(folder, key + '.eml'), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(raw)
    fd = os.open(os.path.join(folder, key + '.json'), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        json.dump({'sender': sender, 'rcpts': rcpts, 'done': done, 'ts': time.strftime('%Y-%m-%d %H:%M:%S')}, f)
    return key


def run_milter():
    import Milter

    class Disarm(Milter.Base):
        def __init__(self):
            self.chunks, self.headers, self.sender, self.rcpts, self.skip, self.too_big = [], [], '', [], False, False
            self.client, self.outgoing, self.changed = '', False, None

        def connect(self, hostname, family, hostaddr):
            self.client = hostaddr[0] if isinstance(hostaddr, tuple) and hostaddr else ''
            return Milter.CONTINUE

        def envfrom(self, sender, *args):
            self.chunks, self.headers, self.rcpts, self.too_big, self.size = [], [], [], False, 0
            self.sender = sender.strip('<>')
            wanted = settings()
            # Own users and internal servers send out (G7-25: the relay networks too, rspamd signed their mail already): nothing
            # changes it, unless CDR outbound is on; then only the disarm, with the DKIM signatures made again. The journal
            # (6/8h) still needs their mail.
            self.outgoing = bool(self.getsymval('{auth_authen}')) or from_inside(self.client, wanted.get('internal', ['127.0.0.0/8', '::1/128']))
            # G7-17: a domain whose DKIM key is in a hardware module is signed here, last: its outgoing mail is read too.
            self.skip = self.outgoing and not (wanted.get('outbound') and wanted.get('cdr')) and not hsm_keys()
            self.collect = not self.skip or bool(wanted.get('journal'))
            return Milter.CONTINUE

        def hsm_eom(self, raw):
            """G7-17: CDR outbound first when it is on, then the DKIM signature of a domain in a hardware module, last. The module
            does not answer: the mail waits (4xx) and is never sent unsigned (P7-6)."""
            if settings().get('outbound') and settings().get('cdr'):
                answer = self.outgoing_eom(raw)
                if answer != Milter.ACCEPT:
                    return answer
                if self.changed is not None:
                    raw = self.changed
            if self.too_big:
                return Milter.ACCEPT
            value, error = hsm_signature(raw, efa_dkim.split(raw)[0])
            if value is None and error:
                hsm_note(False, error)
                syslog.syslog(syslog.LOG_ERR, f'DKIM of <{self.sender}> through the hardware module failed, the mail waits: {error}')
                self.setreply('451', '4.7.0', 'The signing module does not answer at the moment, try again later')
                return Milter.TEMPFAIL
            if value is not None:
                hsm_note(True)
                self.addheader('DKIM-Signature', value, 0)
            return Milter.ACCEPT

        def outgoing_eom(self, raw):
            """G7-25, CDR outbound: the disarm of an outgoing mail, then each DKIM signature of this host made again over the
            changed mail. A signature that cannot be made again (no key here, one of another server) leaves the mail unchanged."""
            try:
                clean, done = disarm(raw)
            except Exception:  # with content disarm on, a mail it cannot check never passes as it is
                syslog.syslog(syslog.LOG_ERR, f'outgoing mail of <{self.sender}> rejected: it cannot be read or the disarmed one written')
                self.setreply('550', '5.7.1', 'The attachments of this mail could not be checked or cleaned')
                return Milter.REJECT
            if clean is None:
                return Milter.ACCEPT
            try:
                signatures = efa_dkim.resign(self.headers, clean, dkim_key)
            except (OSError, ValueError) as err:
                signatures = None
                syslog.syslog(syslog.LOG_ERR, f'DKIM of <{self.sender}> not made again: {err}')
            if signatures is None:
                syslog.syslog(syslog.LOG_WARNING, f'outgoing mail of <{self.sender}> left unchanged: a DKIM signature here cannot be made again')
                return Milter.ACCEPT
            key = store_original(raw, self.sender, self.rcpts, done)
            self.changed = clean
            hand_back(self, self.headers, clean)
            for index, value in reversed(signatures):
                self.chgheader('DKIM-Signature', index, '')
            for _index, value in signatures:
                self.addheader('DKIM-Signature', value, 0)
            self.addheader(HEADER, '; '.join(done) + f'; original {key}')
            syslog.syslog(syslog.LOG_INFO, f'outgoing changed from <{self.sender}>: {"; ".join(done)}, {len(signatures)} DKIM signatures made again (original {key})')
            return Milter.ACCEPT

        def envrcpt(self, rcpt, *args):
            self.rcpts.append(rcpt.strip('<>'))
            return Milter.CONTINUE

        def header(self, name, value):
            self.headers.append((name, value))
            return Milter.CONTINUE

        def body(self, chunk):
            if self.collect and not self.too_big:
                self.chunks.append(chunk)
                self.size = getattr(self, 'size', 0) + len(chunk)
                if self.size > MAX_MAIL:
                    # The memory of one mail stays below MAX_MAIL: what came is dropped, the rest is not kept.
                    self.skip, self.too_big, self.chunks = True, True, []
            return Milter.CONTINUE

        def eom(self):
            raw = b''.join(f'{name}: {value}\r\n'.encode('utf-8', 'surrogateescape') for name, value in self.headers) + b'\r\n' + b''.join(self.chunks)
            journal = settings().get('journal') or {}
            targets = journal_targets(journal, self.sender, self.rcpts) if journal else []
            if targets:
                queue_id = self.getsymval('i') or '-'
                original = raw if not self.too_big else raw + b'[larger than the limit of the content milter: the body is not in this journal report]\r\n'
                try:
                    for to in targets:
                        journal_send(journal_report(original, self.sender, self.rcpts, queue_id, to, efa_host.own_hostname()), to)
                except (OSError, *BROKEN) as err:
                    # Fail closed: a mail without its journal report does not go on; the sending server tries again.
                    syslog.syslog(syslog.LOG_ERR, f'journal report of {queue_id} not sent: {err}')
                    self.setreply('451', '4.7.1', 'The mail could not be archived at the moment, try again later')
                    return Milter.TEMPFAIL
            if self.too_big and self.outgoing and hsm_domain_of(self.headers):
                # F3 (security review 2026-11-24): rspamd does not sign this domain (its key is in the module), and the module
                # signs only what efa-cdr holds: a larger mail would leave unsigned. It is refused, never sent without DKIM.
                syslog.syslog(syslog.LOG_WARNING, f'outgoing mail of <{self.sender}> refused: larger than {MAX_MAIL // 1048576} MB, its domain signs in a hardware module')
                self.setreply('552', '5.3.4', f'Mail of this domain may be at most {MAX_MAIL // 1048576} MB (it is signed in a hardware module)')
                return Milter.REJECT
            if self.skip:
                return Milter.ACCEPT
            if self.outgoing:
                if hsm_keys():
                    return self.hsm_eom(raw)
                try:
                    return self.outgoing_eom(raw)
                except Exception as err:  # mail flow first: a mail it cannot handle goes on unchanged
                    syslog.syslog(syslog.LOG_ERR, f'left unchanged: {err}')
                    return Milter.ACCEPT
            try:
                wanted = settings()
                clean, done, key = None, [], None
                if allowed_sender(self.sender):
                    try:
                        cut, removed, held = strip_viruses(raw, efa_clamd.clamd_scan)
                    except OSError as err:
                        # rspamd let a virus of an allowed sender through for this milter: without the scan, no mail goes on.
                        syslog.syslog(syslog.LOG_ERR, f'virus scan of an allowed sender not possible, deferred: {err}')
                        self.setreply('451', '4.7.1', 'The virus scan is not possible at the moment, try again later')
                        return Milter.TEMPFAIL
                    parts = ','.join(name for name, _virus in removed) or '-'
                    if held:
                        key = store_original(raw, self.sender, self.rcpts, [f'virus {held} held, it could not be cut out'])
                        self.quarantine(f'virus {held} of an allowed sender, not in a part of its own')
                        try:
                            virus_notice(self.sender, self.rcpts, held)
                        except (OSError, *BROKEN) as err:
                            syslog.syslog(syslog.LOG_ERR, f'notice of the held mail not sent: {err}')
                        syslog.syslog(syslog.LOG_WARNING, f'virus held from=<{self.sender}> to={",".join(self.rcpts)} found={held} parts={parts} original={key}')
                        return Milter.ACCEPT
                    if cut is not None:
                        key = store_original(raw, self.sender, self.rcpts, [f'virus removed: {parts}'])
                        syslog.syslog(syslog.LOG_WARNING, f'virus removed from=<{self.sender}> to={",".join(self.rcpts)} found={removed[0][1]} '
                                                          f'parts={parts} original={key}')
                        self.addheader(REMOVED_HEADER, '; '.join(f'{name} ({virus})' for name, virus in removed))
                        raw = clean = cut
                        done.append(f'virus removed: {parts}')
                if wanted.get('cdr'):
                    try:
                        clean, done = disarm(raw)
                    except Exception:  # with content disarm on, a mail it cannot check never passes as it is
                        # Unreadable, or active content found and the clean mail cannot be written: never the original instead.
                        syslog.syslog(syslog.LOG_ERR, f'rejected for {",".join(self.rcpts)}: the mail cannot be read or the disarmed one written')
                        self.setreply('550', '5.7.1', 'The attachments of this mail could not be checked or cleaned')
                        return Milter.REJECT
                    if clean is not None:
                        key = store_original(raw, self.sender, self.rcpts, done)
                html = wanted.get('html_disarm') or {}
                if html.get('all') or any(rcpt.rpartition('@')[2].lower() in html.get('domains', []) for rcpt in self.rcpts):
                    disarmed = disarm_html(clean or raw)
                    if disarmed is not None:
                        clean = disarmed
                        done.append('active HTML removed')
                tracking = wanted.get('tracking') or {}
                sender_domain = self.sender.rpartition('@')[2].lower()
                if (tracking.get('all') or any(rcpt.rpartition('@')[2].lower() in tracking.get('domains', []) for rcpt in self.rcpts)) and \
                        self.sender.lower() not in tracking.get('exceptions', []) and sender_domain not in tracking.get('exceptions', []):
                    # M1: before the link check, so the wrapped links carry no tracking parameters either.
                    untracked, pixels, params = strip_tracking(clean or raw, TRACK_HOSTS + tuple(tracking.get('hosts', [])))
                    if untracked is not None:
                        clean = untracked
                        done.append(f'tracking removed: {pixels} pixels, {params} link parameters')
                links = wanted.get('links') or {}
                if links.get('enabled'):
                    # Item 4: the tenant of the first recipient that has one, for the hints of the warning page.
                    tenant = next((links.get('tenants', {}).get(rcpt.rpartition('@')[2].lower(), '') for rcpt in self.rcpts
                                   if links.get('tenants', {}).get(rcpt.rpartition('@')[2].lower())), '')
                    rewritten, count = rewrite_links(clean or raw, links['base'], bytes.fromhex(links['key']), links.get('exceptions', []), tenant)
                    if rewritten is not None:
                        clean = rewritten
                        done.append(f'{count} links go over the link check')
                banner = wanted.get('banner') or {}
                if banner.get('enabled'):
                    results = [value for name, value in self.headers if name.lower() == 'authentication-results']
                    warned = add_banner(clean or raw, banner.get('text') or BANNER_TEXT, banner.get('unsigned_only', True),
                                        banner.get('exceptions', []), results)
                    if warned is not None:
                        clean = warned
                        done.append('warning banner added')
                bimi = wanted.get('bimi') or {}
                if bimi.get('enabled'):
                    self.bimi_headers()
                if clean is None:
                    return Milter.ACCEPT
                hand_back(self, self.headers, clean)
                self.addheader(HEADER, '; '.join(done) + (f'; original {key}' if key else ''))
                try:
                    for name, value in arc_reseal_headers(self.headers, clean):
                        # On top, before the headers of the receiving server, where ARC sets belong.
                        self.addheader(name, value, 0)
                except (OSError, ValueError, *BROKEN) as err:
                    syslog.syslog(syslog.LOG_ERR, f'no new ARC seal for {",".join(self.rcpts)}: {err}')
                syslog.syslog(syslog.LOG_INFO, f'changed for {",".join(self.rcpts)}: {"; ".join(done)}' + (f' (original {key})' if key else ''))
            except Exception as err:  # mail flow first: a mail it cannot handle goes on unchanged
                syslog.syslog(syslog.LOG_ERR, f'left unchanged: {err}')
            return Milter.ACCEPT

    def bimi_headers(self):
        """5w: the BIMI headers of the sender never come through; with a passed check eFa-next sets its own."""
        names = [name for name, _value in self.headers]
        for header in ('BIMI-Location', 'BIMI-Indicator'):
            for index in range(sum(1 for name in names if name.lower() == header.lower()), 0, -1):
                self.chgheader(header, index, '')
        sender = next((value for name, value in self.headers if name.lower() == 'from'), '')
        domain = email.utils.parseaddr(sender)[1].rpartition('@')[2].lower()
        selector = next((value for name, value in self.headers if name.lower() == 'bimi-selector'), '')
        selector = (re.search(r'\bs=([A-Za-z0-9_-]+)', selector) or [None, ''])[1]
        if not domain:
            return
        results = [value for name, value in self.headers if name.lower() == 'authentication-results']
        result, reason, headers = efa_bimi.check(domain, selector, results)
        for name, value in headers:
            self.addheader(name, value)
        authority = 'pass' if reason == 'authority=pass' else 'none'
        note = f'bimi={result} header.d={domain} header.selector={selector or "default"}' + (f' policy.authority={authority}' if result == 'pass' else f' ({reason})')
        self.addheader('Authentication-Results', f'{efa_host.own_hostname()}; {note}')
    Disarm.bimi_headers = bimi_headers
    Milter.factory = Disarm
    Milter.set_flags(Milter.ADDHDRS | Milter.CHGHDRS | Milter.CHGBODY | Milter.QUARANTINE)
    Milter.runmilter('efa-cdr', f'inet:{PORT}@127.0.0.1', timeout=120)
    # A connection that comes in while Python shuts down crashes pymilter: end without the shutdown.
    os._exit(0)


def test_pdf(objects):
    """A small PDF with a correct cross-reference table, for the self-test."""
    out, offsets = bytearray(b'%PDF-1.4\n'), []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b'%d 0 obj\n' % number + body + b'\nendobj\n'
    xref = len(out)
    out += b'xref\n0 %d\n0000000000 65535 f \n' % (len(objects) + 1) + b''.join(b'%010d 00000 n \n' % offset for offset in offsets)
    out += b'trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (len(objects) + 1, xref)
    return bytes(out)


def self_test():
    # MIG-ALLOW: a virus of an allowed sender is cut out of its part, the rest goes on; in the text itself it is held.
    fake = lambda data: 'Eicar-Test' if b'EICAR-TEST' in data else ''
    attached = (b'From: a@allowed-sender.test\r\nTo: b@example.org\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="b"\r\n\r\n'
                b'--b\r\nContent-Type: text/plain\r\n\r\nHello\r\n--b\r\nContent-Type: application/octet-stream\r\n'
                b'Content-Disposition: attachment; filename="bad file.com"\r\nContent-Transfer-Encoding: base64\r\n\r\n'
                + base64.b64encode(b'X5O!EICAR-TEST') + b'\r\n--b--\r\n')
    cut, removed, held = strip_viruses(attached, fake)
    assert removed == [('bad_file.com', 'Eicar-Test')] and not held and b'EICAR-TEST' not in cut and b'Hello' in cut
    assert 'removed the attachment' in email.message_from_bytes(cut).get_payload()[1].get_payload(decode=True).decode()
    assert strip_viruses(b'From: a@allowed-sender.test\r\nSubject: x\r\n\r\nEICAR-TEST in the text\r\n', fake) == (None, [], 'Eicar-Test')
    assert strip_viruses(b'From: a@allowed-sender.test\r\nSubject: x\r\n\r\nclean\r\n', fake) == (None, [], '')
    with tempfile.NamedTemporaryFile('w', suffix='.map', delete=False) as f:
        f.write('allowed-sender.test\nfriend@x.example\n')
    assert allowed_sender('Allowed@allowed-sender.test', f.name) and allowed_sender('friend@x.example', f.name) and not allowed_sender('other@x.example', f.name)
    assert not allowed_sender('', f.name) and not allowed_sender('a@allowed-sender.test', f.name + '.missing')
    os.remove(f.name)
    # M1-1: rspamd sealed (instance 1), this milter changed the body: instance 2 with the key of that domain makes the chain hold
    # again; without a key, or without a seal of rspamd, nothing is added.
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    arc_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = arc_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public = arc_key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    keys = tempfile.mkdtemp()
    base = [('From', 'a@far.example'), ('To', 'b@own.example'), ('Subject', 'offer'),
            ('Authentication-Results', 'mx.own.example; spf=pass smtp.mailfrom=far.example')]
    original = b'Hello http://t.example/?utm_source=x\r\n'
    rspamd_set = efa_arc.seal(base, original, 'own.example', 'efa-arc', private, 'mx.own.example', 'spf=pass', now=100)
    headers = rspamd_set + base
    changed = b'From: a@far.example\r\n\r\nHello http://t.example/\r\n'
    assert arc_reseal_headers(headers, changed, keys, 'mx.own.example') == [], 'no key here: nothing'
    with open(os.path.join(keys, 'arc-seal_own.example.key'), 'wb') as f:
        f.write(private)
    with open(os.path.join(keys, 'arc-seal_own.example.selector'), 'w') as f:
        f.write('efa-arc\n')
    new = arc_reseal_headers(headers, changed, keys, 'mx.own.example', now=200)
    assert efa_arc.tag(new[0][1], 'i') == '2' and 'spf=pass smtp.mailfrom=far.example' in new[2][1]
    assert efa_arc.verify(new + headers, b'Hello http://t.example/\r\n', public)
    assert arc_reseal_headers(base, changed, keys, 'mx.own.example') == [], 'rspamd did not seal: nothing'
    # G7-25: the relay networks send out, the internet does not; the DKIM key comes only for a clean domain and selector.
    inside = ['127.0.0.0/8', '::1/128', '10.0.0.0/16']
    assert from_inside('10.0.2.3', inside) and from_inside('127.0.0.1', inside) and from_inside('::1', inside)
    assert not from_inside('192.0.2.7', inside) and not from_inside('', inside) and not from_inside('unknown', inside)
    with open(os.path.join(keys, 'dkim-sign_own.example.s1.key'), 'wb') as f:
        f.write(private)
    assert dkim_key('own.example', 's1', keys) == private and dkim_key('own.example', 's2', keys) is None
    assert dkim_key('../x', 's1', keys) is None and dkim_key('own.example', '../../k', keys) is None
    efa_dkim.self_test()
    # G7-17: the keys of the module come from the credential; a mail of another domain is not touched; the state changes once.
    with open(os.path.join(keys, 'dkim-hsm_domains.json'), 'w') as f:
        json.dump({'own.example': {'module': '/x.so', 'uri': 'pkcs11:x', 'selector': 'hsm', 'algorithm': 'rsa-sha256'}}, f)
    assert hsm_keys(keys)['own.example']['selector'] == 'hsm'
    assert hsm_signature(b'From: a@far.example\r\n\r\nx', [('From', 'a@far.example')], keys) == (None, '')
    # F3: the domain of From decides whether a too large outgoing mail is refused.
    assert hsm_domain_of([('From', 'A <a@Own.Example>')], keys) == 'own.example' and hsm_domain_of([('From', 'a@far.example')], keys) == ''
    assert hsm_domain_of([], keys) == ''
    # F2: the signer gets the path of the PIN credential, never a PIN.
    seen_specs = []
    kept_signer = efa_pkcs11.signer
    efa_pkcs11.signer = lambda spec: seen_specs.append(spec) or (lambda data: (_ for _ in ()).throw(OSError('stop')))
    try:
        hsm_signature(b'From: a@own.example\r\n\r\nx', [('From', 'a@own.example')], keys)
    finally:
        efa_pkcs11.signer = kept_signer
    assert seen_specs[0]['pin_file'] == os.path.join(keys, 'dkim-hsm_pin_own.example') and 'pin' not in seen_specs[0]['uri']
    kept_signer = efa_pkcs11.signer
    efa_pkcs11.signer = lambda spec: (lambda data: (_ for _ in ()).throw(OSError('no token')))
    try:
        assert hsm_signature(b'From: a@own.example\r\n\r\nx', [('From', 'A <a@own.example>')], keys) == (None, 'no token')
    finally:
        efa_pkcs11.signer = kept_signer
    note = os.path.join(keys, 'hsm-state.json')
    hsm_note(False, 'no token', note)
    first = open(note).read()
    hsm_note(False, 'again', note)
    assert open(note).read() == first and json.loads(first)['ok'] is False
    # 6/8h: the journal names the envelope with the BCC recipients and holds the mail; in by the recipients, out by the sender.
    journal = {'in': {'own.example': 'in@archive.example'}, 'out': {'own.example': 'out@archive.example'}}
    assert journal_targets(journal, 'a@far.example', ['b@own.example', 'c@far.example']) == ['in@archive.example']
    assert journal_targets(journal, 'b@own.example', ['b2@own.example']) == ['in@archive.example', 'out@archive.example']
    report = journal_report(b'From: a@far.example\r\nSubject: Hi\r\n\r\nbody\r\n', 'a@far.example', ['b@own.example', 'hidden@own.example'], 'ABC123',
                            'in@archive.example', 'mx.own.example', 0)
    assert report['X-eFa-Journal-Recipients'] == 'b@own.example, hidden@own.example' and report['Subject'] == 'Journal: Hi'
    attached = [part for part in report.iter_attachments()][0]
    assert attached.get_content_type() == 'message/rfc822' and b'Subject: Hi' in report.as_bytes() and b'body' in report.as_bytes()
    # M1: pixels and tracking parameters go, real pictures and other parameters stay.
    assert untracked_url('https://shop.example/a?id=7&utm_source=nl&fbclid=x#top') == ('https://shop.example/a?id=7#top', 2)
    assert untracked_url('https://shop.example/a?utm_medium=mail') == ('https://shop.example/a', 1) and untracked_url('https://x.example/') == ('https://x.example/', 0)
    tracked = email.message.EmailMessage()
    tracked['From'], tracked['To'], tracked['Subject'] = 'news@shop.example', 'a@own.example', 'Offer'
    tracked.set_content('See https://shop.example/?utm_campaign=x')
    tracked.add_alternative('<p><img src="https://shop.example/logo.png" width="120" height="40">'
                            '<img src="https://t.shop.example/o.gif" width="1" height="1"><img src="https://mailtrack.io/trace/x.png">'
                            '<a href="https://shop.example/p?gclid=1&amp;sku=9">buy</a></p>', subtype='html')
    out, pixels, params = strip_tracking(tracked.as_bytes())
    html = email.message_from_bytes(out, policy=email.policy.default).get_body(('html',)).get_content()
    assert (pixels, params) == (2, 2) and 'logo.png' in html and 'o.gif' not in html and 'mailtrack' not in html and 'href="https://shop.example/p?sku=9"' in html
    assert strip_tracking(b'From: a@x.example\r\nSubject: plain\r\n\r\nno links\r\n') == (None, 0, 0)
    # 5v (e): active HTML goes, the text and harmless links stay.
    html = ('<html><head><meta http-equiv="refresh" content="0;url=https://evil.example/"><script>alert(1)</script></head>'
            '<body onload="x()"><p>Hello</p><a href="javascript:steal()">pay</a> <a href="https://shop.example/">shop</a>'
            '<form action="https://evil.example/"><input name="pw"></form><iframe src="https://x.example/"></iframe></body></html>')
    new, done = html_disarmed(html)
    assert done and 'script' not in new and 'onload' not in new and 'javascript' not in new and '<form' not in new and '<input' not in new
    assert 'iframe' not in new and 'refresh' not in new and '<p>Hello</p>' in new and 'href="https://shop.example/"' in new and 'href="#"' in new
    assert html_disarmed('<p>plain</p>') == ('<p>plain</p>', False)
    mail = email.message.EmailMessage()
    mail['From'], mail['To'], mail['Subject'] = 'a@x.example', 'b@y.example', 's'
    mail.set_content('text')
    mail.add_alternative(html, subtype='html')
    out = email.message_from_bytes(disarm_html(mail.as_bytes()), policy=email.policy.default)
    assert out['X-eFa-HTML-Disarmed'] and 'alert' not in out.get_body(('html',)).get_content() and disarm_html(b'Subject: x\r\n\r\nplain') is None
    def ooxml(parts):
        out = io.BytesIO()
        with zipfile.ZipFile(out, 'w') as z:
            for name, data in parts.items():
                z.writestr(name, data)
        return out.getvalue()
    types = ('<Types><Default Extension="bin" ContentType="application/vnd.ms-office.vbaProject"/>'
             '<Override PartName="/word/document.xml" ContentType="application/vnd.ms-word.document.macroEnabled.main+xml"/></Types>')
    rels = '<Relationships><Relationship Id="r1" Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="vbaProject.bin"/></Relationships>'
    docm = ooxml({'[Content_Types].xml': types, 'word/document.xml': '<w/>', 'word/vbaProject.bin': b'\x00VBA', 'word/_rels/document.xml.rels': rels})
    clean = zipfile.ZipFile(io.BytesIO(clean_ooxml(docm)))
    assert sorted(clean.namelist()) == ['[Content_Types].xml', 'word/_rels/document.xml.rels', 'word/document.xml']
    assert b'macroEnabled' not in clean.read('[Content_Types].xml') and b'vbaProject' not in clean.read('[Content_Types].xml')
    assert b'vbaProject' not in clean.read('word/_rels/document.xml.rels') and clean_ooxml(ooxml({'word/document.xml': '<w/>'})) is None
    assert clean_ooxml(b'PK broken') is None
    assert ole_macros(OLE_MAGIC + b'\x00' * 10 + OLE_VBA) and not ole_macros(OLE_MAGIC + b'\x00' * 10)
    assert pdf_active(b'%PDF-1.4\n1 0 obj << /OpenAction 2 0 R >>') and not pdf_active(b'%PDF-1.4\n1 0 obj << /OpenActions >>')
    # Audit 2026-12-31: escaped names, % and { } after a name, and a header after some bytes are PDFs with active content too.
    assert pdf_needs_clean(b'%PDF-1.4\n1 0 obj << /J#61vaScript (x) >>') and pdf_needs_clean(b'%PDF-1.4\n<< /JS%c\n(x) >>')
    assert pdf_needs_clean(b'junk' * 50 + b'%PDF-1.4\n<< /OpenAction 2 0 R >>') and not pdf_needs_clean(b'%PDF-1.4\n<< /Type /Page >>')
    assert not pdf_needs_clean(b'x' * 1100 + b'%PDF-1.4 /JS (x)'), 'a header after 1024 bytes is no PDF for a reader'
    assert html_disarmed('<svg/onload=alert(1)><a href="https://x.example/online=1">a</a>')[0] == '<svg><a href="https://x.example/online=1">a</a>'
    # V4: as a mail program reads the attributes.
    assert html_disarmed('<a href="&#106;avascript:x()">a</a>')[0] == '<a href="#">a</a>'
    assert html_disarmed('<a href="java&#x09;script:x()">a</a><a HREF=" JavaScript:y">b</a>')[0] == '<a href="#">a</a><a href="#">b</a>'
    assert html_disarmed('<p ONCLICK="x()" class="c">t</p>')[0] == '<p class="c">t</p>'
    assert html_disarmed('<svg><a xlink:href="javascript:x()">s</a></svg>')[0] == '<svg><a xlink:href="#">s</a></svg>'
    assert html_disarmed('<a href="data:text/html;base64,PHNjcmlwdD4=">d</a>')[0] == '<a href="#">d</a>'
    assert html_disarmed('<iframe src="x"><p>in</p></iframe><p>out</p><script>if (a<b) x()</script>')[0] == '<p>out</p>'
    keep = '<!-- c --><p style="color:red">A &amp; B &nbsp;<br><a href="https://x.example/?a=1&b=2">x</a></p>'
    assert html_disarmed(keep) == (keep, False), 'a harmless part stays byte for byte'
    assert html_disarmed('<p>a</p>\n<script>x()\n</script>\n<p onclick=y>b</p>')[0] == '<p>a</p>\n\n<p>b</p>'
    assert html_disarmed('<p>x</p><script>never closed')[0] == '<p>x</p>never closed'
    bomb = io.BytesIO()
    with zipfile.ZipFile(bomb, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('word/vbaProject.bin', b'x')
        archive.writestr('big.xml', b'\0' * (OOXML_MAX_UNPACKED + 1))
    try:
        clean_ooxml(bomb.getvalue())
        raise AssertionError('a zip bomb with macros must be replaced')
    except Uncleanable:
        pass
    assert PDF_ACTIVE.sub(lambda m: b'/' + m.group(1)[:-1] + b'_', b'<< /JS (x) /AA << >> /JavaScript 3 0 R >>') == b'<< /J_ (x) /A_ << >> /JavaScrip_ 3 0 R >>'

    message = email.message.EmailMessage()
    message['From'], message['To'], message['Subject'] = 'a@x.example', 'b@y.example', 'cdr'
    message.set_content('Report attached.')
    message.add_attachment(docm, maintype='application', subtype='vnd.ms-word.document.macroEnabled.12', filename='report.docm')
    message.add_attachment(OLE_MAGIC + b'\x00' * 10 + OLE_VBA, maintype='application', subtype='msword', filename='old.doc')
    message.add_attachment(b'plain text', maintype='text', subtype='plain', filename='notes.txt')
    clean, done = disarm(message.as_bytes())
    assert done == ['macros removed from report.docm', 'old.doc replaced: an Office file with macros that cannot be cleaned'], done
    parsed = email.message_from_bytes(clean, policy=email.policy.default)
    names = [part.get_filename() for part in parsed.iter_attachments()]
    assert names == ['report.docx', 'old.doc.removed.txt', 'notes.txt'], names
    report = next(part for part in parsed.iter_attachments() if part.get_filename() == 'report.docx')
    assert report.get_content_type().endswith('wordprocessingml.document') and 'word/vbaProject.bin' not in zipfile.ZipFile(io.BytesIO(report.get_content())).namelist()
    plain = email.message.EmailMessage()
    plain['From'], plain['To'] = 'a@x.example', 'b@y.example'
    plain.set_content('no attachments')
    assert disarm(plain.as_bytes()) == (None, [])
    broken = email.message.EmailMessage()
    broken['From'], broken['To'], broken['Subject'] = 'a@x.example', 'b@y.example', 'x'
    broken.set_content('see attached')
    macro_zip = io.BytesIO()
    with zipfile.ZipFile(macro_zip, 'w', zipfile.ZIP_DEFLATED) as target:
        target.writestr('word/vbaProject.bin', b'macro' * 200)
        target.writestr('word/document.xml', b'<w:document/>')
    damaged = bytearray(macro_zip.getvalue())
    second = damaged.find(b'PK\x03\x04', 4)
    damaged[second + 2:second + 4] = b'XX'  # the local header of the document; the central directory still names both
    broken.add_attachment(bytes(damaged), maintype='application', subtype='octet-stream', filename='a.docm')
    out, notes = disarm(broken.as_bytes())
    assert out is not None and 'cannot be cleaned' in notes[0] and b'macro' * 5 not in out, notes
    # A multipart part with a broken boundary that holds a macro file (scripts/fuzz.py, seed 6004): rejected, never passed on.
    hidden = (b'From: a@x.example\r\nTo: b@y.example\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="b"\r\n\r\n'
              b'--b\r\nContent-Type: multipart/mixed; boundary="==\r\nContent-Transfer-Encoding: base64\r\n'
              b'Content-Disposition: attachment; filename="a.docm"\r\n\r\n' + base64.encodebytes(docm).replace(b'\n', b'\r\n') + b'--b--\r\n')
    try:
        disarm(hidden)
        raise AssertionError('a hidden attachment must not pass')
    except Unwritable:
        pass
    # V5: a zip one level deep: the docm in it loses its macros, an OLE macro file is replaced, a text stays; a nested or an
    # encrypted archive is only noted.
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, 'w') as archive:
        archive.writestr('in/report.docm', docm)
        archive.writestr('old.doc', OLE_MAGIC + b'\x00' * 10 + OLE_VBA)
        archive.writestr('notes.txt', b'plain')
        archive.writestr('deeper.zip', ooxml({'a.txt': 'x'}))
    zipped = email.message.EmailMessage()
    zipped['From'], zipped['To'], zipped['Subject'] = 'a@x.example', 'b@y.example', 'zip'
    zipped.set_content('x')
    zipped.add_attachment(packed.getvalue(), maintype='application', subtype='zip', filename='files.zip')
    out, notes = disarm(zipped.as_bytes())
    assert notes[0] == 'macros removed from files.zip/report.docm' and 'old.doc replaced' in notes[1] and 'deeper.zip: nested archive' in notes[2], notes
    inner = zipfile.ZipFile(io.BytesIO(next(email.message_from_bytes(out, policy=email.policy.default).iter_attachments()).get_content()))
    assert sorted(inner.namelist()) == ['deeper.zip', 'in/report.docx', 'notes.txt', 'old.doc.removed.txt'], inner.namelist()
    assert 'word/vbaProject.bin' not in zipfile.ZipFile(io.BytesIO(inner.read('in/report.docx'))).namelist() and inner.read('notes.txt') == b'plain'
    assert clean_zip(ooxml({'a.txt': 'x', 'b.pdf': '%PDF-1.4 plain'}), 'p.zip') == (None, [])
    assert clean_zip(docm, 'r.docm') == (None, []), 'an Office file is no archive'
    locked = bytearray(ooxml({'a.docm': docm}))
    for at in (6, locked.rfind(b'PK\x01\x02') + 8):
        locked[at] |= 1  # the encryption flag in the local and the central header
    assert clean_zip(bytes(locked), 'l.zip') == (None, ['l.zip: encrypted archive, not checked'])
    pdf_mail = email.message.EmailMessage()
    pdf_mail.set_content('x')
    pdf_mail.add_attachment(b'%PDF-1.4 /OpenAction 1 0 R /JavaScript (x)', maintype='application', subtype='pdf', filename='a.pdf')
    out, notes = disarm(pdf_mail.as_bytes(), qpdf='false')
    assert out is not None and 'a.pdf replaced' in notes[0] and b'/JavaScript' not in out, notes
    secret = b'k' * 32
    token = link_token('https://shop.example/a?b=1&c=2', secret)
    assert link_target(token, secret) == 'https://shop.example/a?b=1&c=2' and link_target(token, b'x' * 32) is None and link_target('bad', secret) is None
    assert link_target(token[:-2] + 'AA', secret) is None
    linked = email.message.EmailMessage()
    linked['From'], linked['To'], linked['Subject'] = 'a@x.example', 'b@y.example', 'links'
    linked.set_content('See https://shop.example/a and https://own.example/x and https://sub.partner.example/y.')
    linked.add_alternative('<p><a href="https://shop.example/a?b=1&amp;c=2">shop</a> <a href=\'http://evil.example/\'>x</a> <a href="mailto:a@b">m</a></p>',
                           subtype='html')
    out, count = rewrite_links(linked.as_bytes(), 'https://mx.own.example', secret, ['own.example', 'partner.example'])
    assert count == 3, count
    parsed = email.message_from_bytes(out, policy=email.policy.default)
    plain = parsed.get_body(('plain',)).get_content()
    page = parsed.get_body(('html',)).get_content()
    assert 'https://own.example/x' in plain and 'https://sub.partner.example/y' in plain and 'https://shop.example/a ' not in plain
    target = re.search(r'https://mx\.own\.example/l/([\w.-]+)', page).group(1).replace('&amp;', '&')
    assert link_target(target, secret) == 'https://shop.example/a?b=1&c=2' and 'mailto:a@b' in page and 'evil.example' not in page
    one = email.message.EmailMessage()
    one['From'] = 'a@x.example'
    one.set_content('Go to https://shop.example/a now.')
    out_one, _count = rewrite_links(one.as_bytes(), 'https://mx.own.example', secret, [])
    changed = dict(mime_header_changes([('Content-Type', 'text/plain; charset="utf-8"'), ('Content-Transfer-Encoding', '7bit'), ('MIME-Version', '1.0')],
                                       email.message_from_bytes(out_one, policy=email.policy.default)))
    assert 'Content-Transfer-Encoding' in changed and changed['Content-Transfer-Encoding'] != '7bit', changed
    external = email.message.EmailMessage()
    external['From'], external['Subject'] = 'Someone <x@outside.example>', 'hi'
    external.set_content('Hello.')
    external.add_alternative('<html><body><p>Hello.</p></body></html>', subtype='html')
    warned = email.message_from_bytes(add_banner(external.as_bytes(), BANNER_TEXT, True, [], ['mx.own; dkim=none']), policy=email.policy.default)
    assert warned.get_body(('plain',)).get_content().startswith('[Caution') and '<body><div style=' in warned.get_body(('html',)).get_content()
    assert add_banner(external.as_bytes(), BANNER_TEXT, True, [], ['mx.own; dkim=pass header.d=outside.example']) is None
    assert add_banner(external.as_bytes(), BANNER_TEXT, False, [], ['mx.own; dkim=pass']) is not None
    assert add_banner(external.as_bytes(), BANNER_TEXT, False, ['outside.example'], []) is None
    signed = email.message.EmailMessage()
    signed['Content-Type'] = 'multipart/signed; protocol="application/pkcs7-signature"; boundary="b"'
    assert rewrite_links(signed.as_bytes(), 'https://mx.own.example', secret, []) == (None, 0)
    with tempfile.TemporaryDirectory() as folder:
        key = store_original(b'raw', 'a@x.example', ['b@y.example'], ['x'], folder)
        assert oct(os.stat(os.path.join(folder, key + '.eml')).st_mode)[-3:] == '600'
        assert json.load(open(os.path.join(folder, key + '.json')))['rcpts'] == ['b@y.example']
    if subprocess.run(['sh', '-c', 'command -v qpdf'], capture_output=True).returncode == 0:
        pdf = test_pdf([b'<< /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS (app.alert\\(1\\)) >> >>',
                        b'<< /Type /Pages /Kids [] /Count 0 >>'])
        cleaned = clean_pdf(pdf)
        # Cleaned once, nothing is left for a second run.
        assert cleaned and cleaned[:5] == b'%PDF-' and clean_pdf(cleaned) is None
    print('self-test ok')


if __name__ == '__main__':
    if '--self-test' in sys.argv:
        self_test()
    else:
        syslog.openlog('efa-cdr', 0, syslog.LOG_MAIL)
        run_milter()
