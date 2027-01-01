#!/usr/bin/python3
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
# SPDX-License-Identifier: AGPL-3.0-or-later
"""eFa-next web interface. Holds no eFa-next logic: forms come from `efactl schema`, actions call efactl.

Runs as user efa-web behind nginx on 127.0.0.1:8080, without sudo: efactl only through efactl-runner.
"""
from html import escape as html_escape
import base64
import collections
import concurrent.futures
import contextvars
import datetime
import functools
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

from flask import Flask, Response, abort, g, has_request_context, jsonify, redirect, render_template_string, request, session, url_for
from markupsafe import Markup
from itsdangerous import BadSignature, URLSafeTimedSerializer
from waitress import serve
from werkzeug.security import check_password_hash

WEB_DIR = os.environ.get('EFA_ETC', '/etc') + '/efa-web'
PASSWORD_FILE = WEB_DIR + '/admin.pw'
# The language chosen in the setup wizard (efa-apply): the login page speaks it before anyone has logged in.
LANGUAGE_FILE = WEB_DIR + '/language'
SECRET_FILE = WEB_DIR + '/secret.key'
# efactl-runner: the only way to efactl (no sudo rule, so efa-web.service runs with NoNewPrivileges); one fork per call.
RUNNER_SOCKET = os.environ.get('EFA_RUNNER_SOCKET', '/run/efactl-runner/runner.sock')
# A download or upload through a pipe (backup, logo): as long as a slow browser needs, the runner ends it then.
STREAM_SECONDS = 1800
# 5q: the same program runs a second time as the user portal (efa-portal.service): its own system user, no sudo, its own
# session key and cookie, only the routes of the users, and efactl only through efa-portal-helper with a few fixed commands.
PORTAL = os.environ.get('EFA_WEB_MODE') == 'portal'
PORTAL_SOCKET = os.environ.get('EFA_PORTAL_SOCKET', '/run/efa-portal-helper/helper.sock')
PORTAL_SECRET = os.environ.get('EFA_ETC', '/etc') + '/efa-portal/secret.key'
PORTAL_ROUTES = {'login': '/portal/login', 'logout': '/portal/logout', 'index': '/portal/', 'show_page': '/portal/p/<slug>', 'run': '/portal/run/<name>',
                 'copy_js': '/portal/copy.js', 'favicon': '/portal/favicon.svg', 'brand_logo': '/portal/brand/logo', 'quarantine_link': '/q/<token>', 'link_check': '/l/<token>',
                 'oidc_login': '/portal/login/oidc', 'oidc_callback': '/portal/login/oidc/callback', 'set_lang': '/portal/lang'}
SESSION_MAX_AGE = 3600
MAX_LOGIN_FAILURES = 5
LOCKOUT_SECONDS = 300
# A3: the largest upload the interface takes. A backup (database, keys, config, gpg) is the biggest; every other upload checks
# its own smaller limit. The hard cap stops an endless upload from filling memory or disk.
MAX_UPLOAD = 8 * 1024 * 1024 * 1024

app = Flask(__name__)
# Location relative on every Werkzeug: an absolute one would carry http (what waitress sees behind nginx), and form-action 'self' blocks it.
app.response_class.autocorrect_location_header = False
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Strict',
                  PERMANENT_SESSION_LIFETIME=SESSION_MAX_AGE, SESSION_COOKIE_NAME='__Host-efa-portal' if PORTAL else '__Host-efa-admin',
                  MAX_CONTENT_LENGTH=MAX_UPLOAD)
login_failures = {}
# The session cookie is only signed, so logout could not end it without this list. A restart logs everyone out.
active_sessions = {}
# When each session was last checked with efactl: ended or locked elsewhere means out within this time.
session_checked = {}
SESSION_CHECK_SECONDS = 15
# The last request of each session: a shorter idle timeout (efactl admin-idle-set) counts at once for sessions already open.
session_seen = {}
# PCI DSS 8.2.8, NIST AC-11: idle timeout of the admin interface, 5 to 60 minutes (efactl admin-idle-set), read again when the
# file changed. The user portal keeps 60 minutes.
ADMIN_IDLE_FILE = os.environ.get('EFA_ETC', '/etc') + '/eFa/admin-idle.json'
admin_idle_cache = {'mtime': None, 'seconds': SESSION_MAX_AGE}

REPO_URL = 'https://github.com/MarkusLorber/eFa-next'
# Hans 2026-11-17: the logo opens the website of the project; the footer pill "Source code" keeps the repository.
WEBSITE_URL = 'https://efa-next.eu/'
# A plain link to the form of the project: nothing of this host goes with it (no version, no host name).
FEATURE_URL = REPO_URL + '/issues/new?template=feature_request.yml'
# The source tree first, so a self test there uses its own libraries, not the installed ones.
sys.path[:0] = [os.path.join(os.path.dirname(os.path.abspath(__file__)), '../../lib/eFa/python'), '/usr/lib/eFa/python']
import efa_style  # noqa: E402  the logo and colours, shared with efa-init
# Same drawing as assets/logo.svg (efa_style), inline: the login page shows it too.
LOGO = efa_style.LOGO
# The environment mark (efactl environment-set) under the logo of every page: filled in per request by environment_mark().
BRAND = '<a class="brand" href="' + WEBSITE_URL + '" target="_blank" rel="noopener noreferrer">' + LOGO + '</a>{{ environment_mark|safe }}'
ENVIRONMENT_FILE = '/etc/eFa/environment.json'
# The cluster line on every page (2026-11-18): the small public file efa-cluster writes; no network call per page.
CLUSTER_DIR, CLUSTER_VIEW = '/etc/eFa/cluster', '/var/lib/efa-cluster/view.json'
CLUSTER_STALE = 900  # a master that has not answered for 15 minutes: the line says so
CLUSTER_HEALTH = '/var/lib/efa-cluster/health.json'  # the master's last poll of its nodes (efa-cluster, every minute)
HEALTH_STALE = 300
BREAKGLASS_NAME = re.compile(r'efa-bg-[a-z0-9]{8}')
LOGIN_FAIL_SECONDS = 1.0
# Colours of the tokens that the contrast test of the self-test checks 4.5:1, light and dark.
ENVIRONMENT_STYLE = {'test': 'background:var(--note);color:var(--note-ink)', 'dev': 'background:var(--card);color:var(--bad)'}
FLAG_AT = """<svg viewBox="0 0 30 20" role="img" aria-label="Austria"><rect width="30" height="20" fill="#fff"/>
<rect width="30" height="6.67" fill="#ED2939"/><rect y="13.33" width="30" height="6.67" fill="#ED2939"/></svg>"""
FLAG_EU = """<svg viewBox="0 0 30 20" role="img" aria-label="European Union"><rect width="30" height="20" fill="#003399"/>
<g fill="#FFCC00" font-size="3.4" text-anchor="middle"><text x="15" y="4.7">★</text><text x="18.25" y="5.6">★</text>
<text x="20.6" y="8">★</text><text x="21.5" y="11.2">★</text><text x="20.6" y="14.4">★</text>
<text x="18.25" y="16.8">★</text><text x="15" y="17.7">★</text><text x="11.75" y="16.8">★</text>
<text x="9.4" y="14.4">★</text><text x="8.5" y="11.2">★</text><text x="9.4" y="8">★</text>
<text x="11.75" y="5.6">★</text></g></svg>"""

# The sidebar. Each page offers the listed efactl commands: read commands without arguments show their output,
# all others a form. 'load' only fetches data for the page, 'show' lists current values from `efactl settings`.
from efa_nav import ADMIN_NAV, ADMIN_PAGES, FORM_NEW, FORM_SOURCE, MOVED, MOVED_CARDS, NOTE_SHORT, STATUS_OF, form_value  # noqa: E402  the menu, shared with efa-tui
from efa_nav import REAUTH_COMMANDS as NAV_REAUTH  # noqa: E402  G7-22: the same list in efa-tui
from efa_nav import NAV as PORTAL_NAV, PAGES as PORTAL_PAGES  # noqa: E402
# 6.0.0.6.x (Hans): every card once in the admin interface; the cards of the user portal only in the portal.
NAV, PAGES = (PORTAL_NAV, PORTAL_PAGES) if PORTAL else (ADMIN_NAV, ADMIN_PAGES)
import efa_help  # noqa: E402  the help texts of cards and fields, shared with efa-tui
import efa_i18n  # noqa: E402
import efa_legal  # noqa: E402
import efa_setup  # noqa: E402
import efa_wizard  # noqa: E402  the guided wizards of some pages
import efa_harden  # noqa: E402  what the security standards ask of the system and of eFa-next
import efa_links  # noqa: E402
import efa_flow  # noqa: E402  G7-21: the mail flow picture
import efa_release_upgrade  # noqa: E402  the steps and states of the release upgrade (only constants are read here)
# Also the start page of the role user, who has no dashboard.
USER_PAGE = 'held'
# A command missing from NAV stays reachable here, so a new efactl command cannot get lost.
FALLBACK_PAGE = 'maint'
# Display only: arguments with a fixed set of values, by their label in the schema.
POLICIES = ('none', 'quarantine', 'reject')
CHOICES = {'RSA bits': ('RSA key size', ('2048', '3072', '4096')), 'zone or csv': ('Format', ('zone', 'csv')),
           'Interval in months': ('Interval in months', ('3', '6', '12', '24')),
           'rsa, ed25519 or arc': ('Key type', ('rsa', 'ed25519', 'arc')),
           'on, off or default': ('Mode', ('default', 'on', 'off')), 'ARC key': ('ARC key', ('dkim', 'own')),
           'Policy (p)': ('Policy (p)', POLICIES),
           'Policy for subdomains (sp)': ('Policy for subdomains (sp)', ('',) + POLICIES),
           'Policy for non-existent subdomains (np)': ('Policy for non-existent subdomains (np)', ('',) + POLICIES),
           'DKIM alignment (adkim)': ('DKIM alignment (adkim)', ('r', 's')),
           'SPF alignment (aspf)': ('SPF alignment (aspf)', ('r', 's')), 'Test mode (t)': ('Test mode (t)', ('n', 'y')),
           'Failure report options (fo)': ('Failure report options (fo)', ('0', '1', 'd', 's')),
           'off, read-only or full': ('Mode', ('off', 'read-only', 'full')),
           'Test group': ('Test group', ('all', 'dns', 'smtp', 'https', 'http', 'ntp', 'inbound')),
           'Mail the admin on a failed check: yes or no': ('Mail the admin on a failed check', ('yes', 'no')),
           'Only try it: yes or empty': ('Only try it, install nothing', ('', 'yes')),
           'set or remove': ('Action', ('set', 'remove')), 'off, notify or auto': ('Mode', ('off', 'notify', 'auto')),
           'add or remove': ('Action', ('add', 'remove')), 'allow or block': ('List', ('allow', 'block')),
           'Blocklist type': ('Type', ('ip', 'helo', 'domain', 'url')),
           'auto or manual': ('IPv4 method', ('auto', 'manual')),
           'IPv6: auto, manual or ignore': ('IPv6 method', ('auto', 'manual', 'ignore'))}
# Which current value fills a form field: command, argument, key in `efactl settings` or a read command's output.
PREFILL = {
    'message-search': {'limit': 'page_size'}, 'maillog-search': {'limit': 'page_size'},
    'relay-networks-set': {'networks': 'relay_networks'}, 'smarthost-set': {'host': 'smarthost'},
    'message-size-set': {'megabytes': 'message_size_limit_mb'},
    'spam-scores-set': {'greylist': 'greylist', 'mark': 'rewrite_subject', 'reject': 'reject'},
    'subject-set': {'text': 'subject_tag'}, 'admin-email-set': {'email': 'admin_email'}, 'subject-display-set': {'mode': 'show_subjects'}, 'headers-store-set': {'mode': 'store_headers', 'days': 'headers_days'},
    'maintenance-set': {'mode': 'maintenance_mode'}, 'greylisting-set': {'mode': 'greylisting'},
    'recipient-verification-set': {'mode': 'recipient_verification'}, 'fail2ban-set': {'mode': 'fail2ban'},
    'backup-set': {'mode': 'auto_backup'}, 'quarantine-set': {'mode': 'quarantine'},
    'dmarc-reports-set': {'mode': 'dmarc_reports'}, 'quarantine-days-set': {'days': 'quarantine_days'},
    'maillog-retention-set': {'days': 'maillog_days'}, 'maillog-size-set': {'megabytes': 'maillog_max_mb'},
    'rotation-all-set': {'mode': 'rotation_all', 'interval': 'rotation_interval', 'horizon': 'rotation_horizon',
                         'bits': 'rotation_bits'},
    'resolver-set': {'ipv4_1': 'ipv4_1', 'ipv4_2': 'ipv4_2', 'ipv6_1': 'ipv6_1', 'ipv6_2': 'ipv6_2',
                     'threshold': 'threshold'},
    'rspamd-sso-set': {'mode': 'rspamd_sso'},
    'firewall-set': {'allowlist': 'firewall_allowlist', 'submission': 'firewall_submission'},
    'firewall-guard-set': {'mode': 'guard'},
    'sanesecurity-set': {'mode': 'sanesecurity'}, 'mailreport-set': {'mode': 'mailreport_daily'},
    'load-set': {'percent': 'load_percent', 'minutes': 'load_minutes'},
    'firewall-probe-set': {'url': 'firewall_probe_url'},
    'arc-all-set': {'mode': 'arc_all', 'key': 'arc_all_key', 'bits': 'arc_all_bits'},
    'autoupdate-set': {'mode': 'mode', 'days': 'days', 'time': 'time', 'os': 'os'},
    'network-set': {'hostname': 'hostname', 'method': 'ipv4.method', 'address': 'ipv4.addresses',
                    'gateway': 'ipv4.gateway', 'ipv6_method': 'ipv6.method'},
}
# Title of each 'show' value, and for those with a remove button: command, argument for the entry, fixed arguments.
OPTION_TEXT = {'dkim': 'Use DKIM RSA key', 'own': 'Own key', '': 'not set', 'r': 'relaxed', 's': 'strict', 'n': 'no', 'y': 'yes'}
CURRENT = {
    'transports': ('Current domains', 'transport-set', 'domain', {}),
    'sender_allow': ('Allowed senders', 'sender-list-set', 'address', {'list': 'allow'}),
    'sender_block': ('Blocked senders', 'sender-list-set', 'address', {'list': 'block'}),
    'dns_zones': ('Current internal DNS zones', 'dns-zone-set', 'zone', {}),
    'own_hosts': ('Own host names', 'hosts-set', 'name', {}),
    'own_hosts_local': ('Own host names of this host only', 'hosts-local-set', 'name', {}),
    'extra_services': ('Watched extra services', 'extra-service-set', 'name', {}),
    'smtpd_milters': ('Current milter order',),
}
# 9l start page picture: off until a better drawing exists; only this switch turns it back on, there is no option in the UI.
FLOW_PICTURE = True
# These run from buttons or popups of another card; subject-get only fills a form.
HIDDEN_CARDS = {'notice-ack', 'security-ignore', 'security-fix', 'security-fix-options', 'cluster-security', 'cluster-secfix-run', 'cluster-secfix-status', 'cluster-secfix-apply', 'continuity-banner', 'totp-email-send', 'clam-source-set', 'clam-securiteinfo-set', 'sender-action', 'sender-action-check', 'admin-2fa-verify', 'resetup', 'setup-variant-apply', 'totp-import', 'console-2fa-verify', 'passkey-login', 'passkey-login-options', 'passkey-register-options', 'mail-check', 'disclaimer-import', 'disclaimer-export', 'flow-status', 'threat-run', 'neural-settings', 'ml-settings', 'dkim-generate', 'dkim-generate-ed25519', 'audit-note', 'refusal-note', 'mail-show', 'uq-content', 'quarantine-content', 'session-open', 'session-check', 'events-run', 'uq-link-view', 'uq-link-use', 'uq-show', 'uq-release', 'uq-request', 'uq-sender', 'oidc-start', 'oidc-finish', 'user-verify', 'token-check', 'audit-purge', 'metrics', 'subject-get', 'dmarc-record-history', 'maillog-live', 'relay-networks-set', 'relay-networks-remove',
                'relay-networks-apply', 'relay-networks-discard', 'load-notify', 'firewall-revert', 'firewall-guard-run', 'web-harden', 'audit-rspamd', 'update-system-run', 'update-post-boot', 'update-now', 'backup-download', 'backup-read', 'backup-import', 'update-run', 'sender-add', 'sender-remove', 'sender-move', 'sender-list-set', 'sanesecurity-run', 'rbl-apply', 'mailreport-run', 'update-progress'}
DANGER = {'gdpr-delete', 'dkim-remove', 'reboot', 'halt', 'restore', 'release-upgrade', 'update-rollback', 'quarantine-delete', 'quarantine-purge', 'maillog-purge'}

BLOCK = '{% block %}{% endblock %}'
PAGE = """<!doctype html><html lang="{{ ui_lang() }}"><head><meta charset="utf-8"><title>eFa-next: open source mail server protection</title>
<meta name="viewport" content="width=device-width, initial-scale=1"><link rel="icon" href="{{ url_for('favicon') }}" type="image/svg+xml">
<style>
""" + efa_style.TOKENS + """*{box-sizing:border-box}
body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;background:var(--bg);color:var(--ink);display:flex;min-height:100vh;flex-direction:column}
.wrap{display:flex;flex:1}
aside{width:260px;background:var(--side);color:#e9ebe4;padding:18px 0;flex-shrink:0}
.brand{display:block;padding:0 22px 12px;background:var(--side)}
.brand svg{display:block;width:100%;height:auto}
.brand .text{fill:#f2f2f2}.brand .line{stroke:#f2f2f2}
aside .search{margin:0 22px 8px;position:relative}aside .search input{width:100%;padding:6px 8px;border:1px solid var(--border);border-radius:6px;background:var(--field);color:var(--ink)}
aside h4{margin:18px 22px 6px;font-size:11px;text-transform:uppercase;letter-spacing:1.2px;color:#b4baa3}
aside a.nav{display:block;padding:8px 22px;color:#e9ebe4;text-decoration:none;border-left:3px solid transparent}
aside a.nav:hover{background:rgba(255,255,255,.06)}
.suggest{position:absolute;left:0;top:100%;z-index:80;width:min(28rem,92vw);max-height:70vh;overflow:auto;margin:4px 0 0;padding:6px;list-style:none;background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:10px;box-shadow:0 12px 32px rgba(0,0,0,.25)}
.suggest[hidden]{display:none}.sg-head{font-size:11px;text-transform:uppercase;letter-spacing:1px;color:var(--gray);padding:8px 8px 2px}
.sg{display:grid;gap:1px;padding:6px 8px;border-radius:6px;cursor:pointer}.sg[aria-selected=true],.sg:hover{background:var(--hover)}.sg b{font-weight:600}
.sg-page{font-size:12px;color:var(--gray)}.sg small{font-size:12px;line-height:1.35;color:var(--gray)}
details.navmenu>summary{display:none}
@media(max-width:760px){details.navmenu>summary{display:block;margin:4px 22px 0;padding:8px 12px;border:1px solid rgba(255,255,255,.25);border-radius:8px;cursor:pointer;list-style:none;font-weight:600}
details.navmenu>summary::-webkit-details-marker{display:none}details.navmenu>summary::after{content:" \\25BE"}details.navmenu[open]>summary::after{content:" \\25B4"}}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
small.now{grid-column:2;color:var(--muted);margin-top:-4px}
@media(max-width:760px){small.now{grid-column:1}}
aside a.nav.on{background:rgba(192,207,72,.14);border-left-color:var(--lime);color:#fff}
aside form{padding:18px 22px 0}
main{flex:1;min-width:0;padding:28px 36px calc(28px + var(--footer-h,52px));max-width:980px}html{scroll-padding-bottom:calc(var(--footer-h,52px) + 64px)}
main.solo{flex:none;width:100%;max-width:420px;margin:auto;padding:16px}
main.solo .brand{padding:18px 22px;border-radius:12px 12px 0 0}
main.solo .card{border-radius:0 0 12px 12px}
main.solo .row{grid-template-columns:1fr}
h1{margin:0 0 4px;font-size:26px}
.sub{color:var(--gray);margin:0 0 22px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:14px;margin-bottom:24px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.tile b{display:block;font-size:12px;text-transform:uppercase;letter-spacing:1px;color:var(--gray)}
.tile .v{font-size:20px;font-weight:600;margin-top:4px}
a.tile,a.cardlink{display:block;color:inherit;text-decoration:none}a.tile:hover,a.cardlink:hover .card,details.tile[open]{border-color:var(--lime)}
a.tile:focus-visible,a.cardlink:focus-visible,details.tile>summary:focus-visible{outline:2px solid var(--ink);outline-offset:2px}
a.tile .v:after{content:" ›";color:var(--gray)}details.tile>summary{cursor:pointer;list-style:none}details.tile>summary::-webkit-details-marker{display:none}
details.tile p{margin:8px 0 0;font-size:13px;color:var(--gray)}.tile .note{font-size:12px;color:var(--gray);margin-top:4px;overflow-wrap:anywhere}
svg.chart,svg.flow{width:100%;height:auto;display:block}svg.flow{max-height:340px}svg.chart rect.m{fill:var(--chart)}svg.chart rect.s{fill:var(--warn)}svg.chart rect.v{fill:var(--bad)}svg.chart line{stroke:var(--line)}
.legend{font-size:12px;color:var(--gray);margin:6px 0 0}.legend .key{display:inline-block;width:10px;height:10px;margin:0 4px 0 10px;border-radius:2px}
.legend .key.m{background:var(--chart);margin-left:0}.legend .key.s{background:var(--warn)}.legend .key.v{background:var(--bad)}.legend .span{float:right}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px;background:var(--ok)}
.dot.w{background:var(--warn)}.dot.b{background:var(--bad)}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin-bottom:18px;overflow-x:auto}
.card h2{margin:0 0 2px;font-size:17px}
details.section{margin:0 0 10px}details.section>summary{cursor:pointer;font-size:19px;font-weight:600;margin:18px 0 10px;color:var(--ink)}
details.help{margin:0 0 12px;font-size:13px;color:var(--gray)}details.help>summary{cursor:pointer;color:var(--gray)}
.live-table td.subj{max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.sub2{display:none;font-size:12px;color:var(--gray)}
@media (max-width:600px){.live-table .subj{display:none}.live-table .sub2{display:block}
table.stack,table.stack tbody,table.stack tr,table.stack td{display:block;width:100%}table.stack tr:first-child{display:none}
table.stack tr{border-bottom:1px solid var(--line);padding:8px 0}table.stack td{border:0;padding:2px 0}table.stack td:empty{display:none}
table.stack td form{margin:4px 4px 0 0}table.stack td[data-label]::before{content:attr(data-label) ": ";color:var(--gray)}table.rbl td.n{width:auto}}
.pending{position:sticky;top:var(--viewbar-h,46px);z-index:4;display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center;justify-content:space-between;margin:0 -36px 18px;
padding:12px 36px;background:var(--pend);border-bottom:2px solid var(--warn);color:var(--pend-ink)}.pending form{display:inline}.pending-buttons{display:flex;gap:8px}
@media (max-width:600px){.pending{margin:0 -16px 14px;padding:10px 16px}}
.badge{float:right;font-size:12px;font-weight:600;padding:2px 10px;border-radius:10px;background:var(--line)}.badge.on{background:var(--ok);color:#fff}
.viewbar{position:sticky;top:0;z-index:5;display:flex;justify-content:flex-end;align-items:center;gap:12px;padding:6px 0;background:var(--bg)}form.view{display:inline;margin:0}
details.usermenu{position:relative}details.usermenu>summary{cursor:pointer;list-style:none;padding:3px 12px;border:1px solid var(--line);border-radius:14px;background:var(--card);white-space:nowrap}
details.usermenu>summary::-webkit-details-marker{display:none}details.usermenu>summary:focus-visible{outline:2px solid var(--ink)}details.usermenu .role{color:var(--gray);font-size:13px}
details.usermenu .menu{position:absolute;right:0;top:calc(100% + 4px);min-width:220px;padding:10px 12px;background:var(--card);border:1px solid var(--line);border-radius:10px;box-shadow:0 4px 16px rgba(0,0,0,.15)}
details.usermenu .menu a{display:block;margin:0 0 8px;padding:6px 12px;border:1px solid var(--line);border-radius:9px;background:var(--field);color:var(--ink);text-decoration:none}
details.usermenu .menu a:hover{border-color:var(--lime);color:var(--ink)}details.usermenu .menu form{margin:0}details.usermenu .menu>form>button{width:100%;text-align:left;padding:6px 12px}
details.usermenu .langrow{display:flex;align-items:center;justify-content:space-between;gap:10px;margin:0 0 10px;font-size:13px;color:var(--gray)}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:14px;overflow:hidden}.seg button{border:0;border-radius:0;padding:3px 12px;background:var(--card);cursor:pointer}
.seg button.cur{background:var(--lime);color:#2a2e22;font-weight:600}
""" + efa_style.LANG_PILL + """.card>.langpill:first-child{float:right;margin:2px 0 0 12px}
/* UI-PILL: no plain text links: every link is a button, a pill or a menu entry; a link without a class looks like a small pill. */
a.chip,main a:not([class]),footer a{display:inline-flex;align-items:center;gap:4px;padding:1px 10px;border:1px solid var(--line);border-radius:999px;background:var(--field);
color:var(--ink);text-decoration:none;font-size:13px;line-height:1.5;vertical-align:baseline;white-space:nowrap}
a.chip:hover,main a:not([class]):hover,footer a:hover{border-color:var(--lime);color:var(--ink)}
.linkrow{display:flex;flex-wrap:wrap;gap:6px;list-style:none;padding:0;margin:8px 0}.linkrow li{margin:0}
form.toggle{display:inline;margin:0}
.switch{display:inline-flex;align-items:center;gap:6px;min-width:4.5em;white-space:nowrap;border:0;border-radius:14px;padding:3px 10px;background:var(--line);color:var(--ink);font-weight:600;font-size:13px;cursor:pointer;list-style:none}
.switch.on{background:#2f6f3a;color:#fff}.switch.on span{color:inherit}@media (prefers-color-scheme: dark){.switch.on{background:#5fb36c;color:#1b1d1a}.switch.on .knob{background:#1b1d1a}}.switch .knob{width:10px;height:10px;border-radius:50%;background:#fff;flex:none}.switch:hover,.switch:focus-visible{outline:2px solid var(--lime)}
details.rblterms summary::-webkit-details-marker{display:none}details.rblterms[open]{white-space:normal;min-width:16rem;max-width:28rem}details.rblterms form{margin-top:6px}label.tick{display:block;font-size:13px}
table.clam{table-layout:fixed;min-width:640px}table.clam th{overflow-wrap:normal;word-break:keep-all}table.clam td{overflow-wrap:break-word}table.clam .pill,table.clam .switch{white-space:nowrap}table.clam col.state{width:10em}table.clam col.files{width:13em}table.clam col.acc{width:9.5em}table.clam .file{display:block;white-space:nowrap}form.clamid{margin-top:4px;font-size:13px}form.clamid input{width:12em;max-width:100%}form.clamsi{margin-top:4px;font-size:13px;display:grid;gap:4px}form.clamsi textarea{width:100%;font-family:monospace;font-size:12px}form.clamsi button{justify-self:start}
@media (max-width:600px){table.clam{min-width:0;table-layout:auto}}
table.rbl th.n,table.rbl td.n{white-space:nowrap;width:1%}form.dqs{margin-top:4px;font-size:13px}form.dqs input{width:12em}button.badge{border:0;cursor:pointer;color:var(--ink)}button.badge.on,.badge.on{color:#fff}button.badge.on{color:#fff}button.badge:hover{outline:2px solid var(--lime)}
.chips{display:flex;flex-wrap:wrap;gap:4px}.chip{background:var(--line);border-radius:8px;padding:1px 8px;font-size:13px}details.more summary{cursor:pointer;font-size:13px;margin-top:4px}
.card p.h{margin:0 0 14px;color:var(--gray);font-size:13px}
.card.done{border-color:var(--lime);border-width:2px}
.err{color:var(--bad);font-weight:500;overflow-wrap:anywhere}
.login-banner{border:1px solid var(--line);border-radius:10px;padding:10px 14px;margin:0 0 12px;font-size:14px;overflow-wrap:anywhere}
.row{display:grid;grid-template-columns:230px 1fr;gap:6px 18px;align-items:center;margin:10px 0}.row[hidden]{display:none}.secretrm{display:inline}.secret{display:flex;flex-wrap:wrap;gap:8px;align-items:center}.secret input{flex:1;min-width:12em}
/* 6.0.0.6: Mail log: the quick search and Check a mail side by side; the filters of the advanced search in two columns. */
.duo{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,420px),1fr));gap:0 18px;align-items:start}.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,460px),1fr));gap:0 24px}#adv-form>.btns{position:static;margin:14px 0 0;padding:0;border:0;background:none}
.row label{font-weight:500}
input[type=text],input[type=password],select{width:100%;max-width:380px;padding:8px 10px;border:1px solid var(--border);border-radius:8px;font:inherit;background:var(--field);color:var(--ink)}
input:focus,select:focus{outline:2px solid var(--ink);border-color:var(--ink)}
.sw{position:relative;width:44px;height:24px;display:inline-block}
.sw input{position:absolute;opacity:0;width:0;height:0}
.sw i{position:absolute;inset:0;background:var(--chart);border-radius:24px;transition:.15s}
.sw i:before{content:"";position:absolute;width:18px;height:18px;left:3px;top:3px;background:#fff;border-radius:50%;transition:.15s}
.sw input:checked+i{background:var(--lime)}
.sw input:checked+i:before{transform:translateX(20px)}
.rufbox,.ownbox,.encryptbox,.rebootbox{display:none}
form:has(input[name=reboot]:checked) .rebootbox{display:grid}
form:has(input[name=encrypt]:checked) .encryptbox{display:grid}
dialog.popup.secfixpop{height:auto;max-height:90vh;width:min(860px,96vw);overflow:auto}.secfix label.opt,dialog.secfixpop label.opt{display:block;margin:4px 0}
dialog#live-log,dialog.popup{width:min(1400px,96vw);height:90vh;border:1px solid var(--line);border-radius:12px;padding:16px;color:var(--ink);background:var(--card)}
dialog#live-log[open],dialog.popup[open]{display:flex;flex-direction:column;gap:10px}
dialog::backdrop{background:rgba(0,0,0,.45)}
#sender-note{margin:0;padding:8px 12px;border-radius:8px;border-left:4px solid var(--ok);background:var(--bg);font-size:13px;overflow-wrap:anywhere}#sender-note.bad{border-left-color:var(--bad);color:var(--bad);font-weight:500}
.live-head{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.live-head h2{margin:0;font-size:17px}.live-head span{flex:1;color:var(--gray);font-size:13px}
.live-filters{display:flex;gap:8px;flex-wrap:wrap}.live-filters input,.live-filters select{width:auto;flex:1 1 130px;max-width:none}
.live-table{flex:1;overflow:auto;border:1px solid var(--line);border-radius:8px}.live-table th{position:sticky;top:0;background:var(--card)}.live-table tr:hover td{background:var(--hover);cursor:pointer}
#live-detail{max-height:22vh}#live-detail:empty{display:none}
main.wide{max-width:none}
.tablewrap{overflow:auto;max-height:75vh;border:1px solid var(--line);border-radius:8px}
table.log{font-size:13px}table.log th{position:sticky;top:0;z-index:1;background:var(--card);white-space:nowrap;text-align:left}
table.log td,table.log th{padding:4px 6px}table.log tbody tr:hover td,table.log tbody tr:focus-within td{background:var(--hover)}table.log tr[data-mail]{cursor:pointer}
td.nw{white-space:nowrap;width:1%}td.cut{max-width:max(8rem,9vw);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}td.cut.subj{max-width:max(9rem,12vw)}
@media (min-width:901px) and (max-width:1440px){table.log .opt{display:none}}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
button.chip{display:inline-block;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:middle;font-size:13px;padding:1px 8px;border-radius:12px;border:1px solid var(--line);background:var(--field);color:var(--ink);cursor:pointer}
td.nw button.chip{max-width:none}button.chip:hover,button.chip:focus-visible{border-color:var(--lime);outline:2px solid var(--lime);outline-offset:0}
.st{display:inline-block;margin-right:2px;font-size:11px;font-weight:600;line-height:1.6;padding:0 5px;border-radius:9px;background:var(--line);color:var(--ink);white-space:nowrap}
.st.g{background:var(--ok);color:#fff}.st.w{background:var(--warn);color:#2a2e22}.st.b{background:var(--bad);color:#fff}
.popover{position:fixed;z-index:60;min-width:13rem;max-width:min(22rem,92vw);background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:10px;box-shadow:0 8px 24px rgba(0,0,0,.18);padding:6px;display:flex;flex-direction:column}
.popover[hidden]{display:none}.popover .pop-head{font-size:12px;color:var(--gray);padding:6px 8px 2px;overflow-wrap:anywhere}
.popover button{border:0;background:none;text-align:left;padding:6px 10px;border-radius:6px}.popover button:hover,.popover button:focus-visible{background:var(--hover);outline:none}
.toasts{position:fixed;right:16px;bottom:16px;z-index:70;display:flex;flex-direction:column;gap:8px;max-width:min(28rem,92vw)}
.toast{display:flex;gap:10px;align-items:center;background:var(--side);color:#f2f2f2;border-radius:10px;padding:10px 12px;box-shadow:0 8px 24px rgba(0,0,0,.25)}
.toast span{flex:1;overflow-wrap:anywhere}.toast.bad{background:var(--bad)}.toast button{padding:3px 10px;background:transparent;color:inherit;border-color:rgba(255,255,255,.5)}.toast button.x{border:0;font-size:18px;padding:0 4px}
dialog.confirm{max-width:min(34rem,92vw);border:1px solid var(--line);border-radius:12px;padding:18px 20px;background:var(--card);color:var(--ink)}dialog.confirm h2{margin:0 0 8px;font-size:17px}dialog.confirm p{overflow-wrap:anywhere;margin:4px 0}
dialog.mailpop{width:min(980px,96vw);height:fit-content;max-height:90vh}.mailpop-body{flex:0 1 auto;overflow:auto;min-height:0}.mailpop-body .card{margin:0 0 10px}
dialog.drawer{margin:0 0 0 auto;height:100vh;max-height:100vh;width:min(30rem,100vw);border:0;border-left:1px solid var(--line);border-radius:0;padding:16px 18px;background:var(--card);color:var(--ink);overflow:auto}
dialog.drawer dl{display:grid;grid-template-columns:8rem minmax(0,1fr);gap:4px 12px;font-size:14px}dialog.drawer dt{color:var(--gray)}dialog.drawer dd{margin:0;overflow-wrap:anywhere}dialog.drawer pre{max-height:40vh;overflow:auto}
.skel{height:14px;margin:8px 0;border-radius:6px;background:linear-gradient(90deg,var(--line),var(--hover),var(--line));background-size:200% 100%;animation:skel 1.2s infinite}
@keyframes skel{to{background-position:-200% 0}}@media (prefers-reduced-motion:reduce){.skel{animation:none}}
p.empty,td.empty{color:var(--gray);text-align:center;padding:24px 8px}.chips.filters{margin:0 0 8px}
.bulk{position:sticky;top:44px;z-index:4;display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:8px 10px;margin-bottom:8px;border:1px solid var(--lime);border-radius:10px;background:var(--card)}.bulk[hidden]{display:none}.bulk span{flex:1}
td.acts{white-space:nowrap;width:1%;text-align:right}td.acts form{display:inline}button.icon{padding:2px 8px;font-size:14px;line-height:1.4}
table.quar .icons{visibility:hidden}table.quar tr:hover .icons,table.quar tr:focus-within .icons{visibility:visible}@media (hover:none){table.quar .icons{visibility:visible}}
details.rowmenu{display:inline-block;position:relative}details.rowmenu>summary{list-style:none;cursor:pointer;padding:2px 10px;border:1px solid var(--line);border-radius:8px;display:inline-block}details.rowmenu>summary::-webkit-details-marker{display:none}
details.rowmenu .menulist{position:absolute;right:0;z-index:30;display:flex;flex-direction:column;gap:4px;padding:6px;background:var(--card);border:1px solid var(--line);border-radius:10px;box-shadow:0 8px 24px rgba(0,0,0,.18)}
details.rowmenu .menulist form,details.rowmenu .menulist button,details.rowmenu .menulist a.btn{display:block;width:100%;text-align:left}
@media (max-width:900px){table.log,table.log tbody,table.log tr,table.log td{display:block;width:100%}table.log thead{display:none}
table.log tr{border-bottom:1px solid var(--line);padding:8px 4px}table.log td{border:0;padding:2px 0;max-width:none}table.log td:empty{display:none}
table.log td[data-label]::before{content:attr(data-label) ": ";color:var(--gray);font-size:12px}td.acts{text-align:left}table.quar .icons{visibility:visible}.tablewrap{max-height:none}}
form:has(input[name=ruf_enable]:checked) .rufbox{display:grid}
form:has(select[name=key] option[value=own]:checked) .ownbox,form:has(input[name=key][value=own]:checked) .ownbox{display:grid}
form:has(select[name=kind] option[value=own]:checked) .feedbox,form:has(select[name=kind] option[value=ed25519]:checked) .rsabox,form:has(select[name=kind] option[value=rsa]:checked) .edbox,
form:has(input[name=kind][value=own]:checked) .feedbox,form:has(input[name=kind][value=ed25519]:checked) .rsabox,form:has(input[name=kind][value=rsa]:checked) .edbox{display:none}
/* The task cards of the pages reworked by task (Security, Maintenance, Viruses...): two columns, one on a phone. */
.sec-line{margin:4px 0;display:flex;flex-wrap:wrap;gap:4px 10px}.sec-k{min-width:12rem;color:var(--muted);font-size:14px}.sec-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:0 18px}
@media(max-width:760px){.sec-grid{grid-template-columns:1fr}.sec-k{min-width:0}}
.clusterline{display:flex;flex-wrap:wrap;align-items:center;gap:4px 10px;margin:0 0 14px;padding:8px 12px;border-radius:8px;background:var(--soft);font-size:14px}
.clusterline.stale{background:var(--note);color:var(--note-ink)}
.warnbox{grid-column:1/-1;background:var(--note);color:var(--note-ink);border-radius:8px;padding:8px 12px;margin:0;font-size:13px}
textarea{width:100%;font:13px/1.4 monospace;padding:8px 10px;border:1px solid var(--border);border-radius:8px;background:var(--area);color:var(--ink);resize:vertical}
.sw input:focus-visible+i{outline:2px solid var(--ink);outline-offset:2px}
.btns{display:flex;gap:10px;margin-top:14px;flex-wrap:wrap}
button,a.btn{font:inherit;padding:8px 18px;border-radius:8px;border:1px solid var(--line);background:var(--field);color:var(--ink);cursor:pointer;text-decoration:none;display:inline-block}
button.p,a.btn.p{background:var(--lime);border-color:var(--lime);color:#2a2e22;font-weight:600}
button.d,a.btn.d{color:var(--bad);border-color:var(--danger-line)}
td form{display:inline}td button,td a.btn{padding:4px 12px}
table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;font-size:12px;text-transform:uppercase;letter-spacing:.8px;color:var(--gray);padding:6px 8px;border-bottom:1px solid var(--line)}th.kc{text-transform:none}
td{padding:9px 8px;border-bottom:1px solid var(--line);overflow-wrap:break-word}
pre{background:var(--soft);padding:10px;border-radius:8px;overflow:auto;font-size:13px;margin:0}
.pill{display:inline-block;padding:1px 9px;border-radius:12px;font-size:12px;background:var(--pill)}
.pill.g{background:var(--pill-g);color:var(--pill-g-ink)}
.pill.w{background:var(--note);color:var(--note-ink)}
footer{position:sticky;bottom:0;z-index:15;background:var(--card);border-top:1px solid var(--line);padding:8px 36px;display:flex;gap:18px;
align-items:center;flex-wrap:wrap;font-size:13px;color:var(--gray)}
footer .mie{display:flex;align-items:center;gap:8px;font-weight:600;color:var(--ink)}
footer svg{height:20px;width:auto;border-radius:2px;box-shadow:0 0 0 1px #0002}
footer .fl a{padding:0 8px;margin:1px 2px;font-size:12px;line-height:1.45}
.att td{overflow-wrap:normal;hyphens:auto}
@media(max-width:760px){.wrap{flex-direction:column}aside{width:100%}main{padding:20px 16px calc(20px + var(--footer-h,52px))}.row{grid-template-columns:1fr}
footer{padding:6px 12px;gap:10px;font-size:11px;flex-wrap:nowrap;white-space:nowrap;overflow-x:auto}footer .long{display:none}footer svg{height:14px}
#load-card th:last-child,#load-card td:last-child{display:none}#load-card td,#load-card th{padding:6px 4px;overflow-wrap:normal}}
@media print{footer{position:static}.pending{position:static}}
/* 6.0.0.6: the dialog after a step that changes the system. */
dialog.resultdlg{max-width:min(46rem,94vw);border:1px solid var(--line,#ccc);border-radius:12px;padding:18px 20px;background:var(--card,#fff);color:inherit}
dialog.resultdlg::backdrop{background:rgba(0,0,0,.45)}dialog.resultdlg h2{margin-top:0}dialog.resultdlg form{margin-top:14px;text-align:right}
/* 6.0.0.6: the attack banner on every page (sticky under the top bar) and the lamps and gauges of the dashboard. */
.threat{position:sticky;top:0;z-index:21;display:flex;gap:12px 16px;align-items:flex-start;justify-content:space-between;flex-wrap:wrap;margin:0 0 18px;padding:12px 16px;
border-radius:10px;border:2px solid var(--warn);background:var(--pend);color:var(--pend-ink)}.threat.alert{border-color:var(--bad);background:var(--bad);color:#fff}
.threat.alert a{color:#fff}.threat.alert a.chip,.threat.alert a.btn{color:var(--ink)}.threat .tb-text{flex:1;min-width:14rem}.threat ul{margin:4px 0 0;padding-left:18px}.threat li{margin:2px 0}.threat small{opacity:.9;overflow-wrap:anywhere}
.threat .tb-since{opacity:.85;white-space:nowrap}.threat .btn{margin:0}.threat .pill{color:var(--ink)}
.beacon{flex:none;width:14px;height:14px;margin-top:4px;border-radius:50%;background:var(--warn);box-shadow:0 0 0 0 var(--warn);animation:beacon 1.6s infinite}
.threat.alert .beacon{background:#fff;box-shadow:0 0 0 0 rgba(255,255,255,.8)}
@keyframes beacon{0%{box-shadow:0 0 0 0 rgba(255,255,255,.7)}70%{box-shadow:0 0 0 10px rgba(255,255,255,0)}100%{box-shadow:0 0 0 0 rgba(255,255,255,0)}}
@media (prefers-reduced-motion: reduce){.beacon{animation:none}}
ul.lamps{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px 14px;list-style:none;margin:0 0 16px;padding:0}
.lamp{display:flex;align-items:center;gap:8px;padding:6px 10px;border:1px solid var(--line);border-radius:8px;background:var(--area)}
.lamp .led{flex:none;width:14px;height:14px;border-radius:50%;background:var(--ok);box-shadow:0 0 6px var(--ok)}
.lamp.w .led{background:var(--warn);box-shadow:0 0 6px var(--warn)}.lamp.b .led{background:var(--bad);box-shadow:0 0 8px var(--bad)}.lamp.u .led{background:var(--chart);box-shadow:none}
.lamp.b{border-color:var(--bad);font-weight:600}
.gauges{display:grid;grid-template-columns:repeat(auto-fill,minmax(120px,1fr));gap:10px;margin:0 0 8px}
figure.gauge{margin:0;text-align:center}figure.gauge svg{width:100%;max-width:150px;height:auto;display:block;margin:0 auto}
.gauge .z{fill:none;stroke-width:10}.gauge .z.g{stroke:var(--ok)}.gauge .z.w{stroke:var(--warn)}.gauge .z.b{stroke:var(--bad)}
.gauge .needle{stroke:var(--ink);stroke-width:3;stroke-linecap:round}.gauge .hub{fill:var(--ink)}
.gauge figcaption{display:grid;line-height:1.25}.gauge figcaption b{font-size:18px}.gauge figcaption span{font-size:12px;color:var(--gray)}
.gauge.b figcaption b{color:var(--bad)}.gauge.w figcaption b{color:var(--warn)}.gauge.u figcaption b{color:var(--gray)}
.lb{display:flex;align-items:center;gap:6px;min-width:0}
button.info{display:inline-flex;align-items:center;justify-content:center;width:18px;height:18px;min-width:18px;padding:0;margin:0 0 0 6px;border:1px solid var(--border);border-radius:50%;background:transparent;color:var(--gray);font:italic 600 12px/1 Georgia,serif;cursor:help;vertical-align:middle}
.lb button.info{margin:0}button.info:hover,button.info:focus-visible{color:var(--ink);border-color:var(--ink)}
[popover].pop{max-width:min(440px,calc(100vw - 32px));padding:14px 16px;border:1px solid var(--line);border-radius:12px;background:var(--card);color:var(--ink);font:400 14px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;box-shadow:0 12px 32px #0003}
[popover].pop::backdrop{background:#0001}
.row label.clr{display:inline-flex;align-items:center;gap:4px;margin-top:4px;font-size:13px;color:var(--gray);font-weight:400}
/* 6.0.0.6, UI 2026 (docs/ui-guidelines.md): one look for every page, from the tokens only, so dark mode follows. */
.card{border-radius:14px;box-shadow:0 1px 2px rgba(0,0,0,.04),0 2px 10px rgba(0,0,0,.03)}
.card h2{font-size:16px;font-weight:650;letter-spacing:-.01em}
.card td,.card th{padding:7px 12px 7px 0;border-bottom:1px solid var(--line);vertical-align:top}
.card th{font-size:12.5px;font-weight:600;color:var(--gray);text-align:left;overflow-wrap:normal;word-break:normal}
.card tr:last-child>td{border-bottom:0}.card tr:hover>td{background:var(--hover)}
.card table.log td,.card table.log th{padding:4px 6px}
table.data th{white-space:nowrap}
button,a.btn{border-radius:9px;line-height:1.3;transition:background .12s,border-color .12s,color .12s}
button:hover,a.btn:hover{border-color:var(--border)}button.p:hover,a.btn.p:hover{filter:brightness(.95)}
button.d:hover,a.btn.d:hover{background:var(--bad);border-color:var(--bad);color:#fff}
button:focus-visible,a.btn:focus-visible,summary:focus-visible,a:focus-visible{outline:2px solid var(--lime);outline-offset:2px}
input[type=text]:hover,input[type=password]:hover,select:hover,textarea:hover{border-color:var(--ink)}
.pill{border-radius:999px;padding:1px 9px;font-size:12px;font-weight:600;white-space:nowrap}.st,.badge,.switch{white-space:nowrap}
aside a.nav{margin:1px 10px;padding:7px 12px;border-left:0;border-radius:8px}aside a.nav.on{box-shadow:inset 3px 0 0 var(--lime)}
details.section>summary{list-style:none;display:flex;align-items:center;gap:10px}details.section>summary::-webkit-details-marker{display:none}
details.section>summary::before{content:"";width:7px;height:7px;border-right:2px solid var(--gray);border-bottom:2px solid var(--gray);transform:rotate(-45deg);transition:transform .15s}
details.section[open]>summary::before{transform:rotate(45deg)}
/* 6.0.0.6.6: long pages as a menu. Closed sections name their cards; one button opens or closes all. */
div.secindex{display:flex;justify-content:flex-end;margin:-6px 0 4px}div.secindex .secall{font-size:13px;padding:3px 11px}
details.section{scroll-margin-top:72px}details.section>summary{flex-wrap:wrap}.secteaser{flex:1 1 100%;margin-left:17px;font-size:13.5px;font-weight:400;color:var(--gray);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
details.section[open]>summary .secteaser{display:none}
/* A card with its actions as one card; each action a button that opens its form below. */
.cardgroup{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px 20px;margin-bottom:18px;container-type:inline-size;min-width:0}
.logtools{margin:0 0 12px;justify-content:flex-start}
.secbody>.card.ru,.secbody>.ruexpert{grid-column:1/-1}.ru .ok-box{background:var(--pill-g);color:var(--pill-g-ink);padding:10px 14px;border-radius:10px;margin:8px 0}.ru-facts,.ru-reasons{margin:8px 0 4px;padding-left:1.3rem}
.ru-facts li,.ru-reasons li{margin:0 0 4px}.ru-facts li.bad{color:var(--bad);font-weight:600}.ru .ruform{margin-top:10px}.ru .row.ru-tick{display:block;margin:10px 0}.ru .cfold{margin-top:12px}.ru-live .bar{margin:10px 0 6px}
.tsteps{margin:4px 0 0;padding-left:1.3rem}.tsteps li{margin:0 0 6px;line-height:1.5}.totpfirst .cfold{margin-top:14px}
.cardgroup>.card,.cfold>.card{border:0;box-shadow:none;padding:0;margin:0;background:none}.cfold>.card>h2,.cardgroup.same>.card>h2{font-size:0;margin:0}
.cfold>.card>h2>*,.cardgroup.same>.card>h2>*{font-size:14px}.cardgroup.same>.card>h2:not(:has(form,input,[role=switch])){display:none}
.cfolds{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}.cfold{order:1}.cfold[open]{order:2;flex-basis:100%;border-top:1px solid var(--line);padding-top:10px}
.cfold>summary{display:inline-block;cursor:pointer;list-style:none;padding:4px 12px;border:1px solid var(--border);border-radius:8px;font-size:14px;background:var(--card)}
.cfold>summary::-webkit-details-marker{display:none}.cfold>summary::before{content:"+ "}.cfold[open]>summary::before{content:"\\2212  "}.cfold[open]>summary{background:var(--soft);margin-bottom:8px}
/* Small cards side by side on a wide screen; a card with a table, a text area or a wide form takes the whole row. A narrow card puts the labels above the fields. */
.secbody{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,500px),1fr));gap:0 18px;align-items:start}.secbody.one{display:block}
.secbody>*{min-width:0}.secbody>.card:has(table,textarea,.dchips,.chips,fieldset),.secbody>.cardgroup:has(table,textarea,.dchips,.chips,fieldset),.secbody>.warncard,.secbody>.duo,.secbody>details{grid-column:1/-1}
.secbody>.cardgroup:has(.cfold[open]){grid-column:1/-1}.secbody>.card:has(form>.row:nth-of-type(6)),.secbody>.cardgroup:has(.card>form>.row:nth-of-type(6)){grid-column:1/-1}
@container (max-width:860px){.card form:has(>.row:nth-of-type(6)){display:block}.card form:has(>.row:nth-of-type(6))>.row{grid-template-columns:1fr;gap:4px}}.secbody>.card,.secbody>.cardgroup{container-type:inline-size}@container (max-width:600px){.secbody .row{grid-template-columns:1fr;gap:4px}.secbody .row:has(label.sw){grid-template-columns:minmax(0,1fr) auto;gap:6px 14px}}
.card.done{border-width:1px;border-left:4px solid var(--ok)}
.segpick{display:inline-flex;flex-wrap:wrap;border:1px solid var(--border);border-radius:999px;overflow:hidden;background:var(--field);justify-self:start}
.segpick label{position:relative;margin:0;font-weight:500}.segpick input{position:absolute;opacity:0;width:1px;height:1px;margin:0}
.segpick span{display:block;padding:5px 14px;cursor:pointer;white-space:nowrap;font-size:13.5px}.segpick label+label span{border-left:1px solid var(--line)}
.segpick input:checked+span{background:var(--lime);color:#2a2e22;font-weight:600}.segpick input:focus-visible+span{outline:2px solid var(--ink);outline-offset:-2px}
.segpick span:hover{background:var(--hover)}.segpick input:checked+span:hover{background:var(--lime)}
@media(max-width:760px){.segpick{display:flex;width:100%}.segpick label{flex:1;text-align:center}}
.tile{border-radius:14px;box-shadow:0 1px 2px rgba(0,0,0,.04);transition:border-color .12s,box-shadow .12s}a.tile:hover,details.tile:hover{box-shadow:0 4px 14px rgba(0,0,0,.08)}
.tile b{font-size:11.5px;letter-spacing:.8px}.tile .v{font-size:22px;font-weight:650;letter-spacing:-.01em}
@media (prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important}}
main{max-width:1240px}
/* Settings forms: fields of one card in two columns on wide screens, label above its field; one column and full width on phones. */
@media (min-width:1360px){.card form:has(>.row:nth-of-type(6)){display:grid;grid-template-columns:repeat(2,minmax(0,1fr));column-gap:32px;align-items:start}
.card form:has(>.row:nth-of-type(6))>*{grid-column:1/-1}.card form:has(>.row:nth-of-type(6))>.row:not(.warnbox){grid-column:auto;grid-template-columns:1fr;gap:4px;margin:8px 0}
.card form:has(>.row:nth-of-type(6))>.row:has(>.warnbox){grid-column:1/-1;display:block;margin:10px 0 2px}
.card form:has(>.row:nth-of-type(6))>.row small.now{grid-column:1;margin-top:0}.card form:has(>.row:nth-of-type(6))>.row input,.card form:has(>.row:nth-of-type(6))>.row select{max-width:none}}
@media (max-width:760px){.row input[type=text],.row input[type=password],.row select{max-width:none}}
input[type=text].otp,.row input[type=text].otp{width:calc(9ch + 22px);max-width:calc(9ch + 22px);font-variant-numeric:tabular-nums;letter-spacing:.08em}
.card form:has(.row:nth-of-type(7))>.btns{position:sticky;bottom:44px;z-index:3;margin:14px -20px -18px;padding:10px 20px;background:var(--card);border-top:1px solid var(--line);border-radius:0 0 14px 14px}
@media (max-width:760px){table.data,table.data tbody,table.data tr,table.data td{display:block;width:100%}table.data tr:first-child{display:none}
table.data tr{border-bottom:1px solid var(--line);padding:6px 0}table.data td{border:0;padding:2px 0}table.data td:empty{display:none}
table.data td[data-label]::before{content:attr(data-label) ": ";color:var(--gray);font-size:12px}
table.kv,table.kv tbody,table.kv tr,table.kv th,table.kv td{display:block;width:100%}table.kv th{border:0;padding:6px 0 0}table.kv td{padding:0 0 6px}}
@media (max-width:600px){table.rbl td.n{width:auto}}table.rbl td:last-child{min-width:11rem}
/* 6.0.0.6.x UX: the footer in one or two small lines instead of three, so it covers less of every page; the long sentence only on very wide screens. */
footer{padding:4px 36px;gap:14px;font-size:12px;line-height:1.35;flex-wrap:nowrap}footer .mie{flex:none;white-space:nowrap}footer svg{height:16px}
@media (max-width:1799px){footer .long{display:none}}
@media (max-width:760px){footer{padding:6px 12px;gap:10px;font-size:11px}footer svg{height:14px}}
.card form:has(.row:nth-of-type(7))>.btns{bottom:34px}
a.btn.s,button.s{padding:4px 12px;font-size:13px}
/* Dashboard: what needs a hand on top, each with a button to its card; compact lamps; the load table folded. */
.att-card{border-left:4px solid var(--warn)}.att-card h2 .count{display:inline-block;min-width:1.6em;margin-left:6px;padding:0 7px;border-radius:999px;background:var(--note);color:var(--note-ink);font-size:12px;text-align:center;vertical-align:2px}
ul.att{list-style:none;margin:8px 0 0;padding:0}ul.att li{display:flex;align-items:center;gap:6px 12px;flex-wrap:wrap;padding:7px 0;border-bottom:1px solid var(--line)}ul.att li:last-child{border-bottom:0;padding-bottom:0}
ul.att .att-text{flex:1 1 10rem;min-width:0;overflow-wrap:anywhere}ul.att .dot{flex:none}ul.att a.btn{margin-left:auto;white-space:nowrap}
ul.att .att-do{display:flex;gap:6px}ul.att form{display:inline;margin:0}.att-done ul.att li .pill{white-space:nowrap}p.stay-done{margin:0 0 8px}
p.allok{display:flex;align-items:center;gap:4px;margin:0 0 18px;padding:10px 16px;border:1px solid var(--line);border-left:4px solid var(--ok);border-radius:14px;background:var(--card);font-weight:600}
ul.lamps{display:flex;flex-wrap:wrap;gap:8px}.lamp{padding:4px 12px 4px 8px;border-radius:999px;white-space:nowrap;font-size:14px}.lamp .led{width:12px;height:12px}
.board h2{margin-bottom:10px}.gauges{grid-template-columns:repeat(auto-fill,minmax(112px,1fr))}
.tile .v{font-size:19px;line-height:1.3}
/* G7-7: the blocks of the dashboard in the order of the login; a half block shares its row with the next half one. */
.dashgrid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));column-gap:18px}.dashgrid>*{grid-column:1/-1;min-width:0}.dashgrid>.half{grid-column:auto}
@media (max-width:760px){.dashgrid>.half{grid-column:1/-1}}
ul.dlay{list-style:none;margin:8px 0;padding:0}ul.dlay li{display:flex;align-items:center;flex-wrap:wrap;gap:6px 10px;padding:6px 0;border-bottom:1px solid var(--line)}
ul.dlay li[draggable]{cursor:grab}ul.dlay li.over{border-top:2px solid var(--accent, #2563eb)}ul.dlay .dname{flex:1 1 10rem}ul.dlay .off{color:var(--gray)}
details.fold>summary{cursor:pointer;list-style:none;display:flex;align-items:baseline;gap:6px 12px;flex-wrap:wrap}details.fold>summary::-webkit-details-marker{display:none}
details.fold>summary::before{content:"";align-self:center;width:7px;height:7px;border-right:2px solid var(--gray);border-bottom:2px solid var(--gray);transform:rotate(-45deg);transition:transform .15s}
details.fold[open]>summary::before{transform:rotate(45deg)}details.fold>summary h2{margin:0}details.fold>summary .h{margin:0}details.fold[open]>summary{margin-bottom:10px}
details.fold #load-card>h2{display:none}
details.accfold>.card{border:0;box-shadow:none;padding:0;margin:8px 0 0;background:none}details.accfold>.card>h2{display:none}
dl.accgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px 18px;margin:0}dl.accgrid dt{color:var(--gray);font-size:13px}dl.accgrid dd{margin:2px 0 0}dl.accgrid .badge{float:none;display:inline-block;margin:0 6px 0 0}
.upd-ver{display:flex;flex-wrap:wrap;align-items:flex-end;gap:12px;font-size:20px;font-weight:600;margin:4px 0 12px}.upd-ver small{display:block;font-size:11px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.upd-ver .arrow{color:var(--muted);padding-bottom:2px}.upd .facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;margin:0 0 12px}
.upd .fact{background:var(--soft);border-radius:8px;padding:8px 10px;font-size:13px}.upd .fact b{display:block;font-size:15px;margin:1px 0 4px}.upd .fact form{display:inline}
.upd .fact button,.upd .fact .btn{padding:2px 10px;font-size:12px;margin:0}.upd .bar{height:14px;background:var(--soft);border:1px solid var(--border);border-radius:7px;overflow:hidden;margin:6px 0 4px}
.upd .bar i{display:block;height:100%;background:var(--lime);transition:width .6s}.upd .upd-now{display:flex;flex-wrap:wrap;justify-content:space-between;gap:4px 16px;margin:4px 0}
.upd .steps{display:flex;flex-wrap:wrap;gap:6px;list-style:none;padding:0;margin:8px 0}.upd .steps li{font-size:12.5px;padding:3px 9px;border-radius:12px;background:var(--soft);color:var(--muted)}
.upd .steps li.done{background:var(--pill-g);color:var(--pill-g-ink)}.upd .steps li.now{background:var(--lime);color:#2b2f1a;font-weight:600}.upd .steps li.failed{background:var(--bad);color:#fff;font-weight:600}
.trace{margin:0 0 14px}.trace .trace-sum{margin:0 0 4px}ol.trace-steps{padding-left:1.8em;margin:8px 0}ol.trace-steps>li{margin:7px 0;line-height:1.5}
ol.trace-steps .trace-stage{color:var(--muted);font-size:12.5px;margin-right:4px}ol.trace-steps ul{margin:3px 0 0;padding-left:1.2em;font-size:13px}ol.trace-steps details{margin:2px 0}
ol.trace-steps pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px;margin:4px 0}
.upd .upd-line{font-family:ui-monospace,monospace;font-size:12.5px;color:var(--muted);margin:4px 0;overflow-wrap:anywhere}.upd .last{border-radius:8px;padding:8px 12px;margin:0 0 12px}
.upd .last.ok{background:var(--pill-g);color:var(--pill-g-ink)}.upd .last.bad{background:var(--note);color:var(--bad)}.upd pre.upd-log{max-height:24em;overflow:auto;font-size:12px}
</style></head><body data-yes="{{ _('Yes, do it') }}" data-no="{{ _('Cancel') }}" data-close="{{ _('Close') }}"{% if mailpage is defined %} class="mailpage"{% endif %}><div class="wrap">{% block %}{% endblock %}</div>
<footer><span class="mie">""" + FLAG_AT + FLAG_EU + """ {{ _('Made in Europe, Austria') }}</span>
<span class="fl"><span class="long">{{ _('eFa-next is a private open source project:') }} </span><a target=\"_blank\" rel=\"noopener noreferrer\" href=\"""" + REPO_URL + """\">{{ _('Source code') }}</a><a target=\"_blank\" rel=\"noopener noreferrer\" href=\"""" + REPO_URL + """/blob/master/docs/README.md\">{{ _('Documentation') }}</a>
{{ _('For qualified administrators, not for consumers. No warranty or liability, to the maximum extent permitted by law:') }} <a target=\"_blank\" rel=\"noopener noreferrer\" href=\"""" + REPO_URL + """/blob/master/DISCLAIMER.md\">{{ _('Disclaimer') }}</a><a target=\"_blank\" rel=\"noopener noreferrer\" href=\"""" + REPO_URL + """/blob/master/AUTHORS.md\">{{ _('Authors') }}</a>
<a target=\"_blank\" rel=\"noopener noreferrer\" href=\"""" + REPO_URL + """/blob/master/THIRD-PARTY-NOTICES.md\">{{ _('Third-party notices') }}</a></span></footer>
</body></html>"""
LIVE_JS = """(function () {
  var box = document.getElementById('live-log'), rows = [], timer = null, paused = false, now = '';
  if (!box) return;
  var body = document.getElementById('live-rows'), t = JSON.parse(box.getAttribute('data-texts'));
  var count = document.getElementById('live-count'), pause = document.getElementById('live-pause');
  var columns = ['ts', 'sender', 'rcpt', 'subject', 'action', 'auth', 'score', 'ip', 'qid'];
  var tone = {'pass': 'g', 'no action': 'g', 'fail': 'b', 'reject': 'b', 'virus': 'b', 'permerror': 'b', 'softfail': 'w', 'add header': 'w',
              'rewrite subject': 'w', 'greylist': 'w', 'soft reject': 'w', 'temperror': 'w'};
  function value(id) { return document.getElementById(id).value.toLowerCase(); }
  function shown(mail) {
    var domain = value('live-domain'), mailbox = value('live-email'), search = value('live-search');
    var from = (mail.sender || '').toLowerCase(), to = (mail.rcpt || '').toLowerCase();
    if (domain && from.split('@').pop().indexOf(domain) < 0
        && !to.split(', ').some(function (a) { return a.split('@').pop().indexOf(domain) >= 0; })) return false;
    if (mailbox && from.indexOf(mailbox) < 0 && to.indexOf(mailbox) < 0) return false;
    if (value('live-action') && (mail.action || '') !== value('live-action')) return false;
    if (['spf', 'dkim', 'dmarc'].some(function (c) { var f = value('live-' + c); return f && (mail[c] || '') !== f; })) return false;
    return !search || JSON.stringify(mail).toLowerCase().indexOf(search) >= 0;
  }
  function badge(text, label) {
    var span = document.createElement('span');
    span.className = 'st ' + (tone[String(text).toLowerCase()] || '');
    span.textContent = label || text;
    if (label) span.title = label + ': ' + text;
    return span;
  }
  // Both times are of the server, so the age is right whatever the time zone of the browser.
  function ago(ts) {
    var seconds = (Date.parse(now.replace(' ', 'T')) - Date.parse(String(ts).replace(' ', 'T'))) / 1000;
    if (!(seconds >= 0)) return String(ts);
    if (seconds < 60) return t.now;
    if (seconds < 3600) return Math.floor(seconds / 60) + ' min';
    if (seconds < 86400) return Math.floor(seconds / 3600) + ' h';
    return String(ts).slice(0, 10);
  }
  function chip(text, kind, mail) {
    var button = document.createElement('button');
    button.type = 'button';
    button.className = 'chip' + (kind === 'ip' ? ' mono' : '');
    button.textContent = text;
    button.title = text;
    button.setAttribute('data-sender', text);
    button.setAttribute('data-kind', kind);
    button.setAttribute('data-rcpt', mail.rcpt || '');
    button.setAttribute('data-qid', mail.qid || '');
    if (kind !== 'ip' && mail.ip) button.setAttribute('data-ip', mail.ip);
    button.setAttribute('aria-haspopup', 'menu');
    return button;
  }
  function draw() {
    // Not while a menu or the details are open: the rows under them would change.
    if (paused || box.querySelector('.popover:not([hidden])') || document.querySelector('dialog.drawer[open], dialog.confirm[open]')) return;
    body.textContent = '';
    var list = rows.filter(shown);
    list.forEach(function (mail) {
      var tr = document.createElement('tr');
      tr.tabIndex = 0;
      tr.setAttribute('data-mail', JSON.stringify(mail));
      columns.forEach(function (c) {
        var td = document.createElement('td'), text = mail[c] === null || mail[c] === undefined ? '' : String(mail[c]);
        td.setAttribute('data-label', t.columns[c]);
        if (c === 'ts') {
          var time = document.createElement('time');
          time.textContent = ago(text);
          time.title = text;
          td.className = 'nw';
          td.appendChild(time);
        } else if (c === 'sender') {
          td.className = 'cut';
          if (text) td.appendChild(chip(text, text.indexOf('@') >= 0 ? 'address' : 'domain', mail));
          if (mail.subject) {
            // On a phone the subject is a second line under the sender, not a column.
            var line = document.createElement('div');
            line.className = 'sub2';
            line.textContent = mail.subject;
            td.appendChild(line);
          }
        } else if (c === 'action') {
          td.className = 'nw';
          if (text) td.appendChild(badge(text));
        } else if (c === 'auth') {
          td.className = 'nw';
          ['spf', 'dkim', 'dmarc'].forEach(function (k) { if (mail[k]) td.appendChild(badge(mail[k], k.toUpperCase())); });
        } else if (c === 'ip') {
          td.className = 'nw';
          if (text) td.appendChild(chip(text, 'ip', mail));
        } else {
          td.textContent = c === 'score' && typeof mail.score === 'number' ? mail.score.toFixed(1) : text;
          td.className = c === 'qid' ? 'nw mono opt' : c === 'score' ? 'nw' : 'cut' + (c === 'subject' ? ' subj' : '');
          if (c === 'rcpt' || c === 'subject') td.title = text;
        }
        tr.appendChild(td);
      });
      body.appendChild(tr);
    });
    if (!list.length) {
      var empty = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = columns.length;
      cell.className = 'empty';
      cell.textContent = rows.length ? t.none_match : t.none_yet;
      empty.appendChild(cell);
      body.appendChild(empty);
    }
    count.textContent = list.length + ' / ' + rows.length;
  }
  function skeleton() {
    body.textContent = '';
    for (var i = 0; i < 8; i++) {
      var tr = document.createElement('tr'), td = document.createElement('td');
      td.colSpan = columns.length;
      td.innerHTML = '<div class="skel"></div>';
      tr.appendChild(td);
      body.appendChild(tr);
    }
  }
  function load() {
    var after = rows.length ? rows[0].id : '';
    fetch(box.getAttribute('data-url') + '?after=' + after, {credentials: 'same-origin'}).then(function (reply) {
      if (!reply.ok || reply.redirected) throw new Error('reply');
      return reply.json();
    }).then(function (data) {
      now = data.now || now;
      rows = data.mails.concat(rows).slice(0, 1000);
      draw();
    }).catch(function () { count.textContent = t.failed; });
  }
  document.getElementById('live-open').addEventListener('click', function () {
    box.showModal();
    if (!rows.length) skeleton();
    load();
    timer = setInterval(function () { if (!paused) load(); }, 5000);
  });
  box.addEventListener('close', function () { clearInterval(timer); timer = null; });
  document.getElementById('live-close').addEventListener('click', function () { box.close(); });
  pause.addEventListener('click', function () {
    paused = !paused;
    pause.textContent = paused ? t.resume : t.pause;
    pause.setAttribute('aria-pressed', paused ? 'true' : 'false');
    if (!paused) { load(); }
  });
  document.getElementById('live-reset').addEventListener('click', function () {
    box.querySelectorAll('.live-filters input, .live-filters select').forEach(function (field) { field.value = ''; });
    draw();
  });
  box.querySelectorAll('.live-filters input, .live-filters select').forEach(function (field) {
    field.addEventListener('input', function () { var was = paused; paused = false; draw(); paused = was; });
  });
})();"""
MAILUI_JS = """(function () {
  // 6.0.0.6: sender chips with a menu (allow, block, search all mails), confirm dialog, toasts with undo, the details drawer,
  // the search in the address (only after #, never sent to the server or logged) and the bulk bar of the quarantine.
  var root = document.getElementById('mail-ui');
  if (!root) return;
  var t = JSON.parse(root.getAttribute('data-texts'));
  var csrf = root.getAttribute('data-csrf'), run = root.getAttribute('data-run'), check = root.getAttribute('data-check');
  var canAct = root.hasAttribute('data-can-act'), canIp = root.hasAttribute('data-super');
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function layer(near) { return (near && near.closest && near.closest('dialog[open]')) || document.body; }
  function post(url, fields) {
    var body = new URLSearchParams();
    body.set('csrf', csrf); body.set('json', '1');
    Object.keys(fields).forEach(function (key) { body.set(key, fields[key]); });
    return fetch(url, {method: 'POST', credentials: 'same-origin', body: body}).then(function (reply) {
      if (!reply.ok || reply.redirected) throw new Error(t.failed);
      return reply.json();
    }).then(function (data) {
      if (!data.ok) throw new Error(data.error || t.failed);
      return data.result;
    });
  }
  function call(command, fields) { return post(run + command, fields); }
  var toasts = el('div', 'toasts');
  toasts.setAttribute('role', 'status');
  toasts.setAttribute('aria-live', 'polite');
  function toast(text, undo, bad, near) {
    var box = el('div', 'toast' + (bad ? ' bad' : ''));
    box.appendChild(el('span', '', text));
    if (undo) {
      var again = el('button', '', t.undo);
      again.type = 'button';
      again.addEventListener('click', function () { box.remove(); undo(); });
      box.appendChild(again);
    }
    var shut = el('button', 'x', '×');
    shut.type = 'button';
    shut.setAttribute('aria-label', t.close);
    shut.addEventListener('click', function () { box.remove(); });
    box.appendChild(shut);
    layer(near).appendChild(toasts);
    toasts.appendChild(box);
    setTimeout(function () { box.remove(); }, undo ? 20000 : 8000);
  }
  var ask = el('dialog', 'confirm');
  document.body.appendChild(ask);
  function confirmBox(title, lines, warnings, label, danger) {
    return new Promise(function (done) {
      ask.textContent = '';
      ask.appendChild(el('h2', '', title));
      lines.forEach(function (line) { ask.appendChild(el('p', '', line)); });
      warnings.forEach(function (text) { var p = el('p', 'warnbox', text); p.setAttribute('role', 'alert'); ask.appendChild(p); });
      var row = el('div', 'btns'), yes = el('button', danger ? 'd' : 'p', label), no = el('button', '', t.cancel);
      yes.type = no.type = 'button';
      yes.addEventListener('click', function () { done(true); ask.close(); });
      no.addEventListener('click', function () { ask.close(); });
      ask.onclose = function () { done(false); };
      row.appendChild(yes); row.appendChild(no); ask.appendChild(row);
      ask.showModal();
      no.focus();
    });
  }
  function fields(value, list, info) { return {value: value, list: list, recipients: info.rcpt || '', qid: info.qid || ''}; }
  function undoOf(entries, near) {
    return function () {
      Promise.all(entries.map(function (item) { return call('sender-action', Object.assign({}, item, {action: 'remove'})); })).then(function (list) {
        toast(list.map(function (done) { return done.entry; }).join(', ') + ': ' + t.undone, null, false, near);
      }, function (err) { toast(err.message, null, true, near); });
    };
  }
  // Several senders, one confirmation: each is checked first, the dialog names every entry, its list and the warnings.
  function act(items, list, near) {
    Promise.all(items.map(function (item) {
      return post(check, item).then(function (plan) { return {item: item, plan: plan}; }, function (err) { return {item: item, error: err.message}; });
    })).then(function (found) {
      var good = found.filter(function (x) { return x.plan; }), bad = found.filter(function (x) { return x.error; });
      if (!good.length) { toast(bad.map(function (x) { return x.error; }).join(' '), null, true, near); return; }
      var lines = good.map(function (x) { return x.plan.entry + ' → ' + x.plan.target_text; });
      var warnings = [].concat.apply([], good.map(function (x) { return x.plan.warnings; })).concat(bad.map(function (x) { return x.item.value + ': ' + x.error; }));
      confirmBox(list === 'allow' ? t.allow_title : t.block_title, lines, warnings, list === 'allow' ? t.allow : t.block, list === 'block').then(function (yes) {
        if (!yes) return;
        var sent = good.map(function (x) { return Object.assign({action: 'add', confirm: x.plan.warnings.length ? 'yes' : ''}, x.item); });
        Promise.all(sent.map(function (item) { return call('sender-action', item); })).then(function (list) {
          toast(list.map(function (done) { return done.entry; }).join(', ') + ': ' + t.added + ' ' + list[0].target_text, undoOf(sent, near), false, near);
        }, function (err) { toast(err.message, null, true, near); });
      });
    });
  }
  function searchAll(token) {
    var target = root.getAttribute('data-log') + '#q=' + encodeURIComponent(token);
    if (location.pathname === root.getAttribute('data-log')) {
      var open = document.querySelector('dialog[open]');
      if (open) open.close();
      location.hash = '#q=' + encodeURIComponent(token);
    } else {
      location.href = target;
    }
  }
  var pop = el('div', 'popover'), opener = null;
  pop.setAttribute('role', 'menu');
  pop.hidden = true;
  function closePop(back) {
    if (pop.hidden) return;
    pop.hidden = true;
    if (back && opener) opener.focus();
    opener = null;
  }
  function item(label, run, cls) {
    var button = el('button', cls || '', label);
    button.type = 'button';
    button.setAttribute('role', 'menuitem');
    button.addEventListener('click', function () { closePop(false); run(); });
    pop.appendChild(button);
  }
  function openPop(chip) {
    var value = chip.getAttribute('data-sender'), kind = chip.getAttribute('data-kind');
    var info = {rcpt: chip.getAttribute('data-rcpt'), qid: chip.getAttribute('data-qid')};
    // The sender, its domain and the IP the mail came from (data-ip, from the same log entry).
    var targets = kind === 'address' ? [[value, 'from:', 'address'], [value.split('@').pop(), 'domain:', 'domain']] : [[value, kind === 'ip' ? 'ip:' : 'domain:', kind]];
    var ip = chip.getAttribute('data-ip');
    if (ip && kind !== 'ip') targets.push([ip, 'ip:', 'ip']);
    pop.textContent = '';
    targets.forEach(function (target) {
      pop.appendChild(el('div', 'pop-head', target[0]));
      if (canAct && (target[2] !== 'ip' || canIp)) {
        item(t.allow, function () { act([fields(target[0], 'allow', info)], 'allow', chip); });
        item(t.block, function () { act([fields(target[0], 'block', info)], 'block', chip); }, 'd');
      }
      item(t.search_all, function () { searchAll(target[1] + target[0]); });
    });
    layer(chip).appendChild(pop);
    opener = chip;
    pop.hidden = false;
    var box = chip.getBoundingClientRect();
    pop.style.top = Math.max(8, Math.min(box.bottom + 4, window.innerHeight - pop.offsetHeight - 8)) + 'px';
    pop.style.left = Math.max(8, Math.min(box.left, window.innerWidth - pop.offsetWidth - 8)) + 'px';
    pop.querySelector('button').focus();
  }
  document.addEventListener('click', function (event) {
    var chip = event.target.closest && event.target.closest('[data-sender]');
    if (chip) {
      event.preventDefault();
      event.stopPropagation();
      if (opener === chip) { closePop(true); } else { openPop(chip); }
      return;
    }
    if (!pop.contains(event.target)) closePop(false);
    var row = event.target.closest && event.target.closest('tr[data-mail]');
    if (row && !event.target.closest('button, a, input, form, details')) drawer(JSON.parse(row.getAttribute('data-mail')), row);
  }, true);
  document.addEventListener('keydown', function (event) {
    if (!pop.hidden) {
      var items = Array.prototype.slice.call(pop.querySelectorAll('button')), at = items.indexOf(document.activeElement);
      if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); closePop(true); }
      if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
        event.preventDefault();
        items[(at + (event.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length].focus();
      }
      if (event.key === 'Tab') closePop(false);
      return;
    }
    var row = event.target.closest && event.target.closest('tr[data-mail]');
    if (row && event.target === row && event.key === 'Enter') drawer(JSON.parse(row.getAttribute('data-mail')), row);
  }, true);
  // The details of one mail at the side; the raw values under a fold.
  var side = el('dialog', 'drawer');
  side.setAttribute('aria-label', t.details);
  document.body.appendChild(side);
  function drawer(mail, near) {
    side.textContent = '';
    var head = el('div', 'live-head');
    head.appendChild(el('h2', '', t.details));
    head.appendChild(el('span', ''));
    var shut = el('button', '', t.close);
    shut.type = 'button';
    shut.addEventListener('click', function () { side.close(); });
    head.appendChild(shut);
    side.appendChild(head);
    var list = el('dl');
    t.order.forEach(function (key) {
      var value = mail[key];
      if (value === null || value === undefined || value === '') return;
      list.appendChild(el('dt', '', t.fields[key]));
      var cell = el('dd', key === 'qid' || key === 'ip' || key === 'id' ? 'mono' : '');
      if (key === 'sender' || key === 'ip') {
        var chip = el('button', 'chip' + (key === 'ip' ? ' mono' : ''), String(value));
        chip.type = 'button';
        chip.setAttribute('data-sender', value);
        chip.setAttribute('data-kind', key === 'ip' ? 'ip' : (String(value).indexOf('@') >= 0 ? 'address' : 'domain'));
        chip.setAttribute('data-rcpt', mail.rcpt || '');
        chip.setAttribute('data-qid', mail.qid || '');
        if (key === 'sender' && mail.ip) chip.setAttribute('data-ip', mail.ip);
        chip.setAttribute('aria-haspopup', 'menu');
        cell.appendChild(chip);
      } else {
        cell.textContent = Array.isArray(value) ? value.join(', ') : String(value);
      }
      list.appendChild(cell);
    });
    side.appendChild(list);
    if (mail.id && /^[0-9]+$/.test(String(mail.id))) {
      var link = el('a', 'btn', t.open_mail);
      link.href = root.getAttribute('data-mail') + encodeURIComponent(mail.id);
      side.appendChild(link);
    }
    var fold = el('details'), raw = el('pre');
    fold.appendChild(el('summary', '', t.raw));
    raw.textContent = JSON.stringify(mail, null, 2);
    fold.appendChild(raw);
    side.appendChild(fold);
    side.showModal();
    shut.focus();
  }
  window.efaMailDrawer = drawer;
  // The search in the address: #q=... fills the search field and runs it (posted, so the terms are in no server log).
  var form = document.querySelector('form[action$="/run/maillog-search"]'), shown = document.getElementById('log-result');
  var text = form && form.querySelector('[name=text]');
  function skeleton() {
    var place = shown || form;
    if (!place) return;
    var box = el('div', 'card skel-card');
    box.setAttribute('aria-busy', 'true');
    box.appendChild(el('span', 'sr', t.loading));
    for (var i = 0; i < 6; i++) box.appendChild(el('div', 'skel'));
    place.parentNode.insertBefore(box, place.nextSibling);
    if (shown) shown.hidden = true;
  }
  function fromHash() {
    var found = /^#q=(.*)$/.exec(location.hash);
    if (!found || !form) return;
    var wanted = decodeURIComponent(found[1]);
    if (shown && shown.getAttribute('data-q') === wanted) return;
    text.value = wanted;
    ['domain', 'ip'].forEach(function (name) { var field = form.querySelector('[name=' + name + ']'); if (field) field.value = ''; });
    skeleton();
    form.submit();
  }
  if (form) form.addEventListener('submit', skeleton);
  if (shown && text) {
    text.value = shown.getAttribute('data-q');
    history.replaceState(null, '', location.pathname + (text.value ? '#q=' + encodeURIComponent(text.value) : ''));
  }
  fromHash();
  window.addEventListener('hashchange', fromHash);
  // Quarantine: select rows, then deliver, delete or block their senders at once.
  var bar = document.getElementById('bulk');
  if (bar) {
    var picks = Array.prototype.slice.call(document.querySelectorAll('input.pick')), all = document.getElementById('pick-all');
    var chosen = function () { return picks.filter(function (box) { return box.checked; }); };
    var update = function () {
      var count = chosen().length;
      bar.hidden = !count;
      document.getElementById('bulk-count').textContent = count + ' ' + t.selected;
      if (all) all.checked = count === picks.length;
    };
    picks.forEach(function (box) { box.addEventListener('change', update); });
    if (all) all.addEventListener('change', function () { picks.forEach(function (box) { box.checked = all.checked; }); update(); });
    bar.addEventListener('click', function (event) {
      var what = event.target.getAttribute('data-bulk'), rows = chosen();
      if (!what || !rows.length) return;
      if (what === 'block') {
        var seen = {}, items = [];
        rows.forEach(function (box) {
          var sender = (box.getAttribute('data-from') || '').toLowerCase();
          if (sender && !seen[sender]) { seen[sender] = 1; items.push(fields(sender, 'block', {rcpt: box.getAttribute('data-rcpt'), qid: box.getAttribute('data-id')})); }
        });
        if (items.length) act(items, 'block', bar);
        return;
      }
      var ids = rows.map(function (box) { return box.getAttribute('data-id'); });
      var del = what === 'delete';
      confirmBox(del ? t.delete_title : t.deliver_title, [ids.join(', ')], del ? [t.delete_warn] : [], del ? t.delete : t.deliver, del).then(function (yes) {
        if (!yes) return;
        var next = Promise.resolve();
        ids.forEach(function (id) { next = next.then(function () { return call(del ? 'quarantine-delete' : 'quarantine-release', del ? {id: id, confirm: 'yes'} : {id: id}); }); });
        next.then(function () { location.reload(); }, function (err) { toast(err.message, null, true); setTimeout(function () { location.reload(); }, 3000); });
      });
    });
  }
})();"""
SENDERS_JS = """(function () {
  var box = document.getElementById('sender-box');
  if (!box) return;
  var data = null, name = 'allow', page = 0, size = 50, sortBy = 'entry', ascending = true, chosen = {};
  var csrf = box.getAttribute('data-csrf'), body = document.getElementById('sender-rows'), t = JSON.parse(box.getAttribute('data-texts'));
  var search = document.getElementById('sender-search'), info = document.getElementById('sender-info'), note = document.getElementById('sender-note');
  // 6.0.0.6.4: add, remove and move stay in the dialog (Hans 2026-11-15): the answer comes as JSON (json=1, JSON_RUN),
  // the lists are loaded again and the result shows as one line above the table; the page under the dialog never reloads.
  function say(text, bad) {
    note.textContent = text || ''; note.className = bad ? 'bad' : ''; note.hidden = !text;
  }
  function counts() {
    ['allow', 'block', 'rules'].forEach(function (list) {
      var button = document.querySelector('[data-manage="' + list + '"]'), tile = button && button.closest('.tile'), value = tile && tile.querySelector('.v');
      if (value && data && data[list]) value.textContent = data[list].length;
    });
  }
  function load() {
    return fetch(box.getAttribute('data-url'), {credentials: 'same-origin'}).then(function (reply) { return reply.json(); }).then(function (json) {
      data = json; draw(); counts();
    });
  }
  function post(command, fields) {
    var form = new URLSearchParams();  // not FormData: multipart is refused outside the uploads (body_limits)
    fields.csrf = csrf; fields.json = '1';
    Object.keys(fields).forEach(function (key) { form.append(key, fields[key]); });
    say('');
    return fetch(box.getAttribute('data-run') + command, {method: 'POST', body: form, credentials: 'same-origin'}).then(function (reply) {
      var kind = reply.headers.get('Content-Type') || '';
      if (!reply.ok || kind.indexOf('application/json') < 0) throw new Error(t.failed + ' (HTTP ' + reply.status + ')');
      return reply.json();
    }).then(function (answer) {
      if (!answer.ok) throw new Error(answer.error || t.failed);
      return load().then(function () { return answer.result || {}; });
    }).catch(function (err) { say(err.message, true); throw err; });
  }
  function quiet() {}
  function rows() {
    var needle = search.value.toLowerCase();
    return data[name].filter(function (row) { return JSON.stringify(row).toLowerCase().indexOf(needle) >= 0; }).sort(function (a, b) {
      var order = String(a[sortBy] || '').localeCompare(String(b[sortBy] || ''));
      return ascending ? order : -order;
    });
  }
  function other(row) { var now = name === 'rules' ? row.list : name; return now === 'allow' ? 'block' : 'allow'; }
  function draw() {
    var list = rows(), pages = Math.max(1, Math.ceil(list.length / size));
    page = Math.min(page, pages - 1);
    body.textContent = '';
    list.slice(page * size, (page + 1) * size).forEach(function (row) {
      var tr = document.createElement('tr'), td = document.createElement('td'), tick = document.createElement('input');
      tick.type = 'checkbox'; tick.checked = !!chosen[row.entry];
      tick.setAttribute('aria-label', t.select + ' ' + row.entry);
      tick.addEventListener('change', function () { chosen[row.entry] = tick.checked; });
      td.appendChild(tick); tr.appendChild(td);
      var entry = document.createElement('td'), kind = {address: 'address', domain: 'domain', IP: 'ip'}[row.type];
      entry.className = 'cut';
      entry.title = row.entry;
      if (kind && row.entry.indexOf('/') < 0) {
        // The menu of the mail views: search all mails of this sender, or put it on the other list.
        var chip = document.createElement('button');
        chip.type = 'button'; chip.className = 'chip' + (kind === 'ip' ? ' mono' : ''); chip.textContent = row.entry;
        chip.setAttribute('data-sender', row.entry); chip.setAttribute('data-kind', kind); chip.setAttribute('aria-haspopup', 'menu');
        entry.appendChild(chip);
      } else {
        entry.textContent = row.entry;
      }
      tr.appendChild(entry);
      var type = document.createElement('td'), badge = document.createElement('span');
      badge.className = 'st'; badge.textContent = t.types[row.type] || row.type; type.className = 'nw'; type.appendChild(badge); tr.appendChild(type);
      [row.comment, row.added, name === 'rules' ? (row.list === 'allow' ? t.allow : t.block) + ', ' + t.for_ + ' ' + row.recipient : ''].forEach(function (text, index) {
        var cell = document.createElement('td'); cell.textContent = text; cell.className = index === 1 ? 'nw' : 'cut'; cell.title = text; tr.appendChild(cell);
      });
      var actions = document.createElement('td'), move = document.createElement('button');
      actions.className = 'acts';
      move.type = 'button'; move.textContent = other(row) === 'allow' ? t.to_allow : t.to_block;
      move.addEventListener('click', function () {
        post('sender-move', {entry: row.entry, to: other(row)}).then(function (result) {
          say((result.to === 'allow' ? t.moved_allow : t.moved_block).replace('{entry}', result.moved || row.entry));
        }, quiet);
      });
      var remove = document.createElement('button');
      remove.type = 'button'; remove.textContent = t.remove; remove.className = 'd';
      remove.addEventListener('click', function () { removeEntries([row.entry]); });
      actions.appendChild(move); actions.appendChild(remove); tr.appendChild(actions);
      body.appendChild(tr);
    });
    if (!list.length) {
      var empty = document.createElement('tr'), cell = document.createElement('td');
      cell.colSpan = 7; cell.className = 'empty'; cell.textContent = t.none; empty.appendChild(cell); body.appendChild(empty);
    }
    info.textContent = t.info.replace('{count}', list.length).replace('{page}', page + 1).replace('{pages}', pages);
  }
  function removeEntries(entries) {
    if (entries.length) {
      efaConfirm(t.remove_q + '\\n' + entries.join(', '), function () {
        post('sender-remove', {entries: entries.join(' '), confirm: 'yes'}).then(function (result) {
          (result.removed || entries).forEach(function (entry) { delete chosen[entry]; });
          say(t.removed.replace('{list}', (result.removed || entries).join(', ')));
        }, quiet);
      }, box);
    }
  }
  function open(list, needle) {
    name = list; page = 0; chosen = {}; search.value = needle || ''; say('');
    document.getElementById('sender-title').textContent = t.titles[list];
    document.getElementById('sender-add-box').style.display = list === 'rules' ? 'none' : '';
    box.showModal();
    load();
  }
  document.querySelectorAll('[data-manage]').forEach(function (button) {
    button.addEventListener('click', function () {
      var quick = document.getElementById('quick-' + button.getAttribute('data-manage'));
      open(button.getAttribute('data-manage'), quick.value);
    });
  });
  search.addEventListener('input', function () { page = 0; draw(); });
  box.querySelectorAll('th[data-sort]').forEach(function (head) {
    head.addEventListener('click', function () {
      var key = head.getAttribute('data-sort');
      ascending = sortBy === key ? !ascending : true; sortBy = key; draw();
    });
  });
  document.getElementById('sender-prev').addEventListener('click', function () { page = Math.max(0, page - 1); draw(); });
  document.getElementById('sender-next').addEventListener('click', function () { page += 1; draw(); });
  document.getElementById('sender-close').addEventListener('click', function () { box.close(); });
  document.getElementById('sender-remove').addEventListener('click', function () {
    removeEntries(Object.keys(chosen).filter(function (key) { return chosen[key]; }));
  });
  function addNow(entries, comment) {
    if (!entries.trim()) return;
    post('sender-add', {list: name, entries: entries, comment: comment}).then(function (result) {
      var lines = [];
      if ((result.added || []).length) lines.push(t.added.replace('{list}', result.added.join(', ')));
      if ((result.skipped || []).length) lines.push(t.skipped.replace('{list}', result.skipped.join(', ')));
      document.getElementById('sender-new').value = ''; document.getElementById('sender-comment').value = '';
      say(lines.join(' '));
    }, quiet);
  }
  document.getElementById('sender-add').addEventListener('click', function () {
    addNow(document.getElementById('sender-new').value, document.getElementById('sender-comment').value);
  });
  // Formula characters at the start would run as code when a spreadsheet opens the file.
  function cell(text) {
    text = String(text || '');
    if (/^[=+@-]/.test(text)) text = "'" + text;
    return '"' + text.replace(/"/g, '""') + '"';
  }
  document.getElementById('sender-export').addEventListener('click', function () {
    var lines = ['entry,type,comment,added'].concat(rows().map(function (row) {
      return [row.entry, row.type, row.comment, row.added].map(cell).join(',');
    }));
    var link = document.createElement('a');
    link.href = URL.createObjectURL(new Blob([lines.join('\\n') + '\\n'], {type: 'text/csv'}));
    link.download = 'senders-' + name + '.csv';
    link.click();
  });
  document.getElementById('sender-import').addEventListener('change', function (event) {
    var reader = new FileReader();
    reader.onload = function () {
      var entries = reader.result.split(/\\r?\\n/).slice(1).map(function (line) {
        return line.split(',')[0].replace(/^"'?|"$/g, '').trim();
      }).filter(Boolean);
      if (entries.length) efaConfirm(t.add_q + '\\n' + entries.join(', '), function () { addNow(entries.join(' '), ''); }, box);
    };
    reader.readAsText(event.target.files[0]);
    event.target.value = '';
  });
})();"""
COPY_JS = """// 2026-11-17: a row with data-when="<field>=<value>" (efactl arg 'when') shows only while that field has that value; hidden it
// is disabled, so it is not sent, and it keeps what it holds for when it shows again.
document.addEventListener('DOMContentLoaded', function () {
  document.querySelectorAll('form [data-when]').forEach(function (row) {
    var rule = row.getAttribute('data-when').match(/^([\\w-]+)(!?=)(.*)$/), form = row.closest('form');
    if (!rule) return;
    rule = [rule[1], rule[3], rule[2] === '!='];
    var source = form && form.querySelector('[name="' + rule[0] + '"]');
    if (!source) return;
    function sync() {
      var picked = source.type === 'radio' ? (form.querySelector('[name="' + rule[0] + '"]:checked') || {}).value : source.value;
      var on = rule[2] ? picked !== rule[1] : picked === rule[1];
      row.hidden = !on;
      row.querySelectorAll('input, select, textarea').forEach(function (field) { field.disabled = !on; });
    }
    form.addEventListener('change', function (event) { if (event.target.name === rule[0]) sync(); });
    sync();
  });
});
// 6.0.0.6: a bookmark of a card that moved to another page (efa_nav.MOVED_CARDS) opens it there.
document.addEventListener('DOMContentLoaded', function () {
  var map = document.querySelector('[data-moved]'), to = map && location.hash ? JSON.parse(map.getAttribute('data-moved'))[location.hash.slice(1)] : null;
  if (to) location.replace(to);
});
// 6.0.0.6.x: a link to a card in a closed fold (My account) opens the fold.
function efaOpenHash() {
  var card = location.hash && document.getElementById(location.hash.slice(1));
  for (var d = card && card.closest('details'); d; d = d.parentElement && d.parentElement.closest('details')) d.open = true;
}
document.addEventListener('DOMContentLoaded', efaOpenHash);
// 6.0.0.6.6: on a long page one button opens or closes all sections.
document.addEventListener('click', function (event) {
  var all = event.target.closest && event.target.closest('div.secindex .secall');
  if (!all) return;
  var sections = document.querySelectorAll('main details.section'), open = all.getAttribute('aria-expanded') !== 'true';
  sections.forEach(function (d) { d.open = open; });
  all.setAttribute('aria-expanded', open ? 'true' : 'false'); all.textContent = all.getAttribute(open ? 'data-close' : 'data-open');
});
document.addEventListener('DOMContentLoaded', function () {
  var all = document.querySelector('div.secindex .secall'); if (all) { all.hidden = false; all.setAttribute('aria-expanded', 'false'); }
});
window.addEventListener('hashchange', efaOpenHash);
// 6.0.0.6.6 (Hans 2026-11-18: "the quarantine menü is hidden iside the frame"): the ... menu of a row sits in a table box that
// scrolls, which cut it off. Open, it is placed over the page next to its button (below, or above when there is no room);
// scrolling, resizing, Escape or a click elsewhere close it. Without a script it opens in the row as before.
function efaRowMenusClose(except) {
  document.querySelectorAll('details.rowmenu[open]').forEach(function (d) { if (d !== except) d.open = false; });
}
document.addEventListener('toggle', function (event) {
  var menu = event.target;
  if (!menu.matches || !menu.matches('details.rowmenu')) return;
  var list = menu.querySelector('.menulist');
  if (!menu.open || !list) { if (list) list.removeAttribute('style'); return; }
  efaRowMenusClose(menu);
  var at = menu.querySelector('summary').getBoundingClientRect();
  list.style.position = 'fixed'; list.style.right = Math.max(8, window.innerWidth - at.right) + 'px'; list.style.left = 'auto';
  list.style.top = (at.bottom + 4) + 'px';
  var high = list.getBoundingClientRect().height;
  if (at.bottom + 4 + high > window.innerHeight - 8 && at.top - 4 - high > 8) list.style.top = (at.top - 4 - high) + 'px';
}, true);
window.addEventListener('scroll', function (event) {
  if (!(event.target.closest && event.target.closest('.menulist'))) efaRowMenusClose(null);
}, true);
window.addEventListener('resize', function () { efaRowMenusClose(null); });
document.addEventListener('keydown', function (event) {
  var open = document.querySelector('details.rowmenu[open]');
  if (event.key === 'Escape' && open) { open.open = false; open.querySelector('summary').focus(); }
});
document.addEventListener('click', function (event) {
  if (!(event.target.closest && event.target.closest('details.rowmenu'))) efaRowMenusClose(null);
});
// Mail routing (Hans 2026-11-15): a search box with data-filter shows only the entries (data-item) of its list that hold the text;
// a group (data-group) without a hit hides, folded entries open while searching. Without a script the whole list stays.
document.addEventListener('input', function (event) {
  var box = event.target, list = box.matches && box.matches('input[data-filter]') ? document.querySelector(box.getAttribute('data-filter')) : null;
  if (!list) return;
  var q = box.value.trim().toLowerCase(), items = list.querySelectorAll('[data-item]'), hits = 0;
  items.forEach(function (item) { var hit = !q || item.getAttribute('data-item').toLowerCase().indexOf(q) >= 0; item.hidden = !hit; if (hit) hits += 1; });
  list.querySelectorAll('[data-group]').forEach(function (group) { group.hidden = !group.querySelector('[data-item]:not([hidden])'); });
  list.querySelectorAll('details.more').forEach(function (more) { if (q) more.open = true; });
  var none = document.getElementById(box.id + '-none'), count = document.getElementById(box.id + '-count');
  if (none) none.hidden = hits > 0;
  if (count) count.textContent = q ? hits + ' / ' + items.length : '';
});
// 6.0.0.6: a button with data-popup opens its page as a window of its own (the advanced search); without a script, a new tab.
document.addEventListener('click', function (event) {
  var link = event.target.closest && event.target.closest('a[data-popup]');
  if (!link) return;
  var win = window.open(link.href, link.target || '_blank', 'popup,width=1280,height=880');
  if (win) { event.preventDefault(); win.focus(); }
});
// UI 2026: on a phone the menu starts folded, under one button; on a wide screen it stays open.
document.addEventListener('DOMContentLoaded', function () {
  var menu = document.querySelector('details.navmenu');
  if (menu && window.matchMedia('(max-width: 760px)').matches) menu.open = false;
});
// UI 2026: a list table (table.data) becomes cards on a phone; each cell gets the name of its column, from the head row.
document.addEventListener('DOMContentLoaded', function () {
  document.querySelectorAll('table.data').forEach(function (table) {
    var head = table.querySelector('tr'), names = head ? Array.prototype.map.call(head.children, function (cell) { return cell.textContent.trim(); }) : [];
    Array.prototype.forEach.call(table.querySelectorAll('tr'), function (row, index) {
      if (!index || row.parentNode.closest('table') !== table) return;
      Array.prototype.forEach.call(row.children, function (cell, at) {
        if (cell.tagName === 'TD' && !cell.hasAttribute('data-label') && names[at]) cell.setAttribute('data-label', names[at]);
      });
    });
  });
});
// The small confirm dialog of the page (UI 2026), for data-confirm buttons and the scripts of the pages; lines stay lines.
function efaConfirm(question, yes, near) {
  var ask = document.createElement('dialog'), row = document.createElement('div');
  var ok = document.createElement('button'), no = document.createElement('button');
  ask.className = 'confirm';
  ask.setAttribute('role', 'alertdialog');
  String(question).split('\\n').forEach(function (line) { var text = document.createElement('p'); text.textContent = line; ask.appendChild(text); });
  row.className = 'btns';
  ok.type = no.type = 'button';
  ok.className = 'd';
  ok.textContent = document.body.getAttribute('data-yes') || 'OK';
  no.textContent = document.body.getAttribute('data-no') || 'Cancel';
  ok.addEventListener('click', function () { ask.close(); yes(); });
  no.addEventListener('click', function () { ask.close(); });
  ask.addEventListener('close', function () { ask.remove(); });
  row.appendChild(ok); row.appendChild(no); ask.appendChild(row);
  ((near && near.closest && near.closest('dialog[open]')) || document.body).appendChild(ask);
  ask.showModal();
  no.focus();
}
document.addEventListener('DOMContentLoaded', function () {
  var left = document.querySelector('[data-countdown]');
  if (!left) return;
  var end = Date.now() + parseInt(left.getAttribute('data-countdown'), 10) * 1000;
  function tick() {
    var seconds = Math.max(0, Math.round((end - Date.now()) / 1000));
    left.textContent = Math.floor(seconds / 60) + ':' + ('0' + seconds % 60).slice(-2) + ' min';
    if (seconds === 0) { window.location.reload(); return; }
    setTimeout(tick, 1000);
  }
  tick();
});
document.addEventListener('click', function (event) {
  var asking = event.target.closest && event.target.closest('[data-confirm]');
  if (asking && !asking.hasAttribute('data-confirmed')) {
    event.preventDefault();
    efaConfirm(asking.getAttribute('data-confirm'), function () {
      asking.setAttribute('data-confirmed', '');
      asking.click();
      asking.removeAttribute('data-confirmed');
    }, asking);
    return;
  }
  var id = event.target.getAttribute('data-copy');
  if (!id) return;
  var box = document.getElementById(id);
  if (box.select) box.select();
  navigator.clipboard.writeText(box.value !== undefined ? box.value : box.textContent).then(function () { event.target.textContent = 'Copied'; });
});
// 9f: "/" goes to the search field.
document.addEventListener('keydown', function (event) {
  var field = document.getElementById('search-q');
  var typing = /^(INPUT|TEXTAREA|SELECT)$/.test(event.target.tagName) || event.target.isContentEditable;
  if (field && event.key === '/' && !typing) { event.preventDefault(); field.focus(); }
});
// 6.0.0.6: suggestions while typing in the search, from one index per login and language that the browser keeps
// (search/index.json); matched here, so no keystroke goes to the server. Enter without a choice posts the search as before.
// copy.js comes before the menu in the page: the field exists only once the page is read.
document.addEventListener('DOMContentLoaded', function () {
  var field = document.getElementById('search-q'), box = document.getElementById('search-list');
  if (!field || !box) return;
  var t = JSON.parse(field.getAttribute('data-texts')), data = null, loading = null, items = [], at = -1;
  function norm(text) {
    return String(text || '').toLowerCase().replace(/ä/g, 'ae').replace(/ö/g, 'oe').replace(/ü/g, 'ue')
      .replace(/ß/g, 'ss').normalize('NFKD').replace(/[̀-ͯ]/g, '');
  }
  function load() {
    if (data) return Promise.resolve(data);
    if (!loading) {
      loading = fetch(field.getAttribute('data-index'), {credentials: 'same-origin'}).then(function (reply) {
        return reply.ok && !reply.redirected ? reply.json() : {items: [], syn: {}};
      }).then(function (found) {
        found.items.forEach(function (item) { item.n = norm(item.t); item.all = item.k + ' ' + norm(item.e); });
        data = found;
        return found;
      }, function () { loading = null; return {items: [], syn: {}}; });
    }
    return loading;
  }
  // One letter wrong, missing or too many: "quarantne" still finds the quarantine.
  function near(a, b) {
    if (Math.abs(a.length - b.length) > 1) return false;
    var i = 0, j = 0, miss = 0;
    while (i < a.length && j < b.length) {
      if (a[i] === b[j]) { i++; j++; continue; }
      if (++miss > 1) return false;
      if (a.length > b.length) { i++; } else if (b.length > a.length) { j++; } else { i++; j++; }
    }
    return miss + (a.length - i) + (b.length - j) <= 1;
  }
  function options(word) {
    var found = [word];
    Object.keys(data.syn).forEach(function (key) {
      var group = [key].concat(data.syn[key]).map(norm);
      if (group.indexOf(word) >= 0) found = found.concat(group);
    });
    return found;
  }
  function score(item, groups) {
    var total = 0;
    for (var g = 0; g < groups.length; g++) {
      var best = 0;
      groups[g].forEach(function (word) {
        if ((' ' + item.n).indexOf(' ' + word) >= 0) best = Math.max(best, 6);
        else if (item.n.indexOf(word) >= 0) best = Math.max(best, 4);
        else if ((' ' + item.all).indexOf(' ' + word) >= 0) best = Math.max(best, 3);
        else if (item.all.indexOf(word) >= 0) best = Math.max(best, 2);
        else if (word.length >= 5 && (item.n + ' ' + item.all).split(/[^a-z0-9]+/).some(function (part) { return near(part, word); })) best = Math.max(best, 1);
      });
      if (!best) return 0;
      total += best;
    }
    return total + (item.g === 'page' ? 1 : 0);
  }
  // What looks like an address, a domain, an IP or a queue ID: straight into the mail log with that filter.
  function mailItems(text) {
    var value = text.trim(), filter = '', label = '';
    if (!data.mail || !value || /\\s/.test(value)) return [];
    if (/^[^@]+@[^@]+\\.[a-z]{2,}$/i.test(value)) { filter = 'from:' + value; label = t.from; }
    else if (/^(\\d{1,3}\\.){3}\\d{1,3}$/.test(value) || (/^[0-9a-f:]+$/i.test(value) && value.split(':').length > 2)) { filter = 'ip:' + value; label = t.ip; }
    else if (/^([a-z0-9-]+\\.)+[a-z]{2,}$/i.test(value)) { filter = 'domain:' + value; label = t.domain; }
    else if (/^[0-9A-Za-z]{10,20}$/.test(value) && /[0-9]/.test(value) && /[A-Z]/.test(value)) { filter = value; label = t.qid; }
    return filter ? [{g: 'mail', t: label.replace('{x}', value), e: t.mail_hint, u: data.log + '#q=' + encodeURIComponent(filter)}] : [];
  }
  function close() {
    box.hidden = true;
    field.setAttribute('aria-expanded', 'false');
    field.removeAttribute('aria-activedescendant');
    at = -1;
  }
  function draw() {
    var words = norm(field.value).split(/\\s+/).filter(Boolean).slice(0, 6);
    box.textContent = '';
    items = [];
    at = -1;
    if (!words.length || !data) { close(); return; }
    var groups = words.map(options), shown = {mail: mailItems(field.value), page: [], action: [], setting: []};
    data.items.map(function (item) { return [score(item, groups), item]; }).filter(function (pair) { return pair[0]; })
      .sort(function (a, b) { return b[0] - a[0] || a[1].t.localeCompare(b[1].t); })
      .forEach(function (pair) { var list = shown[pair[1].g]; if (list && list.length < (pair[1].g === 'page' ? 4 : 5)) list.push(pair[1]); });
    ['mail', 'page', 'action', 'setting'].forEach(function (group) {
      if (!shown[group].length) return;
      var head = document.createElement('li');
      head.className = 'sg-head';
      head.setAttribute('role', 'presentation');
      head.textContent = t.groups[group];
      box.appendChild(head);
      shown[group].forEach(function (item) {
        var li = document.createElement('li'), title = document.createElement('b');
        li.id = 'sg-' + items.length;
        li.className = 'sg';
        li.setAttribute('role', 'option');
        li.setAttribute('aria-selected', 'false');
        title.textContent = item.t;
        li.appendChild(title);
        if (item.p) { var where = document.createElement('span'); where.className = 'sg-page'; where.textContent = item.p; li.appendChild(where); }
        if (item.e) { var line = document.createElement('small'); line.textContent = item.e; li.appendChild(line); }
        li.addEventListener('mousedown', function (event) { event.preventDefault(); go(item); });
        box.appendChild(li);
        items.push(item);
      });
    });
    if (!items.length) {
      var none = document.createElement('li');
      none.className = 'sg-head';
      none.setAttribute('role', 'presentation');
      none.textContent = t.none;
      box.appendChild(none);
    }
    box.hidden = false;
    field.setAttribute('aria-expanded', 'true');
  }
  function move(step) {
    at = (at + step + items.length) % items.length;
    Array.prototype.forEach.call(box.querySelectorAll('.sg'), function (li, index) { li.setAttribute('aria-selected', index === at ? 'true' : 'false'); });
    var current = document.getElementById('sg-' + at);
    field.setAttribute('aria-activedescendant', current.id);
    current.scrollIntoView({block: 'nearest'});
  }
  function go(item) {
    close();
    location.href = item.u;
  }
  field.addEventListener('focus', load);
  field.addEventListener('input', function () { load().then(draw); });
  field.addEventListener('keydown', function (event) {
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      if (box.hidden) draw();
      if (items.length) { event.preventDefault(); move(event.key === 'ArrowDown' ? 1 : -1); }
    } else if (event.key === 'Enter' && at >= 0) {
      event.preventDefault();
      go(items[at]);
    } else if (event.key === 'Escape') {
      if (!box.hidden) { event.preventDefault(); close(); } else { field.blur(); }
    }
  });
  field.addEventListener('blur', function () { setTimeout(close, 150); });
});
setInterval(function () {
  // The load card, the status board and the attack banner: renewed only while the page is visible.
  ['load-card', 'status-board', 'threat-banner'].forEach(function (id) {
    var card = document.getElementById(id);
    if (!card || document.hidden) return;
    fetch(card.getAttribute('data-url'), {credentials: 'same-origin'}).then(function (reply) {
      if (!reply.ok || reply.redirected) return;
      reply.text().then(function (html) {
        if (id !== 'threat-banner') { card.innerHTML = html; return; }
        var box = document.createElement('div');
        box.innerHTML = html;
        if (box.firstElementChild) card.innerHTML = box.firstElementChild.innerHTML;
      });
    });
  });
}, 30000);
document.addEventListener('DOMContentLoaded', function () {
  // The Update card while an update runs (Hans 2026-11-15): every 3 seconds while the page is seen. The web interface restarts
  // during an update: then a note, and it tries again. When the update has ended, the page loads again with the result.
  var live = document.getElementById('update-live');
  if (!live) return;
  var misses = 0;
  function tick() {
    if (document.hidden) return;
    fetch(live.getAttribute('data-url'), {credentials: 'same-origin'}).then(function (reply) {
      if (reply.redirected || reply.status === 401 || reply.status === 403) { location.reload(); return; }
      if (!reply.ok) throw new Error(reply.status);
      return reply.text().then(function (html) {
        misses = 0;
        var box = document.createElement('div');
        box.innerHTML = html;
        var fresh = box.querySelector('.upd-live');
        if (!fresh) return;
        if (['waiting', 'running', 'rebooting'].indexOf(fresh.getAttribute('data-state')) < 0) { location.hash = 'update-system'; location.reload(); return; }
        live.innerHTML = box.innerHTML;
      });
    }).catch(function () {
      misses += 1;
      var off = live.querySelector('.upd-off');
      if (off) off.hidden = misses < 2;
    });
  }
  setInterval(tick, 3000);
  document.addEventListener('visibilitychange', function () { if (!document.hidden) tick(); });
});
// 6.0.0.6.6: the guided EL10 card while a step runs: every 4 seconds while the page is seen. During the restarts the host does
// not answer: a note, and after 30 minutes without an answer the next steps; never a "failed" only because nothing answered.
document.addEventListener('DOMContentLoaded', function () {
  // 2026-11-18: "Confirm the join" of the cluster wizard while it runs: every 3 seconds while the page is seen; when it ended,
  // the page loads again with the result.
  var live = document.getElementById('cluster-live');
  if (!live) return;
  var misses = 0;
  function tick() {
    if (document.hidden) return;
    fetch(live.getAttribute('data-url'), {credentials: 'same-origin'}).then(function (reply) {
      if (reply.redirected || reply.status === 401 || reply.status === 403) { location.reload(); return; }
      if (!reply.ok) throw new Error(reply.status);
      return reply.text().then(function (html) {
        misses = 0;
        var box = document.createElement('div');
        box.innerHTML = html;
        var fresh = box.querySelector('.cl-live');
        if (!fresh) return;
        if (['queued', 'running'].indexOf(fresh.getAttribute('data-state')) < 0) { location.hash = 'cluster-wizard'; location.reload(); return; }
        live.innerHTML = box.innerHTML;
      });
    }).catch(function () {
      misses += 1;
      var off = live.querySelector('.cl-off');
      if (off) off.hidden = misses < 2;
    });
  }
  setInterval(tick, 3000);
  document.addEventListener('visibilitychange', function () { if (!document.hidden) tick(); });
});
document.addEventListener('DOMContentLoaded', function () {
  var live = document.getElementById('ru-live');
  if (!live) return;
  var misses = 0, since = 0;
  function tick() {
    if (document.hidden) return;
    fetch(live.getAttribute('data-url'), {credentials: 'same-origin'}).then(function (reply) {
      if (reply.redirected || reply.status === 401 || reply.status === 403) { location.reload(); return; }
      if (!reply.ok) throw new Error(reply.status);
      return reply.text().then(function (html) {
        misses = 0; since = 0;
        var box = document.createElement('div');
        box.innerHTML = html;
        var fresh = box.querySelector('.ru-live');
        if (!fresh) return;
        if (['checking', 'running'].indexOf(fresh.getAttribute('data-phase')) < 0) { location.hash = 'release-upgrade-guide'; location.reload(); return; }
        live.innerHTML = box.innerHTML;
      });
    }).catch(function () {
      misses += 1;
      if (!since) since = Date.now();
      var off = live.querySelector('.ru-off'), long = live.querySelector('.ru-long');
      if (off) off.hidden = misses < 2;
      if (long) long.hidden = Date.now() - since < 30 * 60 * 1000;
    });
  }
  setInterval(tick, 4000);
  document.addEventListener('visibilitychange', function () { if (!document.hidden) tick(); });
});
// 6.0.0.6.6 (Hans 2026-11-18: "emails sollen wenn dann als popup geöffnet werden"): a link to one mail of the log opens it in a
// dialog over the page, not as a page of its own. Where a reason is asked for, its form shows in the same dialog and is sent from
// there; the mail then replaces it. The page comes from the same server and is put in as it was rendered (escaped there).
// Without a script, or if loading fails, the link opens the page as before.
(function () {
  // The last reason is offered again for the next mail of this page (it is still sent, checked and audited for each one).
  var pop = null, lastReason = '';
  function mailLink(a) {
    return a && !a.target && !a.hasAttribute('download') && a.origin === location.origin && /\\/mail\\/[0-9]+$/.test(a.pathname)
      && !document.body.classList.contains('mailpage');
  }
  function dialog() {
    if (pop) return pop;
    pop = document.createElement('dialog');
    pop.className = 'popup mailpop';
    var head = document.createElement('div'), shut = document.createElement('button');
    head.className = 'live-head';
    head.appendChild(document.createElement('h2'));
    head.appendChild(document.createElement('span'));
    shut.type = 'button';
    shut.textContent = document.body.getAttribute('data-close') || 'Close';
    shut.addEventListener('click', function () { pop.close(); });
    head.appendChild(shut);
    pop.appendChild(head);
    var body = document.createElement('div');
    body.className = 'mailpop-body';
    pop.appendChild(body);
    pop.addEventListener('click', function (event) { if (event.target === pop) pop.close(); });
    pop.addEventListener('submit', function (event) {
      var form = event.target.closest('form.mail-reason');
      if (!form) return;
      event.preventDefault();
      lastReason = form.querySelector('input[name=reason]').value;
      show(fetch(form.action, {method: 'POST', credentials: 'same-origin', body: new URLSearchParams(new FormData(form))}), form.action);
    });
    document.body.appendChild(pop);
    return pop;
  }
  function show(request, href) {
    var box = dialog(), body = box.querySelector('.mailpop-body');
    box.setAttribute('aria-busy', 'true');
    request.then(function (reply) {
      if (reply.redirected) throw new Error('login');
      return reply.text();
    }).then(function (html) {
      var page = new DOMParser().parseFromString(html, 'text/html'), main = page.querySelector('main');
      if (!main) throw new Error('page');
      main.querySelectorAll('.mback').forEach(function (n) { n.remove(); });
      var title = main.querySelector('h1');
      box.querySelector('.live-head h2').textContent = title ? title.textContent : '';
      box.setAttribute('aria-label', title ? title.textContent : 'Mail');
      if (title) title.remove();
      body.textContent = '';
      Array.prototype.slice.call(main.childNodes).forEach(function (n) { body.appendChild(document.importNode(n, true)); });
      box.removeAttribute('aria-busy');
      if (!box.open) box.showModal();
      var first = body.querySelector('input[name=reason]');
      if (first && !first.value) first.value = lastReason;
      if (first) { first.focus(); first.select(); }
    }).catch(function () { location.href = href; });
  }
  document.addEventListener('click', function (event) {
    var a = event.target.closest && event.target.closest('a[href]');
    if (!mailLink(a) || event.button || event.ctrlKey || event.metaKey || event.shiftKey) return;
    event.preventDefault();
    var drawer = a.closest('dialog.drawer');
    if (drawer && drawer.open) drawer.close();
    show(fetch(a.href, {credentials: 'same-origin'}), a.href);
  });
})();
// 2026-12-01: the wizard of a finding of the security self check opens in a dialog over the page; its steps post through the
// dialog and the answer replaces it. Closed after a change, the page loads again (the list of findings is new). Without a
// script, or if loading fails, the link opens the wizard as a page of its own.
(function () {
  var pop = null, changed = false;
  function dialog() {
    if (pop) return pop;
    pop = document.createElement('dialog');
    pop.className = 'popup secfixpop';
    var head = document.createElement('div'), shut = document.createElement('button'), body = document.createElement('div');
    head.className = 'live-head';
    head.appendChild(document.createElement('h2'));
    shut.type = 'button';
    shut.textContent = document.body.getAttribute('data-close') || 'Close';
    shut.addEventListener('click', function () { pop.close(); });
    head.appendChild(shut);
    body.className = 'secfix-body';
    pop.appendChild(head);
    pop.appendChild(body);
    pop.addEventListener('close', function () { if (changed) location.reload(); });
    pop.addEventListener('submit', function (event) {
      var form = event.target.closest('form.secfix-form');
      if (!form) return;
      event.preventDefault();
      var data = new FormData(form);
      if (event.submitter && event.submitter.name) data.append(event.submitter.name, event.submitter.value);
      // getAttribute: a field named action (the choice of the wizard) hides the property form.action.
      var url = form.getAttribute('action');
      show(fetch(url, {method: 'POST', credentials: 'same-origin', body: new URLSearchParams(data)}), url);
    });
    document.body.appendChild(pop);
    return pop;
  }
  function show(request, href) {
    var box = dialog(), body = box.querySelector('.secfix-body');
    box.setAttribute('aria-busy', 'true');
    request.then(function (reply) {
      if (reply.redirected) throw new Error('login');
      return reply.text();
    }).then(function (html) {
      var page = new DOMParser().parseFromString(html, 'text/html'), main = page.querySelector('main');
      if (!main) throw new Error('page');
      main.querySelectorAll('.mback').forEach(function (n) { n.remove(); });
      var title = main.querySelector('h1');
      box.querySelector('.live-head h2').textContent = title ? title.textContent : '';
      box.setAttribute('aria-label', title ? title.textContent : '');
      if (title) title.remove();
      if (main.querySelector('[data-secfix-done]')) changed = true;
      body.textContent = '';
      Array.prototype.slice.call(main.childNodes).forEach(function (n) { body.appendChild(document.importNode(n, true)); });
      box.removeAttribute('aria-busy');
      if (!box.open) box.showModal();
      var first = body.querySelector('input:not([type=hidden]), button.p');
      if (first) first.focus();
    }).catch(function () { location.href = href; });
  }
  document.addEventListener('click', function (event) {
    var a = event.target.closest && event.target.closest('a[data-secfix]');
    if (!a || event.button || event.ctrlKey || event.metaKey || event.shiftKey) return;
    event.preventDefault();
    show(fetch(a.href, {credentials: 'same-origin'}), a.href);
  });
  // The findings of every node (master): loaded once after the page, again every 5 seconds while a job of the cluster runs
  // and the page is seen.
  document.addEventListener('DOMContentLoaded', function () {
    var box = document.querySelector('[data-secfix-cluster]');
    if (!box) return;
    function load() {
      if (document.hidden) { setTimeout(load, 5000); return; }
      fetch(box.getAttribute('data-secfix-cluster'), {credentials: 'same-origin'}).then(function (reply) {
        if (!reply.ok || reply.redirected) return;
        return reply.text().then(function (html) {
          box.innerHTML = html;
          if (box.querySelector('[data-running]')) setTimeout(load, 5000);
        });
      });
    }
    load();
  });
})();"""
RUF_WARNING = ('Privacy: failure reports (ruf) can contain personal data such as message headers, addresses and parts '
               'of message content. Under the GDPR a legal basis and a processing agreement with the report receiver '
               'may be needed. Many receivers do not send them at all.')
SOLO = '<main class="solo">' + BRAND
FAILED = PAGE.replace(BLOCK, SOLO + """<div class="card"><p class="err" role="alert">{{ error }}</p></div></main>""")
LOGIN = PAGE.replace(BLOCK, SOLO + """<div class="card">{{ lang_pill(ui_lang(), _('Language'))|safe }}<h1>{{ _('Log in') }}</h1>
{% if portal %}<p class="err" role="alert">{{ _('This account logs in at the user portal.') }} <a class="btn s" href="/portal/login">{{ _('To the user portal') }}</a></p>{% endif %}
{% if login_banner and not portal_mode %}<div class="note login-banner" role="note">{% for line in login_banner.splitlines() %}{{ line }}<br>{% endfor %}</div>{% endif %}
{% if error %}<p class="err" role="alert">{{ error }}</p>{% endif %}{% if note %}<p class="pending" role="status">{{ note }}</p>{% endif %}<form method="post">
<input type="hidden" name="csrf" value="{{ csrf }}"><div class="row"><label for="username">{{ _('Mail address') if portal_mode else _('User name, empty for the main admin') }}</label>
<input type="text" id="username" name="username" autocomplete="username" value="{{ username or '' }}"></div><div class="row"><label for="password">{{ _('Password') }}</label>
<input type="password" id="password" name="password" autofocus></div>
<div class="row"><label for="code">{{ _('2FA code, if you set one up') }}</label><input type="text" id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" class="otp"></div>
<input type="hidden" name="assertion" value="">
<div class="btns"><button class="p">{{ _('Log in') }}</button><button type="button" id="passkey-login" hidden>{{ _('Use a passkey') }}</button></div>
<details class="h"><summary>{{ _('App lost?') }}</summary><p class="h">{{ _('Type user name and password, then get a code by mail to your confirmed address. It is valid for 10 minutes and only lets you set up a new app; the old app and its recovery codes stop. Or use a recovery code.') }}</p>
<div class="btns"><button name="email_code" value="1">{{ _('Send me a code by mail') }}</button></div></details>
<p class="err" id="passkey-error" hidden>{{ _('The passkey did not work. Log in with password and code.') }}</p></form><script src="/passkey.js"></script>
{% if portal_mode %}<details class="h" id="emergency-login"><summary>{{ _('Emergency login') }}</summary><p class="h">{{ _('Only while your mail server is down and the outage mode is on: your mail address, the emergency password you set up beforehand and the code of your 2FA app. It opens only the emergency access to your mail.') }}</p>
<form method="post"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="emergency" value="1"><div class="row"><label for="em-username">{{ _('Mail address') }}</label>
<input type="text" id="em-username" name="username" autocomplete="username"></div><div class="row"><label for="em-password">{{ _('Emergency password') }}</label><input type="password" id="em-password" name="password" autocomplete="off"></div>
<div class="row"><label for="em-code">{{ _('Code of your 2FA app') }}</label><input type="text" id="em-code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" class="otp"></div>
<div class="btns"><button class="p">{{ _('Emergency login') }}</button></div></form></details>{% endif %}{% if sso or tenant_sso %}<form method="get" action="{{ url_for('oidc_login') }}">
{% if tenant_sso %}<div class="row"><label for="sso-domain">Single sign-on: your mail domain</label><input type="text" id="sso-domain" name="domain" autocomplete="off"></div>{% endif %}
<div class="btns"><button>Log in with single sign-on</button></div></form>{% endif %}
{% if not portal_mode %}<p class="sub">{{ _('Quarantine of your own mailbox:') }} <a class="btn s" href="/portal/login">{{ _('user portal') }}</a></p>{% endif %}</div></main>""")
# 5y: the legal texts, open without a login; with accept, the page every admin page waits for after a new version of them.
LEGAL_PAGE = PAGE.replace(BLOCK, SOLO + """<div class="card"><h2>{{ _('Legal texts') }} / Legal</h2>
<p>{{ legal.summary.de if lang == 'de' else legal.summary.en }}</p>
<p class="h">eFa-next {{ legal.version }} · SHA-256 (16): <code>{{ legal.digest }}</code></p>
<ul class="linkrow">{% for name, pdf in files %}<li><a class="chip" href="{{ url_for('legal_file', name=pdf) }}">{{ name }} (PDF)</a> <a class="chip" href="{{ url_for('legal_file', name=name) }}">{{ _('text') }}</a></li>{% endfor %}
<li><a class="chip" href="{{ url_for('legal_file', name=all_pdf) }}">{{ _('All legal texts') }} (PDF)</a></li></ul>
{% if accept %}{% if error %}<p class="err" role="alert">{{ error }}</p>{% endif %}<form method="post" action="{{ url_for('legal_accept') }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<p class="h">{{ _('The legal texts of this version are not confirmed yet. Admin pages open after the confirmation; the user portal and the mail flow are not affected.') }}</p>
<div class="row"><label><input type="checkbox" name="confirm" value="yes" required> {{ legal.confirm.de if lang == 'de' else legal.confirm.en }}</label></div>
<div class="btns"><button class="p">{{ _('Confirm') }}</button></div></form>{% endif %}</div></main>""")
# MT-1 (Hans 2026-12-31): the way of a mail step by step, in the mail page and in the result of the card on the Mail log page.
TRACE_VIEW = """{%- macro trace_view(t, link=true) -%}{% set de = ui_lang() == 'de' %}
{%- set colour = {'pass': 'g', 'reject': 'b', 'hold': 'w', 'defer': 'w', 'warn': 'w'} %}
{%- set word = {'pass': _('passed'), 'reject': _('rejected'), 'hold': _('held'), 'defer': _('deferred'), 'warn': _('notice'), 'info': _('info')} %}
{%- set stage = {'connection': _('Connection'), 'smtp': _('SMTP dialog'), 'accepted': _('Accepted'), 'content': _('Content check'), 'cdr': _('Disarming (CDR)'),
                 'result': _('eFa-next result'), 'delivery': _('Delivery')} %}
<div class="trace"><p class="trace-sum"><span class="st {{ colour.get(t.result, '') }}">{{ word.get(t.result, t.result) }}</span> <b>{{ t.summary_de if de else t.summary }}</b></p>
<p class="h">{{ t.ts }}{% if t.sender %} &middot; {{ t.sender }}{% endif %}{% if t.rcpt %} &rarr; {{ t.rcpt }}{% endif %}{% if t.ip %} &middot; {{ t.ip }}{% endif %}{% if t.qid %} &middot; {{ _('Queue ID') }} <span class="mono">{{ t.qid }}</span>{% endif %}</p>
<ol class="trace-steps">{% for s in t.steps %}<li><span class="st {{ colour.get(s.result, '') }}">{{ word.get(s.result, s.result) }}</span> <span class="trace-stage">{{ stage.get(s.stage, s.stage) }}</span> {{ s.text_de if de else s.text }}
{%- if s.symbols %}<ul>{% for item in s.symbols %}<li><span class="mono">{{ item.symbol }}</span> {{ item.score }}{% set meaning = (item.text_de if de and item.text_de else item.text) %}{% if meaning %} &middot; {{ meaning }}{% endif %}</li>{% endfor %}</ul>{% endif %}
{%- if s.sent %}<br><small>{{ _('The sender got:') }} <span class="mono">{{ s.sent }}</span></small>{% endif %}
{%- if s.line %}<details><summary>{{ _('Log line') }}</summary><pre>{{ s.line }}</pre></details>{% endif %}</li>{% endfor %}</ol>
{%- if link and t.maillog_id %}<p><a class="btn s" href="{{ url_for('mail_page', mail_id=t.maillog_id) }}">{{ _('Open the mail') }}</a></p>{% endif %}</div>
{%- endmacro -%}"""
MAIL_PAGE = PAGE.replace(BLOCK, TRACE_VIEW + """{%- macro mail_download(href, label) -%}{% if reason %}<form method="post" action="{{ href }}" class="inline"><input type="hidden" name="csrf" value="{{ csrf }}">
<input type="hidden" name="reason" value="{{ reason }}"><button>{{ label }}</button></form>{% else %}<a class="btn" href="{{ href }}">{{ label }}</a>{% endif %}{%- endmacro -%}
<script src="{{ url_for('copy_js') }}"></script><main><p class="mback"><a class="btn s" href="{{ back }}">{{ _('Back') }}</a></p>
<h1>Mail {{ view.mail.id }}</h1><p class="sub">{{ view.mail.ts }} · {{ view.mail.sender }} → {{ view.mail.rcpt }}</p>
{% if trace %}<details class="section" open><summary>{{ _('Why? Step by step') }}</summary><div class="card" id="mail-trace">{% for t in trace.traces %}{{ trace_view(t, false) }}{% endfor %}
{% for note in trace.notes %}<p class="h">{{ note.text_de if ui_lang() == 'de' else note.text }}</p>{% endfor %}</div></details>{% endif %}
<div class="card"><h2>{{ _('Overview') }}</h2><table>{% for key, label in (('subject', _('Subject')), ('action', _('Result')), ('score', _('Score')), ('spf', _('SPF')), ('dkim', _('DKIM')), ('dmarc', _('DMARC')), ('ip', _('Client IP')),
                      ('qid', _('Queue ID')), ('message_id', _('Message-ID')), ('header_from', _('From header')), ('reply_to', _('Reply-To')), ('return_path', _('Return-Path')), ('x_mailer', _('X-Mailer'))) %}
<tr><td>{{ label }}</td><td>{% if key == 'action' and view.mail.action %}{{ {'no action': _('no action'), 'add header': _('header added'), 'rewrite subject': _('subject rewritten'), 'greylist': _('greylisted'), 'soft reject': _('deferred'), 'reject': _('rejected'), 'virus': _('virus')}.get(view.mail.action, view.mail.action) }}{% else %}{{ view.mail[key] if view.mail[key] is not none else '' }}{% endif %}</td></tr>{% endfor %}
{% if view.client %}<tr><td>{{ _('Mail program') }}</td><td>{% if view.client.name %}<b>{{ view.client.name }}</b>{% if view.client.version %} {{ view.client.version }}{% endif %}{% else %}{{ view.client.value }}{% endif %}
{%- if view.client.kind == 'script' %} <span class="pill w">{{ _('script') }}</span>{% elif view.client.kind == 'bulk' %} <span class="pill">{{ _('mass mailer') }}</span>{% elif view.client.kind in ('mobile', 'webmail') %} <span class="pill">{{ {'mobile': _('mobile'), 'webmail': _('webmail')}[view.client.kind] }}</span>{% endif %}
<br><small class="h">{{ _('As the sender names it in {}; the sender can write anything there.').format(view.client.source) }}</small></td></tr>{% endif %}
{% if view.mail.origin %}<tr><td>{{ _('Origin') }}</td><td>{{ view.mail.origin }}{% if can_search and view.mail.ip %}
<form method="post" action="{{ url_for('advanced_search') }}" class="inline" target="efa-advanced-search"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="ip" value="{{ view.mail.ip }}">
<button class="s">{{ _('Mails from this server') }}</button></form>{% endif %}</td></tr>{% endif %}</table></div>
<details class="section" open><summary>{{ _('Why this result') }}</summary><div class="card">{% if view.verdict %}<table class="data"><tr><th>Check</th><th>Score</th><th>Meaning</th></tr>
{% for item in view.verdict %}<tr><td>{{ item.symbol }}</td><td>{{ item.score }}</td><td>{{ (item.text_de if lang == 'de' and item.text_de else item.text) or '' }}</td></tr>{% endfor %}</table>
{% else %}<p class="h">No checks stored for this mail: mail before this version has none.</p>{% endif %}</div></details>
<details class="section" open><summary>{{ _('Path over the servers') }}</summary><div class="card">{% if view.received %}{% set geo = view.received|selectattr('origin')|list %}
{#- HA-1/HA-2 (6.0.0.8): from the oldest line to the newest; this server's lines marked, the encryption each server wrote. -#}
<div class="tablewrap"><table class="data hops"><tr><th>#</th><th>{{ _('From') }} &rarr; {{ _('By') }}</th><th>{{ _('Protocol') }}</th><th>{{ _('Encryption') }}</th><th>{{ _('Time') }}</th><th>{{ _('Seconds') }}</th>{% if geo %}<th>{{ _('Origin') }}</th>{% endif %}</tr>
{% for hop in view.received %}<tr title="{{ hop.hop }}"><td>{{ loop.index }}</td>
<td>{% if hop.from is defined %}<span class="mono">{{ hop.from or '?' }}</span>{% if hop.ip %} <span class="mono h">[{{ hop.ip }}]</span>{% endif %} &rarr; <span class="mono">{{ hop.by or '?' }}</span>{% if hop.own %} <span class="pill g">{{ _('this server') }}</span>{% endif %}{% else %}{{ hop.hop }}{% endif %}</td>
<td class="mono">{{ hop.protocol or '' }}</td>
<td>{% if hop.security == 'tls' %}<span class="pill g">{{ hop.tls.version or 'TLS' }}</span>{% if hop.tls.cipher %} <small class="mono">{{ hop.tls.cipher }}</small>{% endif %}
{%- elif hop.security == 'weak' %}<span class="pill w">{{ hop.tls.version }} &middot; {{ _('outdated') }}</span>{% if hop.tls.cipher %} <small class="mono">{{ hop.tls.cipher }}</small>{% endif %}
{%- elif hop.security == 'plain' %}<span class="pill w">{{ _('unencrypted') }}</span>{% elif hop.security == 'internal' %}<span class="h">{{ _('internal') }}</span>{% endif %}</td>
<td class="nw">{{ hop.time }}</td><td class="nw">{{ ('+' ~ hop.seconds ~ ' s') if hop.seconds is not none and hop.seconds >= 0 else (hop.seconds ~ ' s' if hop.seconds is not none else '') }}
{%- set flags = hop.flags or [] %}{% if 'slow' in flags %} <span class="pill w">{{ _('slow') }}</span>{% endif %}{% if 'clock' in flags %} <span class="pill w">{{ _('clock wrong') }}</span>{% endif %}</td>
{% if geo %}<td>{{ hop.origin or '' }}</td>{% endif %}</tr>{% endfor %}</table></div>
{% if view.transit is defined and view.transit is not none %}<p>{{ _('Time on the way, first to last server:') }} <b>{% if view.transit >= 120 %}{{ view.transit // 60 }} min {{ view.transit % 60 }} s{% else %}{{ view.transit }} s{% endif %}</b></p>{% endif %}
<p class="h">{{ _('The lines marked "this server" were written here. The lines before them come from the earlier servers or from the sender, and can be forged.') }}</p>
{% if view.geo_credit %}<p class="h">{{ view.geo_credit }}</p>{% endif %}
{% else %}<p class="h">{{ view.headers_note or 'No Received lines.' }}</p>{% endif %}</div></details>
<details class="section" open><summary>{{ _('Checks: authentication, ARC, DKIM') }}</summary><div class="card">{% for item in view.checks %}<p><b>{{ item.name }}</b>: {{ item.value }}</p>
{% else %}<p class="h">None in the stored headers.</p>{% endfor %}{% for item in view.spam %}<p class="h">{{ item.name }}: {{ item.value }}</p>{% endfor %}</div></details>
<details class="section"><summary>{{ _('DNS evidence') }}</summary><div class="card">{% if view.evidence %}
<p class="h">{{ view.evidence.note }} Asked {{ view.evidence.asked }} at {{ view.evidence.resolver }}.{% if view.evidence.fcrdns is not none %} Forward-confirmed reverse DNS: {{ 'yes' if view.evidence.fcrdns else 'no' }}.{% endif %}</p>
<table class="data"><tr><th>Check</th><th>Query</th><th>Answer</th><th>TTL</th><th>DNSSEC</th><th>ms</th></tr>{% for item in view.evidence.checks %}<tr><td>{{ item.check }}</td><td>{{ item.query }} {{ item.type }}</td>
<td>{% for answer in item.answers %}{{ answer[2] }}<br>{% else %}{{ item.error or ('no record' if item.rcode == 3 else 'empty') }}{% endfor %}{% if item.key %}<span class="pill">{{ item.key.type }} {{ item.key.bits or '' }}</span>{% endif %}</td>
<td>{{ item.ttl if item.ttl is not none else '' }}</td><td>{{ 'validated' if item.ad else '' }}</td><td>{{ item.ms }}</td></tr>{% endfor %}</table>
{% for check, verdicts in view.evidence.results.items() %}{% if verdicts %}<p class="h">{{ check|upper }}: {{ verdicts|join(', ') }}</p>{% endif %}{% endfor %}
{% for item in view.evidence.blocklists %}<p class="h">Blocklist {{ item.symbol }}: {{ item.matched|join(', ') }}</p>{% endfor %}
{% if can_download %}<div class="btns">{{ mail_download(url_for('mail_evidence', mail_id=view.mail.id), 'Download as JSON') }}</div>{% endif %}
{% else %}<p class="h">No DNS evidence stored for this mail.</p>{% endif %}</div></details>
<details class="section"><summary>{{ _('Headers') }}</summary><div class="card">{% if view.headers %}{% if view.headers_note %}<p class="warnbox">{{ view.headers_note }}</p>{% endif %}
<pre id="raw-headers">{{ view.headers }}</pre><div class="btns"><button type="button" data-copy="raw-headers">Copy</button>
{% if can_download %}{{ mail_download(url_for('mail_headers', mail_id=view.mail.id), 'Download') }}{% endif %}</div>
{% else %}<p class="h">{{ view.headers_note }}</p>{% endif %}</div></details>
<details class="section"><summary>{{ _('Content') }}</summary><div class="card"><p class="h">{{ view.content }}</p></div></details></main>""")
# 6.0.0.6.6: where a reason is needed to look at a mail (efactl asks for it, and keeps it in the audit log), the mail page asks for it
# first; in the mail log the same form shows in the dialog of the mail.
MAIL_REASON_ERROR = 'Give a reason (at least 5 characters) to see the content of a mail.'
MAIL_REASON = PAGE.replace(BLOCK, """<main><p class="mback"><a class="btn s" href="{{ back }}">{{ _('Back') }}</a></p>
<h1>Mail {{ mail_id }}</h1><div class="card"><p>{{ _('Every look at a mail is kept in the audit log. Give a short reason, such as the ticket number or the question of the user.') }}</p>
{% if error %}<p class="err" role="alert">{{ _('The reason needs at least 5 characters.') }}</p>{% endif %}
<form method="post" class="mail-reason" action="{{ url_for('mail_page', mail_id=mail_id) }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<div class="row"><label for="mail-reason">{{ _('Reason (at least 5 characters)') }}</label><input type="text" id="mail-reason" name="reason" minlength="5" maxlength="500" required autocomplete="off" value="{{ reason }}"></div>
<div class="btns"><button class="p">{{ _('Show the mail') }}</button></div></form></div></main>""")
THREAT_BANNER = """{% set threat = threat_view(commands, session.get('role', 'super')) %}<div id="threat-banner" data-url="{{ url_for('threat_banner') }}">
{%- if threat %}<div class="threat {{ threat.level }}" role="alert"><span class="beacon" aria-hidden="true"></span><div class="tb-text"><b>{{ threat.head }}</b>
<ul>{% for item in threat.entries %}<li class="{{ item.level }}">{% if item.href %}<a class="chip" href="{{ item.href }}">{{ item.name }}</a>{% else %}{{ item.name }}{% endif %}: {{ item.line }}
{%- if item.since %} <span class="tb-since">{{ _('since') }} {{ item.since }}</span>{% endif %}{% if item.easing %} <span class="pill">{{ _('easing') }}</span>{% endif %}
{%- if item.top %}<br><small>{{ _('Most from') }}: {% for address, count in item.top %}{{ address }} ({{ count }}){{ ', ' if not loop.last }}{% endfor %}</small>{% endif %}</li>{% endfor %}</ul></div>
{% if page is not defined or page.slug != 'dash' %}<a class="btn s" href="{{ url_for('show_page', slug='dash') }}">{{ _('Dashboard') }}</a>{% endif %}</div>{% endif %}</div>"""
STATUS_BOARD = """<h2>{{ _('Status at a glance') }}</h2><ul class="lamps">{% for lamp in board.lamps %}<li class="lamp {{ lamp.state }}"{% if lamp.title %} title="{{ lamp.title }}"{% endif %}>
<span class="led" aria-hidden="true"></span>{{ lamp.label }}<span class="sr"> {{ {'g': _('ok'), 'w': _('warning'), 'b': _('fault'), 'u': _('unknown')}[lamp.state] }}</span></li>{% endfor %}</ul>
<div class="gauges">{% for gauge in board.gauges %}{{ gauge|safe }}{% endfor %}</div>
<p class="h">{% if board.checked %}{{ _('Attack check at') }} {{ board.checked }}. {% else %}{{ _('The attack check has no current result yet.') }} {% endif %}{{ _('Green: normal. Amber: unusual. Red: attack or fault.') }}</p>"""
LOAD_CARD = """<h2>{{ _('Load') }}</h2>{% if not rows %}<p class="h">{{ _('Collecting: the first value comes after a minute.') }}</p>{% else %}
<table><tr><th></th><th>{{ _('Now') }}</th><th>15 min</th><th>{{ _('24 h max') }}</th><th>{{ _('Last hour') }}</th></tr>{% for row in rows %}<tr><td>{{ row.label }}</td><td>{{ row.now }}%</td><td>{{ row.avg }}%</td><td>{{ row.top }}%</td>
<td><svg viewBox="0 0 100 20" width="100" height="20" role="img" aria-label="{{ row.label }}, last hour"><polyline points="{{ row.points }}" fill="none" stroke="#646563" stroke-width="1"/></svg></td></tr>{% endfor %}</table>
<p class="h">{{ _('Load average') }} {{ extra.load|join(' / ') }} (1, 5, 15 min, {{ extra.cpus }} CPUs). {{ _('Network: in {} Mbit/s, out {} Mbit/s.').format(last.rx, last.tx) }}</p>
<p class="h">{% for disk in extra.disks %}{{ _('{}: {} GB free of {} GB ({}% used).').format(disk.mount, disk.free, disk.size, disk.used) }} {% endfor %}</p>
{% for text in advice %}<p class="warnbox">{{ text }}</p>{% endfor %}{% endif %}"""
# The moving part of the Update card (Hans 2026-11-15): renewed every few seconds while an update runs and the page is seen.
UPDATE_LIVE = """{% set p = u.progress %}{% set ro = u.rollout if u.rollout and u.rollout.state == 'running' else none %}
{%- if ro %}{#- Hans 2026-12-08: the staged rollout of a cluster on its master: one bar over all members, the member of now with its
    own step (its install, its restart, its health window), the master last. Renewed like the bar of one host. -#}
<div class="upd-live upd-ro" data-state="running">
<p class="upd-ro-what"><b>{{ _('Urgent update of the cluster') if ro.urgent else _('Staged update of the cluster') }}</b>{% if ro.version %} &middot; eFa-next {{ ro.version }}{% endif %}{% if ro.os and ro.os != 'off' %} &middot; {{ _('Operating system') }}: {{ {'security': _('security updates'), 'all': _('all updates')}.get(ro.os, ro.os) }}{% endif %}{% if ro.since_text %} &middot; {{ _('started {}').format(ro.since_text) }}{% endif %}</p>
<div class="bar" role="progressbar" aria-label="{{ _('Progress of the staged update') }}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="{{ ro.percent }}"><i style="width:{{ ro.percent }}%"></i></div>
{%- set who = _('this master') if ro.current == 'master' else ro.current %}
{%- set doing = {'queued': _('waits for its turn (starts within 2 minutes)'), 'rebooting': _('restarts'),
                 'no_answer': _('does not answer at the moment, most likely its restart'),
                 'installing': (_('installs: {}').format(ro.node_label|t) if ro.node_label else _('installs')) ~ (' (' ~ ro.node_percent ~ ' %)' if ro.node_percent is not none else ''),
                 'health': _('checks: healthy twice in a row') if ro.urgent else _('health window')}.get(ro.step, '') %}
<p class="upd-now" aria-live="polite"><b>{{ ro.percent }} % &middot; {{ _('Step {} of {}: {}').format(ro.number, ro.count, who) }}</b><span>{{ doing }}{% if ro.step == 'health' and ro_left %}, {{ ro_left }}{% endif %}</span></p>
{% if ro.waiting %}<p class="h upd-wait">{{ _('The master waits: {}').format(ro.waiting) }}</p>{% endif %}
<ol class="steps">{% for m in ro.members %}<li class="{{ m.state }}">{{ _('this master') if m.master else m.node }}<span class="sr"> ({{ {'done': _('done'), 'now': _('running'), 'failed': _('failed'), 'todo': _('to come')}[m.state] }})</span></li>{% endfor %}</ol>
{%- set wm = ((ro.window_hours or 1) * 60)|round|int %}
{% if ro.urgent %}<p class="h">{{ _('Urgent update (security): one member after the other at once, without health window; this master goes last. A member that is not healthy at two checks 2 minutes apart gets its eFa-next version back and stops the rollout.') }}</p>
{%- else %}<p class="h">{{ _('One node after the other, each followed by its health window ({}); this master goes last. A node that is not healthy stops the rollout, the others keep their version.').format(_('{} min').format(wm) if wm < 60 else (wm // 60) ~ ' h') }}</p>{% endif %}
<p class="h upd-off" hidden>{{ _('The web interface does not answer: it restarts during the update. Trying again ...') }}</p>
<noscript><meta http-equiv="refresh" content="30"></noscript></div>
{%- else %}<div class="upd-live" data-state="{{ p.state }}">
{% if p.state == 'waiting' %}<p><b>{{ _('Starts at {}').format(p.at[11:16] if p.at else '?') }}</b>{% if left %} ({{ left }}){% endif %}. {{ _('System updates start only between minute {} and {} of the hour.').format(u.window[0], u.window[1]) }}</p>
{% else %}<div class="bar" role="progressbar" aria-label="{{ _('Update progress') }}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="{{ p.percent }}"><i style="width:{{ p.percent }}%"></i></div>
<p class="upd-now" aria-live="polite"><b>{{ p.percent }} %{% if p.number %} · {{ _('Step {} of {}: {}').format(p.number, p.count, p.label|t) }}{% if p.step == 'os' and p.packages %} ({{ _('{} of {} packages').format(p.packages[0], p.packages[1]) }}){% endif %}{% endif %}</b><span>{{ left }}</span></p>{% endif %}
<ol class="steps">{% for s in p.steps %}<li class="{{ s.state }}">{{ s.label|t }}<span class="sr"> ({{ {'done': _('done'), 'now': _('running'), 'failed': _('failed'), 'todo': _('to come')}[s.state] }})</span></li>{% endfor %}</ol>
{% if p.line %}<p class="upd-line">{{ p.line }}</p>{% endif %}
{% set held = p.held %}{% if held %}<p class="warnbox upd-held" role="status"><b>{{ _('Held back') }}</b>: {{ _('dnf cannot resolve their dependencies now; the next update tries again.') }}
{% for h in held %}{{ ', ' if not loop.first }}{{ h.package }}{% if h.security %} <span class="badge bad">{{ _('security update') }}</span>{% endif %}{% if h.efa %} <span class="badge">{{ _('needed by eFa-next') }}</span>{% endif %}{% endfor %}</p>{% endif %}
{% if p.state == 'rebooting' %}<p class="warnbox">{{ _('The host restarts now. This page tries again by itself; mail is accepted again after the restart.') }}</p>{% endif %}
<p class="h upd-off" hidden>{{ _('The web interface does not answer: it restarts during the update. Trying again ...') }}</p>
<noscript><meta http-equiv="refresh" content="10"></noscript></div>{% endif %}"""
# 6.0.0.6.6 (Hans 2026-11-18: "klicken auf upgraden -> dann läuft der preupgrade check+vorbereitungen -> dann wird angezeigt ob
# das upgrade geht oder warum nicht -> dann bestätigen und es läuft ein progressbar"): the moving part of the guided EL10 card.
RU_LIVE = """<div class="ru-live" data-phase="{{ v.phase }}">
<div class="bar" role="progressbar" aria-label="{{ _('Progress of the upgrade') }}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="{{ v.percent }}"><i style="width:{{ v.percent }}%"></i></div>
{%- set labels = {'preflight': _('Preflight'), 'prepare': _('Install the upgrade tool and run the leapp check'), 'backup': _('Backup and maintenance mode'),
                  'upgrade': _('Upgrade to EL10'), 'reboot': _('Restarts'), 'checks': _('Checks after the upgrade'), 'done': _('Done')} %}
<ol class="steps">{% for key, st in v.steps %}<li class="{{ st }}">{{ labels[key] }}<span class="sr"> ({{ {'done': _('done'), 'now': _('running'), 'todo': _('to come')}[st] }})</span></li>{% endfor %}</ol>
{% if v.line %}<p class="upd-line">{{ v.line }}</p>{% endif %}
{% if v.phase == 'checking' %}<p class="h">{{ _('Usually 5 to 15 minutes. Mail runs as usual. You can close this page.') }}</p>
{% elif v.state == 'rebooting' %}<p class="warnbox">{{ _('The host restarts, several times. This page waits for it and goes on by itself.') }}</p>
{% else %}<p class="h">{{ _('About 30 to 60 minutes. New mail gets 421 and is sent again later. You can close this page.') }}</p>{% endif %}
<p class="h ru-off" hidden>{{ _('The host does not answer: it restarts. Waiting for it ...') }}</p>
<p class="warnbox ru-long" hidden>{{ _('No answer for more than 30 minutes. Look at the console of the host. If it does not come back, the VM snapshot is the way back.') }}</p>
<noscript><meta http-equiv="refresh" content="15"></noscript></div>"""
# Hans 2026-11-15: the page Mail routing by importance. The domains first and in both views (the wizard only adds), what needs a hand
# (held accounts), then who may send through this server, then the limits; header privacy and TLS with partners folded. Lists are
# shown, forms open on a click. Same commands and fields as the generic cards; a field keeps its current value (field()).
FLOW_VIEW = """{%- macro flow_text(cname, argname, value) -%}{% set found = [] %}{% for arg in commands[cname].args if arg.name == argname %}{% for item in arg.choices or [] if item.value == value %}{% set ignored = found.append(item.text|t) %}{% endfor %}{% endfor %}{{ found[0] if found else value }}{%- endmacro -%}
{%- macro flow_form(cname, label, open=false, fixed={}, skip=(), fid='') -%}{% if cname in commands %}<details class="ffold" id="{{ fid or cname }}"{% if open %} open{% endif %}><summary>{{ label }}</summary>
<form method="post" action="{{ url_for('run', name=cname) }}"><input type="hidden" name="csrf" value="{{ csrf }}">{% for k, v in fixed.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
{% if page.notes and cname in page.notes %}<p class="h">{{ page.notes[cname]|t }}</p>{% endif %}
{% for arg in commands[cname].args if arg.web is not sameas false and arg.name not in fixed and arg.name not in skip %}{{ field(cname, arg) }}{% endfor %}
{% if cname in reauth_commands and reauth_left() < 60 and session.get('sso') %}{{ sso_stepup() }}{% elif cname in reauth_commands and reauth_left() < 60 %}<div class="row"><label for="{{ cname }}-reauth">{{ _('Your password, to confirm') }}</label><input type="password" id="{{ cname }}-reauth" name="reauth" autocomplete="current-password"></div>
<div class="row"><label for="{{ cname }}-reauth-code">{{ _('2FA code') }}</label><input type="text" id="{{ cname }}-reauth-code" name="reauth_code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" class="otp"></div>{% endif %}
<div class="btns"><button class="p">{{ _('Apply') }}</button></div></form></details>{% endif %}{%- endmacro -%}
{%- macro flow_x(cname, label, fields) -%}<form method="post" action="{{ url_for('run', name=cname) }}" class="fx"><input type="hidden" name="csrf" value="{{ csrf }}">{% for k, v in fields.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor %}
<button class="x" data-confirm="{{ label }}?" aria-label="{{ label }}" title="{{ label }}">&times;</button></form>{%- endmacro -%}
{%- macro flow_top() -%}{% set tr = values.get('transports') or {} %}{% set groups = {} %}
{%- for domain, dest in tr|dictsort %}{% set ignored = groups.setdefault(dest, []).append(domain) %}{% endfor %}
{%- set hok, hout = loaded.get('hijack-list', (false, {})) %}{% set held = (hout.get('held') or []) if hok else [] %}
{%- set rok, rout = loaded.get('relay-networks-list', (false, {})) %}{% set sok, sout = loaded.get('submitter-list', (false, {})) %}
<style>.flow-facts{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:8px;margin:0 0 14px}
.flow-facts .fact{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:8px 12px;font-size:13px;color:var(--muted);text-decoration:none}
.flow-facts .fact b{display:block;font-size:17px;color:var(--ink);margin-top:1px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.flow-facts a.fact:hover{border-color:var(--lime)}
.flow-facts .fact.bad{border-color:var(--warn);background:var(--note)}.flow-facts .fact.bad b{color:var(--note-ink)}
.card h2 .cnt{display:inline-block;min-width:1.6em;margin-left:6px;padding:0 8px;border-radius:999px;background:var(--soft);color:var(--muted);font-size:13px;text-align:center;vertical-align:middle}
.flow-dom .dsearch{display:flex;gap:8px;align-items:center;margin:4px 0 12px}.flow-dom .dsearch input{max-width:22rem}
.flow-dom .dgroup{margin:0 0 12px}.flow-dom .dgroup h3{font-size:14px;margin:0 0 6px;display:flex;flex-wrap:wrap;gap:4px 8px;align-items:baseline}.flow-dom .dgroup h3 .h{font-weight:400;margin:0}
.dchips{display:flex;flex-wrap:wrap;gap:6px;list-style:none;padding:0;margin:0}.dchips li{display:inline-flex;align-items:center;gap:2px;background:var(--soft);border:1px solid var(--line);border-radius:999px;padding:1px 4px 1px 11px;font-size:13.5px}
.dchips li[hidden],.flow-dom [data-group][hidden]{display:none}.dchips li a{color:var(--ink);text-decoration:none}.dchips li a:hover{text-decoration:underline}.dchips li>span{padding-right:7px}
form.fx{display:inline;margin:0}button.x{border:0;background:none;color:var(--muted);cursor:pointer;font-size:16px;line-height:1;padding:2px 6px;border-radius:999px;margin:0}
button.x:hover,button.x:focus-visible{background:var(--bad);color:#fff}
details.ffold{margin:10px 0 0}details.ffold>summary{display:inline-block;cursor:pointer;list-style:none;padding:5px 14px;border:1px solid var(--border);border-radius:8px;font-size:14px;background:var(--card)}
details.ffold>summary::-webkit-details-marker{display:none}details.ffold>summary::before{content:"+ "}details.ffold[open]>summary::before{content:"\\2212  "}details.ffold[open]>summary{margin-bottom:10px;background:var(--soft)}
details.ffold.inline{display:inline-block;margin:0 0 0 8px}details.ffold.inline>summary{padding:2px 10px;font-size:12.5px}details.ffold.inline>summary::before{content:""}
.flow-kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:6px 14px;margin:6px 0 0;font-size:13px;color:var(--muted)}.flow-kv b{display:block;color:var(--ink);font-size:14px}
.flow-line{margin:4px 0 0}.flow-two{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:4px 28px}.flow-two h3{font-size:15px;margin:0 0 4px}
table.flow td,table.flow th{padding:6px 8px}table.flow td.mono{word-break:break-all}table.flow td.r{text-align:right;width:1%;white-space:nowrap}</style>
{#- The facts at a glance; each one leads to its card in the manual view. -#}
{%- set fa = 'a' if not wizard else 'div' %}<div class="flow-facts">
<{{ fa }} class="fact"{% if not wizard %} href="#transport-set"{% endif %}>{{ _('Domains') }}<b>{{ tr|length }}</b></{{ fa }}>
<{{ fa }} class="fact"{% if not wizard %} href="#transport-set"{% endif %}>{{ _('Mail servers') }}<b>{{ groups|length }}</b></{{ fa }}>
{% if rok %}<a class="fact{{ ' bad' if rout.pending }}" href="#relay-networks-list">{{ _('Relay networks') }}<b>{{ rout.networks|rejectattr('locked')|list|length }}{% if rout.pending %} &middot; {{ _('not active yet') }}{% endif %}</b></a>{% endif %}
{% if sok %}<a class="fact" href="#submitter-list">{{ _('Submitters') }}<b>{{ (sout.submitters or [])|length }}</b></a>{% endif %}
{% if 'smarthost' in values %}<{{ fa }} class="fact"{% if not wizard %} href="#smarthost-set"{% endif %}>{{ _('Outgoing mail') }}<b title="{{ values.smarthost }}">{{ values.smarthost or _('directly') }}</b></{{ fa }}>{% endif %}
{% if hok %}<a class="fact{{ ' bad' if held }}" href="#hijack-list">{{ _('Held accounts') }}<b>{{ held|length }}</b></a>{% endif %}</div>
{#- What needs a hand: accounts held over a sending limit, with a Release button each. -#}
{% if held %}<div class="card att-card" id="hijack-list"><h2>{{ _('Held accounts (possibly taken over)') }}<span class="cnt">{{ held|length }}</span>{{ info('hijack-list', help_text('hijack-list')) }}</h2>
<p class="h">{{ _('These accounts went over a sending limit. Their mail waits in the queue until you release the account.') }}</p>
<table class="data flow"><tr><th>{{ _('Account') }}</th><th>{{ _('Held since') }}</th><th>{{ _('Reason') }}</th><th></th></tr>{% for item in held %}<tr><td>{{ item.who }}</td><td class="nw">{{ item.since }}</td><td>{{ item.reason|rt }}</td>
<td class="r">{% if 'hijack-release' in commands %}{{ post('hijack-release', _('Release'), {'who': item.who}) }}{% endif %}</td></tr>{% endfor %}</table></div>{% endif %}
{#- The domains, by their mail server: a chip each (click: change its server), x removes it after a question. Beyond 12 folded, a search above 8. -#}
<div class="card flow-dom" id="transport-set"><h2>{{ _('Domains and their mail servers') }}<span class="cnt">{{ tr|length }}</span>{{ info('flow-domains', help_text('transport-set')) }}</h2>
{% if not tr %}<p class="h">{{ _('No domain yet: this server takes mail for no domain.') }}</p>{% else %}
{% if tr|length > 8 %}<div class="dsearch"><input type="text" id="flow-q" inputmode="search" data-filter="#flow-domains" placeholder="{{ _('Search domain or mail server') }}" aria-label="{{ _('Search domain or mail server') }}" autocomplete="off">
<span class="h" id="flow-q-count" aria-live="polite"></span></div>{% endif %}
{% set order = [] %}{% for dest, domains in groups.items() %}{% set ignored = order.append((0 - domains|length, dest)) %}{% endfor %}<div id="flow-domains">{% for _n, dest in order|sort %}{% set domains = groups[dest] %}<section class="dgroup" data-group><h3><span>&rarr; {{ dest }}</span><span class="h">{{ domains|length }} {{ _('domains') if domains|length != 1 else _('domain') }}</span></h3>
<ul class="dchips">{% for domain in domains %}{% if loop.index == 13 %}</ul><details class="more"><summary>{{ _('Show all {}').format(domains|length) }}</summary><ul class="dchips">{% endif %}
<li data-item="{{ domain }} {{ dest }}">{% if not wizard and 'transport-set' in commands %}<a class="dname" href="{{ url_for('show_page', slug='flow', domain=domain, destination=dest) }}#transport-add" title="{{ _('Change the mail server') }}">{{ domain }}</a>
{{ flow_x('transport-set', _('Remove {}').format(domain), {'domain': domain, 'action': 'remove'}) }}{% else %}<span>{{ domain }}</span>{% endif %}</li>{% endfor %}</ul>{% if domains|length > 12 %}</details>{% endif %}</section>{% endfor %}</div>
<p class="h" id="flow-q-none" hidden>{{ _('No domain matches.') }}</p>{% endif %}
{% if not wizard %}{{ flow_form('transport-set', _('Add a domain or change its mail server'), open=not tr or 'domain' in request.args, fixed={'action': 'add'}, fid='transport-add') }}
{% if tr and 'transport-set' in commands %}<p class="h">{{ _('Click a domain to change its mail server; × removes it.') }}</p>{% endif %}{% endif %}</div>
{%- endmacro -%}
{%- macro flow_rest() -%}{% set rok, rout = loaded.get('relay-networks-list', (false, {})) %}{% set sok, sout = loaded.get('submitter-list', (false, {})) %}
{%- set hok, hout = loaded.get('hijack-list', (false, {})) %}{% set pok, pout = loaded.get('header-privacy-status', (false, {})) %}{% set tok, tout = loaded.get('tls-partner-list', (false, {})) %}
{#- Who may send through this server: networks without login, the way out, the submitters with their limits. -#}
{% if 'relay-networks-list' in commands or 'relay-networks-add' in commands or 'smarthost-set' in commands %}<details class="section" open><summary>{{ _('Relay networks & smarthost') }}</summary>
{% if 'relay-networks-list' in commands or 'relay-networks-add' in commands %}<div class="card" id="relay-networks-list"><h2>{{ _('Relay networks') }}{% if rok %}<span class="cnt">{{ rout.networks|rejectattr('locked')|list|length }}</span>{% endif %}{{ info('relay-networks-list', help_text('relay-networks-list')) }}</h2>
<p class="h">{{ first_sentence(help_text('relay-networks-list')) }}</p>
{% if rok %}{% set own = rout.networks|rejectattr('locked')|list %}{% if own %}{% set states = own|rejectattr('state', 'equalto', 'active')|list %}<table class="flow"><tr><th>{{ _('Network') }}</th><th>{{ _('Description') }}</th>{% if states %}<th>{{ _('State') }}</th>{% endif %}<th></th></tr>
{% for row in own %}<tr><td class="mono">{{ row.network }}</td><td>{{ row.description }}</td>{% if states %}<td><span class="pill{{ ' g' if row.state == 'active' else ' w' }}">{{ row.state|t }}</span></td>{% endif %}
<td class="r">{% if row.state != 'to remove' and 'relay-networks-remove' in commands %}{{ flow_x('relay-networks-remove', _('Remove {}').format(row.network), {'network': row.network}) }}{% endif %}</td></tr>{% endfor %}</table>
{% else %}<p class="h">{{ _('No own network yet.') }}</p>{% endif %}
<p class="h flow-line">{{ _('Always allowed (system):') }} {% for row in rout.networks|selectattr('locked') %}<span class="mono">{{ row.network }}</span>{{ ', ' if not loop.last }}{% endfor %}</p>
{% for warning in rout.warnings %}<p class="warnbox">{{ warning|rt }}</p>{% endfor %}{% if rout.unknown %}<p class="err">{{ _('mynetworks holds entries eFa-next cannot read:') }} {{ rout.unknown|join(' ') }}</p>{% endif %}
{% if rout.pending %}<div class="warnbox"><b>{{ _('Not active yet.') }}</b> {{ _('Added:') }} {{ rout.added|join(', ') or _('none') }}. {{ _('Removed:') }} {{ rout.removed|join(', ') or _('none') }}.</div>
{% if 'relay-networks-apply' in commands %}<form method="post" action="{{ url_for('run', name='relay-networks-apply') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><div class="row"><label><input type="checkbox" name="confirm" value="yes" required> {{ _('Apply the changes now') }}</label></div><div class="btns"><button class="p">{{ _('Apply') }}</button>
</div></form>{% endif %}{% if 'relay-networks-discard' in commands %}<div class="btns">{{ post('relay-networks-discard', _('Discard changes'), {}) }}</div>{% endif %}{% endif %}{% elif rout %}<p class="err">{{ rout.error }}</p>{% endif %}
{{ flow_form('relay-networks-add', _('Add networks')) }}</div>{% endif %}
{% if 'smarthost-set' in commands %}<div class="card" id="smarthost-set"><h2>{{ _('Outbound smarthost') }}{{ info('smarthost-set', help_text('smarthost-set')) }}</h2>
<p class="flow-line">{% if values.smarthost %}{{ _('Outgoing mail goes through') }} <b class="mono">{{ values.smarthost }}</b>.{% else %}{{ _('Outgoing mail goes directly to the mail servers of the recipients.') }}{% endif %}</p>
{{ flow_form('smarthost-set', _('Change the smarthost')) }}</div>{% endif %}</details>{% endif %}
{% if 'submitter-list' in commands or 'submitter-set' in commands or 'outbound-limits-set' in commands or 'hijack-list' in commands %}<details class="section" open><summary>{{ _('Submitters') }}</summary>
{% set rows = (sout.submitters or []) if sok else [] %}<div class="card" id="submitter-list"><h2>{{ _('Submitters') }}<span class="cnt">{{ rows|length }}</span>{{ info('submitter-list', help_text('submitter-list')) }}</h2>
{% if rows %}<table class="data flow"><tr><th>{{ _('Name') }}</th><th>{{ _('Known by') }}</th><th>{{ _('Network, login or certificate') }}</th><th>{{ _('Sender domains') }}</th><th>{{ _('Tenant') }}</th><th></th></tr>
{% for row in rows %}<tr><td><b>{{ row.name }}</b></td><td>{{ flow_text('submitter-set', 'kind', row.kind) if 'submitter-set' in commands else row.kind }}</td><td class="mono">{{ row.value }}</td>
<td><div class="chips">{% for d in row.domains %}<span class="chip">{{ d }}</span>{% endfor %}</div></td><td>{{ row.tenant or '' }}</td>
<td class="r">{% if 'submitter-set' in commands %}<a class="btn s" href="{{ url_for('show_page', slug='flow', name=row.name, kind=row.kind, value=row.value, domains=row.domains|join(','), tenant=row.tenant or '') }}#submitter-set">{{ _('Edit') }}</a>{% endif %}
{% if 'submitter-remove' in commands %}{{ flow_x('submitter-remove', _('Remove {}').format(row.name), {'name': row.name, 'confirm': 'yes'}) }}{% endif %}</td></tr>{% endfor %}</table>
{% else %}<p class="h">{{ _('None yet: the internal mail systems send through the relay networks.') }}</p>{% endif %}
{{ flow_form('submitter-set', _('Add or change a submitter'), open='kind' in request.args) }}</div>
{% set lim = (sout.limits or {}) if sok else {} %}{% if lim or 'outbound-limits-set' in commands or 'hijack-list' in commands %}<div class="card" id="outbound-limits"><h2>{{ _('Sending limits per sender and hour') }}{{ info('outbound-limits-set', help_text('outbound-limits-set')) }}</h2>
{% if lim %}<div class="flow-kv"><span>{{ _('Recipients per hour') }}<b>{{ lim.recipients_hour or _('no limit') }}</b></span><span>{{ _('Target domains per hour') }}<b>{{ lim.domains_hour or _('no limit') }}</b></span>
<span>{{ _('All senders of a domain') }}<b>{{ lim.domain_recipients_hour or _('no limit') }}</b></span><span>{{ _('All senders of a tenant') }}<b>{{ lim.tenant_recipients_hour or _('no limit') }}</b></span>
<span>{{ _('Over the limit') }}<b>{{ flow_text('outbound-limits-set', 'action', lim.action) if 'outbound-limits-set' in commands else lim.action }}</b></span><span>{{ _('Hold the account') }}<b>{{ _('on') if lim.auto_hold else _('off') }}</b></span></div>{% endif %}
{% if 'hijack-list' in commands and not (hout.held or []) %}<p class="h flow-line" id="hijack-list">{{ _('Held accounts') }}: {{ _('none') }}</p>{% endif %}
{{ flow_form('outbound-limits-set', _('Change the limits'), fid='outbound-limits-set') }}{% if hok %}{{ flow_form('hijack-release', _('Release an account by name')) }}{% endif %}</div>{% endif %}</details>{% endif %}
{#- The limits of every mail. -#}
{% if 'message-size-set' in commands or 'recipient-verification-set' in commands %}<details class="section" open><summary>{{ _('Limits & recipient check') }}</summary><div class="card flow-two">
{% for cname in ('message-size-set', 'recipient-verification-set') if cname in commands %}<div id="{{ cname }}"><h3>{{ short_title(commands[cname].title)|t }}{{ info(cname, help_text(cname)) }}</h3>
<form method="post" action="{{ url_for('run', name=cname) }}"><input type="hidden" name="csrf" value="{{ csrf }}">{% for arg in commands[cname].args %}{{ field(cname, arg) }}{% endfor %}<div class="btns"><button class="p">{{ _('Apply') }}</button></div></form></div>{% endfor %}</div></details>{% endif %}
{#- Rarely needed: folded, in the expert view only. -#}
{% if expert %}{% if 'header-privacy-status' in commands or 'header-privacy-set' in commands %}<details class="section"><summary>{{ _('Header privacy') }}</summary><div class="card" id="header-privacy-status"><h2>{{ _('Header privacy of outgoing mail') }}{{ info('header-privacy-set', help_text('header-privacy-set')) }}</h2>
{% if pok %}<div class="flow-kv"><span>{{ _('For all senders') }}<b>{{ _('on') if pout.all else _('off') }}</b></span><span>{{ _('Sender domains') }}<b>{{ pout.domains|join(', ') or _('none') }}</b></span><span>{{ _('Submitters') }}<b>{{ pout.submitters|join(', ') or _('none') }}</b></span></div>
<p class="h flow-line">{{ _('Removed headers:') }} {{ pout.removed|join(', ') }}</p>{% endif %}
{{ flow_form('header-privacy-set', _('Change for whom'), fid='header-privacy-set') }}</div></details>{% endif %}
{% if 'tls-partner-list' in commands or 'tls-partner-set' in commands %}{% set partners = (tout.partners or []) if tok else [] %}<details class="section"><summary>{{ _('TLS with partners') }}</summary><div class="card" id="tls-partner-list"><h2>{{ _('TLS with partner domains') }}<span class="cnt">{{ partners|length }}</span>{{ info('tls-partner-set', help_text('tls-partner-set')) }}</h2>
{% if partners %}<table class="data flow"><tr><th>{{ _('Partner domain') }}</th><th>{{ _('Mail to the partner') }}</th><th>{{ _('Mail from the partner') }}</th><th></th></tr>{% for row in partners %}<tr><td>{{ row.domain }}</td>
<td>{{ flow_text('tls-partner-set', 'out', row.out or '') if 'tls-partner-set' in commands else row.out }}</td><td>{{ flow_text('tls-partner-set', 'inbound', 'on' if row['in'] else '') if 'tls-partner-set' in commands else row['in'] }}</td>
<td class="r">{% if 'tls-partner-set' in commands %}{{ flow_x('tls-partner-set', _('Remove {}').format(row.domain), {'action': 'remove', 'domain': row.domain}) }}{% endif %}</td></tr>{% endfor %}</table>
{% else %}<p class="h">{{ _('No partner domain yet.') }}</p>{% endif %}{{ flow_form('tls-partner-set', _('Add a partner domain'), fixed={'action': 'add'}, fid='tls-partner-set') }}</div></details>{% endif %}
{% elif ['header-privacy-status', 'header-privacy-set', 'tls-partner-list', 'tls-partner-set']|select('in', commands)|list %}<p class="h expert-note">{{ _('More on this page in the expert view:') }} {{ ['header-privacy-status', 'tls-partner-list']|select('in', commands)|list|length or 1 }} {{ viewform('expert', _('Show')) }}</p>{% endif %}
{%- endmacro -%}
"""
MAIN = PAGE.replace(BLOCK, FLOW_VIEW + TRACE_VIEW + """
{%- macro show(value, key='') -%}
  {%- if value is none or value == '' -%}<span class="pill">{{ _('none') }}</span>
  {%- elif value is sameas true -%}<span class="pill g">{{ _('yes') }}</span>
  {%- elif value is sameas false -%}<span class="pill w">{{ _('no') }}</span>
  {%- elif key in ('arrived', 'checked_at') and value is number -%}{{ value|when }}
  {%- elif value is string -%}{% if value.count('\\n') %}<pre>{{ value }}</pre>{% elif value in STATUS_WORDS %}{{ _(value) }}{% else %}{{ value }}{% endif %}
  {%- elif value is mapping and value|length == 2 and 'stored' in value and 'remove' in value -%}
    {#- A stored secret of a list row (efactl secret_cell): stored or not, Remove while it can go; the value never comes here. -#}
    <span class="badge{{ ' on' if value.stored }}">{{ _('stored') if value.stored else _('not set') }}</span>
    {%- if value.remove and 'secret-remove' in commands %} <form method="post" action="{{ url_for('run', name='secret-remove') }}" class="secretrm"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="s" name="target" value="{{ value.remove }}">{{ _('Remove') }}</button></form>{% endif -%}
  {%- elif value is mapping -%}
    {%- if not value -%}<span class="pill">{{ _('none') }}</span>{%- else -%}<table class="kv">
    {%- for k, v in value.items() -%}<tr><th{% if k in KEY_LABELS %} class="kc"{% endif %}>{{ _(KEY_LABELS[k]) if k in KEY_LABELS else k|replace('_', ' ') }}</th><td>{{ show(v, k) }}</td></tr>{%- endfor -%}
    </table>{%- endif -%}
  {%- elif value is sequence -%}
    {%- if not value -%}<span class="pill">{{ _('none') }}</span>
    {%- elif value[0] is mapping -%}<table class="data"><tr>{% for k in value[0] %}<th>{{ k|replace('_', ' ') }}</th>{% endfor %}</tr>
      {%- for item in value -%}<tr>{% for k in value[0] %}<td data-label="{{ k|replace('_', ' ') }}">{{ show(item.get(k), k) }}</td>{% endfor %}</tr>{%- endfor -%}
    </table>
    {%- elif value|reject('string')|list or value|select('string')|map('length')|max > 40 -%}{% for item in value %}<div>{{ show(item) }}</div>{% endfor %}
    {%- else -%}{#- Short words such as file endings: chips in one wrapping line, from 12 on the rest folded. -#}
      <div class="chips">{% for item in value[:12] %}<span class="chip">{{ item }}</span>{% endfor %}</div>
      {%- if value|length > 12 %}<details class="more"><summary>{{ _('Show all') }} ({{ value|length }})</summary><div class="chips">{% for item in value[12:] %}<span class="chip">{{ item }}</span>{% endfor %}</div></details>{% endif -%}
    {%- endif -%}
  {%- else -%}{{ value }}{%- endif -%}
{%- endmacro -%}
{%- macro viewform(target, label=none) -%}
  {#- Standard | Expert, one click, kept in My settings of the login; target set: one button to that view. -#}
  <form method="post" action="{{ url_for('set_view') }}" class="view"><input type="hidden" name="csrf" value="{{ csrf }}">
  {%- if target %}<button name="view" value="{{ target }}">{{ label }}</button>
  {%- else %}<span class="seg" role="group" aria-label="{{ _('View') }}"><button name="view" value="standard"{% if not expert %} class="cur" aria-pressed="true"{% endif %}>{{ _('Standard') }}</button><button name="view" value="expert"{% if expert %} class="cur" aria-pressed="true"{% endif %}>{{ _('Expert') }}</button></span>{% endif %}</form>
{%- endmacro -%}
{%- macro toggle(name, cmd, on) -%}
  {#- One click in the head of the card: the form of the card with only the switch changed, the other fields as they are now. -#}
  {%- set sw = switch_arg(name, cmd) -%}{%- set ns = namespace(ok=sw is not none) -%}
  {%- if sw %}{% for arg in cmd.args if arg.required and arg.name != 'mode' and current(name, arg) in ('', none) %}{% set ns.ok = false %}{% endfor %}{% endif -%}
  {%- if ns.ok -%}<form method="post" action="{{ url_for('run', name=name) }}" class="toggle"{% if stayable(name) %} data-stay="@card" data-saved="{{ _('Saved.') }}"{% endif %}><input type="hidden" name="csrf" value="{{ csrf }}">
  {%- for arg in cmd.args if arg.name != 'mode' and arg.web is not sameas false %}{% set v = current(name, arg) %}<input type="hidden" name="{{ arg.name }}" value="{{ 'on' if v is sameas true else ('off' if v is sameas false else v) }}">{% endfor -%}
  <input type="hidden" name="mode" value="{{ 'off' if on else 'on' }}"><button class="badge{{ ' on' if on }}" aria-pressed="{{ 'true' if on else 'false' }}" title="{{ _('Turn off') if on else _('Turn on') }}">{{ _('On') if on else _('Off') }}</button></form>
  {%- else -%}<span class="badge{{ ' on' if on }}">{{ _('On') if on else _('Off') }}</span>{%- endif -%}
{%- endmacro -%}
{%- macro rblswitch(row) -%}
  {#- UI-RBL: the switch shows the state in effect. Off with unconfirmed terms: the terms and their tick box first. -#}
  {%- set accept = (commands.get('rbl-set', {}).get('args', [])|selectattr('name', 'equalto', 'accept_terms')|map(attribute='label')|first) or '' -%}
  {%- if 'rbl-set' not in commands -%}{#- Read only: the state, no switch to press. -#}<span class="switch{{ ' on' if row.active }}"><span class="knob" aria-hidden="true"></span>{{ _('On') if row.active else _('Off') }}</span>
  {%- elif row.active or row.terms_accepted -%}
  <form method="post" action="{{ url_for('run', name='rbl-set') }}" class="toggle" data-stay="rbl-show" data-done="{{ row.list }}: {{ _('off') if row.active else _('on') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="id" value="{{ row.id }}">
  <input type="hidden" name="mode" value="{{ 'off' if row.active else 'on' }}"><input type="hidden" name="score" value=""><input type="hidden" name="key" value="">
  <button class="switch{{ ' on' if row.active }}" role="switch" aria-checked="{{ 'true' if row.active else 'false' }}" aria-label="{{ row.list }}" title="{{ _('Turn off') if row.active else _('Turn on') }}"><span class="knob" aria-hidden="true"></span>{{ _('On') if row.active else _('Off') }}</button></form>
  {%- endif -%}
  {%- if not row.terms_accepted and 'rbl-set' in commands -%}
  <details class="rblterms"><summary{% if not row.active %} class="switch" role="switch" aria-checked="false" aria-label="{{ row.list }}"{% endif %}>{% if row.active %}{{ _('Confirm the terms') }}{% else %}<span class="knob" aria-hidden="true"></span>{{ _('Off') }}{% endif %}</summary>
  <form method="post" action="{{ url_for('run', name='rbl-set') }}" data-stay="rbl-show" data-done="{{ row.list }}: {{ _('Terms confirmed, the list is on.') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="id" value="{{ row.id }}"><input type="hidden" name="mode" value="on"><input type="hidden" name="score" value="">
  {%- if row.terms_published and row.terms_url.startswith('https://') %}<p><a class="chip" href="{{ row.terms_url }}" target="_blank" rel="noopener noreferrer">{{ _('Terms of use') }}: {{ row.list }} <span aria-hidden="true">&#8599;</span></a></p>{% else %}<p>{{ _('no published terms') }}</p>{% endif %}
  <label class="tick"><input type="checkbox" name="accept_terms" value="yes" required> {{ accept|t if accept else _('I have read and accept the terms of use of this list.') }}</label>
  <input type="hidden" name="key" value="">
  <button class="p">{{ _('Turn on') }}</button></form></details>
  {%- endif -%}
{%- endmacro -%}
{%- macro clamswitch(row) -%}
  {#- UI-CLAM: as UI-RBL. The switch shows the state in effect; without accepted terms the terms, their tick box and (SecuriteInfo)
  the account ID first. The ID goes to efactl on stdin, never into the page. -#}
  {%- if 'clam-source-set' not in commands -%}<span class="switch{{ ' on' if row.active }}"><span class="knob" aria-hidden="true"></span>{{ _('On') if row.active else _('Off') }}</span>
  {%- elif row.active or row.terms_accepted -%}
  <form method="post" action="{{ url_for('run', name='clam-source-set') }}" class="toggle" data-stay="clam-source-status" data-done="{{ row.name }}: {{ _('off') if row.active else _('on') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="source" value="{{ row.source }}">
  <input type="hidden" name="mode" value="{{ 'off' if row.active else 'on' }}"><input type="hidden" name="accept_terms" value="">
  <button class="switch{{ ' on' if row.active }}" role="switch" aria-checked="{{ 'true' if row.active else 'false' }}" aria-label="{{ row.name }}" title="{{ _('Turn off') if row.active else _('Turn on') }}"{% if not row.active and row.needs_id and not row.id_set %} disabled{% endif %}><span class="knob" aria-hidden="true"></span>{{ _('On') if row.active else _('Off') }}</button></form>
  {%- else -%}
  <details class="rblterms"><summary class="switch" role="switch" aria-checked="false" aria-label="{{ row.name }}"><span class="knob" aria-hidden="true"></span>{{ _('Off') }}</summary>
  <form method="post" action="{{ url_for('run', name='clam-source-set') }}" data-stay="clam-source-status" data-done="{{ row.name }}: {{ _('Terms confirmed, the source is on.') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="source" value="{{ row.source }}"><input type="hidden" name="mode" value="on">
  {%- if row.terms_url.startswith('https://') %}<p><a class="chip" href="{{ row.terms_url }}" target="_blank" rel="noopener noreferrer">{{ _('Terms of use') }}: {{ row.name }} <span aria-hidden="true">&#8599;</span></a></p>{% else %}<p>{{ _('no published terms') }}</p>{% endif %}
  <p><small>{{ row.terms }}</small></p>
  {%- if row.needs_id %}<label>{{ _('Account ID (SecuriteInfo)') }} <input type="password" name="id" autocomplete="off" spellcheck="false" maxlength="200" required></label>{% endif %}
  <label class="tick"><input type="checkbox" name="accept_terms" value="yes" required> {{ _('I have read and accept the terms of this source: type yes')|replace(': type yes', '') }}</label>
  <button class="p">{{ _('Turn on') }}</button></form></details>
  {%- endif -%}
{%- endmacro -%}
{%- macro post(name, label, fields, cls='') -%}
  <form method="post" action="{{ url_for('run', name=name) }}"><input type="hidden" name="csrf" value="{{ csrf }}">
  {%- for k, v in fields.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor -%}
  <button{% if cls %} class="{{ cls }}"{% endif %}{% if cls == 'd' %} data-confirm="{{ label }}?"{% endif %}>{{ label }}</button></form>
{%- endmacro -%}
{%- macro st(value, label='') -%}
  {%- if value -%}{%- set v = value|lower -%}<span class="st {{ 'g' if v in ('pass', 'no action') else 'b' if v in ('fail', 'reject', 'virus', 'permerror') else 'w' if v in ('softfail', 'add header', 'rewrite subject', 'greylist', 'soft reject', 'temperror') else '' }}"{% if label %} title="{{ label }}: {{ value }}"{% endif %}>{{ label or value }}</span>{%- endif -%}
{%- endmacro -%}
{%- macro chip(value, kind, qid, rcpt, ip='') -%}
  {#- 6.0.0.6: a sender, a domain or an IP: its menu has allow, block and search all mails (mailui.js). -#}
  {%- if value -%}<button type="button" class="chip{{ ' mono' if kind == 'ip' }}" data-sender="{{ value }}" data-kind="{{ kind }}" data-qid="{{ qid or '' }}" data-rcpt="{{ rcpt or '' }}"{% if ip %} data-ip="{{ ip }}"{% endif %} title="{{ value }}" aria-haspopup="menu">{{ value }}</button>{%- endif -%}
{%- endmacro -%}
{%- macro iconpost(name, icon, label, fields) -%}
  <form method="post" action="{{ url_for('run', name=name) }}"><input type="hidden" name="csrf" value="{{ csrf }}">
  {%- for k, v in fields.items() %}<input type="hidden" name="{{ k }}" value="{{ v }}">{% endfor -%}
  <button class="icon" title="{{ label }}" aria-label="{{ label }}"><span aria-hidden="true">{{ icon }}</span></button></form>
{%- endmacro -%}
{%- macro mailui() -%}
  {%- set ui = {'allow': _('Allow'), 'block': _('Block'), 'search_all': _('Search all mails'), 'allow_title': _('Always allow this sender?'),
               'block_title': _('Always block this sender?'), 'added': _('added to'), 'undone': _('taken out again'), 'undo': _('Undo'), 'close': _('Close'),
               'cancel': _('Cancel'), 'failed': _('That did not work, log in again if needed.'), 'details': _('Mail details'), 'open_mail': _('Details and headers'),
               'raw': _('Raw values (JSON)'), 'loading': _('Loading'), 'selected': _('selected'), 'deliver': _('Deliver'), 'deliver_title': _('Deliver these mails?'),
               'delete': _('Delete'), 'delete_title': _('Delete these mails for good?'), 'delete_warn': _('Deleted mail cannot be brought back.'),
               'fields': {'ts': _('Time'), 'sender': _('Sender'), 'rcpt': _('Recipient'), 'subject': _('Subject'), 'action': _('Result'), 'score': _('Score'),
                          'spf': 'SPF', 'dkim': 'DKIM', 'dmarc': 'DMARC', 'ip': _('IP address'), 'origin': _('Origin'), 'qid': _('Queue ID'), 'message_id': 'Message-ID'},
               'order': ['ts', 'sender', 'rcpt', 'subject', 'action', 'score', 'spf', 'dkim', 'dmarc', 'ip', 'origin', 'qid', 'message_id']} -%}
  <div id="mail-ui" hidden data-texts='{{ ui|tojson }}' data-csrf="{{ csrf }}" data-run="{{ url_for('run', name='') }}" data-check="{{ url_for('senders_check') }}"
  data-log="{{ url_for('show_page', slug='log') }}" data-mail="{{ url_for('mail_page', mail_id=0)[:-1] }}"{% if 'sender-action' in commands %} data-can-act{% endif %}
  {%- if session.get('role', 'super') == 'super' %} data-super{% endif %}></div><script defer src="{{ url_for('mailui_js') }}"></script>
{%- endmacro -%}
{%- macro blocklist_table(sout) -%}
{% for text in sout.warnings or [] %}<p class="warnbox" role="alert">{{ text }}</p>{% endfor %}
    <p class="h">{{ _('Firewall table') }}: <span class="pill{{ ' g' if sout.loaded else ' w' }}">{{ _('loaded') if sout.loaded else _('not loaded') }}</span></p>
    {% if sout.blocklists %}<table class="data"><tr><th>{{ _('List') }}</th><th>{{ _('Kind') }}</th><th>{{ _('State') }}</th><th>{{ _('Ports') }}</th><th>{{ _('Addresses') }}</th><th>{{ _('Fetched') }}</th></tr>
    {% for item in sout.blocklists %}<tr><td data-label="{{ _('List') }}"><b>{{ item.name }}</b>{% if item.error %} <span class="st b" title="{{ item.error }}">{{ _('error') }}</span>{% endif %}</td>
    <td class="nw" data-label="{{ _('Kind') }}"><span class="st">{{ _('feed') if item.kind == 'feed' else _('own list') }}</span></td>
    <td class="nw" data-label="{{ _('State') }}"><span class="pill{{ ' g' if item.enabled else '' }}">{{ _('On') if item.enabled else _('Off') }}</span>{% if item.kind == 'feed' and not item.terms_accepted %} <span class="pill w">{{ _('terms open') }}</span>{% endif %}</td>
    <td class="nw mono" data-label="{{ _('Ports') }}">{{ item.ports }}</td><td class="nw" data-label="{{ _('Addresses') }}">{{ item.feed_addresses + item.own_addresses }}</td>
    <td class="nw" data-label="{{ _('Fetched') }}">{% if item.fetched %}<time title="{{ item.fetched }}">{{ item.fetched|ago }}</time>{% endif %}</td></tr>{% endfor %}</table>
    {% else %}<p class="empty">{{ _('No IP blocklist yet: add a feed or an own list below.') }}</p>{% endif %}
    {% if sout.known_feeds %}<details class="help"><summary>{{ _('Known feeds') }} ({{ sout.known_feeds|length }})</summary><table class="data"><tr><th>{{ _('Feed') }}</th><th>{{ _('Terms') }}</th></tr>
    {% for feed in sout.known_feeds %}<tr><td data-label="{{ _('Feed') }}"><b>{{ feed.name }}</b> {{ feed.title }}</td><td data-label="{{ _('Terms') }}">{{ feed.terms }}</td></tr>{% endfor %}</table></details>{% endif %}
{%- endmacro -%}
{%- macro copybox(id, text) -%}
  <textarea id="{{ id }}" rows="{{ 2 if text|length < 120 else 5 }}" readonly>{{ text }}</textarea>
  <button type="button" data-copy="{{ id }}">Copy</button>
{%- endmacro -%}
{%- macro keytable() -%}
  {%- set rows = (values.get('keys') or [])|selectattr('type', 'in', ['rsa', 'ed25519'])|list -%}
  {%- if rows -%}<table class="data"><tr><th>Domain</th><th>Type</th><th>Selector</th><th>Size</th><th>State</th><th>DNS record</th><th></th></tr>
  {%- for key in rows -%}<tr><td>{{ key.domain }}</td><td>{{ 'Ed25519' if key.type == 'ed25519' else 'RSA' }}</td><td>{{ key.selector }}</td><td>{{ key.bits or '' }}</td><td>{{ key.state }}</td>
  <td>{{ copybox('dns-' ~ loop.index, key.selector ~ '._domainkey.' ~ key.domain ~ '. IN TXT ' ~ key.dns) }}</td>
  <td><a class="btn d" href="{{ url_for('show_page', slug='dkim', domain=key.domain, selector=key.selector) }}#dkim-remove">Remove</a></td></tr>{%- endfor -%}
  </table>{%- endif -%}
{%- endmacro -%}
{%- macro info(id, text) -%}
  {#- The (i) of a card or a field: the whole help text in a popup of the browser, without script. -#}
  {%- if text %}<button type="button" class="info" popovertarget="i-{{ id }}" aria-label="{{ _('Explanation') }}" title="{{ _('Explanation') }}">i</button><span popover id="i-{{ id }}" class="pop">{{ text }}</span>{% endif -%}
{%- endmacro -%}
{%- macro pickone(id, argname, items, chosen) -%}
  {#- UI 2026: on/off (yes/no) as a pill switch, two to four short choices as pills, more or longer ones stay a list. Without a
  current value the first choice counts, as in a list. -#}
  {%- set values = items|map(attribute=0)|list -%}{%- set chosen = chosen if chosen in values else values[0] -%}
  {%- if values|sort in (['off', 'on'], ['no', 'yes']) -%}{%- set yes = 'on' if 'on' in values else 'yes' -%}
    <div><label class="sw"><input type="checkbox" role="switch" id="{{ id }}" name="{{ argname }}" value="{{ yes }}"{% if chosen == yes %} checked{% endif %}><i></i></label>
    <input type="hidden" name="{{ argname }}" value="{{ 'off' if yes == 'on' else 'no' }}"></div>
  {%- elif 2 <= items|length <= 4 and items|map(attribute=1)|map('length')|max <= 18 -%}
    <div class="segpick" role="radiogroup" aria-labelledby="{{ id }}-l">{% for v, text in items %}<label><input type="radio"{% if loop.first %} id="{{ id }}"{% endif %} name="{{ argname }}" value="{{ v }}"{% if v == chosen %} checked{% endif %}><span>{{ text }}</span></label>{% endfor %}</div>
  {%- else -%}
    <select id="{{ id }}" name="{{ argname }}">{% for v, text in items %}<option value="{{ v }}"{% if v == chosen %} selected{% endif %}>{{ text }}</option>{% endfor %}</select>
  {%- endif -%}
{%- endmacro -%}
{%- macro clearbox(id, arg, wl) -%}
  {#- M5: the console empties a list with "-"; here a tick box Clear does it (call_command sends - for it). -#}
  {%- if wl['clear'] %}<label class="clr"><input type="checkbox" name="{{ arg.name }}__clear" value="on"> {{ _('Clear') }}</label>{% endif -%}
{%- endmacro -%}
{%- macro field(name, arg) -%}
  {%- set id = name ~ '-' ~ arg.name -%}{%- set value = current(name, arg) -%}{%- set fh = help_text(name, arg.name) -%}{%- set wl = web_label(arg.label, arg.kind) -%}
  {%- if arg.hint %}<div class="row {{ arg.group }}box"><p class="warnbox" role="alert">{{ arg.hint|t }}</p></div>{% endif -%}
  <div class="row{% if arg.group %} {{ arg.group }}box{% endif %}"{% if arg.when %} data-when="{{ arg.when }}"{% endif %}>
  {%- if arg.ack -%}
    <span class="lb"><label for="{{ id }}">{{ wl.label|t }}</label>{{ info(id, fh) }}</span>
    <div><input type="checkbox" id="{{ id }}" name="{{ arg.name }}" value="yes"></div>
  {%- elif 'I accept the transfer outside the EU' in arg.label and eu_locked() -%}
    <span class="lb"><label for="{{ id }}">{{ wl.label|t }}</label>{{ info(id, fh) }}</span>
    <input type="text" id="{{ id }}" name="{{ arg.name }}" disabled aria-describedby="{{ id }}-why"><small class="now" id="{{ id }}-why">{{ _('Locked: with the EU link of the setup only services in the EU (Security, Setup variant).') }}</small>
  {%- elif arg.label.endswith('on or off') -%}
    <span class="lb"><label for="{{ id }}">{{ _('Active') if arg.label in ('on or off', 'On or off') else arg.label|replace(': on or off', '')|t }}</label>{{ info(id, fh) }}</span>
    {#- The hidden field comes second: a ticked switch sends on first, an unticked one only off. -#}
    <div><label class="sw"><input type="checkbox" role="switch" id="{{ id }}" name="{{ arg.name }}" value="on"
    {%- if value is sameas true or value == 'on' %} checked{% endif %}><i></i></label>
    <input type="hidden" name="{{ arg.name }}" value="off"></div>
  {%- elif arg.secret -%}
    <span class="lb"><label for="{{ id }}">{{ wl.label|t }}</label>{{ info(id, fh) }}</span>
    {#- Hans 2026-11-17: whether one is stored, from a yes/no of the read command; the value never comes to the browser. -#}
    {%- if value in ('on', 'off') %}{% set value = value == 'on' %}<div class="secret"><input type="password" id="{{ id }}" name="{{ arg.name }}" autocomplete="new-password"
    placeholder="{{ _('empty keeps it') if value else '' }}" aria-describedby="{{ id }}-st"> <span class="badge{{ ' on' if value }}" id="{{ id }}-st">{{ _('stored') if value else _('not set') }}</span>
    {%- if value and 'secret-remove' in commands %} <button class="s" formaction="{{ url_for('run', name='secret-remove') }}" formnovalidate name="target" value="{{ name }} {{ arg.name }}">{{ _('Remove') }}</button>{% endif %}</div>
    {%- else %}<input type="password" id="{{ id }}" name="{{ arg.name }}" autocomplete="new-password">{% endif %}
  {%- elif arg.kind == 'confirm' -%}
    <label for="{{ id }}">{{ _('Confirm') }}</label>
    {#- 2026-11-20: the tick of an EU transfer sends the sentence efactl checks (eu_transfer_check); yes was always refused. -#}
    <div><label><input type="checkbox" id="{{ id }}" name="{{ arg.name }}" value="{{ eu_confirm if eu_confirm in arg.label else 'yes' }}"{% if arg.required %} required{% endif %}> {{ wl.label|t }}</label></div>
  {%- elif wl.yes and not arg.choices -%}
    {#- M5: the console asks to type yes; here it is a tick box that sends yes. -#}
    <span class="lb"><label for="{{ id }}">{{ wl.label|t }}</label>{{ info(id, fh) }}</span>
    <div><input type="checkbox" id="{{ id }}" name="{{ arg.name }}" value="yes"{% if value == 'yes' %} checked{% endif %}></div>
{%- elif arg.many and arg.choices -%}
    {#- Fixed values to pick several of: tick boxes, the ones in effect ticked (Hans: no free text for fixed values). -#}
    {%- set picked = (value if value is string else value|join(',')).replace(' ', ',').split(',') -%}
    <span class="lb"><span id="{{ id }}-l">{{ wl.label|t }}</span>{{ info(id, fh) }}</span><span class="chips" role="group" aria-labelledby="{{ id }}-l">
    {%- for item in arg.choices %}<label><input type="checkbox" name="{{ arg.name }}" value="{{ item.value }}"{% if item.value in picked %} checked{% endif %}> {{ item.text|t }}</label>{% endfor %}</span>
{%- elif arg.choices -%}
    <span class="lb"><label for="{{ id }}" id="{{ id }}-l">{{ wl.label|t }}</label>{{ info(id, fh) }}</span>
    {%- set chosen = value if value != '' else (arg.preselect or '') %}{% set items = [] %}{% for item in arg.choices %}{% set ignored = items.append((item.value, item.text|t)) %}{% endfor %}
    {{- pickone(id, arg.name, items, chosen) }}
    {%- set now = shown_now(name, arg) %}{% if now is not none %}<small class="now">{{ _('Current:') }} {% for item in arg.choices if item.value == now %}{{ item.text|t }}{% endfor %}</small>{% endif %}
  {%- elif arg.name == 'limit' and name == 'maillog-search' -%}
    {#- 6.0.0.6.6: how many rows, as a choice instead of free text (efactl takes 1 to 1000). -#}
    <span class="lb"><label for="{{ id }}">{{ wl.label|t }}</label>{{ info(id, fh) }}</span>
    {%- set chosen = (value or arg.default or '100')|string %}<select id="{{ id }}" name="limit">{% for n in ('50', '100', '250', '500', '1000') %}<option{% if n == chosen %} selected{% endif %}>{{ n }}</option>{% endfor %}
    {%- if chosen not in ('50', '100', '250', '500', '1000') %}<option selected>{{ chosen }}</option>{% endif %}</select>
  {%- elif arg.name == 'tenant' and pick.tenants -%}
    <span class="lb"><label for="{{ id }}">{{ _('Tenant') }}</label>{{ info(id, fh) }}</span>
    <select id="{{ id }}" name="tenant">{% if not arg.required %}<option value="">{{ _('None') }}</option>{% endif %}{% for item in pick.tenants %}<option{% if item == value %} selected{% endif %}>{{ item }}</option>{% endfor %}</select>
  {%- elif arg.name == 'domain' and name in pick_domain_commands and pick.domains -%}
    <span class="lb"><label for="{{ id }}">{{ _('Domain') }}</label>{{ info(id, fh) }}</span>
    <select id="{{ id }}" name="domain">{% if not arg.required %}<option value="">{{ _('None') }}</option>{% endif %}{% for item in pick.domains %}<option{% if item == value %} selected{% endif %}>{{ item }}</option>{% endfor %}</select>
  {%- elif arg.name == 'nodes' and name in dns_node_forms -%}
    {#- The nodes of the cluster to tick; none ticked is all of them, a node that joins later too. -#}
    {%- set picked = (value if value is string else value|join(',')).replace(' ', ',').split(',') -%}
    <span class="lb"><span id="{{ id }}-l">{{ _('Nodes (none ticked: all)') }}</span>{{ info(id, fh) }}</span><span class="chips" role="group" aria-labelledby="{{ id }}-l">
    {%- for item in pick.nodes %}<label><input type="checkbox" name="nodes" value="{{ item }}"{% if item in picked %} checked{% endif %}> {{ item }}</label>{% endfor %}</span>
  {%- elif arg.name == 'net' and name == 'dns-share-edit' and pick.dns_nets -%}
    <span class="lb"><label for="{{ id }}">{{ wl.label|t }}</label>{{ info(id, fh) }}</span>
    <select id="{{ id }}" name="net">{% for item in pick.dns_nets %}<option{% if item == value %} selected{% endif %}>{{ item }}</option>{% endfor %}</select>
  {%- elif arg.name == 'groups' and name == 'user-set' and pick.groups -%}
    <span class="lb"><label for="{{ id }}">{{ _('Groups') }}</label>{{ info(id, fh) }}</span>
    <select id="{{ id }}" name="groups" multiple size="{{ [pick.groups|length, 8]|min }}">{% for item in pick.groups %}<option{% if item in value.split(',') %} selected{% endif %}>{{ item }}</option>{% endfor %}</select>
  {%- elif arg.label in choices -%}
    <span class="lb"><label for="{{ id }}" id="{{ id }}-l">{{ choices[arg.label][0]|t }}</label>{{ info(id, fh) }}</span>
    {%- set items = [] %}{% for option in choices[arg.label][1] %}{% set ignored = items.append((option, option_text.get(option, option)|t)) %}{% endfor %}
    {{- pickone(id, arg.name, items, value) }}
  {%- elif arg.multiline -%}
    <span class="lb"><label for="{{ id }}">{{ wl.label|t }}</label>{{ info(id, fh) }}</span>
    {% if wl['clear'] %}<div>{% endif %}<textarea id="{{ id }}" name="{{ arg.name }}" rows="6"{% if wl.placeholder %} placeholder="{{ wl.placeholder|t }}"{% endif %}{% if arg.required %} required{% endif %}>{{ value }}</textarea>{% if wl['clear'] %}{{ clearbox(id, arg, wl) }}</div>{% endif %}
  {%- else -%}
    <span class="lb"><label for="{{ id }}">{{ wl.label|t }}</label>{{ info(id, fh) }}</span>
    {% if wl['clear'] %}<div>{% endif %}<input type="text" id="{{ id }}" name="{{ arg.name }}"{% if arg.name == 'reauth_code' or (arg.name == 'code' and ('2FA' in arg.label or 'app' in arg.label)) %} class="otp" inputmode="numeric" autocomplete="one-time-code"{% endif %} value="{{ value }}"{% if arg.placeholder or wl.placeholder %} placeholder="{{ arg.placeholder or wl.placeholder|t }}"{% endif %}{% if arg.required %} required{% endif %}>{% if wl['clear'] %}{{ clearbox(id, arg, wl) }}</div>{% endif %}
  {%- endif -%}
  </div>
{%- endmacro -%}
<script src="{{ url_for('copy_js') }}"></script>{% if not portal_mode %}<script defer src="{{ url_for('stay_js') }}"></script>{% endif %}<aside>""" + BRAND + """
{% if not portal_mode %}<form class="search" method="post" action="{{ url_for('search') }}" role="search"><input type="hidden" name="csrf" value="{{ csrf }}">
<label class="sr" for="search-q">{{ _('Search') }}</label><input type="search" id="search-q" name="q" placeholder="{{ _('Search') }} ( / )" autocomplete="off"
role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="search-list" data-index="{{ suggest_url(commands) }}"
data-texts='{{ {'groups': {'mail': _('Mail search'), 'page': _('Pages'), 'action': _('Actions'), 'setting': _('Settings')}, 'none': _('No suggestion; Enter searches everywhere.'),
'from': _('Search mails from {x}'), 'domain': _('Search mails of the domain {x}'), 'ip': _('Search mails from the IP {x}'), 'qid': _('Search the mail with the queue ID {x}'),
'mail_hint': _('Opens the mail log with this filter.')}|tojson }}'><ul id="search-list" class="suggest" role="listbox" aria-label="{{ _('Suggestions') }}" hidden></ul></form>{% endif %}
{% if session.brand %}<div class="tenantbrand"{% if session.brand.color %} style="border-left:4px solid {{ session.brand.color }};padding-left:8px"{% endif %}>
{% if session.brand.logo %}<img src="{{ url_for('brand_logo') }}" alt="" style="max-width:160px;max-height:60px"><br>{% endif %}<b>{{ session.brand.name }}</b></div>{% endif %}
<details class="navmenu" open><summary>{{ _('Menu') }}: {{ page.title|t }}</summary>
{% for group, pages in nav %}<h4>{{ group|t }}</h4>{% for p in pages %}<a class="nav{% if p.slug == page.slug %} on{% endif %}"
{%- if p.slug == page.slug %} aria-current="page"{% endif %} href="{{ url_for('show_page', slug=p.slug) }}">{{ p.title|t }}</a>{% endfor %}{% endfor %}
{% if values.get('rspamd_sso') == 'read-only' and session.get('role', 'super') == 'super' %}<h4>Tools</h4><a class="nav" href="{{ url_for('rspamd_open') }}" target="_blank" rel="noopener noreferrer">rspamd web interface <span aria-hidden="true">&#8599;</span><span class="sr">(opens in a new window)</span></a><p class="h">{{ _('read only, until') }} {{ values.get('rspamd_sso_until') }}</p>{% endif %}
</details>
</aside><main{% if page.slug in ('log', 'quar', 'held') %} class="wide"{% endif %}>{% if moved %}<span hidden data-moved='{{ moved|tojson }}'></span>{% endif %}<div class="viewbar">{% if not portal_mode %}{{ viewform(none) }}{% endif %}{% set me = account_view() %}<details class="usermenu"><summary><span class="sr">{{ _('Logged in as') }} </span><b>{{ me.login }}</b> <span class="role">{{ me.role }}</span></summary><div class="menu"><div class="langrow"><span>{{ _('Language') }}</span>{{ lang_pill(ui_lang(), _('Language'), url_for('set_lang'), csrf)|safe }}</div><a class="account" href="{{ url_for('show_page', slug='held' if portal_mode else 'account') }}{{ '#account-show' if portal_mode else '' }}">{{ _('My account') }}</a><a class="feature" target="_blank" rel="noopener noreferrer" href=\"""" + FEATURE_URL + """\">{{ _('Request or improve a feature') }}</a><form method="post" action="{{ url_for('logout') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><button>{{ _('Log out') }}</button></form></div></details></div>
{% if not portal_mode %}""" + THREAT_BANNER + """{% endif %}
{% set outage = values.get('continuity_banner') %}{% if outage %}<div class="pending" role="alert" id="continuity-banner"><span>{% if portal_mode %}{{ _('Your mail server cannot be reached right now. New mail for you waits here, in the emergency access to your mail.') }}{% elif outage.mode == 'returning' %}{{ _('The outage mode ends: the queue lifetime goes back once no mail waits longer.') }}{% else %}{{ _('Outage mode on since {}: mail for the servers that are down waits up to 30 days in the queue.').format(outage.since) }}{% endif %}</span>
<span class="pending-buttons">{% if portal_mode %}<a class="btn p" href="{{ url_for('show_page', slug='held') }}#emergency-list">{{ _('Emergency access') }}</a>{% else %}<a class="btn p" href="{{ url_for('show_page', slug='queue') }}#continuity-set">{{ _('Outage mode') }}</a>{% endif %}</span></div>{% endif %}
{% if session.breakglass %}<div class="pending" role="alert" id="breakglass-banner"><span><b>{{ _('Break-glass admin {}').format(session.breakglass) }}</b>: {{ _('every login raises an alarm on every channel. One-time codes left: {}.').format(session.breakglass_left) }}</span>
<span class="pending-buttons"><a class="btn p" href="{{ url_for('show_page', slug='sec', view='expert') }}#breakglass-issue">{{ _('New codes') }}</a></span></div>{% endif %}
{% if session.no_2fa and page.slug in ('dash', 'held') and not dev_2fa_confirmed %}<div class="pending" role="status" id="no-2fa"><span>{% if session.no_2fa_code %}{{ _('The 2FA code you typed was not checked: this login has no active 2FA.') }} {% endif %}{{ _('Your login has no 2FA: a stolen password alone is enough to log in. Set it up under My account.') }}</span>
<span class="pending-buttons"><a class="btn p" href="{{ url_for('show_page', slug='held' if portal_mode else 'account') }}#totp-setup">{{ _('Set up 2FA') }}</a>{% if environment_mark and 'env-dev' in environment_mark and not portal_mode %}<form method="post" action="{{ url_for('run', name='dev-2fa-hint-confirm') }}" data-stay="no-2fa" data-done="{{ _('Confirmed for this development host.') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="s">{{ _('Confirm') }}</button></form>{% endif %}</span></div>{% endif %}{% if values.get('firewall_pending_seconds') is not none and 'firewall-confirm' in commands %}<div class="pending" role="alert">
<span><b>Firewall change not confirmed.</b> Check that you still have access. It is taken back in <span data-countdown="{{ values.firewall_pending_seconds }}">{{ values.firewall_pending_seconds // 60 }} min</span>.</span>
<span class="pending-buttons">{{ post('firewall-confirm', 'Keep the change', {}, 'p') }}{% if 'firewall-revert' in commands %}{{ post('firewall-revert', 'Discard', {}, 'd') }}{% endif %}</span></div>{% endif %}
{#- The cluster on every page, both views (Hans 2026-11-18): from the local state only; the master escaped, its address checked. -#}
{% if cluster_line and not portal_mode %}<div class="clusterline{{ ' stale' if cluster_line.stale or cluster_line.role == 'unknown' }}" role="note" id="cluster-line">
{%- if cluster_line.role == 'master' %}<b>{{ _('Cluster: master') }}</b>{% if cluster_line.mode == 'ha' %} <span>({{ _('mode') }} ha)</span>{% endif %}
{%- elif cluster_line.role == 'client' %}<b>{{ _('Cluster: client of {}').format(cluster_line.master) }}</b> <span>({{ _('mode') }} {{ cluster_line.mode }})</span>
<span>{{ _('Shared settings are changed on the master.') if cluster_line.mode == 'master-client' else _('Changes here go to the master, which passes them to every node.') }}</span>
{%- if cluster_line.stale %} <span class="b">{{ _('The master has not answered for a while: this state may be old.') }}</span>{% endif %}
{%- if cluster_line.url %} <a class="btn s" href="{{ cluster_line.url }}" target="_blank" rel="noopener noreferrer">{{ _('Open the master') }}</a>{% endif %}
{%- else %}<b>{{ _('Cluster: state unknown') }}</b> <span>{{ _('The cluster state of this node cannot be read.') }}</span>{% endif %}</div>{% endif %}
<h1>{{ page.title|t }}</h1><p class="sub">{{ page.sub|t }}</p>
{% if error %}<div class="card"><p class="err" role="alert">{{ error }}</p></div>{% endif %}
{#- 6.0.0.6 (Hans): after a step that changes the system, a dialog says what happened, or why nothing (or not all) did. -#}
{% macro result_dialog(ok, changes=[], names=[], text='', output=none) -%}
<dialog class="resultdlg" data-open aria-modal="true" aria-labelledby="resultdlg-title"><h2 id="resultdlg-title">{{ _('Done') if ok else _('Not done') }}</h2>
{% if text %}<p class="{{ 'h' if ok else 'err' }}">{{ text|t }}</p>{% endif %}
{% if changes %}<table class="data"><tr><th>{{ _('Setting') }}</th><th>{{ _('Before') }}</th><th>{{ _('Now') }}</th></tr>{% for setting, before, after in changes %}<tr><th>{{ setting|t }}</th><td>{{ before|t }}</td><td><b>{{ after|t }}</b></td></tr>{% endfor %}</table>
{% elif names %}<p>{{ _('Changed:') }} {{ names|map('t')|join(', ') }}</p>{% elif ok and output is none %}<p>{{ _('Nothing changed.') }}</p>{% endif %}
{% if output is not none %}{{ show(output) }}{% endif %}
<form method="dialog"><button class="p" autofocus>{{ _('OK') }}</button></form></dialog><script src="{{ url_for('dialog_js') }}" defer></script>
{%- endmacro %}
{#- Hans 2026-12-08: a started staged rollout opens no dialog; the Update card shows its bar. -#}
{% if result_name in dialog_results and (error or (result is not none and result.live != 'rollout')) %}{{ result_dialog(not error, text=error or '', output=result if not error else none) }}{% endif %}
{#- Guided wizards: the switch to the manual cards and back, then the wizard of the page. Only here, under the title. -#}
{% if page.slug == 'flow' %}{{ flow_top() }}{% endif %}
{% if wizard_name %}<style>#wizard{scroll-margin-top:104px}.wizmode{margin:0 0 12px}.wizsteps{display:flex;flex-wrap:wrap;gap:4px 14px;list-style:none;padding:0;margin:0 0 10px;color:var(--muted);font-size:.9em}
.wizsteps li.cur{color:var(--ink);font-weight:600}.wizsteps li::before{content:counter(list-item) ". "}.wizard textarea{min-height:7em}
.wizard pre.wizpre{white-space:pre-wrap;margin:0}.wizard iframe{width:100%;min-height:10em;border:1px solid var(--border);background:#fff}
.wizard td.wiztext{white-space:pre-wrap;word-break:break-word;max-width:28rem}
.wizchecks fieldset{margin:0 0 12px}.wizchecks .wizcheck{display:block;margin:0 0 10px;line-height:1.45}.wizchecks .wizcheck .h{display:inline}
.row:has(>.wizchecks){grid-template-columns:1fr}.wizchecks fieldset{padding:6px 14px 2px}</style>
<form method="post" action="{{ url_for('wizard_mode') }}" class="wizmode"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="page" value="{{ page.slug }}">
<span class="seg" role="group" aria-label="{{ _('Wizard or manual view') }}"><button name="mode" value="wizard"{% if wizard %} class="cur" aria-pressed="true"{% endif %}>{{ _('Wizard') }}</button><button name="mode" value="manual"{% if not wizard %} class="cur" aria-pressed="true"{% endif %}>{{ _('Manual') }}</button></span></form>{% endif %}
{% if wizard %}{% set w = wizard %}<div class="card wizard" id="wizard"><h2>{{ w.title|t }}{{ info('wizard-' ~ w.name, w.help) }}</h2>
<ol class="wizsteps" aria-label="{{ _('Step') }}">{% for s in w.steps %}<li{% if s.id == w.step.id and not w.result %} class="cur" aria-current="step"{% endif %}>{{ s.title|t }}</li>{% endfor %}</ol>
{% if w.dialog %}{{ result_dialog(w.dialog.ok, changes=w.dialog.changes, names=w.dialog.names, text=w.dialog.text) }}{% endif %}
{% if w.result is not none %}<p class="h">{{ _('Done.') }}</p>{% if w.name == 'hardening' %}<p>{{ _('Changed:') }} {{ (w.result.get('changed') or [])|map('t')|join(', ') or _('none') }}</p>
{% if w.result.get('ssh_note') %}<p class="warnbox" role="alert">{{ w.result.ssh_note|t }}</p>{% endif %}
<p>{{ _('Check of the chosen standards:') }}</p><ul>{% for sid, item in (w.result.get('check') or {}).items() if sid in w.result.get('selected', []) %}<li><b>{{ item.title }}</b>: {{ {'fulfilled': _('fulfilled'), 'over': _('over-fulfilled'), 'alternative': _('fulfilled through a stronger or equal standard'), 'needs': _('needs DNS records or a mailbox'), 'not': _('not fulfilled')}.get(item.status, item.status) }}</li>{% endfor %}</ul>
<p class="h">{{ _('Back to the settings before: the card "Security standards: back to the settings before" in the manual view.') }}</p>
<p><a class="btn s" href="{{ url_for('show_page', slug='sec') }}#hardening-report">{{ _('The hardening report') }}</a></p>{% elif w.name == 'dkim' %}<p>{{ _('Add these records to the DNS of the domain:') }}</p>{% for key in w.result.get('keys', []) %}<pre>{{ key.dns_record }}</pre>{% endfor %}{% else %}{{ show(w.result) }}{% endif %}
<div class="btns"><form method="post" action="{{ url_for('wizard_step', name=w.name) }}"><input type="hidden" name="csrf" value="{{ csrf }}"><button name="go" value="restart">{{ _('Start again') }}</button></form>
<form method="post" action="{{ url_for('wizard_mode') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="page" value="{{ page.slug }}"><button name="mode" value="manual">{{ _('Open the manual view') }}</button></form></div>
{% else %}<form method="post" action="{{ url_for('wizard_step', name=w.name) }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="step" value="{{ w.step.id }}">
<h3>{{ _('Step') }} {{ w.steps.index(w.step) + 1 }} {{ _('of') }} {{ w.steps|length }}: {{ w.step.title|t }}{{ info('wizard-step-' ~ w.step.id, w.step_help) }}</h3>
{% if w.problem %}<p class="err" role="alert">{{ w.problem|t }}</p>{% endif %}
{% if w.name == 'disclaimer' and w.step.id == 'scope' %}<p class="h">{{ _('A disclaimer is added to outgoing mail only, at its end.') }}</p>{% endif %}
{% if w.name == 'dkim' and w.step.id == 'key' %}<p class="h">{{ _('Keys this domain has now:') }} {{ w.now.get('keys') or _('none') }}</p>{% endif %}
{% for f in w.fields if f.kind != 'tick' %}{% set id = 'wz-' ~ f.name %}<div class="row"><span class="lb"><label for="{{ id }}" id="{{ id }}-l">{{ f.label|t }}</label>{{ info(id, f.help) }}</span>
{%- if f.kind == 'pick' %}{{ pickone(id, f.name, f.options, f.value) }}
{%- elif f.kind == 'select' %}<select id="{{ id }}" name="{{ f.name }}">{% for v, text in f.options %}<option value="{{ v }}"{% if v == f.value %} selected{% endif %}>{{ text }}</option>{% endfor %}</select>
{%- elif f.kind == 'multi' %}<select id="{{ id }}" name="{{ f.name }}" multiple size="{{ [[f.options|length, 2]|max, 8]|min }}">{% for v, text in f.options %}<option value="{{ v }}"{% if v in f.value.split(',') %} selected{% endif %}>{{ text }}</option>{% endfor %}</select>
{%- elif f.kind == 'checks' %}<div class="wizchecks" id="{{ id }}" role="group" aria-labelledby="{{ id }}-l">{% for g in f.groups %}<fieldset><legend>{{ g.title }}</legend>
{% for o in g.opts %}<label class="wizcheck"><input type="checkbox" name="{{ f.name }}" value="{{ o.value }}"{% if o.value in f.value.split(',') %} checked{% endif %}> <b>{{ o.text }}</b> <span class="h">{{ o.version }}{% if o.status %} · {{ _('Last check') }}: {{ {'fulfilled': _('fulfilled'), 'over': _('over-fulfilled'), 'alternative': _('fulfilled through a stronger or equal standard'), 'needs': _('needs DNS records or a mailbox'), 'not': _('not fulfilled')}.get(o.status, o.status) }}{% endif %}</span><br><span class="h">{{ o.summary }}</span></label>{% endfor %}</fieldset>{% endfor %}</div>
{%- elif f.kind == 'textarea' %}<textarea id="{{ id }}" name="{{ f.name }}" rows="6">{{ f.value }}</textarea>
{%- else %}<input type="text" id="{{ id }}" name="{{ f.name }}" value="{{ f.value }}"{% if not f.optional %} required{% endif %}>{% endif %}
{%- if f.state is not none %} <span class="h">{{ _('now') }}: {{ _('on') if f.state else _('off') }}</span>{% endif %}{% if f.warn %}<p class="h err">{{ f.warn }}</p>{% endif %}</div>{% endfor %}
{% if w.name == 'hardening' %}{% set x = w.extra %}
{%- if w.step.id == 'standards' %}<p class="h">{{ _('Choosing none removes no hardening; a standard only ever makes a setting stricter.') }}</p>
{%- elif w.step.id == 'port25' %}<p class="h">{{ _('Sessions on port 25 without TLS in the last 7 days:') }} {{ x.port25_plain }} / {{ x.port25_sessions }}</p>
{%- elif w.step.id == 'os' %}<h4>{{ _('Hints, never switched here') }}</h4><ul>{% for h in x.hints if h.id not in ('console-2fa', 'admin-access') %}<li>{{ h.text|t }}{% if h.on %} ({{ _('on') }}){% endif %}</li>{% endfor %}</ul>
<h4>{{ _('Services that are not part of eFa-next or the operating system') }}</h4><p class="h">{{ _('eFa-next runs alone on its server: a foreign service is only named here, never stopped or removed.') }}</p>
{% if x.foreign %}<ul>{% for item in x.foreign %}<li class="mono">{{ item }}</li>{% endfor %}</ul>{% else %}<p class="h">{{ _('none found') }}</p>{% endif %}
{%- elif w.step.id == 'efa' %}<h4>{{ _('Hints, never switched here') }}</h4><ul>{% for h in x.hints if h.id in ('console-2fa', 'admin-access') %}<li>{{ h.text|t }}{% if h.on %} ({{ _('on') }}){% endif %}</li>{% endfor %}</ul>
<p class="h"><a class="btn s" href="{{ url_for('show_page', slug='sec') }}">{{ _('Admin access and firewall: Security page (a wrong address locks you out).') }}</a></p>{% endif %}
{%- if w.step.id in ('preview', 'summary') %}{% if x.preview %}<table class="data"><tr><th>{{ _('Setting') }}</th><th>{{ _('Now') }}</th><th>{{ _('Then') }}</th><th>{{ _('Because') }}</th></tr>
{% for r in x.preview.changes %}<tr><th>{{ r.setting|t }}</th><td>{{ r.now|t }}</td><td><b>{{ r.then|t }}</b></td><td>{{ r.because|t }}</td></tr>{% endfor %}</table>
{% if not x.preview.changes %}<p class="h">{{ _('Nothing changes.') }}</p>{% endif %}
{% if x.preview.warnings %}<h4>{{ _('Warnings') }}</h4>{% for text in x.preview.warnings %}<p class="warnbox">{{ text|t }}</p>{% endfor %}{% endif %}
{% else %}<p class="err">{{ _('Open the preview first.') }}</p>{% endif %}
{% if w.step.id == 'preview' and x.untouched %}<h4>{{ _('What this wizard does not change') }}</h4><ul>{% for setting, now, wanted, where in x.untouched %}<li><b>{{ setting }}</b>: {{ now }} &rarr; {{ wanted }}. {{ where|t }}</li>{% endfor %}</ul>{% endif %}{% endif %}{% endif %}
{#- A tick box confirms what stands above it (the warnings), so it comes after the blocks of the step. -#}
{% for f in w.fields if f.kind == 'tick' %}{% set id = 'wz-' ~ f.name %}<div class="row"><label><input type="checkbox" id="{{ id }}" name="{{ f.name }}" value="yes"{% if f.value == 'yes' %} checked{% endif %} required> {{ f.label|t }}</label>{{ info(id, f.help) }}</div>{% endfor %}
{% if w.last and w.reauth %}{% if reauth_left() >= 60 %}<p class="h reauth-ok">{{ _('Your password still counts for {} minutes: no new entry needed.').format((reauth_left() // 60)|int) }}</p>
{% elif session.get('sso') %}{{ sso_stepup() }}{% else %}<div class="row"><label for="wz-reauth">{{ _('Your password, to confirm') }}</label><input type="password" id="wz-reauth" name="reauth" autocomplete="current-password"></div>
<div class="row"><label for="wz-reauth-code">{{ _('2FA code') }}</label><input type="text" id="wz-reauth-code" name="reauth_code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" class="otp"></div>{% endif %}{% endif %}
{% if w.step.preview is sameas true %}<div class="row"><span class="lb">{{ _('Text version') }}</span><pre class="wizpre">{{ w.draft.text }}</pre></div>
{% if w.draft.format == 'html' %}<div class="row"><span class="lb">{{ _('HTML version') }}</span><iframe sandbox="" srcdoc="{{ w.draft.html }}" title="{{ _('HTML version') }}"></iframe></div>{% endif %}
<p class="h">{{ _('The preview shows no pictures and runs no scripts.') }}</p>{% endif %}
{% if w.test %}{% set t = w.tested %}{% if t and t.state == 'running' %}<script src="{{ url_for('wizard_js') }}" defer></script><p class="h" data-poll="{{ url_for('wizard_test', name=w.name) }}" role="status">{{ _('The test runs ...') }} <a class="btn s" href="{{ url_for('show_page', slug=page.slug, w=w.step.id) }}#wizard">{{ _('Load the result') }}</a></p>
{% elif t %}<table class="kv" role="status"><tr><th>{{ _('Connected') }}</th><td>{{ show(t.output.get('connect', false)) }}</td></tr><tr><th>{{ _('STARTTLS offered') }}</th><td>{{ show(t.output.get('starttls', false)) }}</td></tr>
<tr><th>{{ _('Certificate valid') }}</th><td>{{ show(t.output.get('verified', false)) }}</td></tr>{% if t.output.get('error') %}<tr><th></th><td class="err">{{ t.output.error }}</td></tr>{% endif %}</table>{% endif %}{% endif %}
{% if w.last and not w.summary %}<table class="data"><tr><th></th><th>{{ _('Now') }}</th><th>{{ _('New') }}</th></tr>{% for r in w.rows %}<tr><th>{{ r.label|t }}</th><td class="wiztext">{{ r.now|t if r.now else _('not set') }}</td><td class="wiztext">{% if r.changed %}<b>{{ r.after|t }}</b>{% else %}{{ r.after|t }}{% endif %}</td></tr>{% endfor %}</table>
{% if not w.rows|selectattr('changed')|list %}<p class="h">{{ _('Nothing changes.') }}</p>{% endif %}{% endif %}
<div class="btns">{% if w.last %}<button class="p" name="go" value="apply">{{ _('Apply') }}</button>{% else %}<button class="p" name="go" value="next">{{ _('Next') }}</button>{% endif %}
{% if w.test %}<button name="go" value="test">{{ _('Test the connection') }}</button>{% endif %}{% if not w.first %}<button name="go" value="back" formnovalidate>{{ _('Back') }}</button><button name="go" value="restart" formnovalidate>{{ _('Start again') }}</button>{% endif %}</div></form>{% endif %}</div>{% endif %}
{% if page.slug == 'sec' and hardening_link %}<p class="h"><a class="btn s" href="{{ url_for('show_page', slug='standards') }}#wizard">{{ _('Hardening wizard') }}</a></p>{% endif %}
{% if not wizard %}
{% if result is not none and result_name in short_results %}<div class="card done" role="status"><p>{{ short_results[result_name]|t }}</p></div>
{% elif result is not none and page.slug == 'flow' and result_name in commands and commands[result_name].writes %}<div class="card done" role="status"><p>{{ _('Saved. The lists below show the new state.') }}</p></div>
{% elif result is not none and result_name == 'mail-trace' %}<div class="card" id="mail-trace-result"><div class="live-head"><h2>{{ _('Why? Step by step') }}</h2><span>{{ result.traces|length }} {{ _('mails') }}</span></div>
{% for t in result.traces %}{{ trace_view(t) }}{% endfor %}{% for note in result.notes %}<p class="h">{{ note.text_de if ui_lang() == 'de' else note.text }}</p>{% endfor %}</div>
{% elif result is not none and result_name == 'maillog-search' %}<div class="card" id="log-result" data-q="{{ result.query or '' }}"><div class="live-head"><h2>{{ _('Mail log') }}</h2>
<span>{{ result.mails|length }} {{ _('mails') }}</span></div>{% if result.filters %}<div class="chips filters" aria-label="{{ _('Filters') }}">{% for item in result.filters %}<span class="chip">{{ item }}</span>{% endfor %}</div>{% endif %}
{% if result.mails %}<div class="tablewrap"><table class="log"><thead><tr><th>{{ _('Time') }}</th><th>{{ _('Sender') }}</th><th>{{ _('Recipient') }}</th><th>{{ _('Subject') }}</th><th>{{ _('Result') }}</th>
<th>{{ _('Checks') }}</th><th>{{ _('Score') }}</th><th>{{ _('IP address') }}</th><th class="opt">{{ _('Queue ID') }}</th></tr></thead><tbody>
{% for mail in result.mails %}<tr tabindex="0" data-mail='{{ mail|tojson }}'><td class="nw" data-label="{{ _('Time') }}"><time title="{{ mail.ts }}">{{ mail.ts|ago }}</time></td>
<td class="cut" data-label="{{ _('Sender') }}">{{ chip(mail.sender, 'address' if '@' in (mail.sender or '') else 'domain', mail.qid, mail.rcpt, mail.ip) }}</td>
<td class="cut" data-label="{{ _('Recipient') }}" title="{{ mail.rcpt or '' }}">{{ mail.rcpt or '' }}</td><td class="cut subj" data-label="{{ _('Subject') }}" title="{{ mail.subject or '' }}">{{ mail.subject or '' }}</td>
<td class="nw" data-label="{{ _('Result') }}">{{ st(mail.action) }}</td><td class="nw" data-label="{{ _('Checks') }}">{{ st(mail.spf, 'SPF') }}{{ st(mail.dkim, 'DKIM') }}{{ st(mail.dmarc, 'DMARC') }}</td>
<td class="nw" data-label="{{ _('Score') }}">{{ '%.1f'|format(mail.score) if mail.score is number else '' }}</td><td class="nw" data-label="{{ _('IP address') }}">{{ chip(mail.ip, 'ip', mail.qid, mail.rcpt) }}{% if mail.origin %}<div class="h origin">{{ mail.origin }}</div>{% endif %}</td>
<td class="nw mono opt" data-label="{{ _('Queue ID') }}">{{ mail.qid or '' }}</td></tr>{% endfor %}</tbody></table></div>{% if result.geo_credit %}<p class="h">{{ result.geo_credit }}</p>{% endif %}
{% else %}<p class="empty">{{ _('No mail matches. Fewer filters or a shorter text find more.') }}</p>{% endif %}</div>
{#- Cluster wizard (2026-11-18): the checks before a join and the preview of a pending node; every value from the master escaped. -#}
{% elif result is not none and result_name == 'cluster-join-check' %}<div class="card" id="join-check-result"><h2>{{ _('Checks before the join') }}</h2>
<table class="data"><tr><th>{{ _('Check') }}</th><th>{{ _('Result') }}</th></tr>{% for item in result.checks or [] %}<tr><td>{{ item.check|t }}</td>
<td><span class="{{ '' if item.ok else ('w' if item.warning else 'b') }}">{{ _('ok') if item.ok else (_('warning') if item.warning else _('failed')) }}</span> <span class="h">{{ item.detail }}</span></td></tr>{% endfor %}</table>
<p class="warnbox" role="alert">{{ _('The master sets the admin logins, users, passwords and 2FA for all nodes. On joining, the users, passwords and 2FA of a node are replaced by those of the master: whoever has an account only on the node loses that access. The way back in stays: root on the console of the node (efactl admin-password).') }}</p>
{% if result.ca_fingerprint %}<p>{{ _('Fingerprint of the master') }}: <code>{{ result.ca_fingerprint }}</code></p>
<p class="h">{{ _('Compare it with the fingerprint the master showed with its token. Join only when they are the same.') }}</p>{% endif %}
{% if result.ok %}<p><a class="btn p" href="{{ url_for('show_page', slug='cluster', view='expert') }}#cluster-join">{{ _('Join') }} &rsaquo;</a></p>
{%- else %}<p class="err">{{ _('Not every check passed: no join until they do.') }}</p>{% endif %}</div>
{% elif result is not none and result_name == 'cluster-harden' and result.preview %}<div class="card" id="harden-preview-result"><h2>{{ _('Hardening: what would change') }}</h2>
<table class="data"><tr><th>{{ _('Host') }}</th><th>{{ _('Step') }}</th><th>{{ _('Result') }}</th></tr>{% for host in result.preview %}
{% if host.error %}<tr><td>{{ host.host }}</td><td>&ndash;</td><td><span class="b">{{ host.error }}</span></td></tr>{% endif %}
{% for row in host.results or [] %}<tr><td>{{ host.host if loop.first else '' }}</td><td>{{ row.step|t }}</td><td><span class="{{ 'b' if row.state == 'failed' else '' }}">{{ {'kept': _('kept'), 'preview': _('would change'), 'failed': _('failed')}.get(row.state, row.state) }}</span> <span class="h">{{ row.detail }}</span></td></tr>{% endfor %}{% endfor %}</table></div>
{% elif result is not none and result_name == 'cluster-join-preview' %}<div class="card" id="join-preview-result"><h2>{{ _('What the settings of the master replace here') }}</h2>
<p class="warnbox" role="alert">{{ _('The master sets the admin logins, users, passwords and 2FA for all nodes. On joining, the users, passwords and 2FA of a node are replaced by those of the master: whoever has an account only on the node loses that access. The way back in stays: root on the console of the node (efactl admin-password).') }}</p>
{% if result.you %}<p class="{{ '' if result.you.on_master else 'err' }}">{{ _('Your login {} exists on the master.').format(result.you.login) if result.you.on_master else _('Your login {} does not exist on the master: after the join you cannot log in here with it.').format(result.you.login) }}</p>{% endif %}
{% if result.accounts_replaced %}<table class="data"><tr><th>{{ _('Login of this node that is replaced') }}</th><th>{{ _('Role') }}</th></tr>{% for item in result.accounts_replaced %}<tr><td>{{ item.name }}</td><td>{{ item.role|t }}</td></tr>{% endfor %}</table>{% endif %}
{% if result.postconf %}<table class="data"><tr><th>{{ _('Mail setting') }}</th><th>{{ _('Now') }}</th><th>{{ _('From the master') }}</th></tr>{% for item in result.postconf %}
<tr><td>{{ item.name }}</td><td>{{ item.now or '–' }}</td><td>{{ item.then or '–' }}</td></tr>{% endfor %}</table>{% endif %}
{% if result.files %}<p>{{ _('Files replaced or new') }}: {% for item in result.files %}<code>{{ item.path }}</code>{{ ' (' ~ _('new') ~ ')' if item.change == 'new' }}{{ ', ' if not loop.last }}{% endfor %}</p>{% endif %}
{% if result.units %}<p>{{ _('Services') }}: {% for item in result.units %}{{ item.unit }} {{ _('on') if item.then else _('off') }}{{ ', ' if not loop.last }}{% endfor %}</p>{% endif %}
{% if result.database %}<p>{{ _('Database') }}: {{ result.database|t }}</p>{% endif %}
{% if result.updates %}{% set up = result.updates %}<p id="join-preview-updates">{{ _('Updates') }}: {{ _('the update policy of the master replaces this one (now: eFa-next {}, {} {}, operating system {}).').format(up.now.mode|t, up.now.days|join(' '), up.now.time, up.now.os|t) if up.replaced else _('the update policy stays as it is.') }}
{{ _('Every install then goes through the staged rollout of the master, one node after the other.') }}{% if up.dnf_automatic_off %} <b>{{ _('dnf-automatic on this host goes off.') }}</b>{% endif %}</p>{% endif %}
<p class="h">{{ _('{} files stay as they are.').format(result.unchanged_files or 0) }}</p></div>
{% elif result is not none and result.live == 'rollout' %}<div class="card done" role="status"><p>{{ _('The urgent update of the cluster runs: its progress is on the Update card.') if (result.rollout or {}).urgent else _('The staged update of the cluster has started: its progress is on the Update card.') }} <a class="btn s" href="{{ '' if page.slug == 'maint' else url_for('show_page', slug='maint') }}#update-system">{{ _('Update') }} &rsaquo;</a></p></div>
{% elif result is not none and result_name == 'sender-action' %}<div class="card done" role="status"><p>{{ result.entry }}: {{ _('added to') if result.action == 'add' else _('taken out again') }} {{ result.target_text|rt }}</p>
{% if result.action == 'add' %}<div class="btns">{{ post('sender-action', _('Undo'), {'value': result.entry, 'list': result.list, 'action': 'remove', 'recipients': result.recipients, 'qid': result.qid}) }}</div>{% endif %}</div>
{% elif result is not none and not result.tests %}<div class="card done"><h2>Result: {{ result_title }}</h2><p class="h">Done.</p>
{% if result.mails is defined and result.mails and result.mails[0].id is defined %}<table class="data"><tr><th>Time</th><th>Sender</th><th>Recipient</th><th>Subject</th><th>Result</th><th></th></tr>
{% for mail in result.mails %}<tr><td>{{ mail.ts }}</td><td>{{ mail.sender }}</td><td>{{ mail.rcpt }}</td><td>{{ mail.subject }}</td><td>{{ mail.action }}</td>
<td><a class="btn" href="{{ url_for('mail_page', mail_id=mail.id) }}">Details</a></td></tr>{% endfor %}</table>
{% elif result.job is defined %}<p>{{ result.count }} mails. {% if result.state == 'done' %}<a class="btn p" href="{{ url_for('export_file', job=result.job) }}">Download ZIP</a>
{% else %}{{ result.note }} <a class="btn" href="{{ url_for('export_file', job=result.job) }}">Download ZIP</a>{% endif %}</p>
{% elif result.text is defined %}{% if result.cut %}<p class="warnbox">Only the first part is shown.
{{ post(result_name, 'Show more', {'id': result.id, 'more': 'yes'}) }}</p>{% endif %}<p class="h">Shown as plain text from {{ result.source }}. Links are not clickable, nothing is loaded.</p>
<pre>{{ result.text }}</pre>{% if result.attachments %}<table class="data"><tr><th>Attachment</th><th>Type</th><th>Size</th></tr>{% for item in result.attachments %}<tr><td>{{ item.name }}</td><td>{{ item.type }}</td>
<td>{{ item.size|filesizeformat }}</td></tr>{% endfor %}</table>{% endif %}
{% else %}{{ show(result) }}{% endif %}</div>{% endif %}
{#- 6.0.0.6.x UX: what needs a hand first, then the state at a glance, the tiles, the last hour; the load table folded below. -#}
{% if tiles %}{% if cve_banner %}<div class="card" role="alert">{% for text in cve_banner %}<p class="err">{{ text }}</p>{% endfor %}</div>{% endif %}
<div id="notices">{% if attention %}<div class="card att-card" id="attention"><h2>{{ _('Needs attention') }} <span class="count">{{ attention|length }}</span></h2><ul class="att">{% for text, slug, anchor, query, raw, ackable in attention %}<li><span class="dot w" aria-hidden="true"></span><span class="att-text">{{ text }}</span>
{%- if slug and anchor in commands %}<a class="btn s" href="{{ notice_href(slug, anchor, query, expert, commands[anchor]) }}" title="{{ pages_by_slug[card_page(slug, anchor)].title|t }} &rarr; {{ (commands[anchor].title|t).split(':')[0] }}"><span class="sr">{{ _('Open') }}: </span>{{ (commands[anchor].title|t).split(':')[0] }} &rsaquo;</a>{% endif %}
{%- if ackable and 'notice-ack' in commands %}<span class="att-do">{% for action, label, hint in (('confirm', _('Confirm'), _('Seen: away for 30 days, back earlier if it changes')), ('hide', _('Hide'), _('Away until you show it again'))) %}<form method="post" action="{{ url_for('run', name='notice-ack') }}" data-stay="notices" data-done="{{ _('Notice confirmed.') if action == 'confirm' else _('Notice hidden.') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="action" value="{{ action }}"><input type="hidden" name="text" value="{{ raw }}"><input type="hidden" name="slug" value="{{ slug }}"><input type="hidden" name="anchor" value="{{ anchor }}"><button class="s" title="{{ hint }}">{{ label }}</button></form>{% endfor %}</span>{% endif %}</li>{% endfor %}</ul></div>
{% elif tiles[0].dot == '' %}<p class="allok" role="status"><span class="dot" aria-hidden="true"></span>{{ _('Nothing needs attention.') }}</p>{% endif %}
{% if notices_done and 'notice-ack' in commands %}<details class="card fold att-done"><summary><h2>{{ _('Confirmed or hidden notices') }} <span class="count">{{ notices_done|length }}</span></h2></summary><ul class="att">
{% for item in notices_done %}<li><span class="att-text">{{ item.text }}</span><span class="pill">{{ _('confirmed until {}').format(item.until) if item.state == 'confirmed' else _('hidden') }}</span>
<form method="post" action="{{ url_for('run', name='notice-ack') }}" data-stay="notices" data-done="{{ _('Notice shown again.') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="action" value="show"><input type="hidden" name="key" value="{{ item.key }}"><button class="s">{{ _('Show again') }}</button></form></li>{% endfor %}</ul></details>{% endif %}</div>{% endif %}
{% if tiles %}<div class="dashgrid">{% endif %}
{% if board_html and 'board' not in dash.hidden %}<div class="card board{{ dash.cls.board }}" style="{{ dash.style.board }}" id="status-board" data-url="{{ url_for('status_board') }}">{{ board_html|safe }}</div>{% endif %}
{% if flow_picture and 'flow' not in dash.hidden %}<div class="card flowcard{{ dash.cls.flow }}" style="{{ dash.style.flow }}">{{ flow_picture|safe }}</div>{% endif %}
{% if tiles %}{% if 'tiles' not in dash.hidden %}<div class="tiles{{ dash.cls.tiles }}" style="{{ dash.style.tiles }}">
{% for t in tiles %}{% set inner %}<b>{{ t.label|t }}</b><div class="v">{% if t.dot is not none %}<span class="dot {{ t.dot }}"></span>{% endif %}{{ t.value }}</div>
{% if t.note %}<div class="note">{{ t.note }}</div>{% endif %}{% endset %}
{% if t.slug and t.anchor in commands %}<a class="tile" href="{{ url_for('show_page', slug=t.slug) }}#{{ t.anchor }}">{{ inner }}</a>
{% elif t.detail %}<details class="tile"><summary>{{ inner }}</summary><p>{{ t.detail }}</p></details>{% else %}<div class="tile">{{ inner }}</div>{% endif %}{% endfor %}</div>{% endif %}
{% if chart and 'chart' not in dash.hidden %}<div class="card{{ dash.cls.chart }}" style="{{ dash.style.chart }}"><h2>{{ _('Last hour per minute') }}</h2><p class="h">{{ chart.summary }}</p>{{ chart.svg|safe }}
<p class="legend"><span class="key m"></span>{{ _('Mails') }} <span class="key s"></span>{{ _('Spam') }} <span class="key v"></span>{{ _('Viruses') }}<span class="span">{{ chart.first }} &ndash; {{ chart.last }}</span></p></div>{% endif %}
{#- The master: its nodes from the last poll of efa-cluster (2026-11-18); every value a node reported escaped. -#}
{% if cluster_health and 'cluster' not in dash.hidden %}{% set ch = cluster_health %}<div class="card clusterhealth{{ dash.cls.cluster }}" style="{{ dash.style.cluster }}" id="dash-cluster">
<h2>{{ _('Cluster') }}</h2><p>{{ _('This host is the master') }}{% if ch.mode == 'ha' %} ({{ _('mode') }} ha){% endif %}.
<span class="h{{ ' w' if ch.stale }}">{{ _('As of {} s ago').format(ch.age) if ch.age is not none else _('No poll of the nodes yet.') }}</span></p>
{% if ch.nodes %}<table class="data"><tr><th>{{ _('Node') }}</th><th>{{ _('Version') }}</th><th>{{ _('Last contact') }}</th><th>{{ _('Behind') }}</th><th>{{ _('Sync') }}</th></tr>
{% for row in ch.nodes %}<tr><td data-label="{{ _('Node') }}">{{ row.name }}{% if row.breakglass is sameas false %} <span class="b">{{ _('Break-glass admin missing') }}</span>{% endif %}</td><td data-label="{{ _('Version') }}">{{ row.version or '–' }}{% if row.platform %} ({{ row.platform }}){% endif %}</td>
<td data-label="{{ _('Last contact') }}">{{ _('{} s ago').format(row.ago) if row.ago is not none else '–' }}</td><td data-label="{{ _('Behind') }}"><span class="{{ 'w' if row.behind }}">{{ row.behind if row.behind is not none else '–' }}</span></td>
<td data-label="{{ _('Sync') }}"><span class="{{ {'error': 'b', 'pending': 'w'}.get(row.sync, '') }}">{{ {'ok': _('ok'), 'pending': _('pending'), 'error': _('error')}.get(row.sync, row.sync) }}</span>{% if row.error %} <span class="h">{{ row.error }}</span>{% endif %}</td></tr>{% endfor %}</table>
{%- else %}<p class="empty">{{ _('No node yet.') }}</p>{% endif %}
{% if ch.mx %}<p><span class="sec-k">{{ _('MX records') }}</span> <span class="{{ '' if ch.mx.ok else 'w' }}">{{ _('ok') if ch.mx.ok else (ch.mx.problems|join('; ') or _('to look at')) }}</span></p>{% endif %}
{% if ch.level %}<p><a class="btn s" href="{{ url_for('show_page', slug='cluster') }}">{{ _('Cluster page') }} &rsaquo;</a></p>{% endif %}</div>{% endif %}
{% if 'load' not in dash.hidden %}<details class="card fold{{ dash.cls.load }}" style="{{ dash.style.load }}" id="load-fold"{% if load_open %} open{% endif %}><summary><h2>{{ _('Load') }}</h2><span class="h">{{ _('CPU, RAM, disks and network: now, 15 min, 24 h') }}</span></summary>
<div id="load-card" data-url="{{ url_for('load_card') }}">{{ load_html|safe }}</div>{% if 'load-set' in commands %}<p><a class="btn s" href="{{ url_for('show_page', slug='maint') }}#load-set">{{ _('Limits and alerts') }} &rsaquo;</a></p>{% endif %}</details>{% endif %}</div>
{#- G7-7: the layout of this login: buttons for keyboard and phone, dragging a row as an extra; "Needs attention" stays on top. -#}
<details class="card fold" id="dash-layout"{% if request.args.get('layout') %} open{% endif %}><summary><h2>{{ _('Customize dashboard') }}</h2><span class="h">{{ _('Order, hide, half width; only for you') }}</span></summary>
<form method="post" action="{{ url_for('dashboard_layout') }}" id="dash-layout-form"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="move" value="">
<ul class="dlay">{% for name in dash.order if name in dash.available %}<li draggable="true" data-block="{{ name }}" data-pos="{{ dash.order.index(name) }}"><span class="dname{{ ' off' if name in dash.hidden }}">{{ dash.labels[name]|t }}{% if name in dash.hidden %} ({{ _('hidden') }}){% endif %}</span>
<button class="s" name="change" value="{{ name }}:up"{% if loop.first %} disabled{% endif %} aria-label="{{ _('Move up') }}: {{ dash.labels[name]|t }}">&uarr;</button><button class="s" name="change" value="{{ name }}:down"{% if loop.last %} disabled{% endif %} aria-label="{{ _('Move down') }}: {{ dash.labels[name]|t }}">&darr;</button>
<button class="s" name="change" value="{{ name }}:{{ 'show' if name in dash.hidden else 'hide' }}">{{ _('Show') if name in dash.hidden else _('Hide') }}</button>
<button class="s" name="change" value="{{ name }}:{{ 'full' if name in dash.half else 'half' }}">{{ _('Full width') if name in dash.half else _('Half width') }}</button></li>{% endfor %}</ul>
<p class="h">{{ _('Needs attention and security warnings always stay on top. You can also drag a row with the mouse.') }}</p>
<button name="change" value="reset">{{ _('Back to the standard layout') }}</button></form></details><script src="{{ url_for('dash_js') }}" defer></script>{% endif %}
{% for key in page.show or [] %}{% if key in values and page.slug != 'flow' %}{% set info = current_info[key] %}<div class="card"><h2>{{ info[0] }}</h2>
{% if info|length == 1 %}{{ show(values[key]) }}
{% elif not values[key] %}<span class="pill">{{ _('none') }}</span>
{% else %}<table>{% for entry in values[key] %}<tr><td>{{ entry }}</td>{% if values[key] is mapping %}<td>{{ show(values[key][entry]) }}</td>{% endif %}
<td>{% if info[1] in commands %}{{ post(info[1], _('Remove'), dict(info[3], action='remove', **{info[2]: entry}), 'd') }}{% endif %}</td></tr>{% endfor %}</table>{% endif %}</div>{% endif %}{% endfor %}
{#- Hans 2026-11-15: one Update card. The versions, what is pending, one button; while an update runs its progress bar, step and
time left (UPDATE_LIVE, renewed by copy.js), afterwards its result. The form is that of update-system. -#}
{% macro update_card() %}{% set u = loaded['update-progress'][1] %}{% set p = u.progress %}{% set ro = u.rollout or {} %}
{%- set active = p.state in ('waiting', 'running', 'rebooting') or ro.state == 'running' %}
{%- set target = (ro.version if ro.state == 'running' else p.to) if active else (u.latest if u.efa_update else '') %}{% set ucmd = commands['update-system'] %}
<div class="card upd" id="update-system"><h2>{{ _('Update') }}{{ info('update-system', help_text('update-system')) }}
<span class="badge{{ ' on' if active }}">{% if ro.state == 'running' %}{{ _('staged rollout') }}{% elif p.state == 'waiting' %}{{ _('waiting') }}{% elif p.state == 'running' %}{{ _('running') }}{% elif p.state == 'rebooting' %}{{ _('restarting') }}
{%- elif u.security_update %}{{ _('Security update') }}{% elif u.efa_update or u.os_pending %}{{ _('Update available') }}{% elif u.last_check %}{{ _('Up to date') }}{% else %}{{ _('not checked yet') }}{% endif %}</span></h2>
<div class="upd-ver"><span><small>{{ _('Installed') }}</small>{{ u.installed or '?' }}</span>{% if target %}<span class="arrow" aria-hidden="true">&rarr;</span><span><small>{{ _('Available') }}</small>{{ target }}</span>{% endif %}</div>
{% if active %}<div id="update-live" data-url="{{ url_for('update_live') }}">{{ update_live_html|safe }}</div>
{% if ro.state == 'running' and not ro.urgent and u.urgent_possible and 'cluster-update-urgent' in commands %}<p class="h upd-urgent">{{ _('A security fix cannot wait for the health windows?') }} <a class="btn" href="{{ url_for('show_page', slug='cluster', view='expert') }}#cluster-update-urgent">{{ _('Update at once (security)') }}</a></p>{% endif %}
<p class="h">{{ _('You can close this page: the result also goes to the admin by mail.') }}{% if p.backup %} {{ _('Backup: {}').format(p.backup) }}{% endif %}</p>
{% else %}<div class="facts">
<div class="fact">eFa-next<b>{% if u.efa_update %}{{ _('{} available').format(u.latest) }}{% elif u.last_check %}{{ _('up to date') }}{% else %}{{ _('not checked yet') }}{% endif %}</b></div>
<div class="fact">{{ _('Operating system') }}<b>{% if u.os_pending %}{{ _('{} updates').format(u.os_pending) }}{% elif u.os_pending == 0 %}{{ _('up to date') }}{% else %}{{ _('not checked yet') }}{% endif %}</b>{% if 'update-pending' in commands %}{{ post('update-pending', _('Show'), {}, 's') }}{% endif %}</div>
<div class="fact">{{ _('Restart needed') }}<b>{{ _('yes') if u.reboot_required else (_('no') if u.reboot_required == false else _('unknown')) }}</b>{% if u.reboot_required and 'reboot' in commands %}<a class="btn" href="{{ url_for('show_page', slug='maint', view='expert') }}#reboot">{{ _('Restart') }}</a>{% endif %}</div>
<div class="fact">{{ _('Last check') }}<b>{{ u.last_check[:16] if u.last_check else _('never') }}</b>{% if 'update-check' in commands %}{{ post('update-check', _('Check now'), {}, 's') }}{% endif %}</div>
<div class="fact">{{ _('Automatic updates') }}<b>{{ {'off': _('Off'), 'notify': _('Check and report only'), 'auto': _('Install by itself')}.get(u.mode, u.mode) }}</b>{% if 'autoupdate-set' in commands %}<a class="btn" href="{{ url_for('show_page', slug='maint', view='expert') }}#autoupdate-set">{{ _('Adjust') }}</a>{% endif %}</div></div>
{% set held = u.os_held %}{% if held %}<p class="warnbox upd-held" role="status"><b>{{ _('Held back') }}</b>: {{ _('dnf cannot resolve their dependencies now; the next update tries again.') }}
{% for h in held %}{{ ', ' if not loop.first }}{{ h.package }}{% if h.security %} <span class="badge bad">{{ _('security update') }}</span>{% endif %}{% if h.efa %} <span class="badge">{{ _('needed by eFa-next') }}</span>{% endif %}{% endfor %}</p>{% endif %}
{% if u.urgent_possible and 'cluster-update-urgent' in commands %}<p class="{{ 'warnbox' if u.security_update else 'h' }} upd-urgent"><b>{{ _('Urgent update') }}</b>: {{ _('eFa-next {} at once on all members, one after the other and the master last, without health window. A member that is not healthy gets its version back and stops the rollout.').format(u.latest) }}
<a class="btn{{ ' p' if u.security_update }}" href="{{ url_for('show_page', slug='cluster', view='expert') }}#cluster-update-urgent">{{ _('Update at once (security)') }}</a></p>{% endif %}
{% if ro.state in ('done', 'stopped') %}<div class="last {{ 'ok' if ro.state == 'done' else 'bad' }}" role="status"><b>{{ _('Urgent update of the cluster') if ro.urgent else _('Staged update of the cluster') }}{% if ro.since_text %} {{ ro.since_text }}{% endif %}</b> &middot;
{% if ro.state == 'done' %}{{ _('done on all {} members').format(ro.count) }}{% else %}{{ _('stopped at {}').format(_('this master') if ro.current == 'master' else ro.current) }}{% if ro.reason %}: {{ ro.reason|rt }}{% endif %}{% endif %}</div>{% endif %}
{% if p.state in ('done', 'failed') %}<div class="last {{ 'ok' if p.state == 'done' else 'bad' }}" role="status"><b>{{ _('Last update') }}: {{ (p.finished or '')[:16] }}{% if p.took %} ({{ _('{} min').format(((p.took + 59) // 60)|int) }}){% endif %}</b> &middot; {{ (p.result or '')|rt }}
{%- if p.state == 'done' and u.rollback and 'update-rollback' in commands %} <a class="btn" href="#update-rollback">{{ _('Back to the version before') }}</a>{% endif %}</div>{% endif %}
<p class="h">{{ _('Installs eFa-next and the operating system packages in one go. A backup comes first; if the health check fails, eFa-next goes back by itself. Operating system updates cannot be rolled back automatically.') }}</p>
<form method="post" action="{{ url_for('run', name='update-system') }}"><input type="hidden" name="csrf" value="{{ csrf }}">
{% for arg in ucmd.args if arg.web is not sameas false %}{{ field('update-system', arg) }}{% endfor %}
<div class="btns"><button class="p">{{ _('Update now') }}</button></div></form>{% endif %}
{% set lok, lout = loaded.get('update-status', (False, {})) %}{% if lok and lout.log %}<details class="help"><summary>{{ _('Full log') }}</summary><pre class="upd-log">{{ lout.log|join('\n') }}</pre></details>{% endif %}
</div>{% endmacro %}
{#- 6.0.0.6.6 (Hans 2026-11-18: "der upgradeprozess muss wesentlich einfacher und autonomer via dashboard laufen"): the EL10
    upgrade as one guided card over the steps of efactl. One button prepares and checks (preupgrade, which runs the preflight
    first), the card then says whether it can run and if not why, the start asks the same confirmations as before (efactl
    checks them again), and a bar follows the steps, over the restarts. Every form asks for the password like the command. -#}
{% macro ru_reauth(id) %}{% if reauth_left() >= 60 %}<p class="h reauth-ok">{{ _('Your password still counts for {} minutes: no new entry needed.').format((reauth_left() // 60)|int) }}</p>
{% elif session.get('sso') %}{{ sso_stepup() }}{% else %}<div class="row"><label for="{{ id }}-reauth">{{ _('Your password, to confirm') }}</label><input type="password" id="{{ id }}-reauth" name="reauth" autocomplete="current-password" required></div>
<div class="row"><label for="{{ id }}-code">{{ _('2FA code') }}</label><input type="text" id="{{ id }}-code" name="reauth_code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" class="otp"></div>{% endif %}{% endmacro %}
{% macro ru_form(id, action, label, cls='p', confirm='') %}<form method="post" action="{{ url_for('run', name='release-upgrade') }}" class="ruform"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="action" value="{{ action }}">
{{ caller() if caller else '' }}{{ ru_reauth(id) }}<div class="btns"><button class="{{ cls }}"{% if confirm %} data-confirm="{{ confirm }}"{% endif %}>{{ label }}</button></div></form>{% endmacro %}
{% macro ru_card() %}{% set rok, rout = loaded['release-upgrade-status'] %}{% set v = ru_view(rout if rok else {}) %}
{%- set badge = {'check': _('not prepared'), 'checking': _('checking'), 'ready': _('possible'), 'blocked': _('not possible yet'), 'running': _('running'),
                 'checks_failed': _('checks failed'), 'done': _('done'), 'accepted': _('done, accepted'), 'failed': _('stopped')}[v.phase] %}
<div class="card upd ru" id="release-upgrade-guide"><h2>{{ _('Upgrade to EL10') }}{{ info('release-upgrade', help_text('release-upgrade')) }}<span class="badge{{ ' on' if v.phase in ('checking', 'running', 'ready', 'done') }}">{{ badge }}</span></h2>
{% if not rok %}<p class="err">{{ rout.error }}</p>
{% elif v.phase in ('checking', 'running') %}<div id="ru-live" data-url="{{ url_for('ru_live') }}">{{ ru_live_view(rout)|safe }}</div>
  {% if v.abortable %}<details class="cfold"><summary>{{ _('Abort (only before the upgrade itself starts)') }}</summary>{% call ru_form('ru-abort', 'abort', _('Abort'), 'd') %}{% endcall %}</details>{% endif %}
{% elif v.phase == 'ready' %}<p class="ok-box" role="status"><b>{{ _('The upgrade is possible.') }}</b> {{ _('Checked {}.').format(v.checked) if v.checked }}</p>
  <ul class="ru-facts"><li>{{ _('About 30 to 60 minutes without mail: new mail gets 421 and is sent again later.') }}</li><li>{{ _('Several restarts.') }}</li>
  <li class="bad">{{ _('No way back: the upgrade to EL10 cannot be undone, only a VM snapshot of this host leads back.') }}</li></ul>
  {% call ru_form('ru-start', 'start', _('Start the upgrade now'), 'd', _('Start the upgrade to EL10 now?')) %}
  <div class="row ru-tick"><label class="tick"><input type="checkbox" name="snapshot" value="yes" required> {{ _('A VM snapshot of this host exists, taken right now') }}</label></div>
  <div class="row"><label for="ru-host">{{ _('Host name of this system, typed to confirm the start') }}</label><input type="text" id="ru-host" name="hostname" required autocomplete="off" spellcheck="false"></div>
  <details class="cfold"><summary>{{ _('Start without a backup (only with the VM snapshot)') }}</summary><p class="warnbox">{{ _('Empty (the default): an encrypted backup goes to every external backup target first. With the sentence the start leaves the backup out: then the VM snapshot is the only way back.') }}</p>
  <div class="row"><label for="ru-nobackup">{{ _('Only to start without a backup: type "without backup, snapshot only"') }}</label><input type="text" id="ru-nobackup" name="no_backup" autocomplete="off"></div></details>
  {% endcall %}
  <details class="cfold"><summary>{{ _('Check again') }}</summary>{% call ru_form('ru-again', 'preupgrade', _('Check again')) %}{% endcall %}</details>
{% elif v.phase == 'checks_failed' %}<p class="err" role="alert"><b>{{ _('The upgrade ran, but checks after it failed. Mail is still refused (421).') }}</b></p>
  <ul class="ru-reasons">{% for text in v.failed or v.reasons %}<li>{{ text }}</li>{% endfor %}</ul>
  {% call ru_form('ru-recheck', 'recheck', _('Run the checks again')) %}{% endcall %}
  <details class="cfold"><summary>{{ _('Accept as it is and take mail again') }}</summary>{% call ru_form('ru-accept', 'accept', _('Accept'), 'd', _('Accept the failed checks and take mail again?')) %}
  <div class="row"><label for="ru-reason">{{ _('Reason (goes to the audit log)') }}</label><input type="text" id="ru-reason" name="reason" required minlength="3" maxlength="300"></div>{% endcall %}</details>
{% elif v.phase in ('done', 'accepted') %}<p class="ok-box" role="status"><b>{{ _('This host runs EL10.') }}</b>{% if v.phase == 'accepted' %} {{ _('Failed checks were accepted; they stay in the audit log.') }}{% endif %}</p>
{% else %}
  {% if v.phase == 'blocked' %}<p class="err" role="alert"><b>{{ _('The upgrade is not possible yet.') }}</b> {{ _('Fix these points, then check again:') }}</p>
  <ul class="ru-reasons">{% for text in v.reasons %}<li>{{ text }}</li>{% else %}<li>{{ _('The check did not pass; the log below says why.') }}</li>{% endfor %}</ul>
  {% elif v.phase == 'failed' %}<p class="err" role="alert"><b>{{ _('The last step stopped.') }}</b> {{ v.error }}</p>
  <p class="h">{{ _('If the upgrade itself had started, look at the console of the host; the VM snapshot is the way back.') }}</p>
  {% else %}<p>{{ _('Checks whether this host can move to AlmaLinux or RHEL 10, and prepares it.') }}</p>
  <p class="h">{{ _('For this it installs the upgrade tool (ELevate and leapp) and the EL10 package source. Mail runs as usual; nothing is switched yet.') }}</p>
  {% if v.stale %}<p class="warnbox">{{ _('The last check is older than {} hours: check again.').format(ru_hours) }}</p>{% endif %}{% endif %}
  {% call ru_form('ru-check', 'preupgrade', _('Check again') if v.phase in ('blocked', 'failed') or v.stale else _('Prepare and check the upgrade')) %}{% endcall %}
{% endif %}
{% if rok and v.log %}<details class="help"><summary>{{ _('Log') }}</summary><pre class="upd-log">{{ v.log|join('\n') }}</pre></details>{% endif %}
</div>{% endmacro %}
{#- 6.0.0.6.6 (Hans 2026-11-18: the first 2FA setup was unclear, the QR code only came after Apply, with a password and an
    empty code field that a first setup does not need): without 2FA the card says what comes, one step at a time; one button
    shows the QR code, and the page with the code asks for the first code of the app right there. -#}
{% macro totp_first_card() %}<div class="card totpfirst" id="totp-setup"><h2>{{ _('Set up 2FA in two steps') }}{{ info('totp-setup', help_text('totp-setup')) }}</h2>
<ol class="tsteps"><li><b>{{ _('Have an authenticator app ready.') }}</b> {{ _('Any app for one-time codes (TOTP) on your phone or in your password manager.') }}</li>
<li><b>{{ _('Show the QR code and scan it.') }}</b> {{ _('Then type the six-digit code the app shows; that switches 2FA on.') }}</li></ol>
<form method="post" action="{{ url_for('run', name='totp-setup') }}"><input type="hidden" name="csrf" value="{{ csrf }}">
{#- 6.0.0.6.6: the first app only with the password too (efactl totp-setup): a taken-over session cannot bind an app of its own. -#}
<div class="row"><label for="totp-first-reauth">{{ _('Your password') }}</label><input type="password" id="totp-first-reauth" name="reauth" autocomplete="current-password"></div>
<div class="btns"><button class="p">{{ _('Show the QR code') }}</button></div></form>
{% if 'totp-confirm' in commands %}<details class="cfold" id="totp-confirm"><summary>{{ _('Already scanned? Switch on with the code') }}</summary>
<form method="post" action="{{ url_for('run', name='totp-confirm') }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<div class="row"><label for="totp-first-code">{{ _('Code of the app (6 digits)') }}</label><input type="text" id="totp-first-code" name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required class="otp"></div>
<div class="btns"><button class="p">{{ _('Switch 2FA on') }}</button></div></form></details>{% endif %}</div>{% endmacro %}
{% macro card(name) %}{% set cmd = commands[name] %}
{#- subject-get only fills the form of subject-set. The history is part of the record list. -#}
{% set totp_known = loaded.get('totp-status') %}{% set totp_first = totp_known and totp_known[0] and not totp_known[1].get('active') %}
{% if name == 'update-system' and update_live_html %}{{ update_card() }}
{%- elif name == 'totp-setup' and totp_first %}{{ totp_first_card() }}
{%- elif name == 'totp-confirm' and totp_first and 'totp-setup' in commands %}
{%- elif name not in hidden_cards and name not in merged %}<div class="card" id="{{ name }}">
{%- set status = status_of_card(name) if status_of_card(name) in loaded else None %}
{#- One title per card (that of its status, else that of the command, without its tail such as ": switch"), its (i) and the first sentence of its help. -#}
{%- set help = help_text(name) %}{% set title = strip_prefix(short_title(commands[status].title if status else cmd.title)|t) %}
{%- if status %}{% set sok, sout = loaded[status] %}<h2>{{ title }}{{ info(name, help) }}{% if sok and badge(sout) is not none %}{{ toggle(name, cmd, badge(sout)) }}{% endif %}</h2>
  {% if sok %}{% if status == 'blocklist-show' %}{{ blocklist_table(sout) }}{% elif status == 'security-status' and expert %}{{ sec_findings(sout) }}{% elif expert %}{{ show(without_badge(sout)) }}{% else %}{% for text in warnings_of(loaded[status]) %}<p class="warnbox" role="alert">{{ text|rt }}</p>{% endfor %}{% endif %}{% else %}<p class="err">{{ sout.error }}</p>{% endif %}
{%- else %}<h2>{{ title }}{{ info(name, help) }}</h2>{% endif %}
{% if not help and page.notes and name in page.notes %}{% if page.notes[name]|length <= note_short %}<p class="h">{{ page.notes[name]|t }}</p>
{% else %}<details class="help"><summary>{{ _('Help') }}</summary><p>{{ page.notes[name]|t }}</p></details>{% endif %}{% endif %}
{% if name == 'api-set' %}<p class="h">{{ _('Prometheus reads {} with the header Authorization: Bearer and a token of a user who may read the settings of the whole system.').format(request.host_url ~ 'metrics') }}</p>{% endif %}
{% if name == 'api-status' and page.slug == 'export' %}{% set aok, aout = loaded[name] %}<p class="h">Prometheus reads <code>{{ request.host_url }}metrics</code> with the header
Authorization: Bearer &lt;token&gt;. The token belongs to a user who may read the settings of the whole system.</p>
<p>REST API: <span class="badge{{ ' on' if aok and aout.api }}">{{ 'On' if aok and aout.api else 'Off' }}</span> Turn it on and make the token on the page Users.</p>
{% else %}
{% if name == 'maillog-search' %}{{ mailui() }}<div class="btns logtools"><button type="button" id="live-open">{{ _('Live log') }}</button>{% if page.slug == 'log' and 'message-search' in commands %}{{ advanced_search_link() }}{% endif %}</div>
{%- set lt = {'columns': {'ts': _('Time'), 'sender': _('Sender'), 'rcpt': _('Recipient'), 'subject': _('Subject'), 'action': _('Result'), 'auth': _('Checks'), 'score': _('Score'),
              'ip': _('IP address'), 'qid': _('Queue ID')}, 'now': _('just now'), 'failed': _('Live log not available, log in again if needed.'), 'pause': _('Pause'),
              'resume': _('Resume'), 'none_match': _('No mail matches the filters.'), 'none_yet': _('No mail yet.')} %}
<dialog id="live-log" data-url="{{ url_for('maillog_live') }}" data-texts='{{ lt|tojson }}' aria-labelledby="live-title"><div class="live-head"><h2 id="live-title">{{ _('Live log') }}</h2><span id="live-count" aria-live="polite"></span>
<button type="button" id="live-pause" aria-pressed="false">{{ _('Pause') }}</button><button type="button" id="live-reset">{{ _('Reset filters') }}</button><button type="button" id="live-close">{{ _('Close') }}</button></div>
<div class="live-filters"><input type="text" id="live-domain" placeholder="{{ _('Domain') }}" aria-label="{{ _('Domain') }}"><input type="text" id="live-email" placeholder="{{ _('Email address') }}" aria-label="{{ _('Email address') }}">
<select id="live-action" aria-label="{{ _('Result') }}"><option value="">{{ _('Result') }}: {{ _('all') }}</option>{% for option in ('no action', 'add header', 'rewrite subject', 'greylist', 'soft reject', 'reject', 'virus') %}<option>{{ option }}</option>{% endfor %}</select>
{% for check in ('spf', 'dkim', 'dmarc') %}<select id="live-{{ check }}" aria-label="{{ check|upper }}"><option value="">{{ check|upper }}: {{ _('all') }}</option>{% for option in ('pass', 'fail', 'softfail', 'neutral', 'none', 'temperror', 'permerror') %}<option>{{ option }}</option>{% endfor %}</select>{% endfor %}
<input type="text" id="live-search" placeholder="{{ _('Search') }}" aria-label="{{ _('Search') }}"></div>
<div class="live-table"><table class="log"><thead><tr><th>{{ _('Time') }}</th><th>{{ _('Sender') }}</th><th>{{ _('Recipient') }}</th><th class="subj">{{ _('Subject') }}</th><th>{{ _('Result') }}</th><th>{{ _('Checks') }}</th><th>{{ _('Score') }}</th><th>{{ _('IP address') }}</th><th class="opt">{{ _('Queue ID') }}</th></tr></thead><tbody id="live-rows"></tbody></table></div>
</dialog><script src="{{ url_for('live_js') }}"></script>{% endif %}
{% if name == 'dkim-check' %}{% set ok, output = loaded[name] %}{% if not ok %}<p class="err">{{ output.error }}</p>
  {% elif output.warnings or output.notes %}{{ show(output.warnings + output.notes) }}{% else %}<p class="h">No problems found.</p>{% endif %}
{% elif name == 'arc-show' %}{% set ok, output = loaded[name] %}{% if not ok %}<p class="err">{{ output.error }}</p>
  {% elif output.arc_domains %}<table class="data"><tr><th>Domain</th><th>Active</th><th>From</th><th>Key</th><th>Selector</th><th>Size</th><th>DNS record</th><th></th></tr>
  {% for row in output.arc_domains %}<tr><td>{{ row.domain }}</td><td>{{ show(row.active) }}</td><td>{{ row.settings_from }}</td><td>{{ option_text.get(row.key, row.key) }}</td><td>{{ row.selector }}</td><td>{{ row.bits or '' }}</td>
  <td>{% if row.dns %}{{ copybox('arc-' ~ loop.index, row.selector ~ '._domainkey.' ~ row.domain ~ '. IN TXT ' ~ row.dns) }}{% endif %}{% if row.note %}<p class="h">{{ row.note }}</p>{% endif %}</td>
  <td><a class="btn" href="{{ url_for('show_page', slug='dkim', domain=row.domain, key='dkim' if row.has_dkim_rsa else 'own') }}#arc-set">Change</a></td></tr>{% endfor %}</table>
  {% else %}<span class="pill">{{ _('none') }}</span>{% endif %}
{% elif name == 'dmarc-record-show' %}{% set ok, output = loaded[name] %}{% if not ok %}<p class="err">{{ output.error }}</p>
  {% elif output.dmarc_records %}{% for item in output.dmarc_records %}{% set outer = loop.index %}<h3>{{ item.domain }}</h3>
  <p class="h">Name: {{ item.name }}</p>{{ copybox('dmarc-' ~ outer, item.record) }}
  {% for auth in item.authorization %}<p class="h">Reports go to another domain. It must publish this record: {{ auth }} IN TXT "v=DMARC1"</p>{% endfor %}
  {% if item.ruf %}<p class="warnbox">{{ ruf_warning }}</p>{% endif %}
  <table class="data"><tr><th>Saved</th><th>By</th><th>Record</th><th></th></tr>{% for version in item.history %}<tr><td>{{ version.when }}</td><td>{{ version.who }}</td>
  <td>{{ copybox('dmarc-' ~ outer ~ '-' ~ loop.index, version.record) }}</td>
  <td><a class="btn" href="{{ url_for('show_page', slug='dkim', domain=item.domain, ruf_enable='on' if version.fields.ruf else 'off', **version.fields) }}#dmarc-record-set">Into form</a></td></tr>{% endfor %}</table>{% endfor %}
  {% else %}<span class="pill">{{ _('none') }}</span>{% endif %}
{% elif name == 'sender-list' %}{% set ok, output = loaded[name] %}{% if not ok %}<p class="err">{{ output.error }}</p>{% else %}{{ mailui() }}
  {%- set titles = {'allow': _('Allowed senders'), 'block': _('Blocked senders'), 'rules': _('Sender rules')} %}
  <div class="tiles">{% for list in ('allow', 'block', 'rules') %}<div class="tile"><b>{{ titles[list] }}</b>
  <div class="v">{{ output[list]|length }}</div><div class="btns"><input type="text" id="quick-{{ list }}" placeholder="{{ _('Search') }}" aria-label="{{ _('Search') }}: {{ titles[list] }}"><button type="button" class="p" data-manage="{{ list }}">{{ _('Manage') }}</button></div></div>{% endfor %}</div>
  {%- set st = {'titles': titles, 'types': {'address': _('address'), 'domain': _('domain'), 'IP': 'IP', 'pattern': _('pattern')}, 'select': _('Select'), 'allow': _('Allow'), 'block': _('Block'),
                'for_': _('for'), 'to_allow': _('To allow list'), 'to_block': _('To block list'), 'remove': _('Remove'), 'none': _('No entry matches.'),
                'info': _('{count} entries, page {page} of {pages}'), 'remove_q': _('Remove these senders?'), 'add_q': _('Add these senders?'),
                'removed': _('Removed: {list}'), 'added': _('Added: {list}'), 'skipped': _('Already in the list: {list}'),
                'moved_allow': _('Moved to the allow list: {entry}'), 'moved_block': _('Moved to the block list: {entry}'), 'failed': _('That did not work.')} %}
  <dialog id="sender-box" class="popup" data-url="{{ url_for('senders_data') }}" data-run="{{ url_for('run', name='') }}" data-csrf="{{ csrf }}" data-texts='{{ st|tojson }}' aria-labelledby="sender-title"><div class="live-head"><h2 id="sender-title"></h2><span id="sender-info" aria-live="polite"></span>
  <button type="button" id="sender-export">{{ _('Export CSV') }}</button><label class="btn" for="sender-import">{{ _('Import CSV') }}</label><input type="file" id="sender-import" accept=".csv,text/csv" hidden><button type="button" id="sender-close">{{ _('Close') }}</button></div>
  <div class="live-filters"><input type="text" id="sender-search" placeholder="{{ _('Search') }}" aria-label="{{ _('Search') }}"><button type="button" class="d" id="sender-remove">{{ _('Remove selected') }}</button></div>
  <p id="sender-note" role="status" aria-live="polite" hidden></p>
  <div class="live-filters" id="sender-add-box"><textarea id="sender-new" rows="2" placeholder="{{ _('Add one or several: sender@example.org example.org 192.0.2.1') }}" aria-label="{{ _('New senders') }}"></textarea><input type="text" id="sender-comment" placeholder="{{ _('Comment, optional') }}" aria-label="{{ _('Comment') }}"><button type="button" class="p" id="sender-add">{{ _('Add') }}</button></div>
  <div class="live-table"><table class="log"><thead><tr><th><span class="sr">{{ _('Select') }}</span></th><th data-sort="entry">{{ _('Entry') }}</th><th data-sort="type">{{ _('Type') }}</th><th data-sort="comment">{{ _('Comment') }}</th><th data-sort="added">{{ _('Added') }}</th><th>{{ _('Scope') }}</th><th><span class="sr">{{ _('Actions') }}</span></th></tr></thead><tbody id="sender-rows"></tbody></table></div>
  <div class="btns"><button type="button" id="sender-prev">{{ _('Previous') }}</button><button type="button" id="sender-next">{{ _('Next') }}</button></div></dialog><script src="{{ url_for('senders_js') }}"></script>{% endif %}
{% elif name == 'relay-networks-list' %}{% set ok, output = loaded[name] %}{% if not ok %}<p class="err">{{ output.error }}</p>{% else %}
  <table class="data"><tr><th>Network</th><th>Type</th><th>Description</th><th>State</th><th></th></tr>{% for row in output.networks %}<tr><td>{{ row.network }}</td><td><span class="pill">{{ row.family }}</span></td><td>{{ row.description }}</td>
  <td><span class="pill{{ ' g' if row.state == 'active' else ' w' }}">{{ row.state }}</span></td><td>{% if not row.locked and row.state != 'to remove' %}{{ post('relay-networks-remove', 'Remove', {'network': row.network}, 'd') }}{% endif %}</td></tr>{% endfor %}</table>
  {% for warning in output.warnings %}<p class="warnbox">{{ warning }}</p>{% endfor %}{% if output.unknown %}<p class="err">mynetworks holds entries eFa-next cannot read: {{ output.unknown|join(' ') }}</p>{% endif %}
  {% if output.pending %}<div class="warnbox"><b>Not active yet.</b> Added: {{ output.added|join(', ') or 'none' }}. Removed: {{ output.removed|join(', ') or 'none' }}.</div>
  <form method="post" action="{{ url_for('run', name='relay-networks-apply') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><div class="row"><label for="relay-confirm">Type yes to confirm</label><input type="text" id="relay-confirm" name="confirm" required></div><div class="btns"><button class="p">Apply</button></div></form>
  <div class="btns">{{ post('relay-networks-discard', 'Discard changes', {}) }}</div>{% endif %}{% endif %}
{% elif name == 'firewall-test' %}{% if result and result.tests %}<table class="data"><tr><th>Test</th><th>Result</th><th>ms</th><th>Hint</th></tr>{% for row in result.tests %}<tr><td>{{ row.test }}</td>
  <td><span class="pill{{ ' g' if row.result == 'ok' else ' w' }}">{{ row.result }}</span></td><td>{{ row.ms }}</td><td>{{ row.hint }}</td></tr>{% endfor %}</table>{% if result.outside_check %}<p class="h">{{ result.outside_check }}</p>{% endif %}{{ copybox('fwtest-text', result.text) }}{% endif %}
  <form method="post" action="{{ url_for('run', name=name) }}"><input type="hidden" name="csrf" value="{{ csrf }}">{% for arg in cmd.args %}{{ field(name, arg) }}{% endfor %}<div class="btns"><button class="p">Run</button></div></form>
{% elif name == 'dkim-export' %}{% set domains = values['export_domains'] or [] %}
  {% if domains %}<table>{% for domain in domains %}<tr><td>{{ domain }}</td>
  <td><a class="btn" href="{{ url_for('export_dkim', domain=domain) }}">Export</a></td></tr>{% endfor %}</table>
  <div class="btns"><a class="btn p" href="{{ url_for('export_dkim') }}">Export all</a></div>
  {% else %}<p class="h">{{ _('No DKIM keys yet: generate them above.') }}</p>{% endif %}
{% elif name in loaded %}{% set ok, output = loaded[name] %}
  {% if not ok %}<p class="err">{{ output.error }}</p>
  {% elif name == 'release-upgrade-status' %}<table class="stack"><tr><th>{{ _('State') }}</th><td><span class="badge">{{ output.state }}</span></td></tr>
  {% if output.request %}<tr><th>{{ _('Step waiting') }}</th><td>{{ output.request }}</td></tr>{% endif %}
  <tr><th>{{ _('Updated') }}</th><td>{{ output.updated or _('not yet') }}</td></tr>
  <tr><th>{{ _('Last message') }}</th><td>{{ (output.log or [_('none')])[-1] }}</td></tr></table>
  {% if output.error %}<p class="err" role="alert">{{ output.error }}</p>{% endif %}{% for text in output.warnings or [] %}<p class="warnbox" role="alert">{{ text }}</p>{% endfor %}
  <details class="help"><summary>{{ _('Details') }}</summary>{{ show(output) }}</details>
  {% elif name == 'uq-list' %}{% for node in output.unreachable or [] %}<p class="warnbox" role="status">{{ _('Not reachable now, so its held mail is missing here:') }} {{ node }}</p>{% endfor %}{% if output.mails %}<div class="tablewrap"><table class="log quar"><thead><tr><th>{{ _('Time') }}</th><th>{{ _('Sender') }}</th><th>{{ _('Recipient') }}</th><th>{{ _('Subject') }}</th><th>{{ _('Score') }}</th><th><span class="sr">{{ _('Actions') }}</span></th></tr></thead><tbody>
    {% for row in output.mails %}{% set may_release = not row.malware or session.get('role', 'super') == 'super' %}<tr><td class="nw" data-label="{{ _('Time') }}"><time title="{{ row.ts }}">{{ row.ts|ago }}</time></td>
    <td class="cut" data-label="{{ _('Sender') }}" title="{{ row.sender }}">{{ row.sender }}</td><td class="cut" data-label="{{ _('Recipient') }}" title="{{ row.rcpt }}">{{ row.rcpt }}</td>
    <td class="cut subj" data-label="{{ _('Subject') }}" title="{{ row.subject }}">{{ row.subject }}</td>
    <td class="nw" data-label="{{ _('Score') }}">{{ '%.1f'|format(row.score) if row.score is number else row.score }}{% if row.malware %} <span class="st b">{{ _('virus') }}</span>{% endif %}{% if row.state == 'requested' %} <span class="st w">{{ _('asked') }}</span>{% endif %}</td>
    <td class="acts"><span class="icons">{% if may_release %}{{ iconpost('uq-release', '✓', _('Release'), {'id': row.id}) }}{% endif %}{{ iconpost('uq-show', '☰', _('Headers'), {'id': row.id}) }}</span>
    <details class="rowmenu"><summary title="{{ _('More actions') }}"><span aria-hidden="true">…</span><span class="sr">{{ _('More actions') }}</span></summary><div class="menulist">
    {%- if may_release %}{{ post('uq-release', _('Release'), {'id': row.id}, 'p') }}{% endif %}{{ post('uq-show', _('Headers'), {'id': row.id}) }}{% if 'uq-content' in commands %}{{ post('uq-content', _('Text'), {'id': row.id}) }}{% endif %}
    {%- if row.state != 'requested' %}{{ post('uq-request', _('Ask an admin'), {'id': row.id}) }}{% endif %}{{ post('uq-sender', _('Allow sender'), {'id': row.id, 'list': 'allow'}) }}{{ post('uq-sender', _('Block sender'), {'id': row.id, 'list': 'block'}) }}</div></details></td></tr>{% endfor %}</tbody></table></div>
    {% else %}<p class="empty">{{ _('Nothing held.') }}</p>{% endif %}
  {% elif name == 'threat-status' and output.alerts is sequence %}<p class="h">{{ _('Last check') }}: {{ output.checked|when if output.checked else _('not yet') }}</p>
    {% for item in threat_items(output.alerts, commands, session.get('role', 'super')) %}<p class="{{ 'err' if item.level == 'alert' else 'warnbox' }}">{{ item.name }}: {{ item.line }}{% if item.since %} ({{ _('since') }} {{ item.since }}){% endif %}</p>
    {% else %}<p><span class="dot"></span>{{ _('No attack and no problem found.') }}</p>{% endfor %}
  {% elif name == 'ssh-root-status' %}{% for warning in output.warnings %}<p class="warnbox">{{ warning }}</p>{% endfor %}
    <p>PermitRootLogin: {{ output.ssh_root_login }}</p>{% if output.ssh_admins %}<p>Can take over: {{ output.ssh_admins|join(', ') }}</p>{% endif %}
    {% for user, why in output.ssh_refused.items() %}<p class="h">{{ user }}: {{ why }}</p>{% endfor %}
  {% elif name in ('standards-show', 'standards-check') and output.standards is mapping %}<p class="h">{{ _('Checked') }}: {{ output.checked }}</p>
    <table class="stack"><tr><th>{{ _('Standard') }}</th><th>{{ _('Result') }}</th><th>{{ _('Findings') }}</th></tr>{% for sid, item in output.standards.items() %}
    <tr><td><b>{{ item.title }}</b><br><small>{{ item.version }}{% if not item.verified %} · {{ _('not verified against the current text') }}{% endif %}</small></td>
    <td><span class="pill">{{ {'fulfilled': _('fulfilled'), 'over': _('over-fulfilled'), 'alternative': _('fulfilled through a stronger or equal standard'), 'needs': _('needs DNS records or a mailbox'), 'not': _('not fulfilled')}[item.status] }}</span>{% if sid in output.selected %} <small>{{ _('chosen') }}</small>{% endif %}</td>
    <td>{% for row in item.rows if row.status in ('not', 'needs', 'alternative') %}<div><b>{{ row.setting }}</b>: {{ row.now }} &rarr; {{ row.wanted }}<br><small>{{ row.why }}</small></div>{% else %}{{ _('nothing open') }}{% endfor %}</td></tr>{% endfor %}</table>
  {% elif name == 'clam-source-status' and output.sources is sequence %}
    <table class="clam stack"><colgroup><col class="state"><col><col class="files"><col class="acc"></colgroup>
    <tr><th>{{ _('State') }}</th><th>{{ _('Source') }}</th><th>{{ _('Files') }}</th><th>{{ _('Accepted') }}</th></tr>
    {% for row in output.sources %}<tr><td>{{ clamswitch(row) }}</td><td data-label="{{ _('Source') }}"><b>{{ row.name }}</b>{% if row.terms_url.startswith('https://') %} <a class="chip" href="{{ row.terms_url }}" target="_blank" rel="noopener noreferrer">{{ _('Terms of use') }}</a>{% else %} · {{ _('no published terms') }}{% endif %}<br><small>{{ row.terms }}</small>
    {%- if row.needs_id and row.terms_accepted and 'clam-source-set' in commands and row.cluster != 'client' %}<form method="post" action="{{ url_for('run', name='clam-source-set') }}" class="clamid"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="source" value="{{ row.source }}"><input type="hidden" name="mode" value="on"><input type="hidden" name="accept_terms" value="">
    <label>{{ _('Account ID (SecuriteInfo)') }} <input type="password" name="id" autocomplete="off" spellcheck="false" maxlength="200" placeholder="{{ _('empty keeps it') if row.id_set else '' }}"{% if not row.id_set and not row.urls %} required{% endif %}></label>
    <span class="badge{{ ' on' if row.id_set }}">{{ _('stored') if row.id_set else _('not set') }}</span> <button>{{ _('Save') if row.active else _('Save and turn on') }}</button>
    {%- if row.id_set and not row.active and 'secret-remove' in commands %} <button class="s" formaction="{{ url_for('run', name='secret-remove') }}" formnovalidate name="target" value="clam-source-set id {{ row.source }}">{{ _('Remove') }}</button>{% endif %}</form>{% endif %}
    {#- 6.0.0.6: the tier in effect and the pasted DatabaseCustomURL lines. They hold the key: the page shows only how many. -#}
    {%- if row.cluster == 'client' %}
    {#- 6.0.0.6: a cluster node never asks SecuriteInfo and keeps no key: the master sets tier and URLs and hands on the files. -#}
    <p class="clamsi"><small>{% if row.waiting %}<span class="pill">{{ _('waiting for the master') }}</span>{% elif row.received %}{{ _('Signatures from the master, last received') }} {{ row.received }}{% endif %}
    &middot; {{ _('Account tier and URLs are set on the master.') }}</small></p>
    {%- elif row.tiers %}{% set tier = (row.tiers|selectattr(0, 'equalto', row.tier)|list or row.tiers)[0] %}
    <p class="clamsi"><small>{{ _('Account tier in effect') }}: <b>{{ tier[1] }}</b> &middot; {{ _('at most one download every %(minutes)s minutes, at most %(rate)s kB/s')|format(minutes=tier[2], rate=tier[3]) }} &middot; {{ _('%(count)s URLs stored')|format(count=row.urls) if row.urls else _('no URLs stored') }}{% if row.last_contact %} &middot; {{ _('last asked') }} {{ row.last_contact }}{% endif %}</small></p>
    {%- if 'clam-securiteinfo-set' in commands %}<form method="post" action="{{ url_for('run', name='clam-securiteinfo-set') }}" class="clamsi"><input type="hidden" name="csrf" value="{{ csrf }}">
    <span class="lb"><label for="clam-si-tier">{{ _('SecuriteInfo account tier') }}</label></span> <select id="clam-si-tier" name="tier">{% for key, name, minutes, rate in row.tiers %}<option value="{{ key }}"{% if key == tier[0] %} selected{% endif %}>{{ name }}</option>{% endfor %}</select>
    <span class="lb"><label for="clam-si-urls">{{ _('DatabaseCustomURL lines of SecuriteInfo') }}</label>{{ info('clam-si-urls', _('Log in at SecuriteInfo and open the setup page of your account. Copy all lines that begin with DatabaseCustomURL and paste them here. They hold your subscription key: eFa-next keeps them for root only and never shows them again. Basic allows at most one download every 30 minutes and 300 kB/s; eFa-next keeps to the tier chosen here by itself.')) }}</span>
    <textarea id="clam-si-urls" name="urls" rows="4" autocomplete="off" spellcheck="false" placeholder="{{ _('replace: paste all lines; empty keeps them') if row.urls else 'DatabaseCustomURL https://www.securiteinfo.com/...' }}"></textarea>
    {%- if row.urls %}<label class="tick"><input type="checkbox" name="delete_urls" value="yes"> {{ _('Delete the stored URLs') }}</label>{% endif %}
    {%- if reauth_left() >= 60 %}<p class="h reauth-ok">{{ _('Your password still counts for {} minutes: no new entry needed.').format((reauth_left() // 60)|int) }}</p>
    {%- elif session.get('sso') %}{{ sso_stepup() }}
    {%- else %}<label>{{ _('Your password, to confirm') }} <input type="password" name="reauth" autocomplete="current-password"></label>
    <label>{{ _('2FA code') }} <input type="text" name="reauth_code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" class="otp"></label>{% endif %}
    <button>{{ _('Save') }}</button></form>{% endif %}{% endif %}</td>
    <td data-label="{{ _('Files') }}"><small>{% for file in ([row.files] if row.files is string else row.files) %}<span class="file">{{ file }}</span>{% endfor %}</small></td><td data-label="{{ _('Accepted') }}">{% if row.accepted %}<small>{{ row.accepted.at }}<br>{{ row.accepted.by }}</small>{% else %}<span class="pill">{{ _('not yet') }}</span>{% endif %}</td></tr>{% endfor %}</table>
  {% elif name == 'rbl-show' %}{% for warning in output.warnings %}<p class="warnbox">{{ warning }}</p>{% endfor %}
    <table class="rbl stack"><tr><th class="n">{{ _('State') }}</th><th class="n">ID</th><th>{{ _('List') }}</th><th class="n">{{ _('Type') }}</th><th class="n">{{ _('Score') }}</th><th class="n">{{ _('Hits') }}</th><th class="n">{{ _('Errors') }}</th><th>{{ _('Terms') }}</th></tr>
    {% for row in output.lists %}<tr><td class="n">{{ rblswitch(row) }}</td><td class="n" data-label="ID">{{ row.id }}</td><td>{{ row.list }}{% if row.url and row.url.startswith('https://') %} <a class="chip" href="{{ row.url }}" target="_blank" rel="noopener noreferrer">Website</a>{% endif %}{% if row.terms_published and row.terms_url.startswith('https://') %} <a class="chip" href="{{ row.terms_url }}" target="_blank" rel="noopener noreferrer">{{ _('Terms of use') }}</a>{% elif not row.terms_published %} · {{ _('no published terms') }}{% endif %}<br><small>{{ row.accepted }}</small>
    {%- if row.dqs and 'rbl-set' in commands %}<form method="post" action="{{ url_for('run', name='rbl-set') }}" class="dqs" data-stay="rbl-show" data-done="{{ row.list }}: {{ _('Saved.') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="id" value="{{ row.id }}"><input type="hidden" name="mode" value="{{ 'on' if row.active else 'off' }}"><input type="hidden" name="score" value="">
    <label>{{ _('Spamhaus DQS key') }} <input name="key" type="password" autocomplete="off" spellcheck="false" maxlength="64" placeholder="{{ _('empty keeps it') if row.key_set else '' }}"></label>
    <span class="badge{{ ' on' if row.key_set }}">{{ _('stored') if row.key_set else _('not set') ~ ' ' ~ _('(free public mirrors)') }}</span> <button>{{ _('Save') }}</button>
    {%- if row.key_set and 'secret-remove' in commands %} <button class="s" formaction="{{ url_for('run', name='secret-remove') }}" formnovalidate name="target" value="rbl-set key {{ row.id }}">{{ _('Remove') }}</button>{% endif %}</form>{% endif %}</td>
    <td class="n" data-label="{{ _('Type') }}">{{ row.type }}</td><td class="n" data-label="{{ _('Score') }}">{{ row.score }}</td><td class="n" data-label="{{ _('Hits') }}">{{ row.hits }}</td><td class="n" data-label="{{ _('Errors') }}">{{ row.errors }}</td><td><small>{{ row.terms }}</small></td></tr>{% endfor %}</table>
  {% elif name == 'rotation-status' %}{% if output.rotation_warnings %}<p class="warnbox">{{ output.rotation_warnings|join(' ') }}</p>{% endif %}
  <p class="h">All domains: {{ 'on' if output.rotation_all else 'off' }}. Last check: {{ output.last_run or 'not yet' }}. Next check: {{ output.next_check or 'unknown' }}.</p>{{ show(output.domains) }}
  {% if output.remove_from_dns %}<h3>Remove these DNS records</h3>{{ show(output.remove_from_dns) }}{% endif %}
  {% elif name == 'quarantine-list' %}{{ mailui() }}{% if output.quarantine %}<div class="bulk" id="bulk" hidden role="region" aria-label="{{ _('Selected mails') }}"><span id="bulk-count" aria-live="polite"></span>
    {% if 'quarantine-release' in commands %}<button type="button" data-bulk="deliver">{{ _('Deliver') }}</button>{% endif %}{% if 'sender-action' in commands %}<button type="button" data-bulk="block">{{ _('Block senders') }}</button>{% endif %}
    {%- if 'quarantine-delete' in commands %}<button type="button" class="d" data-bulk="delete">{{ _('Delete') }}</button>{% endif %}</div>
    <div class="tablewrap"><table class="log quar"><thead><tr><th><input type="checkbox" id="pick-all" aria-label="{{ _('Select all') }}"></th><th>{{ _('Received') }}</th><th>{{ _('From') }}</th><th>{{ _('To') }}</th><th>{{ _('Size') }}</th><th>{{ _('Queue ID') }}</th><th><span class="sr">{{ _('Actions') }}</span></th></tr></thead><tbody>
    {% for mail in output.quarantine %}{% set rcpt = mail.recipients if mail.recipients is string else (mail.recipients or [])|join(', ') %}<tr>
    <td><input type="checkbox" class="pick" data-id="{{ mail.id }}" data-from="{{ mail.sender or '' }}" data-rcpt="{{ rcpt }}" aria-label="{{ _('Select') }} {{ mail.id }}"></td>
    <td class="nw" data-label="{{ _('Received') }}"><time title="{{ mail.arrived|when if mail.arrived is number else mail.arrived }}">{{ mail.arrived|ago }}</time></td>
    <td class="cut" data-label="{{ _('From') }}">{{ chip(mail.sender, 'address' if '@' in (mail.sender or '') else 'domain', mail.id, rcpt) }}</td>
    <td class="cut" data-label="{{ _('To') }}" title="{{ rcpt }}">{{ rcpt }}</td><td class="nw" data-label="{{ _('Size') }}">{{ (mail.size or 0)|filesizeformat }}</td><td class="nw mono" data-label="{{ _('Queue ID') }}">{{ mail.id }}</td>
    <td class="acts"><span class="icons">{{ iconpost('quarantine-release', '✓', _('Deliver'), {'id': mail.id}) }}{{ iconpost('quarantine-show', '☰', _('Headers'), {'id': mail.id}) }}</span>
    <details class="rowmenu"><summary title="{{ _('More actions') }}"><span aria-hidden="true">…</span><span class="sr">{{ _('More actions') }}</span></summary><div class="menulist">{{ post('quarantine-release', _('Deliver'), {'id': mail.id}) }}
    {{- post('quarantine-show', _('Headers'), {'id': mail.id}) }}{% if 'quarantine-content' in commands %}{{ post('quarantine-content', _('Text'), {'id': mail.id}) }}{% endif %}
    <a class="btn d" href="{{ url_for('show_page', slug='quar', id=mail.id) }}#quarantine-delete">{{ _('Delete') }}</a></div></details></td></tr>{% endfor %}</tbody></table></div>
    {% else %}<p class="empty">{{ _('The quarantine is empty.') }}</p>{% endif %}
  {% elif name == 'security-status' %}<p class="h">{{ _('Last check') }}: {{ output.checked or _('not yet') }}. {{ _('Every day') }}: {{ _('on') if output.daily else _('off') }}.</p>
    {{ sec_findings(output) }}
  {% elif name == 'blocklist-show' %}{{ blocklist_table(output) }}
  {% elif name == 'group-list' and not output.groups %}<p class="empty">{{ _('No group yet.') }}</p>
  {% elif name == 'group-list' %}<table class="data"><tr><th>{{ _('Group') }}</th><th>{{ _('Description') }}</th><th>{{ _('Scope') }}</th><th>{{ _('Members') }}</th><th>{{ _('Permissions') }}</th></tr>{% for item in output.groups %}
    <tr><td data-label="{{ _('Group') }}"><b>{{ item.name }}</b>{% if item.predefined %} <span class="pill">{{ _('predefined') }}</span>{% endif %}{% if item.disabled %} <span class="pill w">{{ _('off') }}</span>{% endif %}</td>
    <td data-label="{{ _('Description') }}">{{ item.description }}</td><td data-label="{{ _('Scope') }}">{{ item.scope }}</td><td class="nw" data-label="{{ _('Members') }}">{{ item.members }}</td>
    <td data-label="{{ _('Permissions') }}"><details class="help"><summary>{{ item.permissions|length }}</summary><div class="chips">{% for permission in item.permissions %}<span class="chip">{{ permission }}</span>{% endfor %}</div></details></td></tr>{% endfor %}</table>
  {% elif name == 'tenant-list' %}{{ show(output) }}
    <div class="cfolds"><details class="cfold" id="brand-upload"><summary>{{ _('Upload the logo of a tenant') }}</summary><form method="post" enctype="multipart/form-data" action="{{ url_for('brand_upload') }}"><input type="hidden" name="csrf" value="{{ csrf }}">
    <div class="row"><label for="brand-tenant">{{ _('Tenant') }}</label><input type="text" id="brand-tenant" name="tenant" required></div>
    <div class="row"><label for="brand-logo">{{ _('PNG, up to 200 KB and 1024 pixels') }}</label><input type="file" id="brand-logo" name="logo" accept="image/png" required></div><div class="btns"><button>{{ _('Upload') }}</button></div></form></details></div>
  {% elif name == 'backup-list' %}{% if output.backups %}<table class="data"><tr><th>{{ _('Backup') }}</th><th>{{ _('Date') }}</th><th>{{ _('Size') }}</th><th></th><th></th></tr>{% for backup in output.backups %}<tr><td>{{ backup.name }}</td><td>{{ backup.date }}</td><td>{{ backup.size_mb }} MB</td>
    <td>{% if backup.encrypted %}<span class="pill w">&#128274; {{ _('encrypted') }}</span>{% endif %}</td>
    <td><form method="post" action="{{ url_for('backup_download') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="name" value="{{ backup.name }}">
    <input type="password" name="password" placeholder="{{ _('Admin password') }}" aria-label="{{ _('Admin password') }}" autocomplete="current-password" required style="width:150px"> <button>{{ _('Download') }}</button></form>
    <a class="btn" href="{{ url_for('show_page', slug='bak', name=backup.name) }}#restore">{{ _('Restore') }}</a></td></tr>{% endfor %}</table>
    {% else %}<span class="pill">{{ _('none') }}</span>{% endif %}
    <div class="cfolds"><details class="cfold" id="backup-upload"><summary>{{ _('Upload a backup') }}</summary><form method="post" enctype="multipart/form-data" action="{{ url_for('backup_upload') }}"><input type="hidden" name="csrf" value="{{ csrf }}">
    <div class="row"><label for="backup-file">{{ _('File (.tar.gz or .tar.gz.gpg, up to 64 MB)') }}</label><input type="file" id="backup-file" name="file" required></div><div class="btns"><button>{{ _('Upload') }}</button></div></form></details></div>
  {% elif name == 'autoupdate-status' %}<p class="h">{{ _('Installed') }}: {{ output.installed }}. {{ _('Newest') }}: {{ output.latest or _('not checked yet') }}. {{ _('Operating system updates') }}: {{ output.os_updates }}.</p>
    {% if output.update_available %}<p class="warnbox">{{ _('Update available') }}: {{ output.latest }}</p><details class="help"><summary>{{ _('Release notes') }}</summary><pre>{{ output.release_notes }}</pre></details>{% endif %}
    <p class="h">{{ _('Last check') }}: {{ output.last_check or _('not yet') }}. {{ _('Last result') }}: {{ output.last_result or _('none') }}</p>
  {% else %}{{ show(output) }}{% endif %}
{% else %}{% if name == 'release-upgrade' %}<p class="err" role="alert">{{ _('No way back: the upgrade to EL10 cannot be undone, only a VM snapshot of this host leads back.') }}</p>
<p class="err" role="alert">{{ _('Started with the sentence "without backup, snapshot only", no backup is made and nothing of this host is kept anywhere else: the VM snapshot is then the only way back.') }}</p>{% endif %}
<form method="post" action="{{ url_for('run', name=name) }}"{% if stayable(name) %} data-stay="@card" data-saved="{{ _('Saved.') }}"{% endif %}><input type="hidden" name="csrf" value="{{ csrf }}">
  {% if name == 'dkim-create' %}{{ keytable() }}{% endif %}
  {#- Hans 2026-11-20: the nodes of an entry of DNS for other networks only in a cluster; outside one nothing changes. -#}
  {% for arg in cmd.args if arg.web is not sameas false and not (arg.name == 'nodes' and name in dns_node_forms and not pick.nodes) %}{{ field(name, arg) }}{% endfor %}
  {% if name == 'passkey-register' %}<div class="btns"><button type="button" id="passkey-add" hidden>{{ _('Make the passkey now') }}</button></div>
  <p class="err" id="passkey-error" hidden>{{ _('The passkey did not work. Log in with password and code.') }}</p><script src="/passkey.js"></script>{% endif %}
  {% if name in reauth_commands and reauth_left() >= 60 %}<p class="h reauth-ok">{{ _('Your password still counts for {} minutes: no new entry needed.').format((reauth_left() // 60)|int) }}</p>
  {% elif name in reauth_commands and session.get('sso') %}{{ sso_stepup() }}
  {% elif name in reauth_commands %}<div class="row"><label for="{{ name }}-reauth">{{ _('Your password, to confirm') }}</label><input type="password" id="{{ name }}-reauth" name="reauth" autocomplete="current-password"></div>
  <div class="row"><label for="{{ name }}-reauth-code">{{ _('2FA code') }}</label><input type="text" id="{{ name }}-reauth-code" name="reauth_code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" class="otp"></div>{% endif %}
  <div class="btns"><button class="{{ 'd' if name in danger else 'p' }}"{% if name in danger %} data-confirm="{{ cmd.title|t }}?"{% endif %}>{{ (_('Run') if not cmd.args else _('Apply')) if cmd.writes else _('Show') }}</button>{% if name == 'hardening-report' %} <button class="p" formaction="{{ url_for('hardening_pdf') }}">{{ _('Download PDF') }}</button>{% endif %}{% if name == 'compliance-verify' %} <button class="p" formaction="{{ url_for('compliance_zip') }}">{{ _('Download verification result') }}</button>{% endif %}</div></form>
{% endif %}{% endif %}</div>{% endif %}{% endmacro %}
{% macro mail_check_card() %}<div class="card" id="mail-check"><h2>{{ _('Check a mail') }}{{ info('mail-check', _('The verdict of rspamd for one .eml file: action, score and every rule that counted. Nothing is stored or learned.')) }}</h2>
<form method="post" enctype="multipart/form-data" action="{{ url_for('mail_check') }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<div class="row"><label for="mail-check-file">{{ _('Mail (.eml, up to 10 MB)') }}</label><input type="file" id="mail-check-file" name="mail" accept=".eml,message/rfc822" required></div>
<div class="btns"><button class="p">{{ _('Check') }}</button></div></form></div>{% endmacro %}
{#- 6.0.0.6 (Hans): the message search opens in a window of its own (copy.js; without a script a new tab), with all its filters. -#}
{% macro advanced_search_link() %}<a class="btn" id="message-search" href="{{ url_for('advanced_search') }}" target="efa-advanced-search" data-popup>{{ _('Advanced search') }}</a>{% endmacro %}
{% macro advanced_search_button() %}<div class="btns">{{ advanced_search_link() }}</div>{% endmacro %}
{#- 6.0.0.6.x (Hans): My account only in the user menu at the top right; an overview first, then three groups, rare actions folded. -#}
{% macro account_overview() %}{% set me = account_view() %}{% set aok, a = loaded.get('account-show', (false, {})) %}{% set tok, t = loaded.get('totp-status', (false, {})) %}
{%- set pok, pk = loaded.get('passkey-status', (false, {})) %}{% set sok, ss = loaded.get('session-list', (false, {})) %}
<div class="card accover" id="account-overview"><h2>{{ _('Overview') }}</h2>
<dl class="accgrid"><div><dt>{{ _('Login') }}</dt><dd><b>{{ me.login }}</b> <span class="pill">{{ me.role }}</span></dd></div>
<div><dt>{{ _('Name') }}</dt><dd>{{ (a.name if aok else '') or '–' }}</dd></div>
<div><dt>{{ _('Email address') }}</dt><dd>{{ (a.email if aok else '') or _('not set') }}{% if aok and a.email_pending %} <span class="pill w">{{ _('waiting for the link') }}: {{ a.email_pending }}</span>{% endif %}</dd></div>
<div><dt>2FA</dt><dd>{% if tok and t.active %}<span class="badge on">{{ _('On') }}</span> <small>{{ _('Recovery codes left') }}: {{ t.recovery_codes_left }}</small>
{%- elif tok %}<span class="badge">{{ _('Off') }}</span>{% if 'totp-setup' in commands %} <a class="btn s" href="#totp-setup">{{ _('Set up 2FA') }}</a>{% endif %}{% else %}–{% endif %}</dd></div>
<div><dt>{{ _('Passkeys') }}</dt><dd>{{ (pk.my_keys or [])|length if pok else '–' }}</dd></div>
<div><dt>{{ _('Active sessions') }}</dt><dd>{% if sok %}<a class="btn s" href="#session-list">{{ (ss.sessions or [])|length }}</a>{% else %}–{% endif %}</dd></div></dl>
{% if tok and not t.active and t.required_for_my_role %}<p class="warnbox" role="alert">{{ _('Your role needs 2FA: set it up now.') }}</p>
{%- elif tok and t.active and t.recovery_codes_left < 3 %}<p class="warnbox" role="alert">{{ _('Few recovery codes left: make new ones.') }}</p>{% endif %}
{% if aok and a.email_note %}<p class="h">{{ a.email_note|rt }}</p>{% endif %}</div>
{% endmacro %}
{% macro account_sessions() %}{% set sok, ss = loaded.get('session-list', (false, {})) %}{% set mine = my_session_id() %}
<div class="card" id="session-list"><h2>{{ _('Active sessions') }}</h2><p class="h">{{ _('Your logins, also on other devices. Ending one logs that browser out within 15 seconds.') }}</p>
{% if not sok %}<p class="err">{{ ss.error }}</p>{% elif ss.sessions %}<div class="tablewrap"><table class="data stack"><tr><th>{{ _('Login') }}</th><th>{{ _('Address') }}</th><th>{{ _('Browser') }}</th><th>{{ _('Started') }}</th><th>{{ _('Last seen') }}</th><th></th></tr>
{% for row in ss.sessions %}<tr><td data-label="{{ _('Login') }}">{{ row.user }}</td><td class="nw" data-label="{{ _('Address') }}">{{ row.client }}</td><td class="cut" data-label="{{ _('Browser') }}" title="{{ row.browser }}">{{ row.browser }}</td>
<td class="nw" data-label="{{ _('Started') }}">{{ row.started }}</td><td class="nw" data-label="{{ _('Last seen') }}">{{ row.last_seen }}</td>
<td class="acts">{% if row.id == mine %}<span class="pill">{{ _('This browser') }}</span>{% elif 'session-end' in commands %}{{ post('session-end', _('End session'), {'session': row.id}, 'd') }}{% endif %}</td></tr>{% endfor %}</table></div>
{% else %}<p class="empty">{{ _('No other session.') }}</p>{% endif %}</div>
{% endmacro %}
{#- 6.0.0.6.6: a card with the cards that act on it, as one card: its own content, then one button per action that opens its form
    below. The head drops its title when the section says the same; a link to a folded card (#name) opens its fold. -#}
{% macro card_group(head, rest, section_title) %}<div class="cardgroup{% if card_title(head, commands) == section_title %} same{% endif %}">{{ card(head) }}<div class="cfolds">
{%- for name in rest %}<details class="cfold"{% if name == result_name %} open{% endif %}><summary>{{ strip_prefix(card_title(name, commands)) }}</summary>{{ card(name) }}</details>{% endfor %}</div></div>{% endmacro %}
{% macro account_fold(title, names, id) %}<details class="card fold accfold" id="{{ id }}"><summary><h2>{{ title }}</h2></summary>{% for name in names if name in commands %}{{ card(name) }}{% endfor %}</details>{% endmacro %}
{#- 6.0.0.6.x (Hans): Impersonation & BEC by task, one card each: the switch with what it protects, the VIPs, the protected domains,
the scores folded. Before, each of the three forms repeated the whole state. Without the right to change, the lists stay, the forms go. -#}
{% macro bec_view() %}{% set b = loaded['bec-status'][1] %}{% set sc = b.scores or {} %}{% set can_vip = 'bec-vip-set' in commands %}{% set can_partner = 'bec-partner-set' in commands %}
<style>.bec-sum{display:flex;flex-wrap:wrap;gap:10px 28px;margin:4px 0 0}.bec-sum span{display:flex;flex-direction:column;font-size:13px;color:var(--gray)}.bec-sum b{font-size:22px;color:var(--ink);line-height:1.2}
.bec-list{width:100%;border-collapse:collapse}.bec-list th{text-align:left;font-size:12px;color:var(--gray);font-weight:600;padding:4px 8px 4px 0}
.bec-list td{padding:6px 8px 6px 0;border-top:1px solid var(--line);word-break:break-word}.bec-list td.act{text-align:right;width:1%;white-space:nowrap}
.bec-add{display:flex;flex-wrap:wrap;gap:8px 12px;align-items:flex-end;margin-top:14px}.bec-add label{display:flex;flex-direction:column;gap:4px;font-size:13px;flex:0 1 320px}
.bec-add .btns{margin:0}.bec-chip{display:inline-flex;align-items:center;gap:4px}.bec-chip form{display:inline;margin:0}
.bec-chip button{border:0;background:none;padding:0 2px;margin:0;min-height:0;cursor:pointer;color:var(--gray);font-size:15px;line-height:1}.bec-chip button:hover,.bec-chip button:focus-visible{color:var(--bad)}
.bec-sub{font-size:14px;margin:16px 0 6px}.bec-group{border:1px solid var(--line);border-radius:8px;padding:4px 14px 6px;margin:0 0 14px}.bec-group legend{font-weight:600;padding:0 6px}
.bec-group .row{grid-template-columns:minmax(0,1fr) 150px}.bec-group input,.bec-group select{width:100%}
@media(max-width:760px){.bec-group .row{grid-template-columns:1fr}}</style>
<div class="card" id="bec-set"><h2>{{ _('BEC checks') }}{{ info('bec-set', help_text('bec-set')) }}{% if 'bec-set' in commands %}{{ toggle('bec-set', commands['bec-set'], b.enabled) }}{% else %}<span class="badge{{ ' on' if b.enabled }}">{{ _('On') if b.enabled else _('Off') }}</span>{% endif %}</h2>
{% for text in b.warnings or [] %}<p class="warnbox" role="alert">{{ text|rt }}</p>{% endfor %}
{% if b.enabled %}<p class="bec-sum"><span><b>{{ b.vips|length }}</b>{{ _('VIPs') }}</span><span><b>{{ b.partners|length }}</b>{{ _('Partner domains') }}</span><span><b>{{ (b.own_domains or [])|length }}</b>{{ _('Own domains') }}</span></p>
{% else %}<p class="warnbox" role="alert">{{ _('Off: none of these checks runs. On is recommended.') }}</p>{% endif %}
{% if page.notes and page.notes['bec-set'] %}<details class="help" style="margin-top:10px"><summary>{{ _('Help') }}</summary><p>{{ page.notes['bec-set']|t }}</p></details>{% endif %}</div>
<div class="card" id="bec-vip-set"><h2>{{ _('VIPs') }}{{ info('bec-vip-set', help_text('bec-vip-set')) }}</h2>
{% if b.vips %}<table class="bec-list"><tr><th>{{ _('Name') }}</th><th>{{ _('Real address') }}</th><th><span class="sr">{{ _('Actions') }}</span></th></tr>
{% for vip in b.vips %}<tr><td>{{ vip.name }}</td><td>{{ vip.address }}</td><td class="act">{% if can_vip %}<form method="post" action="{{ url_for('run', name='bec-vip-set') }}" data-stay="@card" data-saved="{{ _('Saved.') }}\"><input type="hidden" name="csrf" value="{{ csrf }}">
<input type="hidden" name="action" value="remove"><input type="hidden" name="name" value="{{ vip.name }}"><input type="hidden" name="address" value="">
<button class="d s" data-confirm="{{ _('Remove VIP {}?').format(vip.name) }}">{{ _('Remove') }}</button></form>{% endif %}</td></tr>{% endfor %}</table>
{% else %}<p class="empty">{{ _('No VIP yet.') }}</p><p class="h">{{ help_text('bec-vip-set') }}</p>{% endif %}
{% if can_vip %}<form method="post" action="{{ url_for('run', name='bec-vip-set') }}" data-stay="@card" data-saved="{{ _('Saved.') }}\" class="bec-add"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="action" value="add">
<label for="bec-vip-name">{{ _('Name as in the display name') }}<input type="text" id="bec-vip-name" name="name" required minlength="3" maxlength="100" placeholder="Jane Doe"></label>
<label for="bec-vip-address">{{ _('Real address') }}<input type="text" id="bec-vip-address" name="address" inputmode="email" autocomplete="off" required maxlength="254" placeholder="jane.doe@example.org"></label>
<div class="btns"><button class="p">{{ _('Add VIP') }}</button></div></form>{% endif %}</div>
<div class="card" id="bec-partner-set"><h2>{{ _('Protected domains') }}{{ info('bec-partner-set', help_text('bec-partner-set')) }}</h2><p class="h">{{ _('A sender domain that looks like one of these, such as examp1e.example, counts as a lookalike.') }}</p>
<h3 class="bec-sub">{{ _('Partner domains') }}</h3>
{% if b.partners %}<div class="chips">{% for domain in b.partners %}<span class="chip bec-chip">{{ domain }}{% if can_partner %}<form method="post" action="{{ url_for('run', name='bec-partner-set') }}" data-stay="@card" data-saved="{{ _('Saved.') }}\"><input type="hidden" name="csrf" value="{{ csrf }}">
<input type="hidden" name="action" value="remove"><input type="hidden" name="domain" value="{{ domain }}"><button title="{{ _('Remove') }}" aria-label="{{ _('Remove') }} {{ domain }}" data-confirm="{{ _('Remove partner domain {}?').format(domain) }}">&times;</button></form>{% endif %}</span>{% endfor %}</div>
{% else %}<p class="h">{{ _('No partner domain yet: banks, suppliers and customers whose lookalikes you want to catch.') }}</p>{% endif %}
{% if can_partner %}<form method="post" action="{{ url_for('run', name='bec-partner-set') }}" data-stay="@card" data-saved="{{ _('Saved.') }}\" class="bec-add"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="action" value="add">
<label for="bec-partner-domain">{{ _('Domain of a partner') }}<input type="text" id="bec-partner-domain" name="domain" required maxlength="253" placeholder="bank.example"></label>
<div class="btns"><button class="p">{{ _('Add partner domain') }}</button></div></form>{% endif %}
<h3 class="bec-sub">{{ _('Own domains') }} <span class="pill">{{ (b.own_domains or [])|length }}</span></h3>
<p class="h">{{ _('Protected automatically: the domains of the routes, the DKIM keys and the tenants.') }}</p>{% if b.own_domains %}{{ show(b.own_domains) }}{% endif %}</div>
<details class="card fold becadv" id="bec-scores"><summary><h2>{{ _('Scores and time windows') }}</h2><span class="h">{{ _('Each check that hits adds its score to the spam score of the mail. 0 switches a check off.') }}</span></summary>
{% if 'bec-set' in commands %}{% set cmd = commands['bec-set'] %}{% set young = cmd.args|selectattr('name', 'equalto', 'young_days')|first %}
<form method="post" action="{{ url_for('run', name='bec-set') }}" data-stay="@card" data-saved="{{ _('Saved.') }}\"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="mode" value="{{ 'on' if b.enabled else 'off' }}">
{% macro num(arg, label, value, low=-20, high=50, pattern='-?[0-9]{1,2}([.][0-9]{1,2})?', mode='decimal') %}<div class="row"><span class="lb"><label for="bec-{{ arg }}">{{ label }}</label>{{ info('bec-' ~ arg, help_text('bec-set', arg)) }}</span>
<input type="text" id="bec-{{ arg }}" name="{{ arg }}" value="{{ value }}" inputmode="{{ mode }}" pattern="{{ pattern }}" title="{{ low }} &ndash; {{ high }}" required></div>{% endmacro %}
<fieldset class="bec-group"><legend>{{ _('Fake sender') }}</legend>
{{ num('score_vip', _('VIP name with another address'), sc.vip) }}
{{ num('score_lookalike', _('Domain looks like a protected domain'), sc.lookalike) }}
{{ num('score_young_domain', _('Domain registered only recently (RDAP)'), sc.young_domain) }}
<div class="row"><span class="lb"><label for="bec-young_days">{{ _('A domain counts as young for') }}</label>{{ info('bec-young_days', help_text('bec-set', 'young_days')) }}</span>
<select id="bec-young_days" name="young_days">{% for item in (young.choices if young else []) if item.value %}<option value="{{ item.value }}"{% if item.value == b.young_days|string %} selected{% endif %}>{{ item.text|t }}</option>{% endfor %}</select></div></fieldset>
<fieldset class="bec-group"><legend>{{ _('Unknown sender') }}</legend>
{{ num('score_first_contact', _('First mail from this sender to this recipient'), sc.first_contact) }}
{{ num('relation_days', _('A mail relation counts as known for (days)'), b.relation_days, 30, 3650, '[0-9]{2,4}', 'numeric') }}</fieldset>
<fieldset class="bec-group"><legend>{{ _('Content and behaviour') }}</legend>
{{ num('score_language', _('Typical words of a BEC mail, such as urgent payment'), sc.language) }}
{{ num('score_style', _('Known sender writes with other tools than before'), sc.style) }}
{{ num('score_pattern', _('Known sender writes at a new hour, much more or to new recipients'), sc.pattern) }}
<p class="h">{{ _('Behaviour counts from {} mails of a sender on, the tools from {} mails on.').format(b.pattern_min, b.style_min) }}</p></fieldset>
<div class="btns"><button class="p">{{ _('Apply') }}</button></div></form>
{% else %}<table class="kv">{% for key, value in sc.items() %}<tr><th>{{ key|replace('_', ' ') }}</th><td>{{ value }}</td></tr>{% endfor %}</table>{% endif %}</details>
{% endmacro %}
{#- Hans 2026-11-17: the Security page by task, four compact cards in both views: one line of state each and one action; the
full cards of the four tasks and every other switch in Expert. -#}
{#- Viruses, attachments & links by task (Hans 2026-11-17): virus signatures, attachments, links and the warning banner,
content disarm. One line of state each, the switch in the head; the full cards in Expert. -#}
{% macro files_view() %}{% set expert_url = url_for('show_page', slug='files', view='expert') %}
{% set sane, extra, att = (loaded['sanesecurity-status'][1] if loaded.get('sanesecurity-status', [false])[0] else {}), (loaded['clam-source-status'][1] if loaded.get('clam-source-status', [false])[0] else {}), (loaded['attachment-status'][1] if loaded.get('attachment-status', [false])[0] else {}) %}
{% set links, ban, cdr = (loaded['links-status'][1] if loaded.get('links-status', [false])[0] else {}), (loaded['banner-status'][1] if loaded.get('banner-status', [false])[0] else {}), (loaded['cdr-status'][1] if loaded.get('cdr-status', [false])[0] else {}) %}
{% set how = {'reject': _('reject'), 'mark': _('mark'), 'off': _('off')} %}<div class="sec-grid">
<div class="card task" id="files-virus"><h2>{{ _('Virus signatures') }}{% if 'sanesecurity-set' in commands %}{{ toggle('sanesecurity-set', commands['sanesecurity-set'], sane.active) }}{% endif %}</h2>
{{ sec_line(_('Sanesecurity'), (_('on') ~ ((', ' ~ sane.signatures ~ ' ' ~ _('signatures')) if sane.signatures else '')) if sane.active else _('off'), '' if sane.active else 'w') }}
{{ sec_line(_('Last check'), sane.last_check or _('not yet'), 'b' if sane.errors else '') }}
{{ sec_line(_('More sources'), (extra.sources or [])|selectattr('active')|map(attribute='name')|join(', ') or _('none')) }}
<p>{% if sane.active and 'sanesecurity-update' in commands %}<form method="post" action="{{ url_for('run', name='sanesecurity-update') }}" style="display:inline"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="s">{{ _('Update now') }}</button></form> {% endif %}<a class="btn s" href="{{ expert_url }}#clam-source-status">{{ _('Settings') }} &rsaquo;</a></p></div>
<div class="card task" id="files-attach"><h2>{{ _('Attachments') }}{% if 'attachment-set' in commands %}{{ toggle('attachment-set', commands['attachment-set'], att.enabled) }}{% endif %}</h2>
{% if att.enabled %}{{ sec_line(_('Dangerous endings'), how.get(att.action, att.action or '–')) }}{{ sec_line(_('Encrypted archives'), how.get(att.encrypted, att.encrypted or '–')) }}{{ sec_line(_('Office files with macros'), how.get(att.macros, att.macros or '–')) }}
{%- else %}<p class="h w">{{ _('Off: dangerous attachments such as .exe reach the mailboxes.') }}</p>{% endif %}
<p><a class="btn s" href="{{ expert_url }}#attachment-set">{{ _('Settings') }} &rsaquo;</a></p></div>
<div class="card task" id="files-links"><h2>{{ _('Link check') }}{% if 'links-set' in commands %}{{ toggle('links-set', commands['links-set'], links.enabled) }}{% endif %}</h2>
{{ sec_line(_('Links checked when clicked'), (_('on') ~ (', ' ~ links.base if links.base else '')) if links.enabled else _('off')) }}
{{ sec_line(_('Warning banner'), _('on') if ban.enabled else _('off')) }}
<p><a class="btn s" href="{{ expert_url }}#links-set">{{ _('Settings') }} &rsaquo;</a> <a class="btn s" href="{{ expert_url }}#banner-set">{{ _('Warning banner') }} &rsaquo;</a></p></div>
<div class="card task" id="files-cdr"><h2>{{ _('Content disarm') }}{% if 'cdr-set' in commands %}{{ toggle('cdr-set', commands['cdr-set'], cdr.enabled) }}{% endif %}</h2>
<p class="h">{{ _('Removes active content (macros, scripts) from Office and PDF files; the original stays here.') }}</p>
{% if cdr.enabled %}{{ sec_line(_('Originals kept'), cdr.originals or 0) }}{{ sec_line(_('Outgoing mail'), _('disarmed too') if cdr.outbound else _('never changed')) }}{% if cdr.service is sameas false %}{{ sec_line(_('Service'), _('not running'), 'b') }}{% endif %}{% endif %}
<p><a class="btn s" href="{{ expert_url }}#cdr-list">{{ _('Originals') }} &rsaquo;</a></p></div></div>{% endmacro %}
{#- Spam filter by task (Hans 2026-11-17): when mail counts as spam, greylisting, how the filter learns, the extra checks.
One line of state each, the switch in the head; the full cards in Expert. -#}
{% macro spam_view() %}{% set expert_url = url_for('show_page', slug='spam', view='expert') %}
{% set sc, subj, grey, bay = values.get('spam_scores') or {}, (loaded['subject-get'][1] if loaded.get('subject-get', [false])[0] else {}), (loaded['greylisting-status'][1] if loaded.get('greylisting-status', [false])[0] else {}), (loaded['bayes-status'][1] if loaded.get('bayes-status', [false])[0] else {}) %}
{% set ml, nn, pz, ob, fz, cm, gm = (loaded['ml-status'][1] if loaded.get('ml-status', [false])[0] else {}), (loaded['neural-status'][1] if loaded.get('neural-status', [false])[0] else {}), (loaded['pyzor-status'][1] if loaded.get('pyzor-status', [false])[0] else {}), (loaded['outbreak-status'][1] if loaded.get('outbreak-status', [false])[0] else {}), (loaded['fuzzy-status'][1] if loaded.get('fuzzy-status', [false])[0] else {}), (loaded['community-status'][1] if loaded.get('community-status', [false])[0] else {}), (loaded['graymail-status'][1] if loaded.get('graymail-status', [false])[0] else {}) %}
<div class="sec-grid">
<div class="card task" id="spam-limits"><h2>{{ _('When mail counts as spam') }}</h2>
{{ sec_line(_('Greylist from'), sc.greylist or '–') }}{{ sec_line(_('Mark as spam from'), sc.rewrite_subject or '–') }}{{ sec_line(_('Reject from'), sc.reject or '–') }}
{{ sec_line(_('Subject marking'), subj.subject_tag or _('off')) }}
<p><a class="btn s" href="{{ expert_url }}#spam-scores-set">{{ _('Settings') }} &rsaquo;</a></p></div>
<div class="card task" id="spam-grey"><h2>{{ _('Greylisting') }}{% if 'greylisting-set' in commands %}{{ toggle('greylisting-set', commands['greylisting-set'], values.get('greylisting')) }}{% endif %}</h2>
{% if values.get('greylisting') %}{{ sec_line(_('A new sender waits'), (values.get('greylist_minutes') or '–') ~ ' min') }}{{ sec_line(_('Exceptions'), (grey.exceptions_ip or [])|length + (grey.exceptions_domain or [])|length) }}
{%- else %}<p class="h">{{ _('Off: a new sender is not asked to try again.') }}</p>{% endif %}
<p><a class="btn s" href="{{ expert_url }}#greylisting-exception-set">{{ _('Exceptions') }} &rsaquo;</a></p></div>
<div class="card task" id="spam-learn"><h2>{{ _('How the filter learns') }}</h2>
{{ sec_line(_('Bayes'), (_('active') if bay.active else _('learning')) ~ ', ' ~ _('{} spam, {} ham').format(bay.spam_learned or 0, bay.ham_learned or 0), '' if bay.active else 'w') }}
{{ sec_line(_('Own model'), _('on') if ml.enabled else _('off')) }}{{ sec_line(_('Neural network'), _('on') if nn.enabled is sameas true else (_('off') if nn.enabled is sameas false else _('rspamd default'))) }}
<p><a class="btn s" href="{{ expert_url }}#ml-set">{{ _('Settings') }} &rsaquo;</a></p></div>
{#- G7-10 to G7-13 (P7-19): the content rules on one card, one sentence each. -#}
{% set cr = loaded['content-rules-status'][1] if loaded.get('content-rules-status', [false])[0] else {} %}{% if cr.rules %}<div class="card task" id="spam-content"><h2>{{ _('Content rules') }}</h2>
{% for item in cr.rules %}{{ sec_line({'thread': _('Replies to own mail'), 'marketing': _('Marketing mail'), 'language': _('Language'), 'obfuscation': _('Hidden characters')}[item.rule], (_('on') ~ ', ' ~ _('score') ~ ' ' ~ item.score) if item.enabled else _('off')) }}<p class="h">{{ item.text|t }}</p>{% endfor %}
<p><a class="btn s" href="{{ expert_url }}#content-rules-set">{{ _('Settings') }} &rsaquo;</a></p></div>{% endif %}
<div class="card task" id="spam-extra"><h2>{{ _('Extra checks') }}</h2>
{% for label, on in [(_('Newsletters (graymail)'), gm.enabled), (_('Outbreak filter'), ob.enabled), (_('Pyzor'), pz.enabled), (_('Own fuzzy store'), fz.enabled), (_('Community fuzzy store'), cm.enabled)] %}{{ sec_line(label, _('on') if on else _('off')) }}{% endfor %}
<p><a class="btn s" href="{{ expert_url }}#outbreak-set">{{ _('All checks') }} &rsaquo;</a></p></div></div>{% endmacro %}
{#- Network, DNS & certificate by task (Hans 2026-11-18): this server's address, DNS, the certificate, the resolver for
other networks. One line of state each; the full cards (they ask before a change) in Expert. -#}
{% macro net_view() %}{% set expert_url = url_for('show_page', slug='net', view='expert') %}
{% set nw, zl, fw, sh = (loaded['network-show'][1] if loaded.get('network-show', [false])[0] else {}), (loaded['dns-zone-list'][1] if loaded.get('dns-zone-list', [false])[0] else {}), (loaded['dns-forward-status'][1] if loaded.get('dns-forward-status', [false])[0] else {}), (loaded['dns-share-list'][1] if loaded.get('dns-share-list', [false])[0] else {}) %}
<div class="sec-grid">
<div class="card task" id="net-addr"><h2>{{ _('This server') }}</h2>
{{ sec_line(_('Host name'), nw.hostname or '–') }}
{{ sec_line('IPv4', (nw['ipv4.addresses'] or _('automatic (DHCP)')) if nw['ipv4.method'] == 'manual' else _('automatic (DHCP)')) }}
{% if nw['ipv4.gateway'] %}{{ sec_line(_('Gateway'), nw['ipv4.gateway']) }}{% endif %}
{{ sec_line('IPv6', nw['ipv6.addresses'] or ({'disabled': _('off'), 'ignore': _('off')}.get(nw['ipv6.method'], nw['ipv6.method'] or '–'))) }}
<p><a class="btn s" href="{{ expert_url }}#network-set">{{ _('Settings') }} &rsaquo;</a></p></div>
<div class="card task" id="net-dns"><h2>{{ _('DNS') }}</h2>
{{ sec_line(_('Resolver'), _('this server (unbound)') if fw.system_uses_unbound is not sameas false else _('other')) }}
{{ sec_line(_('Names go to'), (_('public resolvers') if fw.public else _('own forwarders')) if fw.forward_all else _('the root servers directly'), 'w' if fw.forward_all and fw.public else '') }}
{{ sec_line(_('Internal domains'), (zl.zones or {})|length) }}
<p><a class="btn s" href="{{ expert_url }}#dns-servers-set">{{ _('Settings') }} &rsaquo;</a>{% if fw.forward_all and 'dns-forward-fix' in commands %} <a class="btn s" href="{{ expert_url }}#dns-forward-fix">{{ _('Fix') }} &rsaquo;</a>{% endif %}</p></div>
<div class="card task" id="net-cert"><h2>{{ _('Certificate') }}</h2>
<p class="h">{{ _("The certificate of the web interface and of mail: Let's Encrypt for a public name, or your own.") }}</p>
<p>{% if 'letsencrypt-set' in commands %}<a class="btn s" href="{{ expert_url }}#letsencrypt-set">Let's Encrypt &rsaquo;</a> {% endif %}{% if 'web-cert-set' in commands %}<a class="btn s" href="{{ expert_url }}#web-cert-set">{{ _('Own certificate') }} &rsaquo;</a>{% endif %}</p></div>
{% set hl = loaded['hosts-list'][1] if loaded.get('hosts-list', [false])[0] else {} %}<div class="card task" id="net-hosts"><h2>{{ _('Own host names') }}</h2>
<p class="h">{{ _('Names and addresses like in /etc/hosts, for Postfix, rspamd and the web interface.') }}</p>
{{ sec_line(_('Names'), (hl.entries or {})|length) }}
{% if hl.also_by_hand %}{{ sec_line(_('Also in /etc/hosts by hand'), hl.also_by_hand|join(', '), 'w') }}{% endif %}
<p><a class="btn s" href="{{ expert_url }}#hosts-set">{{ _('Settings') }} &rsaquo;</a></p></div>
<div class="card task" id="net-share"><h2>{{ _('DNS resolver for other networks') }}</h2>
{{ sec_line(_('Networks'), (sh.entries or [])|map(attribute='net')|join(', ') or _('none')) }}
{% if sh.listens_on %}{{ sec_line(_('Answers on'), sh.listens_on|join(', ')) }}{% endif %}
<p><a class="btn s" href="{{ expert_url }}#dns-share-add">{{ _('Settings') }} &rsaquo;</a></p></div></div>{% endmacro %}
{#- Monitoring by task (Hans 2026-11-17/18): send data to my monitoring, one card per way (OpenTelemetry, SIEM, Wazuh) with
its state and switch, then where metrics and reports are. The full cards (receiver, token, certificates) in Expert. -#}
{% macro mon_view() %}{% set expert_url = url_for('show_page', slug='export', view='expert') %}
{% set ot, si, wz = (loaded['otlp-status'][1] if loaded.get('otlp-status', [false])[0] else {}), (loaded['siem-status'][1] if loaded.get('siem-status', [false])[0] else {}), (loaded['wazuh-status'][1] if loaded.get('wazuh-status', [false])[0] else {}) %}
<div class="sec-grid">
<div class="card task" id="mon-otel"><h2>OpenTelemetry{% if 'otlp-set' in commands %}{{ toggle('otlp-set', commands['otlp-set'], ot.enabled) }}{% endif %}</h2>
{% if ot.enabled %}{{ sec_line(_('Receiver'), ot.endpoint or '–') }}{{ sec_line(_('Last sent'), ot.last_sent or _('not yet'), '' if not ot.last_status or ot.last_status|string|first in '2' else 'b') }}
{% if ot.dropped %}{{ sec_line(_('Dropped'), ot.dropped, 'b') }}{% endif %}{% else %}<p class="h">{{ _('Events, mail log and metrics to an OpenTelemetry collector (OTLP/HTTP).') }}</p>{% endif %}
<p><a class="btn s" href="{{ expert_url }}#otlp-set">{{ _('Settings') }} &rsaquo;</a>{% if ot.enabled and 'otlp-test' in commands %} <a class="btn s" href="{{ expert_url }}#otlp-test">{{ _('Test') }} &rsaquo;</a>{% endif %}</p></div>
<div class="card task" id="mon-siem"><h2>{{ _('SIEM (syslog)') }}{% if 'siem-set' in commands %}{{ toggle('siem-set', commands['siem-set'], si.siem) }}{% endif %}</h2>
{% if si.siem %}{{ sec_line(_('Target'), (si.target or '–') ~ ':' ~ (si.port or '')) }}{{ sec_line(_('Protocol'), (si.protocol or '–')|upper ~ (', ' ~ si.format if si.format else ''), 'w' if si.protocol and si.protocol != 'tls' else '') }}
{%- else %}<p class="h">{{ _('Logs and events to your SIEM over syslog, with TLS.') }}</p>{% endif %}
<p><a class="btn s" href="{{ expert_url }}#siem-set">{{ _('Settings') }} &rsaquo;</a></p></div>
<div class="card task" id="mon-wazuh"><h2>{{ _('Wazuh agent') }}</h2>
{% set wz_on = wz.installed and wz.installed != 'not present' %}
{% if wz_on %}{{ sec_line(_('Version'), wz.installed) }}{{ sec_line(_('Connection'), {'connected': _('connected'), 'disconnected': _('disconnected'), 'pending': _('waiting')}.get(wz.connection, wz.connection or '–'), '' if wz.connection == 'connected' else 'b') }}
{% if wz.manager %}{{ sec_line(_('Manager'), wz.manager) }}{% endif %}{% else %}{{ sec_line(_('Installed'), _('no')) }}{% endif %}
<p><a class="btn s" href="{{ expert_url }}#{{ 'wazuh-config' if wz_on else 'wazuh-install' }}">{{ _('Settings') if wz_on else _('Install') }} &rsaquo;</a></p></div>
{% set allowed = [] %}{% for _group, side in nav %}{% for p in side %}{% set ignored = allowed.append(p.slug) %}{% endfor %}{% endfor %}
<div class="card task mon-more"><h2>{{ _('Metrics and reports') }}</h2>
<p class="h">{{ _('Prometheus reads /metrics with an API token. Reports on the mail and on DMARC and TLS have their own pages.') }}</p>
<p>{% for slug, label in [('users', _('API tokens')), ('report', _('Mail report')), ('dkim', _('DMARC and TLS reports'))] if slug in allowed %}<a class="btn s" href="{{ url_for('show_page', slug=slug) }}{{ '#token-create' if slug == 'users' else '' }}">{{ label }} &rsaquo;</a> {% endfor %}</p></div></div>{% endmacro %}
{#- Cluster & offline by task (Hans 2026-11-18, UI review: "Cluster has 0 cards in Standard"): the state of the cluster, its
staged updates, operation without internet, the views over all nodes. One line of state each; the full cards in Expert. -#}
{#- The moving part of "Confirm the join" (2026-11-18): the page and /cluster-join-live draw it the same way. -#}
{% macro cluster_live(js) %}{% set steps = {'backup': _('Backup'), 'activate': _('The master reaches this node'), 'settings': _('Settings of the master')} %}
{% set at = (js.steps or []).index(js.step) if js.step in (js.steps or []) else 0 %}<div class="cl-live" data-state="{{ js.state }}">
<div class="bar" role="progressbar" aria-label="{{ _('Progress of the join') }}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="{{ (100 * at / 3)|int }}"><i style="width:{{ (100 * at / 3)|int }}%"></i></div>
<p>{{ steps.get(js.step, _('Waiting to start')) }} &hellip;</p><p class="h cl-off" hidden>{{ _('No answer from this host at the moment, it tries again.') }}</p></div>{% endmacro %}
{#- Hardening of the cluster (2026-11-18): each host with each step; the page and /cluster-harden-live draw it the same way. -#}
{% macro harden_table(hosts) %}{% set word = {'ok': _('done'), 'kept': _('kept'), 'failed': _('failed'), 'waiting': _('waiting for SSH confirmation'),
  'confirmed': _('confirmed'), 'reverted': _('back (not confirmed)'), 'preview': _('would change')} %}
<table class="data"><tr><th>{{ _('Host') }}</th><th>{{ _('Step') }}</th><th>{{ _('Result') }}</th></tr>{% for host in hosts %}
{% if host.error %}<tr><td>{{ host.host }}</td><td>&ndash;</td><td><span class="b">{{ host.error }}</span></td></tr>{% endif %}
{% for row in host.results or [] %}<tr><td>{{ host.host if loop.first else '' }}</td><td>{{ row.step|t }}</td>
<td><span class="{{ {'failed': 'b', 'waiting': 'w', 'reverted': 'w'}.get(row.state, '') }}">{{ word.get(row.state, row.state) }}</span> <span class="h">{{ row.detail }}</span></td></tr>{% endfor %}{% endfor %}</table>{% endmacro %}
{% macro harden_live(job) %}<div class="cl-live" data-state="{{ job.state }}"><p>{{ _('Hardening the hosts, one after another') }} &hellip;</p>{{ harden_table(job.hosts or []) }}
<p class="h cl-off" hidden>{{ _('No answer from this host at the moment, it tries again.') }}</p></div>{% endmacro %}
{% macro cluster_view() %}{% set expert_url = url_for('show_page', slug='cluster', view='expert') %}
{% set cs, cu, off = (loaded['cluster-status'][1] if loaded.get('cluster-status', [false])[0] else {}), (loaded['cluster-update-status'][1] if loaded.get('cluster-update-status', [false])[0] else {}), (loaded['offline-status'][1] if loaded.get('offline-status', [false])[0] else {}) %}
{% set role = cs.role or 'none' %}{% set nodes = cs.nodes or [] %}{% set away = nodes|rejectattr('reachable')|list %}
{% macro go(anchor, label) %}{% if anchor in commands %}<a class="btn s" href="{{ expert_url }}#{{ anchor }}">{{ label }} &rsaquo;</a> {% endif %}{% endmacro %}
<div class="sec-grid">
<div class="card task" id="cluster-state"><h2>{{ _('Cluster') }}</h2>
{{ sec_line(_('This node'), {'none': _('not in a cluster'), 'master': _('master'), 'client': _('client')}.get(role, role) ~ (' (' ~ cs.name ~ ')' if cs.name else '')) }}
{% if role != 'none' %}{{ sec_line(_('Mode'), {'master-client': _('settings only on the master'), 'ha': _('settings on every node (HA)')}.get(cs.mode, cs.mode or '–')) }}{% endif %}
{% if role != 'none' and cs.breakglass is sameas false %}<p class="err">{{ _('Break-glass admin missing on this host.') }} <a class="btn s" href="{{ url_for('show_page', slug='sec', view='expert', next='cluster') }}#breakglass-issue">{{ _('Make it now') }} &rsaquo;</a></p>{% endif %}
{% if role == 'master' %}{% set nobg = nodes|selectattr('reachable')|selectattr('breakglass', 'sameas', false)|map(attribute='node')|list %}{% if nobg %}{{ sec_line(_('Break-glass admin missing on'), nobg|join(', '), 'b') }}{% endif %}
{{ sec_line(_('Nodes'), nodes|length ~ ((', ' ~ _('{} not reachable').format(away|length)) if away else ''), 'b' if away else '') }}
{% set behind = nodes|selectattr('reachable')|selectattr('behind')|list %}{% if behind %}{{ sec_line(_('Behind'), behind|map(attribute='node')|join(', '), 'w') }}{% endif %}
{% for item in nodes|selectattr('alarm') %}{{ sec_line(_('Alarm') ~ ' ' ~ item.node, item.alarm, 'b') }}{% endfor %}
{%- elif role == 'client' %}{{ sec_line(_('Master'), (cs.master or {}).get('name') or (cs.master or {}).get('host') or '–') }}{% endif %}
{% if cs.certificate_until %}{{ sec_line(_('Node certificate until'), cs.certificate_until) }}{% endif %}
<p>{% if role == 'none' %}{{ go('cluster-init', _('Start a cluster')) }}{{ go('cluster-join', _('Join a cluster')) }}{% elif role == 'master' %}{{ go('cluster-token', _('Add a node')) }}{{ go('cluster-status', _('Nodes')) }}{% else %}{{ go('cluster-status', _('Details')) }}{% endif %}</p></div>
{% set js = (loaded['cluster-join-status'][1] if loaded.get('cluster-join-status', [false])[0] else {}) %}
{% if role == 'none' and ('cluster-init' in commands or 'cluster-join-check' in commands) %}<div class="card task" id="cluster-wizard"><h2>{{ _('Set up a cluster') }}</h2>
<p><b>{{ _('Which host is the first master?') }}</b> {{ _('Choose it yourself: there is no default. Make it the master on that host, with the confirmation there.') }}</p>
<p class="warnbox" role="alert">{{ _('The master sets the admin logins, users, passwords and 2FA for all nodes. On joining, the users, passwords and 2FA of a node are replaced by those of the master: whoever has an account only on the node loses that access. The way back in stays: root on the console of the node (efactl admin-password).') }}</p>
<ol class="wsteps"><li>{{ _('On the server that becomes the master: make it the master, then a token for a node. The token is shown once and valid for 30 minutes, with the fingerprint of the master.') }}</li>
<li>{{ _('On each other server: the checks before the join, with the address of the master and the token (port, version, platform, time, maintenance mode). Compare the fingerprint it shows with the one of the master.') }}</li>
<li>{{ _('Join with that fingerprint. The node waits: no settings of the master yet.') }}</li>
<li>{{ _('Look at what the settings of the master replace here and confirm: a backup first, then the settings. Each step asks for your password and 2FA code.') }}</li></ol>
{% if 'breakglass-issue' in commands %}<p>{{ _('First on each host: its break-glass admin (the PDF with its codes). The logins of the master replace the others; it stays.') }}
<a class="btn s" href="{{ url_for('show_page', slug='sec', view='expert', next='cluster') }}#breakglass-issue">{{ _('Break-glass admin') }} &rsaquo;</a></p>{% endif %}
<p>{{ go('cluster-init', _('This server becomes the master')) }}{{ go('cluster-join-check', _('Checks before the join')) }}</p></div>
{%- elif role == 'master' and 'cluster-token' in commands %}<div class="card task" id="cluster-wizard"><h2>{{ _('Add a node') }}</h2>
<p class="h">{{ _('A token for each new node: shown once, valid for 30 minutes. On the node: the checks before the join, then join, then confirm.') }}</p>
<p>{{ go('cluster-token', _('Token for a node')) }}</p></div>
{%- elif cs.pending and 'cluster-activate' in commands %}<div class="card task" id="cluster-wizard"><h2>{{ _('Confirm the join') }}</h2>
{% set steps = {'backup': _('Backup'), 'activate': _('The master reaches this node'), 'settings': _('Settings of the master')} %}
{% if js.state in ('queued', 'running') %}<div id="cluster-live" data-url="{{ url_for('cluster_join_live') }}">{{ cluster_live(js) }}</div>
{%- else %}{% if js.state == 'failed' %}<p class="err">{{ _('Stopped at {}: {}').format(steps.get(js.step, js.step or '–'), js.error or '') }}</p>{% endif %}
<p class="h">{{ _('This node joined and waits. Look at what the settings of the master replace here, then confirm.') }}</p>
<form method="post" action="{{ url_for('run', name='cluster-join-preview') }}" style="display:inline"><input type="hidden" name="csrf" value="{{ csrf }}"><button class="s">{{ _('Show what changes') }}</button></form>
<p class="warnbox" role="alert">{{ _('The master sets the admin logins, users, passwords and 2FA for all nodes. On joining, the users, passwords and 2FA of a node are replaced by those of the master: whoever has an account only on the node loses that access. The way back in stays: root on the console of the node (efactl admin-password).') }}</p>
<form method="post" action="{{ url_for('run', name='cluster-activate') }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<div class="row"><label><input type="checkbox" name="understood" value="yes" required> {{ _('I understand that logins are taken over from the master') }}</label></div>
<div class="row"><label for="wiz-confirm">{{ _('Type yes to confirm') }}</label><input type="text" id="wiz-confirm" name="confirm" value="" required></div>
<div class="btns"><button class="p">{{ _('Back up and take the settings of the master') }}</button></div></form>
<p>{{ go('cluster-leave', _('Stop and leave the cluster')) }}</p>{% endif %}</div>
{%- elif js.state == 'done' and not cs.pending and role == 'client' %}<div class="card task" id="cluster-wizard"><h2>{{ _('Joined') }}</h2>
<p>{{ _('This node takes part in the cluster now.') }}{% if js.backup %} <span class="h">{{ _('Backup before: {}').format(js.backup) }}</span>{% endif %}</p><p>{{ go('cluster-status', _('Details')) }}</p></div>{% endif %}
{% if role == 'master' and 'cluster-harden' in commands %}{% set hj = (loaded['cluster-harden-status'][1] if loaded.get('cluster-harden-status', [false])[0] else {}) %}
<div class="card task" id="cluster-hardening"><h2>{{ _('Harden the cluster') }}</h2>
<p class="h">{{ _('Every host the same way: standards, operating system, kernel, sandbox; the SSH profile only on the hosts you tick, each confirms it with a new login. The firewall stays per host; nothing is ever lowered.') }}</p>
{% if hj.state in ('queued', 'running') %}<div id="cluster-live" data-url="{{ url_for('cluster_harden_live') }}">{{ harden_live(hj) }}</div>
{%- elif hj.hosts %}{{ harden_table(hj.hosts) }}{% endif %}
<p>{{ go('cluster-harden', _('Preview and harden')) }}</p></div>{% endif %}
<div class="card task" id="cluster-upd"><h2>{{ _('Staged updates') }}<span class="badge{{ ' on' if cu.enabled }}">{{ _('On') if cu.enabled else _('Off') }}</span></h2>
{% if cu.enabled %}{% set wm = cu.window_minutes or ((cu.window|float * 60)|int if cu.window else 60) %}{{ sec_line(_('Health window'), _('{} min').format(wm) if wm < 60 else (wm // 60) ~ ' h') }}{{ sec_line(_('First node'), cu.first or _('the first by name')) }}
{%- else %}<p class="h">{{ _('Off: every node installs an update by itself.') }}</p>{% endif %}
<p>{{ go('cluster-update-set', _('Settings')) }}</p></div>
<div class="card task" id="cluster-offline"><h2>{{ _('Operation without internet') }}</h2>
{{ sec_line(_('Updates from'), off.mirror or _('the eFa-next repository')) }}
{{ sec_line(_('Signed bundles'), _('trusted key set') if off.trusted_key else _('no key trusted')) }}
{% set age = off.get('virus_signatures_days') %}{% if age is not none %}{{ sec_line(_('Virus signatures'), _('{} days old').format(age), 'b' if age > 2 else '') }}{% endif %}
<p>{{ go('update-mirror-set', _('Settings')) }}{{ go('offline-bundle-make', _('Make a bundle')) }}</p></div>
{% if role == 'master' %}<div class="card task" id="cluster-all"><h2>{{ _('All nodes') }}</h2>
<p class="h">{{ _('Mail log, quarantine and queue of every node in one place.') }}</p>
<p>{{ go('cluster-maillog', _('Mail log')) }}{{ go('cluster-quarantine', _('Quarantine')) }}{{ go('cluster-queue', _('Queue')) }}</p></div>{% endif %}</div>{% endmacro %}
{#- Domain settings by task (Hans 2026-11-18, UI review: 13 cards in Standard): every own domain in one table (its domain
check light, role addresses, job applications), the EU relation, the domain check. The full cards per domain in Expert. -#}
{% macro domset_view() %}{% set expert_url = url_for('show_page', slug='domset', view='expert') %}
{% set dc, ro, ap, eu = (loaded['domain-check-status'][1] if loaded.get('domain-check-status', [false])[0] else {}), (loaded['role-status'][1] if loaded.get('role-status', [false])[0] else {}), (loaded['application-status'][1] if loaded.get('application-status', [false])[0] else {}), (loaded['eu-relation-status'][1] if loaded.get('eu-relation-status', [false])[0] else {}) %}
{% set rows = {} %}{% for r in dc.get('domains', []) %}{% set ignored = rows.setdefault(r.domain, {}).update(light=r.light, problems=r.problems|length) %}{% endfor %}
{% for r in ro.get('domains', []) %}{% set ignored = rows.setdefault(r.domain, {}).update(roles=r.on) %}{% endfor %}
{% set rules = {} %}{% for r in ap.get('domains', []) %}{% set ignored = rules.update({r.domain: r.mode}) %}{% endfor %}
{% set how = {'open': _('to everybody'), 'list': _('only listed addresses')} %}
{% macro go(anchor, label) %}{% if anchor in commands %}<a class="btn s" href="{{ expert_url }}#{{ anchor }}">{{ label }} &rsaquo;</a> {% endif %}{% endmacro %}
<div class="card task" id="domset-domains"><h2>{{ _('Your domains') }}</h2>
{% if rows %}<table class="data"><tr><th>{{ _('Domain') }}</th><th>{{ _('Domain check') }}</th><th>{{ _('Role addresses') }}</th><th>{{ _('Job applications') }}</th></tr>
{% for domain, r in rows|dictsort %}<tr><td data-label="{{ _('Domain') }}">{{ domain }}</td>
<td data-label="{{ _('Domain check') }}"><span class="{{ {'red': 'b', 'yellow': 'w'}.get(r.light, '') }}">{{ {'green': _('ok'), 'yellow': _('{} to look at').format(r.problems), 'red': _('{} problems').format(r.problems)}.get(r.light, _('not checked yet')) }}</span></td>
<td data-label="{{ _('Role addresses') }}">{{ _('on') if r.roles else (_('off') if r.roles is defined else '–') }}</td>
<td data-label="{{ _('Job applications') }}">{{ how.get(rules.get(domain, rules.get('*')), _('not set')) }}</td></tr>{% endfor %}</table>
{%- else %}<p class="empty">{{ _('No own domain yet.') }}</p>{% endif %}
{{ sec_line(_('Last domain check'), {'never': _('never')}.get(dc.last, dc.last or '–')) }}
{% if 'domain-check-run' in commands %}<form method="post" action="{{ url_for('run', name='domain-check-run') }}" style="display:inline"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="domain" value=""><button class="s">{{ _('Check all now') }}</button></form> {% endif %}
{{- go('domain-settings-show', _('Values of a domain')) }}{{ go('role-set', _('Role addresses')) }}{{ go('application-set', _('Job applications')) }}</div>
<div class="sec-grid">
<div class="card task" id="domset-eu"><h2>{{ _('EU relation') }}</h2>
{{ sec_line(_('All domains'), {'yes': _('yes'), 'no': _('no')}.get(eu.choice, _('not answered')), 'w' if not eu.choice else '') }}
{% if eu.domains %}{{ sec_line(_('Differ'), eu.domains|length) }}{% endif %}
<p class="h">{{ _('With EU relation: no failure reports, backups only in the EU.') }}</p>
<p>{{ go('eu-relation-set', _('Settings')) }}</p></div>
<div class="card task" id="domset-check"><h2>{{ _('Domain check') }}<span class="badge{{ ' on' if dc.mode == 'on' }}">{{ _('On') if dc.mode == 'on' else _('Off') }}</span></h2>
{{ sec_line(_('Weekly reminder'), _('on') if dc.prompt == 'on' else _('off')) }}
<p class="h">{{ _('Checks SPF, DKIM, DMARC, MTA-STS and TLS-RPT of every domain every 6 hours.') }}</p>
<p>{{ go('domain-check-set', _('Settings')) }}{{ go('domain-check-show', _('Details of a domain')) }}</p></div></div>{% endmacro %}
{% macro sec_line(label, text, cls='') %}<p class="sec-line"><span class="sec-k">{{ label }}</span> <span class="{{ cls }}">{{ text }}</span></p>{% endmacro %}
{#- 2026-12-01 (Hans): each finding of the security self check opens a small wizard in a popup: solve it, ignore it for a while or
for good. Ignored ones fold away with their reason; on the master the findings of every node, loaded after the page. -#}
{% macro sec_findings(st) %}{% set fixable = st.fixable or {} %}{% set can = 'security-ignore' in commands or 'security-fix' in commands %}
{% if st.findings %}<div class="tablewrap"><table class="stack secfind"><tr><th></th><th>{{ _('Finding') }}</th><th>{{ _('Detail') }}</th><th>{{ _('What to do') }}</th>{% if can %}<th><span class="sr">{{ _('Actions') }}</span></th>{% endif %}</tr>
{% for item in st.findings %}<tr><td><span class="dot {{ 'b' if item.level == 'problem' else 'w' if item.level == 'warning' else '' }}" title="{{ item.level }}"></span></td><td>{{ item.title|rt }}</td><td>{{ item.detail|rt }}</td><td>{{ item.fix|rt }}</td>
{% if can %}<td class="acts">{% if item.key %}<a class="btn s{{ ' p' if item.kind in fixable and 'security-fix' in commands }}" href="{{ url_for('secfix', key=item.key) }}" data-secfix>{{ _('Solve or ignore') }} &rsaquo;</a>{% endif %}</td>{% endif %}</tr>{% endfor %}</table></div>
{% elif st.checked %}<p>{{ _('No findings.') }}</p>{% endif %}
{% if st.ignored %}<details class="fold secign"><summary>{{ _('Ignored') }} <span class="pill">{{ st.ignored|length }}</span></summary><div class="tablewrap"><table class="stack">
<tr><th>{{ _('Finding') }}</th><th>{{ _('Reason') }}</th><th>{{ _('Until') }}</th><th>{{ _('By') }}</th>{% if 'security-ignore' in commands %}<th><span class="sr">{{ _('Actions') }}</span></th>{% endif %}</tr>
{% for item in st.ignored %}<tr><td>{{ item.title|rt }}</td><td>{{ item.ignore.reason }}</td><td class="nw">{{ item.ignore.until|when if item.ignore.until else _('for good') }}</td><td>{{ item.ignore.by }}, {{ item.ignore.at }}</td>
{% if 'security-ignore' in commands %}<td class="acts"><form method="post" action="{{ url_for('run', name='security-ignore') }}" data-stay="@card" data-done="{{ _('The finding is shown again.') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="key" value="{{ item.key }}"><input type="hidden" name="mode" value="remove"><button class="s">{{ _('Show again') }}</button></form></td>{% endif %}</tr>{% endfor %}</table></div></details>{% endif %}{% endmacro %}
{% macro sec_cluster(st) %}{% if st.cluster_role == 'master' and 'cluster-security' in commands %}<div class="card task" id="sec-cluster"><h2>{{ _('Findings of all nodes') }}</h2>
<div data-secfix-cluster="{{ url_for('sec_cluster') }}" aria-live="polite"><p class="h">{{ _('Loading ...') }}</p></div>
<p><a class="btn s" href="{{ url_for('show_page', slug='sec', view='expert') }}#cluster-cve">{{ _('CVE warnings of all nodes') }} &rsaquo;</a></p></div>
{% elif st.cluster_role == 'client' %}<p class="h">{{ _('This node shows its own findings. The master shows those of every node and can solve a finding for all nodes.') }}</p>{% endif %}{% endmacro %}
{% macro sec_view() %}
{% set expert_url = url_for('show_page', slug='sec', view='expert') %}
<div class="sec-grid">
{% set st, fl, cve, th = (loaded['security-status'][1] if loaded.get('security-status', [false])[0] else {}), (loaded['floor-status'][1] if loaded.get('floor-status', [false])[0] else {}), (loaded['cve-watch-status'][1] if loaded.get('cve-watch-status', [false])[0] else {}), (loaded['threat-status'][1] if loaded.get('threat-status', [false])[0] else {}) %}
<div class="card task" id="sec-state"><h2>{{ _('State of this server') }}</h2>
{{ sec_line(_('Self check'), (_('{} findings').format(st.findings|length) ~ ', ' ~ st.checked) if st.checked else _('not checked yet'), 'b' if st.findings else '') }}
{{ sec_line(_('Security minimum'), _('ok') if not fl.failed else _('{} settings set back').format(fl.failed|length), 'b' if fl.failed else '') }}
{{ sec_line(_('CVE watch'), (_('on') if cve.mode == 'on' else _('off')) ~ ((', ' ~ _('{} open').format(cve.alerts|length)) if cve.alerts else '') ~ ((', ' ~ cve.last) if cve.last else ''), 'b' if cve.alerts else '') }}
{{ sec_line(_('Attack alert'), _('ok') if th.level in (none, 'ok') else th.level, '' if th.level in (none, 'ok') else 'b') }}
{% if 'security-check' in commands %}<form method="post" action="{{ url_for('run', name='security-check') }}"><input type="hidden" name="csrf" value="{{ csrf }}"><div class="btns"><button class="p">{{ _('Check now') }}</button></div></form>{% endif %}
</div>
{% set ssh, allow = (loaded['ssh-root-status'][1] if loaded.get('ssh-root-status', [false])[0] else {}), (loaded['web-allowlist-show'][1] if loaded.get('web-allowlist-show', [false])[0] else {}) %}
<div class="card task" id="sec-access"><h2>{{ _('Admin access') }}</h2>
{{ sec_line(_('Root login through SSH'), {'off': _('Off'), 'key-only': _('With an SSH key only'), 'on': _('On, also with a password')}.get(ssh.mode, ssh.mode or '–'), 'b' if ssh.mode == 'on' else '') }}
{{ sec_line(_('Web interface from'), _('all addresses') if allow.mode in (none, 'all') else (allow.networks or '–')) }}
<p><a class="btn s" href="{{ expert_url }}#ssh-root-set">{{ _('Change access') }} &rsaquo;</a></p></div>
{% set lock = (loaded['login-lockout-status'][1] if loaded.get('login-lockout-status', [false])[0] else {}) %}
<div class="card task" id="sec-logins"><h2>{{ _('Logins') }}{% if 'login-lockout-set' in commands %}{{ toggle('login-lockout-set', commands['login-lockout-set'], lock.mode == 'on') }}{% endif %}</h2>
{{ sec_line(_('Lockout'), _('after {} failed logins in {} minutes, for {} hours').format(lock.tries, lock.minutes, lock.hours) if lock.mode == 'on' else _('off'), '' if lock.mode == 'on' else 'b') }}
{{ sec_line(_('Banned now'), (lock.banned_now or {}).values()|map('length')|sum) }}
{% set idle = (loaded['admin-idle-status'][1] if loaded.get('admin-idle-status', [false])[0] else {}) %}{% if idle %}{{ sec_line(_('Admin sessions end after'), _('{} minutes idle').format(idle.minutes), '' if idle.at_most_15 else 'b') }}{% endif %}
<p><a class="btn s" href="{{ url_for('show_page', slug='users') }}">{{ _('2FA of the users') }} &rsaquo;</a></p></div>
{% set tls = (loaded['tls-profile-status'][1] if loaded.get('tls-profile-status', [false])[0] else {}) %}
<div class="card task" id="sec-tls"><h2>{{ _('TLS') }}</h2>
{{ sec_line(_('Profile in effect'), tls.profile or '–') }}{{ sec_line(_('Web interface'), tls.web_protocols or '–') }}
<p>{% if 'tls-profile-set' in commands %}<a class="btn s" href="{{ expert_url }}#tls-profile-set">{{ _('Settings') }} &rsaquo;</a> {% endif %}{% if 'standards-show' in commands %}<a class="btn s" href="{{ url_for('show_page', slug='standards') }}">{{ _('Security standards') }} &rsaquo;</a>{% endif %}</p></div></div>
{#- The findings over the whole width: their columns and the button of each row need the room. -#}
{% if not expert and (st.findings or st.ignored) %}<div class="card task" id="sec-findings"><h2>{{ _('Findings of the self check') }}</h2>{{ sec_findings(st) }}
<p><a class="btn s" href="{{ expert_url }}#security-check-set">{{ _('Settings') }} &rsaquo;</a></p></div>{% endif %}
{{ sec_cluster(st) }}{% endmacro %}
{% if page.slug == 'sec' %}{{ sec_view() }}{% endif %}
{% if page.slug == 'domset' and not expert %}{{ domset_view() }}{% endif %}
{% if page.slug == 'cluster' and not expert %}{{ cluster_view() }}{% endif %}
{#- Maintenance & update by task (Hans 2026-11-17): the Update card (versions, pending, automatic updates, restart), then the
maintenance mode and power; the full cards in Expert. -#}
{% macro maint_view() %}{% if 'update-system' in names %}{{ card('update-system') }}{% endif %}
{% set expert_url = url_for('show_page', slug='maint', view='expert') %}<div class="sec-grid">
<div class="card task" id="maint-mode"><h2>{{ _('Maintenance mode') }}{% if 'maintenance-set' in commands %}{{ toggle('maintenance-set', commands['maintenance-set'], values.get('maintenance_mode')) }}{% endif %}</h2>
<p class="h">{{ _('On: the service monitor does not restart stopped services. Switch it off when you are done.') }}</p></div>
<div class="card task" id="maint-power"><h2>{{ _('Power') }}</h2><p class="h">{{ _('Both interrupt mail and ask first.') }}</p>
<p>{% if 'reboot' in commands %}<a class="btn s" href="{{ expert_url }}#reboot">{{ _('Reboot') }} &rsaquo;</a> {% endif %}{% if 'halt' in commands %}<a class="btn s" href="{{ expert_url }}#halt">{{ _('Shut down') }} &rsaquo;</a>{% endif %}</p></div></div>{% endmacro %}
{% set maint_own = ['update-system'] if page.slug == 'maint' else [] %}{% if page.slug == 'maint' %}{{ maint_view() }}{% endif %}
{% if page.slug == 'files' and not expert %}{{ files_view() }}{% endif %}
{% if page.slug == 'spam' and not expert %}{{ spam_view() }}{% endif %}
{% if page.slug == 'net' and not expert %}{{ net_view() }}{% endif %}
{% if page.slug == 'export' and not expert %}{{ mon_view() }}{% endif %}
{% set ns = namespace(hidden=0) %}
{% set bec_own = ['bec-status', 'bec-set', 'bec-vip-set', 'bec-partner-set'] if page.slug == 'bec' and loaded.get('bec-status', (false,))[0] else [] %}{% if bec_own %}{{ bec_view() }}{% endif %}
{% set t_on = page.slug == 'account' and loaded.get('totp-status', (false, {}))[1].get('active') %}
{% set acc_own = ['whoami', 'totp-status', 'account-show', 'session-end', 'passkey-register', 'passkey-remove', 'totp-confirm' if t_on else 'none', 'totp-recovery-new' if t_on else 'none']
                 + ([] if t_on else ['totp-recovery-new', 'totp-disable']) if page.slug == 'account' else [] %}{% if page.slug == 'account' %}{{ account_overview() }}{% endif %}
{% if page.slug == 'flow' %}{{ flow_rest() }}{% else %}
{#- 6.0.0.6.6 (Hans 2026-11-18): long pages read like a menu. First which cards each section shows; from four sections on
    (or three with 8 cards and more) only the first (the most important) is open, plus any with a warning or the card just used. Closed sections name their
    cards, so the page reads as its own menu; one button opens all. Card titles drop the part that the section already says. -#}
{% set plan = [] %}{% for section in page.sections %}{% set all = section[1]|select('in', names)|reject('in', hidden_cards)|reject('in', merged)|reject('in', bec_own)|reject('in', acc_own)|reject('in', maint_own)|list %}
{% set shown = [] %}{% set warned = [] %}{% for name in all %}{% if expert or card_level(name, commands[name], section, page.slug) == 'standard' %}{% set ignored = shown.append(name) %}
{%- else %}{% set ns.hidden = ns.hidden + 1 %}{% if warnings_of(loaded.get(name)) %}{% set ignored = warned.append(name) %}{% endif %}{% endif %}{% endfor %}
{% if shown or warned %}{% set ignored = plan.append((section, shown, warned)) %}{% endif %}{% endfor %}
{% set titled = plan|selectattr('0.0')|list %}{% set cards = namespace(n=0) %}{% for section, shown, warned in titled %}{% set cards.n = cards.n + shown|length %}{% endfor %}
{% set long_page = page.slug != 'account' and (titled|length >= 4 or (titled|length == 3 and cards.n >= 8)) %}
{% if long_page %}<div class="secindex"><button type="button" class="secall" hidden data-open="{{ _('Open all') }}" data-close="{{ _('Close all') }}">{{ _('Open all') }}</button></div>{% endif %}
{% set sn = namespace(i=0) %}{% set one_column = ('account', 'log', 'quar', 'held', 'queue', 'dash') %}{% for section, shown, warned in plan %}
{#- A page with one section that only repeats (a part of) the page title shows its cards without that heading. -#}
{% set section = ('',) + section[1:] if plan|length == 1 and section[0] and (section[0]|t|lower) in (page.title|t|lower) else section %}
{% if section[0] %}{% set sn.i = sn.i + 1 %}{% set alert = warned or result_name in shown or (error and result_name in section[1]) or shown|select('card_alert', loaded)|list %}
{%- set open = alert or (sn.i == 1 if long_page else section|length < 3 or (not expert and section[2] != 'folded')) %}
{%- set ignored = card_prefixes(section[0]|t, page.title|t, shown|map('card_title', commands)|list) -%}
<details class="section" id="sec-{{ sn.i }}"{% if open %} open{% endif %}><summary>{{ section[0]|t }}{% if long_page %}{% set teaser = section_teaser(card_groups(shown, commands)|map('first')|map('card_title', commands)|map('strip_prefix')|list, section[0]|t) %}{% if teaser %}<span class="secteaser">{{ teaser }}</span>{% endif %}{% endif %}</summary><div class="secbody{% if page.slug in one_column %} one{% endif %}">{% else %}{% set ignored = card_prefixes(page.title|t, shown|map('card_title', commands)|list) %}{% endif %}
{#- Values are for the expert view, but what asks for an action shows in the standard view too, as a short message. -#}
{% for name in warned %}<div class="card warncard" id="{{ name }}">{% for text in warnings_of(loaded.get(name)) %}<p class="warnbox" role="alert">{{ text }}</p>{% endfor %}</div>{% endfor %}
{% set grouped = {} %}{% set followers = [] %}{% if page.slug not in ('account', 'log', 'dash') %}{% for head, rest in card_groups(shown, commands) if rest %}{% set ignored = grouped.update({head: rest}) %}{% set ignored = followers.extend(rest) %}{% endfor %}{% endif %}
{% for name in shown %}{% if page.slug == 'account' and name in ('password-change', 'passkey-status', 'totp-disable', 'account-email-set', 'session-list', 'account-set', 'my-settings-set') or (t_on and name == 'totp-setup') %}
{%- if name == 'session-list' %}{{ account_sessions() }}{% elif name == 'passkey-status' %}{{ account_fold(_('Passkeys'), ['passkey-status', 'passkey-register', 'passkey-remove'], 'passkeys-fold') }}
{%- elif name == 'totp-setup' %}{{ account_fold(_('2FA: new app or new recovery codes'), ['totp-setup', 'totp-confirm', 'totp-recovery-new'], 'totp-fold') }}
{%- else %}{{ account_fold(short_title(commands[name].title)|t, [name], name ~ '-fold') }}{% endif %}
{%- elif page.slug == 'log' and name == 'maillog-search' %}<div class="duo">{{ card(name) }}{% if 'mail-check' in commands %}{{ mail_check_card() }}{% endif %}</div>
{%- elif name == 'release-upgrade-status' and 'release-upgrade' in commands and loaded.get('release-upgrade-status') %}{{ ru_card() }}
{%- if expert %}<details class="cfold ruexpert"><summary>{{ _('Single steps and status (expert)') }}</summary>{{ card('release-upgrade-status') }}{{ card('release-upgrade') }}</details>{% endif %}
{%- elif name == 'release-upgrade' and 'release-upgrade-status' in shown and loaded.get('release-upgrade-status') %}
{%- elif page.slug == 'log' and name == 'message-search' %}{% if 'maillog-search' not in shown %}{{ advanced_search_button() }}{% endif %}{% elif name in grouped %}{{ card_group(name, grouped[name], section[0]|t) }}{% elif name not in followers %}{{ card(name) }}{% endif %}{% endfor %}{% if section[0] %}</div></details>{% endif %}{% endfor %}{% set ignored = card_prefixes() %}
{% set others = names|reject('in', page.commands)|reject('in', hidden_cards)|list %}{% if others %}{% if expert %}<details class="section"><summary>Other</summary>
{% for name in others %}{{ card(name) }}{% endfor %}</details>{% else %}{% set ns.hidden = ns.hidden + others|length %}{% endif %}{% endif %}{% endif %}
{% if page.slug == 'log' and 'mail-check' in commands and 'maillog-search' not in names %}{{ mail_check_card() }}{% endif %}
{% if page.slug == 'disclaimer' and 'disclaimer-import' in commands %}<div class="card" id="disclaimer-import"><h2>{{ _('Disclaimer: import a ZIP') }}</h2>
<p class="h">{{ _('manifest.json, body.html and/or body.txt, media/ and attachments/. Checked whole before anything changes.') }}</p>
<form method="post" enctype="multipart/form-data" action="{{ url_for('disclaimer_import') }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<div class="row"><label for="disclaimer-zip">{{ _('ZIP, up to 5 MB') }}</label><input type="file" id="disclaimer-zip" name="zip" accept=".zip,application/zip" required></div>
<div class="row"><label><input type="checkbox" name="dry_run" value="on" checked> {{ _('Only check and show') }}</label></div>
<div class="btns"><button class="p">{{ _('Import') }}</button></div></form>
{% set dok, dout = loaded.get('disclaimer-status') or (False, {}) %}{% set templates = (dout.get('templates') if dok else []) or [] %}{% if templates and 'disclaimer-export' in commands %}
<form method="post" action="{{ url_for('disclaimer_export') }}"><input type="hidden" name="csrf" value="{{ csrf }}">
<div class="row"><label for="disclaimer-export-id">{{ _('Export as ZIP') }}</label><select id="disclaimer-export-id" name="id">{% for item in templates %}<option>{{ item.id }}</option>{% endfor %}</select></div>
<div class="btns"><button>{{ _('Download ZIP') }}</button></div></form>{% endif %}</div>{% endif %}
{% if ns.hidden %}<p class="h expert-note">{{ _('More on this page in the expert view:') }} {{ ns.hidden }} {{ viewform('expert', _('Show')) }}</p>{% endif %}{% endif %}</main>""")


# nginx sends the address of the browser in X-Real-IP, with this key in X-Efa-Proxy (efactl web-harden writes both): another
# local process that talks to 127.0.0.1:8080 itself gets its own address, so it cannot forge one for the audit, the lockout
# and the admin allowlist.
PROXY_KEY_FILE = WEB_DIR + '/proxy.key' if not os.environ.get('EFA_WEB_MODE') == 'portal' else os.environ.get('EFA_ETC', '/etc') + '/efa-portal/proxy.key'


def _proxy_key():
    try:
        with open(PROXY_KEY_FILE, 'rb') as f:
            return f.read().strip()
    except OSError:
        return b''


PROXY_KEY = _proxy_key()


def client_address():
    """The address of the browser: X-Real-IP only from nginx (its key in X-Efa-Proxy), else the peer of the socket."""
    global PROXY_KEY
    if not PROXY_KEY:
        # Audit 2026-12-31: a key written after the start (efactl web-harden) counts without a restart.
        PROXY_KEY = _proxy_key()
    sent = request.headers.get('X-Efa-Proxy', '').encode()
    if PROXY_KEY and hmac.compare_digest(sent, PROXY_KEY):
        return request.headers.get('X-Real-IP', request.remote_addr or '')
    if sent or request.headers.get('X-Real-IP'):
        # A request through nginx whose key cannot be checked (key file unreadable, include of nginx missing) or a forged
        # header: the address of the browser is unknown, never the 127.0.0.1 of nginx, which the admin allowlist lets through
        # (fail closed; efactl web-harden writes both again).
        app.logger.error('efa-web proxy key missing or wrong (%s): browser address unknown, efactl web-harden', PROXY_KEY_FILE)
        return ''
    return request.remote_addr or ''


def acting_as():
    """Tells efactl who works: it holds the rights of the roles and limits the results. The main admin has no user entry."""
    if not has_request_context():
        return []
    user = g.get('api_user') or session.get('user')
    client = client_address()
    # A token bound to one tenant reaches only that tenant.
    limit = [f"--limit-tenant={g.api_tenant}"] if g.get('api_user') and g.get('api_tenant') else []
    sid = session.get('sid')
    return [f'--client={client}'] + limit + ([f'--as={user}'] if user else []) + ([f'--session={session_sha(sid)}'] if sid else [])


STRICT_FILE = os.environ.get('EFA_ETC', '/etc') + '/eFa/audit-strict.json'
strict_cache = {'mtime': None, 'on': False}
# Polled by the pages themselves, or files without a meaning of their own.
STRICT_SKIP = {'sec_cluster', 'flow_icon', 'dash_js', 'copy_js', 'live_js', 'advanced_js', 'advanced_search_live', 'wizard_js', 'dialog_js', 'wizard_test', 'load_card', 'update_live', 'ru_live', 'threat_banner', 'status_board', 'static', 'logo', 'brand_logo', 'favicon', 'icon', 'stay_js'}


def reader_language():
    """The language of My settings, kept in the session from the login on, or the one the browser asks for."""
    if 'lang' not in session and session.get('admin'):
        ok, prefs = efactl('my-settings')
        session['lang'] = prefs.get('language', 'auto') if ok else 'auto'
        session['view'] = prefs.get('view', 'standard') if ok else 'standard'
    return efa_i18n.pick(session.get('lang') or system_language(), request.headers.get('Accept-Language'))


def system_language():
    try:
        with open(LANGUAGE_FILE) as f:
            found = f.read().strip()
    except OSError:
        return 'auto'
    return found if found in efa_i18n.LANGUAGES else 'auto'


# The translation of the request (a page calls translate about a thousand times; g costs a context lookup each time). Set at
# the first text of a request, cleared at its start and end, so a thread never takes the language of an earlier request.
request_translate = contextvars.ContextVar('request_translate', default=None)


def translate(text):
    """A text of the interface in the language of the reader. Texts without a translation stay English."""
    if not text:
        return text
    lookup = request_translate.get()
    if lookup is None:
        if not has_request_context():
            return text
        if 'lang' not in g:
            g.lang = reader_language()
        lookup = efa_i18n.catalog(g.lang).gettext if g.lang != 'en' else (lambda same: same)
        request_translate.set(lookup)
    return lookup(text)


def runtime_text(text):
    """A text efactl built from a template with values (UI-1), in the language of the reader."""
    if not text or not has_request_context():
        return text
    if 'lang' not in g:
        g.lang = reader_language()
    return efa_i18n.runtime(text, g.lang)


# Also for the texts made in Python: scripts/i18n_extract.py collects every quoted text in a call of _ in this file.
_ = translate
app.jinja_env.filters['t'] = translate


def N_(text):
    """A text in English now, translated where it is shown (runtime_text): the dashboard notices, whose key must not depend on the
    language of the reader. scripts/i18n_extract.py collects these too."""
    return text
app.jinja_env.filters['rt'] = lambda text: runtime_text(text)


def ago(value):
    """A time as its age (just now, 5 min, 3 h, else the day); the full time goes into the title. A text of the database or seconds since 1970."""
    try:
        then = value if isinstance(value, (int, float)) else datetime.datetime.fromisoformat(str(value)[:19]).timestamp()
    except ValueError:
        return value
    seconds = time.time() - then
    if seconds < 60:
        return _('just now')
    if seconds < 3600:
        return f'{int(seconds // 60)} min'
    if seconds < 86400:
        return f'{int(seconds // 3600)} h'
    return time.strftime('%Y-%m-%d', time.localtime(then))


app.jinja_env.filters['ago'] = ago
app.jinja_env.globals['_'] = translate
app.jinja_env.globals['portal_mode'] = PORTAL
app.jinja_env.globals['lang_pill'] = efa_style.lang_pill
app.jinja_env.globals['ui_lang'] = reader_language
# Keys of efactl output that name the product: shown as eFa-next, not upper-cased to "EFA INSTALLED" (NAME-UI).
KEY_LABELS = {'efa_installed': 'eFa-next installed', 'efa_latest': 'eFa-next latest', 'efa_update': 'eFa-next update available'}
app.jinja_env.globals['KEY_LABELS'] = KEY_LABELS
# 6.0.0.9: the words a status row shows as a whole value (on, off, yes ...) in the language of the reader; any other text (names,
# addresses, numbers) stays as it is.
STATUS_WORDS = {N_('on'), N_('off'), N_('yes'), N_('no'), N_('set'), N_('not set'), N_('by hand'), N_('automatic'), N_('returning'),
                N_('up'), N_('down'), N_('not asked yet'), N_('ok'), N_('low'), N_('full'), N_('more than a year'),
                N_('no, only while the outage mode is on'), N_('on: unknown addresses without a cached answer get 450, the sender tries again')}
app.jinja_env.globals['STATUS_WORDS'] = STATUS_WORDS


def help_text(name, arg=None):
    """The help of a card (arg None) or of one of its fields, in the language of the reader; empty when there is none."""
    text = efa_help.FIELD.get(name, {}).get(arg) if arg else efa_help.CARD.get(name)
    return translate(text) if text else ''


app.jinja_env.globals['help_text'] = help_text
app.jinja_env.globals['first_sentence'] = efa_help.first_sentence
app.jinja_env.globals['short_title'] = efa_help.short_title
app.jinja_env.globals['web_label'] = efa_help.web_label


# 6.0.0.6.6 (Hans 2026-11-18): in a section the card titles drop the part before ": " that the section, the page or another card
# of the section already names ("Users: lock" under "Users" reads "Lock"). Per request, set by the section loop of PAGE_TEMPLATE.
# 6.0.0.6.6: on these pages several cards read the same status; only the first shows it under the status title, the others
# keep their own title ("Data loss prevention: own rule") and so go under the first as a fold instead of a second card with
# the same title and the same values.
STATUS_ONCE = {'dlp-status', 'pdf-status', 'disclaimer-status', 'archive-status', 'audit-strict-status', 'bec-status'}
STATUS_FIRST = {}
for _name, _status in STATUS_OF.items():
    STATUS_FIRST.setdefault(_status, _name)


def status_of_card(name):
    """The status read whose values a card shows, or None."""
    status = STATUS_OF.get(name)
    return None if status in STATUS_ONCE and STATUS_FIRST.get(status) != name else status


def card_title(name, commands):
    """The title a card shows: that of its status read (efa_nav.STATUS_OF) if there is one, short and in the reader's language."""
    cmd = commands.get(status_of_card(name)) or commands.get(name) or {}
    return translate(efa_help.short_title(cmd.get('title') or name))


def card_prefixes(*titles):
    """Remember the names a card title may drop in the current section; no argument forgets them (after the section)."""
    found = set()
    for item in titles:
        for text in item if isinstance(item, (list, tuple)) else (item,):
            if text and ': ' not in text:
                found.add(text.casefold())
                # "Data of one person (GDPR)" names GDPR too, so "GDPR: export ..." shows as "Export ...".
                found.update(short.casefold() for short in re.findall(r'\(([^()]{2,12})\)\s*$', text))
    g.card_prefixes = found
    return ''


def strip_prefix(title):
    """The title without its head when the head is one of the names of the section; the rest starts with a capital."""
    head, sep, tail = str(title).partition(': ')
    if sep and tail and head.casefold() in getattr(g, 'card_prefixes', ()):
        return tail[:1].upper() + tail[1:]
    return title


def card_groups(names, commands):
    """6.0.0.6.6 (Hans 2026-11-18: "sinnvoll zusammenfassbare dinge zusammenfassen"): the cards of a section, each with the cards
    that only act on it. A card whose (English) title is that of an earlier card plus ": ..." ("Users: lock" after "Users") goes
    under it as a fold; the rest stay cards of their own. [(head, [followers])] in the order of the menu."""
    groups, heads = [], {}
    for name in names:
        cmd = commands.get(status_of_card(name)) or commands.get(name) or {}
        title = efa_help.short_title(cmd.get('title') or name)
        head, sep, _rest = title.partition(': ')
        if sep and head in heads:
            groups[heads[head]][1].append(name)
            continue
        heads.setdefault(title, len(groups))
        groups.append((name, []))
    return groups


def section_teaser(titles, section_title):
    """What a closed section holds: its card titles once each, without the one that only repeats the section title."""
    seen, out = {str(section_title).casefold()}, []
    for title in titles:
        if str(title).casefold() not in seen:
            seen.add(str(title).casefold()); out.append(str(title))
    return ' · '.join(out)


def card_alert(name, loaded):
    """True when the card or its status read carries a warning, so its section opens by itself."""
    return any(warnings_of(loaded.get(key)) for key in (name, STATUS_OF.get(name)) if key in loaded)


app.jinja_env.filters['card_title'] = card_title
app.jinja_env.globals['card_title'] = card_title
app.jinja_env.globals['status_of_card'] = status_of_card
app.jinja_env.globals['ru_view'] = lambda output: ru_view(output)
app.jinja_env.globals['ru_hours'] = efa_release_upgrade.REPORT_HOURS
app.jinja_env.globals['ru_live_view'] = lambda output: ru_live_view(output)
app.jinja_env.filters['strip_prefix'] = strip_prefix
app.jinja_env.globals['strip_prefix'] = strip_prefix
app.jinja_env.globals['card_prefixes'] = card_prefixes
app.jinja_env.tests['card_alert'] = card_alert
app.jinja_env.globals['section_teaser'] = section_teaser
app.jinja_env.globals['card_groups'] = card_groups
SETUP_VARIANT_FILE = os.environ.get('EFA_ETC', '/etc') + '/eFa/setup-variant.json'
setup_variant_seen = {'mtime': None, 'locked': False}


def eu_locked():
    """6.0.0.5: with the EU link of the setup the EU rules apply hard (efa_setup). Read again only when the file changed."""
    try:
        mtime = os.stat(SETUP_VARIANT_FILE).st_mtime
    except OSError:
        return False
    if mtime != setup_variant_seen['mtime']:
        try:
            with open(SETUP_VARIANT_FILE) as f:
                state = json.load(f)
        except (OSError, ValueError):
            state = {}
        setup_variant_seen.update(mtime=mtime, locked=efa_setup.eu_locked(state))
    return setup_variant_seen['locked']


app.jinja_env.globals['eu_locked'] = eu_locked
# The pages are fixed strings: compiled once, not on every request (that took 0.2 s a page).
app.jinja_env.from_string = functools.lru_cache(maxsize=64)(app.jinja_env.from_string)


def strict_on():
    """Strict audit mode, read again only when its file changed."""
    try:
        mtime = os.stat(STRICT_FILE).st_mtime
    except OSError:
        return False
    if mtime != strict_cache['mtime']:
        try:
            with open(STRICT_FILE) as f:
                strict_cache.update(mtime=mtime, on=bool(json.load(f).get('on')))
        except (OSError, ValueError):
            strict_cache.update(mtime=mtime, on=False)
    return strict_cache['on']


def strict_object(path, values):
    """Path and parameters of a request for the audit log, secrets masked."""
    shown = {key: '***' if re.search(r'pass|secret|token|key|csrf', key, re.I) else value[:200] for key, value in values.items()}
    return (path + (' ' + json.dumps(shown, sort_keys=True) if shown else ''))[:500]


def portal_who():
    """Session and address of the request, for portal calls made outside it."""
    return client_address(), session.get('sid')


def portal_call(args, secrets_in=None, who=None):
    """The portal: one request to efa-portal-helper, which knows the login of the session and runs efactl for it."""
    client, sid = who or (portal_who() if has_request_context() else ('', None))
    line = json.dumps({'args': list(args), 'secrets': list(secrets_in or []), 'sid': sid, 'client': client}).encode() + b'\n'
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(130)
            sock.connect(PORTAL_SOCKET)
            sock.sendall(line)
            reply = sock.makefile('rb').readline()
        answer = json.loads(reply)
        return bool(answer['ok']), answer['answer']
    except (OSError, ValueError, KeyError) as err:
        app.logger.error('efa-portal-helper %s failed: %s', args[:1], err)
        return False, {'error': 'The portal service does not answer, try again later.'}


RUNNER_CONNECT_TRIES = 6


def runner_call(args, secrets_in):
    """efactl through efactl-runner. None when the runner is not there; False when the call itself broke off."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(130)
        for attempt in range(RUNNER_CONNECT_TRIES):
            try:
                sock.connect(RUNNER_SOCKET)
                break
            except BlockingIOError:
                # The backlog is full for a moment (EAGAIN): a short wait, then again with a new socket.
                sock.close()
                time.sleep(0.05 * (attempt + 1))
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(130)
            except OSError as err:
                app.logger.error('efactl-runner does not answer: %s', err)
                return None
        else:
            app.logger.error('efactl-runner does not answer: its backlog stayed full')
            return None
        try:
            # b'N': no pipe goes with this call (the protocol of efactl-runner).
            sock.sendall(b'N' + json.dumps({'args': list(args), 'secrets': list(secrets_in or [])}).encode() + b'\n')
            reply = json.loads(sock.makefile('rb').readline())
            return subprocess.CompletedProcess(args, reply['code'], reply['stdout'], reply['stderr'])
        except (OSError, ValueError, KeyError, TypeError) as err:
            app.logger.error('efactl-runner %s failed: %s', args[:1], err)
            return False
    finally:
        sock.close()


def runner_stream(args, stdin=None, stdout=None):
    """Starts an efactl call whose stdin or stdout is a pipe end of efa-web, handed to efactl-runner over the socket. The
    caller closes its copy of that end, moves the data through the other end, then reads the answer with stream_reply.
    None when the runner does not answer."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(STREAM_SECONDS + 10)
    try:
        sock.connect(RUNNER_SOCKET)
        socket.send_fds(sock, [b'F'], [fd for fd in (stdin, stdout) if fd is not None])
        sock.sendall(json.dumps({'args': list(args), 'secrets': [], 'stdin_fd': stdin is not None,
                                 'stdout_fd': stdout is not None}).encode() + b'\n')
    except OSError as err:
        sock.close()
        app.logger.error('efactl-runner %s failed: %s', args[-1:], err)
        return None
    return sock


def stream_reply(sock):
    """(ok, answer) of a call started with runner_stream; the answer is {} when its output went into the pipe."""
    try:
        reply = json.loads(sock.makefile('rb').readline())
        code, out, err = reply['code'], reply['stdout'], reply['stderr']
    except (OSError, ValueError, KeyError, TypeError) as error:
        app.logger.error('efactl-runner stream failed: %s', error)
        return False, {'error': 'efactl failed, see the log.'}
    finally:
        sock.close()
    try:
        return code == 0, json.loads(out) if out else {}
    except ValueError:
        app.logger.error('efactl failed: %s', err)
        return False, {'error': 'efactl failed, see the log.'}


# Jobs and checks that work or take seconds: they run from their button, never just by opening a page.
ON_BUTTON = {'security-check', 'standards-check', 'form-check', 'cluster-dkim-apply', 'cluster-content-apply', 'fuzzy-cluster-apply',
             'cluster-join-preview'}  # asks the master for its snapshot: only on the button of the cluster wizard


def on_button_only(name):
    return name in ON_BUTTON or name in HIDDEN_CARDS or name.endswith('-run')


# Reads that are slow or change seldom, kept this many seconds per login. An older answer is shown at once and renewed in the
# background; every change made through this web interface empties the cache. Strict audit mode reads every time.
READ_CACHE_SECONDS = {'flow-status': 30, 'schema': 300, 'bayes-status': 600, 'ssh-root-status': 300, 'rotation-status': 300, 'dkim-check': 300, 'rbl-show': 300,
                      'security-status': 60, 'backup-list': 60, 'dash-stats': 20, 'update-pending': 300, 'neural-status': 60,
                      'firewall-show': 30, 'settings': 10, 'status': 10, 'switches-status': 10, 'harvest-status': 30, 'tenant-list': 30, 'group-list': 30,
                      'dane-status': 60, 'ml-status': 60, 'audit-strict-status': 60, 'audit-verify': 60, 'user-list': 10, 'session-list': 10,
                      # About 70 ms (postconf and systemd): it set the time of the spam page (budget 100 ms).
                      'cdr-status': 30,
                      # The Security page: postconf, sshd -T and fail2ban-client per jail; up to 211 ms right after a restart (budget 100 ms).
                      'tls-profile-status': 60, 'ssh-profile-status': 60, 'os-harden-status': 60, 'milter-health-status': 60, 'login-lockout-status': 30,
                      # The rest of the Security page: history 57 ms, firewall guard 45 ms, the others 2 to 15 ms each (measured for 6.0.0.6); read
                      # in parallel they kept the page at 99 to 108 ms. A change through the interface clears the cache anyway.
                      'history-list': 30, 'firewall-guard-status': 30, 'service-harden-status': 60, 'floor-status': 60,
                      'setup-variant-status': 60, 'cve-watch-status': 60, 'four-eyes-list': 10, 'web-allowlist-show': 30,
                      # The Spam page of 6.0.0.5: systemctl, the database and file reads, 50 to 100 ms each, 116 to 147 ms the page.
                      'ole-status': 30, 'pyzor-status': 30, 'retro-status': 60, 'qr-status': 30, 'unlock-status': 30, 'scan-status': 30, 'own-block-status': 30,
                      'sandbox-status': 30,
                      # The users page: up to 150 ms. totp-status and passkey-status are not kept: a change on the console must show at once.
                      'incident-list': 30,
                      # The held mail page: 8 reads, up to 172 ms (budget 100 ms). A form of this interface clears the cache at once.
                      'uq-status': 30, 'graymail-status': 30, 'user-spam-status': 30, 'recall-list': 30,
                      # R7-3: in a cluster the held mail of all nodes (master, then every node, up to 3 s each); per login, a form clears it.
                      'uq-list': 30,
                      # Network, DNS & certificate (6.0.0.6.4, with the resolver for other networks on it): nmcli, unbound-control, the
                      # TLSA and MTA-STS reads, 80 to 140 ms each; read in parallel the page took 93 to 118 ms (budget 100 ms).
                      'network-show': 30, 'interfaces-list': 30, 'dns-zone-list': 30, 'dns-forward-status': 30, 'dns-share-list': 30, 'hosts-list': 30,
                      'tlsa-show': 60, 'mta-sts-show': 60,
                      # Maintenance & update (6.0.0.7): it shows the cards of every command without a page of its own, 21 reads,
                      # 13 of them uncached at 12 to 40 ms each; the page took 66 to 101 ms (budget 100 ms). Not update-status,
                      # update-progress and release-upgrade-status (they follow a running update), not search-saved (a search does not
                      # empty the cache).
                      'autoupdate-status': 30, 'environment-status': 30, 'os-check-status': 30, 'web-http2-status': 30, 'legal-status': 30,
                      'email-recovery-status': 30, 'cluster-snapshot': 30, 'outbound-hold-status': 30}
# 6.0.0.10 (Hans 2026-12-15: 100 ms stay, the pages get faster): the reads without a cache of the pages over
# the budget in the CI, 20 to 105 ms each and up to 11 on one page (Files). Status and settings only; not
# whoami, totp-status, passkey-status, breakglass-status, admin-idle-status and fim-status (a change on the
# console or an alarm must show at once), not the update state, the queues, the outage mode and the cluster
# status (they follow what runs now). Read when a page needs them, not at the start of efa-web: 55 more reads at once
# made every start of efa-web about a second slower (web-restart of the CI).
READ_CACHE_LATER = {'mitigation-status': 30, 'mitigation-list': 30, 'emergency-login-status': 30,
                    'cdr-list': 30, 'tracking-status': 30, 'attachment-status': 30, 'scanner-status': 30, 'lookalike-status': 30,
                    'phish-status': 30, 'links-status': 30, 'clam-source-status': 30, 'sanesecurity-status': 30, 'banner-status': 30,
                    'yara-community-status': 30, 'threat-status': 30, 'login-banner-status': 30,
                    'trap-status': 30, 'greylisting-status': 30, 'outbreak-status': 30, 'ml-settings': 30, 'neural-settings': 30,
                    'subject-get': 30, 'community-status': 30, 'fuzzy-status': 30, 'content-rules-status': 30,
                    'backup-restore-test-status': 30, 'backup-target-list': 30, 'backup-key-show': 300, 'report-status': 30,
                    'mailreport-today': 30, 'mailreport-yesterday': 300, 'mailreport-week': 300, 'geoip-status': 60,
                    'my-settings': 30, 'account-show': 30, 'retention-status': 30, 'pseudonymise-status': 30,
                    'wazuh-status': 30, 'otlp-status': 30, 'siem-status': 30, 'cluster-join-status': 30, 'offline-status': 30,
                    'cluster-harden-status': 60, 'cluster-mx-check': 60, 'postscreen-status': 30, 'blocklist-show': 30, 'feed-status': 30,
                    'domain-pending-list': 30, 'ldap-status': 30, 'api-status': 30, 'oidc-status': 30, 'standards-show': 60,
                    'role-status': 30, 'eu-relation-status': 60, 'application-status': 30, 'domain-check-status': 60}
READ_CACHE_SECONDS.update(READ_CACHE_LATER)
read_cache = {}
read_cache_lock = threading.Lock()
# The threads of the parallel reads of a page, started once (8 new threads per page took about 5 ms); shared by the pages at once.
READ_POOL = concurrent.futures.ThreadPoolExecutor(max_workers=16, thread_name_prefix='efa-read')


# Reads of seconds (rspamd answers rspamc stat in about 4 s): a page never waits for them. They show from the cache when it
# has them, else their card has its button and loads on demand (Hans: "soll nachladen bei bedarf").
ON_DEMAND = {'bayes-status', 'update-pending', 'neural-status', 'ml-status', 'symbol-scores'}


def read_key(who, name):
    # The login, not the address or session: those only go into the audit.
    return tuple(item for item in who if item.startswith(('--as=', '--limit-tenant='))), name


def efactl_read(name, who=None, cached_only=False):
    """A read without arguments, through the cache of READ_CACHE_SECONDS. who: acting_as() of the request, so this runs in a
    thread of its own too (then without the request); the portal always reads directly, in the request. cached_only: the
    answer of the cache while it is fresh, else None, and efactl is not called."""
    seconds = READ_CACHE_SECONDS.get(name)
    who = acting_as() if who is None else who
    if cached_only:
        with read_cache_lock:
            cached = read_cache.get(read_key(who, name))
        return cached[1] if cached and seconds and not strict_on() and time.time() - cached[0] < seconds else None
    if PORTAL and name == 'schema' and has_request_context() and session.get('sid') and not strict_on():
        # The portal: what this session may do, kept per session; the helper checks every call again anyway.
        key = (('portal', session['sid']), name)
        with read_cache_lock:
            cached = read_cache.get(key)
        return cached[1] if cached and time.time() - cached[0] < seconds else _read_store(key, efactl(name))
    if PORTAL or not seconds or strict_on() or (has_request_context() and request.method != 'GET'):
        return efactl(name, who=who)
    key = read_key(who, name)
    with read_cache_lock:
        cached = read_cache.get(key)
        if cached and time.time() - cached[0] >= seconds:
            # Renewed once, in the background; until then the older answer.
            read_cache[key] = (time.time(), cached[1])
            threading.Thread(target=lambda: _read_store(key, efactl(name, who=who)), daemon=True).start()
    if cached:
        return cached[1]
    return _read_store(key, efactl(name, who=who))


# R7-3: the portal keeps the held mail list of a session for this long (each view asked all nodes); a form of the portal clears it.
PORTAL_READ_SECONDS = {'uq-list': 30}


def portal_read(name, who):
    """A portal read, from the cache of its session while fresh (PORTAL_READ_SECONDS), else through efa-portal-helper."""
    seconds = PORTAL_READ_SECONDS.get(name)
    if not seconds or not who[1] or strict_on():
        return portal_call([name], None, who)
    key = (('portal', who[1]), name)
    with read_cache_lock:
        cached = read_cache.get(key)
    if cached and time.time() - cached[0] < seconds:
        return cached[1]
    return _read_store(key, portal_call([name], None, who))


def _read_store(key, answer):
    if answer[0]:
        with read_cache_lock:
            read_cache[key] = (time.time(), answer)
    return answer


def efactl(*args, secrets_in=None, who=None):
    """Runs efactl without a shell, so form input stays a plain argument. Passwords go over stdin. who: acting_as(), given
    when this runs outside the request."""
    who = acting_as() if who is None else who
    if PORTAL:
        return portal_call(args, secrets_in)
    done = runner_call(who + list(args), secrets_in)
    if done is None:
        return False, {'error': 'The service efactl-runner does not answer, see the log.'}
    if done is False:
        return False, {'error': 'efactl failed, see the log.'}
    try:
        return done.returncode == 0, json.loads(done.stdout)
    except ValueError:
        app.logger.error('efactl %s failed: %s', args[:1], done.stderr)
        return False, {'error': 'efactl failed, see the log.'}


LOAD_FILE = os.environ.get('EFA_ETC', '/etc') + '/eFa/load.json'
LOAD_MOUNTS = ('/', '/var')
# Shown with their free space if they are mounts of their own.
LOAD_SHOWN_MOUNTS = ('/', '/var', '/boot', '/tmp', '/home', '/var/log', '/var/lib/mysql')
LOAD_LABELS = {'cpu': 'CPU', 'ram': 'RAM', 'swap': 'Swap', 'disk': 'Disk used', 'io': 'Disk I/O busy', 'nic': 'Network'}
LOAD_ADVICE = {
    'cpu': 'Reduce rspamd workers or Bayes and neural load, check the ClamAV scan limits, or add vCPUs.',
    'ram': 'Check the memory of ClamAV and rspamd, set redis maxmemory, add RAM, and avoid swap.',
    'disk': 'Shorten quarantine and log retention, and remove old backups.',
    'io': 'Use faster storage, or move the redis and rspamd databases.',
    'nic': 'Check the mail volume and possible attacks: Fail2Ban and rate limits.'}
load_samples = collections.deque(maxlen=1440)
load_mailed = {}


def load_settings():
    try:
        with open(LOAD_FILE) as f:
            data = json.load(f)
        return int(data['percent']), int(data['minutes'])
    except (OSError, ValueError, KeyError):
        return 80, 30


def load_read_raw():
    """Counters from /proc only, cheap enough for once a minute."""
    with open('/proc/stat') as f:
        cpu = [int(value) for value in f.readline().split()[1:9]]
    memory = {}
    with open('/proc/meminfo') as f:
        for line in f:
            key, value = line.split(':')
            memory[key] = int(value.split()[0])
    busy = 0
    with open('/proc/diskstats') as f:
        for line in f:
            parts = line.split()
            # Whole devices only, partitions would count twice.
            if re.match(r'^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme\d+n\d+)$', parts[2]):
                busy = max(busy, int(parts[12]))
    received = sent = 0
    speed = 0
    with open('/proc/net/dev') as f:
        for line in f.readlines()[2:]:
            name, values = line.split(':')
            name, values = name.strip(), values.split()
            if name != 'lo':
                received += int(values[0])
                sent += int(values[8])
                try:
                    with open(f'/sys/class/net/{name}/speed') as link:
                        speed = max(speed, int(link.read()))
                except (OSError, ValueError):
                    pass
    return {'time': time.time(), 'cpu': cpu, 'memory': memory, 'busy': busy, 'received': received, 'sent': sent, 'speed': speed}


def load_sample(before, now, disks):
    """One sample in percent and Mbit/s, from two readings of the counters."""
    seconds = max(now['time'] - before['time'], 1)
    total = sum(now['cpu']) - sum(before['cpu'])
    idle = now['cpu'][3] + now['cpu'][4] - before['cpu'][3] - before['cpu'][4]
    memory = now['memory']
    rx = (now['received'] - before['received']) * 8 / 1e6 / seconds
    tx = (now['sent'] - before['sent']) * 8 / 1e6 / seconds
    return {'time': now['time'], 'cpu': round(100 * (total - idle) / total, 1) if total > 0 else 0,
            'ram': round(100 * (1 - memory['MemAvailable'] / memory['MemTotal']), 1),
            'swap': round(100 * (1 - memory['SwapFree'] / memory['SwapTotal']), 1) if memory.get('SwapTotal') else 0,
            # G7-3: whether the host has swap at all, so the dashboard shows "No swap" instead of 0 %.
            'swap_on': bool(memory.get('SwapTotal')),
            'disk': max(disks.values()) if disks else 0, 'disks': disks,
            'io': round(min(100, (now['busy'] - before['busy']) / (seconds * 10)), 1), 'rx': round(rx, 2), 'tx': round(tx, 2),
            'nic': round(100 * max(rx, tx) / now['speed'], 1) if now['speed'] > 0 else 0}


def load_disks():
    used = {}
    for mount in LOAD_MOUNTS:
        stat = os.statvfs(mount)
        if stat.f_blocks:
            used[mount] = round(100 * (1 - stat.f_bavail / stat.f_blocks), 1)
    return used


def load_extra():
    """Load average and free space per own mount, at the time the card is shown."""
    disks = []
    for mount in LOAD_SHOWN_MOUNTS:
        if mount == '/' or os.path.ismount(mount):
            stat = os.statvfs(mount)
            if stat.f_blocks:
                disks.append({'mount': mount, 'free': round(stat.f_bavail * stat.f_frsize / 1e9, 1), 'size': round(stat.f_blocks * stat.f_frsize / 1e9, 1),
                              'used': round(100 * (1 - stat.f_bavail / stat.f_blocks), 1)})
    return {'load': [f'{value:.2f}' for value in os.getloadavg()], 'cpus': os.cpu_count() or 1, 'disks': disks}


def load_sustained(samples, resource, percent, minutes):
    """True if the 15-minute average stayed at the limit for the set time. Needs that many samples."""
    values = [sample[resource] for sample in samples]
    if len(values) < minutes:
        return False
    for end in range(len(values) - minutes + 1, len(values) + 1):
        window = values[max(0, end - 15):end]
        if sum(window) / len(window) < percent:
            return False
    return True


def load_loop():
    before = load_read_raw()
    try:
        threat_refresh()
    except (OSError, ValueError, KeyError, TypeError) as err:
        app.logger.warning('attack check failed: %s', err)
    while True:
        time.sleep(60)
        try:
            threat_refresh()
        except (OSError, ValueError, KeyError, TypeError) as err:
            app.logger.warning('attack check failed: %s', err)
        try:
            now = load_read_raw()
            load_samples.append(load_sample(before, now, load_disks()))
            before = now
            percent, minutes = load_settings()
            today = time.strftime('%Y-%m-%d')
            for resource in LOAD_ADVICE:
                if load_sustained(load_samples, resource, percent, minutes) and load_mailed.get(resource) != today:
                    load_mailed[resource] = today
                    efactl('load-notify', f'--text={LOAD_LABELS[resource]} is at {percent}% or more. {LOAD_ADVICE[resource]}')
        except (OSError, ValueError, KeyError, ZeroDivisionError) as err:
            app.logger.warning('load sample failed: %s', err)


def load_view(samples, percent, minutes):
    rows, advice = [], []
    if not samples:
        return rows, advice
    day, recent = list(samples), list(samples)[-15:]
    # The row names in the language of the reader (LOAD_LABELS stays English for the advice).
    shown = {'cpu': _('CPU'), 'ram': _('RAM'), 'swap': _('Swap'), 'disk': _('Disk used'), 'io': _('Disk I/O busy'), 'nic': _('Network')}
    for resource in ('cpu', 'ram', 'swap', 'disk', 'io', 'nic'):
        values = [sample[resource] for sample in day]
        last = values[-60:]
        top = max(max(last), 1)
        width = max(len(last) - 1, 1)
        points = ' '.join(f'{i * 100 / width:.1f},{20 - value * 19 / top:.1f}' for i, value in enumerate(last))
        rows.append({'label': shown[resource], 'now': values[-1], 'avg': round(sum(sample[resource] for sample in recent) / len(recent), 1),
                     'top': max(values), 'points': points})
        if resource in LOAD_ADVICE and load_sustained(day, resource, percent, minutes):
            advice.append(f'{LOAD_LABELS[resource]} is at {percent}% or more for {minutes} minutes. {LOAD_ADVICE[resource]}')
    return rows, advice


def csrf_token():
    if 'csrf' not in session:
        session['csrf'] = secrets.token_urlsafe(32)
    return session['csrf']


def session_sha(sid):
    return hashlib.sha256(sid.encode()).hexdigest()


def session_idle():
    """Seconds a session may stay idle: the admin interface after admin-idle.json (5 to 60 minutes), the portal 60."""
    if PORTAL:
        return SESSION_MAX_AGE
    try:
        mtime = os.stat(ADMIN_IDLE_FILE).st_mtime
    except OSError:
        return SESSION_MAX_AGE
    if mtime != admin_idle_cache['mtime']:
        try:
            with open(ADMIN_IDLE_FILE) as f:
                minutes = int(json.load(f)['minutes'])
            admin_idle_cache.update(mtime=mtime, seconds=min(60, max(5, minutes)) * 60)
        except (OSError, ValueError, TypeError, KeyError):
            pass  # unreadable for a moment: the last value read stays
    return admin_idle_cache['seconds']


def session_active():
    sid = session.get('sid')
    expiry = active_sessions.get(sid)
    now = time.time()
    idle = session_idle()
    if not session.get('admin') or expiry is None or expiry < now or now - session_seen.get(sid, now) > idle:
        if session.get('admin') and expiry is not None and strict_on():
            g.audit_action = 'session_timeout'
        return False
    if now - session_checked.setdefault(sid, now) > SESSION_CHECK_SECONDS:
        ok, state = efactl('session-check', f'--session={session_sha(sid)}')
        # A slow or broken efactl must not log everyone out; an ended session or a locked user does.
        if (ok and not state.get('active')) or (not ok and state.get('error') in ('This user is disabled.', 'Unknown user.')):
            active_sessions.pop(sid, None)
            session_checked.pop(sid, None)
            return False
        session_checked[sid] = now
        if ok and state.get('role'):
            session['role'] = state['role']
    active_sessions[sid] = now + idle
    session_seen[sid] = now
    return True


def session_start(user=None, role='super', sid=None):
    now = time.time()
    for sid in [sid for sid, expiry in active_sessions.items() if expiry < now]:
        active_sessions.pop(sid, None)
    session.clear()
    session.permanent = True
    session['admin'] = True
    session['role'] = role
    if user:
        session['user'] = user
    # In the portal the helper gives the id: it binds the login to it.
    session['sid'] = sid or secrets.token_urlsafe(32)
    active_sessions[session['sid']] = now + session_idle()
    session_checked[session['sid']] = session_seen[session['sid']] = now
    for sid in [sid for sid in session_checked if sid not in active_sessions]:
        session_checked.pop(sid, None)
    for sid in [sid for sid in session_seen if sid not in active_sessions]:
        session_seen.pop(sid, None)
    if has_request_context():
        efactl('session-open', f'--session={session_sha(session["sid"])}', f"--agent={request.headers.get('User-Agent', '')[:200]}")
        if user:
            ok, who = efactl('whoami')
            brand = who.get('brand') if ok else None
            if brand:
                session['brand'] = {'name': brand['name'], 'color': brand['color'], 'logo': brand['logo'], 'tenant': brand['tenant_id']}


# 5q: the right of each route, in one place. efactl: every call there checks the right of the login for that command; super: what
# the route hands out goes beyond the rights in efactl; open: before a login or with a token of its own. A new route without an
# entry here fails the self test.
ROUTE_RIGHTS = {
    'login': 'open', 'logout': 'efactl', 'post_only': 'open', 'oidc_login': 'open', 'oidc_callback': 'open', 'quarantine_link': 'open',
    'passkey_js': 'open', 'passkey_options': 'open', 'passkey_register_options': 'efactl', 'oidc_confirmed': 'efactl',
    'link_check': 'open', 'api': 'open', 'api_schema': 'open', 'metrics': 'open', 'copy_js': 'open', 'stay_js': 'open', 'favicon': 'open', 'live_js': 'open', 'senders_js': 'open', 'mailui_js': 'open', 'advanced_js': 'open', 'senders_check': 'efactl',
    'index': 'efactl', 'show_page': 'efactl', 'search': 'efactl', 'search_suggest': 'efactl', 'set_view': 'efactl', 'set_lang': 'efactl', 'mail_check': 'efactl', 'disclaimer_import': 'efactl', 'disclaimer_export': 'efactl', 'legal': 'open', 'legal_file': 'open', 'legal_accept': 'efactl', 'hardening_pdf': 'efactl', 'compliance_zip': 'efactl', 'run': 'efactl', 'mail_page': 'efactl', 'mail_headers': 'efactl', 'mail_evidence': 'efactl',
    'export_file': 'efactl', 'brand_logo': 'efactl', 'brand_upload': 'efactl', 'maillog_live': 'efactl', 'advanced_search': 'efactl', 'advanced_search_live': 'efactl', 'load_card': 'efactl', 'update_live': 'efactl', 'ru_live': 'super', 'cluster_join_live': 'super', 'cluster_harden_live': 'super', 'threat_banner': 'efactl', 'status_board': 'efactl', 'flow_icon': 'efactl',
    'backup_download': 'super', 'backup_upload': 'super', 'rspamd_auth': 'super', 'rspamd_open': 'super', 'export_dkim': 'super',
    'senders_data': 'super', 'resetup_view': 'super', 'static': 'open',
    'wizard_step': 'efactl', 'wizard_test': 'efactl', 'wizard_mode': 'efactl', 'wizard_js': 'open', 'dialog_js': 'open',
    'secfix': 'efactl', 'sec_cluster': 'efactl',
    'dash_js': 'open', 'dashboard_layout': 'efactl'}
SUPER_ONLY = {name for name, right in ROUTE_RIGHTS.items() if right == 'super'}
# 5q: changes that need the password of the admin again, at most every 5 minutes.
# 5q: the changes that need the password again come from efa_nav (shared with efa-tui, G7-22).
REAUTH_COMMANDS = set(NAV_REAUTH)
REAUTH_SECONDS = 300
REAUTH_FAILED = 'Password or 2FA code wrong, nothing changed.'
# The two answers of efactl when an admin confirms without the code of its 2FA app (Hans 2026-11-22), as efactl words them.
CONFIRM_SETUP = 'Set up your 2FA app first (My account, Two-factor login): every confirmation of an admin asks for its code.'
CONFIRM_CODE = 'Enter the code of your 2FA app: every confirmation of an admin asks for it.'
def account_view():
    """6.0.0.6: who works, for the menu at the top right: the login name and its role. The main admin has no user entry."""
    user = session.get('user')
    roles = {'super': _('Super admin'), 'tenant': _('Tenant admin'), 'domain': _('Domain admin'), 'manager': _('Domain manager'), 'helpdesk': _('Helpdesk'),
             'user': _('User'), 'readonly': _('Read only'), 'auditor': _('Auditor'), 'custom': _('Own groups')}
    role = session.get('role', 'super')
    return {'login': user or 'admin', 'role': roles.get(role, role) if user else _('Main admin')}


app.jinja_env.globals['account_view'] = account_view


def my_session_id():
    """The short id of this browser's session, as session-list shows it (12 hex digits of its SHA-256)."""
    return session_sha(session['sid'])[:12] if session.get('sid') else ''


app.jinja_env.globals['my_session_id'] = my_session_id


# The release upgrade, the security standards and the extra ClamAV sources: super admins only (efactl decides, SUPER_COMMANDS
# there); other logins and tokens get 403, not 404.
SUPER_COMMANDS = {'release-upgrade', 'release-upgrade-status', 'standards-set', 'standards-rollback', 'os-harden-set', 'clam-source-set', 'clam-securiteinfo-set', 'threat-set', 'environment-set'}
SUPER_COMMANDS |= {'cluster-init', 'cluster-token', 'cluster-join', 'cluster-mode-set', 'cluster-leave', 'cluster-promote', 'cluster-node-remove'}  # the cluster, as in efactl (2026-11-18)
SUPER_COMMANDS |= {'cluster-join-check', 'cluster-join-preview', 'cluster-join-status', 'cluster-activate', 'cluster-activate-run'}
SUPER_COMMANDS |= {'breakglass-status', 'breakglass-issue', 'breakglass-remove'}
SUPER_COMMANDS |= {'cluster-harden', 'cluster-harden-status'}


# Hans 2026-11-22 (6.0.0.7): an admin of single sign-on confirms a critical change with a new login at its provider (max_age=0),
# then has the same five minutes as a password confirmation. The session cookie (SameSite=Strict) does not come back from the
# provider: the callback hands a signed, short-lived proof to /login/oidc/confirmed, where the session takes it.
SSO_STEPUP_TEXT = 'Confirm at your single sign-on provider first (Confirm at the provider), then send the change again.'
SSO_STEPUP_SECONDS = 120


def sso_stepup():
    back = request.path if request.path.startswith(('/p/', '/wizard/')) else '/'
    return Markup('<p class="h sso-stepup">{} <a class="btn" href="{}">{}</a></p>').format(
        _('Your login is of single sign-on: this change is confirmed at your provider, with a new login there.'),
        url_for('oidc_login', stepup=1, back=back), _('Confirm at the provider'))


app.jinja_env.globals['sso_stepup'] = sso_stepup


def reauth_left():
    """M4: seconds the last password confirmation still holds; the forms ask for the password only when it is under a minute."""
    return max(0, int(REAUTH_SECONDS - (time.time() - session.get('reauth', 0))))


app.jinja_env.globals['reauth_left'] = reauth_left


def reauth_ok(form):
    """The password of the logged-in admin, again, for a critical change; good for five minutes."""
    if time.time() - session.get('reauth', 0) < REAUTH_SECONDS:
        return True
    if session.get('sso'):
        g.reauth_error = SSO_STEPUP_TEXT
        return False
    password = form.get('reauth', '')
    if not password:
        return False
    # Counted as failed logins: a taken-over session must not try passwords without end.
    client = client_address()
    count, since = login_failures.get(client, (0, 0))
    if count >= MAX_LOGIN_FAILURES and time.time() - since < LOCKOUT_SECONDS:
        return False
    answer = {}
    if session.get('user'):
        # Hans 2026-11-22: --strict: efactl asks an admin for the code of its 2FA app, never "if set up".
        ok, answer = efactl('user-verify', f"--username={session['user']}", '--strict=yes', secrets_in=[password, form.get('reauth_code', '').strip()[:20]])
    else:
        try:
            with open(PASSWORD_FILE) as f:
                ok = password_ok(f.read().strip(), password)
            if ok:
                ok, answer = efactl('admin-2fa-verify', '--strict=yes', secrets_in=[form.get('reauth_code', '').strip()[:20]])
        except OSError:
            ok = False
    if not ok and isinstance(answer, dict) and answer.get('error') in (CONFIRM_SETUP, CONFIRM_CODE):
        g.reauth_error = answer['error']  # the code is missing or no 2FA app: not a failed login
        return False
    if ok:
        session['reauth'] = time.time()
        login_failures.pop(client, None)
    else:
        login_failures[client] = (count + 1, time.time())
        app.logger.warning('efa-web login failed from %s', client)
    return ok


WEB_ALLOW_FILE = os.environ.get('EFA_ETC', '/etc') + '/eFa/web-allowlist.json'
web_allow_cache = {'mtime': None, 'networks': None, 'broken': ''}


def admin_address_ok(client):
    """5p: the admin interface answers only the allowed networks, when that is on. Read again only when the file changed."""
    try:
        mtime = os.stat(WEB_ALLOW_FILE).st_mtime
    except OSError:
        return True
    if mtime != web_allow_cache['mtime'] or web_allow_cache['broken']:
        broken = ''
        try:
            with open(WEB_ALLOW_FILE) as f:
                state = json.load(f)
            networks = [ipaddress.ip_network(item['network']) for item in state.get('entries', [])] if state.get('mode') == 'allowed' else None
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as err:
            # A broken or unreadable file refuses: the console switches it off (efactl web-allowlist-set --mode off). Read
            # again on every request until it is good: a fixed owner does not change the time stamp.
            networks, broken = [], f'{type(err).__name__}: {err}'[:200]
        web_allow_cache.update(mtime=mtime, networks=networks, broken=broken)
    networks = web_allow_cache['networks']
    if networks is None:
        return True
    try:
        address = ipaddress.ip_address(client)
    except ValueError:
        return False
    # The host itself (the health check of the updater after an update), as in the list of nginx.
    return address.is_loopback or any(address in network for network in networks)


@app.before_request
def forget_reads():
    request_translate.set(None)
    # Every form and button posts: what was read before may be out of date now.
    if request.method == 'POST' and request.endpoint not in ('search', 'advanced_search', 'advanced_search_live'):
        with read_cache_lock:
            read_cache.clear()


@app.teardown_request
def forget_translation(_error=None):
    request_translate.set(None)


# Werkzeug 2.0 of EL9 parses multipart bodies without a limit on their parts (CVE-2023-25577, CVE-2023-46136, CVE-2024-49767):
# only the four uploads take them, only from a login, and before anything reads the body. Other forms are small.
MULTIPART_ENDPOINTS = {'brand_upload', 'mail_check', 'disclaimer_import', 'backup_upload'}
MAX_FORM = 4 * 1024 * 1024


@app.before_request
def body_limits():
    if request.mimetype == 'multipart/form-data':
        if PORTAL or request.endpoint not in MULTIPART_ENDPOINTS or not session_active():
            abort(415)
    elif (request.content_length or 0) > MAX_FORM:
        abort(413)


@app.before_request
def protect():
    if not PORTAL and not admin_address_ok(client_address()):
        if web_allow_cache['broken']:
            # 2026-11-18: a fault of this host, not of the browser: Fail2Ban must not count it (no "refused from" line).
            app.logger.error('efa-web admin allowlist unreadable, every admin address refused (%s): efactl conf-modes-heal',
                             web_allow_cache['broken'])
            abort(503)
        # Fail2Ban reads this line.
        app.logger.warning('efa-web admin address refused from %s', client_address())
        abort(403)
    if request.endpoint in ('api', 'api_schema', 'metrics', 'quarantine_link', 'link_check'):
        return None  # Token instead of cookie, so no CSRF risk.
    if request.endpoint in ('legal', 'legal_file', 'favicon') and request.method == 'GET':
        return None  # open to everyone, like the texts in the repository (and the icon of the login page)
    if request.method == 'POST' and not hmac.compare_digest(request.form.get('csrf', ''), session.get('csrf', '')
                                                            or secrets.token_urlsafe(8)):
        if request.endpoint == 'login':
            # The page was open too long (or the cookie is gone): not a wrong password, so no lockout count; the code stays unused.
            app.logger.warning('efa-web login form expired from %s', client_address())
            g.audit_action = 'csrf_expired'
            session['login_note'] = 'expired'
            session['login_user'] = request.form.get('username', '').strip()[:120]
            return redirect(url_for('login'))
        abort(403)
    if request.endpoint in ('passkey_js',):
        return None
    if request.endpoint == 'passkey_options':
        return None  # before the login; the CSRF token was checked above
    if request.endpoint in ('login', 'rspamd_auth', 'oidc_login', 'oidc_callback', 'post_only') and not request.method == 'POST':
        return None
    if request.endpoint != 'login' and not session_active():
        return redirect(url_for('login'))
    if request.endpoint in SUPER_ONLY and session.get('role', 'super') != 'super':
        abort(403)
    if session.get('totp_setup') and request.endpoint not in TOTP_SETUP_ENDPOINTS:
        if request.endpoint == 'run' and (request.view_args or {}).get('name') in TOTP_SETUP_COMMANDS:
            return None
        home = USER_PAGE if PORTAL else 'account'
        if not (request.endpoint == 'show_page' and (request.view_args or {}).get('slug') == home):
            return redirect(url_for('show_page', slug=home) + '#totp-setup')
    if PORTAL and request.endpoint not in ('login', 'quarantine_link', 'link_check') and session.get('role') != 'user':
        abort(403)
    if not PORTAL and request.endpoint not in ('login', 'logout', 'legal_accept', 'static', 'post_only') and not legal_confirmed():
        return redirect(url_for('legal_accept'))


def legal_info():
    """The summary of the installed legal texts, read again when the package changes it; None in a checkout without them."""
    path = os.path.join(efa_legal.FOLDER, 'summary.json')
    try:
        stamp = os.stat(path).st_mtime_ns
    except OSError:
        return None
    if legal_cache.get('info', (None,))[0] != stamp:
        with open(path, encoding='utf-8') as f:
            legal_cache['info'] = (stamp, json.load(f))
    return legal_cache['info'][1]


def legal_confirmed():
    """Whether the installed legal texts are confirmed; a checkout without them asks nothing. Two stat calls per page."""
    info = legal_info()
    if not info:
        return True
    try:
        stamp = os.stat(efa_legal.ACCEPTED).st_mtime_ns
    except OSError:
        return False
    if legal_cache.get('accepted', (None,))[0] != (stamp, info['digest']):
        legal_cache['accepted'] = ((stamp, info['digest']), bool(efa_legal.accepted(efa_legal.ACCEPTED, info['digest'])))
    return legal_cache['accepted'][1]


legal_cache = {}


def environment_now():
    """prod, test or dev: the setting, development while the dev flag counts. prod when unreadable."""
    try:
        if efa_setup.dev_flag_problem() is None:
            return 'dev'
        with open(ENVIRONMENT_FILE) as f:
            env = json.load(f).get('env')
    except (OSError, ValueError, AttributeError):
        return 'prod'
    return env if env in ENVIRONMENT_STYLE else 'prod'


def environment_mark_html(host, env):
    """The host name and its environment in its colour; nothing for production."""
    if env not in ENVIRONMENT_STYLE:
        return ''
    label = _('Development') if env == 'dev' else _('Test')
    return (f'<p class="envmark env-{env}" role="note" style="margin:0;padding:6px 22px;font-weight:700;overflow-wrap:anywhere;'
            f'{ENVIRONMENT_STYLE[env]}">{html_escape(host)} <span style="border:1px solid currentColor;border-radius:4px;'
            f'padding:0 4px;font-size:.8em">{html_escape(label)}</span></p>')


DEV_2FA_FILE = '/etc/eFa/dev-2fa-hint.json'


def dev_2fa_confirmed(env):
    """The user of this session confirmed the 2FA hint, and the host is development: elsewhere a confirmation counts for nothing."""
    if env != 'dev' or not has_request_context():
        return False
    try:
        with open(DEV_2FA_FILE) as f:
            return (session.get('user') or '@admin') in json.load(f)
    except (OSError, ValueError, TypeError):
        return False


cluster_view_cache = {}


def master_url(host):
    """https:// to the address of the master, or None: a host name or an IP address, nothing else."""
    host = str(host or '').strip()
    try:
        address = ipaddress.ip_address(host)
        return f'https://[{address}]/' if address.version == 6 else f'https://{address}/'
    except ValueError:
        pass
    return f'https://{host}/' if re.fullmatch(r'(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*', host) else None


def cluster_line(now=None):
    """What the line on every page shows: None outside a cluster, else the role, the mode, on a client the master (its name
    and a checked https address) and whether the state is old; 'unknown' when the file cannot be read."""
    if not os.path.isdir(CLUSTER_DIR):
        return None
    try:
        info = os.stat(CLUSTER_VIEW)
        key = (info.st_mtime_ns, info.st_size)
        if cluster_view_cache.get('key') != key:
            with open(CLUSTER_VIEW) as f:
                cluster_view_cache.update(key=key, view=json.load(f))
        view = cluster_view_cache['view']
    except (OSError, ValueError):
        return {'role': 'unknown'}
    if not isinstance(view, dict) or view.get('role') not in ('master', 'client'):
        return {'role': 'unknown'}
    line = {'role': view['role'], 'mode': view.get('mode') if view.get('mode') in ('master-client', 'ha') else 'master-client'}
    if view['role'] == 'client':
        master = view.get('master') if isinstance(view.get('master'), dict) else {}
        seen = view.get('contact') or view.get('written') or 0
        now = time.time() if now is None else now
        line.update(master=str(master.get('name') or master.get('host') or '?')[:100], url=master_url(master.get('host')),
                    stale=bool(view.get('down_since')) or not isinstance(seen, (int, float)) or now - seen > CLUSTER_STALE)
    return line


cluster_health_cache = {}


def cluster_health(now=None):
    """The card of the master on the dashboard: its last poll of the nodes, how old it is, what is wrong. None elsewhere.
    Read from the file of efa-cluster only: the page never calls a node."""
    line = cluster_line()
    if not line or line.get('role') != 'master':
        return None
    try:
        info = os.stat(CLUSTER_HEALTH)
        key = (info.st_mtime_ns, info.st_size)
        if cluster_health_cache.get('key') != key:
            with open(CLUSTER_HEALTH) as f:
                cluster_health_cache.update(key=key, data=json.load(f))
        data = cluster_health_cache['data'] if isinstance(cluster_health_cache['data'], dict) else {}
    except (OSError, ValueError):
        data = {}
    now = time.time() if now is None else now
    written = data.get('written') if isinstance(data.get('written'), (int, float)) else None
    nodes = [row for row in data.get('nodes', []) if isinstance(row, dict)] if isinstance(data.get('nodes'), list) else []
    for row in nodes:
        row['ago'] = int(now - row['contact']) if isinstance(row.get('contact'), (int, float)) else None
    mx = data.get('mx') if isinstance(data.get('mx'), dict) else {}
    age = int(now - written) if written else None
    wrong = [row for row in nodes if row.get('sync') == 'error' or (row.get('behind') or 0) > 0]
    level = 'b' if any(row.get('sync') == 'error' or row.get('breakglass') is False for row in nodes) else ('w' if wrong or mx.get('ok') is False or age is None or age > HEALTH_STALE
                                                                         or any(row.get('sync') == 'pending' for row in nodes) else '')
    return {'mode': line['mode'], 'nodes': nodes, 'mx': mx, 'age': age, 'stale': age is None or age > HEALTH_STALE, 'level': level}


# NIST SP 800-53 AC-8: the text of the operator before the admin login (efactl login-banner-set), read again when it changed.
LOGIN_BANNER_FILE = os.environ.get('EFA_ETC', '/etc') + '/eFa/login-banner.json'
login_banner_cache = {'mtime': None, 'text': ''}


def login_banner():
    if PORTAL:
        return ''
    try:
        mtime = os.stat(LOGIN_BANNER_FILE).st_mtime
    except OSError:
        return ''
    if mtime != login_banner_cache['mtime']:
        try:
            with open(LOGIN_BANNER_FILE) as f:
                login_banner_cache.update(mtime=mtime, text=str(json.load(f).get('text', ''))[:1000])
        except (OSError, ValueError, AttributeError):
            pass  # unreadable for a moment: the last text stays
    return login_banner_cache['text']


@app.context_processor
def environment_mark():
    env = environment_now()
    return {'environment_mark': environment_mark_html(socket.getfqdn(), env), 'dev_2fa_confirmed': dev_2fa_confirmed(env),
            'cluster_line': cluster_line(), 'login_banner': login_banner()}


@app.after_request
def strict_audit(response):
    """In strict audit mode every request is logged: page views, searches with their filters, downloads, API calls, refusals."""
    if not strict_on() or g.get('audit_done') or request.endpoint in STRICT_SKIP:
        return response
    path = re.sub(r'[^\w./-]', '_', request.path)[:100]
    action = g.get('audit_action') or f"{'api_call' if request.endpoint in ('api', 'api_schema', 'metrics') else 'request'}:{request.method} {path}"
    values = {key: value for key, value in (request.args if request.method == 'GET' else request.form).items()}
    efactl('audit-note', f'--action={action}', f'--object={g.get("audit_object") or strict_object(request.path, values)}', f'--result={response.status_code}')
    return response


ERROR_PAGE = PAGE.replace(BLOCK, SOLO + """<div class="card"><h1>{{ title }}</h1><p>{{ text }}</p>
<div class="btns"><a class="btn p" href="/">{{ _('To the start page') }}</a></div></div></main>""")
# _() outside a request keeps the English text (translated when shown); here it marks the texts for i18n_extract.py.
ERROR_TEXTS = {400: (_('Bad request'), _('The request was not understood. Load the page again.')),
               403: (_('Access denied'), _('You have no access to this page, or the page was open too long. Load it again.')),
               404: (_('Not found'), _('This page does not exist.')),
               405: (_('Not possible'), _('This action is not possible here. Go back and use the button of the page.')),
               500: (_('Error'), _('Something went wrong. The details are in the log of the server.'))}


def error_page(error):
    code = getattr(error, 'code', 500) if getattr(error, 'code', 500) in ERROR_TEXTS else 500
    title, text = ERROR_TEXTS[code]
    if code == 500:
        app.logger.error('efa-web error on %s: %r', request.path, getattr(error, 'original_exception', error))
    return render_template_string(ERROR_PAGE, title=_(title), text=_(text)), code


for _code in ERROR_TEXTS:
    app.register_error_handler(_code, error_page)


@app.after_request
def harden(response):
    response.headers.update({'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff',
                             'Content-Security-Policy': "default-src 'self'; style-src 'unsafe-inline'; base-uri 'self'; "
                                                        "form-action 'self'; frame-ancestors 'none'",
                             'Referrer-Policy': 'same-origin',
                             'Cache-Control': 'no-store'})
    return response


@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'GET' and request.args.get('lang') in efa_i18n.LANGUAGES:
        session['lang'] = request.args['lang']
    if session.pop('login_note', None):
        error = _('The page was open too long. Please log in again.')
    if request.method == 'POST':
        started = time.monotonic()
        client = client_address()
        count, since = login_failures.get(client, (0, 0))
        if count >= MAX_LOGIN_FAILURES and time.time() - since < LOCKOUT_SECONDS:
            error = _('Too many failed logins, try again later.')
        else:
            try:
                with open(PASSWORD_FILE) as f:
                    stored = f.read().strip()
            except OSError:
                stored = ''
            username = request.form.get('username', '').strip()
            code = request.form.get('code', '').strip()[:20]
            assertion = request.form.get('assertion', '').strip()[:16000].replace('\n', ' ')
            if assertion and not request.form.get('password'):
                # 5s: a passkey alone, for the roles that allow it; efactl checks the challenge, the key and the role.
                ok, who = efactl('passkey-login', secrets_in=[assertion])
                if ok and not (PORTAL and who['role'] != 'user') and (PORTAL or who['role'] != 'user'):
                    login_failures.pop(client, None)
                    session_start(who['username'], who['role'], sid=who.get('sid'))
                    app.logger.warning('efa-web login ok user %s from %s', who['username'], client)
                    g.audit_action = 'login_ok'
                    return redirect(url_for('index'))
            elif username and not PORTAL and BREAKGLASS_NAME.fullmatch(username):
                # The break-glass admin (2026-11-18): its one-time code in the password field, no TOTP for this user only;
                # efactl checks the code, raises the alarm and counts wrong codes. The rights of the main admin.
                ok, who = efactl('breakglass-login', f'--user={username}', f'--source={client}', secrets_in=[request.form.get('password', '')])
                if ok and who.get('ok'):
                    login_failures.pop(client, None)
                    session_start()
                    session['breakglass'], session['breakglass_left'] = username, int(who.get('codes_left', 0))
                    app.logger.warning('efa-web login ok break-glass admin %s from %s', username, client)
                    g.audit_action = 'login_ok'
                    return redirect(url_for('index'))
            elif username and PORTAL and request.form.get('emergency') == '1':
                # 6.0.0.9: the emergency login, only while the outage mode is on: the emergency password and the 2FA code. The
                # portal helper holds such a session to the emergency access and ends it with the outage mode.
                ok, who = efactl('emergency-login-verify', f'--username={username[:100]}', secrets_in=[request.form.get('password', ''), code])
                if ok and who.get('role') == 'user':
                    login_failures.pop(client, None)
                    session_start(who['username'], who['role'], sid=who.get('sid'))
                    app.logger.warning('efa-web login ok user %s from %s', who['username'], client)
                    g.audit_action = 'login_ok'
                    return redirect(url_for('index'))
            elif username and request.form.get('email_code') == '1':
                # 6.0.0.7: a code by mail instead of the lost app; only the right password gets an answer, and every mail
                # counts like a failed login of this address (at most a few, then the lockout).
                ok, _sent = efactl('totp-email-send', f'--username={username[:100]}', secrets_in=[request.form.get('password', '')])
                login_failures[client] = (count + 1, time.time())
                if ok:
                    g.audit_action, g.audit_object = 'totp_email_send', 'user ' + username[:100]
                    ok_sso, sso = efactl('oidc-status')
                    return render_template_string(LOGIN, csrf=csrf_token(), error=None, note=_('If this login may use a code by mail, it went to its confirmed address now. It is valid for 10 minutes, and it only lets you set up a new 2FA app: type it as the 2FA code.'),
                                                  sso=ok_sso and sso.get('portal' if PORTAL else 'oidc'),
                                                  tenant_sso=ok_sso and sso.get('tenant_portal_sso' if PORTAL else 'tenant_sso'),
                                                  portal=False, username=username, lang=reader_language())
                # A wrong password: the failed login below (log line for Fail2Ban, the lockout, the audit).
            elif username:
                ok, who = efactl('user-verify', f'--username={username}', secrets_in=[request.form.get('password', ''), code, assertion])
                # V3: the wait of this name after failed logins (efactl counts them per name, for known and unknown names alike).
                g.login_delayed = not ok and who.get('error') == 'Too many failed logins, try again later.'
                if ok and not PORTAL and who['role'] == 'user':
                    # Users have their own portal, in a process without rights: the admin interface takes no user login.
                    return render_template_string(LOGIN, csrf=csrf_token(), error=None, sso=False, tenant_sso=False, portal=True)
                if ok:
                    login_failures.pop(client, None)
                    session_start(who['username'], who['role'], sid=who.get('sid'))
                    if who.get('totp_setup_needed'):
                        session['totp_setup'] = True
                    if who.get('no_2fa'):
                        session['no_2fa'] = True
                        # A code typed in for an account without active 2FA: say that it was not checked (owner, 2026-11-12).
                        session['no_2fa_code'] = bool(code)
                    # The event collector of efactl reads this line.
                    app.logger.warning('efa-web login ok user %s from %s', who['username'], client)
                    g.audit_action = 'login_ok'
                    return redirect(url_for('index'))
            elif stored and not PORTAL and password_ok(stored, request.form.get('password', '')) and admin_second_factor(code):
                login_failures.pop(client, None)
                session_start()
                if main_admin_needs_setup():
                    session['totp_setup'] = True
                if g.get('no_2fa'):
                    session['no_2fa'] = True
                    session['no_2fa_code'] = bool(code)
                app.logger.warning('efa-web login ok user admin from %s', client)
                g.audit_action = 'login_ok'
                return redirect(url_for('index'))
            # Every address that fails stays in memory, so forget those silent for a day.
            for old in [key for key, (_count, last) in login_failures.items() if time.time() - last > 86400]:
                login_failures.pop(old, None)
            login_failures[client] = (count + 1, time.time())
            # Fail2Ban reads this line.
            app.logger.warning('efa-web login failed from %s', client)
            g.audit_action, g.audit_object = 'login_failed', 'user ' + (username or 'admin')
            error = _('Too many failed logins, try again later.') if g.get('login_delayed') else _('Wrong password or 2FA code. With 2FA set up, enter the code of the app too.')
            # Every failed login takes as long, whoever it was (a break-glass name with a wrong code or from outside, an
            # unknown user, a wrong password): the answer tells nothing about the name (2026-11-18).
            time.sleep(max(0.0, LOGIN_FAIL_SECONDS - (time.monotonic() - started)))
    # The portal has single sign-on only with its own redirect address at the provider (portal in oidc-status).
    ok, sso = efactl('oidc-status')
    return render_template_string(LOGIN, csrf=csrf_token(), error=error or session.pop('sso_error', None),
                                  sso=ok and sso.get('portal' if PORTAL else 'oidc'), tenant_sso=ok and sso.get('tenant_portal_sso' if PORTAL else 'tenant_sso'),
                                  portal=False, username=session.pop('login_user', ''), lang=reader_language())


def admin_second_factor(code):
    """5r: the main admin (console password) with a second factor needs its code; without one this is true."""
    ok, answer = efactl('admin-2fa-verify', secrets_in=[code])
    g.no_2fa = ok and bool(answer.get('no_2fa'))
    return ok


def main_admin_needs_setup():
    ok, status = efactl('totp-status')
    return ok and (status.get('required_for_my_role') or status.get('reset_by_admin')) and not status.get('active')


# 5r: a login whose role asks for 2FA and has none sets it up first; only these pages and commands until then.
TOTP_SETUP_ENDPOINTS = {'login', 'logout', 'static', 'post_only', 'favicon', 'legal', 'legal_file'}
TOTP_SETUP_COMMANDS = {'totp-setup', 'totp-confirm', 'totp-status'}


OIDC_COOKIE = 'efa_oidc'
OIDC_SECONDS = 600
# The login state cookie only goes to the single sign-on paths of this interface.
OIDC_PATH = '/portal/login/oidc' if PORTAL else '/login/oidc'
# The session cookie is SameSite=Strict: a browser does not send it on the way back from the provider,
# nor on a redirect in that chain. So the login state has its own cookie, and the last step is a page that moves on by itself.
MOVE_ON = '<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url={url}"><title>eFa-next</title><a href="{url}">Continue</a>'


def oidc_signer():
    return URLSafeTimedSerializer(app.secret_key, salt='efa-oidc')


def move_on(endpoint):
    response = Response(MOVE_ON.format(url=url_for(endpoint)), mimetype='text/html')
    response.delete_cookie(OIDC_COOKIE, path=OIDC_PATH)
    return response


LINK_PAGE = PAGE.replace(BLOCK, SOLO + """<div class="card"><h1>{{ view.question or _('Your link') }}</h1>{% if error %}<p class="err" role="alert">{{ error }}</p>{% elif done %}<p>Done: {{ done }}.</p>
{% else %}{% if view.to %}<p>To {{ view.to }}: {{ view.subject }}</p>{% elif view.sender %}<p>From {{ view.sender }}: {{ view.subject }}</p>{% endif %}<form method="post"><div class="btns"><button class="p">Yes</button></div></form>{% endif %}</div></main>""")


CONTENT_FILE = os.environ.get('EFA_ETC', '/etc') + '/efa-web/content.json'
RSPAMD_CHECK = 'http://127.0.0.1:11333/checkv2'
LINK_CACHE_SECONDS = 300
link_cache = {}
LINK_WARNING = PAGE.replace(BLOCK, SOLO + """<div class="card">{% if reasons is none %}<h2>{{ _('The link could not be checked just now') }}</h2>
<p>{{ _('It leads to this address:') }}</p><p class="h">{{ target }}</p>{% else %}<h2>{{ _('This link may be dangerous') }}</h2>
<p>{{ _('The address is listed as dangerous or as phishing:') }}</p><p class="h">{{ target }}</p><p class="h">{{ reasons|join(', ') }}</p>{% endif %}
{% if allow %}<p><a class="btn" href="{{ target }}" rel="noopener noreferrer">{{ _('Go on anyway') }}</a></p>{% endif %}
<p>{{ _('If you did not expect this mail, delete it.') }}</p></div>
{% if reasons %}<div class="card"><h2>{{ _('How to spot such links') }}</h2><ul>
<li>{{ _('Look at the address above, not at the text of the link: does it really belong to the sender?') }}</li>
<li>{{ _('Watch for small changes: an extra letter, a digit for a letter, another ending such as .co for .com.') }}</li>
<li>{{ _('Urgency, threats or a prize are the usual tricks: banks and shops never ask for passwords by mail.') }}</li>
<li>{{ _('In doubt, open the website yourself or call the sender on a number you know.') }}</li></ul>
{% if hint %}<p>{{ hint }}</p>{% endif %}</div>{% endif %}</main>""")


def link_verdict(url, now=None):
    """What rspamd thinks of an address now: its URL lists and rules, on a mail with only this address. Cached for a few minutes."""
    now = now or time.time()
    found = link_cache.get(url)
    if found and now - found[1] < LINK_CACHE_SECONDS:
        return found[0]
    message = f'From: link-check@localhost\r\nTo: link-check@localhost\r\nSubject: link check\r\n\r\n{url}\r\n'.encode('utf-8')
    request_ = urllib.request.Request(RSPAMD_CHECK, data=message, headers={'IP': '127.0.0.1', 'Pass': 'all'})
    try:
        with urllib.request.urlopen(request_, timeout=10) as reply:
            verdict = efa_links.dangerous(json.loads(reply.read()).get('symbols', {}))
    except (OSError, ValueError):
        # rspamd does not answer: None, and nothing is cached. The setting decides what the reader gets.
        return None
    if len(link_cache) > 10000:
        link_cache.clear()
    link_cache[url] = (verdict, now)
    return verdict


@app.route('/l/<token>')
def link_check(token):
    """A link of a mail: checked again on each click, then followed, or a warning. Only signed links of this server."""
    try:
        with open(CONTENT_FILE) as f:
            links = json.load(f).get('links', {})
    except (OSError, ValueError):
        links = {}
    target = efa_links.link_target(token, bytes.fromhex(links['key'])) if links.get('key') else None
    tenant = efa_links.link_tenant(token, bytes.fromhex(links['key'])) if links.get('key') else ''
    if PORTAL:
        # The link key stays with the helper.
        ok, found = efactl('link-target', token)
        links, target = (found, found.get('target')) if ok else ({}, None)
        tenant = found.get('tenant', '') if ok else ''
    hint = (links.get('hints') or {}).get(tenant) or (links.get('hints') or {}).get('all', '')
    if not target:
        abort(404)
    reasons = link_verdict(target)
    if reasons is None:
        # The event collector of efactl reads this line and sends it on to the SIEM.
        app.logger.warning('efa-web link unchecked %s', target[:200])
        unchecked = links.get('unchecked', 'page')
        if unchecked == 'follow':
            return redirect(target, code=302)
        return render_template_string(LINK_WARNING, target=target, reasons=None, allow=unchecked == 'page', hint=''), 200
    app.logger.warning('efa-web link %s %s', 'blocked' if reasons else 'followed', target[:200])
    if not reasons:
        return redirect(target, code=302)
    return render_template_string(LINK_WARNING, target=target, reasons=reasons, allow=links.get('continue', True), hint=hint), 200


@app.route('/q/<token>', methods=['GET', 'POST'])
def quarantine_link(token):
    """A link from a digest. Opening it only asks: mail scanners open links too. The token is the secret, so no CSRF risk."""
    if request.method == 'GET':
        ok, view = efactl('uq-link-view', secrets_in=[token])
        return render_template_string(LINK_PAGE, view=view if ok else {}, error=None if ok else view.get('error'), done=None)
    ok, result = efactl('uq-link-use', secrets_in=[token])
    if not ok:
        return render_template_string(LINK_PAGE, view={}, error=result.get('error'), done=None)
    if result['purpose'] == 'login':
        if not PORTAL:
            abort(404)
        session_start(result['username'], result['role'], sid=result.get('sid'))
        return redirect(url_for('show_page', slug=USER_PAGE))
    return render_template_string(LINK_PAGE, view={}, error=None, done=result['done'])


@app.route('/login/oidc')
def oidc_login():
    domain = request.args.get('domain', '').strip()[:253]
    stepup = []
    if request.args.get('stepup') == '1' and not PORTAL and session.get('sso') and session.get('user') and session.get('sid'):
        back = request.args.get('back', '/')
        back = back if re.fullmatch(r'/(p|wizard)/[a-z0-9/-]{1,80}', back) else '/'
        stepup = ['stepup', session['user'], session_sha(session['sid']), back]
        ok, output = efactl('oidc-start', f"--tenant={session.get('sso_tenant', '')}", '--stepup=yes')
    else:
        ok, output = efactl('oidc-start', f'--domain={domain}')
    if not ok:
        session['sso_error'] = output.get('error')
        return redirect(url_for('login'))
    response = redirect(output['url'])
    response.set_cookie(OIDC_COOKIE, oidc_signer().dumps([output['state'], output['nonce'], output['verifier'], output.get('tenant', ''),
                                                          str(output.get('started', ''))] + stepup), max_age=OIDC_SECONDS,
                        path=OIDC_PATH, secure=True, httponly=True, samesite='Lax')
    return response


@app.route('/login/oidc/callback')
def oidc_callback():
    """The state ties this answer to the browser that started the login."""
    try:
        expected, nonce, verifier, tenant, started, *stepup = oidc_signer().loads(request.cookies.get(OIDC_COOKIE, ''), max_age=OIDC_SECONDS) + ['', '']
    except (BadSignature, ValueError, TypeError):
        expected, nonce, verifier, tenant, started, stepup = '', '', '', '', '', []
    code = request.args.get('code', '')
    if not expected or not code or not hmac.compare_digest(request.args.get('state', ''), expected):
        session['sso_error'] = 'The login could not be finished, please try again.'
        return move_on('login')
    if stepup[:1] == ['stepup'] and len(stepup) >= 4:
        user, sid_hash, back = stepup[1:4]
        ok, who = efactl('oidc-finish', f'--code={code}', f'--nonce={nonce}', f'--verifier={verifier}', f'--tenant={tenant}', '--stepup=yes',
                         f'--started={started}', f'--expect={user}')
        proof = oidc_signer().dumps(['confirmed', user, sid_hash, back, time.time()]) if ok and who.get('stepup') and who.get('username') == user else ''
        if not proof:
            app.logger.warning('efa-web single sign-on confirmation failed for %s from %s', user, client_address())
        response = Response(MOVE_ON.format(url=url_for('oidc_confirmed', proof=proof, error='' if proof else (who.get('error') or 'not confirmed')[:200])),
                            mimetype='text/html')
        response.delete_cookie(OIDC_COOKIE, path=OIDC_PATH)
        return response
    ok, who = efactl('oidc-finish', f'--code={code}', f'--nonce={nonce}', f'--verifier={verifier}', f'--tenant={tenant}')
    if not ok:
        app.logger.warning('efa-web login failed from %s', client_address())
        session['sso_error'] = who.get('error')
        return move_on('login')
    if not PORTAL and who.get('role') == 'user':
        # A user of the portal: never a session of the admin interface.
        session['sso_error'] = 'This account logs in at the user portal.'
        return move_on('login')
    # In the portal the helper gives the session id (it binds the login to it).
    session_start(who['username'], who['role'], sid=who.get('sid'))
    if not PORTAL:
        session.update(sso=True, sso_tenant=tenant)  # its critical changes are confirmed at the provider
    return move_on('index')


@app.route('/login/oidc/confirmed')
def oidc_confirmed():
    """The way back from a confirmation at the provider, now with the session cookie: the proof counts only for this login and
    this session, within two minutes."""
    try:
        kind, user, sid_hash, back, _when = oidc_signer().loads(request.args.get('proof', ''), max_age=SSO_STEPUP_SECONDS)
    except (BadSignature, ValueError, TypeError):
        kind = user = sid_hash = back = ''
    if kind != 'confirmed' or not session.get('sso') or session.get('user') != user or not session.get('sid') \
            or not hmac.compare_digest(session_sha(session['sid']), sid_hash):
        return result_store(page_of(''), error=request.args.get('error', '')[:200] or SSO_STEPUP_TEXT) if session.get('admin') else redirect(url_for('login'))
    session['reauth'] = time.time()
    return redirect(back)


@app.route('/logout', methods=['POST'])
def logout():
    if strict_on():
        efactl('audit-note', '--action=logout', '--result=ok')
        g.audit_done = True
    if session.get('sid') in active_sessions:
        efactl('session-end', f"--session={session_sha(session['sid'])}")
    active_sessions.pop(session.get('sid'), None)
    session.clear()
    return redirect(url_for('login'))


@app.template_filter('when')
def when(stamp):
    return time.strftime('%Y-%m-%d %H:%M', time.localtime(stamp))


def page_of(name):
    if name == 'secret-remove' and has_request_context():
        # Back to the page of the setting whose secret was removed ("otlp-set token").
        name = (request.form.get('target') or '').split(' ')[0] or name
    return next((slug for slug, page in PAGES.items() if name in page['commands']), FALLBACK_PAGE)


# 6.0.0.6 (Hans): "bei einem problem/angriff aktiv optisch auf jeder seite informiert werden". efactl threat-run judges the
# host once a minute from this load thread (journal, kernel counters, mail log, queue); every page only reads the kept answer,
# so the banner costs no call per page. The dashboard shows the same answer as lamps and gauges.
threat_now = {'result': None}
# Older than this, the answer is not shown: a stopped check must not show an old attack, nor an old all clear.
THREAT_STALE = 300


def threat_refresh():
    ok, output = efactl('threat-run', who=[])
    if ok:
        threat_now['result'] = output
    else:
        app.logger.warning('attack check failed: %s', output.get('error'))


def threat_current():
    found = threat_now['result']
    return found if found and time.time() - (found.get('checked') or 0) <= THREAT_STALE else None


def threat_texts():
    """The name of each kind and its value line, in the language of the reader."""
    return {'smtp_flood': (_('SMTP connection flood (possible DDoS)'), _('{value} connections per minute, normally {normal}')),
            'syn_flood': (_('SYN flood on the network (DDoS)'), _('{value} dropped or SYN cookie connections per minute')),
            'password_attack': (_('Password guessing on mail or web logins'), _('{value} failed logins in 10 minutes')),
            'spam_wave': (_('Spam wave'), _('{value} spam mails in 10 minutes ({share}%), normally {normal}')),
            'virus_wave': (_('Virus wave'), _('{value} viruses in 10 minutes, normally {normal}')),
            'reject_wave': (_('Many rejected connections'), _('{value} rejected per minute, normally {normal}')),
            'ban_wave': (_('Many addresses banned by Fail2Ban'), _('{value} bans in 10 minutes')),
            'queue_flood': (_('Mail queue filling up'), _('{value} mails in the queue')),
            'service_down': (_('Service down'), '{names}'),
            'disk_full': (_('Disk almost full'), _('{value}% used')),
            'memory_low': (_('Memory almost used up'), _('{value}% used')),
            'swap_high': (_('Swap in heavy use'), _('{value}% used')),
            'load_high': (_('Very high system load'), _('Load at {value}% of the CPUs'))}


def threat_view(commands, role):
    """The banner of every admin page, or None: only for a login that may read the attack check. The addresses that cause
    an attack only for super admins and the main admin (efactl gives a tenant admin none anyway)."""
    found = threat_current() if commands and 'threat-status' in commands and not PORTAL else None
    if not found or not found.get('alerts'):
        return None
    items = threat_items(found['alerts'], commands, role)
    attack = [item for item in items if item['group'] == 'attack']
    level = 'alert' if any(item['level'] == 'alert' for item in items) else 'warn'
    if attack and any(item['level'] == 'alert' for item in attack):
        head = _('Attack on this server')
    elif attack:
        head = _('Possible attack on this server')
    else:
        head = _('Problem on this server')
    # 'entries', not 'items': in Jinja threat.items would be the method of the dict.
    return {'level': level, 'head': head, 'entries': items}


def threat_items(alerts, commands, role):
    """Each found kind as the banner and the card show it: its name, its value line, since when, the link to its page."""
    names = threat_texts()
    items = []
    for alert in alerts:
        name, line = names.get(alert['kind'], (alert['kind'], ''))
        values = {'value': alert.get('value', ''), 'normal': alert.get('normal', 0), 'share': alert.get('share', ''),
                  'names': ', '.join(item.split(':', 1)[-1] for item in alert.get('names', []))}
        items.append({'kind': alert['kind'], 'level': alert['level'], 'group': alert['group'], 'name': name, 'line': line.format(**values),
                      'since': time.strftime('%H:%M', time.localtime(alert['since'])) if alert.get('since') else '',
                      'easing': alert.get('easing', False), 'top': alert.get('top', []) if role == 'super' else [],
                      'href': url_for('show_page', slug=card_page(alert['slug'], alert['anchor'])) + '#' + alert['anchor'] if alert['slug'] in PAGES and alert['anchor'] in commands else None})
    return items


app.jinja_env.globals['threat_view'] = threat_view
app.jinja_env.globals['threat_items'] = threat_items


def gauge_svg(label, value, top, warn, alert, unit=''):
    """A gauge as a half circle: green up to warn, amber up to alert, red above; the needle at the value. No script; the value
    is also the text below it and the label of the picture."""
    def point(share, radius):
        angle = math.pi * (1 - max(0.0, min(1.0, share)))
        return 60 + radius * math.cos(angle), 62 - radius * math.sin(angle)

    def arc(start, end, css):
        (x1, y1), (x2, y2) = point(start, 48), point(end, 48)
        return f'<path class="{css}" d="M{x1:.1f} {y1:.1f}A48 48 0 0 1 {x2:.1f} {y2:.1f}"/>' if end > start else ''

    top = max(top, 1)
    known = value is not None
    shown = round(value) if known else '–'
    zones = arc(0, warn / top, 'z g') + arc(warn / top, min(alert / top, 1), 'z w') + arc(min(alert / top, 1), 1, 'z b')
    nx, ny = point(value / top if known else 0, 40)
    state = 'b' if known and value >= alert else 'w' if known and value >= warn else 'g' if known else 'u'
    needle = f'<line class="needle" x1="60" y1="62" x2="{nx:.1f}" y2="{ny:.1f}"/><circle class="hub" cx="60" cy="62" r="4"/>' if known else ''
    return (f'<figure class="gauge {state}"><svg viewBox="0 0 120 70" role="img" aria-label="{html_escape(label)}: {shown}{unit}">{zones}{needle}</svg>'
            f'<figcaption><b>{shown}{unit}</b><span>{html_escape(label)}</span></figcaption></figure>')


def board_view(status, threat, samples):
    """The lamps and gauges of the dashboard from the status read, the attack check and the load samples of this process."""
    checks = (status or {}).get('checks', {})
    services = (('service:postfix', _('Mail server')), ('service:rspamd', _('Spam filter')), ('service:clamd@scan', _('Virus scanner')),
                ('service:mariadb', _('Database')), ('service:redis', _('Cache')), ('service:valkey', _('Cache')), ('service:unbound', _('DNS resolver')),
                ('service:nginx', _('Web server')), ('service:fail2ban', 'Fail2Ban'), ('service:firewalld', _('Firewall')))
    lamps = [{'label': label, 'state': ('g' if checks[key] else 'b') if status else 'u', 'title': key.split(':', 1)[1]}
             for key, label in services if key in checks or (not status and key != 'service:valkey')]
    milters = [ok for key, ok in checks.items() if key.startswith('milter:')]
    if milters:
        lamps.append({'label': _('Milters'), 'state': 'g' if all(milters) else 'b', 'title': f'{milters.count(True)}/{len(milters)}'})
    others = [key.split(':', 1)[1] for key, ok in checks.items() if key.startswith(('extra:', 'unit:')) and not ok]
    if others:
        lamps.append({'label': _('Other services'), 'state': 'b', 'title': ', '.join(others)})
    kinds = {alert['kind']: alert for alert in (threat or {}).get('alerts', [])}

    def lamp_of(names):
        levels = [kinds[name]['level'] for name in names if name in kinds]
        return 'u' if threat is None else 'b' if 'alert' in levels else 'w' if levels else 'g'

    lamps.append({'label': _('Attacks'), 'state': lamp_of(('smtp_flood', 'syn_flood', 'password_attack', 'reject_wave', 'ban_wave')), 'title': ''})
    lamps.append({'label': _('Spam and viruses'), 'state': lamp_of(('spam_wave', 'virus_wave')), 'title': ''})
    lamps.append({'label': _('Mail queue'), 'state': lamp_of(('queue_flood',)), 'title': ''})
    lamps.append({'label': _('Resources'), 'state': lamp_of(('disk_full', 'memory_low', 'swap_high', 'load_high')), 'title': ''})
    last = samples[-1] if samples else {}
    percent, _minutes = load_settings()
    gauges = [gauge_svg(_('CPU'), last.get('cpu'), 100, percent, 95, '%'), gauge_svg(_('RAM'), last.get('ram'), 100, percent, 95, '%'),
              gauge_svg(_('Swap') if last.get('swap_on', True) else _('No swap'), last.get('swap') if last.get('swap_on', True) else None, 100, 50, 80,
                        '%' if last.get('swap_on', True) else ''),
              gauge_svg(_('Disk used'), last.get('disk'), 100, 90, 95, '%')]
    values = (threat or {}).get('gauges', {})
    mails, normal = values.get('mails_10'), values.get('mails_normal') or 0
    gauges.append(gauge_svg(_('Mails in 10 min'), mails, max(normal * 4, (mails or 0) * 1.2, 50), max(normal * 2, 40), max(normal * 3, 80)))
    spam = values.get('spam_10')
    gauges.append(gauge_svg(_('Spam share'), round(100 * spam / mails) if mails else (0 if mails == 0 else None), 100, 50, 80, '%'))
    connections, usual = values.get('connections'), values.get('connections_normal') or 0
    gauges.append(gauge_svg(_('SMTP connections per minute'), connections, max(usual * 10, 400, (connections or 0) * 1.2), max(120, usual * 4), max(300, usual * 8)))
    gauges.append(gauge_svg(_('Failed logins in 10 min'), values.get('auth_failed_10'), 150, 30, 100))
    return {'lamps': lamps, 'gauges': gauges, 'checked': time.strftime('%H:%M', time.localtime(threat['checked'])) if threat else None}


class Notice(tuple):
    """A notice of the dashboard: (text in the language of the reader, page, card, query), equal to that plain tuple. raw: the text
    as efactl or N_ made it, in English; its keys (notice_keys) are those of efactl notice-ack."""
    def __new__(cls, values, raw):
        notice = super().__new__(cls, values)
        notice.raw = raw
        return notice


def notice_keys(text, slug, anchor):
    """(exact, kind) as efactl notice_keys: the key of this very text, and of the notice with any number in it."""
    exact = hashlib.sha256(f'{slug}|{anchor}|{text}'.encode()).hexdigest()[:16]
    kind = hashlib.sha256(f'{slug}|{anchor}|{re.sub(r"[0-9]+", "#", text)}'.encode()).hexdigest()[:16]
    return exact, kind


# The notices that go only once their cause is gone (as efactl NOTICE_FIXED_ONLY): no buttons for these.
NOTICE_FIXED_ONLY = {('dash', 'status'), ('sec', 'security-status')}


def notice_split(attention, acks):
    """Hans 2026-11-15: the notices still to show, each with whether it may be confirmed or hidden, and the confirmed or hidden
    ones of this host (efactl status: notice_acks), for the list to show them again."""
    keys = {item[3] for item in acks or [] if isinstance(item, list) and len(item) > 4}
    shown = []
    for notice in attention or []:
        raw = getattr(notice, 'raw', notice[0])
        if (notice[1], notice[2]) not in NOTICE_FIXED_ONLY and set(notice_keys(raw, notice[1], notice[2])) & keys:
            continue
        shown.append((*notice[:4], raw, (notice[1], notice[2]) not in NOTICE_FIXED_ONLY))
    done = [{'text': runtime_text(item[0]), 'key': item[3], 'state': item[4], 'until': item[5] if len(item) > 5 else ''}
            for item in acks or [] if isinstance(item, list) and len(item) > 4]
    return shown, done


def maintenance_notice(settings):
    """The first boot after the setup turns the service monitor on at its end: until then it is no maintenance mode."""
    if not settings:
        return None
    if settings.get('first_boot'):
        return (N_('First boot running (signatures, service monitor): not ready yet'), 'maint', 'maintenance-set')
    return (N_('Maintenance mode is on'), 'maint', 'maintenance-set') if settings['maintenance_mode'] else None


def dashboard(loaded):
    """The dashboard never fails for a read of another form (an older or a half answer of efactl): then without tiles, with
    a note, and the reason in the log (2026-11-17: an empty answer gave a 500)."""
    try:
        return dashboard_parts(loaded)
    except (KeyError, TypeError, IndexError, ValueError, AttributeError) as err:
        app.logger.warning('dashboard: a read had an unexpected form: %r', err)
        return [], [(N_('Some values of the dashboard could not be read; the details are in the log of efa-web.'), 'dash', 'status')], None, None


def ignored_note(items):
    """The small line of the tile Security check: an ignored finding counts nowhere, but the dashboard says that there are some."""
    problems = len([item for item in items if item.get('level') == 'problem'])
    if problems:
        return _('{} ignored, {} of them problems').format(len(items), problems)
    return _('{} ignored').format(len(items)) if items else None


def dashboard_parts(loaded):
    """Tiles and warnings of the dashboard, only from what the read commands returned."""
    status, settings, held, backups, dkim = (loaded[name][1] if loaded.get(name, (False,))[0] else None for name in
                                             ('status', 'settings', 'quarantine-list', 'backup-list', 'dkim-check'))
    down = status['down'] if status else []
    services = [name for name in down if not name.startswith('milter:')]
    milters = [name for name in down if name.startswith('milter:')]
    # Each tile names the page and the command card it opens, or a short detail where no page fits.
    # The template links only if the reader may use that command.
    def tile(label, value, dot=None, slug=None, anchor=None, detail=None, note=None):
        return {'label': label, 'value': value, 'dot': dot, 'slug': slug, 'anchor': anchor, 'detail': detail, 'note': note}
    stats = loaded['dash-stats'][1] if loaded.get('dash-stats', (False,))[0] else None
    processes = (stats or {}).get('processes')
    counted = ' · '.join(f'{name} {count}' for name, count in processes.items()) if processes else None
    # 6.0.0.6.x UX: the values of the tiles in the language of the reader, short enough for one or two lines.
    tiles = [tile('Mail system', _('Unknown'), 'w', 'dash', 'status') if not status else
             tile('Mail system', _('{} down').format(len(services)), 'b', 'dash', 'status', _('Down:') + ' ' + ', '.join(services), counted) if services else
             tile('Mail system', _('Running'), '', 'dash', 'status', _('All services run.'), counted),
             tile('Milters', _('Unknown'), 'w', 'maint', 'milter-chain-set') if not status else
             tile('Milters', _('{} not answering').format(len(milters)), 'b', 'maint', 'milter-chain-set', _('Not answering:') + ' ' + ', '.join(name[7:] for name in milters))
             if milters else tile('Milters', _('All answering'), '', 'maint', 'milter-chain-set', _('All milters of the chain answer.'))]
    if stats:
        today = stats['today']
        share = today['percent']
        tiles.append(tile('Today', _('{} mails').format(today['processed']), None, 'log', 'message-search', None,
                          _('{} MB · clean {}% · spam {}% · high score {}% · viruses {} · blocked files {}').format(
                              today['megabytes'], share['clean'], share['spam'], share['high_spam'], today['viruses'], today['blocked_files'])
                          + (' · ' + _('top virus {}').format(today['top_virus']) if today['top_virus'] else '')))
        if 'queues' in stats:
            counts = stats['queues']['counts']
            total = {name: sum(way.values()) for name, way in counts.items()}
            tiles.append(tile('Queues', _('{} active, {} deferred').format(total.get('active', 0), total.get('deferred', 0)),
                              'w' if stats['queues']['warn'] else '', None, None,
                              '; '.join(_('{}: {} inbound, {} outbound').format(name, way['in'], way['out']) for name, way in sorted(counts.items()))
                              or _('All queues are empty.'), _('{} held').format(total.get('hold', 0))))
    if settings and not settings['quarantine']:
        tiles.append(tile('Quarantine', _('Off'), None, 'quar', 'quarantine-set'))
    else:
        count = len(held['quarantine']) if held else 0
        tiles.append(tile('Quarantine', (_('1 message') if count == 1 else _('{} messages').format(count)) if held else _('Unknown'),
                          None if held else 'w', 'quar', 'quarantine-list'))
    names = backups['backups'] if backups else []
    if backups is not None:
        # Only for whoever may see the backups.
        tiles.append(tile('Last backup', names[-1]['date'] if names else _('None'), '' if names else 'w', 'bak', 'backup-list'))
    rotation = loaded.get('rotation-status', (False, None))
    if rotation[0]:
        # One tile for the DKIM rotation check: the last run as value, the next one below it.
        tiles.append(tile('DKIM rotation check', rotation[1]['last_run'] or _('not yet'), None, 'dkim', 'rotation-status', None,
                          _('next: {}').format(rotation[1]['next_check'] or _('unknown'))))
    check = loaded.get('security-status', (False, None))
    if check[0] and check[1].get('checked'):
        counts = {level: len([item for item in check[1]['findings'] if item['level'] == level]) for level in ('problem', 'warning')}
        tiles.append(tile('Security check', _('{} problems, {} warnings').format(counts['problem'], counts['warning']) if any(counts.values()) else _('ok'),
                          'b' if counts['problem'] else 'w' if counts['warning'] else '', 'sec', 'security-status', None, ignored_note(check[1].get('ignored') or [])))
    standards = loaded.get('standards-show', (False, None))
    if standards[0] and standards[1].get('summary'):
        summary = standards[1]['summary']
        tiles.append(tile('Security standards', _('{} met, {} not').format(summary['fulfilled'] + summary['over'] + summary.get('alternative', 0), summary['not']),
                          'w' if summary['not'] else '', 'standards', 'standards-show', None, _('checked {}').format(standards[1]['checked'])))
    bayes = loaded.get('bayes-status', (False, None))
    if bayes[0]:
        state = _('counts') if bayes[1]['active'] else _('counts from {} each').format(bayes[1]['min_learns'])
        tiles.append(tile('Bayes', _('{} spam, {} ham learned').format(bayes[1]['spam_learned'], bayes[1]['ham_learned']), None, 'spam', 'bayes-status', None, state))
    attention = [(_('{} is down').format(name), 'dash', 'status') for name in down]
    check = loaded.get('security-status', (False, None))
    problems = len([item for item in check[1]['findings'] if item['level'] == 'problem']) if check[0] and check[1].get('checked') else 0
    if problems:
        attention.append((_('Security self check: {} problems').format(problems), 'sec', 'security-status'))
    if backups and not names:
        attention.append((N_('No backup yet'), 'bak', 'backup-now'))
    if settings and not settings['auto_backup']:
        attention.append((N_('Automatic backup is off'), 'bak', 'backup-set'))
    notice = maintenance_notice(settings)
    if notice:
        attention.append(notice)
    attention += [(warning, 'dkim', 'dkim-check') for warning in (dkim or {}).get('warnings', [])]
    attention += [(warning, 'sec', 'ssh-root-status') for warning in loaded.get('ssh-root-status', (False, {}))[1].get('warnings', [])]
    attention += [(warning, 'dkim', 'rotation-status') for warning in (status or {}).get('dkim_rotation', [])]
    # UI-LINK: each notice of efactl names the page and card of its setting (and a field to fill in, such as the domain).
    attention += [tuple(notice) for notice in (status or {}).get('system_notices', [])]
    # MIG-GREY: each with the card that switches it on.
    attention += [(text, slug, anchor) for text, slug, anchor in (status or {}).get('feature_notices', [])]
    if stats and stats.get('queues', {}).get('warn'):
        attention.append((_('Many mails wait in the queues'), 'dash', 'status'))
    attention += [(warning, 'rbl', 'rbl-set') for warning in loaded.get('rbl-show', (False, {}))[1].get('warnings', []) if warning.startswith('Terms of use not yet')]
    # UI-1: the texts efactl built with values, in the language of the reader.
    short = [item for item in attention if len(item) < 3]
    if short:
        # Seen once per CI run (2026-11-13): a notice without page and card took the whole dashboard down; it opens the status card.
        app.logger.warning('dashboard notices without page and card: %r', short[:3])
    attention = [Notice((runtime_text(item[0]), item[1] if len(item) > 1 else 'dash', item[2] if len(item) > 2 else 'status', item[3] if len(item) > 3 else {}),
                        item[0]) for item in attention if item]
    flow = loaded.get('flow-status', (False, None))
    picture = flow_svg(flow[1], stats) if flow[0] else None
    return tiles, attention, minute_chart(stats['last_hour']) if stats else None, picture


# G7-21: the mail flow picture of the start page (efa_flow: stages as data, layout from it, icons of a theme folder). Each stage
# with a search opens the mail log with that filter; the admin hold opens the queue.
def flow_svg(flow, stats):
    def page(slug, **query):
        # Outside a request (the self-test calls dashboard() directly) url_for has no server to build on.
        if has_request_context():
            return url_for('show_page', slug=slug, **query)
        return f'/p/{slug}' + ('?' + '&'.join(f'{key}={value}' for key, value in query.items()) if query else '')

    def link(item):
        if item.get('page') and item['page'] in PAGES:
            return page(item['page'])
        if 'search' in item and 'log' in PAGES:
            return page('log', **({'text': item['search']} if item['search'] else {})) + '#maillog-search'
        return ''
    return efa_flow.render(flow, stats, reader_language() if has_request_context() else 'en', link, (flow or {}).get('theme') or 'default')


@app.route('/flow-icon/<theme>/<name>.svg')
def flow_icon(theme, name):
    """G7-21: an icon of a theme of the mail flow picture: only the folder names and icons the picture knows, as an image (no
    script runs in an SVG shown by <image>, and its own policy allows none)."""
    if not efa_flow.THEME_RE.match(theme) or name not in efa_flow.ICONS:
        abort(404)
    for folder in (theme, 'default'):
        path = os.path.join(efa_flow.THEME_DIR, folder, name + '.svg')
        if os.path.isfile(path):
            with open(path, 'rb') as f:
                data = f.read(65536)
            response = Response(data, mimetype='image/svg+xml')
            response.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'"
            return response
    abort(404)


def minute_chart(minutes):
    """The last hour per minute as a small SVG: mails as bars, spam and viruses on top. No script, the numbers are also in the text."""
    top = max([item['mails'] for item in minutes] + [1])
    bars = []
    for index, item in enumerate(minutes):
        x = index * 10
        for value, css in ((item['mails'], 'm'), (item['spam'] + item['virus'], 's'), (item['virus'], 'v')):
            if value:
                height = max(1, round(60 * value / top))
                bars.append(f'<rect class="{css}" x="{x}" y="{60 - height}" width="8" height="{height}"><title>{item["minute"]}: {item["mails"]} mails, '
                            f'{item["spam"]} spam, {item["virus"]} viruses</title></rect>')
    total = {key: sum(item[key] for item in minutes) for key in ('mails', 'spam', 'virus')}
    summary = _('Last hour: {} mails, {} spam, {} viruses; most in one minute: {}.').format(total['mails'], total['spam'], total['virus'], top if total['mails'] else 0)
    return {'svg': f'<svg class="chart" viewBox="0 0 600 62" role="img" aria-label="{summary}">{"".join(bars)}'
                   '<line x1="0" y1="61" x2="600" y2="61"/></svg>', 'summary': summary, 'first': minutes[0]['minute'], 'last': minutes[-1]['minute']}


# The sentence of efactl that confirms a transfer outside the EU (eu_transfer_check); its tick box sends it.
EU_CONFIRM = 'I accept the transfer outside the EU'
# Hans 2026-11-20: the forms of DNS for other networks whose nodes are picked from the cluster.
DNS_NODE_FORMS = {'dns-share-add', 'dns-share-edit'}
# Commands whose domain field names one of the known domains; elsewhere a new domain is typed in.
PICK_DOMAIN_COMMANDS = {'domain-settings-show', 'domain-spam-set', 'domain-quarantine-set', 'domain-routing-set', 'domain-general-set', 'user-set',
                        'tenant-group-map-set', 'dkim-create', 'dkim-remove', 'dkim-export', 'rotation-set', 'rotation-pregenerate', 'arc-set', 'dmarc-record-history'}


# Actions whose result needs one line, not a card of values.
# N_: English here, translated where shown (|t); scripts/i18n_extract.py collects them, so a run keeps their translations.
SHORT_RESULTS = {'firewall-confirm': N_('Firewall change kept.'), 'firewall-revert': N_('Firewall change taken back.'),
                 # The BEC page shows the new lists and values itself: one line instead of the list again.
                 'bec-set': N_('BEC settings saved.'), 'bec-vip-set': N_('VIPs saved.'), 'bec-partner-set': N_('Partner domains saved.')}


BADGE_KEYS = ('enabled', 'siem', 'api', 'oidc', 'ldap', 'mode', 'running', 'active', 'guard')


def badge_key(output):
    return next((key for key in BADGE_KEYS if isinstance(output, dict) and isinstance(output.get(key), bool)), None)


def status_badge(output):
    """True or False for a status that is on or off, None when the status has no such value."""
    key = badge_key(output)
    return output[key] if key else None


def warnings_of(answer):
    """The warnings of a read, (ok, output) as efactl gives it: texts that ask for an action."""
    ok, output = answer if isinstance(answer, tuple) else (False, None)
    found = output.get('warnings') if ok and isinstance(output, dict) else None
    return [str(text) for text in found] if isinstance(found, list) else []


def without_badge(output):
    """The status without the value the switch in the head of the card already shows."""
    key = badge_key(output)
    return {k: v for k, v in output.items() if k != key} if key else output


# Standard shows what an admin needs every day: what can be set, and warnings that ask for an action. Expert adds the values
# without a setting, the sections marked advanced and the fine tuning (Hans: "die ganzen anzeigen die nur werte anzeigen aber
# keine einstellungsoption bieten haben idr nichts in der standard ansicht zu suchen").
WARNING_CARDS = {'dkim-check'}
# The lists of every day: their rows carry the actions.
DAILY_LISTS = {'uq-list', 'queue-list', 'quarantine-list', 'dkim-export', 'sender-list', 'session-list'}


def card_page(slug, anchor):
    """The page of a card that efactl names with its page: the page that has the card now, also after it moved (6.0.0.6.x menu)."""
    if slug in PAGES and anchor in PAGES[slug]['commands']:
        return slug
    return next((other for other, page in PAGES.items() if anchor in page['commands']), slug)


app.jinja_env.globals['card_page'] = card_page


def notice_href(slug, anchor, query, expert, cmd):
    """UI-LINK: the address of a card from a dashboard notice. A card only the expert view shows opens that view."""
    slug = card_page(slug, anchor)
    section = next((section for section in PAGES[slug].get('sections', []) if anchor in section[1]), ('', [anchor]))
    hidden = not expert and card_level(anchor, cmd, section, slug) != 'standard'
    return url_for('show_page', slug=slug, **query, **({'view': 'expert'} if hidden else {})) + '#' + anchor


def card_level(name, cmd, section, slug):
    # 6.0.0.6.x: My account is the own login only; everything there in the standard view, the rare actions folded.
    if name in WARNING_CARDS or name in DAILY_LISTS or (slug == 'dash' and len(section) < 3) or slug == 'account':
        return 'standard'
    # The release upgrade in the standard view too (Hans: the button for every super admin, with the warning). Only super
    # admins have it in their schema at all (efactl SUPER_COMMANDS); every other login gets 403.
    # The pages by task (Hans 2026-11-17): an advanced section stays in Expert, also for super-only commands; the release
    # upgrade is in a folded section, not an advanced one.
    if len(section) >= 3 and section[2] == 'advanced':
        return 'expert'
    if name in SUPER_COMMANDS:
        return 'standard'
    if len(section) >= 3 and section[2] == 'advanced':
        return 'expert'
    # A read with arguments is a search or a tool with its form, unless the page fills it in by itself.
    if cmd['writes'] or (cmd['args'] and name not in PAGES[slug].get('autoload', ())):
        return 'standard'
    # 6.0.0.6 (Hans): the lists without arguments (users, groups, tenants, sessions, tokens, blocklists ...) in the standard view too.
    if name.endswith(('-list', '-show')):
        return 'standard'
    return 'expert'


def reader_view():
    if 'view' not in session and session.get('admin'):
        reader_language()
    return session.get('view', 'standard')


def switch_arg(name, cmd):
    """The on/off argument of a command that one click in the head of its card may set, or None. Not for commands that ask
    for a password, a confirmation or show a risk first: those keep their form."""
    if name in REAUTH_COMMANDS or name in DANGER or any(arg.get('secret') or arg.get('kind') == 'confirm' or arg.get('ack') or arg.get('hint')
                                                         for arg in cmd['args']):
        return None
    return next((arg for arg in cmd['args'] if arg['name'] == 'mode' and arg['label'].endswith('on or off')), None)


def form_picks(names, commands):
    """The tenants, domains and groups this login may choose in the forms of the page. Only read when a form needs them."""
    fields = {arg['name'] for name in names for arg in commands[name]['args']}
    pick = {'tenants': [], 'domains': [], 'groups': [], 'nodes': [], 'dns_nets': []}
    if fields & {'tenant', 'domain'} and 'tenant-list' in commands:
        ok, found = efactl_read('tenant-list')
        if ok:
            pick['tenants'] = [item['name'] for item in found.get('tenants', [])]
            pick['domains'] = sorted({domain for item in found.get('tenants', []) for domain in item.get('domains', [])})
    if 'user-set' in names and 'group-list' in commands:
        ok, found = efactl_read('group-list')
        if ok:
            pick['groups'] = [item['name'] for item in found.get('groups', []) if not item.get('disabled')]
    if set(names) & DNS_NODE_FORMS and 'dns-share-list' in commands:
        ok, found = efactl_read('dns-share-list')
        if ok:
            pick['nodes'] = [str(name) for name in found.get('cluster_nodes') or []]
            pick['dns_nets'] = [entry['net'] for entry in found.get('entries') or [] if isinstance(entry, dict) and entry.get('net')]
    return pick


def page_view(slug, result=None, result_title=None, error=None, result_name=None):
    page = PAGES[slug]
    ok, commands = efactl_read('schema')
    if not ok:
        return render_template_string(FAILED, error=commands.get('error')), 500
    names = [name for name in page['commands'] if name in commands]
    if slug == FALLBACK_PAGE:
        listed = {name for other in PAGES.values() for name in other['commands']}
        names += [name for name in commands if name not in listed]
    if not names:
        abort(403)
    wanted = ['settings']
    # 6.0.0.9: the banner of the outage mode on every page (one small file).
    if 'continuity-banner' in commands:
        wanted.append('continuity-banner')
    # A page with its wizard on reads only what the wizard needs; the manual cards stay behind the switch.
    wizard_name = wizard_for(slug, commands)
    wizard_on = bool(wizard_name) and slug not in manual_pages()
    # The same reads in both views: the view only hides cards, the visible ones (and the tiles) need the same values.
    shown = [] if wizard_on else names
    for name in (wizard_reads(wizard_name, commands) + page.get('always', []) if wizard_on else shown + page.get('load', []) + (['flow-status'] if FLOW_PICTURE and slug == 'dash' else [])):
        if name not in wanted and name in commands and not commands[name]['writes'] and (not commands[name]['args'] or name in page.get('autoload', ())) \
                and (not on_button_only(name) or name in page.get('load', ())):
            wanted.append(name)
    # What the forms show now: their sources, read even when they have no card of their own.
    wanted += [source for source in dict.fromkeys(FORM_SOURCE[name][0] for name in shown if name in FORM_SOURCE)
               if source not in wanted and source in commands and not commands[source]['writes']]
    # All at once: each is its own efactl call, the page waits for the slowest instead of the sum.
    if PORTAL:
        who = portal_who()
        loaded = dict(zip(wanted, READ_POOL.map(lambda name: portal_read(name, who), wanted)))
    else:
        who = acting_as()
        futures = [READ_POOL.submit(efactl_read, name, who, name in ON_DEMAND) for name in wanted]
        loaded = {name: future.result() for name, future in zip(wanted, futures) if future.result() is not None}
    if not loaded['settings'][0] and slug != USER_PAGE:
        error = error or loaded['settings'][1].get('error')
    values = {}
    # Settings last: quarantine-list also returns a key named quarantine.
    for ok, output in reversed(list(loaded.values())):
        if ok:
            values.update(output)
    values.update(values.get('spam_scores', {}))

    def current(name, arg):
        if arg['name'] in request.args:
            return request.args[arg['name']]
        found = shown_now(name, arg)
        if found is not None:
            return found
        if name in FORM_SOURCE:
            ok, output = loaded.get(FORM_SOURCE[name][0], (False, None))
            found = form_value(output, FORM_SOURCE[name][1].get(arg['name'])) if ok else None
            return '' if found is None else found
        value = values.get(PREFILL.get(name, {}).get(arg['name']), arg.get('default') or '')
        return ' '.join(value) if isinstance(value, list) else value

    def shown_now(name, arg):
        """A pulldown: the value its read command shows now, never the first choice; None when it shows none."""
        status, keys = FORM_SOURCE.get(name, (None, {}))
        ok, output = loaded.get(status, (False, None))
        found = form_value(output, keys.get(arg['name'])) if ok and arg.get('choices') else None
        return found if found in [item['value'] for item in arg.get('choices', [])] else None

    tiles, attention, chart, flow_picture = dashboard(loaded) if slug == 'dash' else (None, None, None, None)
    attention, notices_done = notice_split(attention, (loaded.get('status', (False, {}))[1] or {}).get('notice_acks')
                                           if loaded.get('status', (False,))[0] else []) if slug == 'dash' else (None, [])
    # 9o: the red banner of the CVE watch, in the standard view too.
    cve_banner = [runtime_text(text) for text in (loaded.get('status', (False, {}))[1] or {}).get('cve_banner', [])] if slug == 'dash' else []
    # The Update card needs the answer of update-progress; without it (an older efactl, an error) the cards of before.
    upd_ok, upd = loaded.get('update-progress', (False, None))
    update_live_html = update_live_view(upd) if upd_ok and isinstance(upd, dict) and isinstance(upd.get('progress'), dict) else ''
    percent, minutes = load_settings()
    rows, advice = load_view(load_samples, percent, minutes)
    load_html = render_template_string(LOAD_CARD, rows=rows, advice=advice, last=load_samples[-1] if load_samples else None, extra=load_extra() if rows else None)
    load_open = bool(advice)
    board_html = render_template_string(STATUS_BOARD, board=board_view(loaded['status'][1] if loaded.get('status', (False,))[0] else None, threat_current(), load_samples)) \
        if slug == 'dash' and not PORTAL and 'threat-status' in commands else None
    health = cluster_health() if slug == 'dash' and not PORTAL else None
    dash = dash_layout_view({name for name, there in (('board', board_html), ('flow', flow_picture), ('tiles', tiles), ('chart', chart), ('load', tiles),
                                                      ('cluster', health)) if there}) \
        if slug == 'dash' and tiles else {'hidden': set(), 'cls': {}, 'style': {}}
    # The portal serves only the page of the role user (show_page), so it lists no other.
    allowed = [(group, [p for p in pages if set(p['commands']) & set(commands) and (not PORTAL or p['slug'] == USER_PAGE)]) for group, pages in NAV]
    merged = {STATUS_OF[name] for name in names if name in STATUS_OF and STATUS_OF[name] in names}
    pick = form_picks(shown, commands)
    wizard = wizard_view(wizard_name, loaded, commands) if wizard_on else None
    html = render_template_string(MAIN, cluster_health=health, wizard=wizard, wizard_name=wizard_name, dash=dash, load_html=load_html, load_open=load_open, board_html=board_html, nav=[(group, side) for group, side in ((group, [p for p in pages if p.get('menu') != 'user']) for group, pages in allowed) if side], page=page, names=names, commands=commands, loaded=loaded, values=values,
                                  hidden_cards=HIDDEN_CARDS, current=current, choices=CHOICES, option_text=OPTION_TEXT, ruf_warning=RUF_WARNING, current_info=CURRENT, danger=DANGER, tiles=tiles, update_live_html=update_live_html,
                                  attention=attention, notices_done=notices_done, cve_banner=cve_banner, chart=chart, flow_picture=flow_picture, pages_by_slug=PAGES, csrf=csrf_token(), result=result, result_name=result_name, dialog_results=DIALOG_RESULTS, merged=merged, status_of=STATUS_OF,
                                  dns_node_forms=DNS_NODE_FORMS, eu_confirm=EU_CONFIRM, badge=status_badge, without_badge=without_badge, switch_arg=switch_arg, card_level=card_level, notice_href=notice_href, warnings_of=warnings_of, expert=PORTAL or reader_view() == 'expert', note_short=NOTE_SHORT, short_results=SHORT_RESULTS, pick=pick, pick_domain_commands=PICK_DOMAIN_COMMANDS,
                                  result_title=result_title, error=error, shown_now=shown_now, reauth_commands=REAUTH_COMMANDS,
                                  hardening_link=slug == 'sec' and wizard_for('standards', commands) == 'hardening',
                                  moved={card: url_for('show_page', slug=to, **({'view': 'expert'} if request.args.get('view') == 'expert' else {})) + '#' + card
                                         for (old, card), to in MOVED_CARDS.items() if old == slug})
    # The progress of a running update: the Update card renews itself (copy.js), without a script its <noscript> refresh.
    return html


def left_text(seconds):
    """The time left of an update, rounded up to whole minutes."""
    if seconds is None:
        return ''
    minutes = int((seconds + 59) // 60)
    if seconds < 60:
        return translate('less than a minute left')
    return translate('about a minute left') if minutes == 1 else translate('about {} minutes left').format(minutes)


def update_live_view(output):
    rollout = output.get('rollout') if isinstance(output.get('rollout'), dict) else {}
    return render_template_string(UPDATE_LIVE, u=output, left=left_text(output.get('progress', {}).get('seconds_left')),
                                  ro_left=left_text(rollout.get('health_left')))


# The same macro as on the page, taken from it: one drawing of the bar.
CLUSTER_LIVE = MAIN[MAIN.index('{% macro cluster_live(js) %}'):MAIN.index('{% endmacro %}', MAIN.index('{% macro cluster_live(js) %}')) + 14] + '{{ cluster_live(js) }}'


CLUSTER_HARDEN_LIVE = (MAIN[MAIN.index('{% macro harden_table(hosts) %}'):MAIN.index('{% macro cluster_view() %}')] + '{{ harden_live(job) }}')


@app.route('/cluster-harden-live')
def cluster_harden_live():
    """The table of the hardening while it runs, for the page to renew while it is seen."""
    ok, output = efactl('cluster-harden-status')
    if not ok:
        abort(403 if 'super' in str(output.get('error', '')).lower() else 502)
    return render_template_string(CLUSTER_HARDEN_LIVE, job=output if isinstance(output, dict) else {})


@app.route('/cluster-join-live')
def cluster_join_live():
    """The moving part of "Confirm the join", for the page to renew while the join runs and the page is seen."""
    ok, output = efactl('cluster-join-status')
    if not ok:
        abort(403 if 'super' in str(output.get('error', '')).lower() else 502)
    return render_template_string(CLUSTER_LIVE, js=output if isinstance(output, dict) else {})


@app.route('/update-live')
def update_live():
    """The moving part of the Update card, for the page to renew it while an update runs and the page is seen."""
    # live: during a staged rollout the master also asks the node of the step (3 s at most); the page itself never does.
    ok, output = efactl('update-progress', '--live=yes')
    if not ok:
        abort(502)
    return update_live_view(output)


RU_RUNNING = ('starting', 'upgrading', 'rebooting', 'finishing', 'rechecking')


def ru_view(output):
    """6.0.0.6.6: where the release upgrade stands, for the guided card: check, checking, ready, blocked, running, checks_failed,
    done, accepted or failed, the steps of the bar and the reasons. Only reads the status of efactl; the steps stay those of efactl."""
    output = output if isinstance(output, dict) else {}
    state, request = output.get('state') or 'idle', output.get('request')
    report = output.get('preupgrade') if isinstance(output.get('preupgrade'), dict) else {}
    try:
        age = time.time() - float(report.get('time') or 0)
    except (TypeError, ValueError):
        age = float('inf')
    # Ready only with a passed leapp check without any inhibitor and without a package it would remove (VMAP-2: a discarded
    # vendor map would remove eFa-next).
    clean = bool(report.get('ok')) and not report.get('inhibitors') and not report.get('unknown_inhibitors') and not report.get('removal')
    fresh = clean and age <= efa_release_upgrade.REPORT_HOURS * 3600
    if state in ('preflight', 'preupgrade') or (state == 'queued' and request in ('preflight', 'preupgrade')):
        phase = 'checking'
    elif state in RU_RUNNING or (state == 'queued' and request in ('start', 'recheck')):
        phase = 'running'
    elif state in ('checks_failed', 'done', 'accepted', 'failed'):
        phase = state
    elif state == 'ready' and fresh:
        phase = 'ready'
    elif state in ('blocked', 'inhibited') or (state == 'ready' and report and not clean):
        phase = 'blocked'
    else:
        phase = 'check'
    if phase == 'checking':
        keys, at = ['preflight', 'prepare'], 1 if state == 'preupgrade' else 0
        percent = (15, 55)[at]
    elif phase == 'running':
        keys = ['backup', 'upgrade', 'reboot', 'checks', 'done']
        at = {'upgrading': 1, 'rebooting': 2, 'finishing': 3, 'rechecking': 3}.get(state, 0)
        percent = (5, 30, 65, 85)[at]
    else:
        keys, at, percent = [], 0, 0
    steps = [(key, 'done' if n < at else 'now' if n == at else 'todo') for n, key in enumerate(keys)]
    log = output.get('log') if isinstance(output.get('log'), list) else []
    result = output.get('result') if isinstance(output.get('result'), dict) else {}
    return {'phase': phase, 'state': state, 'steps': steps, 'percent': percent, 'line': str(log[-1])[:300] if log else '',
            'reasons': ru_reasons(output, report), 'error': output.get('error') or '',
            'failed': [str(text) for text in result.get('failed') or []], 'stale': clean and not fresh,
            'checked': time.strftime('%Y-%m-%d %H:%M', time.localtime(report['time'])) if isinstance(report.get('time'), (int, float)) else '',
            'abortable': state in ('queued', 'starting') and request != 'recheck', 'log': [str(line) for line in log]}


def ru_reasons(output, report):
    """Why the upgrade cannot run: the warnings of efactl, plus every inhibitor of the leapp report that they do not name yet."""
    reasons = [str(text) for text in output.get('warnings') or []]
    for item in (report.get('inhibitors') or []) if isinstance(report.get('inhibitors'), list) else []:
        title = str(item.get('title') if isinstance(item, dict) else item)
        if title and not any(title in text for text in reasons):
            reasons.append('leapp inhibitor: ' + title)
    return reasons


def ru_live_view(output):
    return render_template_string(RU_LIVE, v=ru_view(output))


@app.route('/release-upgrade-live')
def ru_live():
    """The moving part of the guided EL10 card, renewed by the page while a step runs (super admins, like the command)."""
    ok, output = efactl('release-upgrade-status')
    if not ok:
        abort(502)
    return ru_live_view(output)


@app.route('/')
def index():
    return redirect(url_for('show_page', slug=USER_PAGE)) if session.get('role') == 'user' else page_view('dash')


@app.route('/p/<slug>')
def show_page(slug):
    if PORTAL and slug != USER_PAGE:
        abort(404)
    if slug in MOVED:
        return redirect(url_for('show_page', slug=MOVED[slug], **request.args), code=301)
    if slug not in PAGES:
        abort(404)
    if request.args.get('view') == 'expert' and not PORTAL:
        # 9f: a hit of the search in a section of the expert view opens that view.
        session['view'] = 'expert'
    sid, _since, found = results.pop(request.args.get('r', ''), (None, 0, {}))
    # A result belongs to the session that ran the action.
    if found and sid == session.get('sid'):
        return page_view(slug, **found)
    return page_view(slug)


# 9f: the search of the admin interface over pages, cards, fields, help texts and the values of pulldowns, in English and in
# the language of the reader. Only what the rights of the reader show. The terms are posted, so they appear in no log.
SEARCH_SYNONYMS = {'allow': ('whitelist', 'allowlist', 'erlauben', 'zulassen'), 'block': ('blacklist', 'denylist', 'sperren', 'sperrliste'),
                   'release': ('freigeben', 'deliver', 'zustellen'), 'sender': ('absender',), 'spam': ('junk',), 'virus': ('malware', 'antivirus', 'clamav'), 'quarantine': ('held', 'quarantaene'),
                   'password': ('passwort', 'kennwort'), 'user': ('benutzer', 'account', 'login'), 'backup': ('sicherung',),
                   'certificate': ('zertifikat', 'tls', 'lets encrypt'), 'firewall': ('ports',), 'signature': ('dkim', 'disclaimer'),
                   'mail log': ('maillog', 'protokoll'), 'tenant': ('mandant',), 'domain': ('domains',)}
SEARCH_LIMIT = 30


def search_norm(text):
    """Lower case, the umlauts and ß spelt out, other accents gone: Größe, groesse and GROSSE find each other."""
    import unicodedata
    text = str(text or '').lower().replace('ä', 'ae').replace('ö', 'oe').replace('ü', 'ue').replace('ß', 'ss')
    return ''.join(char for char in unicodedata.normalize('NFKD', text) if not unicodedata.combining(char))


def search_index(commands, nav, notes_of, tr):
    """(page, card, label, weight, text) of everything the reader may see: page, section and card titles, field labels, choices
    and notes, each in English and translated."""
    entries = []
    for _group, pages in nav:
        for page in pages:
            entries.append((page['slug'], None, page['title'], 3, search_norm(f"{page['title']} {tr(page['title'])} {page.get('sub', '')} {tr(page.get('sub', ''))}")))
            for section in page.get('sections') or [(page['title'], page.get('commands', []))]:
                for name in section[1]:
                    cmd = commands.get(name)
                    if not cmd or name in HIDDEN_CARDS:
                        continue
                    text = f"{page['title']} {tr(page['title'])} {section[0]} {tr(section[0])} {cmd['title']} {tr(cmd['title'])} {name} {notes_of(page).get(name, '')}"
                    entries.append((page['slug'], name, cmd['title'], 2, search_norm(text)))
                    for arg in cmd.get('args', []):
                        labels = ' '.join(f"{item.get('label', '')} {tr(item.get('label', ''))}" for item in arg.get('choices', []))
                        entries.append((page['slug'], name, f"{cmd['title']}: {arg.get('label', arg['name'])}", 1,
                                        search_norm(f"{arg.get('label', '')} {tr(arg.get('label', ''))} {labels}")))
    return entries


def search_hits(query, entries):
    """The entries that hold every word of the query (or a synonym), best first; parts of words count."""
    words = [word for word in search_norm(query).split() if word][:6]
    if not words:
        return []
    options = []
    for word in words:
        found = (word,)
        for key, synonyms in SEARCH_SYNONYMS.items():
            group = tuple(search_norm(item) for item in (key,) + synonyms)
            if word in group:
                found += group
        options.append(found)
    hits, seen = [], set()
    for slug, card, label, weight, text in entries:
        score, spaced = 0, ' ' + text
        for group in options:
            if not any(option in text for option in group):
                break
            score += weight * (2 if any(' ' + option in spaced for option in group) else 1)
        else:
            if (slug, card, label) not in seen:
                seen.add((slug, card, label))
                hits.append((score, slug, card, label))
    hits.sort(key=lambda hit: (-hit[0], hit[1], hit[3]))
    return [{'slug': slug, 'card': card, 'label': label} for _score, slug, card, label in hits[:SEARCH_LIMIT]]


search_cache = {}
# The address of the index changes with the code, the language and the rights.
SUGGEST_CODE = str(int(os.path.getmtime(os.path.abspath(__file__))))


def readable_nav(commands):
    """The menu as the reader sees it: only pages with a command the schema of the reader holds."""
    return [(group, [p for p in pages if set(p['commands']) & set(commands)]) for group, pages in NAV]


def suggest_index(commands, nav, tr):
    """6.0.0.6: the suggestions of the search: the pages, settings and actions the reader may open, each with one line that
    explains it (the page line, or the first sentence of its help text in efa_help) and the words it is found by."""
    items = []
    for _group, pages in nav:
        for page in pages:
            title, sub = tr(page['title']), tr(page.get('sub', ''))
            items.append({'g': 'page', 't': title, 'e': sub, 'u': url_for('show_page', slug=page['slug']),
                          'k': search_norm(f"{page['title']} {title} {page.get('sub', '')} {page['slug']}")})
            for section in page.get('sections') or [(page['title'], page.get('commands', []))]:
                for name in section[1]:
                    cmd = commands.get(name)
                    if not cmd or name in HIDDEN_CARDS:
                        continue
                    help_text = efa_help.CARD.get(name, '')
                    labels = ' '.join(f"{arg.get('label', '')} {tr(arg.get('label', ''))}" for arg in cmd.get('args', []))
                    items.append({'g': 'action' if name in FORM_NEW else 'setting', 't': efa_help.short_title(tr(cmd['title'])), 'p': title,
                                  'e': efa_help.first_sentence(tr(help_text)) if help_text else '',
                                  'u': url_for('show_page', slug=page['slug'], **({} if card_level(name, cmd, section, page['slug']) == 'standard' else {'view': 'expert'})) + '#' + name,
                                  'k': search_norm(f"{cmd['title']} {section[0]} {tr(section[0])} {name} {labels} {help_text}")})
    return items


def suggest_key(commands):
    return hashlib.sha256(f"{SUGGEST_CODE} {reader_language()} {' '.join(sorted(commands))}".encode()).hexdigest()[:20]


def suggest_url(commands):
    return url_for('search_suggest', v=suggest_key(commands)) if commands else ''


app.jinja_env.globals['suggest_url'] = suggest_url


@app.route('/search/index.json')
def search_suggest():
    """The suggestions of the search for this login and language, one file the browser keeps; nothing per keystroke."""
    if PORTAL:
        abort(404)
    ok, commands = efactl_read('schema')
    if not ok:
        abort(503)
    key = ('suggest', suggest_key(commands))
    if key not in search_cache:
        if len(search_cache) > 50:
            search_cache.clear()
        search_cache[key] = json.dumps({'items': suggest_index(commands, readable_nav(commands), _), 'syn': SEARCH_SYNONYMS,
                                        'mail': 'maillog-search' in commands, 'log': url_for('show_page', slug='log')}, separators=(',', ':'))
    # Built once per rights and language here; the page fetches it once, at the first focus. Like every page: no-store (harden).
    return Response(search_cache[key], mimetype='application/json')


SEARCH_PAGE = PAGE.replace(BLOCK, SOLO + """<div class="card"><h2>{{ _('Search') }}: {{ query }}</h2>{% if hits %}<ul class="linkrow">{% for hit in hits %}
<li><a class="chip" href="{{ url_for('show_page', slug=hit.slug, view='expert') }}{% if hit.card %}#{{ hit.card }}{% endif %}">{{ pages[hit.slug].title|t }}{% if hit.card %} &rsaquo; {{ hit.label|t }}{% endif %}</a></li>
{% endfor %}</ul>{% else %}<p>{{ _('Nothing found.') }}</p>{% endif %}<p><a class="btn s" href="{{ url_for('show_page', slug='dash') }}">{{ _('Back') }}</a></p></div></main>""")


@app.route('/search', methods=['POST'])
def search():
    if PORTAL:
        abort(404)
    ok, commands = efactl_read('schema')
    if not ok:
        abort(503)
    nav = readable_nav(commands)
    query = request.form.get('q', '')[:200]
    # The index of a language and a set of rights, built once: the search itself then takes a few milliseconds.
    key = (reader_language(), hashlib.sha256(' '.join(sorted(commands)).encode()).hexdigest())
    if key not in search_cache:
        if len(search_cache) > 50:
            search_cache.clear()
        search_cache[key] = search_index(commands, nav, lambda page: page.get('notes', {}), _)
    hits = search_hits(query, search_cache[key])
    if len(hits) == 1:
        hit = hits[0]
        return redirect(url_for('show_page', slug=hit['slug'], view='expert') + (f"#{hit['card']}" if hit['card'] else ''), code=303)
    return render_template_string(SEARCH_PAGE, query=query, hits=hits, pages=PAGES)


@app.route('/rspamd-auth')
def rspamd_auth():
    """nginx asks here on every request to /rspamd/: a logged in main admin while the read access is open (9n). The time
    is checked here too, so it closes even if its timer did not run."""
    if not session_active() or session.get('role', 'super') != 'super':
        return '', 401
    ok, settings = efactl_read('settings')
    return ('', 204) if ok and settings.get('rspamd_sso') == 'read-only' else ('', 401)


@app.route('/rspamd-open')
def rspamd_open():
    efactl('audit-rspamd', f"--client={client_address()}")
    return redirect('/rspamd/')


@app.route('/backup/download', methods=['POST'])
def backup_download():
    """A backup holds the database and private keys, so the admin password is asked again."""
    client = client_address()
    count, since = login_failures.get(client, (0, 0))
    if count >= MAX_LOGIN_FAILURES and time.time() - since < LOCKOUT_SECONDS:
        return page_view('bak', error='Too many failed logins, try again later.')
    try:
        with open(PASSWORD_FILE) as f:
            stored = f.read().strip()
    except OSError:
        stored = ''
    if not stored or not password_ok(stored, request.form.get('password', '')):
        login_failures[client] = (count + 1, time.time())
        app.logger.warning('efa-web login failed from %s', client)
        return page_view('bak', error='Wrong password, the backup was not downloaded.')
    login_failures.pop(client, None)
    name = request.form.get('name', '')
    ok, info = efactl('backup-download', f'--name={name}')
    if not ok:
        return page_view('bak', error=info.get('error'))
    app.logger.warning('backup %s downloaded from %s', name, client)
    read_end, write_end = os.pipe()
    sock = runner_stream(acting_as() + ['backup-read', f'--name={name}'], stdout=write_end)
    os.close(write_end)
    if sock is None:
        os.close(read_end)
        return page_view('bak', error='The service efactl-runner does not answer, see the log.')
    reader = os.fdopen(read_end, 'rb')

    def chunks():
        try:
            while True:
                chunk = reader.read(65536)
                if not chunk:
                    return
                yield chunk
        finally:
            reader.close()
            ok, out = stream_reply(sock)
            if not ok:
                app.logger.error('backup %s download failed: %s', name, out.get('error'))
    return Response(chunks(), mimetype='application/octet-stream', headers={
        'Content-Disposition': f'attachment; filename="{name}"', 'Content-Length': str(info['size'])})


@app.route('/mail/<int:mail_id>', methods=['GET', 'POST'])
def mail_page(mail_id):
    """One mail of the log. Everything comes escaped; headers are never shown as HTML. Where efactl asks for a reason, the page asks
    for it first and posts it (with the CSRF token, so it is in no address or server log); efactl checks it and audits it."""
    reason = request.form.get('reason', '').strip()[:500] if request.method == 'POST' else ''
    ok, view = efactl('mail-show', f'--id={mail_id}', *mail_reason_args())
    if not ok and MAIL_REASON_ERROR in (view.get('error') or ''):
        return render_template_string(MAIL_REASON, mail_id=mail_id, back=url_for('show_page', slug='log'), csrf=csrf_token(), reason=reason,
                                      error=request.method == 'POST'), 403
    if not ok:
        return render_template_string(FAILED, error=view.get('error')), 404
    ok, commands = efactl('schema')
    can_download = ok and bool(view.get('headers')) and efactl('whoami')[1].get('permissions', {}).get('export') is not None
    lang = reader_language()
    # MT-1: the way of the mail from the Postfix lines; without them (or without the right) the page shows the rest as before.
    traced, trace = efactl('mail-trace', f'--id={mail_id}') if ok and 'mail-trace' in commands else (False, None)
    return render_template_string(MAIL_PAGE, view=view, back=url_for('show_page', slug='log'), can_download=can_download, lang=lang, mailpage=True,
                                  reason=reason, csrf=csrf_token(), can_search=ok and 'message-search' in commands, trace=trace if traced else None)


def mail_reason_args():
    """The reason a download of a mail was posted with (where one is asked for), for efactl to check and audit."""
    reason = request.form.get('reason', '').strip()[:500] if request.method == 'POST' else ''
    return [f'--reason={reason}'] if reason else []


@app.route('/mail/<int:mail_id>/headers.txt', methods=['GET', 'POST'])
def mail_headers(mail_id):
    """The raw header block as a file, with its line ends. efactl checks the permission export."""
    ok, found = efactl('mail-show', f'--id={mail_id}', '--format=raw', *mail_reason_args())
    if not ok:
        return Response(found.get('error', 'Not found') + '\n', status=403 if 'Not allowed' in found.get('error', '') else 404, mimetype='text/plain')
    return Response(found['raw'], mimetype='text/plain; charset=utf-8', headers={'Content-Disposition': f'attachment; filename="{found["filename"]}"'})


@app.route('/mail/<int:mail_id>/evidence.json', methods=['GET', 'POST'])
def mail_evidence(mail_id):
    """The DNS evidence as JSON. efactl checks the permission export."""
    ok, found = efactl('mail-show', f'--id={mail_id}', '--format=evidence', *mail_reason_args())
    if not ok:
        return Response(found.get('error', 'Not found') + '\n', status=403 if 'Not allowed' in found.get('error', '') else 404, mimetype='text/plain')
    return Response(json.dumps(found['evidence'], indent=1), mimetype='application/json', headers={'Content-Disposition': f'attachment; filename="{found["filename"]}"'})


@app.route('/exports/<job>')
def export_file(job):
    """A finished export, only for the login that made it."""
    if not re.fullmatch(r'[0-9a-f]{32}', job):
        abort(404)
    ok, who = efactl('whoami')
    if not ok or not isinstance(who, dict) or who.get('permissions', {}).get('export') is None:
        abort(403)
    try:
        with open(f'/var/lib/efa-exports/{job}.json') as f:
            meta = json.load(f)
    except (OSError, ValueError):
        return Response('The export is not ready yet, or it is gone. Try again in a moment.\n', status=404, mimetype='text/plain')
    if meta.get('user', '') != (session.get('user') or ''):
        abort(404)
    try:
        export = open(f'/var/lib/efa-exports/{job}.zip', 'rb')
    except OSError:
        abort(404)

    def chunks():
        # Streamed: an export of many mails never sits in memory as a whole.
        with export:
            while chunk := export.read(65536):
                yield chunk
    return Response(chunks(), mimetype='application/zip', headers={'Content-Disposition': f'attachment; filename="headers-{job[:8]}.zip"',
                                                                    'Content-Length': str(os.fstat(export.fileno()).st_size)})


@app.route('/brand/logo')
def brand_logo():
    """The logo of the tenant of this login. Only PNG gets stored, and it is sent as such."""
    tenant = (session.get('brand') or {}).get('tenant')
    path = f'/var/lib/efa-brand/{int(tenant)}.png' if tenant is not None else ''
    if not path or not os.path.exists(path):
        abort(404)
    with open(path, 'rb') as f:
        return Response(f.read(), mimetype='image/png', headers={'Cache-Control': 'private, max-age=300'})


@app.route('/brand/upload', methods=['POST'])
def brand_upload():
    """A logo for a tenant. efactl checks it is a small PNG and that the tenant is in the scope of this login."""
    upload = request.files.get('logo')
    tenant = request.form.get('tenant', '').strip()
    if not upload or not tenant:
        return page_view('tenants', error='Choose a tenant and a PNG file.')
    data = upload.read(210 * 1024)
    read_end, write_end = os.pipe()
    sock = runner_stream(acting_as() + ['tenant-brand-set', f'--tenant={tenant}', '--logo_file=-'], stdin=read_end)
    os.close(read_end)
    if sock is None:
        os.close(write_end)
        return page_view('tenants', error='The service efactl-runner does not answer, see the log.')
    try:
        with os.fdopen(write_end, 'wb') as pipe:
            pipe.write(data)
    except BrokenPipeError:
        pass  # efactl read what it takes; its answer says why
    ok, output = stream_reply(sock)
    if not ok:
        return page_view('tenants', error=output.get('error') or 'The upload failed, see the log.')
    return page_view('tenants', result=output, result_title='Logo stored')


@app.route('/mail-check', methods=['POST'])
def mail_check():
    """9n: one .eml through rspamd, its verdict shown; the mail is neither stored nor learned (efactl mail-check)."""
    upload = request.files.get('mail')
    data = upload.read(10 * 1024 * 1024 + 1) if upload else b''
    if not data or len(data) > 10 * 1024 * 1024:
        return page_view('log', error=translate('Choose an .eml file of up to 10 MB.'))
    ok, output = efactl('mail-check', secrets_in=[base64.b64encode(data).decode()])
    if not ok:
        return page_view('log', error=output.get('error'))
    return page_view('log', result=output, result_title=translate('Check a mail: the verdict of rspamd, nothing is kept or learned'), result_name='mail-check')


def legal_page(accept, error=None):
    info = legal_info()
    if not info:
        abort(404)
    files = [(name, efa_legal.PDF_NAMES[name]) for name in efa_legal.NAMES]
    return render_template_string(LEGAL_PAGE, legal=info, files=files, all_pdf=efa_legal.ALL_PDF, accept=accept, error=error, csrf=csrf_token(),
                                  lang=reader_language())


@app.route('/legal', methods=['GET'])
def legal():
    return legal_page(False)


@app.route('/legal/<name>', methods=['GET'])
def legal_file(name):
    """One of the legal texts or PDFs of the package, by its fixed name."""
    if name not in (*efa_legal.NAMES, *efa_legal.PDF_NAMES.values(), efa_legal.ALL_PDF):
        abort(404)
    try:
        with open(os.path.join(efa_legal.FOLDER, name), 'rb') as f:
            data = f.read()
    except OSError:
        abort(404)
    return Response(data, mimetype='application/pdf' if name.endswith('.pdf') else 'text/plain; charset=utf-8')


@app.route('/legal/accept', methods=['GET', 'POST'])
def legal_accept():
    """5y: the confirmation of the legal texts by an admin: checkbox, then efactl notes who, when and from where."""
    if request.method == 'POST':
        info = legal_info()
        if request.form.get('confirm') != 'yes' or not info:
            return legal_page(True, translate('Tick the box to confirm.'))
        ok, output = efactl('legal-accept', f"--digest={info['digest']}", '--confirm=yes')
        if not ok:
            return legal_page(True, output.get('error'))
        return redirect(url_for('index'), code=303)
    return legal_page(not legal_confirmed())


@app.route('/disclaimer/import', methods=['POST'])
def disclaimer_import():
    """8k: a disclaimer as ZIP, checked whole by efactl; with "only check" nothing changes."""
    upload = request.files.get('zip')
    data = upload.read(5 * 1024 * 1024 + 1) if upload else b''
    if not data or len(data) > 5 * 1024 * 1024:
        return page_view('disclaimer', error=translate('Choose a .zip file of up to 5 MB.'))
    dry = '--dry_run=on' if request.form.get('dry_run') == 'on' else '--dry_run=off'
    ok, output = efactl('disclaimer-import', dry, secrets_in=[base64.b64encode(data).decode()])
    if not ok:
        return page_view('disclaimer', error=output.get('error'))
    forget_reads()
    return page_view('disclaimer', result=output, result_title=translate('Disclaimer: import a ZIP'), result_name='disclaimer-import')


@app.route('/disclaimer/export', methods=['POST'])
def disclaimer_export():
    """8k: one disclaimer as ZIP, as the import takes it."""
    template_id = request.form.get('id', '')
    ok, output = efactl('disclaimer-export', f'--id={template_id}')
    if not ok or 'zip' not in output:
        return page_view('disclaimer', error=output.get('error') or 'No ZIP.')
    return Response(base64.b64decode(output['zip']), mimetype='application/zip',
                    headers={'Content-Disposition': f'attachment; filename="disclaimer-{output["id"]}.zip"'})


@app.route('/backup/upload', methods=['POST'])
def backup_upload():
    upload = request.files.get('file')
    if not upload:
        return page_view('bak', error='Choose a backup file.')
    # The size first (Werkzeug keeps the upload in a temp file): a call that has started would store a cut-off backup.
    # MAX_UPLOAD is the second guard behind MAX_CONTENT_LENGTH.
    upload.stream.seek(0, os.SEEK_END)
    if upload.stream.tell() > MAX_UPLOAD:
        return page_view('bak', error='The backup is larger than allowed.')
    upload.stream.seek(0)
    read_end, write_end = os.pipe()
    sock = runner_stream(acting_as() + ['backup-import'], stdin=read_end)
    os.close(read_end)
    if sock is None:
        os.close(write_end)
        return page_view('bak', error='The service efactl-runner does not answer, see the log.')
    # Streamed to efactl in chunks, never read whole into memory.
    try:
        with os.fdopen(write_end, 'wb') as pipe:
            while True:
                chunk = upload.stream.read(1024 * 1024)
                if not chunk:
                    break
                pipe.write(chunk)
    except (BrokenPipeError, OSError):
        pass  # efactl stopped reading; its answer says why
    ok, output = stream_reply(sock)
    if not ok:
        return page_view('bak', error=output.get('error') or 'The upload failed, see the log.')
    return page_view('bak', result=output, result_title='Backup stored, it can be restored from the list')


@app.route('/senders.js')
def senders_js():
    return Response(SENDERS_JS, mimetype='text/javascript')


@app.route('/senders/data')
def senders_data():
    ok, output = efactl('sender-list')
    if not ok:
        abort(502)
    return Response(json.dumps(output), mimetype='application/json')


@app.route('/live.js')
def live_js():
    return Response(LIVE_JS, mimetype='text/javascript')


@app.route('/maillog/live')
def maillog_live():
    ok, output = efactl('maillog-live', f"--after_id={request.args.get('after', '')}")
    if not ok:
        abort(502)
    # The time of the server: the live log shows the age of each mail from it, in any time zone of the browser.
    return Response(json.dumps({**output, 'now': time.strftime('%Y-%m-%d %H:%M:%S')}), mimetype='application/json')


# 6.0.0.6 (Hans): Advanced search, the message search with all its filters in a window of its own, the mails it finds below
# them. Live filtering adds the new mails that match, only while it is on and the window is seen. The filters are posted, so
# no address or subject lands in a log of nginx. efactl message-search scopes the rows to the domains of the login.
SEARCH_FIELDS = ('sender', 'rcpt', 'subject', 'ip', 'qid', 'action', 'date_from', 'date_to', 'message_id', 'header_from', 'reply_to', 'return_path',
                 'x_mailer', 'match', 'limit')
# G7-1: the filters a saved search keeps (efactl SAVED_SEARCH_KEYS): all but the number of results.
SAVED_FIELDS = tuple(name for name in SEARCH_FIELDS if name != 'limit')
ADVANCED_PAGE = PAGE.replace(BLOCK, """<script src="{{ url_for('copy_js') }}"></script><main class="wide">
<h1>{{ _('Advanced search') }}</h1><p class="sub">{{ _('Message search: all filters at once, the mails found below them.') }}</p>
{% if error %}<div class="card"><p class="err" role="alert">{{ error }}</p></div>{% endif %}
<div class="card" id="message-search"><form method="post" action="{{ url_for('advanced_search') }}" id="adv-form"><input type="hidden" name="csrf" value="{{ csrf }}">
<div class="grid2">{% for arg in fields %}{% set id = 'adv-' ~ arg.name %}<div class="row"><label for="{{ id }}">{{ arg.label|t }}</label>
{%- if arg.choices %}<select id="{{ id }}" name="{{ arg.name }}">{% for item in arg.choices %}<option value="{{ item.value }}"{% if item.value == values.get(arg.name, '') %} selected{% endif %}>{{ (item.text or item.value)|t }}</option>{% endfor %}</select>
{%- else %}<input type="text" id="{{ id }}" name="{{ arg.name }}" value="{{ values.get(arg.name, '') }}"{% if arg.default %} placeholder="{{ arg.default }}"{% endif %}>{% endif %}</div>{% endfor %}</div>
<div class="btns"><button class="p">{{ _('Search') }}</button><button formaction="{{ url_for('run', name='message-search') }}" name="format" value="csv">{{ _('CSV file') }}</button>
<button formaction="{{ url_for('run', name='message-search') }}" name="format" value="json">{{ _('JSON file') }}</button></div>
{% if saved is not none %}<div class="grid2" id="adv-saved">{% if saved %}<div class="row"><label for="adv-saved-name">{{ _('Saved searches') }}</label>
<select id="adv-saved-name" name="saved">{% for item in saved %}<option value="{{ item.name }}"{% if item.name == picked %} selected{% endif %}>{{ item.name }}</option>{% endfor %}</select>
<div class="btns"><button name="do" value="load">{{ _('Load search') }}</button><button name="do" value="delete">{{ _('Delete') }}</button></div></div>{% endif %}
<div class="row"><label for="adv-save-as">{{ _('Save these filters as') }}</label><input type="text" id="adv-save-as" name="save_as" maxlength="60" value="">
<div class="btns"><button name="do" value="save">{{ _('Save') }}</button></div></div></div>{% endif %}</form></div>
<div class="card" id="adv-result" data-url="{{ url_for('advanced_search_live') }}" data-after="{{ after }}" data-mail="{{ url_for('mail_page', mail_id=0)[:-1] }}"
 data-texts='{{ {'on': _('Live filtering: on'), 'off': _('Live filtering: off'), 'details': _('Details'), 'failed': _('Live filtering not available, log in again if needed.')}|tojson }}'>
<div class="live-head"><h2>{{ _('Mails found') }}</h2><span id="adv-count" aria-live="polite">{{ mails|length }} {{ _('mails') }}</span>
<button type="button" class="switch" id="adv-live" aria-pressed="false" hidden><span class="knob"></span><span>{{ _('Live filtering: off') }}</span></button></div>
<p class="h">{{ _('Live filtering adds new mails that match the filters at the top, every 5 seconds while this window is in view.') }}</p>
<div class="tablewrap"><table class="log"><thead><tr><th>{{ _('Time') }}</th><th>{{ _('Sender') }}</th><th>{{ _('Recipient') }}</th><th>{{ _('Subject') }}</th><th>{{ _('Result') }}</th>
<th>{{ _('Score') }}</th><th>{{ _('IP address') }}</th><th class="opt">{{ _('Queue ID') }}</th><th></th></tr></thead><tbody id="adv-rows">
{% for mail in mails %}<tr><td class="nw">{{ mail.ts }}</td><td class="cut">{{ mail.sender or '' }}</td><td class="cut">{{ mail.rcpt or '' }}</td><td class="cut subj">{{ mail.subject or '' }}</td>
<td class="nw">{{ mail.action or '' }}</td><td class="nw">{{ '%.1f'|format(mail.score) if mail.score is number else '' }}</td><td class="nw mono">{{ mail.ip or '' }}</td><td class="nw mono opt">{{ mail.qid or '' }}</td>
<td><a class="btn" href="{{ url_for('mail_page', mail_id=mail.id) }}">{{ _('Details') }}</a></td></tr>{% endfor %}</tbody></table></div>
{% if not mails %}<p class="empty" id="adv-empty">{{ _('No mail matches. Fewer filters or a shorter text find more.') }}</p>{% endif %}</div>
<script src="{{ url_for('advanced_js') }}" defer></script></main>""")
ADVANCED_JS = """(function () {
  // 6.0.0.6: live filtering of the advanced search. Asks only while switched on and while the window is seen, and only for
  // the rows after the newest it shows; the filters are those of the form as it was last searched.
  var box = document.getElementById('adv-result'), form = document.getElementById('adv-form'), button = document.getElementById('adv-live');
  if (!box || !form || !button) return;
  var t = JSON.parse(box.getAttribute('data-texts')), body = document.getElementById('adv-rows'), count = document.getElementById('adv-count');
  var sent = new FormData(form), after = box.getAttribute('data-after') || '0', timer = null, on = false, busy = false;
  function cell(row, text, cls) { var td = document.createElement('td'); if (cls) td.className = cls; td.textContent = text == null ? '' : String(text); row.appendChild(td); }
  function add(mail) {
    var row = document.createElement('tr'), td = document.createElement('td'), link = document.createElement('a');
    cell(row, mail.ts, 'nw'); cell(row, mail.sender, 'cut'); cell(row, mail.rcpt, 'cut'); cell(row, mail.subject, 'cut subj'); cell(row, mail.action, 'nw');
    cell(row, typeof mail.score === 'number' ? mail.score.toFixed(1) : '', 'nw'); cell(row, mail.ip, 'nw mono'); cell(row, mail.qid, 'nw mono opt');
    link.className = 'btn'; link.href = box.getAttribute('data-mail') + encodeURIComponent(mail.id); link.textContent = t.details;
    td.appendChild(link); row.appendChild(td);
    body.insertBefore(row, body.firstChild);
  }
  function load() {
    if (busy || document.visibilityState !== 'visible') return;
    busy = true;
    var data = new URLSearchParams();
    sent.forEach(function (value, key) { data.append(key, value); });
    data.set('after', after);
    fetch(box.getAttribute('data-url'), {method: 'POST', credentials: 'same-origin', body: data}).then(function (reply) {
      if (!reply.ok || reply.redirected) throw new Error('reply');
      return reply.json();
    }).then(function (found) {
      found.mails.slice().reverse().forEach(add);
      if (found.after) after = String(found.after);
      while (body.rows.length > 1000) body.deleteRow(-1);
      var empty = document.getElementById('adv-empty');
      if (empty && body.rows.length) empty.remove();
      count.textContent = body.rows.length + ' ' + count.textContent.replace(/^[0-9]+ /, '');
    }).catch(function () { set(false); count.textContent = t.failed; }).then(function () { busy = false; });
  }
  function run() {
    clearInterval(timer); timer = null;
    if (on && document.visibilityState === 'visible') { load(); timer = setInterval(load, 5000); }
  }
  function set(state) {
    on = state;
    button.classList.toggle('on', on);
    button.setAttribute('aria-pressed', on ? 'true' : 'false');
    button.lastChild.textContent = on ? t.on : t.off;
    run();
  }
  button.hidden = false;
  button.addEventListener('click', function () { set(!on); });
  document.addEventListener('visibilitychange', run);
})();"""


@app.route('/p/log/search', methods=['GET', 'POST'])
def advanced_search():
    ok, commands = efactl('schema')
    if not ok:
        return render_template_string(FAILED, error=commands.get('error')), 500
    if 'message-search' not in commands:
        abort(403)
    fields = [arg for arg in commands['message-search']['args'] if arg['name'] in SEARCH_FIELDS]
    values = {name: request.form.get(name, '') for name in SEARCH_FIELDS} if request.method == 'POST' else {}
    # G7-1: saved searches of this login: load one into the form, save the form under a name, delete one.
    do, picked, error = request.form.get('do', ''), request.form.get('saved', ''), None
    if do == 'save' and 'search-save' in commands:
        ok, output = call_command({**commands['search-save'], 'name': 'search-save'}, {**{name: values.get(name, '') for name in SAVED_FIELDS}, 'name': request.form.get('save_as', '')})
        error, picked = (None, request.form.get('save_as', '').strip()) if ok else (output.get('error'), picked)
    elif do == 'delete' and 'search-delete' in commands:
        ok, output = efactl('search-delete', f'--name={picked}')
        error = None if ok else output.get('error')
    saved = None
    if 'search-saved' in commands:
        ok, output = efactl('search-saved')
        saved = output.get('searches', []) if ok else []
    if do == 'load':
        found = [item for item in saved or [] if item.get('name') == picked]
        if found:
            values = {**{name: '' for name in SEARCH_FIELDS}, 'limit': values.get('limit', ''), **found[0]['filters']}
    ok, output = call_command({**commands['message-search'], 'name': 'message-search'}, {**values, 'format': ''})
    mails = output.get('mails', []) if ok else []
    return render_template_string(ADVANCED_PAGE, fields=fields, values=values, mails=mails, error=error or (None if ok else output.get('error')), csrf=csrf_token(),
                                  after=newest_id(mails, 0), saved=saved, picked=picked)


def newest_id(mails, default):
    """The cursor of live filtering: the highest ID of the mails shown."""
    return max([mail['id'] for mail in mails if isinstance(mail.get('id'), int)] or [default])


@app.route('/p/log/search/live', methods=['POST'])
def advanced_search_live():
    after = request.form.get('after', '')
    if not after.isdigit():
        abort(400)
    ok, output = efactl('message-search', *[f'--{name}={request.form.get(name, "")}' for name in SEARCH_FIELDS], f'--after_id={after}')
    if not ok:
        abort(502)
    mails = output.get('mails', [])
    return Response(json.dumps({'mails': mails, 'after': newest_id(mails, int(after))}, default=str), mimetype='application/json')


@app.route('/advanced.js')
def advanced_js():
    return Response(ADVANCED_JS, mimetype='text/javascript')


@app.route('/mailui.js')
def mailui_js():
    return Response(MAILUI_JS, mimetype='text/javascript')


@app.route('/senders/check', methods=['POST'])
def senders_check():
    """What Allow or Block would do, for the confirm dialog of the mail views. Posted: the address is in no log."""
    ok, output = efactl('sender-action-check', *[f"--{key}={request.form.get(key, '')}" for key in ('value', 'list', 'recipients', 'qid')])
    if not ok:
        return Response(json.dumps({'ok': False, 'error': output.get('error')}), mimetype='application/json')
    output = {**output, 'target_text': runtime_text(output.get('target_text', '')), 'warnings': [runtime_text(text) for text in output.get('warnings', [])]}
    return Response(json.dumps({'ok': True, 'result': output}), mimetype='application/json')


@app.route('/threat-banner')
def threat_banner():
    """The banner alone, for the page to renew it every minute while it is visible; it reads only the kept answer."""
    ok, commands = efactl_read('schema')
    return render_template_string(THREAT_BANNER, commands=commands if ok else {})


@app.route('/status-board')
def status_board():
    ok, commands = efactl_read('schema')
    if not ok or 'threat-status' not in commands:
        abort(403)
    status = efactl_read('status')
    return render_template_string(STATUS_BOARD, board=board_view(status[1] if status[0] else None, threat_current(), load_samples))


@app.route('/load-card')
def load_card():
    percent, minutes = load_settings()
    rows, advice = load_view(load_samples, percent, minutes)
    return render_template_string(LOAD_CARD, rows=rows, advice=advice, last=load_samples[-1] if load_samples else None, extra=load_extra() if rows else None)


# Same drawing as assets/icon.svg. A file, because the security header forbids data: images.
ICON = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><rect width="128" height="128" rx="26" fill="#646563"/>'
        '<g transform="rotate(-14 64 56)"><rect x="30" y="30" width="68" height="50" rx="6" fill="none" stroke="#fff" stroke-width="6"/>'
        '<path d="M33 34 64 58l31-24" fill="none" stroke="#fff" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/></g></svg>')


@app.route('/favicon.svg')
def favicon():
    return Response(ICON, mimetype='image/svg+xml')


PASSKEY_JS = """(function () {
  // 5s: the own small script of the passkeys. Without it the login with password and TOTP works as before.
  if (!window.PublicKeyCredential) return;
  function bytes(text) { var s = atob(text.replace(/-/g, '+').replace(/_/g, '/')); var a = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) a[i] = s.charCodeAt(i); return a.buffer; }
  function text(buffer) { var a = new Uint8Array(buffer), s = ''; for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]);
    return btoa(s).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, ''); }
  function post(url, data) { var body = new URLSearchParams(data);
    return fetch(url, {method: 'POST', body: body, credentials: 'same-origin'}).then(function (r) { if (!r.ok) throw new Error('refused'); return r.json(); }); }
  var login = document.getElementById('passkey-login');
  if (login) {
    login.hidden = false;
    login.addEventListener('click', function () {
      var form = login.form;
      post('/passkey/options', {csrf: form.csrf.value, username: form.username.value}).then(function (options) {
        var key = options.publicKey;
        key.challenge = bytes(key.challenge);
        key.allowCredentials = (key.allowCredentials || []).map(function (c) { return {type: c.type, id: bytes(c.id)}; });
        return navigator.credentials.get({publicKey: key}).then(function (cred) {
          form.assertion.value = JSON.stringify({handle: options.handle, id: cred.id, client_data: text(cred.response.clientDataJSON),
            auth_data: text(cred.response.authenticatorData), signature: text(cred.response.signature)});
          form.submit();
        });
      }).catch(function () { var e = document.getElementById('passkey-error'); if (e) e.hidden = false; });
    });
  }
  var add = document.getElementById('passkey-add');
  if (add) {
    add.hidden = false;
    add.addEventListener('click', function () {
      var form = add.form;
      post('/passkey/register-options', {csrf: form.csrf.value}).then(function (options) {
        var key = options.publicKey;
        key.challenge = bytes(key.challenge);
        key.user.id = bytes(key.user.id);
        key.excludeCredentials = (key.excludeCredentials || []).map(function (c) { return {type: c.type, id: bytes(c.id)}; });
        return navigator.credentials.create({publicKey: key}).then(function (cred) {
          form.attestation.value = text(cred.response.attestationObject);
          form.client_data.value = text(cred.response.clientDataJSON);
          form.submit();
        });
      }).catch(function () { var e = document.getElementById('passkey-error'); if (e) e.hidden = false; });
    });
  }
})();
"""


@app.route('/copy.js')
def copy_js():
    # A file of its own, because the security header forbids inline scripts.
    return Response(COPY_JS, mimetype='text/javascript')


@app.route('/passkey.js')
def passkey_js():
    return Response(PASSKEY_JS, mimetype='text/javascript')


@app.route('/passkey/options', methods=['POST'])
def passkey_options():
    """5s: before a login, the challenge for a passkey; the CSRF token of the login page is checked like any form."""
    ok, options = efactl('passkey-login-options', f"--username={request.form.get('username', '').strip()[:100]}")
    return (jsonify(options), 200) if ok else (jsonify(error=options.get('error')), 400)


@app.route('/passkey/register-options', methods=['POST'])
def passkey_register_options():
    ok, options = efactl('passkey-register-options')
    return (jsonify(options), 200) if ok else (jsonify(error=options.get('error')), 400)


@app.route('/export/dkim')
def export_dkim():
    domain = request.args.get('domain', '')
    ok, output = efactl('dkim-export', f'--domain={domain}', '--format=zone')
    if not ok:
        return page_view('dkim', error=output.get('error'))
    # efactl has checked the domain, so it is safe in the header.
    return Response(output['text'], mimetype='text/plain', headers={
        'Content-Disposition': f'attachment; filename="dkim-{domain or "all"}.txt"'})


def call_command(command, values):
    """The way in for the web forms and the REST API: same schema, same rights in efactl, same audit log."""
    args, secret_lines = [command['name']], []
    for arg in command['args']:
        if arg.get('web') is False:
            if arg.get('reader_language') and has_request_context():
                args.append(f"--{arg['name']}={reader_language()}")  # R7-8: a page efactl builds, in the language of the reader
            continue
        value = values.get(arg['name'], '')
        if values.get(arg['name'] + '__clear') == 'on' and efa_help.web_label(arg.get('label', ''), arg.get('kind'))['clear']:
            value = '-'  # M5: the tick box Clear of the form, the - of the console
        if arg['name'] == 'groups' and command['name'] == 'user-set' and hasattr(values, 'getlist') and len(values.getlist('groups')) > 1:
            value = ','.join(values.getlist('groups'))
        if arg.get('many') and hasattr(values, 'getlist'):
            value = ','.join(values.getlist(arg['name']))
        if arg.get('secret'):
            # A secret is one line on stdin: one of several lines (the URLs of SecuriteInfo) goes in base64.
            secret_lines.append(base64.b64encode(value.encode()).decode() if arg.get('multiline') and value else value)
        else:
            # A text area of the browser sends CRLF; efactl takes lines only where its table allows them (arg_lines_problem).
            args += [f"--{arg['name']}=" + str(value).replace('\r\n', '\n')]
    return efactl(*args, secrets_in=secret_lines)


# Binary streams with their own route and password check. The others are for the web interface itself.
NOT_CALLABLE = ('cluster-alarm', 'cluster-activate-run', 'cluster-user-exists', 'breakglass-alarm', 'breakglass-login', 'cluster-harden-run', 'cluster-harden-apply', 'cluster-secfix-run', 'cluster-secfix-apply', 'audit-note', 'refusal-note', 'threat-run', 'backup-read', 'backup-import', 'user-verify', 'admin-2fa-verify', 'setup-variant-apply', 'totp-import', 'console-2fa-verify', 'passkey-login', 'passkey-login-options', 'passkey-register-options', 'token-check', 'oidc-start', 'oidc-finish', 'uq-link-view', 'uq-link-use', 'session-open', 'session-check', 'totp-email-send', 'emergency-login-verify')
# A command the web interface refuses is never shown as a card either (6.0.0.6.7: the jobs and hooks of break-glass and the cluster).
HIDDEN_CARDS |= set(NOT_CALLABLE)


# Results of actions, until the page after the redirect shows them: a reload then shows the page, it does not run the action again.
results = {}
RESULT_SECONDS = 600
RESULT_KEEP = 200
CSV_NAMES = {'message-search': 'messages.csv', 'tenant-usage': 'tenant-usage.csv', 'dkim-selectors': 'dkim-selectors.csv'}
TEXT_NAMES = {'mta-sts-text': 'mta-sts.txt', 'security-txt': 'security.txt', 'outlook-addin': 'efa-next-report-manifest.xml'}
JSON_NAMES = {'message-search': 'messages.json', 'tenant-usage': 'tenant-usage.json', 'report-show': 'report.json', 'dkim-selectors': 'dkim-selectors.json'}


def result_store(slug, **found):
    now = time.time()
    for key in [key for key, (_sid, since, _found) in results.items() if since < now - RESULT_SECONDS] + list(results)[:-RESULT_KEEP]:
        results.pop(key, None)
    key = secrets.token_urlsafe(12)
    results[key] = (session.get('sid'), now, found)
    return redirect(url_for('show_page', slug=slug, r=key), code=303)


@app.route('/run/<name>', methods=['GET', 'POST'])
def run(name):
    ok, commands = efactl('schema')
    if ok and name in SUPER_COMMANDS and name not in commands:
        if request.method == 'POST':
            efactl('refusal-note', f'--command={name}')  # into the audit log, without the values; a GET never runs anything
        abort(403)
    if not ok or name not in commands or name in NOT_CALLABLE:
        abort(404)
    if request.method == 'GET':
        # A reload, a link or the back button: show the form with its button, never run the action.
        return redirect(url_for('show_page', slug=page_of(name)) + '#' + name, code=303)
    # An ignore for good asks on every way in, not only in its wizard.
    if (name in REAUTH_COMMANDS or name == 'security-ignore' and request.form.get('mode', '').strip() == 'permanent') and not reauth_ok(request.form):
        return result_store(page_of(name), error=g.get('reauth_error') or 'Confirm this change with your password and your 2FA code.')
    if name == 'release-upgrade' and request.form.get('action') in ('preflight', 'preupgrade', 'start', 'recheck'):
        # 6.0.0.6.6: a second tab or a second click while a step waits for its run never queues it again.
        ru_ok, ru_now = efactl('release-upgrade-status')
        if ru_ok and isinstance(ru_now, dict) and ru_now.get('state') == 'queued':
            return result_store(page_of(name), error=_('A step already waits for its run: see its progress on the card.'), result_name=name)
    own_reauth = any(arg['name'] == 'reauth' for arg in commands[name]['args'])
    client = client_address()
    count, since = login_failures.get(client, (0, 0))
    if own_reauth and count >= MAX_LOGIN_FAILURES and time.time() - since < LOCKOUT_SECONDS:
        return result_store(page_of(name), error='Too many failed logins, try again later.')
    ok, output = call_command({**commands[name], 'name': name}, request.form)
    if own_reauth and not ok and output.get('error') == REAUTH_FAILED:
        login_failures[client] = (count + 1, time.time())
        # Fail2Ban reads this line.
        app.logger.warning('efa-web login failed from %s', client)
    if request.form.get('json') == '1' and stayable(name):
        # stay.js: only whether it worked; the page part it swaps in shows the new state.
        # A short note of the command (its note or first warning) is shown in place of the generic one.
        note = (output.get('note') or (output.get('warnings') or [None])[0]) if ok and isinstance(output, dict) else None
        return Response(json.dumps({'ok': ok, 'error': None if ok else runtime_text(output.get('error')),
                                    'note': runtime_text(note) if isinstance(note, str) else None}), mimetype='application/json')
    if request.form.get('json') == '1' and name in JSON_RUN:
        # 6.0.0.6: the mail views stay on the page; the answer feeds the toast with its undo.
        if ok and name == 'sender-action':
            output = {**output, 'target_text': runtime_text(output.get('target_text', ''))}
        return Response(json.dumps({'ok': ok, 'result': output if ok else None, 'error': None if ok else output.get('error')}), mimetype='application/json')
    if ok and name == 'totp-confirm':
        session.pop('no_2fa', None)
        session.pop('no_2fa_code', None)
    if ok and name == 'totp-disable':
        session['no_2fa'] = True
    if ok and name == 'my-settings-set':
        session['lang'] = output.get('language', 'auto')
    if ok and name == 'report-show' and 'html' in output:
        return Response(output['html'], mimetype='text/html')
    if ok and name == 'mail-history' and 'html' in output:
        # G7-8: the buttons of the page (a day, the next month) post with the token of this session.
        return Response(output['html'].replace('__EFA_CSRF__', csrf_token()), mimetype='text/html')
    if ok and name in JSON_NAMES and 'json' in output:
        return Response(output['json'], mimetype='application/json', headers={'Content-Disposition': f'attachment; filename="{JSON_NAMES[name]}"'})
    if ok and name in TEXT_NAMES and 'text' in output:
        return Response(output['text'], mimetype='text/plain', headers={'Content-Disposition': f'attachment; filename="{TEXT_NAMES[name]}"'})
    if ok and name in CSV_NAMES and 'csv' in output:
        return Response(output['csv'], mimetype='text/csv', headers={'Content-Disposition': f'attachment; filename="{CSV_NAMES[name]}"'})
    if not ok:
        return result_store(page_of(name), error=output.get('error'), result_name=name)
    if name == 'totp-setup' and 'qr_svg' in output:
        # The SVG is made by efa_qr from the otpauth address: only rects and a path, nothing of the user in it.
        return Response(TOTP_PAGE.format(lang=reader_language(), title=html_escape(_('Set up 2FA')), svg=output['qr_svg'], secret=html_escape(output['secret']),
                                         step1=html_escape(_('In the authenticator app, add an account and scan this QR code.')),
                                         nokey=html_escape(_('No camera? Type this key in the app instead:')),
                                         step2=html_escape(_('Type the six-digit code the app shows now.')),
                                         confirm=url_for('run', name='totp-confirm'), csrf=html_escape(csrf_token()),
                                         label=html_escape(_('Code of the app (6 digits)')), switch=html_escape(_('Switch 2FA on')),
                                         after=html_escape(_('Then eFa-next shows ten recovery codes once. Keep them safe: each one logs you in once without the phone.')),
                                         back=url_for('show_page', slug=USER_PAGE if PORTAL else 'account') + '#totp-setup', cancel=html_escape(_('Cancel'))),
                        mimetype='text/html')
    if ok and name == 'totp-confirm':
        session.pop('totp_setup', None)
    if ok and name in FILE_COMMANDS and isinstance(output.get('file'), str):
        safe = re.sub(r'[^\w.\-]', '_', str(output.get('name', 'file')))[:100] or 'file'
        return Response(base64.b64decode(output['file']), mimetype='application/octet-stream',
                        headers={'Content-Disposition': f'attachment; filename="{safe}"', 'X-Content-Type-Options': 'nosniff'})
    if isinstance(output.get('pdf'), str) and str(output.get('name', '')).endswith('.pdf') and name in PDF_COMMANDS:
        # The break-glass codes are only in this answer: never cached, never kept (2026-11-18); the others alike.
        return Response(base64.b64decode(output['pdf']), mimetype='application/pdf', headers={'Content-Disposition': f'attachment; filename="{output["name"]}"',
                                                                                             'Cache-Control': 'no-store', 'Pragma': 'no-cache'})
    if not commands[name]['writes'] and name in READ_CACHE_SECONDS and not strict_on():
        # Loaded by its button: the pages after this show it from the cache.
        _read_store(read_key(acting_as(), name), (True, output))
    return result_store(page_of(name), result=output, result_title=commands[name]['title'], result_name=name)


# Answered as JSON when the page asks for it (json=1): the actions of the mail log, the live log, the quarantine and the sender list
# dialog (the dialog draws its rows itself, so it gets the result; stay.js below is for page parts the server draws).
JSON_RUN = {'sender-action', 'quarantine-release', 'quarantine-delete', 'sender-add', 'sender-remove', 'sender-move'}
# Posted by stay.js (data-stay): the page stays where it is, only the changed part is swapped (Hans 2026-11-15).
STAY_RUN = {'notice-ack', 'rbl-set', 'clam-source-set', 'dev-2fa-hint-confirm'}
# Hans 2026-11-17: on the Security pages every setting keeps the page where it is. A -set command there posts through stay.js,
# except those whose answer is a page of its own (a confirmation with a timer, a preview, a step-up of the password).
# 2026-11-17 (UI review): every page, not only the Security pages. Excepted: an answer that is a page of its own (a confirmation
# with a timer, a preview, a step-up of the password), a change outside the card (language, the host name in the header,
# the address of the server) or a long run with its own result.
STAY_EXCEPT = {'firewall-set', 'ssh-profile-set', 'standards-set', 'standards-rollback', 'web-lockdown',
               'my-settings-set', 'environment-set', 'interface-set', 'network-set', 'hostname-set', 'uplink-route-set',
               'cluster-mode-set', 'letsencrypt-set', 'web-cert-set'}


def stayable(name):
    return name in STAY_RUN or (name.endswith('-set') and name not in STAY_EXCEPT and name not in REAUTH_COMMANDS)


app.jinja_env.globals['stayable'] = stayable
assert not JSON_RUN & STAY_RUN, 'one way to stay per command'
# Commands whose output can be a PDF to download.
PDF_COMMANDS = {'incident-report', 'privacy-evidence', 'report-show', 'breakglass-issue'}
# Commands whose output is a file to save (5n): always as a download, never shown in the browser.
FILE_COMMANDS = {'emergency-file', 'emergency-export-fetch'}
# 6.0.0.6.6 (Hans 2026-11-18): the QR code with what to do, and the first code asked right here; no going back to another card.
TOTP_PAGE = ('<!doctype html><html lang="{lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title>'
             '<style>body{{font:15px/1.5 system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem;background:#fff;color:#1d1d1b}}'
             'svg{{width:15rem;height:auto;background:#fff;padding:.5rem;border-radius:8px}}code{{font-size:1.1rem;letter-spacing:1px;word-break:break-all}}'
             'ol{{padding-left:1.3rem}}li{{margin:0 0 1.2rem}}input{{font:inherit;font-size:1.3rem;letter-spacing:4px;width:9ch;padding:.35rem .5rem;margin-right:.5rem}}'
             'button{{font:inherit;font-weight:600;padding:.45rem 1.1rem;border:0;border-radius:999px;background:#c0cf48;color:#2b2f1a;cursor:pointer}}'
             'a{{color:inherit}}small{{color:#5f625a}}@media (prefers-color-scheme: dark){{body{{background:#1e1f1d;color:#e6e7e3}}small{{color:#a9aca3}}}}</style></head>'
             '<body><h1>{title}</h1><ol><li><b>{step1}</b><br><p>{svg}</p><small>{nokey}</small><br><code>{secret}</code></li>'
             '<li><b>{step2}</b><form method="post" action="{confirm}"><input type="hidden" name="csrf" value="{csrf}">'
             '<p><label for="code">{label}</label><br><input type="text" id="code" class="otp" name="code" inputmode="numeric" autocomplete="one-time-code" '
             'pattern="[0-9]{{6}}" maxlength="6" required autofocus><button>{switch}</button></p></form><small>{after}</small></li></ol>'
             '<p><a href="{back}">{cancel}</a></p></body></html>')


# 6.0.0.5: Re-Setup, the questions of the setup for a running system (efactl resetup): first the comparison of old and new, then
# apply with the password and the 2FA code; from guided to manual both are asked anew. The texts are those of the setup wizard.
RESETUP_CSS = ('body{font:15px/1.5 system-ui,sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem;background:#fff;color:#1d1d1b}'
               'input:not([type]),input[type=password]{display:block;width:100%;max-width:24rem;padding:.3rem}input.otp{max-width:calc(9ch + 1rem)}button{margin:.5rem .5rem 0 0;padding:.4rem 1rem}'
               '.err{color:#b00}th{text-align:left;padding-right:1rem}a{display:inline-block;padding:.4rem 1rem;border:1px solid #c0cf48;'
               'border-radius:999px;color:inherit;text-decoration:none}@media (prefers-color-scheme: dark){body{background:#1e1f1d;color:#e6e7e3}'
               '.err{color:#ff8f7a}}')


def resetup_page(body, error=None):
    error_html = f'<p class="err" role="alert">{html_escape(error)}</p>' if error else ''
    back = url_for('show_page', slug='sec') + '#setup-variant-status'
    return Response(f'<!doctype html><html lang="{g.lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
                    f'<title>{html_escape(_("Re-Setup: EU link, frameworks and 2FA"))}</title><style>{RESETUP_CSS}{efa_setup.CHIPS_CSS}</style></head><body>'
                    f'<h1>{html_escape(_("Re-Setup: EU link, frameworks and 2FA"))}</h1>{error_html}{body}<p><a href="{back}">{html_escape(_("Back"))}</a></p>'
                    '</body></html>', mimetype='text/html')


def resetup_rows(rows):
    return ''.join(f'<tr><th>{html_escape(str(key))}</th><td>{html_escape(str(old))}</td><td>{html_escape(str(new))}</td></tr>' for key, old, new in rows)


@app.route('/resetup', methods=['GET', 'POST'])
def resetup_view():
    if 'lang' not in g:
        g.lang = reader_language()
    ok, state = efactl('setup-variant-status')
    if not ok:
        return resetup_page('', state.get('error'))
    form, posted = request.form, request.method == 'POST'
    variant = form.get('variant', state['variant']) if posted else state['variant']
    eulink = form.get('eulink', state['eulink']) if posted else state['eulink']
    frameworks = efa_setup.frameworks_clean(form.getlist('frameworks') if posted else state['frameworks'])
    note = (form.get('note', '') if posted else state['note']).strip()
    error, result, applied = None, None, posted and form.get('apply') == 'yes'
    if posted:
        if form.get('notice') != 'yes':
            error = _('Please confirm the note to go on.')
        elif eulink == 'no' and (form.get('noeu') != 'yes' or not efa_setup.phrase_ok(form.get('phrase', ''))):
            error = _('Tick the box and type the phrase to confirm.')
        elif applied:
            if state['variant'] == 'guided' and variant == 'manual':
                session.pop('reauth', None)  # guided to manual: password and 2FA code anew, not the five minutes of before
            if not reauth_ok(form):
                error = _('Wrong password or 2FA code. With 2FA set up, enter the code of the app too.')
        if error is None:
            args = ['resetup', f'--variant={variant}', f'--eulink={eulink}', '--notice=' + efa_setup.confirmation(efa_setup.notice_digest(_)),
                    f'--lang={g.lang}', '--frameworks=' + ','.join(frameworks), f'--note={note}']
            if eulink == 'no':
                args.append('--noeu=' + efa_setup.confirmation(efa_setup.noeu_digest(_, g.lang)))
            ok, result = efactl(*(args + (['--apply=yes'] if applied else [])))
            if not ok:
                error, result = result.get('error'), None
    body = (f'<form method="post" action="{url_for("resetup_view")}"><input type="hidden" name="csrf" value="{csrf_token()}">'
            + efa_setup.notice_html(_, posted and form.get('notice') == 'yes') + efa_setup.variant_html(_, variant) + efa_setup.eulink_html(_, eulink)
            + efa_setup.noeu_html(_, g.lang, required=False, checked=posted and form.get('noeu') == 'yes', typed=form.get('phrase', '') if posted else '')
            + efa_setup.frameworks_html(_, frameworks, note))
    if result and applied:
        body += (f'<h2>{html_escape(_("Done"))}</h2><table>{resetup_rows(result.get("raised", []))}</table>'
                 + ''.join(f'<p>{html_escape(text)}</p>' for text in result.get('notes', [])) + f'<p>Backup: {html_escape(str(result.get("backup", "")))}</p>')
    elif result:
        body += (f'<h2>{html_escape(_("Old and new"))}</h2><table>{resetup_rows(result.get("compare", []))}{resetup_rows(result.get("raised", []))}</table>'
                 + ''.join(f'<p>{html_escape(text)}</p>' for text in result.get('notes', []))
                 + f'<label>{html_escape(_("Your password, to confirm"))} <input type="password" name="reauth" autocomplete="current-password"></label>'
                 f'<label>{html_escape(_("2FA code"))} <input name="reauth_code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" class="otp"></label>'
                 f'<button name="apply" value="yes">{html_escape(_("Apply"))}</button>')
    return resetup_page(body + f'<button>{html_escape(_("Compare"))}</button></form>', error)


@app.route('/hardening.pdf', methods=['POST'])
def hardening_pdf():
    """Q5b: the hardening report as PDF, made when asked for; efactl checks the same right as for the table."""
    ok, output = efactl('hardening-report', '--format=pdf')
    if not ok or 'pdf' not in output:
        return result_store(page_of('hardening-report'), error=output.get('error') or 'No PDF.')
    return Response(base64.b64decode(output['pdf']), mimetype='application/pdf',
                    headers={'Content-Disposition': f'attachment; filename="{output.get("name") or "hardening-report.pdf"}"'})


@app.route('/compliance-result.zip', methods=['POST'])
def compliance_zip():
    """The compliance check of this host as a signed zip, made on the click: efactl checks the right (audit for the whole system)
    and writes the audit entry."""
    standard = request.form.get('standard', '').strip().lower()
    if standard and not re.fullmatch(r'[a-z0-9-]{1,40}', standard):
        return result_store(page_of('compliance-verify'), error='Standard: an id such as pci-dss.')
    ok, output = efactl('compliance-verify', '--signed', *([f'--standard={standard}'] if standard else []))
    if not ok or 'zip' not in output:
        return result_store(page_of('compliance-verify'), error=output.get('error') or 'No result.')
    return Response(base64.b64decode(output['zip']), mimetype='application/zip',
                    headers={'Content-Disposition': f'attachment; filename="{output.get("name") or "efa-next-compliance-result.zip"}"'})


@app.route('/view', methods=['POST'])
def set_view():
    """Standard or Expert, in My settings of the login; back to the page it came from."""
    view = request.form.get('view', '')
    if view in ('standard', 'expert'):
        ok, _output = efactl('my-settings-set', f'--view={view}')
        if ok:
            session['view'] = view
    return back_to_referrer()


def back_to_referrer():
    """Back to the page of this host the form came from, else the start page."""
    back = urllib.parse.urlsplit(request.referrer or '')
    path = back.path if back.netloc in ('', request.host) else ''
    return redirect(path if path.startswith('/') and not path.startswith('//') else url_for('index'), code=303)


@app.route('/lang', methods=['POST'])
def set_lang():
    """UI-PILL: the language pill of the user menu. An admin keeps it in My settings (as the Language field there); a user of
    the portal for this session only, the portal calls no efactl for it."""
    lang = request.form.get('lang', '')
    if lang in efa_i18n.LANGUAGES:
        if PORTAL:
            session['lang'] = lang
        else:
            ok, _output = efactl('my-settings-set', f'--language={lang}')
            if ok:
                session['lang'] = lang
    return back_to_referrer()


# Guided wizards (efa_wizard): a page with a wizard shows it first, under its title; "Manual" opens the full cards. The choice
# is kept per login and page in My settings (my-settings-set --manual). A wizard ends in one efactl call of the manual cards,
# with the same checks and rights; its draft stays here, bound to the session, until it is applied.
wizard_drafts = {}
wizard_lock = threading.Lock()
WIZARD_SECONDS = 3600
WIZARD_KEEP = 200
# 6.0.0.6 (Hans): the commands whose result (or error) opens the dialog: they change the system in several steps or take long.
DIALOG_RESULTS = frozenset({'release-upgrade', 'update-install', 'update-rollback', 'update-now', 'update-system', 'standards-set',
                            'standards-rollback', 'os-harden-set', 'service-harden', 'restore'})
# Opens the dialog of a result: native <dialog> (Esc closes it, focus stays inside), the button has the focus. From 'self' (CSP).
# Hans 2026-11-15: a switch or a confirmation in a list keeps the page where it is. A form with data-stay="<id>" posts in the
# background (json=1, STAY_RUN), then that part of the page is loaded anew and swapped in place, with its data-done text. Without
# JavaScript, or when the answer is not the expected one, the form posts as before.
STAY_JS = """(function () {
  document.addEventListener('submit', function (event) {
    var form = event.target, target = form.getAttribute && form.getAttribute('data-stay');
    // @card: the card the form is in (the generic cards of the Security pages).
    if (target === '@card') { var card = form.closest('.card[id]'); target = card ? card.id : null; }
    if (!target || !window.fetch || !window.DOMParser || form.getAttribute('data-busy')) return;
    // A button with its own formaction (Remove of a stored secret) posts to another command: the browser does it, as it is.
    if (event.submitter && event.submitter.getAttribute('formaction')) return;
    event.preventDefault();
    form.setAttribute('data-busy', '1');
    var body = new URLSearchParams(new FormData(form));
    body.set('json', '1');
    var here = new URL(location.href);
    here.searchParams.delete('r');
    // getAttribute and the prototype: a field named action or submit (notice-ack has <input name="action">) hides form.action
    // and form.submit; fetch then posted to /p/[object HTMLInputElement] (405) and the fallback reloaded the page (2026-11-17).
    function again() { form.removeAttribute('data-stay'); form.removeAttribute('data-busy'); HTMLFormElement.prototype.submit.call(form); }
    fetch(form.getAttribute('action'), {method: 'POST', credentials: 'same-origin', body: body}).then(function (reply) {
      if (!reply.ok || reply.redirected) throw new Error('fallback');
      return reply.json();
    }).then(function (data) {
      // It ran: from here on never post again, at worst load the page anew.
      return fetch(here.toString(), {credentials: 'same-origin'}).then(function (page) {
        if (!page.ok || page.redirected) throw new Error('reload');
        return page.text();
      }).then(function (html) {
        var fresh = new DOMParser().parseFromString(html, 'text/html').getElementById(target), old = document.getElementById(target);
        if (!fresh || !old) throw new Error('reload');
        fresh = document.importNode(fresh, true);
        var note = document.createElement('p');
        note.className = data.ok ? 'h stay-done' : 'err stay-done';
        note.setAttribute('role', data.ok ? 'status' : 'alert');
        note.textContent = data.ok ? (form.getAttribute('data-done') || data.note || form.getAttribute('data-saved') || '') : (data.error || '');
        old.replaceWith(fresh);
        if (note.textContent) {
          var card = fresh.classList.contains('card') ? fresh : fresh.querySelector('.card') || fresh;
          card.insertBefore(note, card.firstChild);
          if (data.ok) setTimeout(function () { note.remove(); }, 6000);
        }
      }).catch(function () { location.assign(here.toString()); });
    }, again);
  });
})();
"""
DIALOG_JS = """(function () {
  var box = document.querySelector('dialog[data-open]');
  if (!box) { return; }
  if (typeof box.showModal === 'function') { box.showModal(); } else { box.setAttribute('open', ''); }
  var button = box.querySelector('button');
  if (button) { button.focus(); }
})();
"""
WIZARD_JS = """(function () {
  // The connection test of a wizard runs in the background: ask for its state, show the page again when it is done.
  var box = document.querySelector('[data-poll]'), tries = 0;
  if (!box) { return; }
  (function ask() {
    fetch(box.getAttribute('data-poll'), {credentials: 'same-origin'}).then(function (answer) { return answer.json(); }).then(function (state) {
      if (state.state !== 'running') { location.reload(); } else if (++tries < 20) { setTimeout(ask, 500); }
    }).catch(function () {});
  })();
})();
"""


# G7-7: the blocks of the dashboard a login may arrange (efactl DASH_BLOCKS), with their names on the page.
DASH_LABELS = {'board': 'Status at a glance', 'flow': 'Mail flow', 'tiles': 'Overview tiles', 'chart': 'Last hour per minute', 'load': 'Load',
               'cluster': 'Cluster'}
DASH_CHANGE_RE = re.compile(r'reset|[a-z]{1,10}:(?:up|down|hide|show|half|full|to=\d{1,2})')
DASH_JS = """(function () {
  // G7-7: drag a row of "Customize dashboard" onto another; the buttons do the same without a mouse.
  var form = document.getElementById('dash-layout-form');
  if (!form) return;
  var dragged = null;
  form.querySelectorAll('li[draggable]').forEach(function (row) {
    row.addEventListener('dragstart', function (event) { dragged = row; event.dataTransfer.effectAllowed = 'move'; event.dataTransfer.setData('text/plain', row.getAttribute('data-block')); });
    row.addEventListener('dragover', function (event) { if (dragged && dragged !== row) { event.preventDefault(); row.classList.add('over'); } });
    row.addEventListener('dragleave', function () { row.classList.remove('over'); });
    row.addEventListener('drop', function (event) {
      event.preventDefault();
      row.classList.remove('over');
      if (!dragged || dragged === row) return;
      form.elements.move.value = dragged.getAttribute('data-block') + ':to=' + row.getAttribute('data-pos');
      form.submit();
    });
  });
})();
"""


def dash_layout_view(available):
    """The dashboard layout of this login from My settings, kept in the session; order as CSS order, half width as a class."""
    if 'dash' not in session:
        ok, prefs = efactl('my-settings')
        found = prefs.get('dashboard') if ok and isinstance(prefs.get('dashboard'), dict) else {}
        session['dash'] = {key: [name for name in found.get(key, []) if name in DASH_LABELS] for key in ('order', 'hidden', 'half')
                           if isinstance(found.get(key), list)}
    kept = session['dash']
    order = list(dict.fromkeys(kept.get('order', []))) + [name for name in DASH_LABELS if name not in kept.get('order', [])]
    half = set(kept.get('half', []))
    return {'order': order, 'hidden': set(kept.get('hidden', [])), 'half': half, 'available': available, 'labels': DASH_LABELS,
            'style': {name: f'order:{where}' for where, name in enumerate(order)}, 'cls': {name: ' half' if name in half else '' for name in order}}


def manual_pages():
    """The pages with a wizard where this login wants the manual cards, from My settings, kept in the session."""
    if 'manual' not in session and session.get('admin'):
        ok, prefs = efactl('my-settings')
        session['manual'] = prefs.get('manual', []) if ok and isinstance(prefs.get('manual'), list) else []
    return session.get('manual', [])


def wizard_for(slug, commands):
    """The wizard of a page this login may use (its command is in its schema), or None. A command that needs the password again
    only in a wizard that asks for it (reauth) on its last step, as the manual card does."""
    name = efa_wizard.PAGES.get(slug)
    return name if name and not PORTAL and efa_wizard.WIZARDS[name]['command'] in commands \
        and (efa_wizard.WIZARDS[name].get('reauth') or efa_wizard.WIZARDS[name]['command'] not in REAUTH_COMMANDS) else None


def wizard_reads(name, commands):
    return [read for read in ['settings', 'tenant-list'] + efa_wizard.WIZARDS[name]['reads'] if read in commands or read == 'settings']


def wizard_draft(name):
    now = time.time()
    with wizard_lock:
        for key in [key for key, draft in wizard_drafts.items() if draft['at'] < now - WIZARD_SECONDS] + list(wizard_drafts)[:-WIZARD_KEEP]:
            wizard_drafts.pop(key, None)
        draft = wizard_drafts.setdefault((session.get('sid'), name), {'values': {}})
        draft['at'] = now
    return draft


def wizard_context(loaded):
    """What the fields of a wizard may choose: the domains and tenants of this login, its disclaimers and archive targets."""
    status = lambda read: loaded[read][1] if loaded.get(read) and loaded[read][0] and isinstance(loaded[read][1], dict) else {}  # noqa: E731
    tenants = status('tenant-list').get('tenants', [])
    domains = sorted({domain for item in tenants for domain in item.get('domains', [])} | set(status('settings').get('transports') or {}))
    return {'loaded': loaded, 'settings': status('settings'), 'domains': [(item, item) for item in domains],
            'tenants': [(item['name'], item['name']) for item in tenants],
            'templates': [(efa_wizard.NEW, _('New disclaimer'))] + [(item['id'], f"{item['id']}: {item.get('name') or item.get('scope')}")
                                                                   for item in status('disclaimer-status').get('templates', []) if item.get('scope') != 'group'],
            'targets': [(efa_wizard.NEW, _('New archive target'))] + [(item['name'], f"{item['name']}: {item.get('host')}")
                                                                     for item in status('archive-status').get('targets', [])],
            'fetch': lambda *args: efactl(*args)}


def wizard_now(name, draft, context):
    """What is set now for the object of the draft, read once per object."""
    key = json.dumps([draft['values'].get(field['name']) for field in efa_wizard.fields(name) if field.get('resets')] + sorted(draft.get('fetched', {})))
    if draft.get('now_key') != key:
        draft['now'], draft['now_key'] = efa_wizard.current(name, draft['values'], context), key
    return draft['now']


def wizard_view(name, loaded, commands):
    """One step of the wizard, filled from its draft and the configuration, for the template."""
    wizard, draft = efa_wizard.WIZARDS[name], wizard_draft(name)
    # What the steps before read for this draft (wizard_fetch), so the page itself reads only the reads of the wizard.
    loaded = {**{read: found[:2] for read, found in draft.get('fetched', {}).items()}, **loaded}
    context = wizard_context(loaded)
    ids = efa_wizard.step_ids(name)
    step = next((item for item in wizard['steps'] if item['id'] == request.args.get('w')), wizard['steps'][0])
    # A step after the first only with its object chosen: an old link starts at the beginning.
    if step['id'] != ids[0] and not all(field['name'] in draft['values'] for field in efa_wizard.fields(name, ids[0])):
        step = wizard['steps'][0]
    now = wizard_now(name, draft, context)
    draft['values'] = efa_wizard.prefill(name, draft['values'], context, now)
    values = draft['values']
    helps = efa_help.WIZARD.get(name, {})
    shown = []
    for field in step['fields']:
        if efa_wizard.visible(field, values):
            items = [(value, translate(text)) for value, text in efa_wizard.choices(field, context)]
            extra = {}
            if field.get('source') == 'standards':
                rows = efa_wizard._std_choices(context)
                extra['groups'] = [{'title': translate(group), 'opts': [{'value': sid, 'text': title, 'version': version, 'status': status,
                                                                         'summary': translate(efa_harden.SUMMARY.get(sid, ''))}
                                                                        for sid, title, version, in_group, status in rows if in_group == group]}
                                   for group, _ids in efa_harden.GROUPS]
            if field.get('item'):
                table = efa_harden.OS_ITEMS if field['name'].startswith('os_') else efa_harden.EFA_ITEMS
                extra.update(state=efa_wizard._harden_state(context, table, field['item']), warn=translate(table[field['item']].get('warn', '')))
            shown.append({'state': None, 'warn': '', **field, **extra, 'options': items, 'value': values.get(field['name'], ''),
                          'help': translate(helps.get(field['name'], ''))})
    test = wizard.get('test') if step.get('test') and wizard.get('test') in commands else None
    return {'name': name, 'title': wizard['title'], 'help': translate(helps.get('', '')), 'steps': wizard['steps'], 'step': step,
            'step_help': translate(helps.get('step:' + step['id'], '')), 'fields': shown, 'draft': values, 'first': step['id'] == ids[0],
            'last': step['id'] == ids[-1], 'problem': draft.pop('problem', None), 'result': draft.get('result'), 'test': test,
            'dialog': draft.pop('dialog', None),
            'tested': draft.get('test'), 'now': now, 'rows': efa_wizard.changes(name, values, context, now) if step['id'] == ids[-1] else [],
            'reauth': bool(wizard.get('reauth')), 'summary': wizard.get('summary'), 'extra': wizard_extra(name, values, context, draft)}


def wizard_applied(draft):
    """(setting, before, after) of the preview this apply went through, for the dialog after it; [] without a preview."""
    for item in (draft.get('fetched') or {}).values():
        if isinstance(item, (list, tuple)) and len(item) > 1 and item[0] and isinstance(item[1], dict) and item[1].get('changes'):
            return [(str(row.get('setting', '')), str(row.get('now', '')), str(row.get('then', ''))) for row in item[1]['changes']
                    if isinstance(row, dict)]
    return []


def wizard_extra(name, values, context, draft):
    """What the steps of a wizard show besides their fields: for the hardening wizard the counts of port 25, the hints, the foreign
    services and the preview of this very draft."""
    if name != 'hardening':
        return {}
    status = loaded_ok(context['loaded'], 'standards-status')
    harden = loaded_ok(context['loaded'], 'os-harden-status')
    preview = draft.get('fetched', {}).get('standards-preview')
    return {'port25_plain': status.get('port25_without_tls_7d', 0), 'port25_sessions': status.get('port25_sessions_7d', 0),
            'hints': harden.get('hints', []), 'foreign': harden.get('foreign', []),
            'preview': preview[1] if preview and preview[0] and preview[2] == efa_wizard.preview_call(name, values) else None,
            'untouched': efa_wizard.untouched(values, context)}


def loaded_ok(loaded, read):
    found = loaded.get(read)
    return found[1] if found and found[0] and isinstance(found[1], dict) else {}


def wizard_fetch(name, draft, step_id, commands):
    """Before a step: its reads (fetch) and the preview of the draft (preview), kept in the draft; the page then reads nothing slow."""
    step = next(item for item in efa_wizard.WIZARDS[name]['steps'] if item['id'] == step_id)
    fetched = draft.setdefault('fetched', {})
    for read in step.get('fetch', []):
        if read in commands:
            ok, output = efactl_read(read)
            fetched[read] = (ok, output, [read])
    if step.get('preview') in commands:
        args = efa_wizard.preview_call(name, draft['values'])
        ok, output = efactl(*args)
        fetched[step['preview']] = (ok, output, args)
        draft['values']['_warn'] = 'yes' if ok and output.get('warnings') else ''
        if not ok:
            draft['problem'] = output.get('error') or 'efactl failed, see the log.'


def wizard_test_run(draft, who, args):
    ok, output = efactl(*args, who=who)
    draft['test'] = {'state': 'done', 'ok': ok and not output.get('error'), 'output': output}


@app.route('/wizard/<name>', methods=['POST'])
def wizard_step(name):
    """A step of a wizard: its values into the draft, then the next or the step before; the last applies the draft."""
    if name not in efa_wizard.WIZARDS:
        abort(404)
    wizard = efa_wizard.WIZARDS[name]
    ok, commands = efactl_read('schema')
    if not ok or wizard_for(wizard['page'], commands) != name:
        abort(403)
    back = lambda step: redirect(url_for('show_page', slug=wizard['page'], w=step) + '#wizard', code=303)  # noqa: E731
    draft, ids, step, go = wizard_draft(name), efa_wizard.step_ids(name), request.form.get('step', ''), request.form.get('go', 'next')
    if go == 'restart' or step not in ids:
        draft.clear()
        draft.update(values={}, at=time.time())
        return back(ids[0])
    draft.pop('result', None)
    loaded = {read: efactl_read(read) for read in wizard_reads(name, commands)}
    loaded.update({read: found[:2] for read, found in draft.get('fetched', {}).items()})
    context = wizard_context(loaded)
    values, problem = efa_wizard.take(name, step, draft['values'], request.form, context)
    at = ids.index(step)
    if go == 'back':
        draft['values'] = draft['values'] if problem else values
        wizard_fetch(name, draft, ids[max(at - 1, 0)], commands)
        return back(ids[max(at - 1, 0)])
    if problem:
        draft['problem'] = problem
        return back(step)
    more = efa_wizard.opened(name, step, draft['values'], values)
    draft['values'] = efa_wizard.prefill(name, values, context, wizard_now(name, {**draft, 'values': values}, context))
    if more and go == 'next':
        return back(step)  # a choice of this step opened more of its fields: they come first
    if go == 'test' and wizard.get('test') in commands:
        if draft.get('test', {}).get('state') == 'running':
            return back(step)  # one test at a time per draft: a held button never starts a thread per click
        draft['test'] = {'state': 'running'}
        args = [wizard['test'], f"--host={draft['values'].get('host', '')}", f"--port={draft['values'].get('port', '')}"]
        # In the background with about one second per step: the page never waits for the other host.
        threading.Thread(target=wizard_test_run, args=(draft, acting_as(), args), daemon=True).start()
        return back(step)
    if go == 'apply' and step == ids[-1]:
        problem = efa_wizard.ready(name, draft['values'], draft.get('fetched', {}))
        if problem:
            draft['problem'] = problem
            return back(step)
        # The password and the 2FA code as on the manual card (same check, same five minutes); they never go into the draft.
        if wizard.get('reauth') and wizard['command'] in REAUTH_COMMANDS and not reauth_ok(request.form):
            draft['problem'] = g.get('reauth_error') or REAUTH_FAILED
            return back(step)
        ok, output = efactl(*efa_wizard.call(name, draft['values']))
        if not ok:
            draft['problem'] = output.get('error') or 'efactl failed, see the log.'
            # The reason, and what was changed already and taken back, as efactl names them ("Stopped: ... Already changed: ...").
            draft['dialog'] = {'ok': False, 'text': draft['problem'], 'changes': [], 'names': []}
            return back(step)
        reasons = [str(text) for text in (output.get('warnings') or [])] if isinstance(output, dict) else []
        reasons += [f"{item['standard']}: {item['status']}" + (f" ({'; '.join(item['missing'])})" if item.get('missing') else '')
                    for item in (output.get('open') or [] if isinstance(output, dict) else [])]
        draft['dialog'] = {'ok': True, 'text': ' '.join(reasons), 'names': [str(item) for item in output.get('changed') or []] if isinstance(output, dict) else [],
                           'changes': wizard_applied(draft)}
        dialog = draft['dialog']
        draft.clear()
        draft.update(values={}, at=time.time(), result=output, dialog=dialog)
        return back(ids[-1])
    wizard_fetch(name, draft, ids[min(at + 1, len(ids) - 1)], commands)
    return back(ids[min(at + 1, len(ids) - 1)])


# 2026-12-01 (Hans: "jedes dieser findings soll einen button geben um einen mini wizard als popup zu starten mit solve / temp ignore /
# permanent ignore"): the small wizard of one finding of the security self check. A page of its own (it works without a script);
# copy.js opens it in a dialog over the Security page. Every step posts all choices again as hidden fields, efactl checks them
# again; a preview comes before every change, then one efactl call.
SECFIX_LINKS = {'ssh': 'ssh-root-set', 'tls': 'tls-min-set', 'firewall': 'firewall-guard-set', 'update': 'update-system', 'efa-update': 'update-system',
                'certificate': 'letsencrypt-set', 'pam': 'submission-pam-set', 'relay': 'relay-networks-set', 'service-down': 'service-restart'}
# (kind, action): what the choice does, in one line.
SECFIX_ACTIONS = {
    ('zone-accept', 'move'): (N_('Move the interface into a zone that allows only what is needed'),
                              N_('eFa-next keeps mail, web, SSH and the cluster port open; you choose what else stays reachable. Taken back after 5 minutes unless you confirm.')),
    ('zone-empty-rules', 'move'): (N_('Move an interface into this zone'), N_('Its rules then apply to that interface; eFa-next keeps mail, web, SSH and the cluster port open.')),
    ('zone-empty-rules', 'blocklist'): (N_('Take the blocked addresses into the eFa-next blocklist'),
                                        N_('The source addresses of the drop and reject rules go into the blocklist own, which works for every interface.')),
    ('zone-empty-rules', 'remove'): (N_('Remove the rules'), N_('A copy of the zone is kept first; the zone is not used, nothing changes for traffic.')),
    ('port-open', 'allow'): (N_('Allow the port only from chosen networks'), N_('A firewall rule with the source networks; the program itself is not changed.')),
    ('port-open', 'close'): (N_('Close the port in the firewall'), N_('The program keeps running, it is no longer reachable from outside.')),
    ('port-open', 'exclude'): (N_('Name the service as not part of eFa-next'), N_('It is listed under the services not part of eFa-next and no longer counted as a finding.')),
    ('selinux-domain', 'relabel'): (N_('Label the files again and restart clamd'), N_('The files of clamd and freshclam get their labels again, then a restart; the check runs again.')),
    ('selinux-package', 'install'): (N_('Install the policy package'), N_('From the repositories of the system; the programs it labels restart.')),
    ('efa5-key', 'remove-key'): (N_('Remove the signing key of eFa 5'), N_('Only when no package of eFa 5 is left.')),
}
SECFIX_FIELDS = ('choice', 'action', 'zone', 'interface', 'sources', 'comment', 'remove', 'days', 'reason', 'nodes', 'offer')
SECFIX_STEPS = ('start', 'how', 'values', 'ignore', 'preview', 'done')
NODE_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$')

SECFIX_PAGE = PAGE.replace(BLOCK, """<main class="secfix"><p class="mback"><a class="btn s" href="{{ url_for('show_page', slug='sec') }}">{{ _('Back') }}</a></p>
<h1>{{ item.title|rt if item else _('Finding') }}</h1><div class="card" data-secfix-step="{{ step }}"{% if step == 'done' %} data-secfix-done{% endif %}>
{% if error %}<p class="err" role="alert">{{ error|rt }}</p>{% endif %}
{% if item %}<p><span class="dot {{ 'b' if item.level == 'problem' else 'w' if item.level == 'warning' else '' }}"></span> {{ item.detail|rt }}</p>
{% if item.fix and step == 'start' %}<p class="h">{{ _('What to do') }}: {{ item.fix|rt }}</p>{% endif %}
<form method="post" class="secfix-form" action="{{ url_for('secfix', key=item.key) }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="step" value="{{ step }}">
{% for name, value in v.items() if name not in shown and value %}<input type="hidden" name="{{ name }}" value="{{ value }}">{% endfor %}
{% for port in ports if 'ports' not in shown %}<input type="hidden" name="ports" value="{{ port }}">{% endfor %}
{% if step == 'start' %}<fieldset><legend>{{ _('What do you want to do?') }}</legend>
{% for value, label, hint in choices %}<label class="opt"><input type="radio" name="choice" value="{{ value }}"{% if v.choice == value or (not v.choice and loop.first) %} checked{% endif %}> <b>{{ label }}</b>{% if hint %}<span class="h"> {{ hint }}</span>{% endif %}</label>{% endfor %}</fieldset>
{% if setting %}<p><a class="btn s" href="{{ setting }}">{{ _('Open the setting') }} &rsaquo;</a></p>{% endif %}
{% if node_choices %}<fieldset><legend>{{ _('Where') }}</legend>{% for value, label in node_choices %}<label class="opt"><input type="radio" name="nodes" value="{{ value }}"{% if (v.nodes or 'this') == value %} checked{% endif %}> {{ label }}</label>{% endfor %}</fieldset>{% endif %}
{% elif step == 'how' %}<fieldset><legend>{{ _('How should it be solved?') }}</legend>
{% for action in actions %}{% set text = action_texts.get((item.kind, action), (action, '')) %}<label class="opt"><input type="radio" name="action" value="{{ action }}"{% if v.action == action or (not v.action and loop.first) %} checked{% endif %}> <b>{{ text[0]|t }}</b><span class="h"> {{ text[1]|t }}</span></label>{% endfor %}</fieldset>
{% if options.listening %}<h3>{{ _('Listens on the network now') }}</h3><p>{% for row in options.listening %}<span class="pill">{{ row.port }} {{ row.process }}</span> {% endfor %}</p>{% endif %}
{% elif step == 'values' %}{% if v.action == 'move' and item.kind == 'zone-accept' %}<fieldset><legend>{{ _('Zone') }}</legend>{% for zone in options.zones %}<label class="opt"><input type="radio" name="zone" value="{{ zone }}"{% if (v.zone or 'public') == zone %} checked{% endif %}> {{ zone }}</label>{% endfor %}</fieldset>{% endif %}
{% if v.action == 'move' and item.kind == 'zone-empty-rules' %}<fieldset><legend>{{ _('Interface') }}</legend>{% for name in options.interfaces %}<label class="opt"><input type="radio" name="interface" value="{{ name }}"{% if v.interface == name or (not v.interface and loop.first) %} checked{% endif %}> {{ name }}</label>{% endfor %}</fieldset>{% endif %}
{% if v.action == 'move' %}<fieldset><legend>{{ _('What stays reachable from outside') }}</legend><p class="h">{{ _('Always: {}, and the cluster port for the other nodes.').format(options.needed|join(', ')) }}</p>
{% for row in options.listening if not row.needed %}<label class="opt"><input type="checkbox" name="ports" value="{{ row.port }}"{% if row.port in ports %} checked{% endif %}> {{ row.port }} {{ row.process }}</label>{% else %}<p>{{ _('Nothing else listens on the network.') }}</p>{% endfor %}</fieldset>
<div class="row"><label for="sf-sources">{{ _('Only from these networks (for the ticked ports, empty: from everywhere)') }}</label><input type="text" id="sf-sources" name="sources" value="{{ v.sources }}" placeholder="192.0.2.0/24 2001:db8::/32" autocomplete="off"></div>{% endif %}
{% if v.action == 'allow' %}<div class="row"><label for="sf-sources">{{ _('Networks that may connect') }}</label><input type="text" id="sf-sources" name="sources" value="{{ v.sources }}" placeholder="192.0.2.0/24" required autocomplete="off"></div>{% endif %}
{% if v.action == 'exclude' %}<div class="row"><label for="sf-comment">{{ _('Comment, such as what the service is') }}</label><input type="text" id="sf-comment" name="comment" value="{{ v.comment }}" maxlength="80" autocomplete="off"></div>{% endif %}
{% if v.action == 'blocklist' %}<p class="h">{{ _('{} rules, {} of them only block a source address.').format(options.rules, options.sources) }}</p>{% if options.sample %}<pre class="wizpre">{{ options.sample|join('\\n') }}</pre>{% endif %}
<fieldset><legend>{{ _('Then remove the rules from the zone') }}</legend>{% for value, label in (('no', _('No, keep them')), ('yes', _('Yes, a copy of the zone is kept first'))) %}<label class="opt"><input type="radio" name="remove" value="{{ value }}"{% if (v.remove or 'no') == value %} checked{% endif %}> {{ label }}</label>{% endfor %}</fieldset>{% endif %}
{% elif step == 'ignore' %}{% if v.choice == 'temp' %}<fieldset><legend>{{ _('Ignore for') }}</legend>{% for days in ('7', '30', '90') %}<label class="opt"><input type="radio" name="days" value="{{ days }}"{% if (v.days or '30') == days %} checked{% endif %}> {{ _('{} days').format(days) }}</label>{% endfor %}</fieldset>{% endif %}
<div class="row"><label for="sf-reason">{{ _('Reason (at least 5 characters, in the audit log)') }}</label><input type="text" id="sf-reason" name="reason" value="{{ v.reason }}" minlength="5" maxlength="200" required autocomplete="off"></div>
{% elif step == 'preview' %}<h3>{{ _('What will change') }}</h3>{% if preview %}<ul>{% for line in preview.changes %}<li>{{ line|rt }}</li>{% endfor %}</ul>{% for line in preview.warnings %}<p class="warn">{{ line|rt }}</p>{% endfor %}{% endif %}
{% if reauth %}{% if reauth_left() >= 60 %}<p class="h reauth-ok">{{ _('Your password still counts for {} minutes: no new entry needed.').format((reauth_left() // 60)|int) }}</p>
{% elif session.get('sso') %}{{ sso_stepup() }}{% else %}<div class="row"><label for="sf-reauth">{{ _('Your password, to confirm') }}</label><input type="password" id="sf-reauth" name="reauth" autocomplete="current-password"></div>
<div class="row"><label for="sf-reauth-code">{{ _('2FA code') }}</label><input type="text" id="sf-reauth-code" name="reauth_code" inputmode="numeric" autocomplete="one-time-code" maxlength="20" class="otp"></div>{% endif %}{% endif %}
{% elif step == 'done' %}{% if result.get('waiting') %}<p role="status">{{ result.note|rt }}</p>
{% elif result.get('cluster') %}<p role="status">{{ _('Started: the master first, then node by node. The progress shows under Findings of all nodes.') }}</p>
{% elif result.get('nodes') is not none and result.get('this') is not none %}<p role="status">{{ _('Done on this host.') }}</p><ul>{% for row in result.nodes %}<li>{{ row.host }}: {{ row.error or (row.result.skipped if row.result and row.result.skipped else _('done')) }}</li>{% endfor %}</ul>
{% elif result.get('action') or result.get('mode') %}<p role="status" class="{{ 'ok' if result.get('solved') or result.get('mode') else 'warn' }}">{{ _('Solved: the check of this finding is clean now.') if result.get('solved') else (_('Done.') if result.get('mode') else _('Done, but the check still finds it:') ~ ' ' ~ (result.finding_now.detail if result.finding_now else '')) }}</p>
{% if result.done %}<ul>{% for line in result.done %}<li>{{ line }}</li>{% endfor %}</ul>{% endif %}
{% if result.confirm_until %}<p class="warn">{{ _('Check that you still have access, then keep the change. Otherwise it is taken back at {}.').format(result.confirm_until) }}</p>{% endif %}{% endif %}
{% if confirmed %}<p role="status" class="ok">{{ _('The firewall change is kept.') }}</p>{% endif %}{% endif %}
<div class="btns">{% if step not in ('start', 'done') %}<button name="go" value="back" class="s" formnovalidate>{{ _('Back') }}</button>{% endif %}
{% if step == 'preview' %}<button name="go" value="apply" class="p">{{ _('Apply') }}</button>{% elif step == 'done' %}{% if result.confirm_until and not confirmed %}<button name="go" value="confirm" class="p">{{ _('Keep the change') }}</button>{% endif %}
{% else %}<button name="go" value="next" class="p">{{ _('Next') }}</button>{% endif %}</div></form>{% endif %}</div></main>""")

SECFIX_CLUSTER = """{% if error %}<p class="err">{{ error }}</p>{% else %}{% set job = view.job or {} %}
{% if job.state in ('queued', 'running', 'done', 'failed') %}<div class="secjob"{% if job.state in ('queued', 'running') %} data-running{% endif %}><p class="h">{{ _('Last job') }}: {{ _(actions.get((job['values'] or {}).get('action'), '')) }} ({{ {'queued': _('queued'), 'running': _('running'), 'done': _('done'), 'failed': _('failed')}[job.state] }}{% if job.started %}, {{ job.started }}{% endif %})</p>{% if job.error %}<p class="err">{{ job.error|rt }}</p>{% endif %}
<ul>{% for row in job.hosts %}<li><b>{{ row.host }}</b>: {% if row.error %}<span class="err">{{ row.error|rt }}</span>{% elif row.result and row.result.skipped %}{{ row.result.skipped|rt }}{% elif row.result and row.result.solved %}{{ _('solved') }}{% else %}{{ _('done, the finding is still there') }}{% endif %}</li>{% endfor %}</ul></div>{% endif %}
{% if view.unreachable %}<p class="warn">{{ _('Not reached') }}: {{ view.unreachable|join('; ') }}</p>{% endif %}
{% if view.findings %}<div class="tablewrap"><table class="stack secfind"><tr><th></th><th>{{ _('Finding') }}</th><th>{{ _('Nodes') }}</th>{% if can %}<th><span class="sr">{{ _('Actions') }}</span></th>{% endif %}</tr>
{% for item in view.findings %}<tr><td><span class="dot {{ 'b' if item.level == 'problem' else 'w' if item.level == 'warning' else '' }}"></span></td><td>{{ item.title|rt }}</td>
<td>{% for node in item.nodes %}<span class="chip" title="{{ item.details[node] }}">{{ node }}</span> {% endfor %}</td>
{% if can %}<td class="acts">{% if item.key %}<a class="btn s" href="{{ url_for('secfix', key=item.key, nodes=item.nodes|join(',')) }}" data-secfix>{{ _('Solve or ignore') }} &rsaquo;</a>{% endif %}</td>{% endif %}</tr>{% endfor %}</table></div>
{% else %}<p>{{ _('No findings on any node.') }}</p>{% endif %}{% endif %}"""


def secfix_values(form):
    """The choices posted so far: plain text, cut short; efactl checks each of them again."""
    values = {name: ' '.join(str(form.get(name, '')).split())[:200] for name in SECFIX_FIELDS}
    ports = sorted({item for item in (form.getlist('ports') if hasattr(form, 'getlist') else []) if re.fullmatch(r'[0-9]{1,5}/(tcp|udp)', item)})
    return values, ports


def secfix_reauth(item, values):
    """Whether this choice asks the password and 2FA code: every solution, and a problem ignored for good; on other nodes the
    same finding may be a problem even if it is a warning here."""
    return values['choice'] == 'solve' or (values['choice'] == 'permanent' and (item.get('level') == 'problem' or values['nodes'] not in ('', 'this')))


def secfix_setting(kind):
    """The card of the setting that solves a finding of this kind, or None."""
    name = SECFIX_LINKS.get(kind)
    if not name or not any(name in page['commands'] for page in PAGES.values()):
        return None
    return url_for('show_page', slug=page_of(name), view='expert') + '#' + name


def secfix_call(item, values, ports, preview):
    args = ['security-fix', f"--key={item['key']}", f"--action={values['action']}"]
    for name in ('zone', 'interface', 'sources', 'comment', 'remove', 'nodes'):
        if values.get(name):
            args.append(f'--{name}={values[name]}')
    if ports:
        args.append(f"--ports={' '.join(ports)}")
    return args + (['--preview=yes'] if preview else [])


def secfix_ignore_call(item, values):
    return ['security-ignore', f"--key={item['key']}", f"--mode={values['choice']}", f"--reason={values['reason']}",
            *([f"--days={values['days'] or '30'}"] if values['choice'] == 'temp' else []), *([f"--nodes={values['nodes']}"] if values.get('nodes') else [])]


@app.route('/secfix/<key>', methods=['GET', 'POST'])
def secfix(key):
    """One step of the wizard of a finding: start (what to do), how and values (solve), ignore (days, reason), preview, done."""
    if not re.fullmatch(r'[0-9a-f]{16}', key):
        abort(404)
    ok, commands = efactl_read('schema')
    if not ok or not {'security-ignore', 'security-fix'} & set(commands):
        abort(403)
    ok, status = efactl('security-status')
    status = status if ok and isinstance(status, dict) else {}
    item = next((row for row in status.get('findings', []) if row.get('key') == key), None)
    offer = [name for name in (request.values.get('offer') or request.args.get('nodes') or '').split(',') if NODE_NAME_RE.fullmatch(name)][:50]
    if item is None and status.get('cluster_role') == 'master' and offer:
        # A finding only some nodes have: what the view of all nodes showed of it (the nodes check it themselves).
        found = efactl('cluster-security')
        item = next((row for row in (found[1] or {}).get('findings', []) if found[0] and row.get('key') == key), None)
    if item is None and request.method == 'POST' and request.form.get('go') == 'confirm':
        # Kept after it was solved: the finding is gone by now, the confirmation of the firewall change is still due.
        ok, answer = efactl('firewall-confirm')
        return render_template_string(SECFIX_PAGE, item={'key': key, 'title': _('Finding'), 'level': 'ok', 'detail': ''}, step='done', v={}, ports=[],
                                      shown=(), result={}, confirmed=ok, error=None if ok else answer.get('error'), csrf=csrf_token())
    if item is None:
        return render_template_string(SECFIX_PAGE, item=None, error=_('No such finding (any more): run the check again.'), step='start', v={}, ports=[], shown=()), 404
    values, ports = secfix_values(request.form if request.method == 'POST' else {})
    values['offer'] = ','.join(offer)
    fix_ok = 'security-fix' in commands and item.get('kind') in status.get('fixable', {})
    actions = status.get('fixable', {}).get(item.get('kind'), []) if fix_ok else []
    choices = ([('solve', _('Solve it'), _('A wizard asks how, shows what changes, then applies it.'))] if fix_ok else []) + \
        ([('temp', _('Ignore for a while'), _('7, 30 or 90 days, then it counts again.')),
          ('permanent', _('Ignore for good'), _('Until you show it again.'))] if 'security-ignore' in commands else [])
    node_choices = []
    if status.get('cluster_role') == 'master':
        node_choices = [('this', _('This node only')), ('all', _('All nodes with this finding'))] + [(name, _('Node {}').format(name)) for name in offer]
    step, go, error, preview, result, confirmed = 'start', request.form.get('go', 'next'), None, None, {}, False
    options = {}
    if request.method == 'POST':
        step = request.form.get('step', 'start')
        step = step if step in SECFIX_STEPS else 'start'
        if values['choice'] not in [value for value, _label, _hint in choices]:
            values['choice'], step = '', 'start'
        if values['nodes'] and values['nodes'] not in [value for value, _label in node_choices]:
            values['nodes'] = ''
        if values['choice'] == 'solve' and step in ('how', 'values', 'preview'):
            options = secfix_options(item) if item.get('key') else {}
        back = {'how': 'start', 'ignore': 'start', 'values': 'how', 'preview': 'ignore' if values['choice'] in ('temp', 'permanent') else
                ('values' if values['action'] in ('move', 'allow', 'exclude', 'blocklist') else 'how')}
        if go == 'back':
            step = back.get(step, 'start')
        elif step == 'start':
            step = 'how' if values['choice'] == 'solve' else 'ignore' if values['choice'] else 'start'
            if values['choice'] == 'solve':
                options = secfix_options(item)
        elif step == 'how':
            if values['action'] not in actions:
                error, step = _('Choose a value from the list.'), 'how'
            else:
                step = 'values' if values['action'] in ('move', 'allow', 'exclude', 'blocklist') else 'preview'
        elif step == 'values':
            step = 'preview'
        elif step == 'ignore':
            if len(values['reason']) < 5:
                error = _('A reason of at least 5 characters.')
            else:
                step = 'preview'
        elif step == 'preview' and go == 'apply':
            if secfix_reauth(item, values) and not reauth_ok(request.form):
                error = g.get('reauth_error') or REAUTH_FAILED
            else:
                ok, result = efactl(*(secfix_call(item, values, ports, False) if values['choice'] == 'solve' else secfix_ignore_call(item, values)))
                if ok:
                    step = 'done'
                else:
                    error, result = result.get('error') or 'efactl failed, see the log.', {}
        elif step == 'done' and go == 'confirm':
            ok, answer = efactl('firewall-confirm')
            confirmed, step = ok, 'done'
            if not ok:
                error = answer.get('error')
    if step == 'preview' and values['choice'] == 'solve':
        ok, preview = efactl(*secfix_call(item, values, ports, True))
        if not ok:
            error, preview, step = preview.get('error') or 'efactl failed, see the log.', None, back_step(values)
            if step != 'preview' and not options:
                options = secfix_options(item)
    elif step == 'preview':
        days = values['days'] or '30'
        preview = {'changes': [(_('Ignored for {} days, then it counts again.').format(days) if values['choice'] == 'temp' else _('Ignored until you show it again.'))
                               + ' ' + _('Reason') + ': ' + values['reason'],
                               _('It no longer counts for the level, the dashboard, the banner and the admin mail; it stays visible under Ignored.')]}
    shown = {'start': ('choice', 'nodes'), 'how': ('action',), 'values': ('zone', 'interface', 'sources', 'comment', 'remove', 'ports'),
             'ignore': ('days', 'reason')}.get(step, ())
    reauth = step == 'preview' and secfix_reauth(item, values)
    return render_template_string(SECFIX_PAGE, item=item, step=step, v=values, ports=ports, shown=shown, choices=choices, node_choices=node_choices,
                                  actions=actions, action_texts=SECFIX_ACTIONS, options=options if isinstance(options, dict) else {}, preview=preview,
                                  result=result if isinstance(result, dict) else {}, confirmed=confirmed, error=error, reauth=reauth,
                                  setting=secfix_setting(item.get('kind')), csrf=csrf_token())


def secfix_options(item):
    """The choices of this host for the wizard; for a finding only the nodes have, what the finding itself names."""
    ok, options = efactl('security-fix-options', f"--key={item['key']}")
    if ok and isinstance(options, dict):
        return options
    data = item.get('data') or {}
    return {'zones': ['public'], 'interfaces': data.get('interfaces', []), 'listening': [], 'needed': [], 'rules': data.get('rules', 0), 'sources': 0}


def back_step(values):
    return 'values' if values['action'] in ('move', 'allow', 'exclude', 'blocklist') else 'how'


@app.route('/sec-cluster')
def sec_cluster():
    """The findings of every node for the Security page of the master, loaded after the page (the nodes answer in their time)."""
    ok, commands = efactl_read('schema')
    if not ok or 'cluster-security' not in commands:
        abort(403)
    ok, view = efactl('cluster-security')
    return render_template_string(SECFIX_CLUSTER, view=view if ok and isinstance(view, dict) else {}, error=None if ok else view.get('error'),
                                  actions={action: texts[0] for (_kind, action), texts in reversed(SECFIX_ACTIONS.items())},
                                  can=bool({'security-ignore', 'security-fix'} & set(commands)))


@app.route('/wizard/<name>/test')
def wizard_test(name):
    found = wizard_drafts.get((session.get('sid'), name), {}).get('test') or {'state': 'none'}
    return jsonify(state=found['state'])


@app.route('/wizard.js')
def wizard_js():
    return Response(WIZARD_JS, mimetype='text/javascript')


@app.route('/stay.js')
def stay_js():
    return Response(STAY_JS, mimetype='text/javascript')


@app.route('/dialog.js')
def dialog_js():
    return Response(DIALOG_JS, mimetype='text/javascript')


@app.route('/dash.js')
def dash_js():
    return Response(DASH_JS, mimetype='text/javascript')


@app.route('/dashboard-layout', methods=['POST'])
def dashboard_layout():
    """G7-7: one change of the dashboard layout of this login, kept in My settings."""
    change = request.form.get('move') or request.form.get('change', '')
    if not DASH_CHANGE_RE.fullmatch(change):
        abort(400)
    ok, output = efactl('my-settings-set', f'--dashboard={change}')
    if ok:
        session.pop('dash', None)
    else:
        reason = output.get('error', '') if isinstance(output, dict) else ''
        app.logger.info('dashboard layout not changed: %s', reason[:200])
    return redirect(url_for('show_page', slug='dash', layout=1) + '#dash-layout', code=303)


@app.route('/wizard-mode', methods=['POST'])
def wizard_mode():
    """Wizard or the manual cards of a page, kept in My settings of the login."""
    page, mode = request.form.get('page', ''), request.form.get('mode', '')
    if page not in efa_wizard.PAGES or mode not in ('wizard', 'manual'):
        abort(400)
    ok, output = efactl('my-settings-set', f"--manual={page}:{'on' if mode == 'manual' else 'off'}")
    if ok and isinstance(output.get('manual'), list):
        session['manual'] = output['manual']
    return redirect(url_for('show_page', slug=page), code=303)


@app.route('/logout', methods=['GET'])
@app.route('/backup/download', methods=['GET'])
@app.route('/backup/upload', methods=['GET'])
@app.route('/brand/upload', methods=['GET'])
def post_only():
    """These only act on POST with the form token; a GET goes to the page with the form."""
    target = {'/logout': 'index', '/backup/download': 'bak', '/backup/upload': 'bak', '/brand/upload': 'tenants'}[request.path]
    return redirect(url_for('index') if target == 'index' else url_for('show_page', slug=target), code=303)


# shortcut: a revoked token still works for up to a minute, make this shorter if that ever matters.
TOKEN_CACHE_SECONDS = 60
token_cache = {}


def api_user():
    """The user of the bearer token, with a short memory: each check would start a process and open the database."""
    header = request.headers.get('Authorization', '')
    if not header.startswith('Bearer '):
        return None
    token = header[len('Bearer '):].strip()
    key = hashlib.sha256(token.encode()).hexdigest()
    user, until, tenant = token_cache.get(key, (None, 0, None))
    if until > time.time():
        g.api_tenant = tenant
        return user
    client = client_address()
    count, since = login_failures.get(client, (0, 0))
    if count >= MAX_LOGIN_FAILURES and time.time() - since < LOCKOUT_SECONDS:
        return None
    ok, output = efactl('token-check', secrets_in=[token])
    if not ok:
        login_failures[client] = (count + 1, time.time())
        # Fail2Ban reads this line.
        app.logger.warning('efa-web login failed from %s', client)
        return None
    for old in [item for item, (_user, expiry, _tenant) in token_cache.items() if expiry < time.time()]:
        token_cache.pop(old, None)
    token_cache[key] = (output['username'], time.time() + TOKEN_CACHE_SECONDS, output.get('tenant_id'))
    g.api_tenant = output.get('tenant_id')
    return output['username']


def api_schema_for_user():
    user = api_user()
    if not user:
        return None
    g.api_user = user
    ok, commands = efactl('schema')
    return commands if ok else None


METRICS_CACHE_SECONDS = 15
metrics_cache = (0, '')


@app.route('/metrics')
def metrics():
    """For Prometheus. The answer stays for some seconds, so a short scrape interval starts no extra processes."""
    global metrics_cache
    commands = api_schema_for_user()
    if commands is None:
        return Response('Missing or invalid token, or the API is off.\n', status=401, mimetype='text/plain')
    if 'metrics' not in commands:
        return Response('Not allowed for your role.\n', status=403, mimetype='text/plain')
    if metrics_cache[0] < time.time():
        ok, output = efactl('metrics')
        if not ok:
            return Response(output.get('error', 'failed') + '\n', status=502, mimetype='text/plain')
        metrics_cache = (time.time() + METRICS_CACHE_SECONDS, output['text'])
    return Response(metrics_cache[1], mimetype='text/plain; version=0.0.4')


@app.route('/api/v1/schema')
def api_schema():
    commands = api_schema_for_user()
    if commands is None:
        return jsonify(error='Missing or invalid token, or the API is off.'), 401
    return jsonify({name: command for name, command in commands.items() if name not in NOT_CALLABLE})


@app.route('/api/v1/<name>', methods=['GET', 'POST'])
def api(name):
    """GET runs a command that reads, POST one that changes something. Arguments as query or JSON, as in the schema."""
    commands = api_schema_for_user()
    if commands is None:
        return jsonify(error='Missing or invalid token, or the API is off.'), 401
    if name in SUPER_COMMANDS and name not in commands:
        return jsonify(error='Not allowed for your role: super admins only.'), 403
    if name not in commands or name in NOT_CALLABLE:
        return jsonify(error='Unknown command, or not allowed for your role.'), 404
    if name in REAUTH_COMMANDS:
        # A token has no password to ask again: what the web interface confirms with the password (logins, firewall, SSH, restore,
        # four eyes, audit, standards) is never done with a token alone, so a leaked token cannot take over or blind the host.
        app.logger.warning('efa-web API refused %s for token user %s from %s: needs the password', name, g.get('api_user') or '-', client_address())
        return jsonify(error='Not allowed with an API token: this change needs the password of an admin in the web interface.'), 403
    if commands[name]['writes'] != (request.method == 'POST'):
        return jsonify(error='Use POST for commands that change something, GET for the others.'), 405
    values = request.args if request.method == 'GET' else (request.get_json(silent=True) or {})
    if not all(isinstance(value, str) for value in values.values()):
        return jsonify(error='Arguments must be strings.'), 400
    if name == 'security-ignore' and values.get('mode', '').strip() == 'permanent':
        return jsonify(error='Not allowed with an API token: this change needs the password of an admin in the web interface.'), 403
    ok, output = call_command({**commands[name], 'name': name}, values)
    return jsonify(output), 200 if ok else 400


def m_login_redirect_path(path):
    return app.test_client().get(path, base_url='https://localhost').status_code


def m_login_redirect(flask_app):
    return flask_app.test_client().get('/maillog/live', base_url='https://localhost').status_code


def password_ok(stored, password):
    """efa-apply stores pbkdf2_sha256$rounds$salt$hash in base64, efactl admin-password the Werkzeug form."""
    if not stored.startswith('pbkdf2_sha256$'):
        return check_password_hash(stored, password)
    try:
        _, rounds, salt, digest = stored.split('$')
        expected = base64.b64decode(digest)
        return hmac.compare_digest(hashlib.pbkdf2_hmac('sha256', password.encode(), base64.b64decode(salt), int(rounds)), expected)
    except ValueError:
        return False


def portal_self_test():
    """5q, run with EFA_WEB_MODE=portal: only the routes of the users exist, admin logins and admin sessions get nowhere."""
    global portal_call
    calls, answers = [], {}

    def fake(args, secrets_in=None, who=None):
        calls.append(list(args))
        return answers.get(args[0], (True, {}))
    portal_call = fake
    app.secret_key = b'portal-test'
    app.config.update(TESTING=True)
    assert {rule.endpoint for rule in app.url_map.iter_rules()} == set(PORTAL_ROUTES), 'no admin route in the portal'
    assert app.config['SESSION_COOKIE_NAME'] == '__Host-efa-portal' and set(app.view_functions) == set(PORTAL_ROUTES)
    client, https = app.test_client(), {'base_url': 'https://localhost'}
    for path in ('/p/sec', '/portal/p/sec', '/portal/p/dash', '/backup/download', '/api/v1/status', '/run/transport-set', '/login', '/rspamd-open', '/export/dkim'):
        assert client.get(path, **https).status_code in (302, 404), path
    login = client.get('/portal/login', **https).get_data(as_text=True)
    assert 'Mail address' in login and 'main admin' not in login and 'single sign-on' not in login
    # Single sign-on in the portal: only with its own redirect address (portal in oidc-status), under /portal/login/oidc.
    answers['oidc-status'] = (True, {'oidc': True, 'portal': True})
    assert 'action="/portal/login/oidc"' in client.get('/portal/login', **https).get_data(as_text=True)
    answers['oidc-start'] = (True, {'url': 'https://idp.example/auth?x=1', 'state': 'st', 'nonce': 'no', 'verifier': 've'})
    started = client.get('/portal/login/oidc', **https)
    assert started.headers['Location'] == 'https://idp.example/auth?x=1' and 'Path=/portal/login/oidc' in started.headers['Set-Cookie']
    answers['oidc-finish'] = (True, {'username': 'c@x.example', 'role': 'user', 'sid': 'helper-sso'})
    client.get('/portal/login/oidc/callback?code=c&state=st', **https)
    assert ['oidc-finish', '--code=c', '--nonce=no', '--verifier=ve', '--tenant='] in calls
    with client.session_transaction() as sess:
        assert sess['sid'] == 'helper-sso' and sess['user'] == 'c@x.example' and sess['role'] == 'user'
    answers.pop('oidc-status'), answers.pop('oidc-start'), answers.pop('oidc-finish')
    client = app.test_client()
    login = client.get('/portal/login', **https).get_data(as_text=True)
    # P5: the pages of users meet the own WCAG checks: names of fields and buttons, language, a heading.
    import efa_a11y
    assert efa_a11y.page_problems(login) == [], efa_a11y.page_problems(login)
    csrf = re.search(r'name="csrf" value="([^"]+)"', login).group(1)
    answers['user-verify'] = (False, {'error': 'Use the admin interface for this account.'})
    reply = client.post('/portal/login', data={'csrf': csrf, 'username': 'boss', 'password': 'x'}, **https)
    assert reply.status_code == 200 and 'Wrong password' in reply.get_data(as_text=True)
    answers['user-verify'] = (True, {'username': 'a@x.example', 'role': 'user', 'sid': 'helper-sid'})
    answers['schema'] = (True, {'uq-list': {'title': 'Held mail', 'args': [], 'writes': False}})
    reply = client.post('/portal/login', data={'csrf': csrf, 'username': 'a@x.example', 'password': 'x'}, **https)
    assert reply.status_code == 302 and '__Host-efa-portal=' in reply.headers['Set-Cookie'] and 'SameSite=Strict' in reply.headers['Set-Cookie']
    assert 'Path=/' in reply.headers['Set-Cookie'] and 'Secure' in reply.headers['Set-Cookie'] and 'Domain' not in reply.headers['Set-Cookie'], '__Host- rules'
    with client.session_transaction(**https) as sess:
        assert sess['sid'] == 'helper-sid' and sess['role'] == 'user', 'the helper names the session'
    held_page = client.get('/portal/p/held', **https)
    assert held_page.status_code == 200 and ['uq-list'] in calls
    # R7-3: the next view of the session comes from the cache; another session asks again.
    asked = calls.count(['uq-list'])
    client.get('/portal/p/held', **https)
    assert calls.count(['uq-list']) == asked, 'the held mail list of a session is kept 30 s'
    assert portal_read('uq-list', ('', 'other-sid')) and calls.count(['uq-list']) == asked + 1
    assert efa_a11y.page_problems(held_page.get_data(as_text=True)) == [], efa_a11y.page_problems(held_page.get_data(as_text=True))
    held_text = held_page.get_data(as_text=True)
    assert 'class="usermenu"' in held_text and 'action="/portal/logout"' in held_text, 'the portal shows who is logged in, with Log out, at the top right'
    assert FEATURE_URL in held_text[held_text.index('class="usermenu"'):held_text.index('</details>', held_text.index('class="usermenu"'))], 'the portal user menu has the feature form too'
    # UI-PILL: the same language pill in the portal; it stays in the session, the portal calls no efactl for it.
    assert 'action="/portal/lang" class="langpill"' in held_text
    with client.session_transaction(**https) as sess:
        lang_before = sess.get('lang')
    before = len(calls)
    answer = client.post('/portal/lang', data={'csrf': sess['csrf'], 'lang': 'de'}, headers={'Referer': 'https://localhost/portal/p/held'}, **https)
    assert answer.status_code == 303 and answer.headers['Location'].endswith('/portal/p/held') and len(calls) == before
    with client.session_transaction(**https) as sess:
        assert sess['lang'] == 'de'
        if lang_before is None:
            sess.pop('lang', None)
        else:
            sess['lang'] = lang_before
    assert client.get('/portal/p/sec', **https).status_code == 404
    with client.session_transaction(**https) as sess:
        sess['role'] = 'super'
    assert client.get('/portal/p/held', **https).status_code == 403, 'no admin session in the portal'
    print('self-test ok')


def contrast(fg, bg):
    """WCAG 2 contrast ratio of two #rrggbb colours."""
    def lum(colour):
        parts = [int(colour[i:i + 2], 16) / 255 for i in (1, 3, 5)]
        parts = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in parts]
        return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]
    low, high = sorted((lum(fg), lum(bg)))
    return (high + 0.05) / (low + 0.05)


def self_test():
    # 2026-11-17: during the first boot after the setup the dashboard said maintenance mode; it is the first boot.
    assert maintenance_notice({'maintenance_mode': True, 'first_boot': True})[0].startswith('First boot running')
    assert maintenance_notice({'maintenance_mode': True})[0] == 'Maintenance mode is on' and maintenance_notice({'maintenance_mode': False}) is None
    assert maintenance_notice(None) is None
    # 2026-11-17: in the red attack banner the link chip of a service (white field) had white text: invisible. It keeps --ink on
    # --field (a text pair the contrast test below checks, light and dark), every other link there stays white.
    css = PAGE[:PAGE.index('</style>')]
    assert '.threat.alert a.chip,.threat.alert a.btn{color:var(--ink)}' in css
    assert css.index('.threat.alert a{color:#fff}') < css.index('.threat.alert a.chip,.threat.alert a.btn{color:var(--ink)}')
    with app.test_request_context('/'):
        shown = '<a class="chip" href="/p/dash#status">Services</a>' if PORTAL else render_template_string(THREAT_BANNER, threat_view=lambda commands, role: {'level': 'alert', 'head': 'Problem on this server',
                                       'entries': [{'level': 'alert', 'name': 'Services', 'href': '/p/dash#status', 'line': 'clamd@scan', 'since': '05:57', 'easing': True}]},
                                       commands={}, session={}, page={'slug': 'dash'})
    assert '<a class="chip" href="/p/dash#status">Services</a>' in shown, 'the chip has its text'
    with app.test_request_context('/'):
        # Renewed every minute through /threat-banner without the page: then its button "Dashboard" shows, white on white before.
        # The portal has no attack banner (no route /threat-banner): its self-test skips the rendering.
        again = '>Dashboard</a>' if PORTAL else render_template_string(THREAT_BANNER, threat_view=lambda commands, role: {'level': 'alert', 'head': 'x', 'entries': []},
                                                                       commands={}, session={})
    assert '>Dashboard</a>' in again
    # stay.js never reads form.action or calls form.submit(): a field named action or submit hides them (the Confirm forms).
    assert "fetch(form.getAttribute('action')" in STAY_JS and 'fetch(form.action' not in STAY_JS
    assert 'HTMLFormElement.prototype.submit.call(form)' in STAY_JS and 'form.submit()' not in STAY_JS
    # The sticky bar of long forms: room below the page for the footer, focused fields above bar and footer; conditional rows.
    assert 'padding:28px 36px calc(28px + var(--footer-h,52px))' in PAGE and 'scroll-padding-bottom:calc(var(--footer-h,52px) + 64px)' in PAGE
    assert "row.getAttribute('data-when')" in COPY_JS and 'field.disabled = !on' in COPY_JS
    # 2026-11-17 (screenshot): .row sets display:grid, which beat the [hidden] of the browser: a row for another choice stayed
    # visible (disabled). [hidden] wins now; the stored/not set chip of a secret field stands next to it.
    assert '.row[hidden]{display:none}' in PAGE and '.secret{display:flex' in PAGE
    # 2026-11-17: an answer of another form (here: empty) never turns the dashboard into a 500; a note instead.
    tiles, attention, chart, picture = dashboard({name: (True, {'unexpected': 1}) for name in ('status', 'settings', 'dash-stats', 'quarantine-list', 'backup-list')})
    assert tiles == [] and attention and 'could not be read' in attention[0][0] and chart is None and picture is None
    # The logo links the website, never the repository, without referrer (the host name of this server stays here).
    assert f'href="{WEBSITE_URL}" target="_blank" rel="noopener noreferrer"' in BRAND and 'github.com' not in BRAND
    # The environment mark: nothing for production, the host name escaped in amber (test) or red (dev), with its word.
    assert environment_mark_html('mx.example.org', 'prod') == '' and environment_mark_html('mx.example.org', 'bogus') == ''
    with app.test_request_context('/'):
        dev, test = environment_mark_html('mx<1>.example.org', 'dev'), environment_mark_html('mx.example.org', 'test')
    assert 'mx&lt;1&gt;.example.org' in dev and 'color:var(--bad)' in dev and 'Development' in dev
    assert 'color:var(--note-ink)' in test and 'background:var(--note)' in test and '>Test</span>' in test
    # The confirmed 2FA hint counts only on a development host (Hans 2026-11-17).
    global DEV_2FA_FILE
    import shutil
    import tempfile
    saved_hint, folder = DEV_2FA_FILE, tempfile.mkdtemp()
    DEV_2FA_FILE = folder + '/hint.json'
    try:
        with open(DEV_2FA_FILE, 'w') as f:
            json.dump({'@admin': 'now'}, f)
        with app.test_request_context('/'):
            assert dev_2fa_confirmed('dev') and not dev_2fa_confirmed('prod') and not dev_2fa_confirmed('test')
    finally:
        DEV_2FA_FILE = saved_hint
        shutil.rmtree(folder, ignore_errors=True)
    assert '{{ environment_mark|safe }}' in BRAND and 'environment_mark' in [f.__name__ for f in app.template_context_processors[None]]
    # A switch that is on (Live filtering, sources): its text at least 4.5:1 (WCAG AA) in the light and the dark scheme.
    assert contrast('#ffffff', '#2f6f3a') >= 4.5 and contrast('#1b1d1a', '#5fb36c') >= 4.5
    assert '.switch.on{background:#2f6f3a;color:#fff}.switch.on span{color:inherit}' in PAGE
    # P5: the colours of text on their backgrounds 4.5:1, of borders, status marks and the focus 3:1, light and dark; a visible focus.
    import efa_a11y
    css = PAGE[:PAGE.index('</style>')]
    text_pairs = [('--ink', '--bg'), ('--ink', '--card'), ('--muted', '--card'), ('--muted', '--bg'), ('--note-ink', '--note'), ('--pill-g-ink', '--pill-g'),
                  ('--bad', '--card'), ('--pend-ink', '--pend'), ('--ink', '--field'), ('--ink', '--soft')]
    ui_pairs = [('--border', '--card'), ('--border', '--field'), ('--ok', '--card'), ('--warn', '--card'), ('--bad', '--card')]
    assert efa_a11y.contrast_problems(css, text_pairs, ui_pairs) == [], efa_a11y.contrast_problems(css, text_pairs, ui_pairs)
    assert efa_a11y.focus_problems(css) == []
    with app.test_request_context('/q/x', base_url='https://localhost'):
        for page in (render_template_string(LINK_PAGE, view={'question': 'Release this mail', 'sender': 's@x.example', 'subject': 'Hi'}, error=None, done=None),
                     render_template_string(LINK_WARNING, target='https://bad.example/', reasons=['listed'], allow=True, hint='')):
            assert efa_a11y.page_problems(page) == [], efa_a11y.page_problems(page)
    for name in ('taskpane.html',):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'share', 'eFa', 'outlook', name)
        if os.path.exists(path):
            assert efa_a11y.page_problems(open(path, encoding='utf-8').read()) == [], name
    # 9f: umlauts and ß, parts of words and synonyms; only what the reader may see; the expert cards open their view.
    assert search_norm('Größe Ärger') == 'groesse aerger' and search_norm('Café') == 'cafe'
    nav = [('G', [{'slug': 'spam', 'title': 'Spam & virus', 'sub': '', 'commands': ['qr-set', 'secret-set'],
                   'sections': [('QR codes', ['qr-set', 'secret-set'], 'advanced')], 'notes': {'qr-set': 'zbar reads them'}}])]
    commands = {'qr-set': {'title': 'QR codes in mail: switch', 'args': [{'name': 'mode', 'label': 'Read QR codes', 'choices': [{'value': 'on', 'label': 'on'}]}]}}
    entries = search_index(commands, nav, lambda page: page.get('notes', {}), lambda text: {'QR codes': 'QR-Codes'}.get(text, text))
    assert search_hits('zbar', entries)[0] == {'slug': 'spam', 'card': 'qr-set', 'label': 'QR codes in mail: switch'}
    assert search_hits('QR-Code', entries) and search_hits('junk', entries)[0]['slug'] == 'spam', 'junk finds spam'
    assert not search_hits('secret', entries), 'a card the schema of the reader does not have is not found'
    # 6.0.0.6: the suggestions hold every page the reader may open and none other, each card with the line of its help text.
    full = {name: {'title': name, 'args': [], 'writes': False} for _group, pages in NAV for page in pages for name in page['commands']}
    with app.test_request_context('/'):
        items = suggest_index(full, readable_nav(full), lambda text: text)
        assert {item['u'] for item in items if item['g'] == 'page'} == {url_for('show_page', slug=page['slug']) for _group, pages in NAV for page in pages
                                                                          if page['commands']}, 'a page is missing in the suggestions'
        tenant = {name: full[name] for name in ('maillog-search', 'quarantine-list', 'uq-list')}
        opened = {item['u'].split('#')[0].split('?')[0] for item in suggest_index(tenant, readable_nav(tenant), lambda text: text)}
        assert url_for('show_page', slug='log') in opened and not opened & {url_for('show_page', slug=slug) for slug in ('senders', 'ipblock', 'bak', 'users')}
        assert suggest_key(full) != suggest_key(tenant) and suggest_url({}) == ''
        release = next(item for item in items if item['u'].endswith('#quarantine-release'))
        assert release['g'] == 'action' and release['e'] == efa_help.first_sentence(efa_help.CARD['quarantine-release']), release
    assert search_hits('', entries) == [] and search_hits('nothing here', entries) == []
    if PORTAL:
        return portal_self_test()
    routes = {rule.endpoint for rule in app.url_map.iter_rules()}
    assert routes <= set(ROUTE_RIGHTS), f'routes without a right in ROUTE_RIGHTS: {sorted(routes - set(ROUTE_RIGHTS))}'
    import tempfile
    legal_tmp = tempfile.mkdtemp(prefix='efa-web-legal-')
    # The legal texts of this host never take part: without them no page waits for a confirmation, until the test below.
    efa_legal.FOLDER, efa_legal.ACCEPTED = legal_tmp + '/legal', legal_tmp + '/accepted.json'
    salt = base64.b64encode(b'0123456789abcdef').decode()
    digest = base64.b64encode(hashlib.pbkdf2_hmac('sha256', b'pw', b'0123456789abcdef', 1000)).decode()
    assert password_ok(f'pbkdf2_sha256$1000${salt}${digest}', 'pw') and not password_ok(f'pbkdf2_sha256$1000${salt}${digest}', 'no')
    assert not password_ok('pbkdf2_sha256$bad', 'pw')
    global efactl
    calls = []
    outputs = {
        'schema': {
            'status': {'title': 'Status', 'args': [], 'writes': False},
            'settings': {'title': 'Settings: show', 'args': [], 'writes': False},
            'quarantine-list': {'title': 'Quarantine: list', 'args': [], 'writes': False},
            'quarantine-delete': {'title': 'Quarantine: delete', 'writes': True,
                                  'args': [{'name': 'id', 'label': 'Queue ID', 'required': True},
                                           {'name': 'confirm', 'label': 'Type yes to confirm', 'required': True}]},
            'backup-list': {'title': 'Backup: list', 'args': [], 'writes': False},
            'dkim-create': {'title': 'DKIM keys: generate', 'writes': True,
                            'args': [{'name': 'domain', 'label': 'Domain', 'required': True},
                                     {'name': 'kind', 'label': 'Key type', 'required': False, 'preselect': 'both',
                                      'choices': [{'value': 'both', 'text': 'RSA and Ed25519'}, {'value': 'rsa', 'text': 'RSA only'}]},
                                     {'name': 'bits', 'label': 'RSA bits', 'required': False, 'default': '2048', 'group': 'rsa'},
                                     {'name': 'ed_selector', 'label': 'Ed25519 selector', 'required': False, 'group': 'ed'}]},
            'dkim-check': {'title': 'DKIM keys', 'args': [], 'writes': False},
            'dkim-export': {'title': 'DKIM: export', 'writes': False,
                            'args': [{'name': 'domain', 'label': 'Domain', 'required': False}]},
            'backup-read': {'title': 'Backup: raw', 'writes': False, 'args': [{'name': 'name', 'label': 'Name', 'required': True}]},
            'backup-now': {'title': 'Back up now', 'writes': True, 'args': [
                {'name': 'encrypt', 'label': 'Encrypt: on or off', 'required': False},
                {'name': 'password', 'label': 'Password', 'required': False, 'secret': True},
                {'name': 'password2', 'label': 'Repeat', 'required': False, 'secret': True}]},
            'maillog-search': {'title': 'Mail log: search', 'writes': False, 'args': []},
            'sender-list': {'title': 'Sender lists', 'args': [], 'writes': False},
            'relay-networks-list': {'title': 'Relay networks', 'args': [], 'writes': False},
            'relay-networks-remove': {'title': 'Remove a network', 'writes': True, 'args': [{'name': 'network', 'label': 'Network', 'required': True}]},
            'maillog-live': {'title': 'Mail log: live', 'writes': False, 'args': []},
            'dkim-remove': {'title': 'DKIM: remove a key', 'writes': True, 'args': []},
            'arc-show': {'title': 'ARC sealing', 'args': [], 'writes': False},
            'arc-set': {'title': 'ARC for one domain', 'writes': True,
                        'args': [{'name': 'key', 'label': 'ARC key', 'required': False, 'default': 'dkim'}]},
            'rotation-status': {'title': 'Rotation: status', 'args': [], 'writes': False},
            'ssh-root-status': {'title': 'Root login through SSH', 'args': [], 'writes': False},
            'ssh-root-set': {'title': 'Root login through SSH: switch', 'writes': True,
                             'args': [{'name': 'mode', 'label': 'Root login', 'required': True, 'preselect': 'off',
                                       'choices': [{'value': 'off', 'text': 'Off'}]},
                                      {'name': 'confirm', 'label': 'Type yes to confirm', 'required': True, 'kind': 'confirm'}]},
            'rbl-show': {'title': 'Blocklists', 'args': [], 'writes': False},
            'rbl-set': {'title': 'Blocklists: set', 'writes': True, 'args': [{'name': key, 'label': key} for key in ('id', 'mode', 'score', 'key')]
                        + [{'name': 'accept_terms', 'label': 'I have read and accept the terms of use of this list.'}]},
            'uq-list': {'title': 'Held mail', 'args': [], 'writes': False},
            'message-search': {'title': 'Message search', 'args': [{'name': 'format', 'label': 'Empty, or csv'}], 'writes': False},
            'token-check': {'title': 'Check an API token', 'args': [{'name': 'token', 'secret': True}], 'writes': False},
            'rotation-all-set': {'title': 'Auto-rotate all domains', 'writes': True, 'args': []},
            'dmarc-record-show': {'title': 'Saved DMARC records', 'args': [], 'writes': False},
            'dmarc-record-set': {'title': 'DMARC generator', 'writes': True, 'args': [
                {'name': 'domain', 'label': 'Domain', 'required': True},
                {'name': 'p', 'label': 'Policy (p)', 'required': False, 'default': 'none'},
                {'name': 'ruf_enable', 'label': 'Failure reports (ruf): on or off', 'required': False},
                {'name': 'ruf', 'label': 'Failure report addresses (ruf)', 'required': False, 'group': 'ruf',
                 'hint': 'Privacy: failure reports contain personal data'},
                {'name': 'ruf_ack', 'label': 'I have read the privacy warning', 'required': False, 'group': 'ruf', 'ack': True}]},
            'dmarc-record-check': {'title': 'Check an existing DMARC record', 'writes': False, 'args': []},
            'greylisting-set': {'title': 'Greylisting', 'writes': True,
                                'args': [{'name': 'mode', 'label': 'on or off', 'required': True}]},
            'spam-scores-set': {'title': 'Spam scores', 'writes': True,
                                'args': [{'name': 'mark', 'label': 'Mark from', 'required': True, 'default': '6'}]},
            'transport-set': {'title': 'Domains', 'writes': True,
                              'args': [{'name': 'domain', 'label': 'Domain', 'required': True},
                                       {'name': 'action', 'label': 'add or remove', 'required': True}]},
            'brand-new': {'title': 'Brand new command', 'args': [], 'writes': True}},
        'status': {'status': 'down', 'down': ['service:rspamd', 'milter:8999'], 'checks': {}, 'checked_at': 0},
        'settings': {'quarantine': True, 'auto_backup': True, 'maintenance_mode': False, 'greylisting': True,
                     'spam_scores': {'rewrite_subject': '7'}, 'transports': {'a.example': 'b.example:25'}},
        'quarantine-list': {'quarantine': [{'id': 'ABC', 'sender': '<b>x', 'recipients': ['a@b.example'],
                                            'arrived': 0, 'size': 10}], 'quarantine_days': 14},
        'backup-list': {'backups': [{'name': 'efa-backup-20261101-020000.tar.gz.gpg', 'date': '2026-11-01 02:00', 'size_mb': 1.5,
                                     'encrypted': True}]},
        'dkim-check': {'keys': [{'domain': 'a.example', 'selector': 'a-sel', 'type': 'rsa', 'state': 'active', 'bits': 2048,
                                 'dns': 'v=DKIM1; k=rsa; p=AA'}], 'warnings': ['a.example: no ED25519 key.'], 'notes': [],
                       'export_domains': ['a.example']},
        'rotation-status': {'rotation_all': True, 'rotation_interval': '6', 'domains': [{'domain': 'a.example', 'settings_from': 'override'}],
                            'rotation_warnings': ['a.example rsa: record not visible on: 192.0.2.1'], 'remove_from_dns': [], 'last_run': None,
                            'next_check': 'soon'},
        'arc-show': {'arc_all': False, 'arc_domains': [{'domain': 'a.example', 'active': True, 'settings_from': 'default', 'key': 'dkim',
                                                        'selector': 'a-sel', 'bits': 2048, 'dns': 'v=DKIM1; k=rsa; p=AA', 'note': '',
                                                        'has_dkim_rsa': True}]},
        'dmarc-record-show': {'dmarc_records': [{'domain': 'd.example', 'name': '_dmarc.d.example', 'record': 'v=DMARC1; p=none',
                                                 'authorization': [], 'ruf': False,
                                                 'history': [{'when': 'now', 'who': 'console', 'record': 'v=DMARC1; p=none',
                                                              'fields': {'p': 'none', 'ruf': ''}}]}]},
        'dkim-export': {'text': '; zone\n'},
        'uq-list': {'mails': [{'id': 5, 'rcpt': 'a@x.example', 'state': 'requested', 'ts': 'now', 'sender': '<b>s@y.example', 'subject': 'Hi', 'score': 16, 'malware': 1}]},
        'rbl-show': {'warnings': [], 'lists': [
            {'id': 'a', 'list': 'Good', 'type': 'ip', 'active': True, 'score': 3, 'hits': 0, 'errors': 0, 'terms': '', 'url': 'https://a.example/?x=1&y=2'},
            {'id': 'b', 'list': 'Old file', 'type': 'ip', 'active': True, 'score': 3, 'hits': 0, 'errors': 0, 'terms': '', 'url': 'javascript:alert(1)'},
            {'id': 'c', 'list': 'None', 'type': 'ip', 'active': True, 'score': 3, 'hits': 0, 'errors': 0, 'terms': '', 'url': '', 'terms_accepted': True},
            {'id': 'spamhaus', 'list': 'Spamhaus ZEN', 'type': 'ip', 'active': False, 'score': 3, 'hits': 0, 'errors': 0, 'terms': '', 'url': '',
             'terms_accepted': False, 'dqs': True, 'terms_published': True, 'terms_url': 'https://www.spamhaus.org/x'}]},
        'ssh-root-status': {'ssh_root_login': 'yes', 'mode': 'on', 'ssh_admins': ['efaadmin'], 'ssh_refused': {'bob': 'no full sudo rights'},
                            'warnings': ['Root can log in through SSH (PermitRootLogin yes).']},
        'maillog-live': {'mails': [{'id': 7, 'sender': 'a@example.org'}]},
        'sender-list': {'allow': [{'entry': 'a@example.org'}], 'block': [], 'rules': []},
        'relay-networks-list': {'networks': [{'network': '127.0.0.0/8', 'family': 'IPv4', 'description': 'system', 'state': 'active', 'locked': True},
                                             {'network': '192.0.2.0/24', 'family': 'IPv4', 'description': '', 'state': 'to add', 'locked': False}],
                                'added': ['192.0.2.0/24'], 'removed': [], 'pending': True, 'warnings': [], 'unknown': []},
    }
    failing = []

    stdin_seen = []

    def fake(*args, secrets_in=None, who=None):
        calls.append(args)
        if secrets_in:
            stdin_seen.append(''.join(line + '\n' for line in secrets_in))
        if args[0] in failing:
            return False, {'error': f'{args[0]} failed'}
        return True, outputs.get(args[0], {'done': True})

    efactl = fake
    # The read cache: per login, emptied by every change; the request address and session do not split it.
    read_cache.clear()
    with app.test_request_context('/'):
        before = len(calls)
        efactl_read('bayes-status', ['--client=1', '--as=a'])
        efactl_read('bayes-status', ['--client=2', '--as=a', '--session=x'])
        assert len(calls) == before + 1
        efactl_read('bayes-status', ['--as=b'])
        efactl_read('quarantine-list', ['--as=a'])
        efactl_read('quarantine-list', ['--as=a'])
        assert len(calls) == before + 4, 'another login and an uncached read call efactl'
        # On demand: from the cache or not at all, never a call while the page is built.
        assert efactl_read('bayes-status', ['--as=z'], cached_only=True) is None and len(calls) == before + 4
        assert efactl_read('bayes-status', ['--as=a'], cached_only=True) == (True, {'done': True})
    with app.test_request_context('/', method='POST'):
        efactl_read('bayes-status', ['--as=a'])
        assert len(calls) == before + 5, 'reads of a change are not cached'
        forget_reads()
        assert not read_cache, 'a change empties the cache'
    # The checks below change the answers of efactl between requests: from here on without the cache.
    READ_CACHE_SECONDS.clear()
    outputs['session-check'] = {'active': True}
    app.secret_key = b'self-test'
    client = app.test_client()
    https = {'base_url': 'https://localhost'}
    assert client.get('/', **https).status_code == 302
    login_page = client.get('/login', **https).get_data(as_text=True)
    assert 'Source code' in login_page and 'THIRD-PARTY-NOTICES.md' in login_page and 'DISCLAIMER.md' in login_page
    assert 'Made in Europe, Austria' in login_page and REPO_URL in login_page and 'aria-label="eFa-next"' in login_page
    # An expired login form: back to the login with a note and the user name; no 403, no failed login, the code stays unused.
    failures = dict(login_failures)
    reply = client.post('/login', data={'csrf': 'old-token', 'username': 'anna', 'password': 'secret-pw', 'code': '123456'}, **https)
    assert reply.status_code == 302 and reply.headers['Location'] == '/login' and login_failures == failures
    again = client.get('/login', **https).get_data(as_text=True)
    assert 'open too long' in again and 'value="anna"' in again and 'secret-pw' not in again and '123456' not in again
    assert 'open too long' not in client.get('/login', **https).get_data(as_text=True), 'the note shows once'
    # A cookie of the setup wizard on the same address does not touch the login (own cookie names).
    try:
        client.set_cookie('__Host-efa-init', 'left-from-the-wizard', domain='localhost')
    except (TypeError, ValueError):  # Werkzeug before 2.3 (EL9: 2.0.3) takes the server name first and refuses domain=localhost
        client.set_cookie('localhost', '__Host-efa-init', 'left-from-the-wizard')
    token = re.search(r'name="csrf" value="([^"]+)"', client.get('/login', **https).get_data(as_text=True)).group(1)
    tried = client.post('/login', data={'csrf': token, 'password': 'wrong'}, **https).get_data(as_text=True)
    assert 'open too long' not in tried and 'Wrong password' in tried
    # 6.0.0.7: "App lost?": a code by mail with user name and password; the same neutral answer, counted like a failed login.
    assert 'name="email_code"' in client.get('/login', **https).get_data(as_text=True)
    login_failures.clear()
    calls.clear()
    stdin_seen.clear()
    sent = client.post('/login', data={'csrf': token, 'username': 'eva', 'password': 'Eva-pw', 'email_code': '1'}, **https).get_data(as_text=True)
    assert calls[0] == ('totp-email-send', '--username=eva') and stdin_seen[-1] == 'Eva-pw\n'
    assert 'only lets you set up a new 2FA app' in sent and 'value="eva"' in sent and 'Eva-pw' not in sent
    assert list(login_failures.values())[0][0] == 1, 'every mail counts against the lockout'
    failing.append('totp-email-send')
    assert 'Wrong password' in client.post('/login', data={'csrf': token, 'username': 'eva', 'password': 'bad', 'email_code': '1'}, **https).get_data(as_text=True)
    failing.remove('totp-email-send')
    login_failures.clear()
    login_failures.update(failures)
    # The language switch of the login page, and German error pages in the look of the interface.
    german_login = client.get('/login?lang=de', **https).get_data(as_text=True)
    assert efa_i18n.catalog('de').gettext('Password') in german_login and 'lang="de" class="cur"' in german_login
    missing = client.get('/legal/nope.txt', **https)
    assert missing.status_code == 404 and 'class="card"' in missing.get_data(as_text=True) and efa_i18n.catalog('de').gettext('This page does not exist.') in missing.get_data(as_text=True)
    with client.session_transaction(**https) as sess:
        sess.pop('lang', None)  # the switch of the login page ends with the login (session_start); here the test session goes on
    assert all('<footer>' in template and 'Third-party notices' in template for template in (PAGE, LOGIN, FAILED, LINK_PAGE, MAIL_PAGE, MAIN))
    with client.session_transaction(**https) as sess:
        # The manual cards of the pages with a wizard (the wizards: tests/test_wizards.py).
        sess.update(admin=True, csrf='token', sid='test', manual=sorted(efa_wizard.PAGES))
    active_sessions['test'] = time.time() + 60
    # Standard and Expert: a new login starts in Standard; the switch keeps the choice in My settings and goes back.
    outputs['schema']['my-settings-set'] = {'title': 'My settings: change', 'writes': True, 'args': [{'name': 'view', 'label': 'View', 'required': False}]}
    standard = client.get('/p/dkim', **https).get_data(as_text=True)
    assert 'class="viewbar"' in standard and 'value="standard" class="cur"' in standard and 'id="dkim-check"' in standard
    assert 'id="dkim-export"' in standard and 'id="arc-show"' not in standard and 'More on this page in the expert view' in standard
    answer = client.post('/view', data={'csrf': 'token', 'view': 'expert'}, headers={'Referer': 'https://localhost/p/dkim'}, **https)
    assert answer.status_code == 303 and answer.headers['Location'].endswith('/p/dkim') and ('my-settings-set', '--view=expert') in calls
    expert_page = client.get('/p/dkim', **https).get_data(as_text=True)
    assert 'id="arc-show"' in expert_page and 'value="expert" class="cur"' in expert_page and 'More on this page' not in expert_page
    answer = client.post('/view', data={'csrf': 'token', 'view': 'expert'}, headers={'Referer': 'https://evil.example/p/x'}, **https)
    assert answer.headers['Location'].endswith('/'), 'back only to this host'
    assert client.post('/view', data={'view': 'expert'}, **https).status_code == 403, 'the form token is needed'
    # UI-PILL: the language pill of the user menu (as on the login page) keeps the language in My settings and goes back.
    assert 'class="langrow"' in expert_page and 'action="/lang" class="langpill"' in expert_page and 'name="lang" value="de"' in expert_page
    with client.session_transaction(**https) as sess:
        lang_before = sess.get('lang')
    answer = client.post('/lang', data={'csrf': 'token', 'lang': 'de'}, headers={'Referer': 'https://localhost/p/dkim'}, **https)
    assert answer.status_code == 303 and answer.headers['Location'].endswith('/p/dkim') and ('my-settings-set', '--language=de') in calls
    with client.session_transaction(**https) as sess:
        assert sess['lang'] == 'de'
    client.post('/lang', data={'csrf': 'token', 'lang': 'fr'}, **https)
    assert ('my-settings-set', '--language=fr') not in calls, 'only a language of the interface'
    assert client.post('/lang', data={'lang': 'en'}, **https).status_code == 403, 'the form token is needed'
    with client.session_transaction(**https) as sess:
        if lang_before is None:
            sess.pop('lang', None)
        else:
            sess['lang'] = lang_before  # the tests below go on in the language they had
    assert card_level('x', {'writes': False, 'args': []}, ('S', ['x']), 'spam') == 'expert'
    assert card_level('user-list', {'writes': False, 'args': []}, ('Users', ['user-list']), 'users') == 'standard', 'lists in the standard view'
    assert card_level('group-list', {'writes': False, 'args': []}, ('Groups', ['group-list'], 'advanced'), 'groups') == 'expert', 'advanced stays expert'
    assert card_level('x', {'writes': True, 'args': []}, ('S', ['x'], 'advanced'), 'spam') == 'expert'
    assert card_level('dkim-check', {'writes': False, 'args': []}, ('S', ['x']), 'dkim') == 'standard'
    # 6.0.0.6: the attack banner on every admin page and the lamps and gauges of the dashboard, both from the kept answer only.
    outputs['schema']['threat-status'] = {'title': 'Attack alert', 'writes': False, 'args': []}
    now = time.time()
    threat_now['result'] = {'level': 'alert', 'checked': int(now), 'gauges': {'connections': 900, 'connections_normal': 20, 'auth_failed_10': 3, 'syn': 0,
                                                                            'queue': 5, 'mails_10': 400, 'spam_10': 320, 'virus_10': 0, 'mails_normal': 30},
                            'alerts': [{'kind': 'smtp_flood', 'group': 'attack', 'slug': 'sec', 'anchor': 'firewall-show', 'level': 'alert', 'value': 900,
                                        'normal': 20, 'since': now - 120, 'top': [['203.0.113.9', 700]]},
                                       {'kind': 'disk_full', 'group': 'problem', 'slug': 'maint', 'anchor': 'load-set', 'level': 'warn', 'value': 91, 'normal': 0,
                                        'since': now - 60, 'easing': True}]}
    before = len(calls)
    shown = client.get('/p/dkim', **https).get_data(as_text=True)
    assert 'class="threat alert"' in shown and 'Attack on this server' in shown and 'SMTP connection flood' in shown and '900 connections per minute' in shown
    assert '203.0.113.9 (700)' in shown and 'Disk almost full' in shown and 'easing' in shown, 'the addresses for the main admin'
    assert shown.index('id="threat-banner"') < shown.index('<h1>'), 'right under the top bar, before the title of the page'
    assert not [call for call in calls[before:] if call[0] in ('threat-run', 'threat-status')], 'a page reads only the kept answer'
    dash = client.get('/p/dash', **https).get_data(as_text=True)
    assert 'id="status-board"' in dash and 'class="lamps"' in dash and dash.count('<figure class="gauge') == 8, 'lamps and eight gauges (G7-3: swap)'
    assert 'class="lamp b"' in dash and 'aria-label="SMTP connections per minute: 900"' in dash
    # G7-7: the dashboard layout of this login: the blocks in a grid with CSS order, buttons to move them, a reset; dragging posts
    # the same change. Only the known changes reach efactl, with the form token.
    assert 'class="dashgrid"' in dash and 'id="dash-layout"' in dash and 'value="board:up" disabled' in dash and 'value="reset"' in dash
    assert 'class="card board" style="order:0" id="status-board"' in dash and '/dash.js' in dash
    answer = client.post('/dashboard-layout', data={'csrf': 'token', 'change': 'load:up', 'move': ''}, **https)
    assert answer.status_code == 303 and answer.headers['Location'].endswith('#dash-layout') and ('my-settings-set', '--dashboard=load:up') in calls
    client.post('/dashboard-layout', data={'csrf': 'token', 'change': 'tiles:hide', 'move': 'load:to=0'}, **https)
    assert ('my-settings-set', '--dashboard=load:to=0') in calls and ('my-settings-set', '--dashboard=tiles:hide') not in calls, 'a drop wins'
    for bad in ('load:left', 'load:up;x', 'reset ', '--as=root'):
        assert client.post('/dashboard-layout', data={'csrf': 'token', 'change': bad}, **https).status_code == 400, bad
    assert client.post('/dashboard-layout', data={'change': 'reset'}, **https).status_code == 403, 'the form token is needed'
    outputs['my-settings'] = {'dashboard': {'order': ['load', 'board', 'x'], 'hidden': ['tiles'], 'half': ['board']}}
    laid = client.get('/p/dash', **https).get_data(as_text=True)
    assert 'class="card board half" style="order:1"' in laid and 'style="order:0" id="load-fold"' in laid
    assert '<div class="tiles' not in laid and 'Overview tiles (hidden)' in laid and 'value="tiles:show"' in laid and 'value="board:full"' in laid
    outputs.pop('my-settings')
    with client.session_transaction(**https) as sess:
        sess.pop('dash', None)
    assert client.get('/dash.js', **https).mimetype == 'text/javascript'
    assert 'class="threat alert"' in client.get('/threat-banner', **https).get_data(as_text=True)
    assert 'class="lamps"' in client.get('/status-board', **https).get_data(as_text=True)
    # Without a login neither the banner nor the board gives anything away; the check itself is no command of a form or the API.
    nobody = app.test_client()
    for path in ('/threat-banner', '/status-board'):
        answer = nobody.get(path, **https)
        assert answer.status_code in (302, 303, 401, 403) and b'threat' not in answer.data and b'lamps' not in answer.data, (path, answer.status_code)
    assert 'threat-run' in NOT_CALLABLE and 'threat-set' in SUPER_COMMANDS
    with client.session_transaction(**https) as sess:
        sess['role'] = 'tenant'
    assert '203.0.113.9' not in client.get('/p/dkim', **https).get_data(as_text=True), 'no addresses for other roles'
    with client.session_transaction(**https) as sess:
        sess.pop('role')
    threat_now['result']['checked'] = int(now) - THREAT_STALE - 1
    assert 'class="threat' not in client.get('/p/dkim', **https).get_data(as_text=True), 'an old answer shows nothing'
    threat_now['result']['checked'] = int(now)
    del outputs['schema']['threat-status']
    assert 'class="threat' not in client.get('/p/dkim', **https).get_data(as_text=True), 'only for logins that may read the check'
    assert client.get('/status-board', **https).status_code == 403
    threat_now['result'] = None
    assert '<svg' in gauge_svg('X', None, 100, 50, 80) and 'class="gauge u"' in gauge_svg('X', None, 100, 50, 80)
    for name in SUPER_COMMANDS:
        assert card_level(name, {'writes': name == 'release-upgrade', 'args': []}, ('Release-Upgrade', [name], 'folded'), 'maint') == 'standard'
        # An advanced section of a page by task stays in Expert, also for super-only commands (2026-11-18).
        assert card_level(name, {'writes': True, 'args': []}, ('Environment', [name], 'advanced'), 'maint') == 'expert'
    assert card_level('threat-set', {'writes': True, 'args': []}, ('Attack alert', ['threat-set'], 'advanced'), 'sec') == 'expert'
    # The release upgrade in the standard view for a super admin: the state first, the record folded away, the red warning.
    outputs['schema']['release-upgrade-status'] = {'title': 'Release upgrade to EL10: status and log', 'writes': False, 'args': []}
    outputs['schema']['release-upgrade'] = {'title': 'Release upgrade to EL10', 'writes': True, 'args': [{'name': 'action', 'label': 'Step', 'required': True}]}
    outputs['release-upgrade-status'] = {'state': 'upgrading', 'request': None, 'updated': '2026-11-10 19:38:02', 'error': None,
                                         'warnings': ['600 MB free on /boot: tight'], 'log': ['2026-11-10 19:37:58 maintenance', '2026-11-10 19:38:02 leapp upgrade'],
                                         'preflight': {'ready': True, 'checks': []}}
    with client.session_transaction(**https) as sess:
        view_before, sess['view'] = sess.get('view'), 'standard'
    maint = client.get('/p/maint', **https).get_data(as_text=True)
    # 6.0.0.6.6 (Hans): one guided card in the standard view: while a step runs a bar that renews itself, no form to start anything.
    guide = maint[maint.index('id="release-upgrade-guide"'):]
    guide = guide[:guide.index('</details></div>') if '</details></div>' in guide else len(guide)]
    assert 'id="ru-live" data-url="/release-upgrade-live"' in guide and 'role="progressbar"' in guide and 'data-phase="running"' in guide
    assert '2026-11-10 19:38:02 leapp upgrade' in guide and 'id="release-upgrade-status"' not in maint and 'action="/run/release-upgrade"' not in maint
    assert 'data-phase="running"' in client.get('/release-upgrade-live', **https).get_data(as_text=True)
    outputs['release-upgrade-status'] = {'state': 'inhibited', 'preupgrade': {'ok': False, 'time': time.time()}, 'warnings': ['leapp inhibitor: <b>x</b>'], 'log': []}
    blocked = client.get('/p/maint', **https).get_data(as_text=True)
    assert 'The upgrade is not possible yet.' in blocked and 'leapp inhibitor: &lt;b&gt;x&lt;/b&gt;' in blocked and 'value="preupgrade"' in blocked
    outputs['release-upgrade-status'] = {'state': 'ready', 'preupgrade': {'ok': True, 'time': time.time()}, 'warnings': [], 'log': []}
    ready = client.get('/p/maint', **https).get_data(as_text=True)
    form = ready[ready.index('value="start"'):]
    assert 'The upgrade is possible.' in ready and ready.index('No way back') < ready.index('value="start"')
    assert 'name="snapshot" value="yes" required' in form and 'name="hostname" required' in form and 'name="no_backup"' in form
    outputs['release-upgrade-status'] = {'state': 'ready', 'preupgrade': {'ok': True, 'time': time.time() - 30 * 3600}, 'warnings': [], 'log': []}
    assert 'value="start"' not in client.get('/p/maint', **https).get_data(as_text=True), 'a check older than a day: check again first'
    outputs['release-upgrade-status'] = {'state': 'queued', 'request': 'start', 'log': []}
    with client.session_transaction(**https) as sess:
        reauth_before, sess['reauth'] = sess.get('reauth'), time.time()
    calls_ru = len(calls)
    twice = client.post('/run/release-upgrade', data={'csrf': 'token', 'action': 'start', 'snapshot': 'yes', 'hostname': 'x'}, **https)
    assert twice.status_code in (302, 303) and not [c for c in calls[calls_ru:] if 'release-upgrade' in str(c) and 'status' not in str(c)], 'a waiting step is never queued twice'
    assert 'A step already waits for its run' in client.get(twice.headers['Location'], **https).get_data(as_text=True)
    with client.session_transaction(**https) as sess:
        sess['reauth'] = reauth_before or 0
    # The expert view keeps the single steps as before, folded under the guided card.
    outputs['release-upgrade-status'] = {'state': 'upgrading', 'request': None, 'updated': '2026-11-10 19:38:02', 'error': None,
                                         'warnings': ['600 MB free on /boot: tight'], 'log': ['2026-11-10 19:37:58 maintenance', '2026-11-10 19:38:02 leapp upgrade'],
                                         'preflight': {'ready': True, 'checks': []}}
    with client.session_transaction(**https) as sess:
        sess['view'] = 'expert'
    maint = client.get('/p/maint', **https).get_data(as_text=True)
    with client.session_transaction(**https) as sess:
        sess['view'] = 'standard'
    card = maint[maint.index('id="release-upgrade-status"'):]
    assert maint.index('id="release-upgrade-guide"') < maint.index('class="cfold ruexpert"') < maint.index('id="release-upgrade-status"')
    assert card.index('<span class="badge">upgrading</span>') < card.index('<summary>Details</summary>'), 'the state before the details'
    assert '2026-11-10 19:38:02 leapp upgrade' in card[:card.index('<summary>Details</summary>')] and '600 MB free on /boot: tight' in card
    assert 'action="/run/release-upgrade"' in maint and 'No way back: the upgrade to EL10 cannot be undone' in maint
    assert maint.index('No way back', maint.index('id="release-upgrade-status"')) < maint.index('action="/run/release-upgrade"')
    # 6.0.0.6 (Hans): a step that changes the system ends in a dialog (native, focus on its button, Esc closes it), also when it stopped.
    with client.session_transaction(**https) as sess:
        sid_now = sess.get('sid')
    results['dialog-test'] = (sid_now, time.time(), {'error': 'Stopped: a test. Already changed: nothing.', 'result_name': 'release-upgrade'})
    shown = client.get('/p/maint?r=dialog-test', **https).get_data(as_text=True)
    assert '<dialog class="resultdlg" data-open aria-modal="true"' in shown and 'Stopped: a test. Already changed: nothing.' in shown
    assert '/dialog.js' in shown and 'autofocus' in shown[shown.index('<dialog class="resultdlg"'):]
    results['dialog-test'] = (sid_now, time.time(), {'result': {'release_upgrade': 'preflight started'}, 'result_name': 'release-upgrade'})
    shown = client.get('/p/maint?r=dialog-test', **https).get_data(as_text=True)
    assert '<dialog class="resultdlg"' in shown and 'preflight started' in shown[shown.index('<dialog class="resultdlg"'):]
    results['dialog-test'] = (sid_now, time.time(), {'result': {'x': 1}, 'result_name': 'status'})
    assert '<dialog class="resultdlg"' not in client.get('/p/maint?r=dialog-test', **https).get_data(as_text=True), 'only for the long steps'
    script = client.get('/dialog.js', **https)
    assert script.status_code == 200 and 'showModal' in script.get_data(as_text=True)
    applied = {'fetched': {'standards-preview': (True, {'changes': [{'setting': 'TLS profile', 'now': 'bsi', 'then': 'bsi (web TLS 1.3 only)'}]}, [])}}
    assert wizard_applied(applied) == [('TLS profile', 'bsi', 'bsi (web TLS 1.3 only)')] and wizard_applied({}) == []
    for name in SUPER_COMMANDS:
        outputs['schema'].pop(name, None)
    # Not a super admin: efactl leaves both out of the schema, so neither card shows.
    other = client.get('/p/maint', **https).get_data(as_text=True)
    assert 'id="release-upgrade-status"' not in other and 'action="/run/release-upgrade"' not in other and 'No way back' not in other
    # UI-CLAM: without clam-source-set in the schema (read only): a POST is refused with 403 after efactl refused and logged it,
    # a GET gets 403 and runs nothing.
    calls_clam = len(calls)
    assert client.post('/run/clam-source-set', data={'csrf': 'token', 'source': 'urlhaus', 'mode': 'on'}, **https).status_code == 403
    assert [call for call in calls[calls_clam:] if call[0] != 'schema'] == [('refusal-note', '--command=clam-source-set')], calls[calls_clam:]
    calls_clam = len(calls)
    assert client.get('/run/clam-source-set?source=urlhaus&mode=on', **https).status_code == 403
    assert [call[0] for call in calls[calls_clam:] if call[0] != 'schema'] == [], 'a GET runs nothing'
    with client.session_transaction(**https) as sess:
        sess['view'] = view_before
    assert warnings_of((True, {'warnings': ['Do this']})) == ['Do this'] and warnings_of((False, {'warnings': ['x']})) == [] and warnings_of(None) == []
    assert client.post('/run/greylisting-set', data={'mode': 'on'}, **https).status_code == 403
    assert client.get('/p/nope', **https).status_code == 404

    dash = client.get('/', **https).get_data(as_text=True)
    assert '1 down' in dash and '1 not answering' in dash and '1 message<' in dash and '2026-11-01 02:00' in dash
    # Every tile and attention link points to a page and a command card that exist; only commands of the reader are linked.
    import re as re_test
    links = re_test.findall(r'href="/p/([a-z]+)#([a-z0-9-]+)"', dash)
    assert links and all(slug in PAGES and anchor in PAGES[slug]['commands'] for slug, anchor in links), links
    stats = {'today': {'processed': 10, 'megabytes': 1.5, 'clean': 6, 'spam': 2, 'high_spam': 1, 'viruses': 1, 'blocked_files': 0, 'other': 0,
                       'percent': {'clean': 60.0, 'spam': 20.0, 'high_spam': 10.0, 'viruses': 10.0, 'blocked_files': 0, 'other': 0}, 'top_virus': 'Eicar'},
             'last_hour': [{'minute': f'10:{m:02d}', 'mails': m % 3, 'spam': 1 if m == 5 else 0, 'virus': 1 if m == 7 else 0} for m in range(60)],
             'queues': {'counts': {'deferred': {'in': 1, 'out': 2}}, 'warn': True}, 'processes': {'Postfix': 9, 'rspamd': 4}}
    flow = {'mode': 'ha', 'animation': 'on', 'relay_networks': 2, 'targets': [{'name': 'mx.example.org', 'kind': 'server'}, {'name': 'x.mail.protection.outlook.com', 'kind': 'cloud'}],
            'nodes': [{'name': f'mx-{n}', 'self': n == 2, 'role': 'client', 'state': 'down' if n == 4 else 'ok', 'fingerprint': 'AA:BB'} for n in range(1, 6)]}
    tiles_all, attention_all, chart, picture = dashboard({**{name: (True, outputs.get(name, {})) for name in ('status', 'settings', 'quarantine-list', 'backup-list', 'dkim-check')},
                                                          'dash-stats': (True, stats), 'flow-status': (True, flow)})
    # G7-21: the stages with today's numbers, the optional ones dashed while off, a click opens the mail log with the filter.
    assert picture.count('<svg') == 2 and '>10<' in picture and '<script' not in picture and 'mx.example.org' not in picture
    assert re_test.search(r'/p/log\?text=result(:|%3A)reject#maillog-search', picture) and picture.count('class="fl-box fl-off"') == 8, 'nothing switched on: 4 dashed, twice'
    lit = flow_svg({**flow, 'flags': {'cdr': True, 'outbound': True, 'uq': True, 'hold': True}, 'theme': 'default'}, stats)
    assert lit.count('class="fl-box fl-off"') == 0 and '/flow-icon/default/rspamd.svg' in lit
    assert client.get('/flow-icon/default/x.svg', **https).status_code == 404
    # A path out of the theme folder never gives a file: 404, or the redirect of Werkzeug that merges the slashes (newer Werkzeug).
    escape = client.get('/flow-icon/..%2F/rspamd.svg', **https)
    assert escape.status_code in (404, 308) and b'<svg' not in escape.get_data(), escape.status_code
    assert all(t['slug'] in PAGES and t['anchor'] in PAGES[t['slug']]['commands'] for t in tiles_all if t['slug'])
    assert [(t['value'], t['note']) for t in tiles_all if t['label'] == 'Queues'] == [('0 active, 3 deferred', '0 held')] and 'Postfix 9 · rspamd 4' in tiles_all[0]['note']
    assert 'top virus Eicar' in [t['note'] for t in tiles_all if t['label'] == 'Today'][0] and ('Many mails wait in the queues', 'dash', 'status', {}) in attention_all
    assert chart['summary'] == 'Last hour: 60 mails, 1 spam, 1 viruses; most in one minute: 2.' and chart['svg'].count('<rect') == 43, chart
    # A notice without page and card no longer takes the dashboard down (CI, 2026-11-13): it opens the status card.
    _tiles, short_attention, _chart, _picture = dashboard({'status': (True, {**outputs.get('status', {}), 'system_notices': [['Short notice']]}),
                                                           'dash-stats': (True, stats), 'flow-status': (True, flow)})
    assert ('Short notice', 'dash', 'status', {}) in short_attention, short_attention
    # The choices of a wizard: each on its own line (they ran into each other as one paragraph, 2026-11-13).
    assert '.wizchecks .wizcheck{display:block' in MAIN
    # The yellow bar (no 2FA, firewall not confirmed) sticks below the bar with the view switch and the user menu, never over it.
    assert '.pending{position:sticky;top:var(--viewbar-h,46px);z-index:4' in PAGE and '.viewbar{position:sticky;top:0;z-index:5' in PAGE
    assert load_extra()['disks'][0]['mount'] == '/' and len(load_extra()['load']) == 3
    assert all(slug in PAGES and anchor in PAGES[slug]['commands'] for _text, slug, anchor, _query in attention_all)
    # UI-LINK: every target of a notice of efactl, as the dashboard links it, opens a page with that card (its anchor), for a
    # card of the standard view and for one only the expert view shows; the link names page and card; a domain is filled in.
    import html as html_links
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'sbin', 'efactl'), encoding='utf-8') as f:
        targets = sorted(set(re_test.findall(r"_notice_at\('([a-z]+)', '([a-z0-9-]+)'", f.read())))
    assert len(targets) >= 20 and ('domset', 'application-set') in targets and all(anchor in PAGES[card_page(slug, anchor)]['commands'] for slug, anchor in targets), targets
    saved_notices = (dict(outputs['schema']), dict(outputs['status']))
    with client.session_transaction(**https) as sess:
        view_links = sess.get('view')
    seen_views = set()
    for writes in (True, False):
        for slug, anchor in (target for target in targets if target[1] not in saved_notices[0]):
            outputs['schema'][anchor] = {'title': f'{anchor}: the card', 'writes': writes,
                                         'args': [{'name': 'domain', 'label': 'Domain', 'required': False}] if anchor == 'application-set' else []}
        outputs['status'] = {**saved_notices[1], 'system_notices': [[f'notice {anchor}', slug, anchor, {'domain': 'b.example'}] if anchor == 'application-set'
                                                                    else [f'notice {anchor}', slug, anchor] for slug, anchor in targets]}
        with client.session_transaction(**https) as sess:
            sess['view'] = 'standard'
        dash_notices = client.get('/', **https).get_data(as_text=True)
        for slug, anchor in targets:
            slug = card_page(slug, anchor)  # efactl names the page of before for a card that moved (6.0.0.6.x menu)
            # 6.0.0.6.x UX: a button with the card, its title names the page and the card.
            found = re_test.search(re_test.escape(f'notice {anchor}</span>') + r'<a class="btn s" href="([^"]+)" title="([^"]+)"><span class="sr">[^<]*</span>([^<]+) &rsaquo;</a>', dash_notices)
            assert found, (anchor, 'no link')
            href = html_links.unescape(found.group(1))
            card_title = html_links.escape(outputs['schema'][anchor]['title'].split(':')[0])
            assert found.group(2) == f"{html_links.escape(PAGES[slug]['title'])} &rarr; {card_title}" and found.group(3) == card_title, found.groups()
            section = next(section for section in PAGES[slug]['sections'] if anchor in section[1])
            expert_only = card_level(anchor, outputs['schema'][anchor], section, slug) != 'standard'
            assert href.startswith(f'/p/{slug}') and href.endswith('#' + anchor) and ('view=expert' in href) == expert_only, href
            seen_views.add(expert_only)
            with client.session_transaction(**https) as sess:
                sess['view'] = 'standard'
            shown = client.get(href.split('#')[0], **https).get_data(as_text=True)
            assert f'id="{anchor}"' in shown, (slug, anchor, writes, href)
            if anchor == 'application-set':
                assert 'domain=b.example' in href and 'value="b.example"' in shown, href
    assert seen_views == {True, False}, 'cards of both views were linked'
    # Hans 2026-11-15: each notice can be confirmed or hidden, in place (stay.js); a confirmed one is away until its text changes,
    # a hidden one also when only a number changes; the list below shows them again. Stopped services have no buttons.
    outputs['schema'], outputs['status'] = dict(saved_notices[0]), dict(saved_notices[1])
    outputs['schema']['notice-ack'] = {'title': 'Dashboard: confirm or hide a notice', 'writes': True,
                                     'args': [{'name': name, 'label': name} for name in ('action', 'text', 'slug', 'anchor', 'key')]}
    lacking = ['a.example lacks DMARC', 'domset', 'domain-check-status']
    outputs['status'] = {**saved_notices[1], 'down': ['rspamd'], 'system_notices': [lacking, ['3 senders on the allow list', 'flow', 'transport-set']], 'notice_acks': []}
    dash_ack = client.get('/', **https).get_data(as_text=True)
    assert dash_ack.count('name="text" value="a.example lacks DMARC"') == 2 and dash_ack.count('name="text" value="3 senders on the allow list"') == 2 \
        and '<div id="notices">' in dash_ack
    assert 'rspamd is down</span><a' in dash_ack and 'rspamd is down</span><span class="att-do">' not in dash_ack, 'a stopped service has no buttons'
    assert 'stay.js' in dash_ack and client.get('/stay.js', **https).mimetype == 'text/javascript'
    assert notice_keys('x', 'a', 'b') == notice_keys('x', 'a', 'b') and notice_keys('3 x', 'a', 'b')[1] == notice_keys('4 x', 'a', 'b')[1]
    exact = notice_keys(*lacking)[0]
    allow_kind = notice_keys('7 senders on the allow list', 'flow', 'transport-set')[1]
    outputs['status']['notice_acks'] = [[lacking[0], 'domset', 'domain-check-status', exact, 'confirmed', '2026-12-15'],
                                        ['7 senders on the allow list', 'flow', 'transport-set', allow_kind, 'hidden', '']]
    dash_ack = client.get('/', **https).get_data(as_text=True)
    shown_part = dash_ack.split('att-done')[0]
    assert 'a.example lacks DMARC' not in shown_part and 'senders on the allow list' not in shown_part, 'confirmed and hidden ones are away'
    assert 'Confirmed or hidden notices' in dash_ack and dash_ack.count('name="action" value="show"') == 2 and 'confirmed until 2026-12-15' in dash_ack
    outputs['status']['system_notices'] = [['b.example lacks DMARC', 'domset', 'domain-check-status']]
    assert 'b.example lacks DMARC</span>' in client.get('/', **https).get_data(as_text=True), 'another text comes back'
    before_ack = len(calls)
    answer = client.post('/run/notice-ack', data={'csrf': 'token', 'json': '1', 'action': 'confirm', 'text': lacking[0], 'slug': 'domset', 'anchor': 'domain-check-status'}, **https)
    assert answer.get_json() == {'ok': True, 'error': None, 'note': None}, answer.get_data(as_text=True)
    assert ('notice-ack', '--action=confirm', f'--text={lacking[0]}', '--slug=domset', '--anchor=domain-check-status', '--key=') in calls[before_ack:], calls[before_ack:]
    failing.append("rbl-set")
    refused = client.post('/run/rbl-set', data={'csrf': 'token', 'json': '1', 'id': '1', 'mode': 'on'}, **https).get_json()
    failing.remove("rbl-set")
    assert refused == {'ok': False, 'error': 'rbl-set failed', 'note': None}, refused
    outputs['schema'], outputs['status'] = saved_notices
    outputs['schema'], outputs['status'] = saved_notices
    with client.session_transaction(**https) as sess:
        sess.pop('view', None) if view_links is None else sess.update(view=view_links)
    assert '<footer>' in dash and 'Third-party notices' in dash
    import tempfile as tempfile_links
    global CONTENT_FILE, link_verdict
    saved_links = (CONTENT_FILE, link_verdict)
    CONTENT_FILE = tempfile_links.mkstemp()[1]
    with open(CONTENT_FILE, 'w') as f:
        json.dump({'links': {'key': '6b' * 32, 'continue': False}}, f)
    good, bad = efa_links.link_token('https://shop.example/a', b'k' * 32), efa_links.link_token('https://evil.example/', b'k' * 32)
    link_verdict = lambda url, now=None: None if 'down' in url else (['DBL_SPAM'] if 'evil' in url else [])
    assert client.get('/l/' + good).headers['Location'] == 'https://shop.example/a'
    warning = client.get('/l/' + bad).get_data(as_text=True)
    assert 'DBL_SPAM' in warning and 'href="https://evil.example/"' not in warning and client.get('/l/' + good[:-3] + 'AAA').status_code == 404
    down = efa_links.link_token('https://down.example/', b'k' * 32)
    page = client.get('/l/' + down).get_data(as_text=True)
    assert 'could not be checked' in page and 'href="https://down.example/"' in page
    for mode, expected in (('follow', 302), ('block', 200)):
        with open(CONTENT_FILE, 'w') as f:
            json.dump({'links': {'key': '6b' * 32, 'unchecked': mode}}, f)
        reply = client.get('/l/' + down)
        assert reply.status_code == expected and (mode == 'follow' or 'href="https://down.example/"' not in reply.get_data(as_text=True)), mode
    os.remove(CONTENT_FILE)
    CONTENT_FILE, link_verdict = saved_links
    german = client.get('/', headers={'Accept-Language': 'de-AT,de;q=0.9'}, **https).get_data(as_text=True)
    assert 'Mailsystem' in german and 'Hinweise zu Fremdsoftware' in german and 'Braucht Aufmerksamkeit' in german, 'German interface'
    import tempfile
    global STRICT_FILE
    saved_strict_file, STRICT_FILE = STRICT_FILE, tempfile.mkstemp()[1]
    with open(STRICT_FILE, 'w') as f:
        f.write('{"on": true}')
    calls_before = len(calls)
    client.get('/p/log?sender=a@b.example&password=x', **https)
    notes = [call for call in calls[calls_before:] if call[0] == 'audit-note']
    assert len(notes) == 1 and '--action=request:GET /p/log' in notes[0] and '--result=200' in notes[0], notes
    assert '"sender": "a@b.example"' in notes[0][2] and '"password": "***"' in notes[0][2] and 'x"' not in notes[0][2], notes
    assert strict_object('/p/x', {'token': 'abc', 'q': 'y'}) == '/p/x {"q": "y", "token": "***"}'
    os.remove(STRICT_FILE)
    STRICT_FILE = saved_strict_file
    strict_cache.update(mtime=None, on=False)
    assert 'service:rspamd is down' in dash and 'no ED25519 key' in dash and 'European Union' in dash

    # The REST API: no token, a wrong one, then a good one for a limited user.
    assert client.get('/api/v1/status', **https).status_code == 401
    failing.append('token-check')
    assert client.get('/api/v1/status', headers={'Authorization': 'Bearer wrong'}, **https).status_code == 401
    failing.remove('token-check')
    login_failures.clear()
    # Re-auth counts as failed logins: after five wrong passwords even the right one waits.
    failing.append('user-verify')
    with app.test_request_context('/', environ_base={'REMOTE_ADDR': '198.51.100.77'}):
        session['user'] = 'helper'
        assert not any([reauth_ok({'reauth': 'wrong'}) for _ in range(MAX_LOGIN_FAILURES)])
        failing.remove('user-verify')
        assert not reauth_ok({'reauth': 'right'}) and login_failures['198.51.100.77'][0] == MAX_LOGIN_FAILURES
    login_failures.clear()
    # 5r: the code of the second factor goes with the password as the second secret; a role that asks for 2FA sets it up first.
    with app.test_request_context('/', environ_base={'REMOTE_ADDR': '198.51.100.78'}):
        session['user'] = 'helper'
        stdin_seen.clear()
        assert reauth_ok({'reauth': 'right', 'reauth_code': '123456'}) and stdin_seen[-1] == 'right\n123456\n'
    login_failures.clear()
    with client.session_transaction(**https) as sess:
        sess.update(totp_setup=True)
    blocked = client.get('/p/dkim', **https)
    assert blocked.status_code == 302 and blocked.headers['Location'].endswith('/p/account#totp-setup')
    assert client.get('/p/account', **https).status_code == 200
    outputs['schema']['totp-setup'] = {'title': '2FA: set up the app', 'writes': True, 'args': []}
    outputs['totp-setup'] = {'secret': 'ABCD EFGH', 'otpauth': 'otpauth://totp/x', 'qr_svg': '<svg id="qr"></svg>'}
    setup_page = client.post('/run/totp-setup', data={'csrf': 'token'}, **https).get_data(as_text=True)
    assert '<svg id="qr"></svg>' in setup_page and 'ABCD EFGH' in setup_page and '/p/account#totp-setup' in setup_page
    assert 'action="/run/totp-confirm"' in setup_page and 'name="code"' in setup_page and 'name="csrf"' in setup_page, 'the first code asked on the same page'
    with client.session_transaction(**https) as sess:
        sess.pop('totp_setup', None)
    # ACC-1: My account top right for every login; a login without 2FA sees the warning on the dashboard only; the own re-auth
    # of efactl gets password and code first, and a wrong one counts as a failed login.
    outputs['schema']['password-change'] = {'title': 'My account: password', 'writes': True, 'args': [
        {'name': 'reauth', 'label': 'Your password', 'secret': True}, {'name': 'reauth_code', 'label': 'Code', 'secret': True},
        {'name': 'password', 'label': 'New', 'secret': True}, {'name': 'password2', 'label': 'Again', 'secret': True}]}
    shown_users = client.get('/p/account', **https)
    assert 'class="account"' in shown_users.get_data(as_text=True), (shown_users.status_code, shown_users.headers.get('Location'), shown_users.get_data(as_text=True)[:300])
    # 6.0.0.6: the top right shows who works, with its role, My account and the one Log out.
    shown = shown_users.get_data(as_text=True)
    bar = shown[shown.index('<div class="viewbar">'):shown.index('</details>', shown.index('<div class="viewbar">'))]
    assert 'class="usermenu"' in bar and 'action="/logout"' in bar and 'href="/p/account"' in bar, bar
    assert f'<a class="feature" target="_blank" rel="noopener noreferrer" href="{FEATURE_URL}">' in bar and '?' not in FEATURE_URL.split('template=')[1], 'the feature form in the user menu, no data of the host'
    assert FEATURE_URL not in shown[shown.index('<footer>'):] and all(FEATURE_URL not in template for template in (LOGIN, FAILED, LINK_PAGE, MAIL_PAGE)), 'only in the user menu'
    assert 'action="/logout"' not in shown[shown.index('<aside>'):shown.index('</aside>')], 'one Log out, at the top right'
    with app.test_request_context():
        session['user'], session['role'] = '<x>', 'helpdesk'
        assert account_view() == {'login': '<x>', 'role': 'Helpdesk'}
        session.pop('user')
        assert account_view()['login'] == 'admin' and account_view()['role'] == 'Main admin'
    with client.session_transaction(**https) as sess:
        sess['no_2fa'] = True
    assert 'Set up 2FA' in client.get('/p/dash', **https).get_data(as_text=True)
    assert 'Set up 2FA' not in client.get('/p/account', **https).get_data(as_text=True)
    login_failures.clear()
    plain = efactl
    efactl = lambda *a, secrets_in=None, who=None: (False, {'error': REAUTH_FAILED}) if a[0] == 'password-change' else plain(*a, secrets_in=secrets_in, who=who)
    client.post('/run/password-change', data={'csrf': 'token', 'reauth': 'wrong', 'reauth_code': '', 'password': 'x', 'password2': 'x'}, **https)
    assert sum(count for count, _since in login_failures.values()) == 1, 'a wrong password of the own re-auth counts as a failed login'
    efactl = plain
    login_failures.clear()
    stdin_seen.clear()
    client.post('/run/password-change', data={'csrf': 'token', 'reauth': 'right', 'reauth_code': '123456', 'password': 'New', 'password2': 'New'}, **https)
    assert stdin_seen[-1] == 'right\n123456\nNew\nNew\n', stdin_seen
    assert not login_failures
    outputs['schema']['totp-confirm'] = {'title': '2FA: switch on', 'writes': True, 'args': [{'name': 'code', 'label': 'Code'}]}
    client.post('/run/totp-confirm', data={'csrf': 'token', 'code': '123456'}, **https)
    with client.session_transaction(**https) as sess:
        assert 'no_2fa' not in sess, 'with 2FA on the warning goes'
    # 6.0.0.5: Re-Setup shows the real values, compares first and applies only with the password; guided to manual asks it anew.
    outputs['setup-variant-status'] = {'variant': 'guided', 'eulink': 'yes', 'frameworks': 'nis2', 'note': ''}
    outputs['resetup'] = {'compare': [['variant', 'guided', 'manual']], 'raised': [['tls_profile', 'rfc9325', 'bsi']], 'notes': []}
    page_text = client.get('/resetup', **https).get_data(as_text=True)
    assert 'name="notice"' in page_text and 'value="guided" required checked' in page_text and 'value="nis2" checked' in page_text
    assert 'Please confirm' in client.post('/resetup', data={'csrf': 'token', 'variant': 'manual', 'eulink': 'yes'}, **https).get_data(as_text=True)
    compared = client.post('/resetup', data={'csrf': 'token', 'notice': 'yes', 'variant': 'manual', 'eulink': 'yes'}, **https).get_data(as_text=True)
    assert 'name="apply"' in compared and 'rfc9325' in compared and calls[-1][0] == 'resetup' and '--apply=yes' not in calls[-1]
    assert calls[-1][3].startswith('--notice=' + efa_setup.notice_digest(lambda text: text) + '/')
    with client.session_transaction(**https) as sess:
        sess['reauth'] = time.time()
    refused = client.post('/resetup', data={'csrf': 'token', 'notice': 'yes', 'variant': 'manual', 'eulink': 'yes', 'apply': 'yes'}, **https)
    assert 'Wrong password' in refused.get_data(as_text=True) and '--apply=yes' not in calls[-1], 'guided to manual: the password anew'
    assert 'Tick the box' in client.post('/resetup', data={'csrf': 'token', 'notice': 'yes', 'variant': 'guided', 'eulink': 'no', 'noeu': 'yes',
                                                            'phrase': 'x'}, **https).get_data(as_text=True)
    outputs['setup-variant-status']['variant'] = 'manual'
    with client.session_transaction(**https) as sess:
        sess['reauth'] = time.time()
    done = client.post('/resetup', data={'csrf': 'token', 'notice': 'yes', 'variant': 'guided', 'eulink': 'no', 'noeu': 'yes', 'phrase': 'auf eigenes Risiko',
                                         'frameworks': ['nis2', 'x'], 'apply': 'yes'}, **https).get_data(as_text=True)
    assert '--apply=yes' in calls[-1] and '--frameworks=nis2' in calls[-1] and [arg for arg in calls[-1] if arg.startswith('--noeu=')] and 'bsi' in done
    with app.test_request_context('/'):
        globals()['SETUP_VARIANT_FILE'] = legal_tmp + '/setup-variant.json'
        assert not eu_locked()
        with open(SETUP_VARIANT_FILE, 'w') as f:
            json.dump({'variant': 'manual', 'eulink': 'yes'}, f)
        assert eu_locked()
    outputs['token-check'] = {'username': 'helper'}
    bearer = {'Authorization': 'Bearer good'}
    assert client.get('/api/v1/status', headers=bearer, **https).get_json()['status'] == outputs['status']['status']
    calls_before = len(calls)
    assert client.get('/api/v1/status', headers=bearer, **https).status_code == 200
    assert not [call for call in calls[calls_before:] if call[0] == 'token-check'], 'the token check is remembered'
    assert client.post('/api/v1/status', headers=bearer, **https).status_code == 405
    assert client.get('/api/v1/nope', headers=bearer, **https).status_code == 404
    assert client.get('/api/v1/token-check', headers=bearer, **https).status_code == 404
    assert client.post('/api/v1/greylisting-set', headers=bearer, json={'mode': 1}, **https).status_code == 400
    assert client.post('/api/v1/greylisting-set', headers=bearer, json={'mode': 'on'}, **https).status_code == 200
    assert ('greylisting-set', '--mode=on') in calls
    assert 'status' in client.get('/api/v1/schema', headers=bearer, **https).get_json()
    assert client.get('/metrics', headers=bearer, **https).status_code == 403
    outputs['schema']['metrics'] = {'title': 'Values', 'args': [], 'writes': False}
    outputs['metrics'] = {'text': 'efa_up 1\n'}
    scraped = client.get('/metrics', headers=bearer, **https)
    assert scraped.get_data(as_text=True) == 'efa_up 1\n' and scraped.mimetype == 'text/plain'
    assert client.get('/metrics', **https).status_code == 401
    token_cache.clear()
    stdin_seen.clear()
    # A limited login: no backup or rspamd, and only pages it has commands for.
    with client.session_transaction(**https) as sess:
        sess.update(role='helpdesk', user='helper')
    assert client.get('/export/dkim', **https).status_code == 403
    outputs['schema-saved'] = outputs['schema']
    outputs['schema'] = {name: outputs['schema'][name] for name in ('status', 'settings', 'quarantine-list')}
    assert client.get('/p/spam', **https).status_code == 403
    limited = client.get('/p/quar', **https).get_data(as_text=True)
    assert '/p/quar' in limited and '/p/spam' not in limited
    outputs['schema'] = outputs.pop('schema-saved')
    with client.session_transaction(**https) as sess:
        sess.update(role='user', user='plain')
    assert client.get('/', **https).status_code == 302
    with client.session_transaction(**https) as sess:
        sess.update(role='super')
        sess.pop('user')
    # An unticked switch posts only the hidden off, a ticked one posts on first.
    assert 'Root can log in through SSH' in client.get('/p/dash', **https).get_data(as_text=True)
    security = client.get('/p/sec', **https).get_data(as_text=True)
    assert 'Root can log in through SSH' in security and 'efaadmin' in security and '<th>bob</th><td>no full sudo rights</td>' in security
    # The pulldown shows what sshd takes now, not its first choice, and says so; the confirmation stays empty.
    # 6.0.0.8: off is the only choice left; the current value (on) is still said.
    assert '<option value="on"' not in security and '<option value="key-only"' not in security and '<option value="off"' in security
    assert 'id="ssh-root-set-confirm" name="confirm" value="yes" required>' in security
    outputs['message-search'] = {'csv': 'ts,qid\n', 'rows': 0}
    download = client.post('/run/message-search', data={'csrf': 'token', 'format': 'csv'}, **https)
    assert download.mimetype == 'text/csv' and 'attachment' in download.headers['Content-Disposition']
    saved_search = outputs.get('message-search')
    outputs['message-search'] = {'json': '[{"id": 1}]', 'rows': 1}
    as_json = client.post('/run/message-search', data={'csrf': 'token', 'format': 'json'}, **https)
    assert as_json.mimetype == 'application/json' and 'messages.json' in as_json.headers['Content-Disposition'] and as_json.get_json() == [{'id': 1}]
    outputs.pop('message-search') if saved_search is None else outputs.update({'message-search': saved_search})
    outputs['message-search'] = {'mails': []}
    # Single sign-on: a wrong state goes nowhere, the right one logs in with the role from efactl.
    sso_client = app.test_client()
    outputs['oidc-status'] = {'oidc': True}
    assert 'single sign-on' in sso_client.get('/login', **https).get_data(as_text=True)
    outputs['oidc-start'] = {'url': 'https://idp.example/auth?x=1', 'state': 'st', 'nonce': 'no', 'verifier': 've'}
    assert sso_client.get('/login/oidc', **https).headers['Location'] == 'https://idp.example/auth?x=1'
    wrong = sso_client.get('/login/oidc/callback?code=c&state=wrong', **https)
    assert 'url=/login' in wrong.get_data(as_text=True) and 'The login could not be finished' in sso_client.get('/login', **https).get_data(as_text=True)
    assert sso_client.get('/p/dash', **https).status_code == 302
    started = sso_client.get('/login/oidc', **https)
    assert 'SameSite=Lax' in started.headers['Set-Cookie'] and 'Secure' in started.headers['Set-Cookie'] and 'HttpOnly' in started.headers['Set-Cookie']
    assert 'evil' not in client.get('/login?sso_error=evil', **https).get_data(as_text=True)
    outputs['oidc-finish'] = {'username': 'anna', 'role': 'helpdesk'}
    finished = sso_client.get('/login/oidc/callback?code=c&state=st', **https)
    assert finished.status_code == 200 and 'url=/' in finished.get_data(as_text=True), 'a redirect would lose the Strict cookie'
    assert ('oidc-finish', '--code=c', '--nonce=no', '--verifier=ve', '--tenant=') in calls
    with sso_client.session_transaction(**https) as sess:
        assert sess['user'] == 'anna' and sess['role'] == 'helpdesk'
    tampered = app.test_client()
    tampered.get('/login/oidc/callback?code=c&state=st', headers={'Cookie': 'efa_oidc=forged'}, **https)
    with tampered.session_transaction(**https) as sess:
        assert 'user' not in sess
    outputs['oidc-status'] = {'oidc': False}
    assert 'single sign-on' not in app.test_client().get('/login', **https).get_data(as_text=True)
    # Hans 2026-11-17: a secret field shows whether one is stored (a yes/no of the read command) and a Remove; never the value.
    outputs['schema']['ldap-set'] = {'title': 'LDAP', 'writes': True, 'args': [{'name': 'mode', 'label': 'on or off'},
                                     {'name': 'bind_password', 'label': 'Password of the service account', 'secret': True}]}
    outputs['schema']['secret-remove'] = {'title': 'Remove a stored secret', 'writes': True, 'args': [{'name': 'target', 'label': 'target'}]}
    outputs['schema']['ldap-status'] = {'title': 'LDAP', 'writes': False, 'args': []}
    outputs['ldap-status'] = {'ldap': False, 'bind_password_stored': True}
    shown = client.get('/p/' + page_of('ldap-set'), **https).get_data(as_text=True)
    shown = shown[shown.index('id="ldap-set-bind_password"'):][:900]
    assert '>stored</span>' in shown and 'formaction="/run/secret-remove"' in shown and 'value="ldap-set bind_password"' in shown, shown
    outputs['ldap-status'] = {'ldap': False, 'bind_password_stored': False}
    shown = client.get('/p/' + page_of('ldap-set'), **https).get_data(as_text=True)
    shown = shown[shown.index('id="ldap-set-bind_password"'):][:900]
    assert '>not set</span>' in shown and 'secret-remove' not in shown
    with app.test_request_context('/run/secret-remove', method='POST', data={'target': 'ldap-set bind_password'}):
        assert page_of('secret-remove') == page_of('ldap-set'), 'back to the page of the setting'
    outputs['schema'].pop('ldap-set')
    outputs.pop('ldap-status')
    outputs['schema']['report-show'] = {'title': 'Report', 'args': [{'name': 'period', 'label': 'day or week'}, {'name': 'format', 'label': 'html'}], 'writes': False}
    outputs['report-show'] = {'html': '<h1>Report</h1>'}
    printable = client.post('/run/report-show', data={'csrf': 'token', 'period': 'week', 'format': 'html'}, **https)
    assert printable.mimetype == 'text/html' and printable.get_data(as_text=True) == '<h1>Report</h1>'
    assert ('report-show', '--period=week', '--format=html') in calls
    outputs['schema']['mail-history'] = {'title': 'Mail history', 'args': [{'name': 'month', 'label': 'Month'}, {'name': 'format', 'label': 'html'}], 'writes': False}
    outputs['mail-history'] = {'html': '<form><input type="hidden" name="csrf" value="__EFA_CSRF__"></form>'}
    history = client.post('/run/mail-history', data={'csrf': 'token', 'month': '2026-11', 'format': 'html'}, **https)
    assert history.mimetype == 'text/html' and '__EFA_CSRF__' not in history.get_data(as_text=True) and 'value="token"' in history.get_data(as_text=True)
    # A link from a digest asks first. Only the button does it.
    link_client = app.test_client()
    outputs['uq-link-view'] = {'purpose': 'release', 'question': 'Release this mail', 'rcpt': 'a@x.example', 'sender': '<b>s</b>@y.example', 'subject': 'Hi'}
    before = len(calls)
    opened = link_client.get('/q/tok', **https).get_data(as_text=True)
    assert 'Release this mail' in opened and '&lt;b&gt;s' in opened and not [c for c in calls[before:] if c[0] == 'uq-link-use']
    outputs['uq-link-use'] = {'purpose': 'release', 'done': 'Release this mail'}
    assert 'Done: Release this mail' in link_client.post('/q/tok', **https).get_data(as_text=True)
    failing.append('uq-link-view')
    assert 'uq-link-view failed' in link_client.get('/q/bad', **https).get_data(as_text=True)
    failing.remove('uq-link-view')
    outputs['uq-link-use'] = {'purpose': 'login', 'done': 'x', 'username': 'a@x.example', 'role': 'user'}
    # A login link of a digest opens a session only in the user portal (5q), never in the admin interface.
    assert link_client.post('/q/tok', **https).status_code == 404
    with link_client.session_transaction(**https) as sess:
        assert 'user' not in sess
    # 5p: the admin interface refuses addresses outside the list once it is on; a broken file refuses too.
    global WEB_ALLOW_FILE
    tmp_allow = os.path.join(tempfile.mkdtemp(), 'web-allowlist.json')
    saved_allow, WEB_ALLOW_FILE = WEB_ALLOW_FILE, tmp_allow
    assert admin_address_ok('198.51.100.7'), 'no file: all addresses'
    with open(tmp_allow, 'w') as f:
        json.dump({'mode': 'allowed', 'entries': [{'network': '192.0.2.0/24', 'comment': 'office'}]}, f)
    assert admin_address_ok('192.0.2.9') and not admin_address_ok('198.51.100.7') and not admin_address_ok('x')
    assert admin_address_ok('127.0.0.1') and admin_address_ok('::1'), 'the host itself is never refused'
    # A multipart body before a login, or to a page that takes no upload: refused before it is parsed.
    multipart = {'data': b'--b\r\nContent-Disposition: form-data; name="csrf"\r\n\r\nx\r\n--b--\r\n',
                 'content_type': 'multipart/form-data; boundary=b'}
    assert app.test_client().post('/login', **multipart, **https).status_code == 415
    assert app.test_client().post('/backup/upload', **multipart, **https).status_code == 415, 'an upload only after a login'
    assert app.test_client().post('/login', data=b'a=' + b'x' * (MAX_FORM + 1), content_type='application/x-www-form-urlencoded', **https).status_code == 413
    global PROXY_KEY
    saved_key, PROXY_KEY = PROXY_KEY, b'proxy-key-1'
    assert client.get('/p/dash', headers={'X-Real-IP': '198.51.100.7', 'X-Efa-Proxy': 'proxy-key-1'}, **https).status_code == 403
    assert client.get('/p/dash', headers={'X-Real-IP': '192.0.2.9', 'X-Efa-Proxy': 'proxy-key-1'}, **https).status_code == 200
    # The peer from outside (the host itself is always allowed): without the key of nginx its address counts, not the header.
    assert client.get('/p/dash', headers={'X-Real-IP': '192.0.2.9', 'X-Efa-Proxy': 'wrong'}, environ_base={'REMOTE_ADDR': '198.51.100.8'},
                      **https).status_code == 403, 'without the key of nginx the address is the peer, not the one in the header'
    assert client.get('/p/dash', headers={'X-Real-IP': '127.0.0.1', 'X-Efa-Proxy': 'proxy-key-1'}, **https).status_code == 200, 'the host itself'
    PROXY_KEY = saved_key
    with open(tmp_allow, 'w') as f:
        json.dump({'mode': 'all', 'entries': [{'network': '192.0.2.0/24', 'comment': 'office'}]}, f)
    os.utime(tmp_allow, (1, 1))
    assert admin_address_ok('198.51.100.7'), 'switched to all: the list is kept, it does not act'
    WEB_ALLOW_FILE = saved_allow
    stdin_seen.clear()
    outputs['schema'].update({name: {'title': name, 'args': [{'name': 'id'}], 'writes': True} for name in ('uq-release', 'uq-request', 'uq-show', 'uq-sender')})
    held = client.get('/p/held', **https).get_data(as_text=True)
    assert 'a@x.example' in held and '&lt;b&gt;s@y.example' in held and 'virus' in held and 'asked' in held and 'uq-release' in held
    lists = client.get('/p/rbl', **https).get_data(as_text=True)
    # Hans 2026-11-15: the switches and the terms of the lists post in place, the page does not jump to the top.
    assert 'data-stay="rbl-show"' in lists and 'data-done=' in lists and 'id="rbl-show"' in lists
    # Links out of eFa-next, the rspamd interface among them, open in a window of their own; links inside eFa-next do not.
    outputs['settings'], kept_settings = {**(outputs.get('settings') or {}), 'rspamd_sso': 'read-only', 'rspamd_sso_until': '09:30'}, outputs.get('settings')
    pills_seen = set()
    for slug in PAGES:
        html = client.get(f'/p/{slug}', **https).get_data(as_text=True)
        # UI-PILL: no plain text link like on a 1990s page: every <a> is a button, a pill, a tile or a menu entry (the footer: pills).
        bare = [tag for tag in re.findall(r'<a\b[^>]*>', html.split('<footer>')[0]) if ' class=' not in tag and 'class="' not in tag]
        assert not bare, (slug, 'plain link', bare[:3])
        # 6.0.0.6: every field keeps its label in span.lb and, where efa_help.FIELD has a text, its (i), as a pill switch or group too.
        for field_id in re.findall(r'<label for="([a-z0-9_-]+)"(?: id="[^"]+")?>', html):
            name = next((n for n in sorted(outputs['schema'], key=len, reverse=True) if field_id.startswith(n + '-')), None)
            arg = next((a for a in (outputs['schema'][name].get('args', []) if name else []) if a['name'] == field_id[len(name) + 1:]), None)
            if not arg or arg.get('kind') == 'confirm':
                continue
            assert re.search(r'<span class="lb"><label for="' + re.escape(field_id) + '"', html), (slug, field_id, 'label without span.lb')
            if efa_help.FIELD.get(name, {}).get(arg['name']):
                assert f'popovertarget="i-{field_id}"' in html, (slug, field_id, 'help without its (i)')
            pills_seen.update(kind for kind, mark in (('group', f'role="radiogroup" aria-labelledby="{field_id}-l"'),
                                                      ('switch', f'role="switch" id="{field_id}"')) if mark in html)
        for tag in re.findall(r'<a [^>]*>', html):
            href = re.search(r'href="([^"]*)"', tag)
            if href and (href.group(1).startswith(('http://', 'https://', '/rspamd'))):
                assert 'target="_blank"' in tag and 'rel="noopener noreferrer"' in tag, (slug, tag)
    assert 'href="/rspamd-open" target="_blank" rel="noopener noreferrer"' in client.get('/p/dash', **https).get_data(as_text=True)
    outputs['settings'] = kept_settings
    assert pills_seen == {'group', 'switch'}, ('the label and help check saw no pill switch or group', pills_seen)
    assert '<a class="chip" href="https://a.example/?x=1&amp;y=2" target="_blank" rel="noopener noreferrer">Website</a>' in lists
    # SEC-STD: the last check, each standard with its result and the open findings.
    outputs['schema']['standards-show'] = {'title': 'Security standards: the last check', 'args': [], 'writes': False}
    outputs['standards-show'] = {'checked': '2026-11-11 10:00:00', 'selected': ['bsi-02102-2'], 'summary': {'fulfilled': 1, 'over': 0, 'needs': 0, 'not': 1},
                                 'standards': {'bsi-02102-2': {'title': 'BSI TR-02102-2 (TLS)', 'version': '2026-01', 'verified': True, 'status': 'not',
                                                               'rows': [{'setting': 'web', 'status': 'not', 'now': 'X25519', 'wanted': 'not X25519', 'why': 'table 10'}]},
                                               'cis-el': {'title': 'CIS', 'version': '2.0', 'verified': False, 'status': 'fulfilled', 'rows': []}}}
    shown_std = client.get('/p/standards', **https).get_data(as_text=True)
    assert 'BSI TR-02102-2 (TLS)' in shown_std and 'not fulfilled' in shown_std and 'not verified against the current text' in shown_std and 'nothing open' in shown_std
    assert 'javascript:alert' not in lists and lists.count('>Website</a>') == 1
    # UI-RBL: the switch shows the state in effect; off with unconfirmed terms opens them with the tick box, the DQS key in its row.
    assert 'role="switch" aria-checked="true" aria-label="None"' in lists and '>On</button>' in lists
    assert '<details class="rblterms"><summary class="switch" role="switch" aria-checked="false" aria-label="Spamhaus ZEN">' in lists
    # The DQS key: one field, in its row (the card of rbl-set names it too, in its help).
    assert 'name="accept_terms" value="yes" required' in lists and lists.count('class="dqs"') == 1 and 'https://www.spamhaus.org/x' in lists
    # The DQS key: not set, so the chip says the free public mirrors are asked; no Remove without a key.
    assert 'not set (free public mirrors)' in lists and 'value="rbl-set key' not in lists
    assert '>Turn on</button>' not in lists.split('<details')[0], 'no action as a label: the state'
    # UI-CLAM: the switch shows the value in effect; terms first, with the link and the tick box; the ID field, never its value.
    outputs['schema']['clam-source-status'] = {'title': 'More ClamAV signatures', 'args': [], 'writes': False}
    outputs['schema']['clam-source-set'] = {'title': 'More ClamAV signatures: a source on or off', 'writes': True, 'args': [
        {'name': 'source', 'label': 'Source', 'required': True}, {'name': 'mode', 'label': 'On or off', 'required': True},
        {'name': 'id', 'label': 'Account ID (SecuriteInfo)', 'required': False, 'secret': True},
        {'name': 'accept_terms', 'label': 'I have read and accept the terms of this source: type yes', 'required': False}]}
    outputs['clam-source-status'] = {'sources': [
        {'source': 'urlhaus', 'name': 'URLhaus (abuse.ch, Switzerland)', 'terms': 'abuse.ch, free', 'active': True, 'files': 'urlhaus.ndb',
         'accepted': {'by': 'admin', 'at': '2026-11-11 10:00'}, 'terms_accepted': True, 'terms_url': 'https://abuse.ch/terms-of-use/', 'needs_id': False, 'id_set': False},
        {'source': 'interserver', 'name': 'InterServer (USA)', 'terms': 'InterServer, free', 'active': False, 'files': 'shell.ldb',
         'accepted': None, 'terms_accepted': False, 'terms_url': '', 'needs_id': False, 'id_set': False},
        {'source': 'securiteinfo', 'name': 'SecuriteInfo (France)', 'terms': 'needs an ID', 'active': False, 'files': 'securiteinfo.hdb',
         'accepted': {'by': 'admin', 'at': '2026-11-11 10:01'}, 'terms_accepted': True, 'terms_url': 'https://www.securiteinfo.com/legal/x', 'needs_id': True, 'id_set': True}]}
    clam = client.get('/p/files', **https).get_data(as_text=True)
    clam = clam[clam.index('id="clam-source-status"'):]
    clam = clam[:clam.index('</table>')]
    assert 'role="switch" aria-checked="true" aria-label="URLhaus (abuse.ch, Switzerland)"' in clam and clam.count('name="csrf"') >= 4
    assert '<details class="rblterms"><summary class="switch" role="switch" aria-checked="false" aria-label="InterServer (USA)">' in clam
    assert 'no published terms' in clam and 'name="accept_terms" value="yes" required' in clam and 'href="https://abuse.ch/terms-of-use/"' in clam
    assert 'aria-label="SecuriteInfo (France)"' in clam and 'type="password" name="id"' in clam and 'empty keeps it' in clam
    # A stored account ID: a chip, and Remove while the source is off (it posts to secret-remove); never the ID itself.
    assert '>stored</span>' in clam and 'formaction="/run/secret-remove"' in clam and 'value="clam-source-set id securiteinfo"' in clam
    assert 'Save and turn on' in clam and 'class="clam stack"' in clam and 'action="/run/clam-source-set"' in clam
    assert 'id="clam-source-set"' not in client.get('/p/files', **https).get_data(as_text=True), 'no second form: the rows have it'
    outputs['clam-source-status']['sources'][0]['files'] = ['interserver256.hdb', 'interservertopline.db']
    kept_clam_set = outputs['schema'].pop('clam-source-set')
    readonly = client.get('/p/files', **https).get_data(as_text=True)
    readonly = readonly[readonly.index('id="clam-source-status"'):]
    readonly = readonly[:readonly.index('</table>')]
    assert 'action="/run/clam-source-set"' not in readonly and 'role="switch"' not in readonly and 'name="id"' not in readonly
    assert '<span class="switch on"><span class="knob" aria-hidden="true"></span>On</span>' in readonly
    assert '<span class="file">interserver256.hdb</span><span class="file">interservertopline.db</span>' in readonly
    outputs['schema']['clam-source-set'] = kept_clam_set
    # 6.0.0.6: the tier in effect and how many URLs are stored, never a URL; the pasted lines go to efactl on stdin in base64.
    outputs['schema']['clam-securiteinfo-set'] = {'title': 'More ClamAV signatures: account tier and URLs of SecuriteInfo', 'writes': True, 'args': [
        {'name': 'tier', 'label': 'SecuriteInfo account tier', 'required': True},
        {'name': 'urls', 'label': 'DatabaseCustomURL lines of SecuriteInfo, empty keeps them', 'required': False, 'secret': True, 'multiline': True},
        {'name': 'delete_urls', 'label': 'Delete the stored URLs: type yes', 'required': False}]}
    outputs['clam-source-status']['sources'][2].update(tier='basic', tiers=[['basic', 'Basic', 30, 300]], urls=3, last_contact='2026-11-11 10:30')
    with client.session_transaction(**https) as sess:
        sess.pop('reauth', None)
    clam = client.get('/p/files', **https).get_data(as_text=True)
    assert 'id="clam-securiteinfo-set"' not in clam, 'no card of its own: the row has the form'
    clam = clam[clam.index('id="clam-source-status"'):]
    clam = clam[:clam.index('</table>')]
    assert 'Account tier in effect: <b>Basic</b>' in clam and 'at most one download every 30 minutes, at most 300 kB/s' in clam, clam
    assert '3 URLs stored' in clam and 'last asked 2026-11-11 10:30' in clam and '<option value="basic" selected>Basic</option>' in clam
    assert 'action="/run/clam-securiteinfo-set"' in clam and 'name="delete_urls" value="yes"' in clam and 'popovertarget="i-clam-si-urls"' in clam
    assert re.search(r'<textarea id="clam-si-urls" name="urls"[^>]*></textarea>', clam) and 'EXAMPLEKEY' not in clam
    assert 'name="reauth"' in clam and 'name="reauth_code"' in clam, 'step-up: password and 2FA code in the row'
    calls_si = len(calls)
    client.post('/run/clam-securiteinfo-set', data={'csrf': 'token', 'tier': 'basic', 'urls': '', 'delete_urls': ''}, **https)
    assert not [call for call in calls[calls_si:] if call[0] == 'clam-securiteinfo-set'], 'no change without the password'
    with client.session_transaction(**https) as sess:
        sess['reauth'] = time.time()
    assert 'reauth-ok' in client.get('/p/files', **https).get_data(as_text=True).split('action="/run/clam-securiteinfo-set"')[1].split('</form>')[0]
    pasted = 'DatabaseCustomURL https://www.securiteinfo.com/get/signatures/EXAMPLEKEY/securiteinfo.hdb\r\nDatabaseCustomURL https://www.securiteinfo.com/get/signatures/EXAMPLEKEY/javascript.ndb'
    client.post('/run/clam-securiteinfo-set', data={'csrf': 'token', 'tier': 'basic', 'urls': pasted, 'delete_urls': ''}, **https)
    sent = [call for call in calls[calls_si:] if call[0] == 'clam-securiteinfo-set']
    assert sent and '--tier=basic' in sent[0] and not any('EXAMPLEKEY' in part for part in sent[0]), sent
    assert base64.b64decode(stdin_seen[-1].strip()).decode() == pasted
    stdin_seen.clear()
    outputs['clam-source-status']['sources'][2].update(urls=0, last_contact='')
    clam = client.get('/p/files', **https).get_data(as_text=True)
    assert 'no URLs stored' in clam and 'name="delete_urls"' not in clam and 'last asked' not in clam
    # On a cluster node: no tier, no URL field, no ID field; "waiting for the master" until the first checked transfer.
    outputs['clam-source-status']['sources'][2].update(cluster='client', waiting=True, received='', active=False)
    node = client.get('/p/files', **https).get_data(as_text=True)
    node = node[node.index('id="clam-source-status"'):]
    node = node[:node.index('</table>')]
    assert 'waiting for the master' in node and 'Account tier and URLs are set on the master.' in node, node
    assert 'name="urls"' not in node and 'name="tier"' not in node and 'type="password" name="id"' not in node
    outputs['clam-source-status']['sources'][2].update(waiting=False, received='2026-11-12 03:00', active=True)
    node = client.get('/p/files', **https).get_data(as_text=True)
    assert 'Signatures from the master, last received 2026-11-12 03:00' in node and 'waiting for the master' not in node
    # The Sanesecurity card of a node: the state as a text, no raw values.
    kept_sane = outputs.get('sanesecurity-status')
    kept_schema = {name: outputs['schema'].get(name) for name in ('sanesecurity-status', 'sanesecurity-set')}
    outputs['schema']['sanesecurity-status'] = {'title': 'Sanesecurity signatures', 'args': [], 'writes': False}
    outputs['schema']['sanesecurity-set'] = {'title': 'Sanesecurity signatures: switch', 'writes': True, 'args': [{'name': 'mode', 'label': 'Sanesecurity signatures: on or off', 'required': True}]}
    outputs['sanesecurity-status'] = {'active': False, 'warnings': ['ClamAV signatures: waiting for the master; this cluster node does not download them itself.']}
    node = client.get('/p/files', **https).get_data(as_text=True)
    node = node[node.index('id="sanesecurity-set"'):]
    node = node[:node.index('class="card"')] if 'class="card"' in node else node
    assert 'ClamAV signatures: waiting for the master; this cluster node does not download them itself.' in node and 'from master' not in node, node[:3000]
    outputs['sanesecurity-status'] = kept_sane
    for name, item in kept_schema.items():
        if item is None:
            outputs['schema'].pop(name, None)
        else:
            outputs['schema'][name] = item
    if kept_sane is None:
        del outputs['sanesecurity-status']
    outputs['clam-source-status']['sources'][2].update(cluster='none', waiting=False, received='')
    del outputs['schema']['clam-securiteinfo-set']
    spam = client.get('/p/spam', **https).get_data(as_text=True)
    assert 'value="7"' in spam and ' checked' in spam and spam.index('value="on"') < spam.index('value="off"')
    client.post('/run/greylisting-set', data={'csrf': 'token', 'mode': ['on', 'off']}, **https)
    assert ('greylisting-set', '--mode=on') in calls
    client.post('/run/greylisting-set', data={'csrf': 'token', 'mode': 'off'}, **https)
    assert ('greylisting-set', '--mode=off') in calls

    flow = client.get('/p/flow', **https).get_data(as_text=True)
    assert 'a.example' in flow and '/run/transport-set' in flow and 'name="action" value="add"' in flow
    # The switch in the head of a card: one click posts the form of the card with only mode changed, the rest as it is now.
    outputs['schema'].update({'attachment-status': {'title': 'Attachments', 'args': [], 'writes': False},
                              'attachment-set': {'title': 'Attachments: settings', 'writes': True,
                                                 'args': [{'name': 'mode', 'label': 'Attachment checks of eFa-next: on or off', 'required': True},
                                                          {'name': 'action', 'label': 'Dangerous endings', 'required': False}]}})
    outputs['attachment-status'] = {'enabled': False, 'action': 'reject', 'endings': [f'e{number}' for number in range(20)]}
    card = client.get('/p/files', **https).get_data(as_text=True).split('id="attachment-set"')[1].split('<div class="card"')[0]
    assert card.count('<form method="post" action="/run/attachment-set" class="toggle" data-stay="@card"') == 1, card
    assert '<input type="hidden" name="mode" value="on">' in card and '<input type="hidden" name="action" value="reject">' in card
    assert '>enabled<' not in card, 'no second line for what the switch shows'
    assert card.count('<span class="chip">') == 20 and 'Show all' in card and '(20)' in card
    outputs['attachment-status']['enabled'] = True
    card = client.get('/p/files', **https).get_data(as_text=True).split('id="attachment-set"')[1].split('<div class="card"')[0]
    assert '<input type="hidden" name="mode" value="off">' in card and 'aria-pressed="true"' in card
    assert switch_arg('x', {'args': [{'name': 'mode', 'label': 'on or off'}, {'name': 'confirm', 'kind': 'confirm', 'label': 'Type yes'}]}) is None
    # Q5b: the hardening report as a PDF download, its name from efactl.
    outputs['schema']['hardening-report'] = {'title': 'Hardening report', 'writes': False, 'args': [{'name': 'format', 'label': 'Format', 'required': False}]}
    outputs['hardening-report'] = {'pdf': base64.b64encode(b'%PDF-1.7 test').decode(), 'name': 'efa-hardening-mx.example-20261107-0010.pdf'}
    sec_page = client.get('/p/sec', **https).get_data(as_text=True)
    assert 'formaction="/hardening.pdf">Download PDF</button>' in sec_page, 'the PDF button next to Show'
    answer = client.post('/hardening.pdf', data={'csrf': 'token'}, **https)
    assert answer.mimetype == 'application/pdf' and answer.data == b'%PDF-1.7 test', answer.status_code
    assert 'filename="efa-hardening-mx.example-20261107-0010.pdf"' in answer.headers['Content-Disposition']
    del outputs['hardening-report']
    dkim = client.get('/p/dkim', **https).get_data(as_text=True)
    assert 'value="2048" checked><span>2048</span>' in dkim and 'value="3072"><span>3072</span>' in dkim and 'value="4096"><span>4096</span>' in dkim
    assert 'copy.js' in dkim and 'data-copy' in dkim and 'id="dkim-create"' in dkim and '>Generate<' in dkim and 'a-sel' in dkim
    # One form, the domain once: the RSA fields go away with Ed25519 only, the Ed25519 field with RSA only (CSS, no script).
    assert dkim.count('id="dkim-create-domain"') == 1 and 'value="both" checked' in dkim and 'class="row rsabox"' in dkim
    assert 'class="row edbox"' in dkim and 'option[value=ed25519]:checked) .rsabox' in dkim and '<span class="pill">none</span>' not in dkim
    assert 'Use DKIM RSA key' in dkim and 'RFC 8617' in dkim and 'd.example' not in dkim.split('/export/dkim?domain=')[0]
    assert '/p/dkim?domain=a.example&amp;selector=a-sel#dkim-remove' in dkim
    assert client.get('/copy.js', **https).mimetype == 'text/javascript'
    assert client.get('/p/dmarcrec', **https).status_code == 301, 'old addresses go to the page they are part of now'
    rec = client.get('/p/dmarcrec', follow_redirects=True, **https).get_data(as_text=True)
    assert 'Privacy: failure reports' in rec and 'name="ruf_ack"' in rec and 'v=DMARC1; p=none' in rec and 'Into form' in rec
    assert 'name="ruf_enable" value="on"><i>' in rec.replace('\n', '') or ' checked' not in rec.split('name="ruf_enable"')[1][:40]
    assert 'pct' not in rec.split('Check an existing')[0].replace('deprecated', '')
    restored = client.get('/p/dmarcrec?domain=d.example&p=reject&ruf_enable=on', follow_redirects=True, **https).get_data(as_text=True)
    assert 'value="d.example"' in restored and 'value="reject" checked' in restored
    senders = client.get('/p/senders', **https).get_data(as_text=True)
    assert 'data-manage="block"' in senders and 'senders.js' in senders and 'Remove selected' in senders
    assert client.get('/senders/data', **https).get_json()['allow'][0]['entry'] == 'a@example.org'
    relay = client.get('/p/relay', follow_redirects=True, **https).get_data(as_text=True)
    assert 'Not active yet' in relay and 'Added: 192.0.2.0/24' in relay and relay.count('/run/relay-networks-remove') == 1
    log = client.get('/p/log', **https).get_data(as_text=True)
    index_url = re.search(r'data-index="([^"]+)"', log).group(1).replace('&amp;', '&')
    suggest = client.get(index_url, **https)
    assert suggest.mimetype == 'application/json' and suggest.headers['Cache-Control'] == 'no-store' and 'role="combobox"' in log, index_url
    assert suggest.get_json()['mail'] is True and any(item['g'] == 'page' for item in suggest.get_json()['items'])
    assert 'id="live-open"' in log and 'live.js' in log and 'Result: all' in log
    assert '<title>eFa-next: open source mail server protection</title>' in log and 'Live log' in log
    live = client.get('/maillog/live?after=5', **https)
    assert live.mimetype == 'application/json' and live.get_json()['mails'][0]['id'] == 7
    assert ('maillog-live', '--after_id=5') in calls and client.get('/live.js', **https).mimetype == 'text/javascript'
    # 6.0.0.6: the mail views. Chips with their menu, the age of each mail, the check and the action as JSON for the toast with undo.
    assert 'mailui.js' in log and "data-texts='" in log and client.get('/mailui.js', **https).mimetype == 'text/javascript' and live.get_json()['now']
    assert ago('2001-01-01 10:00:00') == '2001-01-01' and ago(time.time() - 120) == '2 min' and ago('not a time') == 'not a time'
    outputs['schema'].update({'sender-action': {'title': 'Sender of a mail: allow or block', 'writes': True,
                                                'args': [{'name': key, 'label': key} for key in ('value', 'list', 'action', 'recipients', 'qid', 'confirm')]},
                              'sender-action-check': {'title': 'Sender check', 'writes': False, 'args': [{'name': key, 'label': key} for key in ('value', 'list', 'recipients', 'qid')]},
                              'quarantine-release': {'title': 'Quarantine: deliver', 'writes': True, 'args': [{'name': 'id', 'label': 'Queue ID'}]},
                              'quarantine-show': {'title': 'Quarantine: headers', 'writes': False, 'args': [{'name': 'id', 'label': 'Queue ID'}]}})
    outputs['sender-action-check'] = {'entry': 'x@example.net', 'kind': 'address', 'list': 'block', 'target_text': 'the global block list',
                                      'warnings': ['x@example.net is on the allow list: the new entry clashes with it.']}
    checked = client.post('/senders/check', data={'csrf': 'token', 'value': 'x@example.net', 'list': 'block', 'qid': 'ABC123'}, **https).get_json()
    assert checked['ok'] and checked['result']['warnings'] and ('sender-action-check', '--value=x@example.net', '--list=block', '--recipients=', '--qid=ABC123') in calls
    assert client.post('/senders/check', data={'value': 'x@example.net', 'list': 'block'}, **https).status_code == 403
    outputs['sender-action'] = {'action': 'add', 'entry': 'x@example.net', 'list': 'block', 'target_text': 'the global block list', 'qid': 'ABC123', 'recipients': ''}
    done = client.post('/run/sender-action', data={'csrf': 'token', 'json': '1', 'value': 'x@example.net', 'list': 'block'}, **https).get_json()
    assert done['ok'] and done['result']['entry'] == 'x@example.net', done
    failing.append('sender-action')
    refused = client.post('/run/sender-action', data={'csrf': 'token', 'json': '1', 'value': 'x@example.net', 'list': 'block'}, **https).get_json()
    assert refused == {'ok': False, 'result': None, 'error': 'sender-action failed'}, refused
    failing.remove('sender-action')
    # 6.0.0.6.4: the sender list dialog stays open (Hans 2026-11-15): remove, add and move answer as JSON, no result page.
    outputs['schema'].update({'sender-remove': {'title': 'Remove senders', 'writes': True, 'args': [{'name': 'entries', 'label': 'Entries'}, {'name': 'confirm', 'label': 'Confirm', 'kind': 'confirm'}]},
                              'sender-add': {'title': 'Add senders', 'writes': True, 'args': [{'name': key, 'label': key} for key in ('list', 'entries', 'comment')]},
                              'sender-move': {'title': 'Move a sender', 'writes': True, 'args': [{'name': key, 'label': key} for key in ('entry', 'to')]}})
    outputs['sender-remove'] = {'removed': ['dmarc@example.org', 'b.example']}
    removed = client.post('/run/sender-remove', data={'csrf': 'token', 'json': '1', 'entries': 'dmarc@example.org b.example', 'confirm': 'yes'}, **https)
    assert removed.mimetype == 'application/json' and removed.get_json() == {'ok': True, 'result': {'removed': ['dmarc@example.org', 'b.example']}, 'error': None}, removed.data
    assert ('sender-remove', '--entries=dmarc@example.org b.example', '--confirm=yes') in calls, calls[-3:]
    outputs['sender-add'] = {'added': ['n@example.org'], 'skipped': []}
    assert client.post('/run/sender-add', data={'csrf': 'token', 'json': '1', 'list': 'allow', 'entries': 'n@example.org', 'comment': ''}, **https).get_json()['result']['added'] == ['n@example.org']
    outputs['sender-move'] = {'moved': 'n@example.org', 'to': 'block'}
    assert client.post('/run/sender-move', data={'csrf': 'token', 'json': '1', 'entry': 'n@example.org', 'to': 'block'}, **https).get_json()['result']['to'] == 'block'
    failing.append('sender-remove')
    refused = client.post('/run/sender-remove', data={'csrf': 'token', 'json': '1', 'entries': 'x@example.net', 'confirm': 'yes'}, **https).get_json()
    assert refused == {'ok': False, 'result': None, 'error': 'sender-remove failed'}, refused
    failing.remove('sender-remove')
    plain = client.post('/run/sender-remove', data={'csrf': 'token', 'entries': 'dmarc@example.org', 'confirm': 'yes'}, **https)
    assert plain.status_code in (302, 303), 'without json=1 the old way with the result page still works'
    script = client.get('/senders.js', **https).get_data(as_text=True)
    assert "fields.json = '1'" in script and 'new URLSearchParams()' in script and 'form.submit()' not in script and 'sender-note' in script and 'load()' in script
    undo = client.post('/run/sender-action', data={'csrf': 'token', 'value': 'x@example.net', 'list': 'block'}, follow_redirects=True, **https).get_data(as_text=True)
    assert 'x@example.net: added to the global block list' in undo and 'name="action" value="remove"' in undo
    outputs['maillog-search'] = {'mails': [{'id': 3, 'ts': '2026-11-11 10:00:00', 'qid': 'ABC123', 'sender': 'a@example.net', 'rcpt': 'b@example.org', 'ip': '192.0.2.5',
                                            'action': 'reject', 'score': 12.5, 'subject': 'Hi', 'spf': 'fail', 'dkim': 'none', 'dmarc': 'fail'}],
                                 'query': 'domain:example.net', 'filters': ['domain:example.net']}
    found = client.post('/run/maillog-search', data={'csrf': 'token'}, follow_redirects=True, **https).get_data(as_text=True)
    assert 'id="log-result" data-q="domain:example.net"' in found and 'data-kind="ip"' in found and 'class="st b"' in found and '12.5' in found, found[-3000:]
    assert '<main class="wide">' in found and 'data-sender="a@example.net" data-kind="address" data-qid="ABC123" data-rcpt="b@example.org" data-ip="192.0.2.5"' in found
    outputs['maillog-search']['mails'][0]['origin'] = 'US AS15169 Google LLC'
    outputs['maillog-search']['geo_credit'] = 'IP geolocation by DB-IP (db-ip.com), CC BY 4.0'
    found = client.post('/run/maillog-search', data={'csrf': 'token'}, follow_redirects=True, **https).get_data(as_text=True)
    assert '<div class="h origin">US AS15169 Google LLC</div>' in found and 'IP geolocation by DB-IP' in found, 'G7-6: the origin below the IP'
    outputs['maillog-search'] = {'mails': [], 'query': 'x', 'filters': []}
    assert 'No mail matches' in client.post('/run/maillog-search', data={'csrf': 'token'}, follow_redirects=True, **https).get_data(as_text=True)
    # 6.0.0.6 (Hans): Mail log: the quick search with Check a mail beside it, the button Advanced search below; the privacy
    # cards are on their own page Privacy & Compliance, old bookmarks of them lead there.
    saved_schema, saved_search = dict(outputs['schema']), outputs.get('message-search')
    search_args = [{'name': name, 'label': name.replace('_', ' ').capitalize()} for name in SEARCH_FIELDS]
    search_args[5]['choices'] = [{'value': '', 'text': 'All'}, {'value': 'reject', 'text': 'Rejected'}]
    outputs['schema'].update({'message-search': {'title': 'Message search', 'writes': False,
                                                 'args': search_args + [{'name': 'format', 'label': 'Empty, or csv'}, {'name': 'after_id', 'label': 'after', 'web': False}]},
                              'mail-check': {'title': 'Check a mail', 'writes': False, 'args': []},
                              'gdpr-export': {'title': 'Data of one person: export', 'writes': False, 'args': [{'name': 'email', 'label': 'Address'}]},
                              'headers-export': {'title': 'Export headers', 'writes': True, 'args': [{'name': 'sender', 'label': 'Sender'}]},
                              'retention-set': {'title': 'Retention: set', 'writes': True, 'args': [{'name': 'data', 'label': 'Data'}, {'name': 'days', 'label': 'Days'}]}})
    log = client.get('/p/log', **https).get_data(as_text=True)
    duo = log[log.index('<div class="duo">'):]
    assert duo.index('id="maillog-search"') < duo.index('id="live-open"') < duo.index('id="message-search"') < duo.index('id="mail-check"'), 'quick search with Live log and Advanced search, Check a mail beside it'
    advanced = re.search(r'<a class="btn" id="message-search" href="(/p/log/search)" target="efa-advanced-search" data-popup>Advanced search</a>', log)
    top = log[log.index('<h1>'):log.index('</main>')]
    assert not re.findall(r'<a (?![^>]*class=)', top[top.index('<div class="duo">'):]), 'the new controls are buttons, no plain links'
    assert advanced and log.count('id="mail-check"') == 1 and 'id="gdpr-export"' not in log and 'id="headers-export"' not in log and 'id="retention-set"' not in log
    moved = json.loads(__import__('html').unescape(re.search(r"data-moved='([^']+)'", log).group(1)))
    assert moved['gdpr-export'] == '/p/privacy#gdpr-export' and moved['retention-set'] == '/p/privacy#retention-set', moved
    assert 'Privacy &amp; Compliance' in log and 'href="/p/privacy"' in log, 'the new page in the menu'
    privacy = client.get('/p/privacy', **https).get_data(as_text=True)
    assert all(f'id="{name}"' in privacy for name in ('gdpr-export', 'headers-export', 'retention-set')), 'the three on the new page, in the standard view'
    assert all(title in privacy for title in ('Data of one person (GDPR)', 'Export headers', 'Storage &amp; privacy')) and 'id="maillog-search"' not in privacy
    assert page_of('gdpr-export') == 'privacy' and page_of('message-search') == 'log'
    # The window of the advanced search: every filter, the mails found below them, the live switch; filters go by POST only.
    outputs['message-search'] = {'mails': [{'id': 41, 'ts': '2026-11-13 09:00:00', 'qid': 'Q41', 'sender': 'x@example.net', 'rcpt': 'y@example.org', 'ip': '192.0.2.9',
                                            'action': 'reject', 'score': 9.25, 'subject': '<b>Offer</b>', 'spf': 'fail', 'dkim': 'none', 'dmarc': 'fail'},
                                           {'id': 40, 'ts': '2026-11-13 08:59:00', 'qid': 'Q40', 'sender': 'z@example.net', 'rcpt': 'y@example.org', 'ip': '192.0.2.9',
                                            'action': 'no action', 'score': 0.5, 'subject': 'Hello', 'spf': 'pass', 'dkim': 'pass', 'dmarc': 'pass'}]}
    window = client.get('/p/log/search', **https).get_data(as_text=True)
    assert all(f'name="{name}"' in window for name in SEARCH_FIELDS) and 'name="after_id"' not in window and '<option value="reject">Rejected</option>' in window
    assert window.index('id="adv-form"') < window.index('id="adv-result"') < window.index('&lt;b&gt;Offer&lt;/b&gt;') and '<b>Offer</b>' not in window
    assert 'data-after="41"' in window and 'id="adv-live" aria-pressed="false" hidden' in window and 'advanced.js' in window and '<aside' not in window
    assert 'href="/mail/41">' in window and not re.findall(r'<a (?![^>]*class=)', window[window.index('<main'):window.index('</main>')]), 'every link of the window is a button'
    assert client.get('/advanced.js', **https).mimetype == 'text/javascript' and 'visibilityState' in ADVANCED_JS
    assert efa_a11y.page_problems(window) == [], efa_a11y.page_problems(window)
    before = len(calls)
    shown = client.post('/p/log/search', data={'csrf': 'token', 'sender': 'x@example.net', 'action': 'reject'}, **https).get_data(as_text=True)
    sent = [call for call in calls[before:] if call[0] == 'message-search'][0]
    assert '--sender=x@example.net' in sent and '--action=reject' in sent and '--format=' in sent and not any(arg.startswith('--after_id') for arg in sent), sent
    assert 'value="x@example.net"' in shown and '<option value="reject" selected>' in shown, 'the form shows the filters searched'
    assert client.post('/p/log/search', data={'sender': 'x'}, **https).status_code == 403, 'no CSRF token'
    # G7-1: Match (AND/OR) is a field of the window; saved searches load into the form, save the form, delete one.
    assert 'name="match"' in window and 'id="adv-saved"' not in window, 'without search-saved in the schema: no saved searches'
    outputs['schema'].update({'search-saved': {'title': 'Saved searches', 'writes': False, 'args': []},
                              'search-save': {'title': 'Saved searches: save', 'writes': True, 'args': [{'name': 'name', 'label': 'Name'}] + [{'name': n, 'label': n} for n in SAVED_FIELDS]},
                              'search-delete': {'title': 'Saved searches: delete', 'writes': True, 'args': [{'name': 'name', 'label': 'Name'}]}})
    outputs['search-saved'] = {'searches': [{'name': 'From x', 'filters': {'sender': '*@x.example', 'match': 'any', 'ip': '192.0.2.9'}}]}
    window = client.get('/p/log/search', **https).get_data(as_text=True)
    assert 'id="adv-saved"' in window and '<option value="From x">From x</option>' in window and 'name="save_as"' in window
    assert efa_a11y.page_problems(window) == [], efa_a11y.page_problems(window)
    before = len(calls)
    loaded = client.post('/p/log/search', data={'csrf': 'token', 'do': 'load', 'saved': 'From x', 'sender': 'other'}, **https).get_data(as_text=True)
    sent = [call for call in calls[before:] if call[0] == 'message-search'][0]
    assert '--sender=*@x.example' in sent and '--match=any' in sent and '--ip=192.0.2.9' in sent and '--rcpt=' in sent, sent
    assert 'value="*@x.example"' in loaded and '<option value="From x" selected>' in loaded
    before = len(calls)
    client.post('/p/log/search', data={'csrf': 'token', 'do': 'save', 'save_as': 'Mine', 'sender': 'a@b.example', 'limit': '50'}, **https)
    sent = [call for call in calls[before:] if call[0] == 'search-save'][0]
    assert '--name=Mine' in sent and '--sender=a@b.example' in sent and not any(arg.startswith('--limit') for arg in sent), sent
    before = len(calls)
    client.post('/p/log/search', data={'csrf': 'token', 'do': 'delete', 'saved': 'From x'}, **https)
    assert ('search-delete', '--name=From x') in calls[before:], calls[before:]
    # Live filtering: only the rows after the cursor, with the same filters; efactl scopes them to the domains of the login.
    outputs['message-search'] = {'mails': [{'id': 44, 'ts': '2026-11-13 09:01:00', 'sender': 'x@example.net', 'rcpt': 'y@example.org'}]}
    before = len(calls)
    live = client.post('/p/log/search/live', data={'csrf': 'token', 'after': '41', 'sender': 'x@example.net'}, **https)
    sent = [call for call in calls[before:] if call[0] == 'message-search'][0]
    assert live.mimetype == 'application/json' and live.get_json() == {'mails': [{'id': 44, 'ts': '2026-11-13 09:01:00', 'sender': 'x@example.net', 'rcpt': 'y@example.org'}], 'after': 44}
    assert sent[-1] == '--after_id=41' and '--sender=x@example.net' in sent and len(sent) == len(SEARCH_FIELDS) + 2, sent
    outputs['message-search'] = {'mails': []}
    assert client.post('/p/log/search/live', data={'csrf': 'token', 'after': '41'}, **https).get_json() == {'mails': [], 'after': 41}, 'an empty answer keeps the cursor'
    assert client.post('/p/log/search/live', data={'csrf': 'token', 'after': '4 OR 1'}, **https).status_code == 400
    assert client.post('/p/log/search/live', data={'after': '41'}, **https).status_code == 403
    failing.append('message-search')
    assert client.post('/p/log/search/live', data={'csrf': 'token', 'after': '41'}, **https).status_code == 502
    assert 'message-search failed' in client.get('/p/log/search', **https).get_data(as_text=True)
    failing.remove('message-search')
    outputs['schema'] = saved_schema
    outputs['message-search'] = saved_search
    quar = client.get('/p/quar', **https).get_data(as_text=True)
    assert 'data-sender="&lt;b&gt;x"' in quar and 'id="bulk"' in quar and 'class="log quar"' in quar and 'data-bulk="block"' in quar and 'data-can-act' in quar
    assert m_login_redirect(app) == 302
    bak = client.get('/p/bak', **https).get_data(as_text=True)
    assert '1.5 MB' in bak and 'encrypted' in bak and 'Download' in bak and 'multipart/form-data' in bak
    assert client.post('/backup/download', data={'csrf': 'token', 'name': 'x', 'password': 'wrong'}, **https).status_code == 200
    assert ('backup-read',) not in [call[:1] for call in calls]
    # A3: the interface has a hard upload cap (Werkzeug refuses a larger body with 413), so no upload reads unbounded.
    assert app.config['MAX_CONTENT_LENGTH'] == MAX_UPLOAD and MAX_UPLOAD > 0
    # A password goes over stdin, never into the arguments.
    client.post('/run/backup-now', data={'csrf': 'token', 'encrypt': 'on', 'password': 'pw-secret', 'password2': 'pw-secret'}, **https)
    assert not [call for call in calls if 'pw-secret' in ' '.join(call)] and stdin_seen == ['pw-secret\npw-secret\n']
    # 9n: rspamd only while its read access is open, and only for the main admin.
    outputs['settings'] = {**(outputs.get('settings') or {}), 'rspamd_sso': 'off'}
    assert client.get('/rspamd-auth', **https).status_code == 401, 'closed: no rspamd, even when logged in'
    outputs['settings']['rspamd_sso'] = 'read-only'
    assert client.get('/rspamd-auth', **https).status_code == 204
    with client.session_transaction(**https) as sess:
        sess['role'] = 'domain'
    assert client.get('/rspamd-auth', **https).status_code == 401, 'not for a domain admin'
    with client.session_transaction(**https) as sess:
        sess['role'] = 'super'
    assert m_login_redirect_path('/rspamd-auth') == 401 and m_login_redirect_path('/rspamd-open') == 302
    assert client.post('/run/backup-read', data={'csrf': 'token'}, **https).status_code == 404
    # 5y: the legal texts, open without a login; admin pages wait for the confirmation of their digest, the portal does not.
    for name in efa_legal.NAMES:
        with open(os.path.join(legal_tmp, name), 'w', encoding='utf-8') as f:
            f.write(f'{name} text\n')
    legal_digest = efa_legal.build(legal_tmp, efa_legal.FOLDER, '9.9.9')
    anonymous = app.test_client()
    public = anonymous.get('/legal', **https)
    assert public.status_code == 200 and legal_digest in public.get_data(as_text=True) and 'name="confirm"' not in public.get_data(as_text=True)
    assert anonymous.get('/legal/license.pdf', **https).data.startswith(b'%PDF-') and anonymous.get('/legal/LICENSE', **https).status_code == 200
    assert anonymous.get('/legal/summary.json', **https).status_code == 404 and anonymous.get('/legal/..%2Fx', **https).status_code in (302, 404)
    waiting = client.get('/p/dkim', **https)
    assert waiting.status_code == 302 and waiting.headers['Location'].endswith('/legal/accept'), 'no admin page before the confirmation'
    assert 'name="confirm"' in client.get('/legal/accept', **https).get_data(as_text=True)
    assert 'name="confirm"' in client.post('/legal/accept', data={'csrf': 'token'}, **https).get_data(as_text=True), 'the box must be ticked'
    outputs['legal-accept'] = {'accepted': True}
    assert client.post('/legal/accept', data={'csrf': 'token', 'confirm': 'yes'}, **https).status_code == 303
    assert ('legal-accept', f'--digest={legal_digest}', '--confirm=yes') in calls
    with open(efa_legal.ACCEPTED, 'w') as f:
        json.dump({'digest': legal_digest, 'who': 'admin'}, f)
    assert client.get('/p/dkim', **https).status_code == 200, 'confirmed: the pages open'
    with open(efa_legal.ACCEPTED, 'w') as f:
        json.dump({'digest': '0' * 16, 'who': 'admin'}, f)
    os.utime(efa_legal.ACCEPTED, ns=(1, 1))
    assert client.get('/p/dkim', **https).status_code == 302, 'a new version of the texts asks again'
    import shutil
    shutil.rmtree(legal_tmp)
    headers = client.get('/login', **https).headers
    assert "frame-ancestors 'none'" in headers['Content-Security-Policy'] and headers['Referrer-Policy'] == 'same-origin'
    # After logout a copy of the cookie no longer works.
    copy = app.test_client()
    with copy.session_transaction(**https) as sess:
        sess.update(admin=True, csrf='token2', sid='copied')
    active_sessions['copied'] = time.time() + 60
    assert copy.get('/rspamd-auth', **https).status_code == 204
    active_sessions.pop('copied')
    assert copy.get('/rspamd-auth', **https).status_code == 401 and copy.get('/', **https).status_code == 302
    outputs['schema']['update-status'] = {'title': 'Last system update', 'args': [], 'writes': False}
    outputs['update-status'] = {'state': 'running', 'log': ['2026-11-15 10:21:03 started, dry run False, reboot False']}
    # Hans 2026-11-15, the Update card: versions, pending, one button on top; while it runs the bar, the step and the time left,
    # renewed by copy.js (no refresh of the whole page); afterwards the result. A page without the card reads stay as before.
    import efa_update_progress
    outputs['schema'].update({'update-progress': {'title': 'Update: versions and progress', 'args': [], 'writes': False},
                              'update-system': {'title': 'Update system', 'writes': True, 'args': [
                                  {'name': 'reboot', 'label': 'Reboot automatically after the update: on or off', 'required': False},
                                  {'name': 'confirm', 'label': 'Type yes to confirm', 'required': True, 'kind': 'confirm'}]},
                              'update-check': {'title': 'Check for an eFa-next update now', 'args': [], 'writes': True},
                              'update-install': {'title': 'Install the eFa-next update now', 'writes': True, 'args': []},
                              'autoupdate-status': {'title': 'eFa-next updates', 'args': [], 'writes': False},
                              'autoupdate-set': {'title': 'Automatic eFa-next updates', 'writes': True, 'args': [{'name': 'time', 'label': 'Maintenance time', 'required': True}]}})
    outputs['autoupdate-status'] = {'installed': '6.0.0.6.3', 'latest': 'v6.0.0.6.4', 'mode': 'notify', 'days': 'sun', 'time': '03:00'}
    idle = {'progress': efa_update_progress.view({}, {}, 0), 'installed': '6.0.0.6.3', 'latest': 'v6.0.0.6.4', 'efa_update': True, 'security_update': True,
            'last_check': '2026-11-15 09:00:00', 'mode': 'notify', 'days': 'sun', 'time': '03:00', 'os_pending': 23, 'os_checked': '2026-11-15 09:00',
            'reboot_required': True, 'window': [20, 50], 'rollback': False}
    outputs['update-progress'] = idle
    with client.session_transaction(**https) as sess:
        view_before = sess.get('view')
        sess['view'] = 'standard'
    page = client.get('/p/maint', **https)
    maint = page.get_data(as_text=True)
    card = maint[maint.index('<div class="card upd" id="update-system">'):]
    card = card[:card.index('</div>{# end upd #}') if '{# end upd #}' in card else card.index('<div class="sec-grid">')]
    assert 'Refresh' not in page.headers and 'id="update-live"' not in card and 'http-equiv="refresh"' not in maint
    assert '6.0.0.6.3' in card and 'v6.0.0.6.4' in card and 'Security update' in card and '23 updates' in card and 'action="/run/update-system"' in card
    assert 'action="/run/update-check"' in card and ('?view=expert#autoupdate-set"' in card) == ('autoupdate-set' in outputs['schema'])
    assert ('?view=expert#reboot"' in card) == ('reboot' in outputs['schema']), 'a restart only for who may'
    # 2026-11-17: the Update card first, then the task cards; Automatic updates is in Expert (the card shows its mode).
    assert maint.index('id="update-system"') < maint.index('id="maint-mode"') and '<summary>Automatic updates</summary>' not in maint
    assert 'id="update-check"' not in maint and 'id="update-install"' not in maint, 'the single steps only in the expert view'
    record = {'state': 'running', 'kind': 'system', 'steps': ['backup', 'check', 'efa', 'os', 'health'], 'step': 'os', 'step_started': 100,
              'packages': [27, 46], 'line': 'Upgrading : openssl-libs-1:3.2.2-6.el9_5.1.x86_64 27/46', 'from': '6.0.0.6.3', 'to': 'v6.0.0.6.4', 'backup': 'backup-1.tar.gz'}
    outputs['update-progress'] = {**idle, 'progress': efa_update_progress.view(record, {}, 200)}
    page = client.get('/p/maint', **https)
    maint = page.get_data(as_text=True)
    assert 'Refresh' not in page.headers and 'id="update-live" data-url="/update-live"' in maint and 'role="progressbar"' in maint
    assert 'Step 4 of 5: Operating system' in maint and '27 of 46 packages' in maint and 'minutes left' in maint and '<noscript><meta http-equiv="refresh" content="10"></noscript>' in maint
    assert 'class="done">Backup' in maint and 'class="now">Operating system' in maint and 'action="/run/update-system"' not in maint, 'no second start while it runs'
    assert efa_a11y.page_problems(maint) == [], efa_a11y.page_problems(maint)
    live = client.get('/update-live', **https).get_data(as_text=True)
    assert live.startswith('<div class="upd-live" data-state="running">') and 'aria-valuenow="' in live and '<html' not in live
    assert "getElementById('update-live')" in COPY_JS and 'document.hidden' in COPY_JS and "location.reload()" in COPY_JS
    outputs['update-progress'] = {**idle, 'progress': efa_update_progress.view({**record, 'state': 'waiting', 'at': 1000, 'at_text': '2026-11-15 10:20'}, {}, 700)}
    assert 'Starts at 10:20' in client.get('/update-live', **https).get_data(as_text=True)
    outputs['update-progress'] = {**idle, 'efa_update': False, 'latest': '6.0.0.6.4', 'installed': '6.0.0.6.4', 'rollback': True,
                                  'progress': efa_update_progress.view({**record, 'state': 'done', 'step': None, 'started': 0, 'finished': 720,
                                                                        'finished_text': '2026-11-15 10:33:01', 'result': 'Updated, health check ok.'}, {}, 800)}
    maint = client.get('/p/maint', **https).get_data(as_text=True)
    assert 'Last update: 2026-11-15 10:33 (12 min)</b>' in maint and 'class="last ok"' in maint and 'action="/run/update-system"' in maint
    # Hans 2026-12-08: on the master of a cluster, Update system starts the staged rollout. No static dialog: the card shows one
    # bar over all members, the member of now with its own step, the master last; the bar is renewed with the node asked (live).
    rollout = {'job': 'r-acc8d3fe82e1', 'version': 'v6.0.0.9', 'os': 'security', 'phase': 'running', 'order': ['node-a', 'node-b'], 'index': 0,
               'started': 1000, 'healthy_since': None, 'since': 1000}
    node_answer = {'update': {'job': 'r-acc8d3fe82e1', 'state': 'running'}, 'progress': {**record, 'step_started': 1000}}
    idle_done = {**idle, 'progress': efa_update_progress.view({}, {}, 0)}
    outputs['update-progress'] = {**idle_done, 'rollout': {**efa_update_progress.rollout_view(rollout, 1, node_answer, None, 1100), 'since_text': '2026-12-08 09:14'}}
    calls_before = len(calls)
    maint = client.get('/p/maint', **https).get_data(as_text=True)
    card = maint[maint.index('<div class="card upd" id="update-system">'):]
    assert 'id="update-live" data-url="/update-live"' in card and 'class="upd-live upd-ro" data-state="running"' in card and 'staged rollout</span>' in card
    assert 'Staged update of the cluster' in card and 'eFa-next v6.0.0.9' in card and 'security updates' in card and 'started 2026-12-08 09:14' in card
    assert 'Step 1 of 3: node-a' in card and 'installs: Operating system (' in card and 'class="now">node-a' in card and 'class="todo">this master' in card
    assert 'action="/run/update-system"' not in card, 'no second start while the rollout runs'
    assert ('update-progress',) in calls[calls_before:] and ('update-progress', '--live=yes') not in calls[calls_before:], 'the page asks no node'
    assert efa_a11y.page_problems(maint) == [], efa_a11y.page_problems(maint)
    live = client.get('/update-live', **https).get_data(as_text=True)
    assert calls[-1] == ('update-progress', '--live=yes') and live.startswith('<div class="upd-live upd-ro" data-state="running">') and '<html' not in live
    health = efa_update_progress.rollout_view({**rollout, 'healthy_since': 2000}, 1, None, None, 3800)
    outputs['update-progress'] = {**idle_done, 'rollout': health}
    live = client.get('/update-live', **https).get_data(as_text=True)
    assert 'health window, about 30 minutes left' in live and 'aria-valuenow="25"' in live, live
    outputs['update-progress'] = {**idle_done, 'rollout': efa_update_progress.rollout_view({**rollout, 'healthy_since': 2000}, 0.25, None, None, 2300)}
    live = client.get('/update-live', **https).get_data(as_text=True)
    assert 'health window ({} min)'.format(15) in live and 'health window, about 10 minutes left' in live, live
    outputs['update-progress'] = {**idle_done, 'rollout': {**efa_update_progress.rollout_view({**rollout, 'phase': 'stopped', 'reason': 'node-a: the update failed (dnf)'}, 1, None, None, 2000),
                                                           'since_text': '2026-12-08 09:14'}}
    live = client.get('/update-live', **https).get_data(as_text=True)
    assert 'data-state="idle"' in live, 'an ended rollout: the page loads again with its result'
    maint = client.get('/p/maint', **https).get_data(as_text=True)
    assert 'class="last bad"' in maint and 'stopped at node-a: node-a: the update failed (dnf)' in maint and 'action="/run/update-system"' in maint
    outputs['update-progress'] = {**idle_done, 'rollout': efa_update_progress.rollout_view({**rollout, 'phase': 'done', 'index': 2, 'self_done': True}, 1, None,
                                                                                          efa_update_progress.view({**record, 'state': 'done', 'step': None}, {}, 2000), 2000)}
    assert 'done on all 3 members' in client.get('/p/maint', **https).get_data(as_text=True)
    with client.session_transaction(**https) as sess:
        sid_now = sess.get('sid')
    results['rollout-test'] = (sid_now, time.time(), {'result': {'update': 'staged rollout started', 'rollout': rollout, 'progress': 'efactl update-progress', 'live': 'rollout'},
                                                      'result_name': 'update-system'})
    shown = client.get('/p/maint?r=rollout-test', **https).get_data(as_text=True)
    assert '<dialog class="resultdlg"' not in shown and 'The staged update of the cluster has started: its progress is on the Update card.' in shown
    assert 'HEALTHY SINCE' not in shown.upper().replace('HEALTHY_SINCE', ''), 'no raw dump of the rollout record'
    # Hans 2026-12-08 (card 'Ja, Knopf + automatisch'): the urgent update. The master offers it on the Update card for an eFa-next
    # release (also while a staged rollout runs), the form is on the Cluster page with password and 2FA; its bar says urgent.
    assert 'cluster-update-urgent' in REAUTH_COMMANDS
    outputs['schema']['cluster-update-urgent'] = {'title': 'Urgent update: eFa-next at once on all members (security fix)', 'writes': True,
                                                  'args': [{'name': 'confirm', 'label': 'Type yes to confirm', 'required': True}]}
    outputs['update-progress'] = {**idle, 'urgent_possible': True, 'security_update': True}
    maint = client.get('/p/maint', **https).get_data(as_text=True)
    assert 'Update at once (security)' in maint and '/p/cluster?view=expert#cluster-update-urgent' in maint and 'class="warnbox upd-urgent"' in maint
    assert efa_a11y.page_problems(maint) == [], efa_a11y.page_problems(maint)
    outputs['update-progress'] = {**idle_done, 'urgent_possible': True, 'rollout': efa_update_progress.rollout_view(rollout, 1, node_answer, None, 1100)}
    assert 'A security fix cannot wait for the health windows?' in client.get('/p/maint', **https).get_data(as_text=True)
    urgent = efa_update_progress.rollout_view({**rollout, 'urgent': True, 'healthy_since': 2000}, 90 / 3600, None, None, 2030)
    outputs['update-progress'] = {**idle_done, 'urgent_possible': True, 'rollout': urgent}
    live = client.get('/update-live', **https).get_data(as_text=True)
    assert 'Urgent update of the cluster' in live and 'checks: healthy twice in a row' in live and 'without health window' in live, live
    assert 'A security fix cannot wait' not in client.get('/p/maint', **https).get_data(as_text=True), 'already urgent'
    results['rollout-test'] = (sid_now, time.time(), {'result': {'update': 'urgent rollout started', 'rollout': {**rollout, 'urgent': True},
                                                                 'progress': 'efactl update-progress', 'live': 'rollout'}, 'result_name': 'cluster-update-urgent'})
    shown = client.get('/p/cluster?r=rollout-test', **https).get_data(as_text=True)
    assert 'The urgent update of the cluster runs: its progress is on the Update card.' in shown and '/p/maint#update-system' in shown
    results['rollout-test'] = (sid_now, time.time(), {'result': {'update': 'nothing to install', 'rollout': {}, 'progress': 'efactl update-progress'},
                                                      'result_name': 'update-system'})
    assert '<dialog class="resultdlg"' in client.get('/p/maint?r=rollout-test', **https).get_data(as_text=True), 'nothing started: the dialog as before'
    expert_maint = None
    with client.session_transaction(**https) as sess:
        sess['view'] = 'expert'
    expert_maint = client.get('/p/maint', **https).get_data(as_text=True)
    assert 'id="update-check"' in expert_maint and 'id="update-install"' in expert_maint and expert_maint.count('id="update-system"') == 1, 'expert: the single steps too'
    with client.session_transaction(**https) as sess:
        sess.pop('view', None) if view_before is None else sess.update(view=view_before)
    outputs.pop('update-progress')
    outputs['update-status'] = {'state': 'done', 'log': []}
    assert 'Refresh' not in client.get('/p/maint', **https).headers
    # NAME-UI: the version keys say eFa-next, not "EFA INSTALLED" (the header row of a table is upper-cased otherwise).
    macro = MAIN[MAIN.index('{%- macro show('):MAIN.index('{%- endmacro', MAIN.index('{%- macro show(')) + len('{%- endmacro -%}')]
    with app.test_request_context('/'):
        shown_keys = app.jinja_env.from_string(macro + "{{ show(v) }}").render(v={'efa_installed': 'eFa-6.0.0.6', 'reboot_required': False})
    assert '<th class="kc">eFa-next installed</th>' in shown_keys and '<th>reboot required</th>' in shown_keys, shown_keys
    # A stored secret of a list row: the chip, and Remove (posts its target to secret-remove) only while it can go.
    with app.test_request_context('/'):
        cell = app.jinja_env.from_string(macro + "{{ show(v) }}")
        shown_row = cell.render(v=[{'name': 'intel', 'api_key': {'stored': True, 'remove': 'feed-set api_key intel'}}], commands={'secret-remove': {}}, csrf='c')
        shown_busy = cell.render(v=[{'name': 'intel', 'api_key': {'stored': True, 'remove': ''}}], commands={'secret-remove': {}}, csrf='c')
        shown_none = cell.render(v={'password': {'stored': False, 'remove': ''}}, commands={'secret-remove': {}}, csrf='c')
        shown_ro = cell.render(v={'password': {'stored': True, 'remove': 'retro-imap-set password'}}, commands={}, csrf='c')
    assert '>stored</span>' in shown_row and 'action="/run/secret-remove"' in shown_row and 'value="feed-set api_key intel"' in shown_row, shown_row
    assert '>stored</span>' in shown_busy and 'secret-remove' not in shown_busy and '>not set</span>' in shown_none, shown_busy
    assert 'secret-remove' not in shown_ro, 'no Remove without the right'
    with app.test_request_context('/run/secret-remove', method='POST', data={'target': 'feed-set api_key intel'}):
        assert page_of('secret-remove') == page_of('feed-set')
    # Sustained means the 15-minute average at the limit for the whole time, and not one peak.
    high, low = {'cpu': 90}, {'cpu': 10}
    assert load_sustained([high] * 45, 'cpu', 80, 30) and not load_sustained([high] * 20, 'cpu', 80, 30)
    assert not load_sustained([low] * 44 + [high], 'cpu', 80, 30) and not load_sustained([high] * 44 + [low] * 20, 'cpu', 80, 30)
    before = {'time': 0, 'cpu': [0] * 8, 'memory': {}, 'busy': 0, 'received': 0, 'sent': 0, 'speed': 1000}
    after = {'time': 60, 'cpu': [50, 0, 0, 50, 0, 0, 0, 0], 'busy': 30000, 'received': 750000000, 'sent': 0, 'speed': 1000,
             'memory': {'MemAvailable': 25, 'MemTotal': 100, 'SwapFree': 50, 'SwapTotal': 100}}
    one = load_sample(before, after, {'/': 40.0})
    assert (one['cpu'], one['ram'], one['swap'], one['disk'], one['io'], one['rx']) == (50.0, 75.0, 50.0, 40.0, 50.0, 100.0)
    assert one['nic'] == 10.0 and load_sample(after, after, {})['cpu'] == 0
    # G7-3: the swap gauge of the dashboard, amber from 50 %, red from 80 %, grey without swap.
    assert one['swap_on'] and 'aria-label="Swap: 50%"' in ''.join(board_view(None, None, [one])['gauges'])
    assert 'class="gauge w"><svg viewBox="0 0 120 70" role="img" aria-label="Swap: 50%"' in ''.join(board_view(None, None, [one])['gauges'])
    assert 'aria-label="Swap: 85%"' in ''.join(gauge for gauge in board_view(None, None, [dict(one, swap=85.0)])['gauges'] if 'gauge b' in gauge)
    no_swap = load_sample(before, dict(after, memory={'MemAvailable': 25, 'MemTotal': 100, 'SwapFree': 0, 'SwapTotal': 0}), {})
    assert not no_swap['swap_on'] and no_swap['swap'] == 0 and 'aria-label="No swap: –"' in ''.join(board_view(None, None, [no_swap])['gauges'])
    assert 'Collecting' in client.get('/load-card', **https).get_data(as_text=True)
    load_samples.extend([one] * 45)
    card = client.get('/load-card', **https).get_data(as_text=True)
    assert 'Reduce rspamd workers' not in card and 'polyline' in card
    load_samples.clear()
    load_samples.extend([dict(one, cpu=95.0)] * 45)
    assert 'Reduce rspamd workers' in client.get('/load-card', **https).get_data(as_text=True) and 'id="load-card"' in client.get('/', **https).get_data(as_text=True)
    load_samples.clear()
    rot = client.get('/p/rot', follow_redirects=True, **https).get_data(as_text=True)
    assert 'Auto-rotate all domains' in rot and 'override' in rot and 'not visible' in rot
    assert '/export/dkim?domain=a.example' in dkim and 'Export all' in dkim
    export = client.get('/export/dkim?domain=a.example', **https)
    assert export.get_data(as_text=True) == '; zone\n' and 'dkim-a.example.txt' in export.headers['Content-Disposition']
    assert 'dkim-all.txt' in client.get('/export/dkim', **https).headers['Content-Disposition']
    quarantine = client.get('/p/quar', **https).get_data(as_text=True)
    assert '<b>x' not in quarantine and '&lt;b&gt;x' in quarantine
    assert 'id="quarantine-delete-id" name="id" value="ABC"' in client.get('/p/quar?id=ABC', **https).get_data(as_text=True)
    # A command nobody put on a page stays reachable, and its result lands on that page.
    assert 'Brand new command' in client.get('/p/maint', **https).get_data(as_text=True)
    assert 'Done.' in client.post('/run/brand-new', data={'csrf': 'token'}, follow_redirects=True, **https).get_data(as_text=True)
    # Post/Redirect/Get: the POST answers 303, a reload of the page does not run it again, a GET on any action never runs it.
    answer = client.post('/run/greylisting-set', data={'csrf': 'token', 'mode': 'on'}, **https)
    assert answer.status_code == 303 and '/p/spam?r=' in answer.headers['Location']
    before = len(calls)
    assert 'Done' in client.get(answer.headers['Location'], **https).get_data(as_text=True)
    assert 'Done' not in client.get(answer.headers['Location'], **https).get_data(as_text=True), 'the result shows once'
    assert not [call for call in calls[before:] if call[:1] == ('greylisting-set',)]
    ok, schema = fake('schema')
    for name in schema:
        reply = client.get(f'/run/{name}', **https)
        assert reply.status_code in (303, 404) and reply.status_code != 405, (name, reply.status_code)
        if reply.status_code == 303:
            assert '/p/' in reply.headers['Location'], name
    assert not [call for call in calls[before:] if call[:1] not in (('schema',), ('settings',), ('session-check',))
                and call[:1][0] in schema and schema[call[:1][0]].get('writes')], 'a GET ran an action'
    for path in ('/logout', '/backup/download', '/backup/upload', '/brand/upload'):
        assert client.get(path, **https).status_code == 303, path
    # A firewall change that waits: every page says so at the top, with keep and discard; the result afterwards is one line.
    saved_settings = outputs.get('settings')
    outputs['schema'].update({'firewall-confirm': {'title': 'Firewall: keep the change', 'args': [], 'writes': True},
                              'firewall-revert': {'title': 'Firewall: take back', 'args': [], 'writes': True}})
    outputs['settings'] = {**(saved_settings or {}), 'firewall_pending_seconds': 241}
    for path in ('/p/sec', '/p/maint', '/'):
        page = client.get(path, **https).get_data(as_text=True)
        assert 'class="pending"' in page and 'data-countdown="241"' in page and '/run/firewall-confirm' in page and '/run/firewall-revert' in page, path
    outputs['settings'] = {**(saved_settings or {}), 'firewall_pending_seconds': None}
    assert 'class="pending"' not in client.get('/p/sec', **https).get_data(as_text=True)
    outputs['settings'] = saved_settings
    outputs['firewall-confirm'] = {'confirmed': True}
    kept = client.post('/run/firewall-confirm', data={'csrf': 'token'}, follow_redirects=True, **https).get_data(as_text=True)
    assert 'Firewall change kept.' in kept and 'Confirmed' not in kept
    # The detail view escapes the headers and offers the download only with the permission export.
    outputs['mail-show'] = {'mail': {'id': 7, 'ts': '2026-11-05 21:00:00', 'sender': 'a@x.example', 'rcpt': 'b@y.example', 'subject': '<b>hi</b>', 'action': 'no action'},
                            'headers': 'Subject: <script>x</script>\r\n', 'headers_note': '', 'received': [{'hop': 'from a by b', 'time': 't', 'seconds': 3}],
                            'checks': [{'name': 'Authentication-Results', 'value': 'dkim=pass'}], 'spam': [], 'content': 'Content not stored.',
                            'verdict': [{'symbol': 'BAYES_SPAM', 'score': 5.1, 'text': 'Message probably spam <x>', 'text_de': 'Bayes: Spam.'}]}
    outputs['whoami'] = {'permissions': {'export': 'global'}}
    detail = client.get('/mail/7', **https).get_data(as_text=True)
    assert 'Why this result' in detail and 'Message probably spam &lt;x&gt;' in detail
    detail_de = client.get('/mail/7', headers={'Accept-Language': 'de-AT,de;q=0.9'}, **https).get_data(as_text=True)
    assert 'Bayes: Spam.' in detail_de
    # The overview in the language of the reader, the rspamd result too, and the page says which language it is in (WCAG 3.1.1).
    assert '<html lang="de">' in detail_de and '<td>Betreff</td>' in detail_de and '<td>Client-IP</td>' in detail_de, detail_de[:400]
    assert '<td>keine Aktion</td>' in detail_de and '<td>Absender-Header (From)</td>' in detail_de and '>Subject<' not in detail_de
    assert '<html lang="en">' in detail and '<td>no action</td>' in detail and '<td>Client IP</td>' in detail
    assert '&lt;script&gt;x&lt;/script&gt;' in detail and '<script>x' not in detail and '&lt;b&gt;hi' in detail and '/mail/7/headers.txt' in detail
    outputs['whoami'] = {'permissions': {}}
    assert '/mail/7/headers.txt' not in client.get('/mail/7', **https).get_data(as_text=True)
    assert '<th>Origin</th>' not in detail and 'DB-IP' not in detail, 'without GeoIP no column and no credit'
    # G7-6: with GeoIP on, the origin of the sending server and of each hop, and the credit of DB-IP under the table.
    outputs['mail-show'] = {**outputs['mail-show'], 'geo_credit': 'IP geolocation by DB-IP (db-ip.com), CC BY 4.0',
                            'mail': {**outputs['mail-show']['mail'], 'origin': 'AT AS8447 <A1>'},
                            'received': [{'hop': 'from a [81.200.1.2] by b', 'time': 't', 'seconds': 3, 'origin': 'AT AS8447'}, {'hop': 'from b by c', 'time': 't', 'seconds': 1}]}
    geo_detail = client.get('/mail/7', **https).get_data(as_text=True)
    assert '<th>Origin</th>' in geo_detail and '<td>AT AS8447</td>' in geo_detail and 'AT AS8447 &lt;A1&gt;' in geo_detail and 'IP geolocation by DB-IP' in geo_detail
    # HA-1..HA-3 (6.0.0.8): the hops taken apart with their encryption, this server's line marked, the time on the way, the
    # mail program with its kind; every value escaped, the full line only as a title.
    hop = {'hop': 'from a <x> [81.200.1.2]', 'from': 'a<x>', 'by': 'b', 'ip': '81.200.1.2', 'protocol': 'ESMTP', 'time': 't', 'flags': ['slow']}
    outputs['mail-show'] = {**outputs['mail-show'], 'mail': {**outputs['mail-show']['mail'], 'ip': '81.200.1.2'}, 'transit': 250,
                            'client': {'name': 'PHPMailer', 'version': '6.9.1', 'kind': 'script', 'source': 'X-Mailer', 'value': 'PHPMailer 6.9.1'},
                            'received': [{**hop, 'seconds': None, 'tls': None, 'security': 'plain', 'own': False, 'origin': 'AT AS8447'},
                                         {**hop, 'from': 'b', 'by': 'mx.example', 'protocol': 'ESMTPS', 'seconds': 90, 'own': True, 'security': 'tls',
                                          'tls': {'version': 'TLS 1.3', 'cipher': 'TLS_AES_256_GCM_SHA384', 'weak': False}},
                                         {**hop, 'seconds': -5, 'flags': ['clock'], 'security': 'weak', 'own': True, 'tls': {'version': 'TLS 1.0', 'cipher': 'X', 'weak': True}}]}
    had_search = outputs['schema'].get('message-search')
    outputs['schema']['message-search'] = {'title': 'Message search', 'writes': False, 'args': []}
    hops = client.get('/mail/7', **https).get_data(as_text=True)
    assert 'title="from a &lt;x&gt; [81.200.1.2]"' in hops and 'a&lt;x&gt;' in hops and '<x>' not in hops, 'header text escaped, also in the title'
    assert '>unencrypted</span>' in hops and '>TLS 1.3</span> <small class="mono">TLS_AES_256_GCM_SHA384</small>' in hops and 'TLS 1.0 &middot; outdated' in hops
    assert hops.count('>this server</span>') == 2 and '+90 s' in hops and '-5 s' in hops and '>slow</span>' in hops and '>clock wrong</span>' in hops
    assert '<b>4 min 10 s</b>' in hops and '<b>PHPMailer</b> 6.9.1' in hops and '>script</span>' in hops and 'the sender can write anything there' in hops
    assert 'name="ip" value="81.200.1.2"' in hops and 'Mails from this server' in hops and 'ipinfo' not in hops, 'the search is the own one, no outside link'
    outputs['schema'].pop('message-search')
    assert 'Mails from this server' not in client.get('/mail/7', **https).get_data(as_text=True), 'no search button without the search permission'
    if had_search:
        outputs['schema']['message-search'] = had_search
    # MT-1: the way of the mail on top of the mail page, each step with its state, every value escaped, the log line folded away,
    # in the language of the reader; the card on the Mail log page lists what it found, with the button to the mail in the log.
    outputs['schema']['mail-trace'] = {'title': 'Why rejected? The way of a mail step by step', 'writes': False, 'args': []}
    outputs['mail-trace'] = {'notes': [{'text': 'A note <n>', 'text_de': 'Ein Hinweis'}], 'traces': [{
        'qid': 'ABC123', 'ts': '2026-11-05 21:00:00', 'sender': 'a@x.example', 'rcpt': 'b@y.example', 'ip': '192.0.2.5', 'maillog_id': 7, 'result': 'pass',
        'summary': 'Accepted (score 2.1 below 6), handed to <mx>', 'summary_de': 'Angenommen (Punktzahl 2.1 unter 6), übergeben an mx',
        'steps': [{'stage': 'connection', 'result': 'pass', 'rule': 'postscreen', 'text': 'Connection test passed.', 'text_de': 'Verbindungstest bestanden.',
                   'line': 'postscreen <PASS>', 'sent': ''},
                  {'stage': 'smtp', 'result': 'reject', 'rule': 'user_unknown', 'text': 'The recipient does not exist here.', 'text_de': 'Den Empfänger gibt es hier nicht.',
                   'line': '', 'sent': '550 5.1.1 <x>'},
                  {'stage': 'content', 'result': 'pass', 'rule': 'rspamd', 'text': 'Content check: no spam.', 'text_de': 'Inhaltsprüfung: kein Spam.', 'line': '', 'sent': '',
                   'symbols': [{'symbol': 'BAYES_HAM', 'score': -3, 'text': 'Message probably ham', 'text_de': 'Bayes: kein Spam.'}]}]}]}
    traced = client.get('/mail/7', **https).get_data(as_text=True)
    assert 'Why? Step by step' in traced and traced.index('id="mail-trace"') < traced.index('Why this result') and 'handed to &lt;mx&gt;' in traced, traced[:3000]
    assert '<span class="st g">passed</span>' in traced and '<span class="st b">rejected</span>' in traced and '<pre>postscreen &lt;PASS&gt;</pre>' in traced
    assert '<span class="mono">550 5.1.1 &lt;x&gt;</span>' in traced and 'Message probably ham' in traced and 'A note &lt;n&gt;' in traced and 'Open the mail' not in traced
    assert ['mail-trace', '--id=7'] == list([c for c in calls if c[0] == 'mail-trace'][-1])
    traced_de = client.get('/mail/7', headers={'Accept-Language': 'de-AT,de;q=0.9'}, **https).get_data(as_text=True)
    assert 'Den Empfänger gibt es hier nicht.' in traced_de and 'Ein Hinweis' in traced_de and 'Bayes: kein Spam.' in traced_de and 'übergeben an mx' in traced_de
    found_trace = client.post('/run/mail-trace', data={'csrf': 'token'}, follow_redirects=True, **https).get_data(as_text=True)
    assert 'id="mail-trace-result"' in found_trace and 'class="btn s" href="/mail/7"' in found_trace and 'Open the mail' in found_trace, found_trace[-3000:]
    failing.append('mail-trace')
    assert 'Why this result' in client.get('/mail/7', **https).get_data(as_text=True), 'without the Postfix lines the mail page shows the rest'
    failing.remove('mail-trace')
    outputs['schema'].pop('mail-trace')
    outputs.pop('mail-trace')
    outputs['mail-show'] = {'raw': 'Subject: x\r\n', 'filename': '2026-11-05_ABC.headers.txt'}
    raw = client.get('/mail/7/headers.txt', **https)
    assert raw.get_data() == b'Subject: x\r\n' and 'ABC.headers.txt' in raw.headers['Content-Disposition']
    failing.append('mail-show')
    assert client.get('/mail/8', **https).status_code == 404 and client.get('/mail/8/headers.txt', **https).status_code == 404
    failing.remove('mail-show')
    # 6.0.0.6.6: where efactl asks for a reason, the page asks for it and posts it on; downloads then post it too.
    real = efactl
    def needs_reason(*args, secrets_in=None, who=None):
        if args[0] == 'mail-show' and not any(a.startswith('--reason=') and len(a) >= 14 for a in args):
            calls.append(args)
            return False, {'error': MAIL_REASON_ERROR}
        return real(*args, secrets_in=secrets_in, who=who)
    efactl = needs_reason
    outputs['mail-show'] = {'mail': {'id': 7, 'ts': 't', 'sender': 'a@x.example', 'rcpt': 'b@y.example', 'action': 'no action'}, 'headers': 'Subject: x\r\n',
                            'headers_note': '', 'received': [], 'checks': [], 'spam': [], 'content': '', 'verdict': []}
    outputs['whoami'] = {'permissions': {'export': 'global'}}
    asked = client.get('/mail/7', **https)
    text = asked.get_data(as_text=True)
    assert asked.status_code == 403 and 'class="mail-reason"' in text and 'name="reason"' in text and 'minlength="5"' in text and 'class="err"' not in text
    short = client.post('/mail/7', data={'csrf': 'token', 'reason': 'abc'}, **https).get_data(as_text=True)
    assert 'class="mail-reason"' in short and 'class="err"' in short
    shown = client.post('/mail/7', data={'csrf': 'token', 'reason': 'Ticket 4711 <x>'}, **https).get_data(as_text=True)
    assert 'Why this result' in shown and 'class="mback"' in shown and 'value="Ticket 4711 &lt;x&gt;"' in shown and 'action="/mail/7/headers.txt"' in shown
    assert [c for c in calls if c[0] == 'mail-show'][-1][-1] == '--reason=Ticket 4711 <x>' and 'class="mailpage"' in shown
    assert client.get('/mail/7', **https).status_code == 403 and client.post('/mail/7', data={'reason': 'Ticket 4711'}, **https).status_code != 200, 'no CSRF, no mail'
    efactl = real
    assert 'mailpop' in COPY_JS and "closest('form.mail-reason')" in COPY_JS
    assert page_of('brand-new') == FALLBACK_PAGE and page_of('transport-set') == 'flow'
    # Sessions: checked again after 15 seconds; ended elsewhere means logged out, efactl failing does not.
    with client.session_transaction(**https) as sess:
        sid = sess['sid']
    outputs['session-check'] = {'active': True, 'role': 'super'}
    session_checked[sid] = 0
    assert client.get('/p/maint', **https).status_code == 200 and ('session-check', f'--session={session_sha(sid)}') in calls
    failing.append('session-check')
    session_checked[sid] = 0
    assert client.get('/p/maint', **https).status_code == 200, 'efactl failing keeps the session'
    failing.remove('session-check')
    outputs['session-check'] = {'active': False}
    session_checked[sid] = 0
    assert client.get('/p/maint', **https).status_code == 302 and sid not in active_sessions
    with client.session_transaction(**https) as sess:
        # The manual cards of the pages with a wizard (the wizards: tests/test_wizards.py).
        sess.update(admin=True, csrf='token', sid='test', manual=sorted(efa_wizard.PAGES))
    active_sessions['test'] = time.time() + 60
    outputs['session-check'] = {'active': True}

    # M4: the password fields only when the last confirmation is (almost) over. M5: the tick box Clear sends the - of the console.
    with client.session_transaction(**https) as sess:
        sess['reauth'] = time.time()
    fresh = client.get('/p/sec', **https).get_data(as_text=True)
    with client.session_transaction(**https) as sess:
        sess.pop('reauth', None)
    stale = client.get('/p/sec', **https).get_data(as_text=True)
    assert 'reauth-ok' in fresh and 'reauth-ok' not in stale and fresh.count('name="reauth"') < stale.count('name="reauth"'), 'M4'
    # M4: hidden fields change nothing on the server: after the five minutes a protected change without the password is
    # refused and efactl is not called; inside them it runs.
    outputs['schema']['api-set'] = {'title': 'REST API: switch', 'writes': True, 'args': [{'name': 'mode', 'label': 'on or off', 'required': True}]}
    assert 'api-set' in REAUTH_COMMANDS
    for age, runs in ((REAUTH_SECONDS + 1, False), (REAUTH_SECONDS - 30, True)):
        with client.session_transaction(**https) as sess:
            sess['reauth'] = time.time() - age
        calls_m4 = len(calls)
        page_m4 = client.post('/run/api-set', data={'csrf': 'token', 'mode': 'on'}, follow_redirects=True, **https).get_data(as_text=True)
        assert any(call[0] == 'api-set' for call in calls[calls_m4:]) == runs, (age, calls[calls_m4:])
        assert runs or 'Confirm this change with your password and your 2FA code.' in page_m4
    with client.session_transaction(**https) as sess:
        sess.pop('reauth', None)
    outputs['schema'].pop('api-set')
    with app.test_request_context('/'):
        call_command({'name': 'x-set', 'args': [{'name': 'senders', 'label': 'Senders; - for none'}, {'name': 'note', 'label': 'Note'}]},
                     {'senders': 'a.example', 'senders__clear': 'on', 'note': '', 'note__clear': 'on'})
    assert calls[-1] == ('x-set', '--senders=-', '--note='), calls[-1]
    # Only "- for none" and "- empties ..." clear; another use of - on the console gets no tick box.
    assert efa_help.web_label('Allowed admin networks, each with a comment; - empties the list')['clear']
    assert efa_help.web_label('PDF file to write, - for stdout (command line)') == {'label': 'PDF file to write', 'placeholder': '', 'clear': False, 'yes': False}

    failing += ['settings', 'status']
    assert 'settings failed' in client.get('/p/flow', **https).get_data(as_text=True)
    assert 'Unknown' in client.get('/', **https).get_data(as_text=True)
    print('self-test ok')


def portal_only(flask_app):
    """The portal keeps only the routes of the users, under /portal/; the code of the others is not reachable at all."""
    methods = {}
    for rule in flask_app.url_map.iter_rules():
        if rule.endpoint in PORTAL_ROUTES and not (rule.endpoint == 'logout' and rule.methods == {'GET', 'HEAD', 'OPTIONS'}):
            methods.setdefault(rule.endpoint, set()).update(rule.methods)
    flask_app.url_map = flask_app.url_map_class()
    for endpoint, path in PORTAL_ROUTES.items():
        flask_app.url_map.add(flask_app.url_rule_class(path, endpoint=endpoint, methods=methods[endpoint]))
    for endpoint in [name for name in flask_app.view_functions if name not in PORTAL_ROUTES]:
        flask_app.view_functions.pop(endpoint)


if PORTAL:
    portal_only(app)


if __name__ == '__main__':
    if '--self-test' in sys.argv:
        self_test()
        sys.exit(0)
    with open(PORTAL_SECRET if PORTAL else SECRET_FILE, 'rb') as secret:
        app.secret_key = secret.read()
    # The templates compiled before the first request: that took 0.2 to 0.3 s on the first page after a start.
    for template in (MAIN, LOGIN, FAILED, LINK_PAGE, LINK_WARNING, MAIL_PAGE, LOAD_CARD):
        app.jinja_env.from_string(template)
    if not PORTAL:
        threading.Thread(target=load_loop, daemon=True).start()
        # The slow reads of the main admin once at the start, so the first dashboard does not wait for them.
        threading.Thread(target=lambda: concurrent.futures.ThreadPoolExecutor(max_workers=4).map(
            lambda name: efactl_read(name, []), [name for name in READ_CACHE_SECONDS if name not in ON_DEMAND and name not in READ_CACHE_LATER]), daemon=True).start()
    serve(app, host='127.0.0.1', port=8081 if PORTAL else 8080, threads=8)
