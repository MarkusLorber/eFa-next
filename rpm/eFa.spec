# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Markus Lorber and eFa-next contributors
# Author: Markus Lorber, Lukasz Galusinski
#
# eFa-next: first-run setup programs plus the eFa-next programs (efactl,
# efa-web.py, efa-init.py, ...). Those come from the source folder next/,
# laid out like the target file system; build/build-rpms.py --next-dir adds it.

# Keep the build host name out of the package header.
%global _buildhost localhost
%global __brp_python_bytecompile %{nil}

Name:           eFa-next
Version:        6.0.0.11
Release:        1%{?dist}
Summary:        eFa-next email filter appliance
License:        AGPL-3.0-or-later
URL:            https://github.com/MarkusLorber/eFa-next
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch
# Replaces the package eFa of 6.0.0.4 and older.
Provides:       eFa = %{version}-%{release}
Obsoletes:      eFa < 6.0.0.4.1

Requires:       eFa-next-base = 1:%{version}-%{release}
# Used by the eFa-next programs in next/.
Requires:       python3-flask
Requires:       python3-waitress
Requires:       python3-PyMySQL
Requires:       python3-pymilter
# The journal of the cluster master is encrypted (Fernet).
Requires:       python3-cryptography
Requires:       python3-certbot-nginx
Requires:       certbot
Requires:       bind-utils
Requires:       gnupg2
Requires:       tar
Requires:       openldap-clients
# PDF-1: letters outside Western European ones in the PDF reports.
Requires:       dejavu-sans-fonts
# G7-24: Chinese and Japanese in PDF reports; without it such letters become '?'.
Recommends:     google-droid-sans-fonts
# 6.0.0.9: Arabic and Hebrew in PDF reports (Noto Sans, OFL-1.1); without them DejaVu Sans is used. Same names on EL9 and EL10;
# on EL9 the Arabic one is in CRB, so a host without CRB installs without it.
Recommends:     google-noto-sans-arabic-fonts
Recommends:     google-noto-sans-hebrew-fonts
Obsoletes:      clamav-unofficial-sigs
Requires:       python3
# Content disarm and the PDF encryption. A dependency since 2026-11-17: installed later by efactl, it waited for the package
# window (minute 20 to 50), so a new host whose first boot fell outside it kept content disarm off.
Requires:       qpdf
# G7-5: only for Pyzor (EPEL), installed when it is switched on.
Suggests:       pyzor
Requires:       sudo
Requires:       systemd

%description
eFa-next turns an EL9 host into an email filter gateway. This package
holds the first-run setup (the program that applies the wizard answers
and the after-first-boot job), the backup job and the eFa-next programs.

%prep
%setup -q

%build

%install
cp -a root/. %{buildroot}/
: > next-files.list
if [ -d next ]; then
    cp -a next/. %{buildroot}/
    ( cd next && find . \( -type f -o -type l \) | sort ) | sed 's|^\./|/|' |
    while IFS= read -r f; do
        case "$f" in
            /etc/*) echo "%%config(noreplace) $f" ;;
            *) echo "$f" ;;
        esac
    done > next-files.list
    # efactl runs for every page of the web interface: as a module Python keeps its bytecode instead of compiling 17,000 lines per call.
    mv %{buildroot}/usr/sbin/efactl %{buildroot}/usr/lib/eFa/python/efactl_main.py
    printf '%%s\n' '#!/usr/bin/python3' '# The code of efactl is /usr/lib/eFa/python/efactl_main.py.' 'import sys' \
        "sys.path.insert(0, '/usr/lib/eFa/python')" 'import efactl_main' 'sys.exit(efactl_main.main())' > %{buildroot}/usr/sbin/efactl
    chmod 0755 %{buildroot}/usr/sbin/efactl
    echo /usr/lib/eFa/python/efactl_main.py >> next-files.list
fi

%pre
# Stop before any file changes on an eFa 5 system, first install too (use efa-migrate).
if [ -e /etc/MailScanner/MailScanner.conf ]; then
    echo "eFa: /etc/MailScanner/MailScanner.conf exists: this is an eFa 5 system." >&2
    echo "eFa-next: upgrade stopped, nothing was changed. Use efa-migrate." >&2
    exit 1
fi
mkdir -p /var/lib/rpm-state/eFa
# First install unless eFa-next 6 or later is set up here (its version file is written only when every step passed):
# replacing the packages eFa and eFa-base of 6.0.0.4 (Obsoletes) is an upgrade, an eFa 5 host is a first install.
# Also a reinstall after a first install whose setup failed: without the version file the setup has not finished yet.
# A set-up host is never a first install, also when the version file is gone: the first-install steps would replace
# its nginx, rspamd and Postfix settings.
if ! grep -Eqs '^eFa-([6-9]|[1-9][0-9])\.' /etc/eFa-next-Version /etc/eFa-Version && ! grep -Eqs '^[[:space:]]*CONFIGURED[[:space:]]*:[[:space:]]*YES' /etc/eFa/eFa-Config; then
    touch /var/lib/rpm-state/eFa/first-install
fi
exit 0

%posttrans
mode=upgrade
if [ -e /var/lib/rpm-state/eFa/first-install ]; then
    mode=first-install
fi
rm -f /var/lib/rpm-state/eFa/first-install
# Bytecode of eFa-next programs next to /usr/sbin and /usr/local/sbin belongs to no package (a program loaded as a module):
# only files of eFa-next go, the folder only when it is empty then.
for cache in /usr/sbin/__pycache__ /usr/local/sbin/__pycache__; do
    [ -d "$cache" ] || continue
    find "$cache" -maxdepth 1 -type f -name 'efa*.pyc' -delete
    rmdir "$cache" 2>/dev/null || :
done
# The ExecStartPre drop-ins of the security minimum (postfix, nginx, dovecot) and efa-floor-guard.path count from here on, before
# efa-next-setup sets the limit and enables the path unit; the file trigger of systemd would reload only after this script.
systemctl daemon-reload >/dev/null 2>&1 || :
# The bytecode of every module, checked by the hash of its source: the build clamps all times to SOURCE_DATE_EPOCH, so a
# changed module of the same size kept its old bytecode by time and size, and an upgrade ran old code.
# efactl among them, written here instead of by the first web request.
python3 -m compileall -q -f --invalidation-mode checked-hash /usr/lib/eFa/python >/dev/null 2>&1 || :
# 6.0.0.10: the dnf plugin efa_guard, a link in the plugin folder of the dnf of this host (python3.9 on EL9, 3.12 on EL10, also
# after a release upgrade): dnf update takes eFa-next with backup, health check and the way back.
plugins=$(python3 -c 'import dnf, os; print(os.path.join(os.path.dirname(os.path.dirname(dnf.__file__)), "dnf-plugins"))' 2>/dev/null) &&
    [ -d "$plugins" ] && ln -sfn /usr/lib/eFa/python/efa_dnf_guard.py "$plugins/efa_guard.py" || :
# The own setup of the eFa-next programs comes first: if it fails, the version file stays unwritten.
/bin/sh /usr/lib/eFa/setup/efa-next-setup "$mode" && /usr/sbin/efa-configure --package-hook eFa "$mode" --package-version %{version}
result=$?
# rspamd reads the version for its headers when it loads its config.
systemctl try-reload-or-restart rspamd >/dev/null 2>&1 || :
exit $result

%preun
if [ "$1" -eq 0 ]; then
    # The bytecode belongs to no package: it goes with the last one, else a new install could find it.
    rm -rf /usr/lib/eFa/python/__pycache__
    systemctl --no-reload disable --now efa-setup-reboot.path >/dev/null 2>&1 || :
    # The guard of the security minimum goes with the package; its drop-ins leave with the files, the reload is in %postun.
    systemctl --no-reload disable --now efa-floor-guard.path >/dev/null 2>&1 || :
    systemctl --no-reload disable efa-firstboot.service efa-kickstart.service >/dev/null 2>&1 || :
fi

%postun
if [ "$1" -eq 0 ]; then
    find /usr/lib/python3*/site-packages/dnf-plugins -maxdepth 1 -name efa_guard.py -type l -delete 2>/dev/null || :
    systemctl daemon-reload >/dev/null 2>&1 || :
fi

%files -f next-files.list
/usr/lib/eFa/python/efa_apply.py
/usr/lib/eFa/python/efa_firstboot.py
%attr(0755,root,root) /usr/sbin/efa-apply
%dir /usr/libexec/eFa
%attr(0755,root,root) /usr/libexec/eFa/efa-firstboot
/usr/lib/systemd/system/efa-firstboot.service
/usr/lib/systemd/system/efa-kickstart.service
/usr/lib/systemd/system/efa-setup-reboot.path
/usr/lib/systemd/system/efa-setup-reboot.service
%config(noreplace) /etc/cron.d/eFa-Backup.cron

%changelog
* Fri Jan 01 2027 Markus Lorber - 6.0.0.11-1
- 6.0.0.11: security update (EFA-2026-011): content disarm of active PDFs, HTML and zips, tenant separation of the mail log
  and the quarantine, a change of an HA node as its login, a wait per login name, security releases at once (within 15
  minutes), the way of a mail step by step (mail-trace); see CHANGELOG.md.

* Wed Dec 30 2026 Markus Lorber - 6.0.0.10-1
- 6.0.0.10: rspamd 4.3.5 at least (EFA-2026-010), staged update of a cluster (version check, progress bar, urgent update),
  threat feed preset openphish, hold reason in the mail queue, faster pages, mails to root and the admins only when needed,
  dnf update with eFa-next, security contact without bug bounty; see CHANGELOG.md.

* Mon Dec 07 2026 Markus Lorber - 6.0.0.9-1
- 6.0.0.9: outage mode (mail continuity), emergency login of the user portal, solve or ignore findings of the security check, PDF reports in Arabic and Hebrew, post-quantum hybrid key exchange for cluster and provisioning API and hybrid keys for held mail; see CHANGELOG.md.

* Sun Nov 29 2026 Markus Lorber - 6.0.0.8-1
- 6.0.0.8: no root login through SSH, pre-patch mitigations, header analysis on the mail page, language of a mail with FastText, clamd without network; see CHANGELOG.md.

* Wed Nov 25 2026 Markus Lorber - 6.0.0.7-1
- 6.0.0.7: content rules, shared cluster fuzzy store and quarantine, DKIM keys in a PKCS#11 module, uplink failover, mail flow picture, community YARA rules, outbound CDR; see CHANGELOG.md.

* Mon Nov 23 2026 Markus Lorber - 6.0.0.6.8-1
- 6.0.0.6.8: with eFa-next-base 6.0.0.6.8 (rspamd 4.3.1); the CI checks that a virus scan without a verdict fails the scan; see CHANGELOG.md.

* Sun Nov 22 2026 Markus Lorber - 6.0.0.6.7-1
- 6.0.0.6.7: 2FA required for every admin, the compliance file of each release (JSON, Markdown, OSCAL), the base system updates with dnf, cluster hardening and break-glass admin, GDPR erasure, file check, restore test, incident reports; see CHANGELOG.md.

* Thu Nov 19 2026 Markus Lorber - 6.0.0.6.6.2-1
- 6.0.0.6.6.2: a cluster node keeps following its master when Fail2Ban or one journal entry fails, and the master raises an alarm when a node lags or stops; see CHANGELOG.md.

* Wed Nov 18 2026 Markus Lorber - 6.0.0.6.6.1-1
- 6.0.0.6.6.1: the status answer of a cluster node works again (the master saw every node as not reachable); settings files sent by the master get the owner of the settings table, not root:root; the second factors of the logins go to the nodes; web HTTP/2 off by default (nginx CVE-2026-123007, -123633, -121810, -113425); see CHANGELOG.md.

* Wed Nov 18 2026 Markus Lorber - 6.0.0.6.6-1
- 6.0.0.6.6: release upgrade to EL10 with leapp 0.25 (vendor maps 2.0.0, signing keys), SELinux module 1.4.1 for AlmaLinux 10.3, port 587 and checks after the upgrade, clusters of EL9 and EL10 nodes updated one at a time, guided 2FA setup and pages by task; see CHANGELOG.md.

* Wed Nov 18 2026 Markus Lorber - 6.0.0.6.5-1
- 6.0.0.6.5: 2FA set up again after a reset, Let's Encrypt behind split-horizon DNS, migration checks first; see CHANGELOG.md.

* Sun Nov 15 2026 Markus Lorber - 6.0.0.6.4-1
- 6.0.0.6.4: one Update card with versions, progress bar, step and time left; see CHANGELOG.md.

* Sat Nov 14 2026 Markus Lorber - 6.0.0.6.3-1
- 6.0.0.6.3: mail log search window, page Privacy & Compliance, language pill, dashboard and footer; see CHANGELOG.md.

* Sat Nov 14 2026 Markus Lorber - 6.0.0.6.2-2
- With eFa-next-base 6.0.0.6.2-2 (rspamd 4.3.0 really pulled along).

* Sat Nov 14 2026 Markus Lorber - 6.0.0.6.2-1
- 6.0.0.6.2: rspamd 4.3.0 is the minimum (worker crash, milter use-after-free, ARC and Authentication-Results); see CHANGELOG.md.

* Sat Nov 14 2026 Markus Lorber - 6.0.0.6.1-1
- 6.0.0.6.1: the 2FA of the main admin is never removed as a left-over row; a missing 2FA table refuses the login (S38); see CHANGELOG.md.

* Fri Nov 13 2026 Markus Lorber - 6.0.0.6-2
- 6.0.0.6 final: a test build of 6.0.0.6-1 (EL10, November 12) was online; -2 replaces it through a normal update.

* Tue Nov 10 2026 Markus Lorber - 6.0.0.6-1
- 6.0.0.6: security fixes first (web interface without sudo, restore, single sign-on, login directories); see CHANGELOG.md.

* Tue Nov 10 2026 Markus Lorber - 6.0.0.5.2-1
- 6.0.0.5.2: migration from eFa 5 (sender_access no longer read once moved), SELinux quiet without IPv6; see CHANGELOG.md.

* Mon Nov 09 2026 Markus Lorber - 6.0.0.5.1-1
- 6.0.0.5.1: security fixes (web forms, rspamd repository over https, settings files); see CHANGELOG.md.

* Sun Nov 08 2026 Markus Lorber - 6.0.0.5-1
- 6.0.0.5: security and protection additions, offline bundles, CVE watch, four-eyes approvals; see CHANGELOG.md.

* Sat Nov 07 2026 Markus Lorber - 6.0.0.4.1-1
- Packages renamed to eFa-next and eFa-next-base; they replace eFa and eFa-base, settings stay.
- 6.0.0.4.1: BEC checks on for new installs, subdomain trick and other domain endings caught; see CHANGELOG.md.

* Sat Nov 07 2026 Markus Lorber - 6.0.0.4-1
- 6.0.0.4: fast web interface, tenants and roles, quarantine self-service, link check, CDR, BEC, DMARC reports, TLS profiles, uplinks; see CHANGELOG.md.

* Thu Nov 05 2026 eFa-next contributors - 6.0.0.3-1
- Clean-room rebuild of the setup programs and packaging.
