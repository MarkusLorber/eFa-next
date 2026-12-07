# 9. Sicherheit und Sicherheitsstandards

Die Seiten *Sicherheit & Datenschutz › Sicherheitsstandards*, *Sicherheit & Datenschutz › Sicherheit* und *Sicherheit & Datenschutz › Firewall*.

## Sicherheitsstandards

*Sicherheitsstandards* (nur Super-Admins, mit frischem zweitem Faktor) wendet anerkannte Standards an und prüft sie:

| Standard | Was das Anwenden setzt |
|---|---|
| BSI TR-02102-2 (TLS) | TLS-Profil `bsi` |
| BSI TR-02102-1 (Schlüssellängen) | nichts: vorhandene Schlüssel werden gemeldet, nicht ersetzt |
| BSI TR-02102-4 (SSH) | SSH-Profil `bsi` (nur ECDSA-Host-Keys: Clients sehen einen neuen Host-Key; mlkem768x25519 als bewusste Abweichung, sntrup761x25519, wo sshd kein ML-KEM kennt), mit automatischem Rückweg nach 10 Minuten |
| BSI TR-03116-4 (TLS in Bundesbehörden) | TLS-Profil `bsi` |
| BSI TR-03108 (sicherer Mailtransport) | TLS-Profil `bsi`, DANE für ausgehende Mail |
| RFC 9325 (BCP 195) | TLS-Profil `rfc9325` (oder `bsi`, wenn jetzt gesetzt) |
| Mozilla modern | Weboberfläche nur TLS 1.3; Port 587 bleibt bei TLS 1.2 |
| Mozilla intermediate | TLS-Profil `rfc9325` |
| NIST SP 800-52 Rev. 2 | TLS-Profil `rfc9325` |
| CIS AlmaLinux OS 9/10 (sshd, sysctl, Krypto-Richtlinie) | SSH-Profil `bsi`, Kernel-Härtung |

![Sicherheitsstandards](../images/manual/standards.png)

So geht es:

1. **Wählen:** einen oder mehrere Standards. Eine **Vorschau** zeigt jede Einstellung mit dem Wert jetzt und danach, dazu die
   Warnungen. Noch ändert sich nichts.
2. **Anwenden:** Von den gewählten Standards gilt je Einstellung der strengste Wert, nie unter der Grenze von eFa-next und nie
   schwächer als jetzt. Vorher werden ein Rücksprungpunkt und ein Audit-Eintrag geschrieben.
3. **Zurück** zu den Einstellungen davor mit *Sicherheitsstandards: zurück zu den Einstellungen davor*.
4. **Prüfen:** Täglich und auf Abruf wird jeder Standard, gewählt oder nicht, gegen die wirksamen Einstellungen geprüft:
   *erfüllt*, *übererfüllt*, *nicht erfüllt* oder *braucht DNS-Einträge oder ein Postfach*, mit dem Grund jedes Befunds. Das
   Ergebnis steht im Dashboard und im PDF des Härtungsberichts.

```bash
sudo efactl standards-set --select "bsi-02102-2 moz-modern"              # Vorschau
sudo efactl standards-set --select "bsi-02102-2 moz-modern" --apply yes  # anwenden (bei Warnungen zusätzlich --confirm yes)
sudo efactl standards-check
sudo efactl standards-rollback
```

Port 25 bleibt opportunistisch (TLS, wenn der Absender es anbietet), außer *TLS auf Port 25 verlangen* wird bewusst gewählt.
eFa-next behält X25519 und den quantensicheren Hybrid X25519MLKEM768 und meldet sie als Abweichung, wo ein Standard sie noch nicht
nennt. Details und die Tabelle der Abweichungen: [tls-profiles.md](../tls-profiles.md#security-standards-choose-apply-check).
Der Härtungsbericht zeigt je Dienst, ob er den Hybrid anbietet (Web, Mail, SSH, Cluster, Bereitstellungs-API); Mail kann es mit dem
Postfix von EL9 und EL10 noch nicht ([tls-profiles.md](../tls-profiles.md#post-quantum-hybrid-key-exchange)).

### Der Härtungs-Assistent

Die Seite beginnt mit dem Assistenten **Diesen Server härten** (Super-Admins; *Sicherheit* verlinkt ihn als *Härtungs-Assistent*),
in sechs Schritten:

1. **Standards:** die Standards ankreuzen, vorbelegt mit der wirksamen Wahl, jeder mit dem Stand der letzten Prüfung.
2. **Port 25:** opportunistisch lassen (empfohlen, RFC 3207) oder TLS verlangen, mit der Zahl der Sitzungen ohne TLS der letzten
   7 Tage.
3. **Betriebssystem:** je Punkt sein Stand und *härten* oder *so lassen*, vorgewählt, wo ein gewählter Standard es verlangt:
   SSH-Profil BSI, Kernel-Einstellungen, auditd, chronyd, sshd-Optionen nach CIS, Passwort-Hashverfahren, Rechte von
   `/etc/shadow`, Krypto-Richtlinie, Firewall-Wache. Nur Hinweise, nie automatisch: SELinux erzwingend, OS-Updates, neue
   Hostschlüssel. Fremde Dienste und offene Ports werden gelistet, nie gestoppt.
4. **eFa-next:** die eigenen Schalter (Dienst-Sandbox, Sperre nach Fehlanmeldungen, strenges Audit, Prüfung gegen Datenlecks,
   TLS-Minimum, DANE, automatische Updates und mehr) mit ihrem Stand.
5. **Vorschau:** jede Änderung (Einstellung, jetzt, danach, warum), die Warnungen und was der Assistent nicht ändert
   (Zertifikatsschlüssel, DKIM-Schlüssellänge, DNS-Einträge, Root-Anmeldung).
6. **Prüfen und anwenden:** Passwort und 2FA-Code einmal, ein Rücksprungpunkt für alles, danach die neue Prüfung je Standard.
   Wurde das SSH-Profil geändert: innerhalb von 10 Minuten neu per SSH anmelden und bestätigen, sonst geht es von selbst zurück.

Nur strenger, nie schwächer; `PermitRootLogin` wird hier nicht gesetzt (Root-Anmeldung über SSH ist immer aus, siehe unten). `efactl os-harden-status`
und `os-harden-set` setzen die Punkte des Betriebssystems auf der Konsole.

## Dienst-Sandbox (systemd)

Die Dienste von Drittanbietern bekommen eine systemd-Sandbox: ein schreibgeschütztes System mit nur den Ordnern, die der
jeweilige Dienst schreibt, kein /home, ein eigenes /tmp, schreibgeschützte Kernel-Einstellungen und Control Groups.

| Modus | In der Sandbox | Gesetzt durch |
|---|---|---|
| `default` | rspamd, clamd, freshclam, Unbound | Neuinstallation und Migration von eFa 5 |
| `on` | dieselben plus Redis (Valkey auf EL10) und nginx | den Admin, bewusst |
| `off` | keiner | den Admin; das Dashboard zeigt dann einen Hinweis |

```bash
sudo efactl service-harden --mode default
sudo efactl service-harden-status
```

Jeder Dienst wird mit seiner Sandbox neu gestartet und muss 10 Sekunden laufen; einer, der das nicht tut, läuft wieder ohne,
und ein Ereignis meldet es. Ein Update behält den gesetzten Modus. Postfix und MariaDB bekommen nie eine Sandbox.

## TLS-Profile

*Sicherheit › TLS-Profil* wählt die TLS-Einstellungen aller Dienste auf einmal: **bsi** (Standard), **rfc9325**,
**mozilla-modern** oder **custom**. Die Untergrenze gilt für jedes Profil und lässt sich nicht senken: nur TLS 1.2 oder 1.3,
ECDHE, AEAD-Verfahren.

## Admin-Zugang

*Sicherheit › Admin-Zugang*:

- **Root-Anmeldung über SSH:** ab eFa-next 6.0.0.8 immer aus (`00-efa-root.conf`: `PermitRootLogin no`), auch für die
  SSH-Schlüssel von root. Melden Sie sich als Admin mit sudo-Rechten an; root bleibt die Konsole. Bei einem Upgrade bleibt die
  Root-Anmeldung an, bis sich ein anderer Admin mit vollen sudo-Rechten mindestens einmal erfolgreich über SSH angemeldet hat
  (das Journal von sshd, wtmp oder lastlog zeigt es), damit ein vergessenes Passwort nie aussperrt: bis dahin ist das Dashboard rot und nennt den
  Admin, als der Sie sich einmal anmelden; danach schaltet die Prüfung nach der nächsten Paketänderung sie ab (oder sofort
  `sudo efactl ssh-root-set --mode off --confirm yes`).
- **Web-Zulassungsliste:** Nur diese Netze erreichen SSH und die Weboberfläche. Eine Änderung wird nach 5 Minuten zurückgenommen,
  wenn Sie sie nicht bestätigen, damit ein Fehler Sie nicht aussperrt.
- **Fail2Ban**, die **Admin-Adresse** für Benachrichtigungen, Single Sign-on zur rspamd-Weboberfläche, Härtung des Webservers.

![Admin-Zugang: Root-Login über SSH](../images/manual/root-ssh.de.png)

Beim Upgrade, bis sich der andere Admin einmal angemeldet hat:

![Roter Hinweis im Dashboard](../images/manual/root-ssh-notice.de.png)

## Firewall

*Sicherheit › Firewall* zeigt und ändert die offenen Ports. Jede Änderung wartet auf *Bestätigen* und wird ohne nach 5 Minuten
zurückgenommen (`efactl firewall-confirm`, `firewall-revert`). Die **Firewall-Wache** prüft regelmäßig, ob die Regeln noch wie
gesetzt sind; der **Firewall-Test** prüft Ports und SMTP, wahlweise über eine eigene Prüfadresse von außen.

![Sicherheit](../images/manual/sec.png)

## Befunde der Sicherheits-Selbstprüfung: beheben oder ignorieren

Jeder Befund der Selbstprüfung (*Sicherheit › Zustand dieses Servers*, in Experte auch auf der Karte *Sicherheits-Selbstprüfung*)
hat den Knopf **Beheben oder ignorieren**. Er öffnet einen kleinen Assistenten über der Seite:

- **Beheben** (wo eFa-next für diese Art Befund einen Assistenten hat): Er fragt nach dem Weg, zeigt genau, was sich ändert, und
  wendet es nach Passwort und 2FA-Code mit einem Aufruf an. Die Prüfung dieses Befunds läuft sofort erneut und sagt, ob er weg ist.
  - *Interface in einer Zone, die alles hereinlässt* (`trusted`): Das Interface wechselt in eine Zone wie `public`. eFa-next hält
    seine eigenen Ports (Mail, Web, SSH) und den Cluster-Port für die anderen Knoten offen; Sie haken an, was von dem, was jetzt
    lauscht, sonst erreichbar bleibt, auf Wunsch nur aus gewählten Netzen. Wie jede Firewall-Änderung wird sie nach 5 Minuten
    zurückgenommen, wenn Sie sie nicht behalten (*Änderung behalten* im Assistenten oder *Bestätigen* im Firewall-Banner).
  - *Port im Netz offen* (er lauscht, und die Firewall lässt ihn von überall herein): nur aus gewählten Netzen erlauben, in der
    Firewall schließen oder den Dienst mit Kommentar als nicht zu eFa-next gehörend benennen
    (`/etc/eFa/security-check.d/local.conf`). Ein fremder Dienst wird nie gestoppt oder entfernt. Öffnet ein Bereich oder ein
    Firewall-Dienst mehr als diesen Port, nennt ihn der Assistent und ändert nichts: zuerst in der Firewall aufteilen.
  - *Regeln in einer Zone, die kein Verkehr erreicht*: ein Interface in diese Zone verschieben, die Adressen ihrer drop- und
    reject-Regeln in die Sperrliste `own` von eFa-next übernehmen (wirkt für jedes Interface) oder die Regeln entfernen; die
    Zonendatei wird vorher nach `/var/lib/eFa/firewall-zone-backup` kopiert. Es gibt nie einen Firewall-Reload.
  - *clamd/freshclam nicht in antivirus_t* und *fehlendes SELinux-Richtlinienpaket* (EL10): das Paket installieren, falls es
    fehlt, die Programme und die Virendatenbank neu kennzeichnen, danach startet neu, was in dieser Domäne läuft. Kommt ein Dienst
    nicht hoch, sagt es der Assistent.
  - *Signaturschlüssel von eFa 5*: wird nur entfernt, wenn kein Paket von eFa 5 mehr installiert ist.
  - Andere Befunde (TLS, SSH, Updates, Zertifikat, Relay): *Einstellung öffnen* führt zur Karte, die das ändert.
- **Eine Zeit lang ignorieren** (7, 30 oder 90 Tage) oder **Dauerhaft ignorieren**, jeweils mit Begründung (mindestens 5 Zeichen).
  Ein ignorierter Befund zählt nirgends (Stufe, Dashboard, Banner, Admin-Mail) und steht unter *Ignoriert* mit Begründung, Zeit
  und wer, mit *Wieder anzeigen*. Die Kachel der Sicherheitsprüfung im Dashboard nennt, wie viele Befunde ignoriert sind und wie
  viele davon Probleme. Ignorieren verdeckt nie Neues oder Schlimmeres: Eine Warnung, die zum Problem wurde, eine neue Meldung
  zum selben Paket oder ein anderer ausgefallener Dienst erscheint wieder, und wenn ein befristetes Ignorieren endet, kommt ein
  Problem wieder per Mail. Ein *Problem* dauerhaft zu ignorieren, oder etwas dauerhaft auf anderen Knoten, fragt Passwort und
  2FA-Code; ein API-Token kann es nicht. Ignorierte Befunde liegen je
  Host in `/etc/eFa/security-ignore.json` (im Backup und im Einstellungsexport, Teil `security`; bleiben bei Updates erhalten).

![Der Assistent eines Befunds: beheben oder ignorieren](../images/manual/secfix-start.de.png)

![Was sich ändert, bevor etwas angewendet wird](../images/manual/secfix-preview.de.png)

Jede Änderung kommt ins Audit-Log (`efactl security-ignore`, `security-fix`; beheben dürfen Super-Admins, ignorieren `settings.edit`).
Mit Vier-Augen-Prinzip wartet das Beheben auf einen zweiten Admin. Wird eine Firewall-Änderung zurückgenommen, ist ihr Befund wieder da.

**Cluster**: Auf dem Master zeigt *Befunde aller Knoten* die Befunde jedes Knotens, nach der Seite geladen; derselbe Befund auf
mehreren Knoten ist eine Zeile mit seinen Knoten, nicht erreichte Knoten werden genannt. Der Assistent wendet dort *auf diesem
Knoten*, *auf Knoten X* oder *auf allen Knoten mit diesem Befund* an: zuerst der Master, dann Knoten für Knoten im Hintergrund,
jeder Knoten mit eigenem Rückweg. Der Master behält eine Firewall-Änderung eines Knotens erst, wenn er ihn danach wieder über den
Cluster-Kanal erreicht; ein Knoten, der scheitert, hält nichts anderes auf. Ignorieren für alle Knoten wird auf jedem Knoten mit
dem Befund gespeichert. Knoten nehmen diese Aufträge nur von ihrem Master an (gegenseitiges TLS, ein Auftrag gilt einmal). Ein
Knoten zeigt nur seine eigenen Befunde. Im Audit-Log des Knotens steht der Admin des Masters.

## Weitere Karten der Seite Sicherheit

| Karte | Was sie tut |
|---|---|
| Angriffswarnung | letztes Ergebnis und Empfindlichkeit der Angriffsprüfung (Kapitel 4) |
| Adress-Ausspähung | sperrt Absender, die in wenigen Minuten viele unbekannte Empfänger probieren |
| Fehlanmeldungen | Sperre nach Fehlanmeldungen an Weboberfläche, Portal, API und Port 587 |
| Leerlaufzeit der Admin-Sitzungen | Admin-Sitzungen enden nach 5, 10, 15, 30 oder 60 Minuten ohne Aktivität (Standard 60; das Benutzerportal bleibt bei 60). Länger fragt das Passwort erneut |
| Sicherheits-Selbstprüfung | prüft den Host täglich; wahlweise neue Passwörter gegen bekannte Datenlecks (Have I Been Pwned, k-Anonymität: nur ein Hash-Anfang verlässt den Host) |
| CVE-Wache | gleicht die installierten Pakete mit veröffentlichten Schwachstellen ab |
| Konfigurationsverlauf | jede Änderung mit altem und neuem Wert; *Rückgängig* nimmt eine zurück |
| Vier-Augen-Prinzip | gewählte Änderungen brauchen die Zustimmung eines zweiten Admins |
| Milter-Gesundheit | überwacht die Milter und was mit Mail geschieht, wenn einer ausfällt |
| Einrichtungsvariante | geführt oder manuell, Re-Setup, die Konsolen-2FA (Kapitel 2, 3) |
| Mindestsicherheit | die Untergrenzen, unter die keine Einstellung geht, und ihre Prüfung |
| SSH-Profil | die SSH-Verfahren (`bsi`), mit automatischem Rückweg nach 10 Minuten |
| Härtungsbericht | der Zustand aller Härtungsschalter, auch als PDF (`/hardening.pdf`) |

Alle Änderungen aus Web und Konsole stehen im Audit-Log (*Benutzer › Audit-Log*).

## Dateiprüfung ohne Wazuh

*Dateiprüfung: an oder aus* auf der Seite Datenschutz & Compliance (`efactl fim-set --mode on`, ab Werk aus) führt eine
Basislinie von /etc/eFa, /etc/postfix, /etc/rspamd/local.d und /etc/nginx: SHA-256, Größe und Zeit jeder Datei, signiert mit
dem Sicherungsschlüssel dieses Hosts. Vor jeder Änderung über efactl (Weboberfläche, Konsole, Timer) werden die Dateien mit ihr
verglichen, nach der Änderung wird sie erneuert: Es zählt nur eine Änderung außerhalb von efactl, etwa mit einem Editor oder
einem anderen Programm. Die Prüfung vor einer Änderung vertraut Größe und Zeit; einmal am Tag wird jede Datei neu gehasht. Eine
Änderung außerhalb von efactl löst das Ereignis `config_file_changed` aus (Wazuh-Regel 108200) und bleibt unter *Dateiprüfung:
Status*, bis ein Admin sie annimmt (`efactl fim-accept --file <Pfad>` oder `all`). Die Paket-Einrichtung erneuert die Basislinie am Ende eines Updates; ein Update über eFa-next (automatisch oder *System aktualisieren*) wird vor dnf geprüft, ein Update von Hand mit dnf nicht. Ein neuer Lauf des Einrichtungsassistenten
ändert Dateien außerhalb von efactl: danach annehmen. Mit dem Wazuh-Agenten überwacht zusätzlich dessen Dateiintegrität
(Regel 108050) dieselben Ordner.

## Sicherheitsrichtlinie

Wie Schwachstellen gemeldet und behandelt werden, welche Versionen Korrekturen bekommen, und die Sicherheitshinweise:
[SECURITY.md](../../SECURITY.md). Das Konzept dahinter: [security-model.md](../security-model.md) und
[SECURITY-DESIGN.md](../SECURITY-DESIGN.md).

Weiter: [Netzwerk, DNS und Zertifikat](10-network-dns.de.md) · Zurück: [Handbuch](README.de.md)
