# 5. Mail, Quarantäne und Logs

Die Menügruppe *Mail & Quarantäne*.

## Mail-Routing

*Domains & Routing › Mail-Routing* legt fest, für welche Domains eFa-next Mail annimmt und wohin es sie zustellt.

![Mail-Routing](../images/manual/flow.png)

| Karte | Was eingestellt wird | Konsole |
|---|---|---|
| Domains & Ziele | eine Zeile je Domain mit dem Mailserver, der sie annimmt (`host` oder `host:port`) | `efactl transport-set --domain example.com --action add --destination mail.example.com` |
| Relay-Netze & Smarthost | die Netze Ihrer eigenen Mailserver, die über eFa-next hinaus senden dürfen (*Netze hinzufügen*, dann *Anwenden*), ein Smarthost | `relay-networks-add`, `relay-networks-apply`, `smarthost-set` |
| Einlieferer | Anmeldungen, die über Port 587 senden, Sendelimits, übernommene Konten | `submitter-set`, `outbound-limits-set`, `hijack-list` |
| Header-Datenschutz | für welche Absenderdomains oder Einlieferer interne Header aus ausgehender Mail entfernt werden | `header-privacy-set` |
| Limits & Empfängerprüfung | größte Mail; jeden Empfänger vor der Annahme bei Ihrem Mailserver prüfen | `message-size-set`, `recipient-verification-set` |
| TLS mit Partnern | TLS (wahlweise mit geprüftem Zertifikat) zu genannten Partnerdomains verlangen | `tls-partner-set` |

Anleitungen je Mailplattform: [Microsoft 365](../guide-microsoft-365.md), [Google Workspace](../guide-google-workspace.md),
[Exchange Server](../guide-exchange.md).

## Zurückgehaltene Mail

*Täglich › Zurückgehaltene Mail* ist Mail, die eFa-next für ihre Empfänger aufbewahrt, statt sie abzuweisen. Sie ist
aus, bis sie unter *Einstellungen* am Ende der Seite eingeschaltet wird (`efactl uq-set`): ab welcher Punktzahl Mail behalten
wird, wie viele Tage, ob jeder Empfänger täglich eine Übersicht mit Links bekommt und ob Benutzer allein freigeben dürfen.

![Zurückgehaltene Mail](../images/manual/held.png)

- *Freigeben* stellt eine Mail zu, *Admin fragen*, wenn der Benutzer nicht allein freigeben darf, *Absender erlauben* /
  *Absender sperren* machen eine Regel für diesen einen Empfänger.
- *Text* zeigt die Mail als reinen Text: Links sind nicht klickbar, nichts wird nachgeladen; Anhänge werden nur aufgelistet.
- Ein Virus kommt nur durch einen Super-Admin hinaus.
- *Spam-Meldungen*: Mails, die Benutzer als Spam oder erwünscht gemeldet haben, warten hier auf die Entscheidung eines Admins,
  bevor rspamd daraus lernt.

Benutzer sehen ihre eigene zurückgehaltene Mail im **Benutzerportal** (`/portal/login`), mit denselben Knöpfen, eigenen Erlaubt-
und Sperrlisten, Newslettern und eigener Spamgrenze, wo der Admin es erlaubt, *Meine Mail zurückholen* und *Notfallzugriff auf
meine Mail*. Zurückgehaltene Mail kann je Mandant verschlüsselt gespeichert werden (`efactl uq-encrypt-set --mode on`). Details:
[mail-and-quarantine.md](../mail-and-quarantine.md).

## Quarantäne

*Täglich › Quarantäne* enthält Spam und Viren, die in der Mail-Warteschlange zurückgehalten werden. *Zustellen* und
*Header* erscheinen in der Zeile unter der Maus; alle Aktionen stehen im Menü „…" der Zeile. Mehrere Zeilen ankreuzen, um sie auf
einmal zuzustellen, zu löschen oder ihre Absender zu sperren; jede Sammelaktion fragt vorher.

Ein auf Mandanten oder Domains beschränkter Admin sieht nur die eigenen Empfänger einer zurückgehaltenen Mail. *Zustellen* und
*Löschen* wirken nur für sie (6.0.0.11); eine Mail, die auch an einen anderen Kunden dieses Servers ging, bleibt für dessen
Empfänger in Quarantäne. Sind alle Empfänger erledigt, verlässt die Mail die Warteschlange. Ein Super-Admin stellt für alle
übrigen Empfänger zu oder löscht für sie. Das Audit-Log nennt die erledigten und die weiter zurückgehaltenen Empfänger.

![Quarantäne](../images/manual/quar.png)

<img src="../images/manual/phone-quar-dark.png" alt="Quarantäne auf dem Telefon, dunkles Farbschema" width="300">

*Einstellungen* legt fest, was in die Quarantäne geht und wie viele Tage es bleibt (`quarantine-set`, `quarantine-days-set`);
*Notfallzugriff* lässt Benutzer und Admins eingehende Mail lesen, während Ihr Mailserver nicht läuft (mit dem Betreff, auch
von Mail, die in der Warteschlange wartet): jede Mail wird gezeigt, ihre Anhänge werden einzeln gespeichert; ein ganzes Postfach geht als ZIP oder mbox hinaus (*Postfach exportieren*, einmal
innerhalb von 15 Minuten abzuholen). Die Kopien und ihre Betreffzeilen sind versiegelt; Absender, Empfänger, Größe und Zeit
stehen im Klartext in der Datenbank.

## Mail-Warteschlange

*Täglich › Mail-Warteschlange* listet die Mail, die Postfix noch nicht zugestellt hat: eine oder alle anhalten,
freigeben, neu einreihen oder löschen (`efactl queue-action`), oder *alle jetzt versuchen* (`queue-flush`). Der Zwischenspeicher
legt fest, wie lange Mail auf einen ausgefallenen Server wartet (etwa `5d`), *Alarm*, ab wie vielen wartenden Mails oder Stunden
der Admin benachrichtigt wird (`queue-alarm-set`).

![Mail-Warteschlange](../images/manual/queue.png)

## Ausfallmodus

Fallen die Mailserver hinter eFa-next aus (etwa Exchange oder Microsoft 365), hält *Täglich › Mail-Warteschlange ›
Ausfallmodus* ihre Mail 30 Tage in der Warteschlange, statt sie nach der Lebensdauer der Warteschlange (Standard 5 Tage) als
unzustellbar zurückzuschicken (`efactl continuity-set --mode on`). Er kann auch von selbst angehen (`--auto on`; bei einer Neuinstallation an, nach einem Upgrade aus, bis Sie ihn einschalten): Jede Minute
begrüßt eFa-next jeden empfangenden Server aus *Mail-Routing* per SMTP; nach 30 Minuten ohne den Gruß 220 geht der Modus an,
und wenn alle Server wieder antworten, geht er aus. Ein Server, der wieder antwortet, bekommt seine wartende Mail sofort; Postfix
beginnt mit wenigen Verbindungen (*Zwischenspeicher*, `initial_destination_concurrency`), damit er nicht überrannt wird.

![Ausfallmodus: Status und Schalter](../images/manual/outage-mode.de.png)

![Der Hinweis auf jeder Seite, solange der Modus an ist](../images/manual/outage-banner.de.png)

<img src="../images/manual/phone-outage-mode-dark.de.png" alt="Ausfallmodus auf dem Handy, dunkles Schema" width="300">

- **Zurück ohne Rückläufer.** Aus kürzt die Lebensdauer nicht sofort: Postfix vergleicht das Alter jeder Mail bei jedem Versuch
  mit der aktuellen Lebensdauer, Mail älter als 5 Tage käme sonst zurück. Die Lebensdauer geht erst zurück, wenn keine Mail in der
  Warteschlange älter als die frühere ist; bis dahin zeigt die Karte "auf dem Weg zurück". Eine neue Lebensdauer, die im Ausfall
  unter *Zwischenspeicher* gesetzt wird, gilt ab dann.
- **Platz.** Der Modus geht nur mit genug freiem Platz in `/var/spool/postfix` an (dreimal eine Reserve von 5 % der Platte,
  mindestens 1 GB). Solange er an ist, lehnt Postfix neue Mail vorübergehend ab (`452 4.3.1`, der Absender behält sie und versucht
  es später), bevor der freie Platz unter die doppelte Reserve fällt (`queue_minfree`), und der Admin wird gewarnt. Beim
  Einschalten von Hand zeigt die Karte, wie viele Tage der Platz bei der Mail des letzten Tages reicht: eine Schätzung, keine
  Garantie.
- **Alarm nach außen.** Jede Änderung geht an die Admin-Adresse, zusätzlich an eine *Alarmadresse* außerhalb der eigenen Domains
  (deren Mail würde auf den ausgefallenen Server warten) und an einen *Webhook*: eine https-Adresse, die einen POST mit JSON
  (`title`, `text`, `host`) bekommt, für einen Chat, einen Push-Dienst oder ein SMS-Gateway. Keine Weiterleitung wird befolgt, das
  Zertifikat wird geprüft; nie an diesen Host oder eine link-lokale Adresse. Beim Speichern geht ein Testalarm hinaus; ein Webhook,
  der scheitert, steht auf der Karte. Mit dem EU-Bezug der Einrichtung nur Dienste in der EU; sonst braucht ein Dienst, der nicht als EU-Dienst
  erkannt ist, die getippte Bestätigung (Audit-Log).
- **Keine Rückläufer an Fremde, kein Hinweis an Absender.** Die Empfängerprüfung bleibt an: Eine Adresse ohne gespeicherte Antwort
  des Servers bekommt `450`, der Absender versucht es später wieder. Absender bekommen keine Verzögerungsmeldung.
- **Cluster.** Jeder Knoten hat seine eigene Warteschlange (nie auf geteiltem Speicher). Die Karte des Masters zeigt jeden Knoten
  und den freien Platz aller als Puffer; ein Knoten mit zu wenig Platz lehnt neue Mail vorübergehend ab, so nehmen Absender den
  nächsten MX. Dafür braucht jeder Knoten seinen eigenen MX-Eintrag. Der Schalter geht an alle Knoten; die Überwachung jedes
  Knotens schaltet selbst. Die Notfall-Anmeldung eines Benutzers liegt auf dem Knoten, auf dem sie eingerichtet wurde (wie eine
  Passwortänderung): Benutzer melden sich im Portal dieses Knotens an.

Benutzer lesen ihre wartende Mail derweil im Benutzerportal (*Notfallzugriff auf meine Mail*), und das Portal zeigt einen Hinweis.
Fällt ihre normale Anmeldung mit der Mail aus (Single Sign-on über den Anbieter der Mail), hilft die **Notfall-Anmeldung**: vorher
im Portal unter *Notfall-Anmeldung* eingerichtet (ein eigenes Passwort und der Code der 2FA-App), gilt sie nur, solange der
Ausfallmodus an ist, und öffnet nur den Notfallzugriff auf die eigene Mail. Jede Anmeldung steht im Audit-Log.

![Der Hinweis im Benutzerportal](../images/manual/portal-banner.de.png)

![Notfall-Anmeldung: im Portal einrichten](../images/manual/emergency-login.de.png)

![Notfall-Anmeldung auf der Anmeldeseite des Portals](../images/manual/emergency-login-form.de.png)

![Notfallzugriff: ein Postfach exportieren](../images/manual/emergency-export.de.png)

<img src="../images/manual/phone-portal-outage-dark.de.png" alt="Benutzerportal auf dem Handy während eines Ausfalls, dunkles Schema" width="300">

## Mail-Log

*Täglich › Mail-Log* zeigt *Mail-Log: suchen* mit *Mail prüfen* daneben, darunter die Schaltfläche *Erweiterte Suche*.
Die schnelle Suche nimmt einen Suchbegriff; ihr Feld nimmt auch Filter:

| Filter | Findet |
|---|---|
| `from:a@example.com` | Mail von diesem Absender |
| `domain:example.com` | Mail mit dieser Domain als Absender oder Empfänger |
| `ip:192.0.2.1` | Mail von diesem sendenden Server |
| `result:reject` | Mail mit diesem Ergebnis (`no_action` für keine Aktion) |

![Mail-Log](../images/manual/log.de.png)

Die Tabelle zeigt die Zeit als Alter (genaue Zeit beim Darüberfahren), das Ergebnis sowie SPF, DKIM und DMARC als Abzeichen und
die Queue-ID. Ein Klick auf eine Zeile öffnet die Details seitlich: Überblick, der Weg über die Server mit der Zeit je Station,
die Ergebnisse der Prüfungen, die DNS-Belege und die rohen Header. Mit dem Recht *export*: Header als `.txt` oder Belege als JSON.

**Weg über die Server** listet die Received-Zeilen vom ersten bis zum letzten Server: von welchem Server zu welchem, das
Protokoll (`ESMTPS` heißt mit TLS), die Verschlüsselung, die der Server eingetragen hat (TLS-Version und Cipher;
*unverschlüsselt* für eine Station über das Internet ohne TLS, *veraltet* unter TLS 1.2), die Zeit und die Sekunden seit der
Station davor (*langsam* ab 60 Sekunden, *Uhr falsch*, wenn die Zeit eines Servers zurückgeht), und unter der Tabelle die Zeit
unterwegs vom ersten bis zum letzten Server. Die mit *dieser Server* markierten Zeilen hat eFa-next selbst geschrieben; die
Zeilen davor stammen von den früheren Servern oder vom Absender und können gefälscht sein. Alles wird aus den gespeicherten
Headern auf diesem Server gelesen; nichts wird außerhalb nachgeschlagen.

![Weg über die Server](../images/manual/mail-path.de.png)

**Mailprogramm** im Überblick zeigt, was der Absender in `User-Agent` oder `X-Mailer` angibt (Thunderbird, Outlook, Apple Mail,
Roundcube, mobile Apps und andere), mit *Skript* markiert für PHPMailer, PHP `mail()` und Ähnliches, oft das Zeichen einer
gehackten Website. Diesen Header schreibt der Absender selbst. *Mails von diesem Server* öffnet die erweiterte Suche nach der
Adresse des einliefernden Servers. Land und Netz kommen aus den lokalen GeoIP-Dateien; es gibt keine Links zu fremden Diensten.

![Überblick mit dem Mailprogramm](../images/manual/mail-overview.de.png)

Die Suche steht in der Adresse der Seite nach `#` (Lesezeichen, Links für Kollegen); dieser Teil erreicht nie den Server.

*Mail prüfen* nimmt eine gespeicherte Mail (`.eml`, bis 10 MB) und zeigt das Urteil von rspamd; nichts wird aufbewahrt oder
gelernt.

### Erweiterte Suche

*Erweiterte Suche* öffnet die Mailsuche in einem eigenen Fenster (ohne Skript in einem neuen Tab). Sie hat alle Filter: Absender,
Empfänger, Wörter im Betreff, IP-Adresse, Queue-ID, Ergebnis, Datum von und bis, Message-ID und die Headerfelder From, Reply-To,
Return-Path und X-Mailer sowie die Anzahl der Ergebnisse. Die gefundenen Mails stehen direkt unter den Filtern, die neueste zuerst.
*CSV-Datei* und *JSON-Datei* laden das Ergebnis herunter (Recht *export*). Die Filter werden gesendet, nie Teil der Adresse, so
landet keine Adresse und kein Betreff im Log des Webservers.

*Mails, auf die zutrifft* (6.0.0.6.4) verknüpft die Filter: *alle Filter (UND)* wie bisher oder *mindestens ein Filter (ODER)*,
etwa ein Absender oder eine IP-Adresse. Der Zeitraum und die Domains eines Mandanten-Admins gelten immer zusätzlich, egal was
gewählt ist. *Gespeicherte Suchen* behalten die Filter (nie Ergebnisse) unter einem Namen, nur für die eigene Anmeldung, höchstens 20:
*Diese Filter speichern als* speichert das Formular, *Suche laden* füllt es wieder und sucht, *Löschen* entfernt eine. Auf der Konsole:
`efactl search-save --name <Name> --sender '*@example.net' --match any`, `efactl search-saved`, `efactl search-delete --name <Name>`.

Der Schalter *Live-Filter* fügt neue Mail, die zu den Filtern passt, alle 5 Sekunden oben an. Er fragt nur, solange er an und das
Fenster sichtbar ist, und nur nach den Mails nach der neuesten gezeigten. Ein Mandanten-Admin sieht wie bei jeder Suche nur die
Mail der eigenen Domains.

![Erweiterte Suche mit Live-Filter](../images/manual/advanced-search.de.png)

*Header exportieren*, *Daten einer Person (DSGVO)* und *Speicherung & Datenschutz* sind auf der Seite *Datenschutz & Compliance*
(Kapitel 12).

### Warum abgelehnt? Schritt für Schritt

*Warum abgelehnt? Der Weg einer Mail Schritt für Schritt* auf der Seite des Mail-Logs zeigt, warum eFa-next eine Mail abgelehnt
hat oder warum es sie angenommen und zur Zustellung übergeben hat, Schritt für Schritt: der Verbindungstest (postscreen), der
SMTP-Dialog, die Inhaltsprüfung von rspamd mit der Punktzahl gegen die Grenzen, das Entschärfen durch efa-cdr, die Quarantäne
und die Zustellung an jeden Empfänger mit der Antwort des nächsten Servers. Jeder Schritt hat seinen Zustand (grün bestanden,
rot abgelehnt, gelb zurückgehalten, verschoben oder Hinweis, grau zur Information), einen klaren Satz auf Deutsch oder Englisch,
bei einer Ablehnung die genaue Antwort an den Absender und die Rohzeile des Mail-Logs eingeklappt unter *Logzeile*. Ein Satz
oben sagt, wo die Mail geendet hat, zum Beispiel *Abgelehnt in Schritt 3: Den Empfänger gibt es hier nicht* oder *Angenommen
(Punktzahl 2.1 unter 6), übergeben an mail.example.com, Antwort: 250 2.0.0 Ok*.

Die Karte sucht nach Absender, Empfänger (je eine volle Adresse oder `@domain`), IP-Adresse des sendenden Servers und Tag, oder
nach der Queue-ID. Sie findet auch Mail, die vor jeder Prüfung abgelehnt wurde und deshalb nicht in der Tabelle des Mail-Logs
steht: Blocklisten (RBL), unbekannte Empfänger, Relay verweigert, Absenderdomain unbekannt, ungültiges HELO, TLS Pflicht. Ein
Ablehnungstext, den eFa-next nicht kennt, erscheint so, wie er ist (*Postfix-Regel: ...*); nichts wird versteckt. Die Details
einer Mail (*Warum? Schritt für Schritt* ganz oben) zeigen dasselbe für diese Mail.

Grenzen: die Schritte kommen aus dem Mail-Log des Servers (`/var/log/maillog`) und dem davor rotierten, also etwa der letzten ein
bis zwei Wochen; bei älterer Mail zeigt die Seite nur die Inhaltsprüfung, mit Hinweis. Mit Pseudonymen (Kapitel 12) erscheinen
Logzeilen, die älter als deren Tage sind, nicht. Im Cluster hat jeder Knoten sein eigenes Mail-Log: die Seite nennt diesen
Server, wenn ein anderer Knoten die Mail angenommen hat. Ein Domain-Admin sieht nur Mail der eigenen Domains und keine Zeilen
über andere Empfänger. Jede Suche nach Adresse oder IP-Adresse steht im Audit-Log, mit dem Pseudonym der Adresse. Auf der
Konsole: `efactl mail-trace --rcpt office@example.com --date 2026-12-31`, `efactl mail-trace --qid <Queue-ID>`,
`efactl mail-trace --id <Nummer im Mail-Log>`.

### Live-Log

*Live-Log* auf der Seite des Mail-Logs zeigt neue Mail, sobald sie kommt, mit Filtern, alle 5 Sekunden erneuert, solange es offen
ist.

![Live-Log](../images/manual/live-log.png)

### Absendermenü: erlauben, sperren, suchen

Im Mail-Log, im Live-Log und in der Quarantäne öffnet ein Klick auf Absender, Domain oder IP ein kleines Menü:

- **Erlauben** setzt den Eintrag auf die Erlaubt-Liste, **Sperren** auf die Sperrliste (eine IP kommt in die eigene
  IP-Sperrliste). Es entsteht keine neue Liste; die Einträge stehen wie bisher unter *Absenderlisten* und *IP-Sperrlisten*.
- Ein Dialog zeigt zuerst den genauen Eintrag und die Liste und warnt bei einem Widerspruch zur anderen Liste, bei einer eigenen
  Domain und bei privaten, Relay-, Cluster- oder eigenen Adressen. Adressen, die nie gesperrt werden dürfen, werden abgelehnt.
- Super-Admins schreiben globale Einträge und IPs; Mandanten- und Domain-Admins bekommen eine Regel für ihre eigene
  Empfängerdomain.
- Danach folgt eine Meldung mit **Rückgängig**; jede Aktion steht mit der Queue-ID der Mail im Audit-Log.
- **Alle Mails suchen** öffnet das Mail-Log mit ausgefülltem Filter.

![Absendermenü im Live-Log](../images/manual/sender-menu.png)

Konsole: `efactl sender-action-check` zeigt, was geschähe, `efactl sender-action` tut es.

Weiter: [Spamschutz](06-spam.de.md) · Zurück: [Handbuch](README.de.md)
