<!-- Aus docs/fmea.toml erzeugt mit `cargo xtask fmea --write`. -->

# FMEA

[English](../en/fmea.md)

Fehlermöglichkeits- und Einflussanalyse von smartspk nach den sieben Schritten der AIAG/VDA-Methode. Sie behandelt **Fehler**; **Angriffe** behandelt das [Bedrohungsmodell](threat-model.md). S = Schwere, A = Auftreten, E = Entdeckung (10 = fällt vor dem Schaden nicht auf), RPZ = S × A × E.

Priorität ist *hoch*, wenn S ≥ 9 und (A ≥ 3 oder E ≥ 5), oder wenn RPZ ≥ 125; *mittel* ab RPZ 60; sonst *niedrig*. Das ist eine eigene Regel, nicht die Tabelle der Aufgabenpriorität aus dem Handbuch. Die erste Bewertung gilt für eine einfache Umsetzung, die zweite mit der Maßnahme. „Ab“ ist die Version, die Maßnahme und Tests enthalten muss; `cargo xtask fmea` schlägt fehl, wenn ein fälliger Test fehlt, übersprungen wird oder eine Priorität hoch bleibt.

**Alle Bewertungen sind Schätzungen.** Sie ordnen die Arbeit und beweisen nichts. Sie werden vor jeder Minor-Version und nach jedem Vorfall überprüft.

Ohne Maßnahmen hoch / mittel / niedrig: 54 / 9 / 0. Mit Maßnahmen: 0 / 5 / 58.

## Upload

| ID | Fehler → Folge | Ursache | S | A·E | RPZ | Maßnahme | Tests | Ab | A·E | RPZ |
|---|---|---|---|---|---|---|---|---|---|---|
| U1 | Fremdes SPK unter bekanntem Paketnamen → Schadcode auf vielen Geräten | Gestohlener Token | 10 | 5·7 | **350** hoch | Token je Paket, mit Ablauf und Netz; neue Versionen warten auf Freigabe mit anderem Recht; Meldung | – | 0.3.0 | 2·3 | **60** mittel |
| U2 | Neuer Paketname kapert ein fremdes Paket → Gerät nimmt das falsche Paket als Aktualisierung | Namen frei wählbar | 10 | 4·6 | **240** hoch | Namen legt nur der Admin an; Sperrliste | – | 0.3.0 | 2·3 | **60** mittel |
| U3 | Vorhandene Version wird ersetzt → Gleiche Version, anderer Inhalt | Fehlende Unveränderlichkeit | 9 | 4·6 | **216** hoch | Eindeutig in der Datenbank, Datei nach SHA-256, nur Zurückziehen | `a_version_is_never_replaced`, `releases_and_the_log_cannot_be_changed_even_directly`, `a_running_server_notices_what_is_stored_and_withdrawn` | 0.2.0 | 1·2 | **18** niedrig |
| U4 | Abgebrochener Upload wird angeboten → Installation schlägt fehl | Datei vor Abschluss sichtbar | 7 | 5·4 | **140** hoch | Temporäre Datei, fsync, atomares Umbenennen, dann Datenbankeintrag | `an_interrupted_add_is_never_offered`, `first_the_content_then_the_name_then_the_entry`, `packages_with_errors_are_not_stored` | 0.2.0 | 2·2 | **28** niedrig |
| U5 | Platte läuft voll → Dienst steht | Keine Grenzen | 7 | 6·4 | **168** hoch | Grenzen je Token und gesamt, Mindestplatz, Feed läuft aus dem RAM | – | 0.3.0 | 2·2 | **28** niedrig |

## Pakete lesen und prüfen

| ID | Fehler → Folge | Ursache | S | A·E | RPZ | Maßnahme | Tests | Ab | A·E | RPZ |
|---|---|---|---|---|---|---|---|---|---|---|
| P1 | Parser stürzt ab oder hängt → Prüfungen stehen | Manipuliertes Archiv | 6 | 6·4 | **144** hoch | Eigener strenger Parser mit Grenzen, kein Entpacken, Property-Tests; eigener Prozess mit Grenzen für Speicher und Zeit | `damaged_packages_never_panic`, `random_bytes_never_panic`, `limits_hold`, `many_entries_are_read_in_reasonable_time`, `a_process_that_fails_hangs_or_lies_is_not_believed` | 0.1.0 | 3·2 | **36** niedrig |
| P2 | Parser führt zu Codeausführung → Server übernommen | Fehler in einer Bibliothek | 10 | 3·7 | **210** hoch | Kein eigenes unsafe, kein C-Parser, Sandbox ohne Schreiben, Programme und Netz | `the_call_filter_forbids_writing_programs_and_connections`, `the_file_sandbox_leaves_only_the_folder`, `the_mcp_server_speaks_only_the_protocol_and_ends_with_its_client` | 0.1.0 | 1·4 | **40** niedrig |
| P3 | Paket wird anders gelesen als von DSM → Falsches Paket für ein Gerät, Filter umgangen | Doppelter oder mehrdeutiger Inhalt | 8 | 5·7 | **280** hoch | Alles Mehrdeutige ist ein Fehler; neutraler Testkorpus; Vergleich mit einer üblichen tar-Bibliothek | `every_corpus_case_gives_exactly_the_expected_findings`, `accepted_packages_look_the_same_to_a_common_tar_library`, `reports_everything_ambiguous` | 0.1.0 | 2·3 | **48** niedrig |
| P4 | Linter übersieht Schadcode → Nutzer vertrauen zu Unrecht | Der Linter ist kein Virenscanner | 9 | 5·8 | **360** hoch | Klare Worte in Katalog und Doku, gezeigte Herkunft, optionaler externer Scanner | – | 0.6.0 | 2·4 | **72** mittel |
| P5 | Texte aus einem Paket steuern Terminal oder CI → Irreführende Ausgabe, eingeschleuste Befehle | Steuerzeichen, Workflow-Befehle | 6 | 5·5 | **150** hoch | Jeder Text aus einem Paket wird vor der Ausgabe entschärft | `values_from_packages_cannot_disturb_a_terminal`, `a_package_cannot_inject_workflow_commands` | 0.1.0 | 1·2 | **12** niedrig |
| P6 | Ein Paket übernimmt den Prozess, der es prüft → Zugriff auf Dateien, Netz und andere Pakete | Fehler im Leser oder in einer Bibliothek | 10 | 3·7 | **210** hoch | Prozess ohne jedes Recht, seine Antwort wird erneut geprüft, die Prüfsumme abgelegter Pakete unabhängig berechnet | `the_check_process_can_open_nothing`, `manipulated_records_are_refused`, `both_processes_are_confined`, `the_check_process_has_no_rights_and_little_of_everything`, `a_lying_check_process_stores_nothing` | 0.2.0 | 1·3 | **30** niedrig |

## Feed und Auslieferung

| ID | Fehler → Folge | Ursache | S | A·E | RPZ | Maßnahme | Tests | Ab | A·E | RPZ |
|---|---|---|---|---|---|---|---|---|---|---|
| F1 | Paket für die falsche Architektur wird angeboten → Paket startet nicht | Plattform fehlt in der Tabelle | 7 | 5·5 | **175** hoch | Unbekannte Plattformen erhalten nur noarch; Tabelle wöchentlich mit spksrc verglichen | `every_platform_matches_exactly_its_family`, `unknown_platform_only_gets_noarch_or_exact`, `exclusions_and_models`, `firmware_limits` | 0.1.0 | 2·2 | **28** niedrig |
| F2 | Ungeprüfte Datei wird ausgeliefert → Installation scheitert oder ungeprüfter Inhalt läuft | Datei nach der Prüfung verändert | 8 | 4·6 | **192** hoch | Identität der Datei wird bei jedem Download und währenddessen geprüft | `changed_files_are_never_delivered_unchecked`, `a_half_copied_file_is_refused_until_it_is_complete`, `changed_files_are_read_again_and_unchanged_files_are_not` | 0.1.0 | 2·2 | **32** niedrig |
| F3 | Zurückgezogene Version bleibt sichtbar → Fehlerhaftes Paket wird weiter installiert | Veraltete Antworten | 8 | 4·5 | **160** hoch | Zwischengespeicherte Antworten gehören zu einem Katalog, der im Ganzen getauscht wird | – | 0.4.0 | 1·2 | **16** niedrig |
| F4 | Privates Paket in öffentlichem Feed → Datenabfluss | Cache ohne Feed als Schlüssel | 9 | 3·6 | **162** hoch | Feed ist Teil jedes Schlüssels und jeder Signatur; privat ist Vorgabe | – | 0.4.0 | 1·2 | **18** niedrig |
| F5 | Geheimnis steht in Protokollen → Zugang zum privaten Feed | Adresse vollständig protokolliert | 7 | 5·6 | **210** hoch | Gekürzte Pfade in Protokollen; mehrere Schlüssel, einzeln widerrufbar | – | 0.4.0 | 2·2 | **28** niedrig |
| F6 | Kein Feed während Datenbankausfall → Keine Aktualisierungen | Feed hängt an der Datenbank | 6 | 5·3 | **90** mittel | Katalog im RAM und als geprüfte Datei auf Platte | – | 0.8.0 | 2·2 | **24** niedrig |
| F7 | Zwei verschiedene Dateien für dieselbe Version → Zufall entscheidet, welche installiert wird | Datei versehentlich kopiert oder ersetzt | 7 | 4·5 | **140** hoch | Keine von beiden wird angeboten, mit Meldung beider Namen | `the_same_version_twice_is_not_offered_at_all` | 0.1.0 | 1·2 | **14** niedrig |
| F8 | Langsame oder zahlreiche Clients blockieren den Dienst → Ausfall | Keine Grenzen | 6 | 6·4 | **144** hoch | Grenzen für Verbindungen, Anfragen, Downloads, Kopf- und Schreibzeit, Speicher | `a_peer_that_does_not_read_is_dropped`, `the_number_of_connections_is_limited_and_shutdown_is_clean`, `prepared_answers_stay_in_bounded_memory`, `memory_is_bounded_under_a_flood`, `refills_over_time_and_counts_every_client_alone` | 0.1.0 | 2·2 | **24** niedrig |
| F9 | Inhalt eines Pakets läuft im Browser → Fremder Code im Browser oder DSM-Desktop | Beschreibung, Link oder Symbol ungeprüft | 8 | 4·5 | **160** hoch | Alles maskiert, strikte CSP ohne Skripte, nur http(s)-Links, nur geprüfte PNG | `requests_that_are_not_from_a_device`, `escapes_html`, `renders_what_package_center_reads`, `reads_dimensions_and_refuses_polyglots` | 0.1.0 | 1·2 | **16** niedrig |
| F10 | Gelöschte Pakete werden angeboten → Ein zurückgezogenes Paket kehrt zurück | Papierkörbe und Schnappschüsse liegen im Ordner | 7 | 6·5 | **210** hoch | Ordner, die mit Punkt, # oder @ beginnen, werden übersprungen | `deleted_files_in_a_recycle_bin_are_not_offered` | 0.1.0 | 1·2 | **14** niedrig |

## Datenbank

| ID | Fehler → Folge | Ursache | S | A·E | RPZ | Maßnahme | Tests | Ab | A·E | RPZ |
|---|---|---|---|---|---|---|---|---|---|---|
| D1 | Datenbank beschädigt → Tokens, Audit, Kanäle verloren | Absturz, Netzlaufwerk, SQLite-Fehler | 8 | 3·5 | **120** mittel | SQLite ab 3.51.3 erzwungen, durchgeschriebenes Rollback-Journal (synchronous=EXTRA), Prüfung bei jedem Start, Warnung bei Netzlaufwerken, Backup | `old_libraries_are_refused`, `the_connection_is_hardened`, `damage_is_noticed_at_the_start`, `a_killed_process_leaves_a_sound_database`, `a_damaged_database_is_not_used` | 0.2.0 | 2·2 | **32** niedrig |
| D2 | Schema-Migration misslingt → Dienst startet nicht | Versionssprung, Abbruch | 8 | 4·4 | **128** hoch | Geprüfte Kopie vor der Migration, alle Schritte in einer Transaktion, jedes frühere Schema getestet | `every_earlier_schema_is_brought_up_to_date`, `a_failed_migration_changes_nothing`, `files_of_other_programs_and_newer_versions_are_left_alone` | 0.2.0 | 2·2 | **32** niedrig |
| D3 | Datenbanken verhalten sich verschieden → Rechte oder Eindeutigkeit anders | Kollation, Groß/Klein, Transaktionen | 9 | 5·7 | **315** hoch | Feste binäre Kollation, serialisierte kritische Schritte, gleiche Testsuite für alle | – | 0.8.0 | 2·2 | **36** niedrig |
| D4 | Unverschlüsselte Verbindung zur Datenbank → Zugangsdaten mitlesbar | TLS optional | 8 | 4·6 | **192** hoch | Geprüftes TLS Pflicht außer Loopback und Unix-Socket; Passwort nur aus Datei | – | 0.8.0 | 1·2 | **16** niedrig |
| D5 | Backup nicht wiederherstellbar → Totalverlust | Backup nie geprüft | 9 | 5·7 | **315** hoch | Backup liest das Ergebnis zurück; neutrales Format; dokumentierte Übung | `a_backup_brings_everything_back`, `damaged_backups_are_noticed`, `damaged_backups_are_refused` | 0.2.0 | 2·2 | **36** niedrig |
| D6 | Der Index beschreibt einen früheren Stand einer Datei → Verändertes Paket ungeprüft angeboten | Datei geändert, während der Server aus war | 8 | 5·6 | **240** hoch | Größe, beide Zeiten, Gerät und Inode; was sich eben erst geändert hat, wird nicht gemerkt; andere Regeln, anderer Index | `a_restart_opens_no_unchanged_package`, `files_that_just_changed_are_not_remembered` | 0.2.0 | 2·2 | **32** niedrig |
| D7 | Abgelegte Pakete oder das Protokoll werden nachträglich geändert → Anderer Inhalt, fehlende Nachweise | Plattenfehler, Person mit Zugriff | 8 | 4·5 | **160** hoch | Dateien nur lesbar und nach Prüfsumme benannt, verkettetes Protokoll, `verify`; Geräte erhalten die Prüfsumme des Originals | `verify_finds_every_changed_file`, `a_manipulated_log_is_noticed`, `a_recalculated_entry_is_noticed` | 0.2.0 | 1·2 | **16** niedrig |
| D8 | Andere können den Datenordner lesen oder ändern → Fremde Pakete, später gestohlene Tokens | Falsche Rechte oder falscher Besitzer | 8 | 4·5 | **160** hoch | Verweigert, wenn er nicht dem Benutzer allein gehört; nie innerhalb des Paketordners | `the_data_folder_has_to_be_private` | 0.2.0 | 1·2 | **16** niedrig |
| D9 | Die Datenbank hält Laufwerke wach → Verschleiß, Lärm, Strom | Schreiben ohne Anlass | 6 | 5·6 | **180** hoch | Listen berühren die Datenbank nie, ohne Änderung wird nichts geschrieben, kein Write-Ahead-Log | `an_idle_server_with_a_database_leaves_the_disk_alone`, `reading_leaves_the_disk_alone` | 0.2.0 | 2·2 | **24** niedrig |

## Zugang und Verwaltung

| ID | Fehler → Folge | Ursache | S | A·E | RPZ | Maßnahme | Tests | Ab | A·E | RPZ |
|---|---|---|---|---|---|---|---|---|---|---|
| Z1 | Token im Klartext gespeichert oder protokolliert → Missbrauch nach Datenleck | Programmierfehler | 9 | 3·6 | **162** hoch | Nur Hash, eigener Typ ohne Ausgabe, erkennbares Präfix für Secret-Scanner | – | 0.3.0 | 1·2 | **18** niedrig |
| Z2 | Gefälschtes OIDC-Token akzeptiert → Fremde CI veröffentlicht | Aussteller, Empfänger oder Repository nicht gebunden | 10 | 3·6 | **180** hoch | Feste Aussteller, Empfänger, Repository-ID, Workflow, Umgebung; nur asymmetrische Verfahren | – | 0.7.0 | 1·2 | **20** niedrig |
| Z3 | Grenzen werden über X-Forwarded-For umgangen → Überlast, Netzbeschränkung umgangen | Proxy-Kette falsch ausgewertet | 6 | 5·5 | **150** hoch | Kopfzeile zählt nur von genannten Proxys, von rechts; IPv6 je /64 | `forwarded_addresses_count_only_from_trusted_proxies`, `ipv6_clients_share_the_limit_of_their_network`, `networks_and_rates_are_limited` | 0.1.0 | 2·2 | **24** niedrig |

## MCP

| ID | Fehler → Folge | Ursache | S | A·E | RPZ | Maßnahme | Tests | Ab | A·E | RPZ |
|---|---|---|---|---|---|---|---|---|---|---|
| M1 | Client liest Dateien außerhalb der freigegebenen Ordner → Datenabfluss | Pfadausbruch, Verknüpfungen, Wettlauf | 9 | 5·5 | **225** hoch | Nur einfache relative Namen von SPK-Dateien, echter Pfad verglichen, keine Verknüpfungen, Datei-Sandbox, einheitliche Antwort | `nothing_outside_the_released_folders_can_be_reached`, `several_folders_are_kept_apart`, `links_and_pipes_are_never_followed`, `a_pipe_does_not_block_the_server` | 0.1.0 | 1·2 | **18** niedrig |
| M2 | Paket enthält Anweisungen an das Modell → Modell handelt gegen das Interesse des Nutzers | Texte sehen wie Anweisungen aus | 9 | 7·6 | **378** hoch | Texte nur unter data mit Hinweis, verborgene Zeichen sichtbar gemacht, keine in Prompts; kein Werkzeug kann etwas ändern | `texts_from_packages_stay_data` | 0.1.0 | 2·4 | **72** mittel |
| M3 | Werkzeug ändert etwas ohne Entscheidung eines Menschen → Ungewollte Veröffentlichung oder Löschung | Schreibendes Werkzeug, falsche Kennzeichnung | 10 | 4·5 | **200** hoch | Nur lesende Werkzeuge, durch die Sandbox erzwungen; spätere ändernde brauchen ein eigenes Recht und eine Bestätigung | `every_tool_only_reads_and_says_so` | 0.1.0 | 1·2 | **20** niedrig |
| M4 | Fremde Ausgaben zwischen den Nachrichten → Verbindung bricht ab | Protokoll auf der Standardausgabe | 5 | 5·5 | **125** hoch | Protokoll nur auf der Standardfehlerausgabe | `every_line_of_output_is_a_message_and_many_calls_are_queued`, `the_mcp_server_speaks_only_the_protocol_and_ends_with_its_client` | 0.1.0 | 1·2 | **10** niedrig |
| M5 | Nachrichten erschöpfen Speicher oder Zeit → Server oder Rechner steht | Keine Grenzen | 6 | 5·4 | **120** mittel | Grenzen für Nachrichten, Ergebnisse, Seiten, parallele Aufrufe und Zeit; strenge Argumente | `broken_and_oversized_messages_do_not_stop_the_server`, `wrong_arguments_are_refused`, `long_lists_come_in_pages` | 0.1.0 | 2·2 | **24** niedrig |
| M6 | Client und Server missverstehen sich → Falsche Ergebnisse oder keine Verbindung | Verschiedene Protokollfassungen | 6 | 4·5 | **120** mittel | Offizielles SDK; Tests mit rohen Nachrichten für die aktuelle und die vorige Fassung | `both_protocol_generations_work`, `resources_prompts_and_completion_work` | 0.1.0 | 2·2 | **24** niedrig |
| M7 | MCP über das Netz nimmt ein fremdes Token oder fremde Herkunft an → Fremde Clients handeln für den Nutzer | Empfänger oder Herkunft ungeprüft, DNS-Rebinding | 10 | 4·6 | **240** hoch | Empfängergebundene Tokens, Prüfung von Herkunft und Host, nie Tokens weiterreichen, ab Werk aus | – | 0.7.0 | 1·3 | **30** niedrig |

## Sockets

| ID | Fehler → Folge | Ursache | S | A·E | RPZ | Maßnahme | Tests | Ab | A·E | RPZ |
|---|---|---|---|---|---|---|---|---|---|---|
| S1 | Unix-Socket lässt fremde Benutzer ein → Andere Benutzer lesen private Pakete oder nutzen MCP | Rechte zu spät oder zu weit gesetzt | 9 | 4·6 | **216** hoch | Socket erscheint erst mit seinen Rechten; der Kernel nennt den Benutzer jeder Verbindung; privat als Vorgabe | `a_socket_has_its_rights_from_the_start_and_leaves_nothing_behind`, `access_rights_are_read_strictly`, `other_users_get_no_session`, `a_unix_socket_admits_only_the_named_users` | 0.1.0 | 1·2 | **18** niedrig |
| S2 | Fremde zählen als zugelassener Benutzer → Alle außerhalb eines Containers oder Benutzer-Namensraums kommen hinein | Der Kernel meldet sie alle als Benutzer 65534 | 9 | 4·8 | **288** hoch | Dieser Benutzer lässt sich nie zulassen; Units ohne PrivateUsers; beim Testen von 0.1 gefunden | `the_user_that_stands_for_all_strangers_is_never_admitted`, `exposing_the_server_takes_a_decision`, `mcp_never_listens_on_the_network` | 0.1.0 | 1·2 | **18** niedrig |
| S3 | Socket ersetzt fremde Datei oder laufenden Server → Datenverlust, übernommene Verbindungen | Datei am Pfad blind gelöscht | 8 | 3·5 | **120** mittel | Nur ein verwaister Socket desselben Benutzers wird ersetzt; für alle beschreibbare Ordner werden abgelehnt | `foreign_files_are_never_replaced`, `the_package_source_works_over_a_unix_socket` | 0.1.0 | 1·2 | **16** niedrig |
| S4 | Gefälschte Client-Adresse über einen Unix-Socket → Netzbeschränkung und Grenzen umgangen | Jede lokale Verbindung gilt als Proxy | 7 | 4·5 | **140** hoch | Geglaubt nur mit trust_socket_proxy, unabhängig von vertrauten Adressen | `a_socket_is_believed_only_if_that_was_decided`, `addresses_behind_a_unix_socket_count_only_if_that_was_decided` | 0.1.0 | 1·2 | **14** niedrig |
| S5 | Socket von systemd umgeht die Sicherheitsregeln → Server versehentlich offen | Adresse steht nicht in der Konfiguration | 8 | 3·6 | **144** hoch | Jeder übergebene Socket wird wie ein konfigurierter geprüft; Verbindungen statt Sockets werden abgelehnt | `sockets_passed_by_systemd_are_used`, `reads_every_kind_of_address` | 0.1.0 | 1·2 | **16** niedrig |

## Quellen und Netz

| ID | Fehler → Folge | Ursache | S | A·E | RPZ | Maßnahme | Tests | Ab | A·E | RPZ |
|---|---|---|---|---|---|---|---|---|---|---|
| Q1 | Abruf erreicht interne Dienste (SSRF) → Interne Dienste offengelegt | Weiterleitung, wechselnde DNS-Antwort | 8 | 4·6 | **192** hoch | Adresse nach Auflösung geprüft und festgehalten, private Netze nur ausdrücklich | – | 0.5.0 | 2·2 | **32** niedrig |
| Q2 | Übernommenes Quell-Release → Schadcode wird eingespielt | Konto der Quelle gestohlen | 10 | 3·8 | **240** hoch | Gleiche Prüfung und Freigabe wie beim Upload, Attestierung erzwingbar | – | 0.7.0 | 2·4 | **80** mittel |

## Betrieb

| ID | Fehler → Folge | Ursache | S | A·E | RPZ | Maßnahme | Tests | Ab | A·E | RPZ |
|---|---|---|---|---|---|---|---|---|---|---|
| B1 | Datei oder Ordner nicht lesbar → Start scheitert ohne brauchbare Meldung | Modus 0600, falscher Besitzer | 4 | 7·3 | **84** mittel | Meldung nennt Datei, Besitzer, Modus und Benutzer | `an_unreadable_file_is_explained_with_owner_and_mode`, `an_unreadable_folder_is_explained` | 0.1.0 | 4·1 | **16** niedrig |
| B2 | Panik in einer Anfrage beendet den Dienst → Ausfall | panic = "abort" | 6 | 4·4 | **96** mittel | panic = "unwind", jede Anfrage isoliert | `a_panicking_request_does_not_take_the_server_down` | 0.1.0 | 1·1 | **6** niedrig |
| B3 | Unsichere Vorgabe oder unsicheres Beispiel → Server versehentlich offen im Internet | Beispiel unverändert übernommen | 8 | 5·6 | **240** hoch | Loopback als Vorgabe, Öffnen braucht zwei ausdrückliche Angaben, doctor | `exposing_the_server_takes_a_decision`, `the_defaults_are_private`, `unsafe_settings_do_not_start`, `names_what_is_wrong` | 0.1.0 | 2·2 | **32** niedrig |
| B4 | Uhr des Servers falsch → Tokens ungültig oder zu lange gültig | Kein NTP | 5 | 4·6 | **120** mittel | Abweichung wird gemeldet, Toleranz begrenzt | – | 0.7.0 | 3·3 | **45** niedrig |
| B5 | Sandbox ist inaktiv, und niemand merkt es → Fehler haben schwerere Folgen | Kernel ohne Landlock, Test überspringt sich | 7 | 5·7 | **245** hoch | Zustand steht bei jedem Start im Protokoll; zwei unabhängige Schichten; CI verlangt beide | `ci:SMARTSPK_REQUIRE`, `the_call_filter_forbids_writing_programs_and_connections` | 0.1.0 | 2·3 | **42** niedrig |
| B6 | Beenden oder Überwachen misslingt → Abgebrochene Downloads, hängender Container | Signale unbehandelt | 5 | 4·5 | **100** mittel | Sauberes Ende bei SIGTERM, Zustandsprüfung ohne Zusatzprogramme | `the_server_shuts_down_cleanly`, `the_health_check_follows_the_server` | 0.1.0 | 1·2 | **10** niedrig |
| B7 | Die Platte wird gelesen oder beschrieben, obwohl sich nichts ändert → Platten können nicht schlafen, Verschleiß, Lärm, Strom | Regelmäßiges Nachsehen, Zugriffszeiten, Zustandsprüfung im Container | 5 | 9·7 | **315** hoch | Das System meldet Änderungen, Listen und Symbole kommen aus dem RAM, Lesen hinterlässt keine Zugriffszeit, keine Zustandsprüfung im Image | `an_idle_server_leaves_the_disk_alone`, `only_changes_that_matter_are_reported` | 0.1.0 | 1·2 | **10** niedrig |
| B8 | Eine Änderung im Ordner bleibt unbemerkt → Neues Paket fehlt, entferntes wird noch angeboten | Wettlauf mit neuen Ordnern, Netzlaufwerk, Grenze des Systems | 7 | 5·6 | **210** hoch | Erst beobachten, dann lesen; neue Ordner nochmals lesen; Warnung bei Netzlaufwerken; regelmäßiges Lesen oder SIGHUP als Ausweg; Downloads prüfen die Datei in jedem Fall | `files_that_fall_into_the_gap_are_found`, `folders_that_appear_later_are_noticed`, `a_folder_can_also_be_read_regularly`, `new_folders_are_followed_and_old_ones_forgotten` | 0.1.0 | 2·3 | **42** niedrig |
| B9 | Der Prozess, der die Datenbank führt, geht verloren → Änderungen werden nicht mehr bemerkt | Absturz, Speichermangel | 6 | 4·6 | **144** hoch | Bekanntes wird weiter angeboten; Fehler im Protokoll, Zustandsprüfung schlägt fehl | `the_server_goes_on_without_its_keeper`, `the_keeper_ends_with_its_server`, `the_server_waits_for_its_keeper_when_it_stops` | 0.2.0 | 2·2 | **24** niedrig |
| B10 | Ein Angreifer übernimmt den Serverprozess → Fremde Pakete abgelegt, Dateien gelesen | Fehler im HTTP-Teil | 9 | 3·6 | **162** hoch | Der Server kann nichts schreiben und nichts starten; der Keeper liest nur Pakete im Ordner und hat kein Netz | `the_keeper_writes_only_in_the_data_folder`, `the_keeper_reads_only_packages_in_the_folder`, `sockets_passed_by_systemd_are_used` | 0.2.0 | 1·3 | **27** niedrig |
| B11 | Die Umgebung schaltet die Sandbox ab → Nur die Unit schützt | Von der Unit verbotene Systemaufrufe, andere Version von systemd | 8 | 5·8 | **320** hoch | Aufrufe einzeln genannt; jedes Paket wird vor dem Veröffentlichen auf mehreren Distributionen ausprobiert, und beide Schichten müssen aktiv sein | `ci:packaging/try-deb.sh` | 0.2.0 | 1·2 | **16** niedrig |

## Lieferkette und Projekt

| ID | Fehler → Folge | Ursache | S | A·E | RPZ | Maßnahme | Tests | Ab | A·E | RPZ |
|---|---|---|---|---|---|---|---|---|---|---|
| L1 | Manipuliertes smartspk-Release → Alle Betreiber betroffen | CI oder Konto übernommen | 10 | 2·8 | **160** hoch | Builds nur in GitHub Actions, Actions per Hash, geschützte Umgebung, Attestierung, MFA | `ci:actions/attest@` | 0.1.0 | 1·3 | **30** niedrig |
| L2 | Verwundbare Abhängigkeit → Abhängig vom Fund | Spätes Update | 8 | 6·4 | **192** hoch | Tägliche Prüfung, Korrektur als Patch-Release, kurze Abhängigkeitsliste | `ci:cargo deny`, `ci:cargo audit` | 0.1.0 | 3·2 | **48** niedrig |
| L3 | Private Daten gelangen ins Repository → Datenschutz verletzt, nicht rückholbar | Adresse, Pfad oder E-Mail übersehen | 9 | 4·5 | **180** hoch | Prüfung vor jedem Push, allgemeine Prüfung in der CI, Builds nur auf GitHub | `ci:xtask private`, `bait_is_found` | 0.1.0 | 1·2 | **18** niedrig |
| L4 | Doku, Texte und FMEA hinken dem Code hinterher → Falsche Erwartungen, fehlende Tests | Kein automatischer Abgleich | 6 | 5·6 | **180** hoch | CI vergleicht Sprachen, erzeugte Seiten und FMEA mit dem Code | `ci:xtask fmea`, `ci:xtask languages`, `german_and_english_have_the_same_messages_and_placeholders`, `every_finding_has_a_text_and_a_help_text` | 0.1.0 | 1·2 | **12** niedrig |
| L5 | Veröffentlichtes funktioniert nicht, obwohl die Tests bestehen → Betreiber können ein Release nicht verwenden | Nur das Programm wird getestet, nicht das fertige Image; bei 0.1.0 geschehen | 6 | 6·8 | **288** hoch | Das fertige Image wird so ausprobiert, wie es benutzt wird, vor dem Hochladen und bei jeder Änderung | `ci:packaging/try-image.sh`, `a_configuration_file_from_the_environment_is_optional` | 0.1.1 | 1·2 | **12** niedrig |
