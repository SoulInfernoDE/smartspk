<!-- Generated from docs/fmea.toml by `cargo xtask fmea --write`. -->

# FMEA

[Deutsch](../de/fmea.md)

Failure mode and effects analysis of smartspk, following the seven steps of the AIAG/VDA method. It covers **failures**; **attacks** are covered by the [threat model](threat-model.md). S = severity, O = occurrence, D = detection (10 = not noticed before the damage), RPN = S × O × D.

Priority is *high* if S ≥ 9 and (O ≥ 3 or D ≥ 5), or if RPN ≥ 125; *medium* from RPN 60; otherwise *low*. This is a rule of its own, not the handbook's table of action priorities. The first rating is for a plain implementation, the second one with the measure. "Since" is the version that has to contain measure and tests; `cargo xtask fmea` fails if a due test is missing, skipped, or a priority stays high.

**All ratings are estimates.** They order the work and prove nothing. They are reviewed before every minor version and after every incident.

Without measures high / medium / low: 54 / 9 / 0. With measures: 0 / 5 / 58.

## Upload

| ID | Failure → effect | Cause | S | O·D | RPN | Measure | Tests | Since | O·D | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| U1 | Foreign SPK under a known package name → Malicious code on many devices | Stolen token | 10 | 5·7 | **350** high | Tokens per package, with expiry and network; new versions wait for a release with another right; notification | – | 0.3.0 | 2·3 | **60** medium |
| U2 | A new package name captures a foreign package → A device takes the wrong package as an update | Names can be chosen freely | 10 | 4·6 | **240** high | Only the admin creates names; list of blocked names | – | 0.3.0 | 2·3 | **60** medium |
| U3 | An existing version is replaced → Same version, other content | Versions are not immutable | 9 | 4·6 | **216** high | Unique in the database, file stored by SHA-256, withdrawal only | `a_version_is_never_replaced`, `releases_and_the_log_cannot_be_changed_even_directly`, `a_running_server_notices_what_is_stored_and_withdrawn` | 0.2.0 | 1·2 | **18** low |
| U4 | An interrupted upload is offered → Installation fails | File visible before it is complete | 7 | 5·4 | **140** high | Temporary file, fsync, atomic rename, then the database entry | `an_interrupted_add_is_never_offered`, `first_the_content_then_the_name_then_the_entry`, `packages_with_errors_are_not_stored` | 0.2.0 | 2·2 | **28** low |
| U5 | The disk fills up → Service stops | No limits | 7 | 6·4 | **168** high | Limits per token and in total, minimum free space, feed runs from memory | – | 0.3.0 | 2·2 | **28** low |

## Reading and checking packages

| ID | Failure → effect | Cause | S | O·D | RPN | Measure | Tests | Since | O·D | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| P1 | The parser crashes or hangs → Checks stop | Manipulated archive | 6 | 6·4 | **144** high | Own strict parser with limits, no unpacking, property tests; a process of its own with limits for memory and time | `damaged_packages_never_panic`, `random_bytes_never_panic`, `limits_hold`, `many_entries_are_read_in_reasonable_time`, `a_process_that_fails_hangs_or_lies_is_not_believed` | 0.1.0 | 3·2 | **36** low |
| P2 | The parser leads to code execution → Server taken over | Error in a library | 10 | 3·7 | **210** high | No unsafe code of our own, no C parser, sandbox without writing, programs and network | `the_call_filter_forbids_writing_programs_and_connections`, `the_file_sandbox_leaves_only_the_folder`, `the_mcp_server_speaks_only_the_protocol_and_ends_with_its_client` | 0.1.0 | 1·4 | **40** low |
| P3 | A package is read differently than by DSM → Wrong package for a device, filter bypassed | Duplicate or ambiguous content | 8 | 5·7 | **280** high | Everything ambiguous is an error; neutral test corpus; comparison with a common tar library | `every_corpus_case_gives_exactly_the_expected_findings`, `accepted_packages_look_the_same_to_a_common_tar_library`, `reports_everything_ambiguous` | 0.1.0 | 2·3 | **48** low |
| P4 | The linter misses malicious code → Users trust wrongly | The linter is not a virus scanner | 9 | 5·8 | **360** high | Clear wording in the catalog and documentation, shown origin, optional external scanner | – | 0.6.0 | 2·4 | **72** medium |
| P5 | Texts from a package control a terminal or a CI run → Misleading output, injected commands | Control characters, workflow commands | 6 | 5·5 | **150** high | Every text from a package is made harmless before output | `values_from_packages_cannot_disturb_a_terminal`, `a_package_cannot_inject_workflow_commands` | 0.1.0 | 1·2 | **12** low |
| P6 | A package takes over the process that examines it → Access to files, network and other packages | Mistake in the reader or in a library | 10 | 3·7 | **210** high | Process without any rights, its answer is checked again, the hash of stored packages is calculated independently | `the_check_process_can_open_nothing`, `manipulated_records_are_refused`, `both_processes_are_confined`, `the_check_process_has_no_rights_and_little_of_everything`, `a_lying_check_process_stores_nothing` | 0.2.0 | 1·3 | **30** low |

## Feed and delivery

| ID | Failure → effect | Cause | S | O·D | RPN | Measure | Tests | Since | O·D | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| F1 | A package for the wrong architecture is offered → Package does not start | Platform missing in the table | 7 | 5·5 | **175** high | Unknown platforms only get noarch; table compared with spksrc every week | `every_platform_matches_exactly_its_family`, `unknown_platform_only_gets_noarch_or_exact`, `exclusions_and_models`, `firmware_limits` | 0.1.0 | 2·2 | **28** low |
| F2 | A file is delivered that was not checked → Installation fails or runs unchecked content | File changed after the check | 8 | 4·6 | **192** high | Identity of the file is checked on every download and during it | `changed_files_are_never_delivered_unchecked`, `a_half_copied_file_is_refused_until_it_is_complete`, `changed_files_are_read_again_and_unchanged_files_are_not` | 0.1.0 | 2·2 | **32** low |
| F3 | A withdrawn version stays visible → A faulty package is still installed | Stale cached answers | 8 | 4·5 | **160** high | Cached answers belong to one catalog, which is replaced as a whole | – | 0.4.0 | 1·2 | **16** low |
| F4 | A private package appears in a public feed → Data leak | Cache without the feed as key | 9 | 3·6 | **162** high | Feed is part of every key and signature; private is the default | – | 0.4.0 | 1·2 | **18** low |
| F5 | A secret appears in logs → Access to a private feed | Full address logged | 7 | 5·6 | **210** high | Shortened paths in logs; several keys, revoked one by one | – | 0.4.0 | 2·2 | **28** low |
| F6 | No feed while the database is down → No updates | Feed depends on the database | 6 | 5·3 | **90** medium | Catalog in memory and as a checked file on disk | – | 0.8.0 | 2·2 | **24** low |
| F7 | Two different files for the same version → It depends on chance which one is installed | File copied or replaced by mistake | 7 | 4·5 | **140** high | Neither of them is offered, with a message naming both | `the_same_version_twice_is_not_offered_at_all` | 0.1.0 | 1·2 | **14** low |
| F8 | Slow or numerous clients block the service → Outage | No limits | 6 | 6·4 | **144** high | Limits for connections, requests, downloads, header and write time, memory | `a_peer_that_does_not_read_is_dropped`, `the_number_of_connections_is_limited_and_shutdown_is_clean`, `prepared_answers_stay_in_bounded_memory`, `memory_is_bounded_under_a_flood`, `refills_over_time_and_counts_every_client_alone` | 0.1.0 | 2·2 | **24** low |
| F9 | Content of a package runs in a browser → Foreign code in the browser or the DSM desktop | Description, link or icon not checked | 8 | 4·5 | **160** high | Everything escaped, strict CSP without scripts, only http(s) links, checked PNG only | `requests_that_are_not_from_a_device`, `escapes_html`, `renders_what_package_center_reads`, `reads_dimensions_and_refuses_polyglots` | 0.1.0 | 1·2 | **16** low |
| F10 | Deleted packages are offered → A withdrawn package comes back | Recycle bins and snapshots lie in the folder | 7 | 6·5 | **210** high | Folders starting with a dot, # or @ are skipped | `deleted_files_in_a_recycle_bin_are_not_offered` | 0.1.0 | 1·2 | **14** low |

## Database

| ID | Failure → effect | Cause | S | O·D | RPN | Measure | Tests | Since | O·D | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| D1 | Database damaged → Tokens, audit and channels lost | Crash, network drive, SQLite bug | 8 | 3·5 | **120** medium | SQLite 3.51.3 or newer enforced, rollback journal written through (synchronous=EXTRA), check at every start, warning on network drives, backup | `old_libraries_are_refused`, `the_connection_is_hardened`, `damage_is_noticed_at_the_start`, `a_killed_process_leaves_a_sound_database`, `a_damaged_database_is_not_used` | 0.2.0 | 2·2 | **32** low |
| D2 | Schema migration fails → Service does not start | Skipped versions, interruption | 8 | 4·4 | **128** high | Examined copy before the migration, all steps in one transaction, every earlier schema tested | `every_earlier_schema_is_brought_up_to_date`, `a_failed_migration_changes_nothing`, `files_of_other_programs_and_newer_versions_are_left_alone` | 0.2.0 | 2·2 | **32** low |
| D3 | Databases behave differently → Rights or uniqueness differ | Collation, case, transactions | 9 | 5·7 | **315** high | Fixed binary collation, serialized critical steps, the same test suite for all | – | 0.8.0 | 2·2 | **36** low |
| D4 | Unencrypted connection to the database → Credentials can be read | TLS optional | 8 | 4·6 | **192** high | Verified TLS required except on loopback and Unix sockets; password from a file only | – | 0.8.0 | 1·2 | **16** low |
| D5 | A backup cannot be restored → Total loss | Backup never tested | 9 | 5·7 | **315** high | Backup reads its result back; neutral format; documented exercise | `a_backup_brings_everything_back`, `damaged_backups_are_noticed`, `damaged_backups_are_refused` | 0.2.0 | 2·2 | **36** low |
| D6 | The index describes an earlier state of a file → Changed package offered unchecked | File changed while the server was off | 8 | 5·6 | **240** high | Size, both times, device and inode; nothing is kept that changed just now; other rules, other index | `a_restart_opens_no_unchanged_package`, `files_that_just_changed_are_not_remembered` | 0.2.0 | 2·2 | **32** low |
| D7 | Stored packages or the audit log are changed afterwards → Other content, missing evidence | Disk error, person with access | 8 | 4·5 | **160** high | Files read-only and named by their hash, chained log, `verify`; devices get the checksum of the original | `verify_finds_every_changed_file`, `a_manipulated_log_is_noticed`, `a_recalculated_entry_is_noticed` | 0.2.0 | 1·2 | **16** low |
| D8 | Others can read or change the data folder → Foreign packages, later stolen tokens | Wrong access rights or owner | 8 | 4·5 | **160** high | Refused unless it belongs to the user and to nobody else; never inside the folder with packages | `the_data_folder_has_to_be_private` | 0.2.0 | 1·2 | **16** low |
| D9 | The database keeps drives awake → Wear, noise, power | Writing without need | 6 | 5·6 | **180** high | Lists never touch the database, nothing is written without a change, no write-ahead log | `an_idle_server_with_a_database_leaves_the_disk_alone`, `reading_leaves_the_disk_alone` | 0.2.0 | 2·2 | **24** low |

## Access and administration

| ID | Failure → effect | Cause | S | O·D | RPN | Measure | Tests | Since | O·D | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| Z1 | Token stored or logged in plain text → Abuse after a data leak | Programming error | 9 | 3·6 | **162** high | Hash only, own type without output, recognizable prefix for secret scanners | – | 0.3.0 | 1·2 | **18** low |
| Z2 | A forged OIDC token is accepted → Foreign CI publishes | Issuer, audience or repository not bound | 10 | 3·6 | **180** high | Fixed issuers, audience, repository ID, workflow and environment; asymmetric algorithms only | – | 0.7.0 | 1·2 | **20** low |
| Z3 | Limits are bypassed with X-Forwarded-For → Overload, network restriction bypassed | Proxy chain evaluated wrongly | 6 | 5·5 | **150** high | Header counts only from named proxies, from the right; IPv6 per /64 | `forwarded_addresses_count_only_from_trusted_proxies`, `ipv6_clients_share_the_limit_of_their_network`, `networks_and_rates_are_limited` | 0.1.0 | 2·2 | **24** low |

## MCP

| ID | Failure → effect | Cause | S | O·D | RPN | Measure | Tests | Since | O·D | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| M1 | A client reads files outside the released folders → Data leak | Path traversal, links, race | 9 | 5·5 | **225** high | Only plain relative names of SPK files, real path compared, no links, file sandbox, uniform answer | `nothing_outside_the_released_folders_can_be_reached`, `several_folders_are_kept_apart`, `links_and_pipes_are_never_followed`, `a_pipe_does_not_block_the_server` | 0.1.0 | 1·2 | **18** low |
| M2 | A package contains instructions for the model → The model acts against the user's interest | Texts look like instructions | 9 | 7·6 | **378** high | Texts only below data with a notice, hidden characters made visible, none in prompts; no tool can change anything | `texts_from_packages_stay_data` | 0.1.0 | 2·4 | **72** medium |
| M3 | A tool changes something without a person deciding → Unwanted publication or deletion | Writing tool, wrong annotation | 10 | 4·5 | **200** high | Only reading tools, enforced by the sandbox; later changing tools need a separate right and a confirmation | `every_tool_only_reads_and_says_so` | 0.1.0 | 1·2 | **20** low |
| M4 | Foreign output between the messages → Connection breaks | Log on standard output | 5 | 5·5 | **125** high | Log on standard error only | `every_line_of_output_is_a_message_and_many_calls_are_queued`, `the_mcp_server_speaks_only_the_protocol_and_ends_with_its_client` | 0.1.0 | 1·2 | **10** low |
| M5 | Messages exhaust memory or time → Server or computer stalls | No limits | 6 | 5·4 | **120** medium | Limits for messages, results, pages, parallel calls and time; strict arguments | `broken_and_oversized_messages_do_not_stop_the_server`, `wrong_arguments_are_refused`, `long_lists_come_in_pages` | 0.1.0 | 2·2 | **24** low |
| M6 | Client and server misunderstand each other → Wrong results or no connection | Protocol revisions differ | 6 | 4·5 | **120** medium | Official SDK; tests with plain messages for the current and the previous revision | `both_protocol_generations_work`, `resources_prompts_and_completion_work` | 0.1.0 | 2·2 | **24** low |
| M7 | MCP over the network accepts a foreign token or origin → Foreign clients act for the user | Audience or origin not checked, DNS rebinding | 10 | 4·6 | **240** high | Audience-bound tokens, origin and host check, never forwarding tokens, off by default | – | 0.7.0 | 1·3 | **30** low |

## Sockets

| ID | Failure → effect | Cause | S | O·D | RPN | Measure | Tests | Since | O·D | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| S1 | A Unix socket admits foreign users → Other users read private packages or use MCP | Rights set too late or too wide | 9 | 4·6 | **216** high | Socket appears only with its rights; the kernel names the user of every connection; private by default | `a_socket_has_its_rights_from_the_start_and_leaves_nothing_behind`, `access_rights_are_read_strictly`, `other_users_get_no_session`, `a_unix_socket_admits_only_the_named_users` | 0.1.0 | 1·2 | **18** low |
| S2 | Strangers count as an admitted user → Everyone outside of a container or user namespace gets in | The kernel reports all of them as user 65534 | 9 | 4·8 | **288** high | That user can never be admitted; units without PrivateUsers; found while testing 0.1 | `the_user_that_stands_for_all_strangers_is_never_admitted`, `exposing_the_server_takes_a_decision`, `mcp_never_listens_on_the_network` | 0.1.0 | 1·2 | **18** low |
| S3 | A socket replaces a foreign file or a running server → Data lost, connections taken over | File at the path removed blindly | 8 | 3·5 | **120** medium | Only an abandoned socket of the same user is replaced; folders everyone can write to are refused | `foreign_files_are_never_replaced`, `the_package_source_works_over_a_unix_socket` | 0.1.0 | 1·2 | **16** low |
| S4 | Faked client address through a Unix socket → Network restriction and limits bypassed | Every local connection counts as a proxy | 7 | 4·5 | **140** high | Believed only with trust_socket_proxy, independent of trusted addresses | `a_socket_is_believed_only_if_that_was_decided`, `addresses_behind_a_unix_socket_count_only_if_that_was_decided` | 0.1.0 | 1·2 | **14** low |
| S5 | A socket from systemd bypasses the safety rules → Server open by accident | Address is not known from the configuration | 8 | 3·6 | **144** high | Every passed socket is checked like a configured one; connections instead of sockets are refused | `sockets_passed_by_systemd_are_used`, `reads_every_kind_of_address` | 0.1.0 | 1·2 | **16** low |

## Sources and network

| ID | Failure → effect | Cause | S | O·D | RPN | Measure | Tests | Since | O·D | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| Q1 | Fetching reaches internal services (SSRF) → Internal services exposed | Redirect, changing DNS answer | 8 | 4·6 | **192** high | Address checked after resolution and kept, private networks only if named | – | 0.5.0 | 2·2 | **32** low |
| Q2 | A source release was taken over → Malicious code is imported | Account of the source stolen | 10 | 3·8 | **240** high | Same check and release as uploads, attestation can be required | – | 0.7.0 | 2·4 | **80** medium |

## Operation

| ID | Failure → effect | Cause | S | O·D | RPN | Measure | Tests | Since | O·D | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| B1 | A file or folder cannot be read → Start fails without a useful message | Mode 0600, wrong owner | 4 | 7·3 | **84** medium | The message names file, owner, mode and user | `an_unreadable_file_is_explained_with_owner_and_mode`, `an_unreadable_folder_is_explained` | 0.1.0 | 4·1 | **16** low |
| B2 | A panic in a request ends the service → Outage | panic = "abort" | 6 | 4·4 | **96** medium | panic = "unwind", every request isolated | `a_panicking_request_does_not_take_the_server_down` | 0.1.0 | 1·1 | **6** low |
| B3 | Unsafe default or example → Server open to the internet by accident | Example used unchanged | 8 | 5·6 | **240** high | Loopback by default, exposure takes two explicit settings, doctor | `exposing_the_server_takes_a_decision`, `the_defaults_are_private`, `unsafe_settings_do_not_start`, `names_what_is_wrong` | 0.1.0 | 2·2 | **32** low |
| B4 | The clock of the server is wrong → Tokens invalid or valid too long | No NTP | 5 | 4·6 | **120** medium | Deviation is reported, tolerance limited | – | 0.7.0 | 3·3 | **45** low |
| B5 | The sandbox is inactive and nobody notices → Errors have more serious consequences | Kernel without Landlock, test skips itself | 7 | 5·7 | **245** high | State is logged at every start; two independent layers; CI requires both | `ci:SMARTSPK_REQUIRE`, `the_call_filter_forbids_writing_programs_and_connections` | 0.1.0 | 2·3 | **42** low |
| B6 | Stopping or supervising fails → Interrupted downloads, hanging container | Signals not handled | 5 | 4·5 | **100** medium | Clean shutdown on SIGTERM, health check without extra programs | `the_server_shuts_down_cleanly`, `the_health_check_follows_the_server` | 0.1.0 | 1·2 | **10** low |
| B7 | The disk is read or written although nothing changes → Drives cannot sleep, wear, noise, power | Regular looks at the folder, access times, container health checks | 5 | 9·7 | **315** high | Changes are reported by the system, lists and icons come from memory, reading leaves no access time, no health check in the image | `an_idle_server_leaves_the_disk_alone`, `only_changes_that_matter_are_reported` | 0.1.0 | 1·2 | **10** low |
| B8 | A change in the folder goes unnoticed → A new package is missing or a removed one still offered | Race with new folders, network drive, limit of the system | 7 | 5·6 | **210** high | Watched before reading, new folders read again, warning for network drives, regular reading or SIGHUP as an alternative; downloads check the file in any case | `files_that_fall_into_the_gap_are_found`, `folders_that_appear_later_are_noticed`, `a_folder_can_also_be_read_regularly`, `new_folders_are_followed_and_old_ones_forgotten` | 0.1.0 | 2·3 | **42** low |
| B9 | The process that keeps the database is lost → No changes noticed any more | Crash, lack of memory | 6 | 4·6 | **144** high | What is known is still offered; error in the log, health check fails | `the_server_goes_on_without_its_keeper`, `the_keeper_ends_with_its_server`, `the_server_waits_for_its_keeper_when_it_stops` | 0.2.0 | 2·2 | **24** low |
| B10 | An attacker takes over the server process → Foreign packages stored, files read | Mistake in the HTTP part | 9 | 3·6 | **162** high | The server cannot write and not start anything; the keeper reads only packages in the folder and has no network | `the_keeper_writes_only_in_the_data_folder`, `the_keeper_reads_only_packages_in_the_folder`, `sockets_passed_by_systemd_are_used` | 0.2.0 | 1·3 | **27** low |
| B11 | The surroundings switch the sandbox off → Only the unit protects | System calls forbidden by the unit, other version of systemd | 8 | 5·8 | **320** high | Calls named one by one; every package is tried on several distributions before it is published, and both layers have to be active | `ci:packaging/try-deb.sh` | 0.2.0 | 1·2 | **16** low |

## Supply chain and project

| ID | Failure → effect | Cause | S | O·D | RPN | Measure | Tests | Since | O·D | RPN |
|---|---|---|---|---|---|---|---|---|---|---|
| L1 | Manipulated smartspk release → Every operator affected | CI or account taken over | 10 | 2·8 | **160** high | Builds on GitHub Actions only, actions pinned by hash, protected environment, attestation, MFA | `ci:actions/attest@` | 0.1.0 | 1·3 | **30** low |
| L2 | Vulnerable dependency → Depends on the finding | Late update | 8 | 6·4 | **192** high | Daily check, fix as a patch release, short list of dependencies | `ci:cargo deny`, `ci:cargo audit` | 0.1.0 | 3·2 | **48** low |
| L3 | Private data get into the repository → Privacy violated, cannot be undone | Address, path or e-mail overlooked | 9 | 4·5 | **180** high | Check before every push, general check in CI, builds on GitHub only | `ci:xtask private`, `bait_is_found` | 0.1.0 | 1·2 | **18** low |
| L4 | Documentation, texts and FMEA fall behind the code → Wrong expectations, missing tests | No automatic comparison | 6 | 5·6 | **180** high | CI compares languages, generated pages and the FMEA with the code | `ci:xtask fmea`, `ci:xtask languages`, `german_and_english_have_the_same_messages_and_placeholders`, `every_finding_has_a_text_and_a_help_text` | 0.1.0 | 1·2 | **12** low |
| L5 | What is published does not work, although the tests pass → Operators cannot use a release | Only the program is tested, not the finished image; happened with 0.1.0 | 6 | 6·8 | **288** high | The finished image is tried the way people use it, before the upload and on every change | `ci:packaging/try-image.sh`, `a_configuration_file_from_the_environment_is_optional` | 0.1.1 | 1·2 | **12** low |
