# ACE3 Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project (tries to) adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.0.157] - 2026-12-28

- [Hunts: decode the fields named in json_fields to lists](https://github.com/ACE-Collective/ace3/pull/1451)

## [3.0.156] - 2026-12-15

- [Save and Remediate removes every email in one click, for a true positive disposition](https://github.com/ACE-Collective/ace3/pull/1438)
- [phishkit: identify scan outputs by path, and stop hashing the DOM and corpus](https://github.com/ACE-Collective/ace3/pull/1437)

## [3.0.155] - 2026-12-15

- [Log the AI API's startup failure before the worker dies](https://github.com/ACE-Collective/ace3/pull/1435)

## [3.0.154] - 2026-12-14

- [Offer Save and Remediate in the disposition dialog for alerts with email](https://github.com/ACE-Collective/ace3/pull/1432)
- [Tell AI query backends who is calling](https://github.com/ACE-Collective/ace3/pull/1427)

## [3.0.153] - 2026-12-07

- [Load DefaultObservable on first use in the observable registry serializer](https://github.com/ACE-Collective/ace3/pull/1425)
- [Link to view and download the target file from the Yara scan results](https://github.com/ACE-Collective/ace3/pull/1424)
- [Keep an observable on load when its type now rejects the stored value](https://github.com/ACE-Collective/ace3/pull/1420)
- [Let integrations register built-in signatures for their own detections](https://github.com/ACE-Collective/ace3/pull/1419)
- [Add add_alert_comment() and use it for every ORM comment writer](https://github.com/ACE-Collective/ace3/pull/1418)
- [Close lure URL scoring gaps found in the lure review](https://github.com/ACE-Collective/ace3/pull/1410)
- [Normalize phone_number observables to E.164](https://github.com/ACE-Collective/ace3/pull/1402)

## [3.0.152] - 2026-12-04

- [Let an integration filter its dependencies' warnings for the whole test run](https://github.com/ACE-Collective/ace3/pull/1411)
- [Give Observable a normalize_value hook for a value's canonical form](https://github.com/ACE-Collective/ace3/pull/1409)
- [Add a shared cross-process rate limit for vendor calls](https://github.com/ACE-Collective/ace3/pull/1407)
- [Finish an external remediation check only as its owner](https://github.com/ACE-Collective/ace3/pull/1406)
- [Let a probe report a vendor rate limit without spending an attempt](https://github.com/ACE-Collective/ace3/pull/1403)
- [Drop rapid7 from the hunt types docs/HUNTS.md lists](https://github.com/ACE-Collective/ace3/pull/1398)

## [3.0.151] - 2026-12-03

- [Remediation filter: don't credit a probe with another source's removal](https://github.com/ACE-Collective/ace3/pull/1396)

## [3.0.150] - 2026-12-03

- [Index the targets find_superseding_confirmation looks up](https://github.com/ACE-Collective/ace3/pull/1394)

## [3.0.149] - 2026-12-02

- [Accept underscores in fqdn observable values](https://github.com/ACE-Collective/ace3/pull/1392)
- [Add a Signatures → Tuning page listing the signature tuning queue](https://github.com/ACE-Collective/ace3/pull/1389)
- [List the alert's signatures and their tuning status in the disposition dialog](https://github.com/ACE-Collective/ace3/pull/1386)
- [Add a signature tuning queue that analysts fill when they disposition an alert as FP](https://github.com/ACE-Collective/ace3/pull/1384)

## [3.0.148] - 2026-12-01

- [Let the remediation filter test run beside an integration's remediators](https://github.com/ACE-Collective/ace3/pull/1379)
- [Add a Remediation filter to the alert manage page](https://github.com/ACE-Collective/ace3/pull/1377)
- [Factory retro 2026-11-25: hold on rule changes, true after-ship work, skill-script coverage](https://github.com/ACE-Collective/ace3/pull/1376)
- [Rate each risk in an issue high, medium, low or none, and name its guard](https://github.com/ACE-Collective/ace3/pull/1372)
- [Add an issue-authoring skill and a Risks section to generated issues](https://github.com/ACE-Collective/ace3/pull/1371)
- [Keep a resumed analysis delayed until its module answers](https://github.com/ACE-Collective/ace3/pull/1370)
- [Tell analyzers when the engine drops their delayed analysis](https://github.com/ACE-Collective/ace3/pull/1365)
- [Report the sandbox launcher's verdict on a status fd](https://github.com/ACE-Collective/ace3/pull/1364)
- [Tell API analyzers when their caller abandons a query](https://github.com/ACE-Collective/ace3/pull/1361)

## [3.0.147] - 2026-11-25

- [Call out what site operators must do in PR descriptions](https://github.com/ACE-Collective/ace3/pull/1360)
- [Alert automation rules: act on an alert when a trigger fires](https://github.com/ACE-Collective/ace3/pull/1359)
- [Let the observable lookup count alerts in named queues](https://github.com/ACE-Collective/ace3/pull/1358)
- [Fetch archived emails for many Message-IDs at once](https://github.com/ACE-Collective/ace3/pull/1357)
- [Read every comment on a factory ticket, not only the latest on a work item](https://github.com/ACE-Collective/ace3/pull/1354)
- [factory: identify the Azure DevOps user from AZURE_DEVOPS_EXT_PAT](https://github.com/ACE-Collective/ace3/pull/1353)

## [3.0.146] - 2026-11-24

- [Collect integration tests from every integration directory, and only those](https://github.com/ACE-Collective/ace3/pull/1350)
- [Let a module's config turn off subtype matching](https://github.com/ACE-Collective/ace3/pull/1348)
- [Fix two flaky tests: large-batch submission and keepalive lock steal](https://github.com/ACE-Collective/ace3/pull/1347)
- [Dev image: pi instead of cline, bubblewrap and project config for codex](https://github.com/ACE-Collective/ace3/pull/1346)
- [Swap cline for pi in the dev image, add bubblewrap for codex](https://github.com/ACE-Collective/ace3/pull/1344)
- [Bound sandboxed tools by the memory they use, not address space](https://github.com/ACE-Collective/ace3/pull/1343)
- [Give the example integration tests](https://github.com/ACE-Collective/ace3/pull/1341)
- [Skip dot-directories during integration discovery](https://github.com/ACE-Collective/ace3/pull/1340)
- [Stop factory tasks leaving polling loops behind](https://github.com/ACE-Collective/ace3/pull/1339)
- [Fix the races in the worker-death and deadlock test waits](https://github.com/ACE-Collective/ace3/pull/1336)
- [Make an integration's enabled: setting its only off switch](https://github.com/ACE-Collective/ace3/pull/1335)
- [Store alert and observable comments with normalized line breaks](https://github.com/ACE-Collective/ace3/pull/1334)
- [Audit observable comment add, edit and delete](https://github.com/ACE-Collective/ace3/pull/1333)
- [probe_binary_version: return None when the tool exits non-zero](https://github.com/ACE-Collective/ace3/pull/1327)
- [Fix the Open in Splunk link's time range when the Splunk timezone is not UTC](https://github.com/ACE-Collective/ace3/pull/1326)
- [Fix the error message for a trailing slash in get_integration_name_from_path](https://github.com/ACE-Collective/ace3/pull/1324)
- [Refuse observable modifier rules with unknown tree condition keys](https://github.com/ACE-Collective/ace3/pull/1320)
- [Show the identified networks in the network identifier analysis view](https://github.com/ACE-Collective/ace3/pull/1319)
- [Set ACEThreadedMonitor's started event and bound its wait()](https://github.com/ACE-Collective/ace3/pull/1317)
- [Start a hunt's execution thread before publishing it on the hunt](https://github.com/ACE-Collective/ace3/pull/1316)
- [Log a failed yara scan in the worker with its traceback](https://github.com/ACE-Collective/ace3/pull/1313)
- [Sort detections by their whole value](https://github.com/ACE-Collective/ace3/pull/1311)
- [Let add_file_observable's failures reach the caller unlogged](https://github.com/ACE-Collective/ace3/pull/1310)
- [Share the email-password flow with the zip and rar analyzers](https://github.com/ACE-Collective/ace3/pull/1308)

## [3.0.145] - 2026-11-23

- [Show which alerts on the manage page potentially relate](https://github.com/ACE-Collective/ace3/pull/1307)
- [SVS: exclude a catalog test that doesn't apply](https://github.com/ACE-Collective/ace3/pull/1306)
- [Run /factory's test runs in the background](https://github.com/ACE-Collective/ace3/pull/1304)
- [Make the startup seed the only projection of the permission catalog](https://github.com/ACE-Collective/ace3/pull/1303)
- [Stop showing the playbook link on the alert page](https://github.com/ACE-Collective/ace3/pull/1302)
- [Let /factory run from a checkout with no internal repo](https://github.com/ACE-Collective/ace3/pull/1300)
- [Give each create_root_analysis() root its own uuid and storage dir](https://github.com/ACE-Collective/ace3/pull/1299)
- [Read the PDF page count from pdfinfo's last Pages: line](https://github.com/ACE-Collective/ace3/pull/1298)

## [3.0.144] - 2026-11-20

- [Update the email part role invariant for the recorded part roles](https://github.com/ACE-Collective/ace3/pull/1296)
- [Remove apex_domain_analyzer](https://github.com/ACE-Collective/ace3/pull/1295)
- [Give the correctness reviewer the invariants a change touches](https://github.com/ACE-Collective/ace3/pull/1291)
- [State the five cross-cutting invariants in AGENTS.md](https://github.com/ACE-Collective/ace3/pull/1290)
- [Write down the design invariants no doc stated](https://github.com/ACE-Collective/ace3/pull/1289)
- [Add an index of ACE's design invariants](https://github.com/ACE-Collective/ace3/pull/1288)
- [Correct four doc lines that no longer match the code](https://github.com/ACE-Collective/ace3/pull/1287)
- [Record each email part's role and content type in EmailAnalysis](https://github.com/ACE-Collective/ace3/pull/1282)
- [Add an Observable Pattern filter with * wildcards](https://github.com/ACE-Collective/ace3/pull/1281)

## [3.0.143] - 2026-11-19

- [Run sandboxed tools in ACE's cwd](https://github.com/ACE-Collective/ace3/pull/1273)
- [Look up the login user only for a submitted form](https://github.com/ACE-Collective/ace3/pull/1272)
- [Add Observable.is_a() so module code tests types the way dispatch does](https://github.com/ACE-Collective/ace3/pull/1270)
- [Accept a same-site path as the login next URL](https://github.com/ACE-Collective/ace3/pull/1269)
- [Pass NetworkSemaphoreService.wait_for_start's timeout and result through](https://github.com/ACE-Collective/ace3/pull/1267)
- [Retire an expired pooled connection before rolling it back](https://github.com/ACE-Collective/ace3/pull/1266)
- [Test deobfuscate_file()'s copy of the DOM snapshot](https://github.com/ACE-Collective/ace3/pull/1265)
- [Give a shared file collection to an alert still waiting on it](https://github.com/ACE-Collective/ace3/pull/1264)
- [Write tag and observable AUDIT records after the change is saved](https://github.com/ACE-Collective/ace3/pull/1262)
- [Give the celery managers and ACE's clients one broker setting](https://github.com/ACE-Collective/ace3/pull/1261)
- [Remove AnalysisEventBus](https://github.com/ACE-Collective/ace3/pull/1260)
- [Keep each correlate alert's original_events to its own group](https://github.com/ACE-Collective/ace3/pull/1257)
- [Remove the remaining S3 support from ACE core](https://github.com/ACE-Collective/ace3/pull/1254)
- [Record where journaled mail went and what a remediator acted on](https://github.com/ACE-Collective/ace3/pull/1253)

## [3.0.142] - 2026-11-18

- [Reduce the email archive database to Message-ID -> digest](https://github.com/ACE-Collective/ace3/pull/1249)
- [Run the headless browser in its own container](https://github.com/ACE-Collective/ace3/pull/1246)
- [Move the email archive into a CAS ttl pool](https://github.com/ACE-Collective/ace3/pull/1245)

## [3.0.141] - 2026-11-17

- [Build attachment password candidates from every email body part](https://github.com/ACE-Collective/ace3/pull/1240)
- [Emit the root metric event for work items that time out or fail](https://github.com/ACE-Collective/ace3/pull/1239)
- [Store files whose names are not UTF-8](https://github.com/ACE-Collective/ace3/pull/1233)
- [Scan files whose names are not UTF-8 with YARA](https://github.com/ACE-Collective/ace3/pull/1232)
- [Resume an existing worktree in bin/enter-worktree.sh](https://github.com/ACE-Collective/ace3/pull/1231)
- [Run one test suite at a time per container](https://github.com/ACE-Collective/ace3/pull/1229)
- [Remove whitelisting: a whitelisted tag no longer suppresses an alert](https://github.com/ACE-Collective/ace3/pull/1228)
- [Report each error cause once per window, not once per record](https://github.com/ACE-Collective/ace3/pull/1227)
- [Stop ace crash sync from re-uploading incomplete crash reports every hour](https://github.com/ACE-Collective/ace3/pull/1226)
- [Give core one actor value for who did a write (#1089)](https://github.com/ACE-Collective/ace3/pull/1224)
- [Log caught exceptions with their traceback and identifiers](https://github.com/ACE-Collective/ace3/pull/1223)
- [Keep logging and crash replication working when a file name is not UTF-8](https://github.com/ACE-Collective/ace3/pull/1222)
- [Extract the apex domain of subdomain FQDNs, and run RDAP once per apex](https://github.com/ACE-Collective/ace3/pull/1221)

## [3.0.140] - 2026-11-16

- [Give the loader tests' hand-built namespaces an include boundary](https://github.com/ACE-Collective/ace3/pull/1219)
- [bump to yara scanner 3.2.1](https://github.com/ACE-Collective/ace3/pull/1217)
- [Hold the SVS replay's includes to the yara service's boundary](https://github.com/ACE-Collective/ace3/pull/1216)
- [update to yara scanner 3.2.0](https://github.com/ACE-Collective/ace3/pull/1215)
- [Take rule details and the SVS compile from what yara_scanner compiled](https://github.com/ACE-Collective/ace3/pull/1212)
- [Check out existing branches and PRs in bin/enter-worktree.sh](https://github.com/ACE-Collective/ace3/pull/1211)
- [Give analysis modules one loader for a live-reloaded settings file](https://github.com/ACE-Collective/ace3/pull/1209)
- [Release queued rows when a queue service stops](https://github.com/ACE-Collective/ace3/pull/1208)
- [Queue services skip rows a worker still holds (#1069)](https://github.com/ACE-Collective/ace3/pull/1207)
- [Refuse bin/exec-in-container.sh inside the container](https://github.com/ACE-Collective/ace3/pull/1206)
- [Add find_service_config() for a service a site may not run](https://github.com/ACE-Collective/ace3/pull/1205)
- [added a little script for the way im working](https://github.com/ACE-Collective/ace3/pull/1204)
- [Load the email package's modules on first use](https://github.com/ACE-Collective/ace3/pull/1202)
- [Let runs of different checkouts share a container](https://github.com/ACE-Collective/ace3/pull/1201)
- [Select ranges of alerts by shift+click or drag on the manage page](https://github.com/ACE-Collective/ace3/pull/1198)
- [Score lure URLs by their context: PDF link text, attachment references and signature blocks](https://github.com/ACE-Collective/ace3/pull/1197)
- [Retry a failed analysis once per work item](https://github.com/ACE-Collective/ace3/pull/1194)
- [Add a Sepia GUI theme](https://github.com/ACE-Collective/ace3/pull/1192)
- [Speed up the test suite on the dev stack: data dirs off the bind mount, cheap bcrypt](https://github.com/ACE-Collective/ace3/pull/1190)
- [Emit one per-root metrics event with observable counts](https://github.com/ACE-Collective/ace3/pull/1189)
- [Set Analysis.error in the modules that fail after creating their analysis](https://github.com/ACE-Collective/ace3/pull/1188)
- [Make the worktree tooling work inside the dev container](https://github.com/ACE-Collective/ace3/pull/1186)
- [Test audit, Phase 2: remove tests that repeat each other across the suite](https://github.com/ACE-Collective/ace3/pull/1182)
- [Add an error status to Analysis and show failed modules in the alert](https://github.com/ACE-Collective/ace3/pull/1175)
- [Finish file collections that pass max_collection_time_seconds](https://github.com/ACE-Collective/ace3/pull/1174)
- [Delete the flaky GIL-held hang dump test](https://github.com/ACE-Collective/ace3/pull/1172)

## [3.0.139] - 2026-11-06

- [Keep the observable presenter tests to core's actions, and give integrations a hook test helper](https://github.com/ACE-Collective/ace3/pull/1170)
- [Record when an analyst comment was edited](https://github.com/ACE-Collective/ace3/pull/1168)
- [Register observable presenters and actions from the GUI layer](https://github.com/ACE-Collective/ace3/pull/1167)
- [Name integration API routers and GUI blueprints in config](https://github.com/ACE-Collective/ace3/pull/1166)
- [Find base64 nested in command line tokens and lift the size limit only for PowerShell's -EncodedCommand](https://github.com/ACE-Collective/ace3/pull/1163)
- [Build the tests' API v2 app after the configuration is loaded](https://github.com/ACE-Collective/ace3/pull/1162)
- [Fix two full-suite failures: boto3 in a CLI test, the search collection race](https://github.com/ACE-Collective/ace3/pull/1159)
- [Support git worktrees outside the main checkout](https://github.com/ACE-Collective/ace3/pull/1158)
- [Read logo QR codes zbarimg cannot find with OpenCV](https://github.com/ACE-Collective/ace3/pull/1157)
- [Audit the test suite: remove tests that cannot fail and fix the rest](https://github.com/ACE-Collective/ace3/pull/1155)
- [Give observable detections a default expiration with a date picker](https://github.com/ACE-Collective/ace3/pull/1153)

## [3.0.138] - 2026-11-05

- [Run pdfparser on a decrypted copy of PDFs with an empty user password](https://github.com/ACE-Collective/ace3/pull/1150)
- [Resolve observable classes from config instead of import-time registration](https://github.com/ACE-Collective/ace3/pull/1141)
- [Log API lifespan shutdown failures at ERROR and test the lifespan](https://github.com/ACE-Collective/ace3/pull/1139)
- [Verify TLS certificates in ace_api](https://github.com/ACE-Collective/ace3/pull/1138)
- [Stop the test suite's log collector when its pytest process is killed](https://github.com/ACE-Collective/ace3/pull/1134)

## [3.0.137] - 2026-11-04

- [Expect the YARA QA test's match under the rule's content hash](https://github.com/ACE-Collective/ace3/pull/1136)
- [YARA QA: file matches under the rule's content hash, roll over old versions, let analysts purge](https://github.com/ACE-Collective/ace3/pull/1133)
- [Run the analysis modules' external tools in the Landlock sandbox](https://github.com/ACE-Collective/ace3/pull/1129)
- [Reject http(s) and ftp URL observables that name no host](https://github.com/ACE-Collective/ace3/pull/1126)
- [Don't crawl a URL that has no host](https://github.com/ACE-Collective/ace3/pull/1125)
- [Look up first-hop IPs as IPs in the RDAP module](https://github.com/ACE-Collective/ace3/pull/1121)
- [Bound the raw database pool's idle connections and log what it uses](https://github.com/ACE-Collective/ace3/pull/1114)

## [3.0.136] - 2026-10-31

- [Resolve each configuration section's env: references when it is validated](https://github.com/ACE-Collective/ace3/pull/1112)
- [Retry only an unreachable database in start.sh, and only for a while](https://github.com/ACE-Collective/ace3/pull/1111)
- [Don't roll back a connection returned to the pool a forked child abandoned](https://github.com/ACE-Collective/ace3/pull/1109)
- [Keep the JavaScript deobfuscator client on the manager's broker and remove its unused code](https://github.com/ACE-Collective/ace3/pull/1108)
- [Finish a file collection whose alert no longer exists](https://github.com/ACE-Collective/ace3/pull/1107)
- [Search indexer: losing the race to create the collection is not an error](https://github.com/ACE-Collective/ace3/pull/1106)

## [3.0.135] - 2026-10-29

- [Make file_collection.alert_uuid nullable on databases created before Alembic](https://github.com/ACE-Collective/ace3/pull/1098)
- [Let log_peer_unavailable recognize a client library's transport errors](https://github.com/ACE-Collective/ace3/pull/1097)
- [Retry the whole transaction in execute_with_retry](https://github.com/ACE-Collective/ace3/pull/1095)
- [Upgrade the Python dependencies](https://github.com/ACE-Collective/ace3/pull/1093)
- [Test the network identifier module](https://github.com/ACE-Collective/ace3/pull/1092)
- [Return 409 for threat type names that exist and types malware uses](https://github.com/ACE-Collective/ace3/pull/1090)
- [Seed only what is missing: never reset rows or restore a deleted analyst](https://github.com/ACE-Collective/ace3/pull/1087)
- [Test the retry helpers against real deadlocks](https://github.com/ACE-Collective/ace3/pull/1086)
- [Move the saq AUDIT records to log_audit()](https://github.com/ACE-Collective/ace3/pull/1085)
- [Create the email archive results only once the email is archived](https://github.com/ACE-Collective/ace3/pull/1082)
- [Move the Flask views' AUDIT records to log_audit()](https://github.com/ACE-Collective/ace3/pull/1081)
- [Run each GUI CLI command under the sandbox launcher](https://github.com/ACE-Collective/ace3/pull/1080)
- [Release a local lock when the block under it raises](https://github.com/ACE-Collective/ace3/pull/1079)
- [Write nothing at encrypt()'s target unless encryption succeeds](https://github.com/ACE-Collective/ace3/pull/1078)
- [Let a person end a started SVS run early](https://github.com/ACE-Collective/ace3/pull/1077)
- [/ace-review: count a dropped alert as harm, check cache lifetimes, verify dismissals](https://github.com/ACE-Collective/ace3/pull/1075)
- [Re-enable the email archive tests that were skipped](https://github.com/ACE-Collective/ace3/pull/1074)
- [Remove the event pages' disabled sections](https://github.com/ACE-Collective/ace3/pull/1073)

## [3.0.134] - 2026-10-28

- [Fail clicker searches on an invalid Splunk clicker config](https://github.com/ACE-Collective/ace3/pull/1070)
- [Test the file collection pending-id order, log queue loop failures with log_loop_exception](https://github.com/ACE-Collective/ace3/pull/1067)
- [Let analysts tune the lure URL analyzer without an ACE release](https://github.com/ACE-Collective/ace3/pull/1065)
- [Let analysts choose the alert template for a Manual Analysis submission](https://github.com/ACE-Collective/ace3/pull/1062)
- [Name the hunt in the hunt manager's failure logs](https://github.com/ACE-Collective/ace3/pull/1061)
- [Test the archive analyzer's untested paths, and log its failures usefully](https://github.com/ACE-Collective/ace3/pull/1059)
- [Leave symlink targets alone when fixing extracted-file permissions](https://github.com/ACE-Collective/ace3/pull/1058)
- [Number unnamed email parts per type again, so a message with several plain parts has a body](https://github.com/ACE-Collective/ace3/pull/1057)
- [Reject analysis module config keys the config class doesn't declare](https://github.com/ACE-Collective/ace3/pull/1056)
- [Build remediation, external checks and file collection on one queue service](https://github.com/ACE-Collective/ace3/pull/1055)
- [Move ApiAuthResult into saq so core can import it](https://github.com/ACE-Collective/ace3/pull/1054)
- [Quiet url extraction's per-url TLD log, narrow its bare except, drop a dead branch](https://github.com/ACE-Collective/ace3/pull/1053)
- [Decrypt password-protected PDFs with a password from the carrying email](https://github.com/ACE-Collective/ace3/pull/1052)
- [Add hostname and file_path observables under file_location](https://github.com/ACE-Collective/ace3/pull/1050)
- [Set up desktop worktree sessions, and stop auto mode asking about writes to local/](https://github.com/ACE-Collective/ace3/pull/1049)
- [Make /ace-review rounds converge, and give authors its checks](https://github.com/ACE-Collective/ace3/pull/1048)
- [General improvements to Yara Scan Results view](https://github.com/ACE-Collective/ace3/pull/1046)

## [3.0.133] - 2026-10-27

- [Make git worktrees work with the dev stack](https://github.com/ACE-Collective/ace3/pull/1045)
- [Remove ace -p and -P, the global decryption password options](https://github.com/ACE-Collective/ace3/pull/1039)
- [Bump urlfinderlib to 0.27.1](https://github.com/ACE-Collective/ace3/pull/1037)
- [Log every URL url_extraction found in the email URL log](https://github.com/ACE-Collective/ace3/pull/1036)
- [Make the test suite work from a git worktree](https://github.com/ACE-Collective/ace3/pull/1035)
- [Stop loading what only some processes use into every ACE process](https://github.com/ACE-Collective/ace3/pull/1033)
- [The GUI uses the ace engine every other process uses](https://github.com/ACE-Collective/ace3/pull/1025)
- [Log phishkit's result and metrics failures with their tracebacks](https://github.com/ACE-Collective/ace3/pull/1024)
- [Remove the cache replay staging dir when staging a file fails](https://github.com/ACE-Collective/ace3/pull/1022)
- [Keep a Dropbox link's other query parameters when forcing dl=1](https://github.com/ACE-Collective/ace3/pull/1021)
- [Test the yara qa recorder loop and its per-job failure paths](https://github.com/ACE-Collective/ace3/pull/1019)
- [Bound the collector's submissions to other nodes](https://github.com/ACE-Collective/ace3/pull/1017)
- [Bound and order the engine's pull of a work item from another node](https://github.com/ACE-Collective/ace3/pull/1015)
- [Write exiftool.out when the metadata is nested too deeply to pretty print](https://github.com/ACE-Collective/ace3/pull/1014)
- [Run file_type's file commands through run_tool()](https://github.com/ACE-Collective/ace3/pull/1013)
- [Send email header logs to the configured fluent-bit port](https://github.com/ACE-Collective/ace3/pull/1012)
- [Bound pcodedmp in its wrapper so it stops when its worker is killed](https://github.com/ACE-Collective/ace3/pull/1007)
- [Make the git service's single-threaded mode one pass](https://github.com/ACE-Collective/ace3/pull/1006)
- [Bound the network semaphore client's socket calls](https://github.com/ACE-Collective/ace3/pull/1005)
- [Remove the engine's SIGHUP worker restart](https://github.com/ACE-Collective/ace3/pull/1004)
- [Stop the external tools analysis modules run before their analysis time runs out](https://github.com/ACE-Collective/ace3/pull/1003)
- [Import FileHashAnalyzer and FileTypeAnalyzer at module level in exif.py](https://github.com/ACE-Collective/ace3/pull/1002)
- [Kill an officeparser that times out instead of waiting for it without a limit](https://github.com/ACE-Collective/ace3/pull/1001)
- [Kill an archive listing that times out, and let excluded_mime_types be empty](https://github.com/ACE-Collective/ace3/pull/1000)
- [Log a failed YARA detection observable with its traceback, and test the module's other paths](https://github.com/ACE-Collective/ace3/pull/998)
- [Build the YARA match context without a hexdump process per match](https://github.com/ACE-Collective/ace3/pull/997)
- [Roll back the analysis cache session when a lookup fails](https://github.com/ACE-Collective/ace3/pull/996)
- [Test the analysis cache through a real engine run](https://github.com/ACE-Collective/ace3/pull/995)
- [Keep the email analyzer's own files out of an email's attachments, and test EmailAnalysis](https://github.com/ACE-Collective/ace3/pull/994)
- [Fix AnalysisModule's sleep, accepts() failure paths and grouping config, and test them](https://github.com/ACE-Collective/ace3/pull/993)
- [Fix FileObservable's ext, mime_type and size label, and test the rest](https://github.com/ACE-Collective/ace3/pull/992)
- [Drop PcapCategoryAnalyzer's cancelled-dependency workaround](https://github.com/ACE-Collective/ace3/pull/991)
- [Keep test_event_page_by_uuid's uuid at 36 characters](https://github.com/ACE-Collective/ace3/pull/990)
- [Let the engine's cancel reach an analysis module's is_canceled_analysis()](https://github.com/ACE-Collective/ace3/pull/989)
- [Keep a forked child's shutdown request from reaching its parent](https://github.com/ACE-Collective/ace3/pull/988)
- [Give analysis modules one stop predicate a blocking call can poll](https://github.com/ACE-Collective/ace3/pull/985)
- [Stop exiftool from deadlocking engine workers and leaving copies of them behind](https://github.com/ACE-Collective/ace3/pull/983)
- [Record where a root's event time came from](https://github.com/ACE-Collective/ace3/pull/970)
- [Reap killed workers through multiprocessing so the manager sees them die](https://github.com/ACE-Collective/ace3/pull/969)
- [Show the URL a phishing email lures its recipient to](https://github.com/ACE-Collective/ace3/pull/968)
- [Fail the engine's start when a worker cannot start, instead of hanging](https://github.com/ACE-Collective/ace3/pull/967)
- [Test how a process loads the system encryption key at startup](https://github.com/ACE-Collective/ace3/pull/966)
- [Give the sandbox launcher's run verdicts their own exit codes](https://github.com/ACE-Collective/ace3/pull/965)
- [Re-land the pcap analysis review fixes #808 did not merge](https://github.com/ACE-Collective/ace3/pull/964)
- [Log why an NRD list download failed, and test the refresh failure paths](https://github.com/ACE-Collective/ace3/pull/963)
- [Treat a reaped process as gone in the parent-death test](https://github.com/ACE-Collective/ace3/pull/962)
- [Leave a dependency unresolved when its target is cancelled](https://github.com/ACE-Collective/ace3/pull/961)
- [Log a failed tracking promotion with its traceback, and test the failure paths](https://github.com/ACE-Collective/ace3/pull/960)
- [Log maintenance failures an operator needs, and test the rest](https://github.com/ACE-Collective/ace3/pull/959)
- [Tell analysis modules how much analysis time they have left](https://github.com/ACE-Collective/ace3/pull/958)
- [Stop saq's observable presenter importing aceapi_v2](https://github.com/ACE-Collective/ace3/pull/957)
- [Hunter: a cancelled semaphore request is not a held lock](https://github.com/ACE-Collective/ace3/pull/955)
- [Age out the js-deobfuscator's shared input and output directories](https://github.com/ACE-Collective/ace3/pull/954)
- [Tests for alert template and icon selection; log their failures at ERROR](https://github.com/ACE-Collective/ace3/pull/952)
- [Record a hunt's duplicate matches for SVS runs](https://github.com/ACE-Collective/ace3/pull/951)
- [ssdeep: keep matches when ssdeep only warns, log real failures at ERROR](https://github.com/ACE-Collective/ace3/pull/950)
- [Add a shared AUDIT record helper with fixed actor fields](https://github.com/ACE-Collective/ace3/pull/949)
- [Guarded file manager entry point for writing root files from untrusted names](https://github.com/ACE-Collective/ace3/pull/948)
- [Remove uncalled LDAP helpers and the memberOf wildcard expansion](https://github.com/ACE-Collective/ace3/pull/947)
- [Store permissions lowercase and match them ignoring case](https://github.com/ACE-Collective/ace3/pull/946)
- [Report failed and timed out clicker searches instead of "no clicks found"](https://github.com/ACE-Collective/ace3/pull/945)
- [Drop the dhash dependency and hash images in the dhash module](https://github.com/ACE-Collective/ace3/pull/944)
- [Compute alert cleanup cutoffs with the database's NOW()](https://github.com/ACE-Collective/ace3/pull/943)
- [Remove the observables' remediation_targets properties](https://github.com/ACE-Collective/ace3/pull/942)
- [Bound the New Alert submission to the target node with a timeout](https://github.com/ACE-Collective/ace3/pull/941)
- [Give back the crash replication slot when its thread fails to start](https://github.com/ACE-Collective/ace3/pull/940)
- [Escape values in LDAP lookup filters](https://github.com/ACE-Collective/ace3/pull/939)
- [New Alert: log temp-file cleanup failures with their traceback](https://github.com/ACE-Collective/ace3/pull/938)
- [Read the root's details once in load_root()](https://github.com/ACE-Collective/ace3/pull/937)
- [Re-enable the I/O count tests](https://github.com/ACE-Collective/ace3/pull/936)
- [Hold startup log records until logging is configured](https://github.com/ACE-Collective/ace3/pull/935)
- [New Alert: refuse a file row that came without an upload](https://github.com/ACE-Collective/ace3/pull/934)
- [Keep archiving FP and simulated alerts past one that fails](https://github.com/ACE-Collective/ace3/pull/933)
- [Remove uncalled helpers from saq/email.py](https://github.com/ACE-Collective/ace3/pull/932)
- [Tests for the file path, java class decompiler and exif modules](https://github.com/ACE-Collective/ace3/pull/931)
- [idna_analyzer: an xn-- label that is not valid punycode is not a crash](https://github.com/ACE-Collective/ace3/pull/930)
- [Honor SAQ_HOME and saq_home when resolving the base directory](https://github.com/ACE-Collective/ace3/pull/929)
- [Tests for the search text extractors without any](https://github.com/ACE-Collective/ace3/pull/928)
- [Remove uncalled analysis tree reset/materialize methods](https://github.com/ACE-Collective/ace3/pull/927)
- [Normalize mac_address observables to lowercase dash form](https://github.com/ACE-Collective/ace3/pull/926)
- [Email analyzer: outbound_exceptions match regardless of case or spaces](https://github.com/ACE-Collective/ace3/pull/925)
- [user_analyzer: tag the top user and their direct reports as executive](https://github.com/ACE-Collective/ace3/pull/924)
- [Run the dev stack natively on arm64](https://github.com/ACE-Collective/ace3/pull/923)
- [Email analyzer: a failed part of an archived email is not a module crash](https://github.com/ACE-Collective/ace3/pull/922)
- [dhash: an unreadable image is not a module crash](https://github.com/ACE-Collective/ace3/pull/921)
- [Fix two order-dependent test failures in the full suite](https://github.com/ACE-Collective/ace3/pull/919)
- [Skip removed analysis modules named in analysis modes and module groups](https://github.com/ACE-Collective/ace3/pull/918)
- [Test how an upload to an existing alert fails](https://github.com/ACE-Collective/ace3/pull/917)
- [Alert tag changes: skip a deleted alert instead of failing the request](https://github.com/ACE-Collective/ace3/pull/915)
- [Alert page: log a failed user listing with its traceback; test provenance groups](https://github.com/ACE-Collective/ace3/pull/914)
- [Test the alert page's search pre-filters and current-alert lookup](https://github.com/ACE-Collective/ace3/pull/913)
- [Event bulk tag changes: log a failure with its traceback](https://github.com/ACE-Collective/ace3/pull/912)
- [Note in the README that third_party/ is licensed separately](https://github.com/ACE-Collective/ace3/pull/911)
- [Remove correlated_tag_analyzer](https://github.com/ACE-Collective/ace3/pull/910)
- [Event page: stop loading every alert's analysis for sections it does not show](https://github.com/ACE-Collective/ace3/pull/909)
- [Events page: fix the observable filter and the owner sort](https://github.com/ACE-Collective/ace3/pull/908)
- [ace hunt execute: let a query hunt run over its own time range](https://github.com/ACE-Collective/ace3/pull/907)
- [Test the ace gui start /api/v2 proxy](https://github.com/ACE-Collective/ace3/pull/906)
- [ace search index: exit 1 when not every alert could be queued](https://github.com/ACE-Collective/ace3/pull/905)
- [Skip a removed analysis module's leftover config block](https://github.com/ACE-Collective/ace3/pull/904)
- [Test ace svs yara validate, layout and prune](https://github.com/ACE-Collective/ace3/pull/903)
- [ace signatures build-db: fail when the lock refuses the rebuild, log failures with tracebacks](https://github.com/ACE-Collective/ace3/pull/902)
- [Suricata signature db: release the rebuild lock only when holding it](https://github.com/ACE-Collective/ace3/pull/900)
- [ace crash prune: reap emptied date dirs in one run, log failures with tracebacks](https://github.com/ACE-Collective/ace3/pull/899)
- [Remove ace user update-organization and the user_tagger module](https://github.com/ACE-Collective/ace3/pull/898)
- [Test the CLI commands that hand off to a library function](https://github.com/ACE-Collective/ace3/pull/897)
- [Honor --timeout in a synchronous ace phishkit scan](https://github.com/ACE-Collective/ace3/pull/896)
- [Make ace integration commands fail on an unknown or uninstallable name](https://github.com/ACE-Collective/ace3/pull/895)
- [Fix ace test proxy/proxies and report ace test failures through the exit code](https://github.com/ACE-Collective/ace3/pull/893)
- [Fix ace event close --auto; test the misc CLI commands](https://github.com/ACE-Collective/ace3/pull/892)
- [Test MHTML parsing, the summary and failure paths of html_js_extraction](https://github.com/ACE-Collective/ace3/pull/891)
- [Drop unparsable IP ranges from the brotex whitelist; test saq/whitelist.py](https://github.com/ACE-Collective/ace3/pull/890)
- [Treat a service whose wait() raises as failed, and test ace service start](https://github.com/ACE-Collective/ace3/pull/889)
- [Test the ace partitions, yara and yara-qa commands](https://github.com/ACE-Collective/ace3/pull/888)
- [Reject an unparsable ace persistence clear --older-than](https://github.com/ACE-Collective/ace3/pull/886)
- [Fix ace remediation status, display and clear](https://github.com/ACE-Collective/ace3/pull/885)
- [Fix ace alert add-observable, archive and import](https://github.com/ACE-Collective/ace3/pull/882)
- [Fix ace hunt execute --json-dir and -v without events](https://github.com/ACE-Collective/ace3/pull/879)
- [Fix ace modules list, ace config -v and ace workload display](https://github.com/ACE-Collective/ace3/pull/878)
- [Fix ace encryption decrypt --prompt and config export/import/delete](https://github.com/ACE-Collective/ace3/pull/877)
- [Fix ace correlate --split and --submit-alerts-local](https://github.com/ACE-Collective/ace3/pull/876)
- [Allow a database client certificate without a CA](https://github.com/ACE-Collective/ace3/pull/875)
- [Test the crash reporter's failure paths](https://github.com/ACE-Collective/ace3/pull/874)
- [Fix QR code scanning of PDFs and data URL extraction](https://github.com/ACE-Collective/ace3/pull/873)
- [Fix the site tagger's CSV parsing and the correlated tag analyzer](https://github.com/ACE-Collective/ace3/pull/872)
- [Fix BaseAPIAnalyzer defaults and test its query flow](https://github.com/ACE-Collective/ace3/pull/871)
- [Fix sandbox report deobfuscation and process trees](https://github.com/ACE-Collective/ace3/pull/870)
- [Skip alerts that no longer exist when adding alerts to an event](https://github.com/ACE-Collective/ace3/pull/869)
- [Gate the event edit modal on event:read and handle a missing referrer](https://github.com/ACE-Collective/ace3/pull/868)
- [Fix ace perm user delete and scope permission deletes to their owner](https://github.com/ACE-Collective/ace3/pull/867)
- [Fix the new-sender email conversation checks](https://github.com/ACE-Collective/ace3/pull/865)
- [Test the small file analysis modules and fix two crashes](https://github.com/ACE-Collective/ace3/pull/864)
- [Fix the VBScript hex check and bound pcodedmp](https://github.com/ACE-Collective/ace3/pull/863)
- [Stop a timed-out pdftotext](https://github.com/ACE-Collective/ace3/pull/862)
- [Fix the RTF analyzers' output handling and whitespace stripping](https://github.com/ACE-Collective/ace3/pull/861)
- [Fix the Excel 4.0 macro analyzer's output handling](https://github.com/ACE-Collective/ace3/pull/860)
- [Rate-limit and bound the Shodan module](https://github.com/ACE-Collective/ace3/pull/859)
- [Fix password-protected attachment decryption](https://github.com/ACE-Collective/ace3/pull/857)
- [Reset a remediation worker's session after every item](https://github.com/ACE-Collective/ace3/pull/853)

## [3.0.132] - 2026-10-23

- [End a test host's maintenance window when the host is removed](https://github.com/ACE-Collective/ace3/pull/851)
- [Tell alert routers when a pass is the alert's last](https://github.com/ACE-Collective/ace3/pull/849)
- [Decide an SVS event's context owner in one place](https://github.com/ACE-Collective/ace3/pull/844)
- [Record a grouped hunt's suppressed matches for SVS runs](https://github.com/ACE-Collective/ace3/pull/841)
- [Flag SVS attributions that rest on a fallback event time](https://github.com/ACE-Collective/ace3/pull/839)
- [Add SVS test host maintenance windows](https://github.com/ACE-Collective/ace3/pull/838)
- [Take an SVS test's output as a field of the run](https://github.com/ACE-Collective/ace3/pull/837)
- [Mark the cleanup phase of an SVS run](https://github.com/ACE-Collective/ace3/pull/836)
- [Key a grouped hunt's suppression by the SVS run during test runs](https://github.com/ACE-Collective/ace3/pull/835)
- [Enforce one run per SVS test host](https://github.com/ACE-Collective/ace3/pull/834)
- [Serve each SVS catalog repository's commit over the API](https://github.com/ACE-Collective/ace3/pull/833)
- [Validate an SVS run registration without registering it](https://github.com/ACE-Collective/ace3/pull/832)
- [Track design flaws as GitHub issues instead of docs/design-flaws/](https://github.com/ACE-Collective/ace3/pull/828)
- [Insert interesting observable display values as text, not HTML](https://github.com/ACE-Collective/ace3/pull/824)
- [Record which credential authenticated a request](https://github.com/ACE-Collective/ace3/pull/823)
- [Time out redis calls instead of blocking forever on a stalled server](https://github.com/ACE-Collective/ace3/pull/819)
- [Delete an ignored alert's row before its storage directory](https://github.com/ACE-Collective/ace3/pull/816)
- [Remove emailing a file from the alert page](https://github.com/ACE-Collective/ace3/pull/814)
- [Remove the hidden local-file path from New Alert](https://github.com/ACE-Collective/ace3/pull/813)
- [Refuse file paths outside a root's files directory](https://github.com/ACE-Collective/ace3/pull/812)
- [Flag design flaws worked around in /ace-review and keep a ledger of them](https://github.com/ACE-Collective/ace3/pull/811)
- [Let users manage their own scoped API keys (`user:self`)](https://github.com/ACE-Collective/ace3/pull/810)
- [Stop stripping certificate bytes before parsing them in x509_analyzer](https://github.com/ACE-Collective/ace3/pull/809)
- [Add pcap/pcapng analysis with TLS key log decryption](https://github.com/ACE-Collective/ace3/pull/808)
- [Remove the unreachable except around the worker's search index submission](https://github.com/ACE-Collective/ace3/pull/806)
- [Remove the unreachable "failed to load" branch from the integration loader](https://github.com/ACE-Collective/ace3/pull/805)
- [Remove the dead Matching Open Events card from the alert page](https://github.com/ACE-Collective/ace3/pull/804)
- [Read a certificate's common name from its parsed subject](https://github.com/ACE-Collective/ace3/pull/803)
- [Skip alerts whose storage is gone instead of dead-lettering their index task](https://github.com/ACE-Collective/ace3/pull/802)
- [Let observable modifier rules set the display value of a file observable](https://github.com/ACE-Collective/ace3/pull/801)
- [Look up an analysis module's config by the class its module path names](https://github.com/ACE-Collective/ace3/pull/800)
- [Add rounds, base-branch rules and per-finding votes to /ace-review](https://github.com/ACE-Collective/ace3/pull/799)
- [Test the real thing instead of mocking what runs locally](https://github.com/ACE-Collective/ace3/pull/797)

## [3.0.131] - 2026-10-21

- [Remove report_exception()](https://github.com/ACE-Collective/ace3/pull/795)
- [Remove the unused api.secret_key; refresh the tracker's GUI survey](https://github.com/ACE-Collective/ace3/pull/793)
- [Run ACE CLI commands from the Admin panel](https://github.com/ACE-Collective/ace3/pull/792)
- [Remove the legacy Flask API](https://github.com/ACE-Collective/ace3/pull/791)
- [Remove the unreachable InvalidHuntTypeError branch from the hunt manager](https://github.com/ACE-Collective/ace3/pull/790)
- [Measure aceapi_ai in test coverage](https://github.com/ACE-Collective/ace3/pull/789)
- [Log caught exceptions with logging.exception() instead of report_exception()](https://github.com/ACE-Collective/ace3/pull/788)
- [Write error reports from logging.exception()](https://github.com/ACE-Collective/ace3/pull/787)
- [Make alert icons dark mode friendly](https://github.com/ACE-Collective/ace3/pull/786)

## [3.0.130] - 2026-10-20

- [Download the search embedding model once, under a lock](https://github.com/ACE-Collective/ace3/pull/784)
- [Version every static URL by content hash and set Cache-Control on static files](https://github.com/ACE-Collective/ace3/pull/783)
- [Run RabbitMQ natively and pin it to 4.4](https://github.com/ACE-Collective/ace3/pull/782)
- [SVS phases 4 and 5: test runs, ATT&CK coverage, and training guides](https://github.com/ACE-Collective/ace3/pull/781)
- [Dark theme readability, and a Halloween theme](https://github.com/ACE-Collective/ace3/pull/780)

## [3.0.129] - 2026-10-20

- [Match bounded yara strings next to non-ASCII UTF-16 text](https://github.com/ACE-Collective/ace3/pull/778)
- [Correct stale facts in the Claude Code instruction files](https://github.com/ACE-Collective/ace3/pull/777)
- [Route every thread hop in the FastAPI apps through run_db_in_thread](https://github.com/ACE-Collective/ace3/pull/776)
- [Alert page: collapsed sections and tree nodes stay searchable, and each analyst picks which sections start open](https://github.com/ACE-Collective/ace3/pull/773)
- [Adds Observable Modifier Rules card at top of alerts](https://github.com/ACE-Collective/ace3/pull/771)

## [3.0.128] - 2026-10-19

- [Fix test-suite deadlock when a fork handler logs](https://github.com/ACE-Collective/ace3/pull/768)
- [Add GUI themes: System, Light, Dark and 👴 JD](https://github.com/ACE-Collective/ace3/pull/767)
- [Add /ace-review skill and write down ACE's engineering values](https://github.com/ACE-Collective/ace3/pull/765)
- [Serve the node-to-node API routes from their own container](https://github.com/ACE-Collective/ace3/pull/742)
- [Phishkit: bypass the proxy for chosen hosts, narrow the direct fallback, show crawl chains](https://github.com/ACE-Collective/ace3/pull/735)
- [Restore striped rows and fitted columns in the remediation and file collection tables](https://github.com/ACE-Collective/ace3/pull/733)
- [Point validate-hunt at POST /api/v2/hunt/validate](https://github.com/ACE-Collective/ace3/pull/732)
- [Let integrations add API routes under /api/v2/integrations/<name>](https://github.com/ACE-Collective/ace3/pull/730)

## [3.0.127] - 2026-10-16

- [Record who uploaded a file to an alert](https://github.com/ACE-Collective/ace3/pull/729)
- [Extract pages and scripts from HTTP archives (.har)](https://github.com/ACE-Collective/ace3/pull/728)
- [Port test_mailbox_submission to the v2 analysis submit endpoint](https://github.com/ACE-Collective/ace3/pull/727)
- [Bump urlfinderlib to 0.27.0](https://github.com/ACE-Collective/ace3/pull/726)
- [Add POST /api/v2/hunt/validate beside the legacy route](https://github.com/ACE-Collective/ace3/pull/724)
- [Node-to-node transfer and analysis submission use /api/v2](https://github.com/ACE-Collective/ace3/pull/723)
- [The alert page's observable actions use /api/v2; fix Collect File and Render, restore URL crawl](https://github.com/ACE-Collective/ace3/pull/722)
- [The alert page's file views use /api/v2; delete /download_file](https://github.com/ACE-Collective/ace3/pull/720)
- [Delete /html_details and the Whitelist / Un-Whitelist observable actions](https://github.com/ACE-Collective/ace3/pull/719)
- [Remediations and File Collections pages are shells over /api/v2; add file_collection:write](https://github.com/ACE-Collective/ace3/pull/717)
- [Remediation dialog uses /api/v2/remediation; add remediation:write](https://github.com/ACE-Collective/ace3/pull/715)
- [Take and Assign Ownership use PUT /api/v2/alerts/owner](https://github.com/ACE-Collective/ace3/pull/713)
- [Manage page Export to CSV downloads the API's CSV export](https://github.com/ACE-Collective/ace3/pull/712)
- [Move four read-only GUI routes to /api/v2/alerts](https://github.com/ACE-Collective/ace3/pull/711)
- [Delete the legacy /api/analysis reads; ace_api.get_analysis reads /api/v2/alerts/{uuid}](https://github.com/ACE-Collective/ace3/pull/709)
- [removed invalid test](https://github.com/ACE-Collective/ace3/pull/707)
- [Delete /api/intel and move the alert page's detection actions to /api/v2/detection](https://github.com/ACE-Collective/ace3/pull/706)

## [3.0.126] - 2026-10-15

- [Let analysts edit their own alert comments](https://github.com/ACE-Collective/ace3/pull/701)
- [Key git_repo_* configs by their name field](https://github.com/ACE-Collective/ace3/pull/697)

## [3.0.125] - 2026-10-14

- [Remove remote email collectors and port sandbox config to pydantic](https://github.com/ACE-Collective/ace3/pull/693)
- [removed copy of removed dir](https://github.com/ACE-Collective/ace3/pull/692)
- [Remove orphan test fixture directories](https://github.com/ACE-Collective/ace3/pull/690)
- [Remove unreferenced YARA files from etc/](https://github.com/ACE-Collective/ace3/pull/689)
- [Remove orphaned sql/tools reset scripts](https://github.com/ACE-Collective/ace3/pull/688)
- [Remove the top-level hunts/ directory](https://github.com/ACE-Collective/ace3/pull/686)
- [Remove orphan bin/ and cron/ scripts](https://github.com/ACE-Collective/ace3/pull/684)
- [Leave SPL comments out of Splunk search links](https://github.com/ACE-Collective/ace3/pull/682)
- [Remove the Open and Download File actions, and serve only images from /image](https://github.com/ACE-Collective/ace3/pull/680)
- [Move /email to FastAPI, remove dead GUI routes, and track the Flask migration in docs/](https://github.com/ACE-Collective/ace3/pull/678)

## [3.0.124] - 2026-10-13

- [SVS: the Validations card in the Signatures hub](https://github.com/ACE-Collective/ace3/pull/676)
- [Keep the Disposition column visible under a disposition filter](https://github.com/ACE-Collective/ace3/pull/675)
- [SVS: the YARA validation queue, service_svs, its API and validate-yara](https://github.com/ACE-Collective/ace3/pull/674)
- [Safe maintenance for the date-partitioned tables](https://github.com/ACE-Collective/ace3/pull/673)
- [Merge the two ace Alembic heads](https://github.com/ACE-Collective/ace3/pull/672)
- [SVS: analyst actions on samples (relabel, reset, confirm, retire, delete)](https://github.com/ACE-Collective/ace3/pull/671)
- [AI API: bulk export of alerts and observables (ai:export)](https://github.com/ACE-Collective/ace3/pull/670)
- [SVS: the YARA replay engine and ace svs yara validate](https://github.com/ACE-Collective/ace3/pull/669)
- [SVS: a neutral Landlock sandbox in saq/sandbox](https://github.com/ACE-Collective/ace3/pull/668)
- [Add an alert-action registry for integration toolbar buttons](https://github.com/ACE-Collective/ace3/pull/667)

## [3.0.123] - 2026-10-08

- [SVS: the Samples card in the Signatures hub](https://github.com/ACE-Collective/ace3/pull/665)
- [SVS sample labels and the samples API (SVS phase 2)](https://github.com/ACE-Collective/ace3/pull/664)
- [AI query backends without a time window](https://github.com/ACE-Collective/ace3/pull/663)
- [Headless browser tooling for testing GUI changes in the dev container](https://github.com/ACE-Collective/ace3/pull/662)
- [Saved filters per screen, through the API, as a reusable component (SVS phase 2)](https://github.com/ACE-Collective/ace3/pull/661)
- [Remove the post-analysis COMPLETED skip that never fired](https://github.com/ACE-Collective/ace3/pull/660)
- [Capture the YARA-matched files of graded alerts as SVS samples (SVS phase 2)](https://github.com/ACE-Collective/ace3/pull/659)
- [Carry the work item's analysis mode through transfer_work_target (SVS phase 2, FR-5)](https://github.com/ACE-Collective/ace3/pull/658)
- [Fix flaky test_qa_matches_are_recorded_after_the_answer](https://github.com/ACE-Collective/ace3/pull/657)
- [Drop the badges from the Detection Chains card](https://github.com/ACE-Collective/ace3/pull/656)
- [Show and edit detection verdicts in the GUI](https://github.com/ACE-Collective/ace3/pull/655)
- [Add GET /api/v2/detection-points and docs/SVS_API.md](https://github.com/ACE-Collective/ace3/pull/654)
- [Put a YARA detection on the file it matched](https://github.com/ACE-Collective/ace3/pull/652)
- [Include the node in a detection's identity](https://github.com/ACE-Collective/ace3/pull/651)

## [3.0.122] - 2026-10-05

- [Seed the automation user and read its id from config](https://github.com/ACE-Collective/ace3/pull/649)
- [Add the alert-router registry and move_alert_to_queue](https://github.com/ACE-Collective/ace3/pull/648)
- [Make the configuration the single list of dispositions, with a classification](https://github.com/ACE-Collective/ace3/pull/647)
- [Create the alert row for correlation submissions sent to a remote node](https://github.com/ACE-Collective/ace3/pull/645)
- [Add GET /api/v2/alerts and alerts.updated_at](https://github.com/ACE-Collective/ace3/pull/644)
- [Make saved filters per screen](https://github.com/ACE-Collective/ace3/pull/643)
- [Make archive() free derived files and keep the files that came with the alert](https://github.com/ACE-Collective/ace3/pull/642)
- [Fix saq/storage: S3 TLS settings, 403 vs missing, confined atomic local writes](https://github.com/ACE-Collective/ace3/pull/641)
- [Count only default-queue alerts as "seen before"](https://github.com/ACE-Collective/ace3/pull/639)
- [Log the hunt completion record with structured fields](https://github.com/ACE-Collective/ace3/pull/638)
- [JS deobfuscator: run scripts in the document and at the URL they belong to; phishkit: report only page downloads](https://github.com/ACE-Collective/ace3/pull/637)

## [3.0.121] - 2026-10-02

- [remove the ACE mailbox collector (AMC) and the local email-ingest collectors](https://github.com/ACE-Collective/ace3/pull/635)
- [remove dead packages/ blobs and installer/ leftovers](https://github.com/ACE-Collective/ace3/pull/634)
- [Remove orphan Jinja templates](https://github.com/ACE-Collective/ace3/pull/633)
- [remove dead vendored JS/CSS (vis.js, duplicate vendors, orphan assets)](https://github.com/ACE-Collective/ace3/pull/632)
- [YARA QA results in the CAS, the yara scanner as an ACE service, and QA recording off the scanning path](https://github.com/ACE-Collective/ace3/pull/631)
- [remove office_file_archiver, netbios/AD analyzers and pcap sensor extraction](https://github.com/ACE-Collective/ace3/pull/630)
- [Remove the Bro/Zeek stream subsystem](https://github.com/ACE-Collective/ace3/pull/629)
- [remove orphaned module configs and wire office_xml_rel into the file group](https://github.com/ACE-Collective/ace3/pull/628)
- [Remove dead CLI surface and fix ace hunt list](https://github.com/ACE-Collective/ace3/pull/627)
- [Remove the dead analysis-tree facade](https://github.com/ACE-Collective/ace3/pull/626)
- [Remove dead support modules](https://github.com/ACE-Collective/ace3/pull/624)
- [Remove dead legacy modules, crawlphish and cloudphish](https://github.com/ACE-Collective/ace3/pull/623)
- [Stop autogenerate proposing spurious changes to DESC indexes](https://github.com/ACE-Collective/ace3/pull/622)

## [3.0.120] - 2026-09-30

- [removed legacy "messaging" subsystem](https://github.com/ACE-Collective/ace3/pull/619)
- [added ruff linter settings we're using](https://github.com/ACE-Collective/ace3/pull/618)
- [added missing integrations dir](https://github.com/ACE-Collective/ace3/pull/617)
- [Adds analysis type alert filter](https://github.com/ACE-Collective/ace3/pull/616)
- [Fix model drift CI: install pinned requirements, require sqlalchemy[asyncio]](https://github.com/ACE-Collective/ace3/pull/615)
- [Add the content-addressed storage subsystem (CAS)](https://github.com/ACE-Collective/ace3/pull/612)

## [3.0.119] - 2026-09-28

- [Run correlation executable commands in a Landlock sandbox](https://github.com/ACE-Collective/ace3/pull/611)
- [Remove every path from a correlation hunt to secrets](https://github.com/ACE-Collective/ace3/pull/610)
- [Let integrations add custom correlation command types](https://github.com/ACE-Collective/ace3/pull/609)
- [Stop failed-analysis recovery from releasing a live worker's lock](https://github.com/ACE-Collective/ace3/pull/608)

## [3.0.118] - 2026-09-24

- [Eliminate warnings from the test suite](https://github.com/ACE-Collective/ace3/pull/606)
- [Make the crash listing's local flag mean "on this node's disk"](https://github.com/ACE-Collective/ace3/pull/605)
- [Stop phishkit calls waiting 5 s on the scanner-version probe](https://github.com/ACE-Collective/ace3/pull/604)
- [Fix extracted-file permissions before ArchiveAnalyzer reads them](https://github.com/ACE-Collective/ace3/pull/603)
- [Reject truncated ActiveMime input instead of raising](https://github.com/ACE-Collective/ace3/pull/602)
- [Fix email archive partition maintenance](https://github.com/ACE-Collective/ace3/pull/601)
- [Gate the partition maintenance scripts on ACE_IS_PRIMARY_NODE](https://github.com/ACE-Collective/ace3/pull/600)
- [updated urlfinderlib to 0.25.5](https://github.com/ACE-Collective/ace3/pull/599)
- [Split maintenance scripts into per-task etc/cron/{hourly,daily,weekly} directories](https://github.com/ACE-Collective/ace3/pull/598)
- [Capture thread stacks for every module hang](https://github.com/ACE-Collective/ace3/pull/597)
- [install ace3v2 client library in base image](https://github.com/ACE-Collective/ace3/pull/596)

## [3.0.117] - 2026-09-23

- [Add hourly maintenance job and run crash report sweep hourly](https://github.com/ACE-Collective/ace3/pull/594)
- [upgrade urlfinderlib](https://github.com/ACE-Collective/ace3/pull/593)

## [3.0.116] - 2026-09-23

- [Index timeout crash reports via a deferred index spool](https://github.com/ACE-Collective/ace3/pull/591)
- [Adds several bulk alert action safeguards](https://github.com/ACE-Collective/ace3/pull/590)
- [Search alerts by detection point (signature uuid[:version])](https://github.com/ACE-Collective/ace3/pull/588)
- [Limit observable disposition history to the default queue](https://github.com/ACE-Collective/ace3/pull/587)
- [Fixes snake game on manage alerts page](https://github.com/ACE-Collective/ace3/pull/586)
- [Adds ability for temporary filters to overlay](https://github.com/ACE-Collective/ace3/pull/585)

## [3.0.115] - 2026-09-22

- [Email conversation analysis enhancements](https://github.com/ACE-Collective/ace3/pull/583)
- [addressed minor issue in pr #581](https://github.com/ACE-Collective/ace3/pull/582)
- [Add bulk alert operations to the event page](https://github.com/ACE-Collective/ace3/pull/581)

## [3.0.114] - 2026-09-22

- [Isolate the test suite's redis with fakeredis](https://github.com/ACE-Collective/ace3/pull/579)
- [Makes email convo analysis configurable](https://github.com/ACE-Collective/ace3/pull/578)
- [Properly parse url observables without a scheme](https://github.com/ACE-Collective/ace3/pull/577)
- [Fixes some N+1 queries on Event page](https://github.com/ACE-Collective/ace3/pull/576)
- [Add active/expired observable detection admin filter](https://github.com/ACE-Collective/ace3/pull/575)
- [Show pending rows in Remediation Timeline](https://github.com/ACE-Collective/ace3/pull/574)
- [Fixes for Jump to Analysis](https://github.com/ACE-Collective/ace3/pull/573)
- [Fixes for reset and analyze CLI commands](https://github.com/ACE-Collective/ace3/pull/572)
- [Removes Ignore button](https://github.com/ACE-Collective/ace3/pull/571)

## [3.0.113] - 2026-09-19

- [Upgrade image to .NET 10 for de4dotEx 3.10.0 and ilspycmd 11](https://github.com/ACE-Collective/ace3/pull/568)
- [Validate observable types on API write paths; fix permission revoke, bulk-add success reporting, and self-lockout](https://github.com/ACE-Collective/ace3/pull/567)
- [fix issue with openapi schema on binary content](https://github.com/ACE-Collective/ace3/pull/566)
- [Surface analysis module crashes to analysts](https://github.com/ACE-Collective/ace3/pull/565)
- [Explicit search query syntax and filter parity in the search API](https://github.com/ACE-Collective/ace3/pull/564)

## [3.0.112] - 2026-09-16

- [Fix accumulating [git] <defunct> zombie processes](https://github.com/ACE-Collective/ace3/pull/562)
- [Refactor email archive insertion to include insert_date](https://github.com/ACE-Collective/ace3/pull/561)
- [Keep summary detail content when its header cannot render](https://github.com/ACE-Collective/ace3/pull/559)
- [updated point releases of python deps](https://github.com/ACE-Collective/ace3/pull/558)

## [3.0.111] - 2026-09-12

- [Add multi-instance support for ACE](https://github.com/ACE-Collective/ace3/pull/556)
- [Test fixes for Macs](https://github.com/ACE-Collective/ace3/pull/555)
- [Run the test suite under pytest-xdist](https://github.com/ACE-Collective/ace3/pull/554)

## [3.0.110] - 2026-09-10

- [Add support for deprecated analysis modules](https://github.com/ACE-Collective/ace3/pull/550)
- [Fixes issue with file collection requeuing tasks](https://github.com/ACE-Collective/ace3/pull/549)
- [Adds user preferences UI and makes alert table columns customizable](https://github.com/ACE-Collective/ace3/pull/547)

## [3.0.109] - 2026-09-09

- [log which hunts submits to which analysis mode](https://github.com/ACE-Collective/ace3/pull/546)
- [Scope collector workload by node, remove database_collection](https://github.com/ACE-Collective/ace3/pull/544)

## [3.0.108] - 2026-09-09

- [address various fork-related issues](https://github.com/ACE-Collective/ace3/pull/543)
- [Prevent concurrent pytest runs with a session marker file](https://github.com/ACE-Collective/ace3/pull/542)
- [Make database connections fork safe](https://github.com/ACE-Collective/ace3/pull/541)
- [Add Copy Alert ID(s) button to manage [alerts] page](https://github.com/ACE-Collective/ace3/pull/540)
- [Clean, coordinated node shutdown](https://github.com/ACE-Collective/ace3/pull/539)

## [3.0.107] - 2026-09-08

- [Enhances UI around email remediation status](https://github.com/ACE-Collective/ace3/pull/535)
- [Fixes some JS deobfuscation bugs](https://github.com/ACE-Collective/ace3/pull/534)
- [Bumps urlfinderlib](https://github.com/ACE-Collective/ace3/pull/531)
- [Hybrid alert search (saq/search) replacing the embedding prototype](https://github.com/ACE-Collective/ace3/pull/512)

## [3.0.106] - 2026-09-06

- [Report node status so monitoring can tell a planned outage from a failure](https://github.com/ACE-Collective/ace3/pull/532)
- [Refuse null hash observables](https://github.com/ACE-Collective/ace3/pull/530)

## [3.0.105] - 2026-09-04

- [Report the whole cluster from the distributed monitors](https://github.com/ACE-Collective/ace3/pull/528)
- [updated pip deps](https://github.com/ACE-Collective/ace3/pull/527)
- [do not shut down dev container on exit](https://github.com/ACE-Collective/ace3/pull/526)

## [3.0.104] - 2026-09-03

- [monitoring improvements](https://github.com/ACE-Collective/ace3/pull/524)
- [block dark mode attempts](https://github.com/ACE-Collective/ace3/pull/523)
- [Adds ability to edit API key scopes in UI](https://github.com/ACE-Collective/ace3/pull/522)
- [Fixes existing bug in event API endpoint](https://github.com/ACE-Collective/ace3/pull/521)

## [3.0.103] - 2026-09-02

- [Adds extra functionality to AI endpoints](https://github.com/ACE-Collective/ace3/pull/519)

## [3.0.102] - 2026-09-01

- [Fixes issues with Splunk observable detection](https://github.com/ACE-Collective/ace3/pull/517)
- [Adds banner notifying analyst when alert has changed](https://github.com/ACE-Collective/ace3/pull/516)
- [Adds bulk observable search endpoint](https://github.com/ACE-Collective/ace3/pull/511)

## [3.0.101] - 2026-08-31

- [engine bugfixes](https://github.com/ACE-Collective/ace3/pull/510)
- [Resolve observable presenter via MRO so subtypes display like their parent type](https://github.com/ACE-Collective/ace3/pull/509)
- [lazy loading configuration](https://github.com/ACE-Collective/ace3/pull/508)
- [Adds concept of alert version](https://github.com/ACE-Collective/ace3/pull/501)

## [3.0.100] - 2026-08-28

- [GUI performance improvements Part 4](https://github.com/ACE-Collective/ace3/pull/506)
- [GUI performance improvements Part 3](https://github.com/ACE-Collective/ace3/pull/505)
- [GUI performance improvements Part 2](https://github.com/ACE-Collective/ace3/pull/504)
- [GUI performance improvements Part 1](https://github.com/ACE-Collective/ace3/pull/503)

## [3.0.99] - 2026-08-27

- [Adds some event related API endpoints](https://github.com/ACE-Collective/ace3/pull/499)
- [added method to force publish observable detection](https://github.com/ACE-Collective/ace3/pull/496)
- [Updates Splunk observable detection functionality](https://github.com/ACE-Collective/ace3/pull/495)
- [Bumps urlfinderlib to 0.25.2](https://github.com/ACE-Collective/ace3/pull/494)
- [Removed SYS_PTRACE from all services except dev container.](https://github.com/ACE-Collective/ace3/pull/493)
- [Refactor HTTP methods for various endpoints to enforce proper verb usage](https://github.com/ACE-Collective/ace3/pull/492)
- [finish cli refactor](https://github.com/ACE-Collective/ace3/pull/490)

## [3.0.98] - 2026-08-26

- [GUI alert filter refactor](https://github.com/ACE-Collective/ace3/pull/488)
- [Fix for JS deobfuscator and data attribute URLs](https://github.com/ACE-Collective/ace3/pull/487)
- [Enhance observable detection and export functionality](https://github.com/ACE-Collective/ace3/pull/486)
- [Makes email thread analysis module more honest](https://github.com/ACE-Collective/ace3/pull/485)

## [3.0.97] - 2026-08-24

- [Fix for AI endpoint concurrency ordering](https://github.com/ACE-Collective/ace3/pull/482)
- [python dependency updates](https://github.com/ACE-Collective/ace3/pull/481)
- [Uses de4dotEx instead of archived de4dot project](https://github.com/ACE-Collective/ace3/pull/480)
- [Bumps urlfinderlib to 0.25.1](https://github.com/ACE-Collective/ace3/pull/479)
- [moved apiv2 client to https://github.com/ACE-Collective/ace3apiv2_client](https://github.com/ACE-Collective/ace3/pull/478)
- [Adds initial Datastar functionality](https://github.com/ACE-Collective/ace3/pull/477)
- [Only show the reset-filter favicon indicator on the "Alerts" manage page](https://github.com/ACE-Collective/ace3/pull/476)

## [3.0.96] - 2026-08-20

- [Update engine permissions and migration for node-to-node API endpoints](https://github.com/ACE-Collective/ace3/pull/474)
- [Enhances JS extraction from SVG and similar files](https://github.com/ACE-Collective/ace3/pull/473)
- [Validate actual domain registration age on NRD hit](https://github.com/ACE-Collective/ace3/pull/472)

## [3.0.95] - 2026-08-19

- [Sanitizes stdout](https://github.com/ACE-Collective/ace3/pull/465)
- [Add favicon indicator dot for pending Reset-filter alerts](https://github.com/ACE-Collective/ace3/pull/464)
- [Major authz refactor to add API key-scoped permissions](https://github.com/ACE-Collective/ace3/pull/451)
- [Fixes Celery AsyncResult app binding and related bugs](https://github.com/ACE-Collective/ace3/pull/470)

## [3.0.94] - 2026-08-14

- [Update Docker configuration to use a unified DOCKER_IMAGE_PREFIX](https://github.com/ACE-Collective/ace3/pull/462)

## [3.0.93] - 2026-08-12

- [Enhance correlation command validation and secret handling](https://github.com/ACE-Collective/ace3/pull/460)

## [3.0.92] - 2026-08-11

- [Add qdrant timeout configurations and enhance client functionality](https://github.com/ACE-Collective/ace3/pull/458)
- [completely refactored root analysis sync to database](https://github.com/ACE-Collective/ace3/pull/457)

## [3.0.91] - 2026-08-10

- [signature analysis prep work](https://github.com/ACE-Collective/ace3/pull/455)
- [give each collector a dedicated staging directory](https://github.com/ACE-Collective/ace3/pull/454)
- [removes submission filter](https://github.com/ACE-Collective/ace3/pull/453)

## [3.0.90] - 2026-08-06

- [Removing some legacy configuration.](https://github.com/ACE-Collective/ace3/pull/450)
- [fixed event UI issues](https://github.com/ACE-Collective/ace3/pull/449)
- [removes legacy email scan logging](https://github.com/ACE-Collective/ace3/pull/448)
- [Removes _secrets from Jinja context](https://github.com/ACE-Collective/ace3/pull/447)

## [3.0.89] - 2026-08-05

- [Fixes hunter deadlock issue](https://github.com/ACE-Collective/ace3/pull/445)
- [Small tweaks to comment/disposition logging- #444](https://github.com/ACE-Collective/ace3/pull/444)

## [3.0.88] - 2026-08-04

- [fix collector issues](https://github.com/ACE-Collective/ace3/pull/442)
- [adds configuration option for number of embedding workers](https://github.com/ACE-Collective/ace3/pull/441)

## [3.0.87] - 2026-08-03

- [Adds schedulable bool to hunt config](https://github.com/ACE-Collective/ace3/pull/436)
- [Rebuild observable detection export as a pluggable subsystem (redis, yara, splunk)](https://github.com/ACE-Collective/ace3/pull/435)
- [random cleanup](https://github.com/ACE-Collective/ace3/pull/434)
- [refactored quick filters, fixed export issue](https://github.com/ACE-Collective/ace3/pull/433)
- [Some improvements to new email thread analysis module](https://github.com/ACE-Collective/ace3/pull/432)
- [moved remaining dbs to alembic](https://github.com/ACE-Collective/ace3/pull/431)
- [Enhance alert disposition logs and remove structured logging duplication](https://github.com/ACE-Collective/ace3/pull/430)
- [Adds alert observable expansion on event pages](https://github.com/ACE-Collective/ace3/pull/429)

## [3.0.86] - 2026-07-30

- [Adds email thread analysis module](https://github.com/ACE-Collective/ace3/pull/421)
- [Tag root analysis of alerts with hunt error or timeout](https://github.com/ACE-Collective/ace3/pull/420)
- [Formalize the Quick Filter Functionality](https://github.com/ACE-Collective/ace3/pull/417)
- [disposition error tracking](https://github.com/ACE-Collective/ace3/pull/416)

## [3.0.85] - 2026-07-29

- [submission pipeline reliability improvements](https://github.com/ACE-Collective/ace3/pull/424)

## [3.0.84] - 2026-07-28

- [fixes issue with unbounded growth of suppression tracking](https://github.com/ACE-Collective/ace3/pull/423)
- [Admin UI](https://github.com/ACE-Collective/ace3/pull/397)

## [3.0.83] - 2026-07-24

- [debug correlation steps](https://github.com/ACE-Collective/ace3/pull/413)
- [Makes ACE more resilient to transient Splunk 401 auth errors](https://github.com/ACE-Collective/ace3/pull/412)

## [3.0.82] - 2026-07-22

- [Instrument the hunt → alert submission path](https://github.com/ACE-Collective/ace3/pull/411)
- [surface transactionId from hunter to alert](https://github.com/ACE-Collective/ace3/pull/409)

## [3.0.81] - 2026-07-22

- [Adds jQuery support to JS deobfuscator](https://github.com/ACE-Collective/ace3/pull/407)
- [Extracts several more email headers as observables](https://github.com/ACE-Collective/ace3/pull/406)

## [3.0.80] - 2026-07-20

- [Cleans up alert mode changes](https://github.com/ACE-Collective/ace3/pull/402)
- [Adds various Yara meta type tags in file type analyzer](https://github.com/ACE-Collective/ace3/pull/401)

## [3.0.79] - 2026-07-16

- [Fixes interpolated correlated hunt cache key issue](https://github.com/ACE-Collective/ace3/pull/398)
- [Fixes several Phishkit and JS deobfuscation issues](https://github.com/ACE-Collective/ace3/pull/399)

## [3.0.78] - 2026-07-14

- [Drops unused external_remediation_check_history table](https://github.com/ACE-Collective/ace3/pull/395)

## [3.0.77] - 2026-07-13

- [Add shorthand aliases for saving and loading query results](https://github.com/ACE-Collective/ace3/pull/390)
- [Allows non-modifying observable actions during analysis](https://github.com/ACE-Collective/ace3/pull/391)
- [Builds observable index on aborted/timed out analysis](https://github.com/ACE-Collective/ace3/pull/392)
- [Sorts entries in remediation timeline by their display precision](https://github.com/ACE-Collective/ace3/pull/384)

## [3.0.76] - 2026-07-09

- [adds dnspython to support new hunt capabilities](https://github.com/ACE-Collective/ace3/pull/380)
- [Phishkit OCR-related clarifications](https://github.com/ACE-Collective/ace3/pull/383)

## [3.0.75] - 2026-07-08

- [Python 3.14 upgrade](https://github.com/ACE-Collective/ace3/pull/376)
- [Fixed long-standing issue with concurrency of root analysis recovery](https://github.com/ACE-Collective/ace3/pull/379)
- [Fixes various URL parsing issues](https://github.com/ACE-Collective/ace3/pull/381)

## [3.0.74] - 2026-07-06

- [Observable modifier rule evaluation reduction](https://github.com/ACE-Collective/ace3/pull/373)
- [update to mysql 9.7](https://github.com/ACE-Collective/ace3/pull/374)
- [updated pip packages](https://github.com/ACE-Collective/ace3/pull/375)
- [declarative module dependencies](https://github.com/ACE-Collective/ace3/pull/377)

## [3.0.73] - 2026-07-02

- [Cache key generation improvements and new metrics](https://github.com/ACE-Collective/ace3/pull/362)
- [Emits bytes/time saved metrics on Phishkit cache hits](https://github.com/ACE-Collective/ace3/pull/363)
- [Fixes transfer_work_target issue](https://github.com/ACE-Collective/ace3/pull/364)
- [Sorts missed directive calls](https://github.com/ACE-Collective/ace3/pull/366)
- [Show submit multiple alerts button](https://github.com/ACE-Collective/ace3/pull/367)
- [Treat wait_for_analysis False sentinel as no analysis in file/pcap modules](https://github.com/ACE-Collective/ace3/pull/370)
- [Re-enable QR code module for HTML data URL files](https://github.com/ACE-Collective/ace3/pull/371)

## [3.0.72] - 2026-07-01

- [Sorts the directives](https://github.com/ACE-Collective/ace3/pull/360)

## [3.0.71] - 2026-06-29

- [Phishkit analysis caching](https://github.com/ACE-Collective/ace3/pull/356)
- [look-alike domain detection support for improved BEC detection](https://github.com/ACE-Collective/ace3/pull/357)
- [Makes is_autoit check much more efficient](https://github.com/ACE-Collective/ace3/pull/358)

## [3.0.70] - 2026-06-26

- [Add Alert Unassign and Alert Quick Actions](https://github.com/ACE-Collective/ace3/pull/346)
- [UX improvements for correlated hunts](https://github.com/ACE-Collective/ace3/pull/347)
- [Case insensitive Phishkit searches](https://github.com/ACE-Collective/ace3/pull/348)
- [Add transaction ID support for enhanced log correlation](https://github.com/ACE-Collective/ace3/pull/349)
- [Adds custom_requirement to QR code module](https://github.com/ACE-Collective/ace3/pull/350)
- [Fix apiv2 PendingRollbackError on database connections](https://github.com/ACE-Collective/ace3/pull/351)

## [3.0.69] - 2026-06-24

- [fixed issue with work getting lost between restarts](https://github.com/ACE-Collective/ace3/pull/339)
- [s/ipv4/ip/g](https://github.com/ACE-Collective/ace3/pull/340)
- [Fix alert/event tag exporting. Add alert tags to event export.](https://github.com/ACE-Collective/ace3/pull/341)
- [Fixes a few clicker detection issues](https://github.com/ACE-Collective/ace3/pull/342)
- [added support for deleting existing analysis from observables](https://github.com/ACE-Collective/ace3/pull/343)

## [3.0.68] - 2026-06-22

- [Implements initial analysis caching of file observables](https://github.com/ACE-Collective/ace3/pull/320)
- [Clicker detection](https://github.com/ACE-Collective/ace3/pull/329)
- [Only return configured observable types](https://github.com/ACE-Collective/ace3/pull/331)
- [Fixes get_observable_types regression](https://github.com/ACE-Collective/ace3/pull/332)
- [Phishkit sigkill and click improvements](https://github.com/ACE-Collective/ace3/pull/333)
- [pip package updates & bugfixes](https://github.com/ACE-Collective/ace3/pull/335)
- [more bugfixes](https://github.com/ACE-Collective/ace3/pull/336)
- [Add fixture to restore clicker providers in tests](https://github.com/ACE-Collective/ace3/pull/337)

## [3.0.67] - 2026-06-17

- [fixed detection_points table issues](https://github.com/ACE-Collective/ace3/pull/326)

## [3.0.66] - 2026-06-16

- [Fixes double backslash bug with user observables](https://github.com/ACE-Collective/ace3/pull/324)
- [added yara and observable modifier rule docs](https://github.com/ACE-Collective/ace3/pull/323)
- [added hunting documentation](https://github.com/ACE-Collective/ace3/pull/322)
- [detection point refactoring](https://github.com/ACE-Collective/ace3/pull/299)

## [3.0.65] - 2026-06-12

- [Add 'draining_collectors' node status and update draining logic](https://github.com/ACE-Collective/ace3/pull/318)

## [3.0.64] - 2026-06-11

- [Analysis cache replay fixes](https://github.com/ACE-Collective/ace3/pull/309)
- [Analysis cache key updates](https://github.com/ACE-Collective/ace3/pull/310)
- [Prevent duplicate concurrent file collections](https://github.com/ACE-Collective/ace3/pull/313)
- [Track the user and time an observable was manually added to alert](https://github.com/ACE-Collective/ace3/pull/314)
- [Skip RDAP on non-routable IPs](https://github.com/ACE-Collective/ace3/pull/315)
- [Allow interpolated observable types in hunts](https://github.com/ACE-Collective/ace3/pull/316)

## [3.0.63] - 2026-06-11

- [Migrates event API endpoints to FastAPI](https://github.com/ACE-Collective/ace3/pull/306)
- [Enhances Analysis Overview for correlated hunt alerts](https://github.com/ACE-Collective/ace3/pull/308)
- [node draining support](https://github.com/ACE-Collective/ace3/pull/311)

## [3.0.62] - 2026-06-09

- [Let partial Phishkit results flow back to ACE](https://github.com/ACE-Collective/ace3/pull/302)
- [Render hunt title in Correlation Trace](https://github.com/ACE-Collective/ace3/pull/303)
- [Update RDAP module to support IP addresses](https://github.com/ACE-Collective/ace3/pull/304)
- [Let --save-original-results work for non-correlated hunts](https://github.com/ACE-Collective/ace3/pull/305)

## [3.0.61] - 2026-06-08

- [Do not add observables without values](https://github.com/ACE-Collective/ace3/pull/298)

## [3.0.60] - 2026-06-05

- [fix issue with create_file_path](https://github.com/ACE-Collective/ace3/pull/281)
- [catch correct exception type](https://github.com/ACE-Collective/ace3/pull/282)
- [Adds sandbox_force directive](https://github.com/ACE-Collective/ace3/pull/283)
- [Moves phishkit directive checks into custom_requirement](https://github.com/ACE-Collective/ace3/pull/284)
- [Fixes race condition with descendants scope](https://github.com/ACE-Collective/ace3/pull/285)
- [Properly render HTML email body fragments](https://github.com/ACE-Collective/ace3/pull/286)
- [Only add valid file_location observables](https://github.com/ACE-Collective/ace3/pull/287)
- [Adds Yara enabled and queue meta parameters](https://github.com/ACE-Collective/ace3/pull/288)
- [Caches analysis details for observable modifier rules](https://github.com/ACE-Collective/ace3/pull/290)
- [Adds type=image yara meta type tag](https://github.com/ACE-Collective/ace3/pull/291)
- [Adds produces_observable to observable modifier rules](https://github.com/ACE-Collective/ace3/pull/292)
- [Updates summary details required_fields to check for empty fields](https://github.com/ACE-Collective/ace3/pull/293)
- [Catches Jinja UndefinedError so alerts still happen](https://github.com/ACE-Collective/ace3/pull/294)
- [Supports observable_mapping of lists of dicts](https://github.com/ACE-Collective/ace3/pull/295)
- [Adds ability for validate-hunt to save correlated query results](https://github.com/ACE-Collective/ace3/pull/296)

## [3.0.59] - 2026-05-27

- [move analysis cache to separate database](https://github.com/ACE-Collective/ace3/pull/279)

## [3.0.58] - 2026-05-26

- [misc bug fixes](https://github.com/ACE-Collective/ace3/pull/276)
- [point updates](https://github.com/ACE-Collective/ace3/pull/277)

## [3.0.57] - 2026-05-23

- [adjust alert export zip to use sub dir based on alert uuid](https://github.com/ACE-Collective/ace3/pull/273)
- [move alert icon configuration into database](https://github.com/ACE-Collective/ace3/pull/274)

## [3.0.56] - 2026-05-21

- [Allow config analysis module to define overflow pivot link](https://github.com/ACE-Collective/ace3/pull/266)
- [Fixes RDAP module so it only queries registrable domains](https://github.com/ACE-Collective/ace3/pull/268)
- [log query on api call failure for debugging](https://github.com/ACE-Collective/ace3/pull/270)
- [added gh cli to image](https://github.com/ACE-Collective/ace3/pull/271)

## [3.0.55] - 2026-05-21

- [ignore grouped suppression for the validation API](https://github.com/ACE-Collective/ace3/pull/265)
- [Adds email_delivery observable for all recipients](https://github.com/ACE-Collective/ace3/pull/264)
- [Fixes analysis cache writing empty deltas](https://github.com/ACE-Collective/ace3/pull/262)
- [Fixes observable modifier bug with multiple analysis modes](https://github.com/ACE-Collective/ace3/pull/261)

## [3.0.54] - 2026-05-20

- [Adds 'Back to Alert' button to analysis details](https://github.com/ACE-Collective/ace3/pull/260)
- [Fixes is_alert value in analysis metrics](https://github.com/ACE-Collective/ace3/pull/259)
- [Fixes filename too long bug](https://github.com/ACE-Collective/ace3/pull/258)

## [3.0.53] - 2026-05-19

- [Enhance blob store functionality with Pydantic integration](https://github.com/ACE-Collective/ace3/pull/245)
- [use unique file name for temporary file](https://github.com/ACE-Collective/ace3/pull/248)
- [Enhance logging suppression in hunt validation](https://github.com/ACE-Collective/ace3/pull/249)
- [Prefers RDAP over WHOIS](https://github.com/ACE-Collective/ace3/pull/250)
- [Opts NRD analysis module into caching](https://github.com/ACE-Collective/ace3/pull/251)
- [Opts site tagger into cache](https://github.com/ACE-Collective/ace3/pull/252)
- [Captures limited and excluded analysis in cache](https://github.com/ACE-Collective/ace3/pull/253)
- [Add rule evaluation cost metrics to ObservableModifierAnalyzer](https://github.com/ACE-Collective/ace3/pull/254)
- [Fixes race condition issue with external remediation probes](https://github.com/ACE-Collective/ace3/pull/255)
- [Show correlated hunt time ranges in UI](https://github.com/ACE-Collective/ace3/pull/256)

## [3.0.52] - 2026-05-17

- [Implement phishkit file maintenance feature](https://github.com/ACE-Collective/ace3/pull/244)
- [Allows observable modifier details_match to work on lists](https://github.com/ACE-Collective/ace3/pull/243)
- [Updates how caching metrics are calculated and logged](https://github.com/ACE-Collective/ace3/pull/242)

## [3.0.51] - 2026-05-16

- [Several Phishkit anti-bot improvements](https://github.com/ACE-Collective/ace3/pull/236)
- [Surfaces cached analysis in the GUI](https://github.com/ACE-Collective/ace3/pull/237)
- [skip post-analysis logic if root did not load](https://github.com/ACE-Collective/ace3/pull/238)
- [Refactor _sync_config to create unique config files for concurrent scans](https://github.com/ACE-Collective/ace3/pull/239)
- [Add permanent error handling to probe outcomes](https://github.com/ACE-Collective/ace3/pull/240)

## [3.0.50] - 2026-05-15

- [Adds framework for external remediation checking](https://github.com/ACE-Collective/ace3/pull/225)
- [Allows config-based analysis modules to add pivot links](https://github.com/ACE-Collective/ace3/pull/228)
- [Makes Original Query section collapsible](https://github.com/ACE-Collective/ace3/pull/229)
- [Fixes various stream transform issues](https://github.com/ACE-Collective/ace3/pull/231)
- [Includes lookup_ms on cache hits](https://github.com/ACE-Collective/ace3/pull/232)
- [Fix issue when delayed analysis applied across the execution context](https://github.com/ACE-Collective/ace3/pull/233)
- [Various phishkit logging and timeout fixes](https://github.com/ACE-Collective/ace3/pull/234)

## [3.0.49] - 2026-05-14

- [Adds buttons to download alert and view logs](https://github.com/ACE-Collective/ace3/pull/222)
- [Analysis caching Phase 3 (initial cache replays)](https://github.com/ACE-Collective/ace3/pull/211)
- [Observable modifier fixes](https://github.com/ACE-Collective/ace3/pull/226)

## [3.0.48] - 2026-05-13

- [fixed some issues with nested integrations](https://github.com/ACE-Collective/ace3/pull/223)

## [3.0.47] - 2026-05-13

- [Makes it more clear how Phishkit retrieves data](https://github.com/ACE-Collective/ace3/pull/217)
- [Skips unresolved interpolated values](https://github.com/ACE-Collective/ace3/pull/218)
- [Replaces legacy interpolation with jinja](https://github.com/ACE-Collective/ace3/pull/219)
- [Fixes missing signature_id observables](https://github.com/ACE-Collective/ace3/pull/220)

## [3.0.46] - 2026-05-12

- [Adds 'correlated' tag to correlated hunt alerts](https://github.com/ACE-Collective/ace3/pull/212)
- [Fixes some cartesian product bugs](https://github.com/ACE-Collective/ace3/pull/213)
- [Handle both types of timeouts for Phishkit](https://github.com/ACE-Collective/ace3/pull/214)
- [Fixes some minor Phishkit issues](https://github.com/ACE-Collective/ace3/pull/215)

## [3.0.45] - 2026-05-11

- [Adds generic support for source_options](https://github.com/ACE-Collective/ace3/pull/207)
- [Correlation Trace UI improvements](https://github.com/ACE-Collective/ace3/pull/208)
- [Fix issue with phishkit runtime error being treated as a module level error](https://github.com/ACE-Collective/ace3/pull/209)

## [3.0.44] - 2026-05-07

- [Fixes several rfc822 parsing bugs](https://github.com/ACE-Collective/ace3/pull/203)
- [Adds Remediation Timeline table to alert page](https://github.com/ACE-Collective/ace3/pull/205)
- [Opts WHOIS analysis module into cache writes](https://github.com/ACE-Collective/ace3/pull/204)

## [3.0.43] - 2026-05-05

- [Observable type inheritance](https://github.com/ACE-Collective/ace3/pull/193)
- [Adds email address fqdn module](https://github.com/ACE-Collective/ace3/pull/194)
- [Fixes observable/detection point scrolling](https://github.com/ACE-Collective/ace3/pull/195)
- [Fixes JS deobfuscator issues and recurses](https://github.com/ACE-Collective/ace3/pull/196)
- [configuration defined correlated hunt query sources](https://github.com/ACE-Collective/ace3/pull/198)
- [Bumps urlfinderlib version](https://github.com/ACE-Collective/ace3/pull/199)
- [Adds siblings scope to observable modifier](https://github.com/ACE-Collective/ace3/pull/200)

## [3.0.42] - 2026-05-04

- [Show a per-alert correlation trace](https://github.com/ACE-Collective/ace3/pull/185)
- [Adds newly registered domain system](https://github.com/ACE-Collective/ace3/pull/186)
- [Implements second phase of analysis caching](https://github.com/ACE-Collective/ace3/pull/149)
- [Moves analysis cache config into dedicated section](https://github.com/ACE-Collective/ace3/pull/187)
- [Add support for per-group suppression in Hunt class](https://github.com/ACE-Collective/ace3/pull/188)
- [Adds Jinja interpolation for hunt name](https://github.com/ACE-Collective/ace3/pull/189)
- [Default time fields and time format by source for correlated queries](https://github.com/ACE-Collective/ace3/pull/190)
- [Fixed logging issue](https://github.com/ACE-Collective/ace3/pull/191)


## [3.0.41] - 2026-04-28

- [Migrates Flask 'common' API endpoints to FastAPI](https://github.com/ACE-Collective/ace3/pull/164)
- [Fixes bugs in detection chains](https://github.com/ACE-Collective/ace3/pull/180)
- [Adds multiple time ranges support to hunt validator](https://github.com/ACE-Collective/ace3/pull/181)
- [Adds multi-click support to Phishkit](https://github.com/ACE-Collective/ace3/pull/182)
- [Updates observable modifier docs](https://github.com/ACE-Collective/ace3/pull/183)

## [3.0.40] - 2026-04-24

- [Indent guide refinement](https://github.com/ACE-Collective/ace3/pull/170)
- [Adds Detection Chains visualization](https://github.com/ACE-Collective/ace3/pull/172)
- [Phishkit dynamic wait](https://github.com/ACE-Collective/ace3/pull/173)
- [Fixes the "Add" button on Manual Analysis page](https://github.com/ACE-Collective/ace3/pull/174)

## [3.0.39] - 2026-04-23

- [Fixes manage alerts page horizontal scrolling](https://github.com/ACE-Collective/ace3/pull/166)
- [Fixes email parsing bug](https://github.com/ACE-Collective/ace3/pull/165)

## [3.0.38] - 2026-04-22

- [Fixes bug when using field_lookup_type: dot](https://github.com/ACE-Collective/ace3/pull/160)
- [Moves signatures to bind mount for local dev](https://github.com/ACE-Collective/ace3/pull/161)
- [Enables fqdn_analyzer by default in correlation mode](https://github.com/ACE-Collective/ace3/pull/162)

## [3.0.37] - 2026-04-22

- [Add resource limits configuration and implement container reaper in phishkit](https://github.com/ACE-Collective/ace3/pull/157)

## [3.0.36] - 2026-04-21

- [Adds 'Needs Research' functionality](https://github.com/ACE-Collective/ace3/pull/150)
- [Preserve whitespace in hunt instructions](https://github.com/ACE-Collective/ace3/pull/151)
- [Adds descendants functionality to observable modifier](https://github.com/ACE-Collective/ace3/pull/152)
- [Implement lock-dependent UI updates and status display for alerts](https://github.com/ACE-Collective/ace3/pull/153)
- [Various Phishkit adjustments to handle wss](https://github.com/ACE-Collective/ace3/pull/154)
- [Fixes for JS sandbox recorder proxy](https://github.com/ACE-Collective/ace3/pull/155)

## [3.0.35] - 2026-04-17

- [Minor improvements for adding phishkit MARKER URL observables](https://github.com/ACE-Collective/ace3/pull/144)
- [Various JS deobfuscation improvements](https://github.com/ACE-Collective/ace3/pull/145)
- [Makes command_line analysis module a bit more robust](https://github.com/ACE-Collective/ace3/pull/146)

## [3.0.34] - 2026-04-15

- [Require observable modifier rule uuid](https://github.com/ACE-Collective/ace3/pull/138)
- [Exclude OCR/QR analysis from extracted HTML data URLs](https://github.com/ACE-Collective/ace3/pull/136)
- [Replace Synchrony with custom JS sandbox analysis module](https://github.com/ACE-Collective/ace3/pull/135)

## [3.0.33] - 2026-04-14

- [correlated hunts](https://github.com/ACE-Collective/ace3/pull/126)

## [3.0.32] - 2026-04-13

- [Allow hunts to override included observable_mapping entries](https://github.com/ACE-Collective/ace3/pull/130)
- [Adds phishkit's MARKER URL values as url observables](https://github.com/ACE-Collective/ace3/pull/131)

## [3.0.31] - 2026-04-13

- [Implements phase 1 of analysis caching](https://github.com/ACE-Collective/ace3/pull/125)

## [3.0.30] - 2026-04-13

- [consolidated signature repos](https://github.com/ACE-Collective/ace3/pull/127)

## [3.0.29] - 2026-04-10

- [Extract base64-encoded form fields and JavaScript](https://github.com/ACE-Collective/ace3/pull/123)

## [3.0.28] - 2026-04-09

- [Adds generic sandbox submissions table](https://github.com/ACE-Collective/ace3/pull/117)
- [Copy observable value, not display_value](https://github.com/ACE-Collective/ace3/pull/118)
- [Show more/less comments on manage alerts page](https://github.com/ACE-Collective/ace3/pull/119)
- [Add uri_path observable if not valid url](https://github.com/ACE-Collective/ace3/pull/120)
- [Uses display_type for observable sort order](https://github.com/ACE-Collective/ace3/pull/121)

## [3.0.27] - 2026-04-07

- [Phishkit web workers fixes](https://github.com/ACE-Collective/ace3/pull/115)

## [3.0.26] - 2026-04-07

- [Update pivot link icon handling in alert template to support external URLs](https://github.com/ACE-Collective/ace3/pull/113)
- [Pins ilspy to last known working version for .NET 8.0](https://github.com/ACE-Collective/ace3/pull/112)

## [3.0.25] - 2026-04-07

- [Observable modifier rules match by display_type/value](https://github.com/ACE-Collective/ace3/pull/110)

## [3.0.24] - 2026-04-03

- minor bugfixes and improvements

## [3.0.23] - 2026-04-01

- [Adds support for ignoring observables with observable modifier rules](https://github.com/ACE-Collective/ace3/pull/100)
- [Phishkit config fixes](https://github.com/ACE-Collective/ace3/pull/106)

## [3.0.22] - 2026-03-31

- [Makes get_alert_meta endpoint a bit more robust](https://github.com/ACE-Collective/ace3/pull/101)
- [Adds support for adding an observable to many alerts at once](https://github.com/ACE-Collective/ace3/pull/102)
- phishkit bugfixes and enhancements

## [3.0.21] - 2026-03-30

- [Adds breadcrumb navigation to ACE alerts](https://github.com/ACE-Collective/ace3/pull/94)
- [Adds 'interesting' observable support](https://github.com/ACE-Collective/ace3/pull/95)
- [Adds observable comment support](https://github.com/ACE-Collective/ace3/pull/96)

## [3.0.20] - 2026-03-25

- [bumps urlfinderlib version](https://github.com/ACE-Collective/ace3/pull/92)
- [refactors phishkit to use config file](https://github.com/ACE-Collective/ace3/pull/91)
- [preserves whitespace and new lines when displaying comments](https://github.com/ACE-Collective/ace3/pull/90)
- [fix tag display for alerts on Event page](https://github.com/ACE-Collective/ace3/pull/89)
- [skips adding unresolved interpolated tags](https://github.com/ACE-Collective/ace3/pull/88)
- [phishkit anti-bot improvements](https://github.com/ACE-Collective/ace3/pull/87)

## [3.0.19] - 2026-03-19

- [Phishkit proxy fallback](https://github.com/ACE-Collective/ace3/pull/85)
- [fix issue with partial JSON reads mid-write](https://github.com/ACE-Collective/ace3/pull/84)

## [3.0.18] - 2026-03-18

- [switch to per-type limit on max observable count](https://github.com/ACE-Collective/ace3/pull/82)
- [add a step to upgrade install packages at build](https://github.com/ACE-Collective/ace3/pull/81)
- [fix issue with BOM in 7bit encoding](https://github.com/ACE-Collective/ace3/pull/80)

## [3.0.14] - 2026-03-13

- [Jinja2 support for summary details section](https://github.com/ACE-Collective/ace3/pull/72)

## [3.0.13] - 2026-03-13

- [Implement handling for deleted failed YAML files in HuntManager](https://github.com/ACE-Collective/ace3/pull/70)
- [Adds proxy support to Phishkit and fixes user agent bugs](https://github.com/ACE-Collective/ace3/pull/68)
- [Adjusts order of Docker layers for more resilient caching](https://github.com/ACE-Collective/ace3/pull/69)
- [hunt loading adjustment](https://github.com/ACE-Collective/ace3/pull/71)

## [3.0.12] - 2026-03-11

- [Adds has_yara_meta_tags to observable modifier](https://github.com/ACE-Collective/ace3/pull/66)

## [3.0.8] - 2026-03-09

- [Adds support for multiple time ranges in Splunk hunts and API analysis modules](https://github.com/ACE-Collective/ace3/pull/61)

## [3.0.6] - 2026-03-05

- [Phishkit metrics + Fluent Bit](https://github.com/ACE-Collective/ace3/pull/58)

## [3.0.6] - 2026-03-05

- [Phishkit metrics + Fluent Bit](https://github.com/ACE-Collective/ace3/pull/58)

## [3.0.5] - 2026-03-04

- [Updates Docker images to use Trixie and related fixes](https://github.com/ACE-Collective/ace3/pull/56)

## [3.0.4] - 2026-03-04

- [Unified Hunt & API Analysis Module Refactoring](https://github.com/ACE-Collective/ace3/pull/54)

## [3.0.3] - 2026-03-03

- Updates remaining places that used static VALID_OBSERVABLE_TYPES list
- dependency upgrades
    - markdown==3.10.2
    - pytz==2026.1.post1
    - SQLAlchemy==2.0.48
    - urlfinderlib==0.20.1
    - fastapi==0.135.1

## [3.0.2] - 2026-03-02

- minor bugfixes

## [3.0.1] - 2026-02-28

- summary detail processing for `QueryHunt` with `SummaryDetailConfig` for grouped/ungrouped details, format validation, and limit enforcement
- adds support for analysis module config propert default_collapsed 
- adds support for the new meta tagging for yara rules as defined in `YARA_RULES.md`.
- added logo source files and adjusted title to include version and svg for favicon

## [3.0.0] - 2026-02-27

- integration support
- phishkit scanning support, which doubles as a web crawler / renderer
- support for S3-like storage with MinIO
- direct support for git repos with service to manage
- FastAPI based v2 of API
- massive refactoring
- updated to the latest version of yara
- using new `yara_scanner_v2` project (fixed support for include directive)
- manage email archives database by partition
- build jtr as part of the image
- removed need for custom yara build
- updated to officeparser3
- fixed issues with crypto usage
- switched to YAML for configuration
- fixed authentication issues with some of the exposed services
- deal with ipv6 (hunter trying to parse ipv4 as ipv6)
- fix the "send to" system
- fix the remediation system (call should not block like it does)
- work goes to data directory first, then worker moves work into "work directory" if enabled, when the worker starts
- attachment names are now logged correctly for phishfinder logs
- unravel python code and achieve high test coverage

## [1.0.0] - 2025-07-20

- initial port for ace v1
