# C0F for Linux - step by step

**One command collects everything.** You do not choose files, folders or services: the collection list is built in.
Follow the steps in order. Every step says **what to do** and **what you should see**. If you see something else, go to [If something goes wrong](#if-something-goes-wrong).

Short version: `sudo ./c0f` -> answer the questions (Enter = default) -> type `YES` -> wait -> take the `.7z` archive.
Full detail: [GUIDE.md](GUIDE.md); every item: [REFERENCE.md](REFERENCE.md).

---

## Before you start

| Step | Do this | You should see |
|---|---|---|
| 0.1 | Get approval from the system owner or the incident lead | a written OK |
| 0.2 | Have **root** or `sudo` on the target. Without root C0F warns and collects less | - |
| 0.3 | Prepare an **external disk** or a network share for the result: about 2 x the collected data, plus the size of the RAM when you take the memory dump | C0F shows the exact estimate before it starts |
| 0.4 | Tell the SOC / EDR team: the memory dump and the packet capture can raise alerts | - |

## Step 1 - download and verify (on your own workstation, not on the target)

| Step | Do this | You should see |
|---|---|---|
| 1.1 | Download `C0F-<version>.tar.gz`, `RELEASE-SHA256SUMS.txt`, `RELEASE-SHA256SUMS.txt.minisig` and `c0f-minisign.pub` from the release page, into one folder | 4 files |
| 1.2 | Run the first command below (signature) | `Signature and comment signature verified` |
| 1.3 | Run the second command below (hash) | `C0F-<version>.tar.gz: OK` |

    minisign -Vm RELEASE-SHA256SUMS.txt -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
    sha256sum -c RELEASE-SHA256SUMS.txt --ignore-missing

Compare the key with the one in the project README too. More: [VERIFY.md](VERIFY.md).

## Step 2 - copy the kit to the external disk

| Step | Do this | You should see |
|---|---|---|
| 2.1 | Unpack: `tar xzf C0F-<version>.tar.gz` | the folder `C0F-KIT` |
| 2.2 | Copy the **whole folder**: `cp -a C0F-KIT /media/usb/` (or `scp -r C0F-KIT user@server:/mnt/usb/`) | `/media/usb/C0F-KIT` with `c0f`, `bin`, `lib`, `docs` |
| 2.3 | Connect the disk to the target and mount it. It must not be mounted with `noexec` | `mount` shows no `noexec` for it |

## Step 3 - start C0F on the target

| Step | Do this | You should see |
|---|---|---|
| 3.1 | Go to the kit: `cd /media/usb/C0F-KIT` | - |
| 3.2 | Start it: `sudo ./c0f` | the C0F banner |
| 3.3 | Look at the kit check | `KIT INTEGRITY: VERIFIED` |

If the kit check fails, C0F warns and **collects anyway** (evidence first); the report says the kit was not trusted. Get a fresh kit when you can.
Only check the kit, collect nothing: `sudo ./c0f --verify` (writes `kit_verify_report.log` in the kit folder).

## Step 4 - answer the questions

Press Enter after each answer. **Enter alone always takes the default.** The order and the wording are the same on Linux and Windows.
**Ctrl+C** at any question leaves C0F; nothing is collected.

| Step | Do this | You should see |
|---|---|---|
| 4.1 | **Memory dump?** Press **Enter** to take it, or type `N` and Enter to skip it (choose `N` when the output disk is smaller than the RAM) | the installed RAM and the extra space it needs, then question 2 |
| 4.2 | **Incident ID:** type your ticket number, e.g. `2026Dec17`, and Enter. Letters, digits, `.` `_` `-` only. Enter alone = date and time | question 3 (a wrong character is refused and asked again) |
| 4.3 | **Incident name:** type a short name, e.g. `Case on XYZ123. Ltd`, and Enter. Enter alone = `C0F for Linux on <date time>` | question 4 |
| 4.4 | **Collector name:** type your name and Enter. Enter alone = `anonymous` | question 5 with the default folder |
| 4.5 | **Output folder:** press **Enter** to keep the default (kit folder + host name). To choose another one: type `N`, type the path, e.g. `/mnt/usb/case1`, then `Y` | the next question, or the warning screen |
| 4.6 | **Containers?** (asked only when Docker or Podman is found) Enter or `N` = configuration only; `Y` = also images, filesystems and volumes (big, slow) | no answer in 2 minutes counts as `N` |
| 4.7 | **Database forensic data?** (asked only when a database is found) Enter or `N` = configuration and logs only; `Y` = also transaction logs, data files, and live sessions with a login you type. No table contents are read; the login is never written to disk | no answer in 2 minutes counts as `N` |

## Step 5 - confirm the start

| Step | Do this | You should see |
|---|---|---|
| 5.1 | Read the **warning screen**: output folder, space needed, free space, password | `OK` behind the free space. A space warning does not stop C0F, but choose a bigger disk if you can |
| 5.2 | Type `YES` and Enter (capital or small letters) | `Collection started ...` |
| - | To leave instead: type `NO` or `X`, or press Ctrl+C | `nothing collected` |
| - | Any other answer, or Enter alone | `Please type YES or NO.` and the question again |

The question looks like this (YES in green, NO in red when the screen can show colours):

    Type YES to start or NO to exit/quit (Ctrl+C or X also exits):

## Step 6 - wait, and watch the progress

| Step | Do this | You should see |
|---|---|---|
| 6.1 | **Do not press anything.** The last two lines refresh by themselves | the stage, how much of it is done, the time of this step, the total time, and the file C0F works on now |
| 6.2 | Leave the machine on. Do not reboot, log off or close the window | `finished in ... \| total ...` after every subject and stage |
| 6.3 | To stop early: press **Ctrl+C**, then type `YES`. Type `NO` to go on | `Stopping safely`; the report and the archive of what was collected are still made |

What the two lines mean:

```
[####------] 2/7 Live state | 96/249 items 38% | step 0m04s | total 1m12s
now: /var/log/audit/audit.log.1
```

A run has 7 stages: memory dump, live state, copied files, analysis, report, hashing, archive + test. The clock starts when you type `YES` and stops at the end notice.

**`WARNING: no new data for 2m`** means that the file on the `now:` line has not moved for two minutes. C0F does not stop it: a very large file, a slow disk or a
network folder that is gone can need long. When it moves again, C0F prints that too. If it never moves, press Ctrl+C and `YES`, and note the file name: it is the place to look at.

Order: RAM and live state first, then logs and files. Every item has a safety time limit; an item that reaches it is stopped and its partial output is kept.
The memory dump is normally the slowest part. A server with many files or large logs can also take longer: let it run.

The lines of a real run, and what every line collects: [Full example](#full-example-the-screen-of-a-real-run-and-what-c0f-collects).

## Step 7 - take the result

| Step | Do this | You should see |
|---|---|---|
| 7.1 | Wait for the end notice | `COLLECTION FINISHED - status: COMPLETE` (or `PARTIAL (...)`: some items could not be collected, see step 9) |
| 7.2 | Note the **Output folder** and the **SHA-256** on the screen | five files: `.7z`, `.sha256`, `.report.txt`, `.custody.txt` and `C0F_<run ID>.support.log` |
| 7.3 | Copy the **whole output folder**: `scp -r <user>@<server>:<output folder> .` | the same five files |
| 7.4 | Check the hash: `sha256sum -c <archive>.sha256` | `OK` |
| 7.5 | Write the hash, the date and the names into your chain-of-custody form | - |
| 7.6 | Delete the copy on the target only after 7.4 is correct | - |
| 7.7 | Keep the archive on an encrypted or access-controlled disk. It holds password hashes and **readable browser passwords and cookies**, and its password is only the host name | - |

The end notice also shows **TIME USED**: the time of every stage and the total. The same table is in the `.report.txt` file and in the logs.

**Two logs, always written:**

| Log | Where | What is in it | Give it to |
|---|---|---|---|
| Evidence log | inside the archive (`99_custody/collector.log`) | every step with real names, paths and addresses | the investigator |
| Support log | beside the archive (`C0F_<run ID>.support.log`) | the same steps and errors, but the host name, addresses, user names, case and collector are replaced by words such as `<host>`, `<ip>`, `<user1>` | whoever helps you with a C0F problem |

No password is written to either log. File names that you or a program chose can still say something about your organisation: read the support log before you send it outside.

## Step 8 - open the archive

| Step | Do this | You should see |
|---|---|---|
| 8.1 | Extract: `7z x <archive>.7z`. On a Windows workstation use 7-Zip and a **short folder** such as `C:\x` (browsers on Windows cannot open files with a path of 260 or more characters) | the password question |
| 8.2 | Type the password: the **short host name** of the target (`hostname -s`) | `Everything is Ok`, and one folder with a short name: `C0F_<run ID>` |

## Step 9 - read the evidence

| Step | Do this | You should see |
|---|---|---|
| 9.1 | Open `C0F Linux <HOST>-....html` in the extracted folder with a browser | the report start page |
| 9.2 | Click the button and choose the **extracted folder** | the overview and the integrity check |
| 9.3 | Wait for the integrity check | a green **✔** `Integrity check passed`. A red **X** = a file differs; the report names the likely cause |
| 9.4 | Open `99_custody/report.txt`, then `99_custody/errors.csv` | `errors.csv` lists every error with its **likely cause** and **how to fix it** |
| 9.5 | Go through the folders `01_system` to `23_kernel_rootkit`. The **↑** button goes one folder up | logs, accounts, connections, containers ... |
| 9.6 | Search: type a part of a name or path in the search field | a list with **open** and **show in folder** for every hit. It searches names and original paths, not the text inside the files |
| 9.7 | **Artifacts**: sort `By subject`, `A-Z` or `Z-A`, or type in its filter. In folder tables click a column title to sort | the list in the chosen order |

More places to look:

| Question | File |
|---|---|
| Which accounts exist: enabled, disabled or locked, when was the password changed or reset and by whom, when was the account created? | `07_accounts_auth/accounts/accounts.csv`, the events behind it in `account-events.csv`. Text such as `none in the logs` or `estimate` is written where the system does not keep that fact |
| Which security products (antivirus, EDR) are installed, which version? | `22_security_tools/security-products.csv`. `no known security product found` does not prove that there is none |
| Who has an account in the database, who is connected now? | open the report, **Artifacts**: `Database accounts`, `Database sessions`. Filled only when you gave a database login; files in `14_databases/db-live/` |
| Where did C0F keep a file with a very long path? | `99_custody/long-paths.csv`. The report shows the original path everywhere |
| Which files are in Desktop, Downloads, Documents and the temp folders, and where were they downloaded from? | `17_desktop_gui/user-files.tsv` (hashes, type, download address when the browser stored one) |
| What does osquery say (only when it is installed)? | `22_security_tools/osquery/*.json` |
| Is foreign code in the memory of a program? | `04_processes/memory-map-check/findings.tsv`, `loaded-files-without-package.tsv` in the same folder |
| Is a running program packed, which libraries does it need? | `04_processes/program-details/index.tsv` |
| Which updates were missing? | `10_software/pending-updates/` |
| Which passwords and cookies did the browsers of every account store? | open the report, **Artifacts**: `Saved logins (browser)` and `Browser cookies`. Entries that cannot be opened say `NOT decrypted` with the reason, for example a key in the desktop keyring (GNOME, KWallet) or a Firefox primary password |
| Which drives are attached, and which were connected before? | `11_filesystem_storage/drives/` (`drives-now.tsv`, `usb-history.tsv`, `remembered-drives.tsv`) |
| Are there snapshots from before the incident? | `11_filesystem_storage/snapshots/`, LVM in `11_filesystem_storage/lvm/` |
| Were chat, cloud storage or network scan programs used? | `17_desktop_gui/chat-programs/`, `16_applications/cloud-storage/`, `16_applications/network-scanners/` |
| What was in the temp folders? | `17_desktop_gui/temp-files/`, RAM-backed folders under `11_filesystem_storage/` |
| What text is inside the running programs? | `04_processes/process-strings/` (only with `process_strings=Y` in the answers file; large output) |

Samba: `05_network/nfs/smbstatus.txt` (sessions, shares, locked files) and `smb.conf` under `07_accounts_auth/files`.

---

## Full example: the screen of a real run, and what C0F collects

This is a real run of C0F 1.0.6 on a small Rocky Linux 9.9 (Blue Onyx) test server (8m30s in total, no memory dump, started with an answers file). The host name, IP address and folders are replaced by examples, and the integrity lines are shown as the official kit prints them. The output went to a file, so the progress line comes every 30 seconds; on a screen it changes every second:

```
[C0F] Verifying kit integrity (signature + SHA-256 of every file for x86_64) ...
[C0F] KIT INTEGRITY: VERIFIED
       signature        : OK
       public key       : RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p   (compare with the key in your SOP)
       release key      : official C0F release key
[C0F] Host TESTING-LIVE_Forensic-C0F (127.0.0.1), Rocky Linux 9.9 (Blue Onyx), kernel 5.14.0-741.22.1.el9_9.x86_64, profile el9
[C0F] Self-test of kit tools on this host ...
[C0F] Estimating size (rough) ...
[C0F] Memory dump: skipped by your answer (per-process dumps of suspicious processes are still taken).

[C0F] WARNING - READ BEFORE CONTINUING
 1. Authorized use only. Run this tool only with approval from the system owner / incident lead.
 2. Live-response evidence collection on host TESTING-LIVE_Forensic-C0F (127.0.0.1), Rocky Linux 9.9 (Blue Onyx),
    as user root (invoked by c0f). Kit integrity: VERIFIED.
 3. It reads system files, logs, memory, processes, network state, containers and credential files
    (/etc/shadow, keys, tokens, process environments). The result is HIGHLY SENSITIVE.
 4. It does not change configuration or restart services, but it WILL: create files in the output folder,
    add entries to system logs (sudo/audit/journal), use CPU, disk I/O and disk space, and may trigger
    EDR alerts (memory dump, packet capture). Inform the SOC/EDR team first.
 5. Output folder : /mnt/usb/case-001   (on the examined system's disk: YES)
    Estimated size: ~0.1 GB (rough; ~2x needed while archiving)   Free space: 13.9 GB   Items: 249
 6. Do not power off, reboot or clean up this host before the collection has finished.
 !  Writing to the examined system overwrites free space (less chance to recover deleted files).
[C0F] --unattended: continuing without the confirmation question.
[C0F] Collection started 2026-12-28T20:26:12.428186956Z (249 catalog items). Run ID 8UUQHGDV
[C0F] Log for support: /mnt/usb/case-001/C0F_8UUQHGDV.support.log
[C0F] No known security product found (this does not prove that there is none)
[C0F] (1/249) D02 02_time
[C0F]     D02 finished in 0m10s | total 0m12s
[C0F] (12/249) D01 01_system
[C0F]     D01 finished in 0m08s | total 0m20s
[C0F] (27/249) D02 02_time
[C0F]     D02 finished in 0m02s | total 0m23s
[C0F] (28/249) D03 03_memory
[C0F]     D03 finished in 0m00s | total 0m23s
[C0F] (30/249) D04 04_processes
[C0F]     D04 finished in 0m08s | total 0m32s
[C0F] (45/249) D03 03_memory
[C0F]     D03 finished in 0m01s | total 0m33s
[C0F] (47/249) D05 05_network
[C0F]     D05 finished in 0m02s | total 0m35s
[C0F] (67/249) D07 07_accounts_auth
[C0F]     D07 finished in 0m00s | total 0m36s
[C0F] (69/249) D12 12_logs
[C0F] still working: [##--------] 2/7 Live state | 71/249 items 28% | domain 7/23 | total 0m40s | now: D12-003 journal_export    1.6 MB written
[C0F]     D12 finished in 0m07s | total 0m43s
[C0F] (79/249) D07 07_accounts_auth
[C0F]     D07 finished in 0m08s | total 0m51s
[C0F] (97/249) D08 08_persistence
[C0F]     D08 finished in 0m04s | total 0m56s
[C0F] (115/249) D09 09_services
[C0F] still working: [####------] 4/7 Analysis | 118/249 items 47% | domain 9/23 | total 1m10s | now: D09-004 services_table 
[C0F]     D09 finished in 0m35s | total 1m32s
[C0F] (122/249) D10 10_software
[C0F] still working: [####------] 4/7 Analysis | 123/249 items 49% | domain 10/23 | total 1m41s | now: D10-002 software_table 
[C0F] still working: [#####-----] 2/7 Live state | 130/249 items 52% | domain 10/23 | total 2m11s | now: D10-009 unpackaged_executables 
[C0F] still working: [#####-----] 2/7 Live state | 130/249 items 52% | domain 10/23 | total 2m42s | now: D10-009 /opt/rel/C0F-KIT/bin/x86_64/crictl
[C0F] still working: [#####-----] 2/7 Live state | 130/249 items 52% | domain 10/23 | total 3m13s | now: D10-009 unpackaged_executables 
[C0F]     D10 finished in 2m07s | total 3m39s
[C0F] (133/249) D06 06_firewall_hardening
[C0F]     D06 finished in 0m02s | total 3m41s
[C0F] (151/249) D11 11_filesystem_storage
[C0F] still working: [######----] 2/7 Live state | 159/249 items 63% | domain 12/23 | total 3m45s | now: D11-009 /usr/share/perl5/unicore/lib
[C0F]     D11 finished in 0m17s | total 3m59s
[C0F] (170/249) D13 13_web_servers
[C0F]     D13 finished in 0m00s | total 3m59s
[C0F] (176/249) D14 14_databases
[C0F]     D14 finished in 0m01s | total 4m01s
[C0F] (182/249) D15 15_mail
[C0F]     D15 finished in 0m00s | total 4m01s
[C0F] (186/249) D14 14_databases
[C0F]     D14 finished in 0m00s | total 4m01s
[C0F] (188/249) D16 16_applications
[C0F]     D16 finished in 0m02s | total 4m04s
[C0F] (195/249) D17 17_desktop_gui
[C0F]     D17 finished in 0m02s | total 4m06s
[C0F] (204/249) D18 18_containers
[C0F]     D18 finished in 0m01s | total 4m07s
[C0F] (212/249) D19 19_kubernetes
[C0F]     D19 finished in 0m00s | total 4m07s
[C0F] (217/249) D18 18_containers
[C0F]     D18 finished in 0m00s | total 4m07s
[C0F] (219/249) D20 20_virtualization
[C0F]     D20 finished in 0m00s | total 4m07s
[C0F] (221/249) D21 21_cloud_agents
[C0F]     D21 finished in 0m00s | total 4m08s
[C0F] (223/249) D22 22_security_tools
[C0F]     D22 finished in 0m00s | total 4m08s
[C0F] (227/249) D23 23_kernel_rootkit
[C0F] still working: [#########-] 2/7 Live state | 232/249 items 93% | domain 23/23 | total 4m16s | now: D23-006 cross_check_processes 
[C0F] still working: [#########-] 2/7 Live state | 232/249 items 93% | domain 23/23 | total 4m47s | now: D23-006 cross_check_processes 
[C0F] still working: [#########-] 2/7 Live state | 235/249 items 94% | domain 23/23 | total 5m18s | now: D23-009 run_chkrootkit    4.6 MB written
[C0F]     D23 finished in 1m16s | total 5m25s
[C0F] (237/249) D05 05_network
[C0F]     D05 finished in 0m01s | total 5m26s
[C0F] (238/249) D03 03_memory
[C0F]     D03 finished in 0m00s | total 5m26s
[C0F] (241/249) D04 04_processes
[C0F] still working: [#########-] 2/7 Live state | 242/249 items 97% | domain 23/23 | total 5m48s | now: D04-018 /usr/sbin/sshd
[C0F]     D04 finished in 0m21s | total 5m48s
[C0F] (243/249) D10 10_software
[C0F] still working: [#########-] 2/7 Live state | 243/249 items 97% | domain 23/23 | total 6m19s | now: D10-020 /usr/lib/python3.9/site-packages/babel/locale-data/vi_VN.dat
[C0F]     D10 finished in 0m39s | total 6m27s
[C0F] (244/249) D18 18_containers
[C0F]     D18 finished in 0m00s | total 6m27s
[C0F] (245/249) D11 11_filesystem_storage
[C0F]     D11 finished in 0m01s | total 6m28s
[C0F] (247/249) D17 17_desktop_gui
[C0F]     D17 finished in 0m06s | total 6m35s
[C0F] (249/249) D04 04_processes
[C0F]     D04 finished in 0m00s | total 6m35s
[C0F] Memory dump finished in 0m01s
[C0F] Live state finished in 5m43s
[C0F] Files finished in 0m11s
[C0F] Analysis finished in 0m38s
[C0F] Collection of the items finished | total 6m35s
[C0F] Writing the report ...
[C0F] Report finished in 0m03s | total 6m38s
[C0F] 2 error(s): 99_custody/errors.csv lists the likely cause and the fix of each one
[C0F] Hashing finished in 0m14s | total 6m53s
[C0F] Creating encrypted archive (7-Zip AES-256, file names encrypted) ...
[C0F] still working: [##--------] 7/7 Archive + test | 147.0 MB of 493.8 MB 29% | total 7m23s | now: /mnt/usb/case-001/.work-TESTING-LIVE_Forensic-C0F_127.0.0.1_28-Dec-2026_20-26-08-88205_UTC+0000/C0F_8UUQHGDV/11_filesystem_storage/timeline/bodyfile.txt
[C0F] still working: [######----] 7/7 Archive + test | 333.2 MB of 493.8 MB 67% | total 7m53s | now: /mnt/usb/case-001/.work-TESTING-LIVE_Forensic-C0F_127.0.0.1_28-Dec-2026_20-26-08-88205_UTC+0000/C0F_8UUQHGDV/17_desktop_gui/temp-files/tmp/kit104.tgz
[C0F] Testing the archive ...
[C0F] still working: [#---------] 7/7 Archive + test | 45.0 MB of 268.7 MB 16% | total 8m24s | now: /mnt/usb/case-001/.work-TESTING-LIVE_Forensic-C0F_127.0.0.1_28-Dec-2026_20-26-08-88205_UTC+0000/tmp/7zt.log
[C0F] Archive + test finished in 1m37s | total 8m30s

[C0F] KIT INTEGRITY: VERIFIED
[C0F] COLLECTION FINISHED - status: COMPLETE
 Evidence archive : /mnt/usb/case-001/TESTING-LIVE_Forensic-C0F_127.0.0.1_28-Dec-2026_20-26-08-88205_UTC+0000.7z   size: 268.8 MB
 SHA-256          : e5275a9bbdd11d02b37594867a03e00c850186b6b6b18922f45fe69d2f42dc9d
 Output folder    : /mnt/usb/case-001
 HTML report      : inside the archive, after extracting: C0F_8UUQHGDV/C0F Linux TESTING-LIVE_Forensic-C0F-20261228 20-26-12.html
 Report (readable): /mnt/usb/case-001/TESTING-LIVE_Forensic-C0F_127.0.0.1_28-Dec-2026_20-26-08-88205_UTC+0000.report.txt
 Custody summary  : /mnt/usb/case-001/TESTING-LIVE_Forensic-C0F_127.0.0.1_28-Dec-2026_20-26-08-88205_UTC+0000.custody.txt
 Support log      : /mnt/usb/case-001/C0F_8UUQHGDV.support.log   (no host name, address, user name or password in it)
 Archive password : the short hostname of this server: TESTING-LIVE_Forensic-C0F
 Collected: 173   Empty: 27   Not found / not applicable: 49   Not run (no space / interrupted): 0   Failed/timeout/denied: 0   Partial (failed sub-results): 0   Warnings: 0
 working folder removed after a successful archive test

 TIME USED
 Memory dump      0m01s   (memory dump: not run; time of the per-process memory)
 Live state       5m43s
 Files            0m11s
 Analysis         0m38s
 Report           0m03s
 Hashing          0m14s
 Archive + test   1m37s
 TOTAL            8m30s   (from YES 2026-12-28T20:26:12Z to 2026-12-28T20:34:43Z)
```

C0F prints one line each time it starts a new subject. The first number is the item it is at. A subject can come back later, because C0F takes what disappears fastest first.
The questions and the warning screen are shown in [GUIDE.md](GUIDE.md).

### What the words mean

| Word | Meaning |
|---|---|
| Collected | the item is in the result |
| Empty | the place exists, but there is nothing in it |
| Not found / not applicable | this server does not have it (for example no Docker, no web server). This is normal, not an error |
| Failed / timeout / denied | could not be collected; `99_custody/errors.csv` has the likely cause and the fix |

### What C0F collects, by subject

Each subject has its own folder with the same name in the result.

| Line on the screen | What you get |
|---|---|
| `D01 01_system` | Linux version, kernel, boot parameters, hardware, disks, network cards, installation date |
| `D02 02_time` | server clock and hardware clock, time zone, NTP state and settings, signs of clock changes |
| `D03 03_memory` | full RAM image (unless you answer `N`), memory of suspicious processes, unsaved shell history from memory, swap, crash dumps |
| `D04 04_processes` | every process with command line, environment, open files and hash; deleted programs that still run; memory that does not come from a normal program file; processes that look like kernel threads |
| `D05 05_network` | connections with their program (IPv4 and IPv6), interfaces, routes, ARP/NDP, DNS, tunnels, VPN, NFS and SMB shares, a short packet capture (default 60 s) |
| `D06 06_firewall_hardening` | iptables, nftables, ufw, firewalld, fail2ban, kernel parameters, SELinux, AppArmor |
| `D07 07_accounts_auth` | who is logged in, login history, failed logins, accounts and password hashes, sudo rules, PAM, SSH settings and keys |
| `D08 08_persistence` | what starts by itself: cron, at, systemd timers and units, start-up scripts, shell start files, `ld.so.preload`, kernel modules at boot, udev rules, package hooks, git hooks |
| `D09 09_services` | every service with state, program, hash and user; listening programs that belong to no service; failed services |
| `D10 10_software` | installed packages with date and source, package history, repositories and keys, pip/npm and other software, programs that no package owns, changed package files, missing updates |
| `D11 11_filesystem_storage` | mounts, partitions, RAID, LVM; SUID files, hidden files, recently changed files, hashes of system programs, drives attached now and earlier, a timeline of every file |
| `D12 12_logs` | the whole `/var/log`, the systemd journal, audit log and rules, logs in other folders, signs of log tampering, login summaries |
| `D13 13_web_servers` | settings and logs of nginx, Apache, PHP, Tomcat and others; list and hash of all website files; PHP sessions |
| `D14 14_databases` | database settings, logs and client history; also MySQL/MariaDB binary logs, PostgreSQL WAL files, Redis files and SQLite files in web folders. The database data files, redo logs and live sessions only when you answer `Y` |
| `D15 15_mail` | mail server settings, local mailboxes, mail queue, forwarding rules |
| `D16 16_applications` | shell history of every account, cloud and Docker login files, remote access and transfer tools, cloud storage programs, scan and attack tools, tmux and screen sessions |
| `D17 17_desktop_gui` | browser history, downloads, cookies and saved logins (**readable in the report** when they can be decrypted, else marked "NOT decrypted"); chat programs, recent files, trash, clipboard, window list, screenshot; Desktop, Downloads and Documents as a list with hashes; copy of the temp folders |
| `D18 18_containers` | Docker, Podman, containerd, LXC: containers, settings, logs, network, Dockerfiles. Images, container files and volumes only when you answer `Y` |
| `D19 19_kubernetes` | Kubernetes on this node: settings, pod and container logs, cluster state |
| `D20 20_virtualization` | virtual machines hosted here, their settings and logs |
| `D21 21_cloud_agents` | cloud provider, cloud-init and cloud agents, from local files only |
| `D22 22_security_tools` | antivirus, EDR and integrity tools: status, logs, databases |
| `D23 23_kernel_rootkit` | kernel modules from three sources, eBPF programs, hidden processes and hidden ports, chkrootkit, kernel messages |

**Not copied:** the content of files in Desktop, Downloads and Documents (they are listed and hashed).
C0F runs no query that reads database tables. But copied database files (see `D14`) can hold table data, so treat the result as confidential.

Every item with its command and output file is in [REFERENCE.md](REFERENCE.md).

## Unattended run (no questions at all)

Copy `c0f.conf.template` to `c0f.conf` in the kit folder, write the answers (`memdump=Y`, `incident_id=...`, `output_folder=...`, `containers_images=N`, `db_forensic=N` ...), then:

    sudo ./c0f --unattended
    sudo ./c0f --unattended /path/to/my-answers.conf

    sudo ./c0f --debug                       # more detail in the log, plus a readable copy next to the archive

Useful over SSH or an EDR live-response shell. The file is plain text, one `key=value` line per question; a key you leave out takes its default. Never put a database password in it.
`dry_run=Y` in the file shows the warning screen and the space estimate and collects nothing - a good first test.

## If something goes wrong

| Message or code | Meaning | What to do |
|---|---|---|
| `KIT INTEGRITY` is not `VERIFIED` (collection continues, status COMPROMISED) | a kit file is missing or changed (or antivirus removed it) | the evidence is still collected; download the kit again from the official repository, verify it, and run again if you can |
| `WARNING: C0F is NOT running as root` | run without root and `sudo` was not possible | collection continues with less data; run with `sudo ./c0f` for the full collection |
| exit 2 | an unknown option, the answers file is missing, you left at a question, or you stopped it with Ctrl+C | read the message; run again |
| exit 3 | C0F cannot start at all: the kit folder cannot be found, or none of the kit's own BusyBox programs runs on this machine | fresh copy of the full kit; check the CPU type |
| exit 1, `PARTIAL (...)` | some items failed, timed out or were skipped for space; the cause and the fix are in `errors.csv` | normal on busy systems; use more space |
| `WARNING` about free space | the output disk may be too small | collection continues and lists what could not be written; choose a bigger external disk as the output folder next time |
| the progress line stands still for many minutes | one slow item, or a hung network mount | wait; the time keeps counting and every item has a safety limit |
| **path too long** in the report (orange) | Windows browsers cannot open files whose full path has 260 or more characters. The files are not checked; this is not a sign of a change | the report shows the folder it is in, how many characters are too many, and a `move` command that puts the folder at the top of the same drive (for example `C:\C0F_1`). Run it and open the report there. A folder inside a folder of the same name is a common cause |
| `WARNING: no new data for 2m` | the file on the `now:` line has not moved for two minutes | wait, see step 6; C0F says when it moves again |
| `ERROR C0F-Exxx` in a log | the block below it says the part, the input, the output, the likely cause and the fix | look up the code in the table below |
| red **X** in the report, or `MISSING` | the file differs from the recorded hash, is empty, or was not extracted | read the likely cause in the report; extract again with 7-Zip into `C:\x` and compare |
| you need help with an error | - | send `C0F_<run ID>.support.log` (beside the archive). It holds no host name, address, user name or password |
| `Output folder is now ...` | the folder you chose could not be written | C0F picked a fallback folder; the end notice shows where the result is |

## Error codes

The code is the same on the screen, in both logs and in `errors.csv`. A number keeps its meaning in every later version and is the same in C0F for Linux and Windows.

| Code | Likely cause | What to do |
|---|---|---|
| `C0F-E000` | not in the list of known causes | read the error text and the lines before it in the log; run again with `--debug` and send the support log |
| `C0F-E001` | the output filesystem is below its free space reserve | use an output folder on larger external media and run C0F again |
| `C0F-E002` | the output filesystem is full | use an output folder on larger external media and run C0F again |
| `C0F-E003` | Ctrl+C was pressed and confirmed | run C0F again to collect the rest |
| `C0F-E004` | the output path is too long | use a short output folder such as /mnt/usb/c0f |
| `C0F-E008` | bad disk sector, failing disk or a dead network mount | check dmesg and the disk health; image the disk before it gets worse |
| `C0F-E010` | the program may not run: noexec mount, SELinux/AppArmor, fapolicyd or EDR | run C0F from a folder without noexec; check audit.log and the EDR console |
| `C0F-E012` | the output folder is not writable | choose another output folder |
| `C0F-E013` | no root rights, or SELinux/AppArmor/EDR/immutable protection blocked the read | run as root (sudo ./c0f); check audit.log for AVC denials and the EDR console |
| `C0F-E015` | the service is not running or listens somewhere else | check that the service runs; its files on disk are collected anyway |
| `C0F-E017` | the kernel does not allow reading memory (Secure Boot lockdown) or the platform is not supported | take the memory from the hypervisor or cloud snapshot; everything else is still collected |
| `C0F-E022` | the item needed longer than its safety limit (busy system, very many files, or a hung mount) | run again when the system is less busy; see the PROGRESS and NOW lines in the log |
| `C0F-E025` | wrong database user or password, or the login is not allowed from this host | check the login with the DBA and run again |
| `C0F-E026` | the filesystem is mounted read-write: the tool refuses to copy its metadata | normal on a running system; for the metadata make a disk image offline or from a snapshot |
| `C0F-E027` | a network or FUSE mount is gone | check the mount (NFS/SMB/FUSE); collect that data on the file server |
| `C0F-E028` | a program of this server crashed: damaged or replaced binary, missing library, or a CPU mismatch | treat the program as evidence: compare its hash with the package (rpm -V / debsums) on a trusted system |
| `C0F-E029` | a program that belongs to this system is missing: minimal install, or it was removed | check the package database; a missing standard tool can be a sign of tampering |

Exit codes: `0` COMPLETE, `1` PARTIAL, `2` usage error / aborted / interrupted, `3` C0F cannot start (no kit folder or no usable BusyBox). All details: [GUIDE.md](GUIDE.md).
