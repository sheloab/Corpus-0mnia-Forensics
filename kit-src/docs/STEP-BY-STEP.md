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
| 6.1 | **Do not press anything.** The last line refreshes by itself | `... (57/<all items>) D04-012 ...: 1m20s, 35 MB` |
| 6.2 | Leave the machine on. Do not reboot, log off or close the window | new lines for every finished group |
| 6.3 | To stop early: press **Ctrl+C**, then type `YES`. Type `NO` to go on | `Stopping safely`; the report and the archive of what was collected are still made |

Order: RAM and live state first, then logs and files. Every item has a safety time limit; an item that reaches it is stopped and its partial output is kept.
Only the memory dump can take more than 30 minutes.

## Step 7 - take the result

| Step | Do this | You should see |
|---|---|---|
| 7.1 | Wait for the end notice | `COLLECTION FINISHED - status: COMPLETE` (or `PARTIAL (...)`: some items could not be collected, see step 9) |
| 7.2 | Note the **Output folder** and the **SHA-256** on the screen | four files: `.7z`, `.sha256`, `.report.txt`, `.custody.txt` |
| 7.3 | Copy the **whole output folder**: `scp -r <user>@<server>:<output folder> .` | the same four files |
| 7.4 | Check the hash: `sha256sum -c <archive>.sha256` | `OK` |
| 7.5 | Write the hash, the date and the names into your chain-of-custody form | - |
| 7.6 | Delete the copy on the target only after 7.4 is correct | - |
| 7.7 | Keep the archive on an encrypted or access-controlled disk. It holds password hashes and **readable browser passwords and cookies**, and its password is only the host name | - |

## Step 8 - open the archive

| Step | Do this | You should see |
|---|---|---|
| 8.1 | Extract: `7z x <archive>.7z`. On a Windows workstation use 7-Zip and a **short folder** such as `C:\x` (browsers on Windows cannot open files with a path of 260 or more characters) | the password question |
| 8.2 | Type the password: the **short host name** of the target (`hostname -s`) | `Everything is Ok` |

## Step 9 - read the evidence

| Step | Do this | You should see |
|---|---|---|
| 9.1 | Open `C0F Linux <HOST>-....html` in the extracted folder with a browser | the report start page |
| 9.2 | Click the button and choose the **extracted folder** | the overview and the integrity check |
| 9.3 | Wait for the integrity check | a green **✔** `Integrity check passed`. A red **X** = a file differs; the report names the likely cause |
| 9.4 | Open `99_custody/report.txt`, then `99_custody/errors.csv` | `errors.csv` lists every error with its **likely cause** and **how to fix it** |
| 9.5 | Go through the folders `01_system` to `23_kernel_rootkit`. The **↑** button goes one folder up | logs, accounts, connections, containers ... |

More places to look:

| Question | File |
|---|---|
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
| **path too long** in the report (orange) | Windows browsers cannot open files whose full path has 260 or more characters. The files are not checked; this is not a sign of a change | move or rename the extracted folder to `C:\x` and open the report again |
| red **X** in the report, or `MISSING` | the file differs from the recorded hash, is empty, or was not extracted | read the likely cause in the report; extract again with 7-Zip into `C:\x` and compare |
| you need help with an error | - | send `collector.log` and `errors.csv` (they hold user names and paths, no passwords) |
| `Output folder is now ...` | the folder you chose could not be written | C0F picked a fallback folder; the end notice shows where the result is |

Exit codes: `0` COMPLETE, `1` PARTIAL, `2` usage error / aborted / interrupted, `3` C0F cannot start (no kit folder or no usable BusyBox). All details: [GUIDE.md](GUIDE.md).
