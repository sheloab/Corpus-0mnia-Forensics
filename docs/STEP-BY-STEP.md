# C0F for Linux - step by step

**One command collects everything.** You do not choose files, folders or services: the collection list is built in.

    cd C0F-KIT
    sudo ./c0f

Answer the questions (or press **Enter** at each one for the default), type `YES`, wait, and take the encrypted archive.
The long version of every step, with real output, is in [GUIDE.md](GUIDE.md); every item is in [REFERENCE.md](REFERENCE.md).

---

## Before you start (2 minutes)

* Use **root** (or `sudo`) on the Linux system you want to examine, and get approval from the system owner or incident lead. Without root C0F still runs, but it warns first: some data (other users' files, process memory, the RAM image, parts of the logs and kernel details) cannot be collected, and the result may be incomplete.
* Plan **disk space**: the working folder and the finished archive exist at the same time (about twice the collected size), plus the
  RAM image (as large as the installed memory). Use an **external disk or a network share** for the output, not the disk you examine.
  The start screen shows the estimate and the free space. Low space is only a warning: C0F carries on, writes what fits, and lists the items it could not write.
* Tell the SOC/EDR team: a memory dump and a packet capture can trigger alerts.

## Step 1 - download and verify (on your own workstation, not on the target)

Download these files from the release page: `C0F-<version>.tar.gz`, `RELEASE-SHA256SUMS.txt`, `RELEASE-SHA256SUMS.txt.minisig`,
`c0f-minisign.pub`.

    minisign -Vm RELEASE-SHA256SUMS.txt -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
    sha256sum -c RELEASE-SHA256SUMS.txt --ignore-missing

The first command must say the signature and comment are verified, the second must say `OK` for the files you downloaded.
Compare the key with the one published in the project README, not only with the copy in the download. More: [VERIFY.md](VERIFY.md).

## Step 2 - unpack and copy the kit to external media

    tar xzf C0F-<version>.tar.gz
    cp -a C0F-KIT /media/usb/            # or copy it to the server with scp

Copy the **whole** `C0F-KIT` folder, not only the `c0f` file: it carries its own trusted programs (BusyBox, 7-Zip and the tools it needs)
and does not use the programs of the machine under examination.

## Step 3 - start it on the target

    cd /media/usb/C0F-KIT
    sudo ./c0f

There are no options to learn: you start C0F and answer questions. (If you are not root, C0F tries `sudo` first; if that is not possible it prints a warning and continues without root.)
First it checks its own files: signature and SHA-256 of every kit file. `KIT INTEGRITY: VERIFIED` is what you want. If the check fails, C0F shows
`WARNING: THE KIT CHECK FAILED`: the integrity of the tools may be compromised, changed or tampered with, which can affect the integrity of the collected data.
Download the kit again from the official repository. C0F then **continues anyway** (evidence first) and the report says the kit was not trusted.

To check the kit and nothing else: `sudo ./c0f --verify`. It writes `kit_verify_report.log` (host, IP, date, time, result) in the kit folder and stops.

## Step 4 - answer the questions (Enter after each answer; Enter alone = the default)

| # | Question | What to type | If you press Enter |
|---|---|---|---|
| 1 | Memory dump | **Enter = take the dump**, `N` = skip. C0F first shows the installed RAM and says the dump needs about the same amount of EXTRA free storage | the memory dump is taken |
| 2 | Incident ID | letters, digits, `.` `_` `-` (max 64), e.g. `2026Dec17` | date-time stamp, e.g. `20261217-101530` |
| 3 | Incident name | free text (max 120), e.g. `Case on XYZ123. Ltd` | `C0F for Linux on 2026-12-17 10:15:30` |
| 4 | Collector name | your name or alias (max 64) | `anonymous` |
| 5 | Output folder | the default (the kit folder + `/<hostname>`) is shown: `Y` or Enter keeps it; `N` lets you type another path, then confirm it with `Y` (`N` asks for the path again) | the default folder |
| 6 | Containers (only asked when Docker/Podman is found) | `Y` also collects container filesystems, images and volume data (big and slow). All container configuration is always collected | `N`; no answer in 2 minutes = `N` |
| 7 | Database forensic data (only asked when a database is found) | `Y` also collects redo/undo logs, tempdb, transaction logs, audit files, main data files, backups and, with a login you type, live sessions, users and privileges. No table contents are collected; the login stays in memory | `N`; no answer in 2 minutes = `N` |

Then read the **warning screen** and type `YES` (anything else aborts and nothing is collected).

## Step 5 - wait

Nothing more to type. The screen shows `(n/232)` progress. The order follows how fast evidence disappears: RAM and live state
first, then logs and files. Every item has a fixed safety time limit; an item that reaches it is stopped and its partial output is kept.
Only the memory dump can take more than 30 minutes. **Ctrl+C stops C0F; everything collected so far stays in the output folder.**
Items with nothing to collect are still listed (status EMPTY / NOT FOUND); the HTML report shows them as "no data found".

## Step 6 - the result

C0F writes one encrypted archive and prints:

    Evidence archive : <HOST>_<IP>_<date>_<time>-<5 digits>_UTC<offset>.7z
    Output folder    : the folder that holds the archive and its files
    HTML report      : inside the archive, after extracting: <name>/C0F Linux <HOST>-....html
    Report (readable): ...report.txt        Custody summary : ...custody.txt      SHA-256: ...sha256
    Archive password : the real short hostname of this server

The archive is AES-256 7-Zip with encrypted file names. **The password is the short host name exactly as the server reports it** (the name in the file name may have
unsafe characters replaced by `-`; the password is the real name). `COLLECTION FINISHED - status: COMPLETE` means every item ran; `PARTIAL (...)` or `COMPROMISED` (kit not trusted) is explained in `report.txt`. Take the whole output folder.

## Step 7 - take the result and check it

    scp -r <user>@<server>:/media/usb/C0F-KIT/<HOSTNAME> .
    sha256sum -c <archive>.sha256
    7z x <archive>.7z                    # password: the short hostname; on Windows use 7-Zip

Record the hash and the transfer in your chain-of-custody form. The archive holds password hashes, keys and personal data: store it
in a restricted place, and delete the copy on the examined system only after the transfer is verified.

## Step 8 - look at the evidence

Start with `99_custody/report.txt` (summary, what was collected, what failed), then the folders `01_system` to `23_kernel_rootkit`.
To browse like a file explorer, open the HTML report from the archive (`C0F Linux <HOST>-....html`) in a browser and point it at the
extracted folder; it also re-checks every file against its recorded hash and warns (but still opens it) when a file changed.

---

## Unattended run (no questions at all)

Copy `c0f.conf.template` to `c0f.conf` in the kit folder, write the answers (`memdump=Y`, `incident_id=...`, `output_folder=...`, `containers_images=N`, `db_forensic=N` ...), then:

    sudo ./c0f --unattended
    sudo ./c0f --unattended /path/to/my-answers.conf

Useful over SSH or an EDR live-response shell. The file is plain text, one `key=value` line per question; a key you leave out takes its default. Never put a database password in it.
`dry_run=Y` in the file shows the warning screen and the space estimate and collects nothing - a good first test.

## If something goes wrong

| Message or code | Meaning | What to do |
|---|---|---|
| `KIT INTEGRITY` is not `VERIFIED` (collection continues, status COMPROMISED) | a kit file is missing or changed (or antivirus removed it) | the evidence is still collected; download the kit again from the official repository, verify it, and run again if you can |
| `WARNING: C0F is NOT running as root` | run without root and `sudo` was not possible | collection continues with less data; run with `sudo ./c0f` for the full collection |
| exit 2 | an unknown option, the answers file is missing, you did not type `YES`, or Ctrl+C | read the message; run again |
| exit 3 | C0F cannot start at all: the kit folder cannot be found, or none of the kit's own BusyBox programs runs on this machine | fresh copy of the full kit; check the CPU type |
| exit 1, `PARTIAL (...)` | some items failed, timed out or were skipped for space; the reason is in `report.txt` | normal on busy systems; use more space |
| `WARNING` about free space | the output disk may be too small | collection continues and lists what could not be written; choose a bigger external disk as the output folder next time |
| `Output folder is now ...` | the folder you chose could not be written | C0F picked a fallback folder; the end notice shows where the result is |

Exit codes: `0` COMPLETE, `1` PARTIAL, `2` usage error / aborted / interrupted, `3` C0F cannot start (no kit folder or no usable BusyBox). All details: [GUIDE.md](GUIDE.md).
