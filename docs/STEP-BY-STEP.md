# C0F for Linux - step by step

**One command collects everything.** You do not choose files, folders or services: the collection list is built in.

    cd C0F-KIT
    sudo ./c0f

Answer three questions (or press **Enter** at each one for the default), type `YES`, wait, and take the encrypted archive.
The long version of every step, with real output, is in [GUIDE.md](GUIDE.md); every option is in [REFERENCE.md](REFERENCE.md).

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

(If you are not root, C0F tries `sudo` first; if that is not possible it prints a warning and continues without root.) First it checks its own files:
signature and SHA-256 of every kit file. `KIT INTEGRITY: VERIFIED` is what you want. If the check fails, C0F prints
`WARNING: KIT VERIFICATION FAILED - collection continues anyway (status COMPROMISED)`, collects anyway, and the report says the kit was not trusted:
then get a fresh copy of the release, verify it (step 1) and run again if you can.

## Step 4 - answer the questions (Enter = default)

| Question | What to type | If you press Enter |
|---|---|---|
| Save output to | the folder for the result, ideally on external media (it is created if it does not exist) | `<kit folder>/<HOSTNAME>`; if that cannot be written C0F tells you which other folder it uses |
| Case ID | letters, digits, `.` `_` `-` (max 64), e.g. `2026Dec17` | date-time stamp, e.g. `20261217-101530` |
| Incident name | free text (max 120), e.g. `Case on XYZ123. Ltd` | `C0F for Linux on 2026-12-17 10:15:30` |
| Collector name | your name or alias (max 64), e.g. `Anynymous007` | `anonymous` |
| Current time from a TRUSTED clock | the UTC time from your phone or GPS, `YYYY-MM-DD HH:MM:SS` | skipped |
| Collector note | why you collect (free text) | skipped |

Then read the **warning screen** and type `YES` (anything else aborts and nothing is collected).

## Step 5 - wait

Nothing more to type. The screen shows `(n/227)` progress. The order follows how fast evidence disappears: RAM and live state
first, then logs and files. When a slow item reaches its time limit, C0F asks: **Enter stops it now** (partial output is kept), or type minutes to wait longer;
no answer within 2 minutes = stop. `--no-timeout-prompt` turns the question off; `--timeout-factor 3` gives every item three times as long.

## Step 6 - closing questions and the result

At the end C0F asks for the trusted clock again and a closing note (Enter to skip), then writes one encrypted archive and prints:

    Evidence archive : <HOST>_<IP>_<date>_<time>-<5 digits>_UTC<offset>.7z
    Output folder    : the folder that holds the archive and its files
    HTML report      : inside the archive, after extracting: <name>/C0F Linux <HOST>-....html
    Report (readable): ...report.txt        Custody summary : ...custody.txt      SHA-256: ...sha256
    Archive password : the short hostname of this server

The archive is AES-256 7-Zip with encrypted file names. **The default password is the short host name** (use `--password` or
`--password-prompt` to set your own). `COLLECTION FINISHED - status: COMPLETE` means every item ran; `PARTIAL (...)` or `COMPROMISED` (kit not trusted) is explained in `report.txt`. Take the whole output folder.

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

    sudo ./c0f --yes --out /media/usb/evidence
    sudo ./c0f --yes --case 2026Dec17 --incident "Case on XYZ123. Ltd" --collector Anynymous007 --out /media/usb/evidence

`--yes` gives anything you did not set its default. Useful over SSH or an EDR live-response shell.

## Leave out big or intrusive parts

`--no-ram  --no-swap  --no-pcap  --no-timeline  --no-e2image  --no-container-export  --no-process-dumps  --no-screenshot  --no-clipboard`
`--dry-run` shows the warning screen and the space estimate and collects nothing - a good first test.

## If something goes wrong

| Message or code | Meaning | What to do |
|---|---|---|
| `KIT INTEGRITY` is not `VERIFIED` (collection continues, status COMPROMISED) | a kit file is missing or changed (or antivirus removed it) | the evidence is still collected; get a fresh copy of the release, verify it, and run again if you can |
| `WARNING: C0F is NOT running as root` | run without root and `sudo` was not possible | collection continues with less data; run with `sudo ./c0f` for the full collection |
| exit 2 | wrong option, a case ID with illegal characters, you did not type `YES`, or Ctrl+C | read the message; run again |
| exit 3 | C0F cannot start at all: the kit folder cannot be found, or none of the kit's own BusyBox programs runs on this machine | fresh copy of the full kit; check the CPU type |
| exit 1, `PARTIAL (...)` | some items failed, timed out or were skipped for space; the reason is in `report.txt` | normal on busy systems; use more space or `--timeout-factor 3` |
| `WARNING` about free space | the output disk may be too small | collection continues and lists what could not be written; use `--out` on a bigger external disk next time |
| `Output folder is now ...` | the folder you chose could not be written | C0F picked a fallback folder; the end notice shows where the result is |

Exit codes: `0` COMPLETE, `1` PARTIAL, `2` usage error / aborted / interrupted, `3` C0F cannot start (no kit folder or no usable BusyBox). All details: [GUIDE.md](GUIDE.md).
