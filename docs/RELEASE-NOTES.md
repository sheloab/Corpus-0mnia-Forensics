# C0F for Linux 1.0.6 - release notes

Corpus-0mnia Forensics (C0F) 1.0.6, a portable Linux live-response evidence collector. Update to 1.0.5.

## Quick start

1. Download `C0F-1.0.6.tar.gz`, `RELEASE-SHA256SUMS.txt`, `RELEASE-SHA256SUMS.txt.minisig` into one folder on your workstation.
2. Verify with the official key:

       minisign -Vm RELEASE-SHA256SUMS.txt -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
       sha256sum -c --ignore-missing RELEASE-SHA256SUMS.txt

3. Unpack (`tar xzf C0F-1.0.6.tar.gz`), copy the whole `C0F-KIT` folder to an external disk and connect it to the target.
4. On the target: `cd C0F-KIT`, then `sudo ./c0f`. Answer the questions (Enter = default) and type `YES`.
5. Copy the output folder to your workstation, check the hash, extract the `.7z` (password: the short host name) and open the
   `C0F Linux ....html` report in a browser.

Every step with the expected screen: `docs/STEP-BY-STEP.md`.

## Files

| File | Content |
|---|---|
| `C0F-1.0.6.tar.gz` | ready-to-use kit `C0F-KIT/` (x86_64, aarch64, armv7) |
| `C0F-1.0.6-third-party-sources.tar` | exact upstream sources, signatures, build scripts and patches of the bundled programs (GPL/LGPL source offer) |
| `RELEASE-SHA256SUMS.txt` + `.minisig` | SHA-256 of the files, signed with the official release key |
| `c0f-minisign.pub` | official release public key |

## New

**Collection** (249 items, 2 more than 1.0.5)
- Accounts in one table: enabled, disabled or locked, password last set, last reset and by whom, created when and by whom, last logon, and accounts that were created and deleted again. What the system does not keep is marked `none in the logs` or `estimate`.
- Security products (antivirus, EDR) with name, maker and version.
- Inside the archive is one folder with a short name, `C0F_<run ID>`. Files with a very long path are stored under a short one; the original path is in `99_custody/long-paths.csv` and in the report.

**Logs and progress**
- Two logs, always written. The evidence log is in the archive. The support log `C0F_<run ID>.support.log` is beside it: host name, addresses, user names, case, incident and collector are replaced, so it can be sent to whoever helps you.
- Every error has a fixed code (`C0F-Exxx`), the part, the input, the output, the likely cause and the fix. The code table is in `docs/STEP-BY-STEP.md`.
- A clock runs from `YES` to the end notice. Every stage says how long it took; the table TIME USED is on the screen, in both logs and in the report.
- The progress lines show the stage, the items or bytes done, and the file C0F works on. `WARNING: no new data for 2m` names a file that stands still.

**Report**
- Search shows a list of files with **open** and **show in folder**, and accepts the original path. Before, it only hid a part of the tree.
- Folder tables show the original path first and sort by every column. Artifacts sort by subject, A-Z or Z-A.
- New groups: Accounts, and Databases (accounts, sessions, logs, files).
- "Path too long for this browser" explains the reason, shows by how many characters, and gives the `move` command that solves it.

## Fixed

- A database login that was refused was listed as "not applicable" and the run ended as `COMPLETE`. It is now an error with its cause, and the run ends as `PARTIAL`.
- openSUSE and SLES: when the server had no stored package lists, asking for pending updates made `zypper` download them. C0F now runs every package manager without a network, and says so when a list is missing.
- Questions to `dnf` and `zypper` were written to the log files of the server (`dnf.log`, `dnf5.log`, `zypper.log`), and many questions could rotate old lines away. These lines now go to the temporary folder of C0F.
- Three items were slow on large servers: the list of user files (about 50 times faster in our test with 1,500 files), the size of the container folders (now limited to 15 seconds per folder), and the login summary, which has 30 minutes instead of 5 for very large logs.
- The hard floor for free disk space was checked only between two items, so one large item could go below it. It is now checked about every 2 seconds while an item runs: the item stops, what it wrote so far is kept, and the run goes on.
- The login summary needs less temporary disk space (one full copy of the logs less), and large temporary files of a stopped item are removed at once.
- When no 7-Zip can be used, C0F writes a plain `.tar`. The end notice named an archive password all the same. It now says clearly that the file is not encrypted.
- The progress line of the memory dump stood at 0%, and could show a wrong number of gigabytes for `/proc/kcore`.
- The end notice named the archive as the place of the HTML report even when no archive was made.

## Tested

- Final programs, 13 Linux systems: Debian 11 and 12, Ubuntu 22.04 and 24.04, Rocky Linux 8, 9 and 10, AlmaLinux 9, CentOS 7, Fedora 44 and 45, openSUSE Leap 15.6 and 16. All 70 checks of the regular set passed on 12 of them. On Fedora 45, 69 passed; one noticed that the package log had grown during the run, and the times show that Fedora's own `dnf-makecache` timer had written it.
- Memory image: Debian 12 and Rocky Linux 9, archive tested.
- Low disk space (the floor was reached inside a large item), a 600 MB login log, and a kit without a usable 7-Zip.
- Database option with running MariaDB and PostgreSQL (Rocky Linux 9): the database files were copied, and a login typed at the start worked for both; the typed password was not written to the terminal, the logs or the result by C0F.
- Not tested: OpenShift, a real Oracle database, Oracle ASM, network shares, Arch, Alpine, ARM hardware.

## Known limits

- Chrome-family passwords and cookies protected by the desktop keyring (GNOME, KWallet) are not decrypted. Firefox data opens only without a primary password.
- Kernel tables are visible only in the RAM image.

## Handle the result with care

The archive holds password hashes, readable browser passwords and cookies, keys and personal data, and its password is only the
host name. Keep it on an encrypted or access-controlled disk. Authorized use only.
