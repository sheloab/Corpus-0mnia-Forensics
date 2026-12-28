# C0F for Linux 1.0.5 - release notes

Corpus-0mnia Forensics (C0F) 1.0.5, a portable Linux live-response evidence collector. Update to 1.0.4.

## Quick start

1. Download `C0F-1.0.5.tar.gz`, `RELEASE-SHA256SUMS.txt`, `RELEASE-SHA256SUMS.txt.minisig` into one folder on your workstation.
2. Verify with the official key:

       minisign -Vm RELEASE-SHA256SUMS.txt -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
       sha256sum -c --ignore-missing RELEASE-SHA256SUMS.txt

3. Unpack (`tar xzf C0F-1.0.5.tar.gz`), copy the whole `C0F-KIT` folder to an external disk and connect it to the target.
4. On the target: `cd C0F-KIT`, then `sudo ./c0f`. Answer the questions (Enter = default) and type `YES`.
5. Copy the output folder to your workstation, check the hash, extract the `.7z` (password: the short host name) and open the
   `C0F Linux ....html` report in a browser.

Every step with the expected screen: `docs/STEP-BY-STEP.md`.

## Files

| File | Content |
|---|---|
| `C0F-1.0.5.tar.gz` | ready-to-use kit `C0F-KIT/` (x86_64, aarch64, armv7) |
| `C0F-1.0.5-third-party-sources.tar` | exact upstream sources, signatures, build scripts and patches of the bundled programs (GPL/LGPL source offer) |
| `RELEASE-SHA256SUMS.txt` + `.minisig` | SHA-256 of the files, signed with the official release key |
| `c0f-minisign.pub` | official release public key |

## New

**Collection** (247 items, 15 more than 1.0.4)
- Drives: every disk and partition attached now, USB connections from the logs, and drives that settings, user files and shell history remember.
- Running programs: executable memory that does not belong to a program file, libraries no package owns, hash, entropy and packer marks.
- Files in Desktop, Downloads, Documents and temp folders with hashes and the download address; copies of `/tmp` and `/var/tmp`.
- Chat programs, cloud storage programs, network scanners and other user programs.
- Updates that are not installed, snapshots, `lsscsi`, `hwinfo` and osquery results where these are present.
- Optional: printable strings of running programs (`process_strings=Y` in the answers file).

**Report**
- Saved browser passwords and cookies of every account in one table each, as plain text. What cannot be opened says `NOT decrypted` with the reason.
- The same password or user name on more than one login is flagged.
- Files the browser cannot open because the path is too long are listed separately, not as changed.

**Use**
- The start question accepts `YES` or `NO` in any letter case and asks again on anything else. `NO`, `X` or Ctrl+C leaves cleanly.
- Live progress line; Ctrl+C during the collection asks before it stops.
- `errors.csv` lists the likely cause and the fix of every error. `--debug` writes more detail.

## Fixed

- Chrome cookies had unreadable characters in front of the value.
- Browser profiles in unusual folders had no name in the report.
- Btrfs partitions (the Fedora default) had no mount point in the new drive list.
- Report: green tick for a matching hash; the Up button works while a file is open.

## Tested

- Final programs: Rocky Linux 9, CentOS 7, Fedora 45. All checks passed (59 regular and 24 for the new items on each).
- Slightly older test builds of 1.0.5: Ubuntu 24.04, Debian 12, openSUSE Leap 15.6. All 59 regular checks passed on each.
- Not repeated with the final build: memory dump, container and database options (tested with 1.0.4).
- Not tested: OpenShift, a real Oracle database, Oracle ASM, network shares, Arch, Alpine, ARM hardware.

## Known limits

- Chrome-family passwords and cookies protected by the desktop keyring (GNOME, KWallet) are not decrypted. Firefox data opens only without a primary password.
- Kernel tables are visible only in the RAM image.

## Handle the result with care

The archive holds password hashes, readable browser passwords and cookies, keys and personal data, and its password is only the
host name. Keep it on an encrypted or access-controlled disk. Authorized use only.
