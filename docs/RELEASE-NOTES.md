# C0F for Linux 1.0.7 - release notes

Corpus-0mnia Forensics (C0F) 1.0.7, a portable Linux live-response evidence collector. Update to 1.0.6.

## Quick start

1. Download `C0F-1.0.7.tar.gz`, `RELEASE-SHA256SUMS.txt`, `RELEASE-SHA256SUMS.txt.minisig` into one folder on your workstation.
2. Verify with the official key:

       minisign -Vm RELEASE-SHA256SUMS.txt -P RWTFlf0U9/S2PXk4OI50uQVSJDMd8eMj4fzXLKRv9IpU8ux5DvRQpr5p
       sha256sum -c --ignore-missing RELEASE-SHA256SUMS.txt

3. Unpack (`tar xzf C0F-1.0.7.tar.gz`), copy the whole `C0F-KIT` folder to an external disk and connect it to the target.
4. On the target: `cd C0F-KIT`, then `sudo ./c0f`. Answer the questions (Enter = default) and type `YES`.
5. Copy the output folder to your workstation, check the hash, extract the `.7z` (password: the short host name) and open the
   `C0F Linux ....html` report in a browser.

Every step with the expected screen: `docs/STEP-BY-STEP.md`.

## Files

| File | Content |
|---|---|
| `C0F-1.0.7.tar.gz` | ready-to-use kit `C0F-KIT/` (x86_64, aarch64, armv7) |
| `C0F-1.0.7-third-party-sources.tar` | exact upstream sources, signatures, build scripts and patches of the bundled programs (GPL/LGPL source offer) |
| `RELEASE-SHA256SUMS.txt` + `.minisig` | SHA-256 of the files, signed with the official release key |
| `c0f-minisign.pub` | official release public key |

## New

- **Where the data comes from.** The line **Source** under a table showed only a short path such as `live/arp.csv`. It now shows the origin on the examined system:
  - a copied file: its original path;
  - data from a command: the command, for example `ip neigh show`;
  - other data: the files and folders it was read from, or the item of `catalog.tsv` that describes it.
- **In collection** shows the full path of the file in the extracted folder. All paths have a **copy** button. The details of a file show the same.
- A browser does not tell a page where the chosen folder is on the disk. Open the report from inside the extracted folder to see the full path; from any other place the path starts at the folder you choose.
- New button **Overview** in the top bar: back to the first page (summary, time used, items without data) from anywhere in the report.
- The width of every table column can be changed: drag the right edge of its title. A double-click on the edge fits the column to its content.

The collection itself is the same as in 1.0.6.

## Tested

- Report: Chromium on Linux with a small made-up collection and a collection of an earlier version from a Debian 12 test system.
- The collection was not run again for this version: apart from the version number, the programs and scripts are those of 1.0.6, which was tested on 13 Linux systems (see the notes of 1.0.6).

## Known limits

- Chrome-family passwords and cookies protected by the desktop keyring (GNOME, KWallet) are not decrypted. Firefox data opens only without a primary password.
- Kernel tables are visible only in the RAM image.

## Handle the result with care

The archive holds password hashes, readable browser passwords and cookies, keys and personal data, and its password is only the
host name. Keep it on an encrypted or access-controlled disk. Authorized use only.
