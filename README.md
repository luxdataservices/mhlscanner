# mhlscanner

`mhlcheck.py` checks camera and sound media against its **ASC MHL** history (the `ascmhl` folder written by ShotPut Pro, Silverstack, OffShoot and similar tools). It shows a live progress bar, prints every file's hash, and ends with a report you can paste into email, Slack or a support ticket.

## Setup (once per Mac)

```bash
python3 -m venv ~/ascmhl-env
~/ascmhl-env/bin/pip install ascmhl
curl -L -o ~/mhlcheck.py https://raw.githubusercontent.com/luxdataservices/mhlscanner/main/mhlcheck.py
echo 'alias mhlcheck="~/ascmhl-env/bin/python ~/mhlcheck.py"' >> ~/.zshrc && source ~/.zshrc
```

**Updates:** each time you run `mhlcheck`, it checks GitHub for a newer version (taking 2 seconds at most) and asks before installing it. A download is only installed if it's a valid script. Run `mhlcheck --update` to check right away, or add `--no-update-check` to skip it.

## Use

Tip: type `mhlcheck ` and then drag the folder or file from Finder into Terminal to fill in the path.

```bash
mhlcheck "/Volumes/DRIVE/DAY"                       # every roll in a day (finds each ascmhl folder)
mhlcheck "/Volumes/DRIVE/DAY/ROLL"                  # one roll
mhlcheck "/Volumes/DRIVE/DAY/ROLL/.../clip.mxf"     # one file (finds the ascmhl folder above it)

mhlcheck "/Volumes/MAIN/DAY" --compare "/Volumes/BACKUP/DAY"   # also check a backup, read in parallel
mhlcheck "/Volumes/MAIN/DAY" --quick                           # seconds: size and date only, no hashing
mhlcheck "/Volumes/MAIN/DAY" --csv                             # also save a spreadsheet of every file
mhlcheck "/Volumes/MAIN/DAY" --xml                             # only the XML sidecars/metadata (seconds)
mhlcheck "/Volumes/MAIN/DAY" --only "*.mxf"                    # only files matching a pattern
```

`--compare` can be repeated for more copies. Each copy is a separate drive, so they're read at the same time. The report shows which copy has a clean version of every flagged file.

## What it checks

- **Every file's hash** against the original hash in the MHL (xxh64, xxh128, xxh3, md5, sha1, c4)
- **Missing files** (listed in the MHL, not on disk) and **extra files** (on disk, not in the MHL)
- **Size and modified date** against what the MHL recorded, to show whether a file was changed after offload
- **Read errors**, reported per file instead of crashing
- **MHL integrity**: each `.mhl` generation is checked against `ascmhl_chain.xml`, so an MHL that was edited after the fact is flagged

## The report

When it finishes, a summary prints in Terminal and is **copied to your clipboard**. The full report, including every file's hash, is saved to `~/mhlcheck-reports/`.

```
MHL VERIFICATION REPORT
=======================
Overall:   PROBLEMS FOUND
Path:      /Volumes/MAIN/DAY_01
Checked:   2026-12-05 14:41 EST on EDIT-BAY-1
Duration:  12:04 for 1.4 TB at 410.2 MB/s
Method:    Full hash verification against ASC MHL

RESULT BY COPY
✗ MAIN: FAILED: 1 mismatch
✓ BACKUP: PASSED: all 312 files match

PROBLEMS (1)
✗ MISMATCH [MAIN]  A001/.../A001C001.mxf
    expected xxh64 1a2b3c4d5e6f7a8b
    got      xxh64 9f8e7d6c5b4a3f2e

COPY COMPARISON FOR FLAGGED FILES
  A001/.../A001C001.mxf
    ✗ MAIN: 9f8e7d6c5b4a3f2e
    ✓ BACKUP: 1a2b3c4d5e6f7a8b
  Clean copy of every flagged file: BACKUP
```

Exit code is `0` when everything passes and `1` when there are problems.

## Notes

- Files are only read, never changed, and no new MHL generation is written.
- `.DS_Store`, `._*` and other dotfiles are ignored.
- Press Ctrl-C to stop a run.
- The reference tool's own check is `ascmhl-debug verify ROLL_FOLDER`, which is installed with `ascmhl`.

## Credits

- **ASC MHL** format by the American Society of Cinematographers' Motion Imaging Technology Council (MITC), Advanced Data Management Subcommittee.
- **[ascmhl](https://github.com/ascmitc/mhl)**, the ASC MHL reference implementation (MIT License). The C4 ID encoding in `mhlcheck.py` is adapted from it; its notice is in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **[python-xxhash](https://github.com/ifduyue/python-xxhash)** (BSD 2-Clause), used for xxHash hashing. It's installed separately, not bundled.

## License

MIT, see [LICENSE](LICENSE).
