# repo-leakcheck

Finds personal data and plaintext passwords **inside databases and archives** in a repository, before you publish it.
Most secret scanners read text. This opens SQLite files and zips, including versions you deleted from git.

```
python repo_leakcheck.py path/to/repo              # files that a push or "git add ." would publish
python repo_leakcheck.py path/to/repo --history    # also old versions on every branch and tag
python repo_leakcheck.py path/to/repo --json
```

Example output:

```
database.db > credentials > password: 4 x plaintext password
backup.zip!database.db > credentials > email: 3 x email address
```

It reports where and how many, **never the values**. It works offline, changes nothing, and unpacks archives in memory.

## What it reads

| Format | Checks |
|---|---|
| SQLite (recognised by content) | column names and values |
| CSV, TSV | column names and values |
| SQL dumps (`.sql`, `.dump`) | email addresses on data lines only |
| zip, jar, apk, war, nupkg, whl, tar, gz | the formats above, up to 3 archives deep |

It detects email addresses and payment card numbers by value. Passwords (plaintext or hashed), phone numbers,
government IDs, birth dates and addresses are detected by column name, so unusual names are missed.

## Limits

- It does not look for API keys or tokens in source code. Use a secret scanner such as gitleaks for that.
- It does not read Excel files, JSON, other database formats, 7z or rar.
- It reads the first 5,000 rows of each table, and skips encrypted or very large files. Skipped items are listed.
- A clean result does not prove that a repository is safe.
- If you find real data: change the passwords first. Deleting a file does not remove it from git history.

## Exit codes

`0` nothing found (check the skipped list), `1` findings, `2` usage or git error.

## Development

Python standard library only; `git` is needed for `--history`. Tested with Python 3.14 on Windows.

```
python -m unittest discover -s tests
```

MIT license.
