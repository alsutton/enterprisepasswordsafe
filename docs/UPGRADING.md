# Upgrading Enterprise Password Safe

Deploying a newer build of EPS over an existing installation upgrades the
database schema by itself; it does **not** upgrade the data that the schema
holds. This page covers what happens automatically, what an administrator has
to do, and how to check that it is done.

## What happens on its own

The schema version is stored in the `Configuration` table. When EPS opens a
connection pool against an older schema it applies each table's pending
upgrade steps in order and writes the new version back, so the first request
after deployment pays for the migration and there is nothing to run by hand.

If a migration matters to you, take a backup before deploying and test the
upgrade against a copy of a real database first.

## What does not happen on its own: login credentials

**Upgrading EPS does not strengthen an existing login credential. An account
has to log in once.**

A login credential is stored as a versioned hash, and EPS has used more than
one:

| Version | Stored form | Status |
| --- | --- | --- |
| 1 | Unsalted MD5 of the password | Broken. One precomputed table works against every installation that has such a row. |
| 2 | Salted MD5 | Broken. MD5 is computed at GPU speed, and the salt only stops reuse of a single table entry. |
| 3 | PBKDF2-HMAC-SHA256, random salt, stored iteration count | Current. |

Versions 1 and 2 are still accepted at login, because refusing them would lock
out every account whose row predates the current format. On the next successful
login the credential is rewritten as version 3 with the same password. That
covers the accounts that log in and nothing else:

- An account nobody signs in to keeps its broken hash indefinitely.
- A password behind a version 1 or 2 hash should be treated as **already
  known**, even though it is re-hashed correctly on the next login. The hash was
  cracked before EPS ever saw the login, and the credential is also the gate on
  the user's access key, so the whole of that user's view of the vault is
  readable. Re-hashing it protects future logins only.

### Seeing how many there are

The administrator's landing page lists pending upgrades. When any account still
holds an MD5-era credential it names how many, counting across the vault.

### Closing it off

Applying the upgrades from that page sets each of those accounts to change
their password at their next login. Note what this does and does not do:

- It does not change or reset anybody's password, and it does not lock anybody
  out. The account authenticates as normal and is then sent to choose a new
  password, which is stored as version 3.
- It applies only to credentials EPS could actually read with an MD5 hash. A
  credential already stored as PBKDF2 but with an older iteration count is
  strengthened by the next login on its own and is not included.
- The action is written to the tamper-evident event log, so the sweep itself is
  auditable.

An account that never logs in is never asked, because EPS has no way to
authenticate it to do the work. Deactivate or remove such accounts instead.
