# Moxy Contacts

[![CI](https://github.com/Thavarshan/moxy-contacts/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Thavarshan/moxy-contacts/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Moxy is a private, multi-user archive for selected contacts from your iPhone. Sign in with a central [auth.thavarshan.com](https://auth.thavarshan.com) account, import a `.vcf`, review the result, download a verified backup, and export a contact back to `.vcf` when you need it. Each account sees only its own contacts. Moxy never changes your phone or iCloud.

## Preview

These screenshots use synthetic contact records.

<p align="center">
  <img src="assets/screenshots/home.png" alt="Moxy Contacts home screen with import, search, browse, and add actions" width="49%">
  <img src="assets/screenshots/archive.png" alt="Moxy Contacts browse screen with four synthetic contacts" width="49%">
</p>
<p align="center">
  <img src="assets/screenshots/add-contact.png" alt="Add contact screen with tabs for the structured form and full vCard text editor" width="80%">
</p>

Add a contact with the structured form or switch to vCard text for full control. Edit either view from a contact's detail page; deleting a contact requires confirmation.

## Run it locally

You need Python 3.13+, [uv](https://docs.astral.sh/uv/), Node.js, npm, and Git.

```sh
uv sync --locked --all-groups
npm ci
cp .dev.vars.example .dev.vars
# Set a random local-only SESSION_SECRET and a base64-encoded 32-byte
# SESSION_ENCRYPTION_KEY in .dev.vars. Both values must stay secret.
python -c "import base64, os, secrets; print('SESSION_SECRET=' + secrets.token_urlsafe(48)); print('SESSION_ENCRYPTION_KEY=' + base64.urlsafe_b64encode(os.urandom(32)).decode())"
npm run build
npx wrangler d1 migrations apply DB --local
uv run pywrangler dev
```

Open `http://localhost:8787`. Local development uses a local D1 database. The migration command applies `migrations/0001_initial.sql` and `migrations/0002_auth_sessions_and_ownership.sql`, which add per-user ownership and encrypted server-side sessions. The `.dev.vars` file is ignored by Git.

Local and production sign-in both use `auth.thavarshan.com`. Register an account in the app, verify the email sent by the identity provider, then sign in. The provider controls account recovery, password policy, email verification, and account deactivation. Moxy never stores passwords or password hashes.

## Import and restore iPhone contacts

1. On iPhone, select the contacts you want to archive and export them as a `.vcf` file.
2. Sign in to the app, choose **Import**, and upload that file.
3. Review the import report. Malformed entries are listed; valid entries are kept. Identical cards are skipped by default. Similar contacts are kept separately and called out for review. Duplicate checks apply only within your own archive.
4. Download the verified ZIP backup and save it somewhere you control before removing anything from your phone.
5. To restore a contact to your phone later, find it in the archive and choose **Export .vcf**. Import that file into Contacts on your iPhone.

A ZIP backup contains the exact imported vCards, the current edited vCards, and SHA-256 checksums. To recover an archive, use **Restore backup** and select that ZIP. The app checks every file and checksum before restoring; exact duplicates are skipped unless you choose to keep extra copies.

## What is preserved

Moxy uses the Python `vobject` library and handles common vCard 3.0 records, repeated phones/emails/addresses, custom Apple labels, Unicode, folded lines, escaped text, and base64 photos. It keeps each uploaded card's exact original bytes and unknown properties. The detail page shows parsed properties without hiding unrecognized names.

The editor changes the current export copy only. It is a complete vCard text editor: lines you leave in place, including Apple-specific lines, export with the contact. If you remove a line, it is absent from the edited export but remains in the saved original and backup. Apple Contacts formats vary; this project has representative synthetic iPhone-style coverage, not a claim of complete Apple compatibility. Each vCard is limited to 1.9 MB.

Every contact, search result, export, backup, restore, edit, and delete is scoped to the signed-in provider user ID. The application verifies provider access tokens locally against the provider JWKS, pins EdDSA, checks the issuer, audience, expiry, subject, and key identifier, and never trusts an email header or a client-supplied identity. Provider access and refresh tokens are encrypted with AES-GCM before being stored in D1; the browser receives only an opaque, signed application-session cookie.

## Files to know

- `src/contacts/app.py` — Flask pages, forms, authentication middleware, and web security.
- `src/contacts/auth.py` — provider verification, login, and logout workflows.
- `src/contacts/auth_client.py` — typed client for the central identity provider.
- `src/contacts/jwt_verifier.py` — EdDSA JWT and JWKS verification.
- `src/contacts/sessions.py` — encrypted provider tokens, session expiry, and refresh serialization.
- `src/contacts/contact_form.py` — structured contact fields and vCard conversion.
- `src/contacts/archive.py` — import, duplicate review, editing, export, and backup rules.
- `src/contacts/vcards.py` — vCard parsing and safe display values.
- `src/contacts/storage.py` — local SQLite-compatible operations and the Cloudflare D1 adapter.
- `src/contacts/templates/` — the HTML pages.
- `assets/css/style.css` — editable stylesheet; `public/` contains the built static copy.
- `assets/js/contact-editor.js` — accessible editor tabs and repeatable email/phone fields.
- `assets/screenshots/` — README previews made with synthetic data.
- `migrations/` — D1 table definitions, including ownership and encrypted sessions.
- `tests/fixtures/` and `tests/` — synthetic examples and checks; never add real contacts here.
- `scripts/smoke_auth.py` — verifies production remains fail-closed for unauthenticated visitors.
- `scripts/backfill_legacy_owner.py` — assigns pre-ownership contacts to the configured owner before deployment.
- `wrangler.jsonc` — Cloudflare Worker, static files, D1, and auth configuration.

## Storage, backup, deletion, and isolation

Cloudflare D1 stores contact summaries, private vCard documents, and encrypted application sessions. Photos remain embedded inside the private vCard; nothing is placed in public assets. Every contact query includes the signed-in owner ID, and database triggers reject new or updated contacts without an owner. D1 is persistent across deployments and is on Cloudflare's free tier within its published quotas. D1 Time Travel can retain deleted database states for up to seven days. Deleting a record removes it from the active archive, but it does not erase ZIP backups you downloaded or instantly remove historical database states. Keep your own current backup and delete old copies when you no longer need them.

A user cannot list, read, export, edit, delete, back up, or search another user's contacts. Restoring a backup assigns every restored contact to the signed-in user, even if the backup came from another account. Contact IDs that already exist anywhere in the database are replaced with fresh IDs during restore, so one archive cannot overwrite another owner's record.

The app has no phone/iCloud sync, automatic exports, or background jobs. Free D1 currently includes up to 500 MB per database, with account-level storage and daily read/write quotas. Cloudflare Workers Free has a daily request limit. Check the linked current limits before storing a large archive: [D1 limits](https://developers.cloudflare.com/d1/platform/limits/), [D1 pricing](https://developers.cloudflare.com/d1/platform/pricing/), [Workers limits](https://developers.cloudflare.com/workers/platform/limits/). No paid plan or add-on is enabled by this project.

## Sign-in, checks, and deployment

Cloudflare Access is no longer used. The app requires an `auth.thavarshan.com` account and verifies provider tokens independently. Only health, static assets, sign-in, and email verification are public; every contact page requires a live application session. Account creation is not exposed by this deployment, and sign-in is refused until the provider reports the email as verified and the account as active.

Existing deployments that already stored contacts before per-user ownership must set `LEGACY_OWNER_USER_ID` to the provider user UUID that owns those rows. The app fails closed with a generic `503` if unowned contacts remain. The deployment workflow backfills only rows with `NULL` owner IDs and refuses to continue if any unowned rows remain. Never use an email address in this variable; use the provider's immutable user UUID.

Production requires these Worker secrets: `SESSION_SECRET` (Flask cookie signing) and `SESSION_ENCRYPTION_KEY` (base64-encoded 32 bytes for AES-GCM token encryption). It also requires the D1 `DB` binding and the auth variables already present in `wrangler.jsonc`. Without the secrets or database binding, the app returns a generic `503` and does not authenticate anyone.

GitHub Actions runs formatting, lint, types, tests (including a local Python Worker + D1 round trip with a synthetic identity provider), frontend asset checks, and a package build. Production deployment is a manual workflow dispatch from `main`; normal pushes never deploy. The job requires this commit to still be the latest `main`, verifies the current production Worker is already fail-closed, applies all D1 migrations, completes the legacy-owner backfill, deploys, and repeats the unauthenticated-request check. It runs in the `production` GitHub environment, so deployment history appears on the repository's Deployments page with the production URL.

For CI deployment, add repository secrets:

- `CLOUDFLARE_API_TOKEN` with Workers Scripts edit and D1 edit permissions for this account.
- `SESSION_SECRET` with a long random value.
- `SESSION_ENCRYPTION_KEY` with a base64-encoded 32-byte value.

Add repository variables:

- `CLOUDFLARE_ACCOUNT_ID` set to the Cloudflare account ID.
- `PRODUCTION_WORKER_URL` set to the Worker origin.
- `LEGACY_OWNER_USER_ID` set to the provider UUID that owns contacts created before per-user ownership.

Generate a new encryption key with:

```sh
python -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
```

Rotating `SESSION_ENCRYPTION_KEY` invalidates existing encrypted provider tokens, so users must sign in again. Rotating `SESSION_SECRET` invalidates browser session cookies.

The public repository's `main` branch ruleset requires pull requests, resolved review conversations, and the `checks` status; it also blocks force pushes and branch deletion. Production deployment only runs through a manual workflow dispatch from `main` after checks pass.

## Community and security

Moxy Contacts is licensed under MIT. See [CONTRIBUTING.md](CONTRIBUTING.md) for
development and pull request guidance, [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
for participation expectations, and [SECURITY.md](SECURITY.md) for private
vulnerability reporting. Use synthetic data in all public issues, pull requests,
fixtures, screenshots, and logs.

## Checks

```sh
npm run check
uv run ruff format --check
uv run ruff check
uv run mypy
uv run pytest
uv build
```

The integration test runs the actual local Cloudflare Python Worker runtime against an isolated local D1 database and a synthetic local identity-provider server. It exercises sign-in, encrypted sessions, imports, edits, exports, and backups. All example accounts, credentials, and contact data are synthetic; never add real contacts or identity-provider credentials to this repository.
