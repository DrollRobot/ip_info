# ip_info -> python_repo_template migration plan

Written 2026-11-19, against python_repo_template @ 60486ea.

STATUS 2026-11-19: Phases 1-5 done on branch `migrate-to-template`, pinned to
template faa9ea4; all gates pass. Waiting on: detect-secrets audit, commit
approval (.local/next_commit.md). Deviations from the plan below:
- config.py renamed to constants.py instead of split (smaller, reviewable).
- Only db_path became a setting; timezone, timeouts and cache age stay
  constants. Follow-up: store UTC, display local time, drop the hardcoded
  America/New_York.
- scripts/migrate_keys.py moves keys only; the old DB (a cache) is not moved.
- One commit: tagging is part of the migration (user decision).

## Summary

Hand-write `.template.toml`, let `template_sync.py update` install the
template-owned files, hand-merge the shared files, then move ip_info onto the
config system. Blocker first: the template's config system allowed only
*required* secrets; all 14 ip_info provider keys are optional, so the template
needs optional secrets (Phase 0).

Verified on scratch copies (ip_info untouched):

- `template_sync.py new` made a reference ip_info project.
- `template_sync.py check` on a clone of ip_info plus `.template.toml`:
  `update` writes 34 template-owned files; 13 merge files need hand-merging
  (no shared history to 3-way merge against).

## Decisions

| # | Decision | Status |
|---|---|---|
| 1 | Optional secrets | DONE: template faa9ea4 on develop, pushed, CI green (no release) |
| 2 | Python version | DECIDED: 3.14.10 (3.15 support still shaky) |
| 3 | Existing keyring keys | DECIDED: one-time migration script |
| 4 | PR #17 (Dependabot) | DECIDED: close. The gh account in use lacks close permission; comment posted, user to close |
| 5 | Test tagging | DECIDED: in this migration, as its own commit |

## Phase 0 - Template: add optional secrets (blocker)

In python_repo_template; release, then ip_info pins that commit.

- `secret(help=..., required=False)` -> field type `str | None`, value `None`
  when not stored.
- `resolve.py` guard: still reject real defaults on secrets; allow only an
  optional secret's `None`.
- `secrets.py`: optional secret with no `<field>_secret_name` = not set ->
  `None` (today it raises).
- `cli.py`: `init` lets the user skip optional secrets; `show` prints
  "not set".
- Tests for every branch.

Rejected: forking `resolve.py`/`secrets.py` in ip_info via `[overrides]`. Ends
sync for the files most likely to get security fixes.

## Phase 1 - Adopt template sync (mechanical)

1. Branch `migrate-to-template`.
2. Split `src/ip_info/config.py` FIRST. It collides with the new `config/`
   package, which would shadow it and break every import:
   - `API_METADATA` -> `providers.py`
   - table/column constants -> `db/_schema.py`
   - user-tunable values -> `Settings` (Phase 3)
3. Add `.template.toml` (committed, so any clone can sync):
   - values: `project=ip_info`, `github_user=DrollRobot`, MIT, 2025, Python
     version (decision 2)
   - features on: mkdocs, config_system, secret_storage, keyring, ascii_only,
     security_policy, contributing_guide, license_mit
   - features off: keyvault, container_job, private_repo_deps,
     remote_disposable_scripts
4. `uv run ../python_repo_template/scripts/template_sync.py update .` -> writes
   the 34 managed files: `config/` package (minus schema.py), AGENTS.*.md,
   `.pre-commit-config.yaml`, issue templates, detect-secrets guard tests,
   `wait_for_ci.py`, config tests.
5. Copy seed files from a reference project: `src/ip_info/__main__.py`,
   `tests/__init__.py`. Keep ip_info's README, CHANGELOG, main.py.

## Phase 2 - Hand-merge shared files

Generate a fresh reference project (`template_sync.py new`) and use its copy
as the template side.

- `pyproject.toml`: add `platformdirs`, `tomlkit`, `detect-secrets`,
  `vulture`, `pre-commit-hooks`; drop `python-dotenv`; template markers, uv
  settings, `requires-python ~=X.Y.Z`; keep coverage floor 90. Keep `keyring`
  a required dependency (template makes it optional; it is ip_info's only
  backend, so an install without it can't read keys).
- `AGENTS.md`: template rules + ip_info Package Purpose; ".env" rule ->
  config-system rule.
- `.gitignore`, `.python-version`, `.claude/settings.json`,
  `CONTRIBUTING.md`, `mkdocs.yml`, 3 workflows, `dependabot.yml`,
  `tests/conftest.py` (keep `db_conn`), `test_unwanted_strings.py`,
  `test_ascii_only.py`.
- `uv lock`, then `detect-secrets scan --baseline .secrets.baseline`; user
  audits new entries.

## Phase 3 - Move ip_info onto the config system

1. `config/schema.py`:
   - `CREDENTIAL_BACKEND = "keyring"`
   - 14 optional secrets, one per provider (`abuseipdbcom_api_key`, ...)
   - options defaulting to today's values: `timezone` ("America/New_York"),
     `max_age_days` (90), `request_timeout` (10), `max_rate_limit_wait` (1),
     `db_path`
2. DB location: package folder (wiped on reinstall, may be read-only) ->
   `platformdirs.user_data_dir("ip_info")`, overridable by `db_path`.
3. `main.py`: `cli()` calls `load_settings(profile=args.profile)` once and
   passes settings down; add `--profile`; read the provider key from settings
   instead of `_get_api_key()`. Keyring is read once, not per worker thread.
4. Delete `keys.py`. Entry points: keep `ip_info`, `ipi`; drop
   `ip_info_keys`; add `ip-info-config`.
5. One-time `scripts/migrate_keys.py`: copy each key from the old layout
   (service `ip_info-<provider>`, user `default`) to the new one, verify,
   delete the old entry. Also move the old DB if found (it holds rate-limit
   counters for monthly quotas). Remove in a later release.

## Phase 4 - Tests

- Delete `test_keys.py`.
- `test_main.py`: replace `_get_api_key` patches with fake settings from
  `tests/_config_test_object.py`.
- New tests: key present / missing + provider requires a key (skipped) /
  missing + provider doesn't (called without a key); DB path default and
  override; migration script.
- ASCII: remove emoji from `_display_ip_info.py`, `_parse_clipboard.py`,
  README, docs, `test_format_ownership.py`; exempt `iso_country_codes.csv`.
- Tag every test `unit` / `integration` / `live` per AGENTS.TESTING.md
  (~30 files, own commit).
- Gates: pytest, mypy, ruff, pre-commit, `template_sync.py check .` clean.

## Phase 5 - Cleanup and release

- Delete all of `scripts/` (template dropped them all): `template_sync.py`
  replaces `compare_to_template.py`; `ip-info-config` replaces
  `setup_credentials.py`.
- Docs: install/usage/providers -> `ip-info-config init` / `set-secret`.
- CHANGELOG + version 2.0.0. Breaking: keys command gone; keyring layout, DB
  location and Python version change.

## Open PR at time of writing

- #17 build(deps): bump the python-deps group (Dependabot, 9 updates, no
  checks).
