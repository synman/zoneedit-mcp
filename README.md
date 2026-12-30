# zoneedit-mcp

MCP server for the DNS records of the domains on one ZoneEdit account, read and changed through the ZoneEdit
control panel (cp.zoneedit.com) in a headless Chrome driven by Patchright. Only the panel login is configured:
the domains, record types, form fields, option lists, TTL labels, editor settings and name servers are read
from the account on every call. Streamable HTTP,
bearer-gated.

## Documentation

| Document | For |
|----------|-----|
| This README | What the server is, the tools, the environment, deploy and the redeploy runbook. |
| [Operator's guide](docs/operators-guide.md) | Reading and changing records safely, step by step. |
| [Install guide](docs/install-guide.md) | Prerequisites, vault entries, the stdio and HTTP runs, and the install check. |
| [Troubleshooting](docs/troubleshooting.md) | Symptom, cause and action for every refusal, login fault and run fault. |
| [Glossary](docs/glossary.md) | The terms used above. |
| `AGENTS.md` | Guardrails for coding agents working in this repo. |
| [LICENSE](LICENSE) | DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE, version 2 (WTFPL). |

**Update the guides when** a tool, an argument, a refusal code, a dependency, an environment variable or a vault entry changes. The same commit that changes the code changes the guide.

## Where it runs

- **Container** `zoneedit-mcp` on a NAS, deploy directory `/srv/zoneedit-mcp`, published on the NAS loopback `127.0.0.1:8768` only (layout and build in [Deploy](#deploy)).
- **Clients** reach it at `https://zoneedit.example.net/mcp`: a LAN-only reverse-proxy rule on 443 in front of the loopback port, and a LAN DNS name `zoneedit.example.net` pointing at the NAS. An MCP client registers it as an `http` server whose header helper supplies the bearer, so no agent handles the shared token.
- **Auth:** every `tools/call` needs the shared admin bearer token. `initialize` and `tools/list` need no token and return only names, descriptions and the server version. Prove the gate with a tokenless `tools/call`, never with `tools/list`.
- **Proven live (2026-11-01 and 2026-11-02):** login with the Authenticator code page, the three-page read, `zoneedit_domains`, `zoneedit_schema` (31 types), and write PREVIEWS of A, AAAA, TXT, MX, CAA, SRV, URL, DMARC, PARK and SSHFP against the live schema (nothing saved). **Proven live on version 1.1.1:** a TXT add and its delete, and a CNAME add and delete. **Proven live on version 1.9.2 (2026-11-03):** a TXT test record added, updated, added a second time beside the first (the panel keeps both rows, so an add does not replace) and deleted twice. Every step was verified by the panel re-read and both name servers matched. The zone held 27 records before and after, and the other rows kept their `hash`. **Proven live on version 1.12.2 (2026-12-29):** an apex MX add and two apex MX deletes, read back on both name servers. That version called the good MX add different, because the panel shows an MX row as priority and server. 1.12.3 compares it in that form. **Proven live on version 1.12.3 (2026-12-29):** an apex TXT update beside two other apex TXT rows, and a TXT add at `_dmarc`, both read back on both name servers. That version called both good writes different: it expected one row per type and host, and the panel lists the `_dmarc` row under its own type `DMARC`. 1.12.4 judges only the row it wrote and takes that type. **Not proven live:** a confirmed write of the apex A, NS, SOA or DYN, a confirmed MX update, a confirmed write of any other record type, the panel's replace prompt, and an `outcome: unknown` after a failed final click.
- **Running version:** the repo can be ahead of the deployed container. Read the container's version with an `initialize` request (`serverInfo.version`) and compare it with `__version__` before judging what is live.

## Tools

| Tool | Title | What it does |
|------|-------|--------------|
| `zoneedit_records` | ZoneEdit Records | Reads every DNS page and returns the records. Optional `host` filter (`@` for the apex). Returns coverage fields: `read`, `panel_total`, `pages_read`, `pages_expected`, `complete`, `matched`, and a `warning` when the read is incomplete or empty. |
| `zoneedit_selftest` | ZoneEdit Self-Test | Logs in once (answering the second factor from the TOTP seed when asked) and reads DNS page 1. Returns `login`, `dns_page`, `panel_total`, `pages`, `bulk_save_off`, `second_factor` (`answered` when the code page was met, `not_asked` for a password-only login, `unknown`) and `seed` (`present` or `absent` after an answered code page, else `not_read`), or `{ok: false, error_type}`. `error_type` is `second_factor_required` (no usable seed), `second_factor_rejected` (the code page still shows after the one submit), `login_latched` (a failure in the last 900 s blocks new attempts), `password_reset_required` (the login passed and the panel forces a password change), `login_failed`, `RunDeadlineExceeded`, `RunBusy`, or a type name. `login_sent: false` beside it means the run stopped before any login went out. |
| `zoneedit_domains` | ZoneEdit Domains | Lists the account's domains from the panel's domain list: `domains`, `default` (set only when the account has exactly one), `count`, `total` and `complete` (the list holds all of the "out of N total"). |
| `zoneedit_schema` | ZoneEdit Record Schema | Reads one domain's record types from the add form, each with its fields (`name`, `label`, `kind`, `required`, `disabled`, `placeholder`, select `options`), plus `ttl_options`, the editor `settings` and an `unsettled` list. Takes `domain` and an optional `record_type`. Selects types and reads the form, never submits. About 65 s for all 31 types, a few seconds for one. Refusals: `bad_domain`, `unknown_domain`, `domain_required`, `unknown_record_type`. |
| `zoneedit_get_skill` | ZoneEdit Get Skill | Reads the skill this server serves, `dns-changes`, the safe change routine and the refusal codes. With no `name` it lists the served skills; any name it does not serve is refused (`unknown_skill`). Read-only, never touches ZoneEdit. The client may load the skill itself, or read `skill://dns-changes/SKILL.md`. |
| `zoneedit_2fa_status` | ZoneEdit 2FA Status | Reports the second-factor state without logging in and without a browser: `seed` (`present`, `absent` or `invalid`, by name only), `last_second_factor`, `latch_seconds_left`, `last_submitted_step`, `step_seconds_left`, `epoch`. Never the seed or a code. |

The six read tools are read-only (`readOnlyHint: true`). `zoneedit_records` also takes an optional `domain` that must be on the account's list. With an empty `domain` the account's only domain is used. The state they report lives in the server process and is cleared by a container restart.

### Write tools

| Tool | Title | What it does |
|------|-------|--------------|
| `zoneedit_record_add` | ZoneEdit Add Record | Adds one record of any type `zoneedit_schema` lists. The apex A, NS and SOA steer the whole zone and DYN rows belong to update clients, so the tool text says to preview those first. Adds a further row beside any of the same host and type, such as a second `MX` or `TXT`. Refuses on any CNAME conflict. |
| `zoneedit_record_update` | ZoneEdit Update Record | Changes one row read in the same call, identified by exact `expect_content` and/or `expect_hash`. |
| `zoneedit_record_delete` | ZoneEdit Delete Record | Deletes one row read in the same call, matched by host, type and exact `expect_content` and/or `expect_hash`. |
| `zoneedit_2fa_latch_clear` | ZoneEdit Clear Login Latch | Clears the 900 s login latch so the next login may run. Previews the seconds left unless `confirmed=true`. Touches no panel and no DNS. Clear it only after the cause of the failure is checked, because a repeated failed login can lock the panel account. |

**Where the guard lives.** Mutations are guarded by the tool text, the annotations and the `confirmed` write guard, never by refusing a record type or host. `zoneedit_record_update` and `zoneedit_record_delete` declare `destructiveHint: true`. The apex A, NS and SOA steer the whole zone and a DYN row is kept fresh by update clients, so each write tool's text says to preview those first and confirm only on the operator's word. No refusal depends on a policy about a record type or host. The refusal codes are of four kinds: input checks (`bad_type` for a type the live schema does not list, `bad_host` for a label that is not a valid host name, `empty_content`, `bad_ttl`, `bad_prio`, `bad_caa`, `bad_field`, `unknown_field`, `field_disabled`, `bad_option`, `missing_field`, `bad_domain`, `unknown_domain`, `domain_required`), row matching (`not_found`, `content_mismatch`, `ambiguous`, `bad_hash`, `no_change`), panel state (`schema_unavailable`, `incomplete_read`, `bulk_save_on_or_unknown`, `step_failed`), and the two that keep the panel from replacing a row (`cname_conflict`, `replace_prompt_shown`).

Parameters: `domain` (a domain of the account, see `zoneedit_domains`; empty uses the account's only domain and is refused with `domain_required` when there are several), `type` (any record type from `zoneedit_schema`), `host` (bare label, `@` for the apex; a type whose schema marks the host optional, such as DMARC, takes `""` or `@` for an empty host), `expect_content` and/or `expect_hash` (update and delete: the row's current content or `hash` from `zoneedit_records`, matched exactly), `new_content` and `new_ttl`/`new_prio` (update only), `content` (for CAA the panel string `<flag> <tag> <provider>`; otherwise the value of the `content` field), `ttl` (a panel TTL label such as `1 hour`), `prio`, `fields` (any other form field by its schema name, for example `proto`, `weight`, `port`, `policy`, `https`; select values take an option's text or the part before ` - `; a checkbox takes true or false), and `confirmed` (default `false`). A disabled form field accepts only the panel's own default.

Every write previews unless `confirmed=true`. A record write's preview logs in and reads the panel and changes
nothing. The latch clear's preview does not log in and only reports the seconds left. A confirmed write re-reads every panel page, and `ok` is true only when that re-read shows
the change. Refusal codes: `bad_type`, `bad_host`, `empty_content`, `bad_caa`,
`bad_prio`, `cname_conflict`, `not_found`, `content_mismatch`, `ambiguous`,
`no_change`, `incomplete_read`, `bulk_save_on_or_unknown`, `bad_domain`, `unknown_domain`, `domain_required`, `schema_unavailable`, `bad_field`, `unknown_field`, `field_disabled`, `bad_option`, `bad_ttl`, `missing_field` (with the names), `bad_hash`, `step_failed` (with the step, before the final click). A visible Confirm
button in the panel stops the run (`replace_prompt_shown`).

DNS read-back (`dns_readback`, `dns_matches`) queries the zone's own name servers (the apex NS rows of the editor, else `dig +short NS`)
with the system `dig` (`/usr/bin/dig` on macOS). It is informative and never changes `ok`. Without
`dig` the write still verifies and `dns_readback` is `{"error": "dig_unavailable"}`.

### Behaviour notes

- A write that fails after the final Save or Delete click returns `outcome: "unknown"` (with `message` and `error_type`); read the zone before retrying.
- A confirmed write is verified by a panel re-read: the row set must show exactly the change (one new row and no other row lost for an add, the target gone and nothing else lost for a delete, nothing else lost and one row of that type and host for an update), no pending row, and the requested content and TTL where the type has them.
- A preview reads the type's form from the panel (it clicks the add button and selects the type, and submits nothing).
- Records carry `pending: true` when shown as queued, queued for deletion or revoked; a pending match never verifies a write.
- `selftest` `bulk_save_off` is read live from the checked state of `#editor_bulk_save_mode`, never from its static `value` attribute.
- Every browser run has a deadline. One run at a time holds the browser; a caller waits up to 170 s for it (`RunBusy` after that). A run still going at 150 s has its browser processes killed and raises `RunDeadlineExceeded`, which is never a credential failure. A run that stops before its login says `No login was sent` in its error, so a new try spends no login. A confirmed write cut by the deadline returns `outcome: "unknown"`: read the zone before retrying.
- The browser user agent is taken from the installed Chrome (`user_agent_for`), never `HeadlessChrome`.
- The login latch (`LoginLatched`, 900 s) is in process memory. `zoneedit_2fa_status` shows it and `zoneedit_2fa_latch_clear` clears it.

## Dependencies

What the server needs to run. `tests/test_dependencies_declared.py` fails when a module imports a
package this table does not name.

| Dependency | Why |
|---|---|
| Python 3.11 or newer | The runtime. |
| `mcp` (2.4 or newer, below 3) | The MCP server framework (SDK v2, `MCPServer`, spec 2026-07-28 and 2025 clients). Its HTTP stack brings `pydantic` and `uvicorn`, which the server also imports. |
| `patchright` | Drives the browser. |
| Google Chrome stable | The browser `patchright` runs headless, with `channel="chrome"`. |
| `dig` from the DNS utilities (optional) | Reads the zone's own name servers after a write. Without it the write still verifies and the readback reports `dig_unavailable`. |
| `pyyaml` (imported as `yaml`) | Reads the front matter of the served skill files. Installed with `mcp[skills]`, which the server declares. |
| A vault CLI | Any script that runs as `python <cli> get <entry>` and prints the value, raw or as JSON. `ZONEEDIT_SECRETS_CLI` names it. A CLI that needs `cryptography` needs it in the same environment. |
| A ZoneEdit account | The control panel the server signs in to. |

## Environment

| Variable | Purpose |
|----------|---------|
| `ZONEEDIT_BEARER_SHA256` | SHA-256 hex of the shared admin bearer token. Required over HTTP; unset or malformed refuses every token. |
| `ZONEEDIT_TRANSPORT` | `http` (default) or `stdio`. Only an explicit `stdio` skips the bearer gate. |
| `ZONEEDIT_BIND_HOST` | Bind address, default `127.0.0.1`. |
| `ZONEEDIT_PORT` | Bind port, default `8768`. |
| `ZONEEDIT_ALLOWED_HOSTS` | Comma-separated extra Host names accepted behind an ingress. |
| `ZONEEDIT_SECRETS_CLI` | Path to a vault CLI script used to read the panel credentials. The server runs `python <cli> get <entry>` and reads the value from stdout, raw or as JSON. In the container compose sets it to `/opt/vault-cli/services/secrets.py`. |
| `ZONEEDIT_CHROME_ARGS` | Extra Chromium flags, whitespace-split, read at call time. Compose sets `--no-sandbox --disable-dev-shm-usage`. |
| `ZONEEDIT_LOG_LEVEL` | Log level at start: `DEBUG`, `INFO` (default) or `WARNING`. |
| `ZONEEDIT_LOG_SWITCH` | The file that changes the level while the server runs, default `~/.config/log-switch/zoneedit`. Compose sets `/tmp/log-switch`. See [Logs](#logs). |
| `ZONEEDIT_ADMIN_DEPLOY_DIR`, `ZONEEDIT_ADMIN_SSH_ENTRY` | For `deploy/zoneedit_admin.py` only (run on the machine that holds the main vault): the NAS deploy directory and the vault entry holding the NAS `ssh_cmd`. For this deployment `/srv/zoneedit-mcp/deploy` and `nas-ssh`; `ZONEEDIT_SECRETS_CLI` there is the main vault's `secrets.py`. |

The panel credentials are the vault entries `zoneedit-panel-username` and
`zoneedit-panel-password`. The panel's TOTP seed is the vault entry
`zoneedit-panel-totp-seed` (raw text, or a JSON object with a `seed` or `value` field). All three are
read in-process at call time and never returned. The seed is plain RFC 6238, so no Google app or account is needed.
Setup end to end is in the [install guide](docs/install-guide.md#2a-set-up-the-second-factor-totp). The seed and each six-digit code are never a tool
argument, logged, returned or echoed. The ZoneEdit code page was met and answered live on 2026-11-02:
`zoneedit_selftest` reported `second_factor: answered` and `seed: present`. A live selftest shows that state every time.

## Logs

The server writes every line to standard error, so in Docker `docker logs zoneedit-mcp` shows them. From the log alone you
can tell what it did: one line per tool call with its name, outcome and time, and lines for each vault read, login, browser
run, record read, write and `dig` query.

No line holds a login, a code, a token, a url, a domain, a host, a record's content or a page's text. A line names a step, a
count, a time, an outcome, a refusal code, an error type or a vault entry.

Write a level into the switch file and the next request follows it. Delete the file and the start level is back. Nothing restarts:

```bash
docker exec zoneedit-mcp sh -c 'echo DEBUG > "$ZONEEDIT_LOG_SWITCH"'     # more detail: each page step
docker exec zoneedit-mcp sh -c 'rm "$ZONEEDIT_LOG_SWITCH"'               # back to the start level
```

A raised level ends by itself 60 minutes after the file was written, or at `DEBUG until=2030-01-01T12:00:00Z`. A bare level
moves this server only. `DEBUG zoneedit_mcp.writes` moves one module. A line that names a library is refused: its detail can
hold headers, urls and an error's text. In the container the file sits in `/tmp`, so a new container starts without it.

No log grows for ever. The server opens no log file. The `logging:` block in `deploy/compose.yaml` holds the container's log:
one file is at most 10 MB, 3 files are kept, and rotated files are compressed, at DEBUG too. That Docker driver has no age
limit, so the size and the count are the bound.

## Layout

- `zoneedit_gate.py`: bearer gate (fail closed).
- `zoneedit_vault.py`: vault read through the CLI, errors name the key only.
- `zoneedit_panel.py`: pure HTML parsing of panel pages (stdlib only).
- `zoneedit_totp.py`: RFC 6238 codes and the seconds left in a step (pure, stdlib only).
- `zoneedit_session.py`: the only Patchright importer; login, the one second-factor answer, the failure latch, pagination, the domain list and domain open (`read_domains`, `open_domain`), the schema reads (`schema_open`, `read_schema`), browser lifecycle, the run deadline and the kill of a stuck run's browser processes.
- `zoneedit_tools.py`: `records`, `domains`, `schema`, `selftest`, `twofa_status`, `twofa_latch_clear` and the three write wrappers as plain functions over a runner.
- `zoneedit_writes.py`: write plan rules (pure), panel page actions, re-read verification and DNS read-back.
- `zoneedit_skills.py`: the served skills in `skills/`, looked up by name in the folder listing; `skills/dns-changes/SKILL.md` is the skill.
- `zoneedit_log_switch.py`: the log level switch, copied whole from its source and never changed here. `start_logging` in `zoneedit_gate.py` is the only logging setup.
- `zoneedit_server.py`: MCPServer assembly, tool registration, HTTP and stdio startup.
- `deploy/verify_endpoint.py`: tokenless liveness check of a mount (bare GET 405, `serverInfo`, tool count, gate refusal). `tests/test_verify_endpoint.py` pins its constants to the server.
- `tests/test_conformity.py`: conformity check on the tool list a client receives (`list_tools()`). Parameters are documented in the schema, not the docstring.
- `tests/real_browser.py`: the shared offline real-Chrome fixtures. `tests/test_schema_dom.py` runs the domain and schema reads against a synthetic editor page whose type forms re-render after a delay. Each page runs on its own clock, so the shipped waits for the live panel keep their real values and take no real time.
- `tests/test_clickpaths.py`: the shipped add, update, delete and pagination steps against the synthetic test pages in a real headless Chrome with the network off. Small scripts in `tests/fixtures/*.html` stand in for the panel's own JavaScript. It also pins the three shipped waits and drives a panel that answers just inside each of them. One strict `xfail` records that the add button scan takes the last match.
- `tests/test_dynamic_writes_dom.py`: schema-driven add and update through a real offline Chrome against `tests/fixtures/write_model.html`.
- `tests/test_logging.py`: the switch on a running server, a line for each thing the server does, and planted secrets and record values that must reach no line at DEBUG.
- `tests/test_logging_conformity.py`: the logging rules held on the whole repository and through a real MCP client. `tests/log_reader.py`, `log_checks.py` and `log_bounds.py` are whole copies from a shared testing kit, never edited here.
- `tests/test_dependencies.py`: `pyproject.toml`, the imports and the Dependencies section agree.
- `tests/test_no_zone_in_code.py`: keeps the zone name and the DNS editor URL out of the serving modules.
- `tests/test_session_hardening.py`, `tests/test_totp.py`, `tests/test_2fa_tools.py`: the run deadline and kill, the login and second factor, and the second-factor tools, all offline with fakes.

## Running

```
cd <path to this repo>
PYTHONDONTWRITEBYTECODE=1 python3 -m pytest -q   # python3 must be 3.11 or newer
```

The tests use the synthetic pages in `tests/fixtures/` (invented data on example.com, written for the tests) and fake runners. They need no network and
no vault. Three files start a real Chrome (channel `chrome`, headless, every request aborted except the
synthetic pages): `tests/test_clickpaths.py`, `tests/test_schema_dom.py` and `tests/test_dynamic_writes_dom.py`.
They skip themselves when Chrome cannot launch in three tries. The suite runs in parallel by default on at most 4 workers (`-n auto --maxprocesses 4 --dist worksteal` in `pyproject.toml`, needs `pytest-xdist` and `pytest-timeout`, both in the `test` extra). A test that hangs fails after 120 seconds. The full run takes about 17 seconds that way, and about 49 seconds with `-n 0` (660 passed, 1 xfailed, measured 2026-12-30 in parallel). For the fast offline run add
`--ignore=tests/test_clickpaths.py --ignore=tests/test_schema_dom.py --ignore=tests/test_dynamic_writes_dom.py`
(542 tests, about 11 seconds, measured 2026-12-24).

To serve over HTTP:

```
ZONEEDIT_BEARER_SHA256=<sha256 of the token> ZONEEDIT_SECRETS_CLI=<path to secrets.py> \
  python3 zoneedit_server.py   # 3.11 or newer; the panel login needs Patchright and Chrome installed
```

## Versioning

The version of record is `__version__` in `zoneedit_server.py`, plain semver `MAJOR.MINOR.PATCH`, and `pyproject.toml` carries the same string. `build_server` passes it to `MCPServer(version=...)`, so `initialize` reports it as `serverInfo.version` (the SDK would otherwise report its own version). It is never derived from a library or package metadata.

- **Bump with every change to a serving module** (the modules the Dockerfile copies into the image). New tool or new behaviour is MINOR, a fix is PATCH, a removed or renamed tool or a changed parameter or return shape is MAJOR. The owner judges each step. A docs-, test- or deploy-file-only change needs no bump.
- **Gate:** `hooks/version_bump_gate.py` is a repo-local pre-commit hook that blocks a commit staging a serving file while `__version__` is unchanged against HEAD. Install it once per clone with `python3 hooks/version_bump_gate.py --install`.
- **Commit subject ends with the version**, for example `Add update proof, 1.1.0`. There is no changelog; the commit is the version of record. The one tag, `v1.9.3-last-mcp-sdk-v1`, marks the last commit that runs on mcp 1.x. A push needs no operator word; the pusher owns its floor: commit gate passed, green tip, fast-forward, reviewed SHA.
- **Read the running version back after every deploy:** POST an `initialize` to the container (loopback on the NAS) and check `serverInfo.version` equals `__version__` at the deployed commit. The image is `zoneedit-mcp:latest` in the Shipyard registry named by SHIPYARD_REGISTRY in site.vars.

## Deploy

Files under `deploy/` and the root `Dockerfile` and `.dockerignore`. They hold no secret, and the
container publishes loopback only (`127.0.0.1:8768`).

- **Image (registry flow):** the image is built off the Docker host and pushed to the Shipyard registry named by
  SHIPYARD_REGISTRY in site.vars, as `zoneedit-mcp`, under a dated release tag `YYYY-MM-DD-HH_MM_SS`; `latest` moves
  to it only after the push. Until this host's node keeps a Shipyard `deploy.env` for the image (the REQUIRED keys of
  the Shipyard tool's `shipyard/settings.py`, plus `IMAGE_1_NAME=zoneedit-mcp`, `IMAGE_1_DOCKERFILE=Dockerfile`,
  `IMAGE_1_CONTEXT=.` and `IMAGE_1_CONTAINERS=zoneedit-mcp`), a release is the Shipyard README's First release of a
  container, step 3, run off the host from a committed ref, with `zoneedit-mcp` as its source label. With that file, `python -m shipyard.release <deploy.env>`
  does the same and watches the roll. Compose never builds on the NAS: `deploy/compose.yaml` has no `build:` block.
  Watchtower on the NAS polls every 60 s, so it rolls the container onto a new `latest` within about a minute. The
  image installs `dnsutils` (for `dig`) and Google Chrome (`patchright install --with-deps chrome`), and runs as uid
  10001 inside the image.
- **First start:** copy the repo's `deploy/site.vars.example` to `site.vars` in the deploy directory and fill it in, then
  `docker compose --env-file ./site.vars -f compose.yaml pull` and `docker compose --env-file ./site.vars -f compose.yaml up -d`.
- **NAS layout:** the host needs no module and no Dockerfile: the image holds them. `compose.yaml`,
  `site.vars`, `zoneedit-mcp.env`, `vault/` and `vault-cli/` live in the deploy directory, written
  `/srv/zoneedit-mcp/deploy` below (use your host's path). `ZONEEDIT_ADMIN_DEPLOY_DIR` is
  that `deploy` path, so `vault sync` writes `deploy/vault/`, which compose mounts at `/vault` (the dedicated vault is `/vault/zoneedit-mcp.vault` beside its key file). `vault-cli/`
  must hold `services/secrets.py` and `services/vault_secrets/`, because compose mounts it at
  `/opt/vault-cli` and reads `/opt/vault-cli/services/secrets.py`.
- **Env file:** `deploy/zoneedit-mcp.env` (mode 0600) holds `ZONEEDIT_BEARER_SHA256=<sha256 of the shared
  token>`. Never the token itself.
- **Vault sync:** `deploy/zoneedit_admin.py vault sync` rebuilds the NAS vault in `vault/` with only the
  three entries (`zoneedit-panel-username`, `zoneedit-panel-password`, `zoneedit-panel-totp-seed`), values passed over stdin.
  Sync prints only the three key names. It depends only on the main vault and the NAS deploy directory and
  does not check the container, which does not exist on a fresh deploy until compose has started it.
  Run `vault status` after the container starts; that is the only command that needs the container
  (`docker exec`). Requires `ZONEEDIT_SECRETS_CLI`, `ZONEEDIT_ADMIN_DEPLOY_DIR` and
  `ZONEEDIT_ADMIN_SSH_ENTRY`.
- **Chrome args:** `ZONEEDIT_CHROME_ARGS` (whitespace-split, read at call time) is passed to Chromium.
  The compose file sets `--no-sandbox --disable-dev-shm-usage`. The container sets `shm_size: 512m`.

## Runbook: redeploy after a change to a serving module

**Scope.** Ship a change to the NAS container `zoneedit-mcp`. The serving modules are the ten `zoneedit_*.py` files the Dockerfile copies. A docs- or test-only change needs no redeploy. A serving-module or `Dockerfile` change needs a release (a `Dockerfile` change needs no version bump, so Verify 2 cannot show it took: rely on Verify 4). A `deploy/compose.yaml`, `zoneedit-mcp.env` or `site.vars` change needs no release but a recreate from the compose file. A release restarts the container within about a minute of `latest` moving: a restart cuts any tool call in flight, and a write cut after its final click ends `outcome: "unknown"`. Confirm no write is running before you move `latest` or recreate, and read the zone after the restart if one was.

**Preflight.**
1. Tests pass on the commit you mean to ship, `__version__` was bumped when a serving module changed (the bump gate enforces it), and the tree is clean.
2. Reach the NAS through the `nas-ssh` vault entry, one attempt (a failed attempt can lock the account, so make one attempt only): resolve its `ssh_cmd` inline, never print it. Every remote command needs `PATH=$PATH:/usr/local/bin` for `docker`.
3. Record the version a tokenless `initialize` reports, and the running image's dated tag as the rollback target: `docker image inspect -f '{{json .RepoDigests}}' $(docker inspect -f '{{.Image}}' zoneedit-mcp)` prints `<registry>/zoneedit-mcp@sha256:<digest>`; the dated tag is the one in `curl -s https://<registry>/v2/zoneedit-mcp/tags/list` whose `Docker-Content-Digest` header (`curl -sI -H 'Accept: application/vnd.oci.image.index.v1+json' https://<registry>/v2/zoneedit-mcp/manifests/<tag>`) equals that digest. Skip `latest`, which matches the same digest. If no dated tag matches, there is no rollback target: stop and report it.

**Procedure.**
1. If `deploy/compose.yaml` changed, copy it to the deploy directory first. Copying changes nothing that runs. After a release, Watchtower rolls the new image onto the container's old settings within about a minute, and it runs that way until the recreate in step 3, so recreate right after the roll. The roll is done when the running digest equals the released tag's (Verify 4); recreating before then can collide with Watchtower replacing the same container. Write it beside the old one and rename over it, `cd <deploy directory> && cat > .compose.yaml.new && mv -f .compose.yaml.new compose.yaml`, with the repo file on stdin, and compare `sha256sum` on both sides.
2. If a serving module or the `Dockerfile` changed, release the commit (see Image above).
3. If only the image changed, Watchtower's roll is the deploy: wait about a minute, then verify. If the compose file, `zoneedit-mcp.env` or `site.vars` changed, recreate from the compose file, after the release when there is one. Recreating from the compose file: the operator, at a terminal on the host, in the deploy directory, runs `docker compose --env-file ./site.vars -f compose.yaml pull` and then `docker compose --env-file ./site.vars -f compose.yaml up -d`. If another container shares this compose project, compose warns that it is an orphan: ignore the warning. Never pass `--remove-orphans`, which removes that other container, and never run `down`, which removes `zoneedit-mcp`. An agent session never runs a hand compose `up`: the Shipyard guard blocks it. Its route is `python -m shipyard.lifecycle deploy <host> <container>`, a preview until `--apply` is added. It passes `--env-file` from the `env_file` field of the container's row in Shipyard's `manifest.yaml`, so check that the preview line shows it before you add `--apply`. It pulls only an image the host lacks. A Watchtower roll is not a recreate from the compose file: it reuses the container's existing settings and changes only the image. Never kill a pull in progress.

**Verify (all of these before saying it worked).**
1. `docker ps --filter name=zoneedit-mcp` shows `Up`, published on `127.0.0.1:8768` only.
2. Read the version back: POST `initialize` to `http://127.0.0.1:8768/mcp` from the NAS (headers `Content-Type: application/json`, `Accept: application/json, text/event-stream`). `serverInfo.version` must equal `__version__` at the shipped commit.
3. A tokenless `tools/call` of `zoneedit_records` returns an `isError` result saying the call was refused and nothing ran.
4. After a release, the running image is the release: its RepoDigest (preflight step 3's first command) equals the `Docker-Content-Digest` of the dated tag you released. After a compose-only change, `docker inspect zoneedit-mcp` shows the changed setting instead.
5. Through the registered client, call `zoneedit_selftest` once: `login` ok, `panel_total` equal to the live count, `bulk_save_off` true. The container log then shows `tool=zoneedit_selftest principal=shared`.
6. From the repo on any LAN machine, run `python3 deploy/verify_endpoint.py`. It checks the public mount `https://zoneedit.example.net/mcp` with no bearer. Four lines must read `ok`: bare GET 405, `serverInfo` equal to `__version__`, 10 tools, tokenless call refused. A 404 means the proxy rule is gone and a 421 means a host mismatch. Pass a URL to check another mount.
7. On the machine that holds the main vault, from the repo, run `python3 deploy/zoneedit_admin.py vault status` (the three variables are in [Environment](#environment)): all three entries `on_nas` true and `matches` true.

**Failure branches.**
- Any Verify step fails (version, digest, a tokenless call not refused, a `verify_endpoint.py` line not `ok`, `bulk_save_off` false, a `panel_total` that differs from the panel): do not report done. Roll back, then report the failing step to the operator.
- Release build fails: read the Shipyard release output, or on the manual path the buildx and skopeo output, fix it in the repo and release again; never hand-edit files on the NAS.
- Container loops with `refusing to start the HTTP mount`: `zoneedit-mcp.env` lost its `ZONEEDIT_BEARER_SHA256`. Restore the line from the shared token's hash source without printing it, then recreate from the compose file (Procedure step 3).
- `selftest` returns `login_failed`: stop and do not retry. A repeated failed login can lock the panel account, and the failure latches new logins for 900 s. Run `vault status` (on the machine that holds the main vault, with the three `ZONEEDIT_*` variables from [Environment](#environment)): `on_nas` false means run `vault sync`; `matches` false means the main-vault credential changed, so run `vault sync`. Report to the operator before any further login.
- `selftest` returns `second_factor_required`: the login reached the code page but no usable seed is in the vault (`zoneedit-panel-totp-seed` missing or unreadable on the NAS). Run `vault status`; if the entry is absent, run `vault sync`. Do not retry the login. Report to the operator.
- `selftest` returns `second_factor_rejected`: the one TOTP submit did not pass the code page. Stop and do not retry; the seed may be wrong or the panel may have changed. The server latches new attempts for 900 s. Report to the operator before any further login.
- `selftest` returns `login_latched`: a login or second-factor failure happened in the last 900 s. Nothing reached the panel. Read the cause first with `zoneedit_2fa_status`. Wait out the latch, or clear it with `zoneedit_2fa_latch_clear` only after the operator agrees. A restart also clears it.
- `selftest` or a read returns `RunDeadlineExceeded` or `RunBusy`: the run exceeded 150 s and its browser was killed, or another run held the browser for 170 s. Nothing is a credential failure. After `RunBusy`, wait a minute and try once. After `RunDeadlineExceeded` with `No login was sent`, the machine was too busy to start the browser: try again when its load is down. Read the log line `browser started`: when it comes late or never, the machine was busy, for example with a nightly backup. A confirmed write that ends `outcome: "unknown"` needs a zone read before any retry.
- Roll back: if the compose file also changed, first copy the previous one back from git (`git show <previous commit>:deploy/compose.yaml`) the way Procedure step 1 copies. Then move `latest` back to the dated tag from preflight step 3, off the host: `skopeo copy --multi-arch all docker://<registry>/zoneedit-mcp:<previous label> docker://<registry>/zoneedit-mcp:latest`. Watchtower rolls the container back within about a minute. If the compose file changed, recreate after that roll (Procedure step 3), once Verify 4 shows the previous digest. The next release moves `latest` forward again. Rerun Verify against the previous release: the version in Verify 2 is the previous one, and Verify 4 compares against the previous tag.

**Done.** Verify 1 to 7 all pass, the running version is recorded in the tracker's receipt, and the change is committed and pushed (a push needs no operator word; the pusher owns its floor: commit gate passed, green tip, fast-forward, reviewed SHA).

**Update this section when** the Dockerfile COPY list, `deploy/compose.yaml`, the NAS directory layout, the proxy rule or the verification tools change. `tests/test_deploy.py` pins the Dockerfile and compose facts this section relies on.
