---
name: dns-changes
description: Use before you change a DNS record with zoneedit-mcp, and when a call fails, latches or returns outcome unknown.
---

# DNS changes with zoneedit-mcp

This skill covers only what the zoneedit-mcp tools do. Who may approve a change is decided by the operator, not here.

## Safe change routine

1. `zoneedit_domains` lists the account's domains. With one domain, leave `domain` empty. With several, pass one, or the call is refused with `domain_required`.
2. `zoneedit_records` with `domain` and optionally `host`. Check that `complete` is true and that the rows you need have `pending` false. A row with `pending` true is queued or revoked and is not published. Zero records read is not proof the zone is empty.
3. `zoneedit_schema` with `domain` and `record_type`, for example `TXT`. It lists the fields, which are `required` and `disabled`, and the select options. Skip it for a plain `A` or `CNAME`. Without `record_type` it reads every type and takes about 65 s, so always pass `record_type`.
4. Preview. Call the write tool without `confirmed`. It logs in once, reads the panel, saves nothing and returns `before` and `after`. A delete preview opens no form.
5. Get the operator's approval of that exact preview. Then repeat the same call with `confirmed` true. An approval covers that one change only.
6. Read the result. `ok` true means the panel re-read showed the change. `differences` is present when it did not. `dns_readback` and `dns_matches` are extra evidence and never change `ok`.
7. Read the zone again with `zoneedit_records` if anything looks odd.

Each call that reads the panel logs in once, previews included. Do not loop calls.

## Naming a row

Update and delete act only on a row read in the same call. Name the row by `expect_content`, its exact current content with no normalising, or by `expect_hash` from `zoneedit_records`, or by both. An `MX` row's content starts with its priority, such as `10 mail.example.net.`. A `TXT` record added at `_dmarc` is listed under the type `DMARC`, so name that type to change or delete it.

- `content_mismatch`: the row differs from what you named. Read the rows again.
- `ambiguous`: two rows match. Name one by `expect_hash`.
- `no_change`: the update would leave the row as it is. Nothing to do.
- `not_found` or `bad_hash`: read the rows again and name the row from that read.

## Outcome unknown, differences and the replace prompt

- `outcome` `unknown` (with `message`) means the failure came after the final Save or Delete click. The change may have landed. Read the zone with `zoneedit_records` before any retry. Never retry blind.
- `differences` on a confirmed result means the re-read did not show exactly the change, for example `another row vanished`. Read the zone and report the differences to the operator.
- `replace_prompt_shown` as a refusal means the panel wanted to confirm a replace before the Save click. Nothing was saved. The tool never clicks Confirm. If the prompt shows after the Save click, the result is `outcome` `unknown` instead.

## Login failures

The server makes one login attempt per call. `zoneedit_selftest` returns the name in `error_type`. Every other tool raises `<tool> failed: <name>` and spells four of them differently. Both spellings are below, `zoneedit_selftest` first.

- `login_failed` or `LoginFailed`: stop. Report to the operator before any further login.
- `password_reset_required` from any tool: the panel forces a password change. Nothing latches. The operator changes the password by hand and updates the vault. The next call logs in again.
- `second_factor_required` or `SecondFactorRequired`: no usable seed is in the vault. Do not retry the login.
- `second_factor_rejected` or `SecondFactorRejected`: the one submitted code was refused. Stop and report. Check `zoneedit_2fa_status`, where `seed` should read `present`.
- `login_latched` or `LoginLatched`: a login or code failure in the last 900 s blocks new logins. `zoneedit_2fa_status` shows `latch_seconds_left`. Wait it out, or clear the latch with `zoneedit_2fa_latch_clear`, and only after the operator agrees. Its preview does not log in.

A repeated failed login can lock the panel account, so never loop a failed login.

## Runs that stop

- `RunBusy`: another run held the one browser for 170 s. Wait, then try once.
- `RunDeadlineExceeded`: a run took more than 150 s and its browser was killed. It is never a credential failure. On a read or a preview, wait, then try once. A confirmed write returns it as `outcome` `unknown`, so the change may have landed. Read the zone with `zoneedit_records` first and never resend blind.
- An error that ends in `No login was sent`, or `login_sent` false from `zoneedit_selftest`: the browser or the login page did not open in time, mostly because the server's machine was busy with a backup. No login was spent. Try again later, not at once.

## Refusal codes, grouped by what to do next

Every refusal means nothing was changed. A confirmed write that fails with an error text and no result is not a refusal: the last click may have landed, so read the zone before any retry.

- **Fix the input** and read the names from `zoneedit_schema`: `bad_domain`, `unknown_domain` (with `domains`), `domain_required`, `unknown_record_type` (with `types`), `bad_type`, `bad_host` (a bare label, or `@` for the apex), `empty_content`, `missing_field` (with `missing`), `bad_field`, `unknown_field`, `field_disabled`, `bad_option`, `bad_ttl`, `bad_prio`, `bad_caa`.
- **Read the row again** and name it afresh: `not_found`, `content_mismatch`, `ambiguous`, `bad_hash`, `no_change`.
- **Read the zone, then try once**: `incomplete_read`, `schema_unavailable`, `step_failed` (with `step`, which failed before the final click). `bulk_save_on_or_unknown` means the panel's bulk save mode is on or unreadable. The operator switches it off in the panel.
- **Do not force**: `cname_conflict` and `replace_prompt_shown`. For a CNAME, pick another host or remove the other record first, then try again.

## Apex, NS, SOA, DYN and CNAME

- The apex `A`, `NS` and `SOA` rows steer the whole zone. A wrong write can take every record offline. Preview them and confirm only on the operator's word.
- A `DYN` row belongs to an update client, which can overwrite a hand edit. Preview it first.
- A `CNAME` cannot sit beside any other record at the same host, in either direction. A conflicting write is refused with `cname_conflict`.
