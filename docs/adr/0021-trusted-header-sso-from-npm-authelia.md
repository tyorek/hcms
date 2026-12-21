# Trust the signed-in user from NPM + Authelia so one SSO sign-in opens HCMS

* Status: accepted
* Deciders: the admin, Claude
* Date: 2026-12-07

## Context and Problem Statement

The public HCMS name now sits behind Authelia two-factor SSO in NPM. The admin wants that sign-in to be the only one: after Authelia, HCMS should not ask again.

## Decision

`current_user` accepts a trusted header when a request carries no bearer token or session cookie. NPM's Authelia snippet sets `Remote-User` (overwriting anything the client sent) and the hcms proxy host also sends `X-HCMS-SSO-Secret`, a 64-hex shared secret. HCMS accepts the header only when the secret matches (constant-time compare, at least 32 characters) and the name is listed in `HCMS_SSO_USERS` (`name:role,...`). The account is created on first use with `auth_source = "sso"`, no password, and the listed role; a name that already belongs to a local or LDAP account is never taken over, and an `sso` account cannot use the password login. On that first request `GET /api/auth/me` issues the normal `hcms_session` cookie and writes an `auth.login` audit event with `auth_source: sso`, so the frontend needs no change and later calls use the cookie.

Settings: `HCMS_SSO_USERS`, `HCMS_SSO_PROXY_SECRET` or `HCMS_SSO_PROXY_SECRET_FILE` (live: `/etc/hcms/sso-proxy.secret`, root:hcms 640), `HCMS_SSO_USER_HEADER` (default `Remote-User`), `HCMS_SSO_SECRET_HEADER` (default `X-HCMS-SSO-Secret`). Off unless both users and a secret are set.

## Considered Options

* OIDC from Authelia: cleaner standard, but a login redirect flow in the frontend and an OIDC provider in Authelia; more than this needs for one user.
* Trust by source IP: uvicorn runs with `--proxy-headers`, so the peer address is rewritten before the app sees it.

## Consequences

* Anyone who can send requests with the secret can act as a listed user, so the secret stays only in /etc/hcms and NPM's root-only snippet.
* `tests/test_sso.py` (6 cases). Two existing failures (`test_winrm_ps_applies_overall_timeout`, `test_compliance_baseline_and_serial_upgrade`) fail the same without this change.
* Deployed 2026-12-07 by replacing `api.py` and `config.py` in the live release's site-packages on the HCMS container; backup `/root/hcms-before-claude-20261207-sso.tgz`. Not committed; committed with the next batch.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-11 from this accepted ADR (Grok workspace rescan; not yet reviewed by the admin).

- SR-070 (Active): The HCMS SSO proxy secret exists only in /etc/hcms/sso-proxy.secret and NPM's root-only snippet. Never put it in chat, git, the inventory or the workspace, and never edit NPM's database to change it.
