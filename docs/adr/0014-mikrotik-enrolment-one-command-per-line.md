# Enter MikroTik enrolment one command per line, and open each router's input chain as part of enrolment

* Status: accepted
* Deciders: the admin, Claude (with Tim)
* Date: 2026-12-05

## Context and Problem Statement

The first MikroTik backups failed on all four RouterOS devices (all on 7.24.7). On the switches SSH connected but the key was refused: the multi-line enrolment block in `deploy/phase3-device-accounts.md` had been pasted into the RouterOS terminal and its `:if`/`:local` group block failed, so the group was never created, the user add and key import then failed ("input does not match any value of group/user"), and only the key file was left. On the core router the account, group and key were fine, but SSH from the HCMS node timed out because the router's input chain accepted SSH only from the read-only agent host and dropped everything else. The key type was never the problem.

## Decision

Enrol a RouterOS device by entering the steps one command per line (group, then the user with a random password generated in a single-line `{ ... }` block and an `address=` limit to the HCMS node, then the key file and `/user ssh-keys import`), and check the result with `/user print`, `/user ssh-keys print` and `/user group print` before calling it done. Where the device filters its own input chain, an accept rule for SSH from the HCMS node to that device is part of enrolment, placed above the final drop.

## Consequences

* Good, because a failed step shows its error on its own line instead of silently skipping the rest of a block.
* Good, because the 0010 consequence ("a firewall rule is required from this node to each target") is now an explicit enrolment step.
* Bad, because enrolment is several pastes instead of one.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-06 from this accepted ADR.

- SR-062 (Active): Give RouterOS enrolment commands one per line (single-line `{ }` blocks are fine). Do not ask for multi-line `:if`/`:local` blocks to be pasted into a RouterOS terminal, and confirm the user, group and key with print commands afterwards.
- SR-063 (Active): Every HCMS target needs an inbound rule from the HCMS node on whatever filters that target (router input chain, Proxmox guest firewall, the guest's own nftables). Add it as part of enrolment and keep it in the device todo until it exists.
