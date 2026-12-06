# Enroll guests HCMS cannot log in to through the hypervisor guest agent

* Status: accepted
* Deciders: the admin, Claude (with Tim)
* Date: 2026-12-05

## Context and Problem Statement

Onboarding the remaining guests left four that HCMS could not reach or enrol: a container whose Proxmox firewall only allowed SSH from the admin desktop, a container whose own nftables input policy dropped SSH from anywhere but two hosts, and two VMs (the DMZ reverse proxy and the Nextcloud VM) that HCMS had no login on.

## Decision

A guest that HCMS cannot log in to is enrolled by running HCMS's own `deploy/enroll-linux-host.sh` with `deploy/target/hcms-linux-collect` and HCMS's Linux public key as root through the Proxmox guest agent (files written with the agent's file-write call, then executed), and the staged files are removed afterwards. When SSH from HCMS times out, both the Proxmox guest firewall and the guest's own firewall are checked, and the HCMS node is added to the existing SSH rule in whichever one drops it, in its persistent config.

## Consequences

* Good, because no new account or password is created by hand and the result matches what HCMS enrols elsewhere (key-only user limited to the HCMS node, no pty, one sudo rule for the collect helper).
* Bad, because it depends on the guest agent being installed and on hypervisor root access.
* Tim reported that pibox already had a domain login named like the HCMS user, so there HCMS uses a separate local account for collection.
* Tim reported that two backed-up containers held a nested git repository inside a backed-up folder, which broke HCMS's change history; HCMS now skips nested repositories, and the four copies were removed from HCMS's own store.
* After this, all 24 devices had a first backup and a nightly slot; the baselines of the newly onboarded guests were waiting for approval.

## Standing rules

These apply to Grok, Dani and Tim. Recorded 2026-12-06 from this accepted ADR.

- SR-065 (Active): Enroll a guest HCMS cannot log in to with HCMS's own enroll script through the guest agent, then delete the staged files. Do not create the HCMS account by hand.
