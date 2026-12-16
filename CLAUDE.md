# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Ansible playbooks that remediate DISA STIG findings on six OS targets —
Alma Linux 9, Oracle Linux 8/9, and RHEL 8/9/10 — across two operating
contexts: `vlab` (flat lab network, VMs only) and `production` (multiple
VLANs, mixed laptop/workstation/server/VM). One shared role
(`roles/rhel_stig/`) handles all six OS targets; differences are expressed
as variables and `when:` conditionals, never as per-OS role copies.

## Commands

```bash
# Syntax / lint (always pass -i explicitly — no default inventory, two exist)
tools/scripts/ansible-playbook-logged --syntax-check -i inventory/vlab/inventory.ini playbooks/stig/apply-stig.yml
ansible-lint                                   # excludes tools/stig/ and tools/Evaluate-STIG/ (vendored content)

# Apply remediation
tools/scripts/ansible-playbook-logged -i inventory/production/inventory.ini playbooks/stig/apply-stig.yml --limit os_rhel10
tools/scripts/ansible-playbook-logged -i inventory/production/inventory.ini playbooks/stig/apply-stig.yml --limit "env_dev:&class_laptop"

# Report-only (no changes) — same role, everything must be check-mode-safe
tools/scripts/ansible-playbook-logged -i inventory/vlab/inventory.ini playbooks/stig/audit-stig.yml --check --diff

# Run only one control topic
tools/scripts/ansible-playbook-logged -i inventory/vlab/inventory.ini playbooks/stig/apply-stig.yml --tags audit

# Role tests (Molecule + Podman) — proves the role converges cleanly and is
# idempotent across all six platforms; it is NOT a STIG compliance check
cd roles/rhel_stig
~/.venv/bin/molecule test

# Real compliance evidence — DISA's Evaluate-STIG scanner against a live host
tools/scripts/ansible-playbook-logged -i inventory/vlab/inventory.ini playbooks/maintenance/install-powershell.yml --limit rhel9
tools/scripts/ansible-playbook-logged -i inventory/vlab/inventory.ini playbooks/stig/evaluate-stig.yml --limit rhel9
```

## Architecture

### Three-axis inventory model

Every host belongs to exactly one group on each of three independent axes,
and `group_vars` from all three merge onto the host automatically:

- `os_<name>` — alma, ol8, ol9, rhel8, rhel9, rhel10 → `group_vars/os_*.yml`
  (package manager, `os_family`, `os_stig_id` — control-set scope)
- `env_<name>` — vlab, dev, ... →
  `inventory/<vlab|production>/group_vars/env_*.yml` (subnets, NTP,
  syslog target — kept inside the inventory dir so values never leak
  across inventories)
- `class_<name>` — laptop/workstation/server/vm (production only; vlab is
  VMs-only so this axis is omitted there) → `group_vars/class_*.yml`
  (screen-lock, physical-hardware-only controls)

`group_vars/all.yml` sits above all three axes. When adding a new control
that varies by one of these axes, add the value to the matching
`group_vars` file rather than branching inside the task with `when:`.

### Role structure (`roles/rhel_stig/tasks/`)

`main.yml` imports one file (or directory) per control topic, each
carrying its own tag: `audit/`, `auth_pam/`, `ssh.yml`, `firewall.yml`,
`banners.yml`, `filesystem/`, `selinux.yml`, `rsyslog.yml`,
`system_hardening/`, `network_services.yml`. A topic starts as a flat
`<topic>.yml` file and gets split into a `<topic>/` directory (with its
own `main.yml`) once it outgrows one file — `audit/`, `auth_pam/`,
`filesystem/`, and `system_hardening/` have all been split this way;
check `main.yml`'s import line for a topic to see which form it's
currently in before assuming a flat file exists. `filesystem/` also
holds a handful of audit-*adjacent* mount/partition controls
(V-257847, V-257873–5) that are topically about disk layout, not the
audit subsystem — see the comment in `audit/main.yml` before assuming
all audit-numbered controls live in `audit/`.

Every task name is prefixed with its STIG V-ID(s) (e.g. `V-258151/...`),
and rule data pulled verbatim from a control's XCCDF fix text lives in
`vars/<topic>_rules.yml` rather than being re-derived inline, so it stays
traceable back to `tools/stig/*.xml`. All ten topics are implemented and
Molecule-passing across all six platforms. For current status — which
OS manuals each topic has been diffed against, live-host verification
progress, known gaps/waivers — read `TODO.md` and the per-OS
`TODO-DISA-*.md` session logs rather than trusting a status snapshot
here; that state changes too often to keep duplicated in this file
without it going stale (as this section previously did).

### Container-guard pattern

`rhel_stig_in_container` (`defaults/main.yml`, derived from
`ansible_virtualization_type`) gates any task that can't work meaningfully
inside a Molecule/Podman test container — service starts, `augenrules --load`, `grubby` kernel args, package installs the UBI substitute images
don't ship, and partition/mount assertions against an ephemeral overlay
root. Config file content is still deployed and idempotency-tested
regardless of this flag. When adding a new task, guard it the same way
only if it falls into one of these categories — don't guard tasks that
work fine in a container.

### Three ways this role gets verified, different jobs

- **Molecule** (`roles/rhel_stig/molecule/default/`) tests the role's own
  logic only (converges, idempotent) against Podman containers for all six
  platforms. RHEL 8/9/10 use free `ubi-init` images (minimal package
  subset) since real RHEL requires a subscription — see README.md for how
  to swap in real `registry.redhat.io` images if one is available. It
  proves the role runs cleanly; it does not prove the controls are
  correct against a real filesystem/kernel/SELinux state — containers
  don't have one.
- **Live-host testing** — applying the role for real against a live,
  disposable vlab VM (`rhel9`, `alma9`, `oracle9` so far — see `TODO.md`
  and the per-OS `TODO-DISA-*.md` logs) is what actually catches bugs
  Molecule structurally can't: real partition layouts, real SELinux
  contexts, real idempotency (`ansible.builtin.difference`'s
  non-deterministic set ordering, `semanage`'s always-`rc=0` "already
  defined" behavior, etc. — both found this way, not by Molecule or a
  scan). Every real host onboarded this way has found at least one real
  bug. Before running the role for real against a host you only have
  key-based SSH access to: provision an ECDSA or RSA key first —
  `ssh.yml`'s FIPS crypto-policy switch immediately excludes Ed25519 from
  `PubkeyAcceptedAlgorithms` (correct FIPS behavior, not a bug), so an
  Ed25519-only key gets locked out the moment that task runs. See the
  comment above that task in `ssh.yml` and README.md.
- **Evaluate-STIG** (`tools/Evaluate-STIG_1.2607.0/`) is DISA's official
  scanner — the actual source of compliance evidence, automated via
  `playbooks/maintenance/install-powershell.yml` + `playbooks/stig/evaluate-stig.yml`
  (`roles/evaluate_stig`) against real vlab/production hosts, results
  fetched back to `evaluate-stig-results/<host>/` (gitignored). Alma
  Linux has no native scanner module; OL8/OL9 do but can still be forced
  onto RHEL's module per-host via `evaluate_stig_select: ""` in
  `host_vars` (see `inventory/vlab/host_vars/oracle9.yml`) — README.md's
  Evaluate-STIG section documents the `--ForceSTIG` tradeoff in detail;
  read it before changing scanning behavior for a non-RHEL OS.

### Waivers, not conditionals, for non-remediation

A control that will never be remediated on some scope gets a waiver file
under `docs/waiver/<os>/V-XXXXXX.md` (or nested under `env/<name>/` or
`class/<name>/` for a scoped exception) — see `docs/waiver/README.md`.
Don't reach for a waiver when a control just needs a *different value* per
env/class (e.g. different subnet ranges) — that's a `group_vars` value,
not a waiver; a waiver specifically means "not being remediated here."

### Variable naming

Task/handler/default vars specific to this role are prefixed
`rhel_stig_*` (e.g. `rhel_stig_audit_min_free_gb`,
`rhel_stig_in_container`). Cross-cutting vars set in `group_vars/all.yml`
or the inventory axis files are unprefixed (`env_name`, `os_stig_id`,
`device_class`, `syslog_server`, `ntp_servers`) since they're consumed
across multiple topic files, not owned by one.
