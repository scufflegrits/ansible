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
ansible-playbook --syntax-check -i inventory/vlab/inventory.ini playbooks/stig_remediate.yml
ansible-lint                                   # excludes tools/stig/ and tools/Evaluate-STIG/ (vendored content)

# Apply remediation
ansible-playbook -i inventory/production/inventory.ini playbooks/stig_remediate.yml --limit os_rhel10
ansible-playbook -i inventory/production/inventory.ini playbooks/stig_remediate.yml --limit "env_sail:&class_laptop"

# Report-only (no changes) — same role, everything must be check-mode-safe
ansible-playbook -i inventory/vlab/inventory.ini playbooks/stig_audit.yml --check --diff

# Run only one control topic
ansible-playbook -i inventory/vlab/inventory.ini playbooks/stig_remediate.yml --tags audit

# Role tests (Molecule + Podman) — proves the role converges cleanly and is
# idempotent across all six platforms; it is NOT a STIG compliance check
cd roles/rhel_stig
~/.venv/bin/molecule test
```

## Architecture

### Three-axis inventory model

Every host belongs to exactly one group on each of three independent axes,
and `group_vars` from all three merge onto the host automatically:

- `os_<name>` — alma, ol8, ol9, rhel8, rhel9, rhel10 → `group_vars/os_*.yml`
  (package manager, `os_family`, `os_stig_id` — control-set scope)
- `env_<name>` — vlab, sail, noc, force, ... →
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

`main.yml` imports one file per control topic, each carrying its own tag:
`audit` (split into `audit/` — 89 controls, too large for one file),
`auth_pam`/`ssh`/`firewall`/`banners`/`filesystem`. `filesystem.yml` also
holds 4 audit-*adjacent* mount/partition controls (V-257847, V-257873–5)
that are topically about disk layout, not the audit subsystem — see the
comment in `audit/main.yml` before assuming all audit-numbered controls
live in `audit/`.

Every task name is prefixed with its STIG V-ID(s) (e.g. `V-258151/...`),
and rule data pulled verbatim from a control's XCCDF fix text lives in
`vars/audit_rules.yml` rather than being re-derived inline, so it stays
traceable back to `tools/stig/*.xml`. Only `audit/` and the 4 filesystem
controls are implemented and Molecule-passing so far (validated against
the RHEL 9 manual only); `auth_pam.yml`, `ssh.yml`, `firewall.yml`,
`banners.yml` are TODO stubs — build them out the same way, one
control-topic file at a time, sourcing values from `tools/stig/*.xml`.

### Container-guard pattern

`rhel_stig_in_container` (`defaults/main.yml`, derived from
`ansible_virtualization_type`) gates any task that can't work meaningfully
inside a Molecule/Podman test container — service starts, `augenrules --load`, `grubby` kernel args, package installs the UBI substitute images
don't ship, and partition/mount assertions against an ephemeral overlay
root. Config file content is still deployed and idempotency-tested
regardless of this flag. When adding a new task, guard it the same way
only if it falls into one of these categories — don't guard tasks that
work fine in a container.

### Two STIG tools, different jobs

- **Molecule** (`roles/rhel_stig/molecule/default/`) tests the role's own
  logic only (converges, idempotent) against Podman containers for all six
  platforms. RHEL 8/9/10 use free `ubi-init` images (minimal package
  subset) since real RHEL requires a subscription — see README.md for how
  to swap in real `registry.redhat.io` images if one is available.
- **Evaluate-STIG** (`tools/Evaluate-STIG_1.2607.0.zip`, unpacked path
  documented in README.md) is DISA's official scanner — the actual source
  of compliance evidence, run locally against real vlab/production hosts.
  No Ansible automation invokes it yet. Alma Linux has no native scanner
  module; README.md documents the tradeoff between the manual-XCCDF
  drop-in (correct V-IDs, no automated checks) and `--ForceSTIG RHEL9`
  (automated but mislabeled) — read that section before changing Alma
  scanning behavior.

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
