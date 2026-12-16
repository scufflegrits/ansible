# ansible — STIG remediation

Ansible playbooks that remediate DISA STIG findings on Alma Linux, Oracle
Linux 8/9, and RHEL 8/9/10, across two operating contexts:

- **vlab** — flat lab network, VMs only, no environment segmentation
  (`inventory/vlab/`)
- **production** — the dev VLAN, with a mix of laptops, workstations,
  servers, and VMs (`inventory/production/`)

## Layout

| Path                     | Purpose                                                             |
| ------------------------ | ------------------------------------------------------------------- |
| `tools/stig/`            | DISA XCCDF STIG manuals per OS — control source of truth            |
| `docs/waiver/<os>/`      | Controls that can't be remediated for that OS, with justification   |
| `inventory/vlab/`        | vlab inventory + environment-scoped group_vars                      |
| `inventory/production/`  | production inventory + environment-scoped group_vars (per VLAN)     |
| `group_vars/os_*.yml`    | OS-specific control values (package names, paths, applicability)    |
| `group_vars/class_*.yml` | Device-class-specific control values (laptop/workstation/server/vm) |
| `roles/rhel_stig/`       | Shared remediation role for all six OS targets                      |
| `playbooks/stig/`        | STIG apply/audit/evaluate entry-point playbooks                     |
| `playbooks/maintenance/` | General sysadmin entry-point playbooks (patching, accounts, ...)    |
| `playbooks/tasks/`       | Reusable task-lists `import`ed by the entry-point playbooks above   |

## Inventory model

Every host belongs to three groups — one per axis:

- `os_<name>` — alma, ol8, ol9, rhel8, rhel9, rhel10
- `env_<name>` — vlab, dev, ...
- `class_<name>` — laptop, workstation, server, vm (production only — vlab
  is VMs-only, so it's omitted there)

`group_vars` from all three merge onto each host automatically. `os_*` and
`class_*` vars live at the repo root (identical regardless of environment);
`env_*` vars live inside each inventory directory (`inventory/vlab/group_vars/`,
`inventory/production/group_vars/`) so they never leak across inventories.

`playbooks/stig/group_vars` and `playbooks/maintenance/group_vars` are
symlinks to the root `group_vars/`, not duplicates — Ansible only
auto-loads a `group_vars/` directory that sits next to the inventory
file or the playbook being run, not just anywhere in the repo. Without
one, `os_*`/`class_*` vars silently never load in a real
`ansible-playbook` run (they still resolve under `ansible-inventory` and
ad-hoc `ansible -m debug`, which use looser base-dir rules, and under
Molecule, which injects them directly as host vars — so this only shows
up on the real inventory path). Every subdirectory under `playbooks/`
that holds an entry-point playbook (one actually passed to
`ansible-playbook`, not just `import`ed) needs its own copy of this
symlink. Keep them symlinks rather than copying the files into each
inventory's own `group_vars/`, which would duplicate OS/class values per
environment instead of sharing them.

Run against a slice with standard Ansible group math, e.g.:

```
tools/scripts/ansible-playbook-logged -i inventory/production/inventory.ini playbooks/stig/apply-stig.yml --limit os_rhel10
tools/scripts/ansible-playbook-logged -i inventory/production/inventory.ini playbooks/stig/apply-stig.yml --limit "env_dev:&class_laptop"
```

The wrapper writes Ansible's displayed output to a unique, owner-readable log
under `/tmp/log/ansible/` on the control node for each run. It creates the
directory with mode `0700` if needed.

Override the location with `ANSIBLE_RUN_LOG_DIR` when needed. Review secret-
handling tasks before logging runs; use `no_log: true` where sensitive task
output must be suppressed, and avoid exposing secrets through debug output.

**Before running for real: provision an ECDSA or RSA SSH key for the
target first.** `ssh.yml`'s FIPS crypto-policy switch (V-257989/etc.)
immediately restricts sshd to FIPS-approved public-key algorithms —
Ed25519 isn't one, so an admin reaching the host with an Ed25519-only key
loses key-based SSH access the moment that task runs (password auth, if
enabled, still works). Confirmed against a real host; correct/intended
FIPS behavior, not a role bug — see the comment in `ssh.yml` above that
task.

## Testing

`roles/rhel_stig/molecule/default/` tests the role itself (converges
cleanly, is idempotent) using Podman — it is not a STIG compliance
framework; that's a scanner's job against real vlab/production hosts.
All six targets are covered: Alma Linux 9, Oracle Linux 8/9, and RHEL
8/9/10 (RHEL via Red Hat's UBI-init images, since real RHEL requires a
subscription — a minimal package subset, so treat those three as testing
the role's logic, not a stand-in for a real RHEL compliance target).

```
cd roles/rhel_stig
~/.venv/bin/molecule test
```

See `roles/rhel_stig/molecule/README-molecule.md` for how Molecule and
Podman fit together, running just one control-topic during development
instead of the full role, and forks/parallelism tuning.

### Swapping in real RHEL images (requires a Red Hat subscription)

The RHEL 8/9/10 platforms currently use `registry.access.redhat.com/ubiN/ubi-init`
(free, no login, but a minimal package subset). If you have an active Red
Hat subscription, real RHEL container images live on `registry.redhat.io`
instead — that registry requires authentication, UBI's does not.

1. **Confirm your subscription has Simple Content Access (SCA) enabled.**
   Most subscriptions activated since 2021 have this by default — it's what
   lets an account pull entitled content without attaching a specific
   subscription/manifest first. Check under Subscriptions on
   [access.redhat.com](https://access.redhat.com) if unsure.
1. **Create a registry service account** at
   [access.redhat.com/terms-based-registry](https://access.redhat.com/terms-based-registry/)
   rather than using your personal SSO password directly — it gives you a
   registry-scoped username/token pair you can revoke independently.
1. **Log in with Podman:**
   ```
   podman login registry.redhat.io
   ```
   using the service account username and token. Credentials land in
   `~/.config/containers/auth.json`, not in this repo — never commit that
   file or paste the token into a playbook/inventory.
1. **Look up the exact repository and tag** for RHEL 8, 9, and 10 base
   images in the [Red Hat Ecosystem Catalog](https://catalog.redhat.com)
   (search "Red Hat Enterprise Linux"). Repository paths and whether a
   separate systemd/`-init` variant exists (mirroring the `ubi-init`
   pattern already used here) can change per release, so confirm there
   rather than trusting a guessed path. Sanity-check with a plain pull
   first, e.g.:
   ```
   podman pull registry.redhat.io/rhel8/rhel-init:latest
   ```
1. **Swap the image** in `roles/rhel_stig/molecule/default/molecule.yml`
   for each `rhel_stig-rhel8`/`rhel9`/`rhel10` platform entry once the pull
   succeeds, then re-run `molecule test` to confirm convergence still
   passes against the real image.

## Compliance scanning (Evaluate-STIG)

`tools/Evaluate-STIG/Evaluate-STIG_1.2607.0/Evaluate-STIG/` is DISA's
official scanner — the source of real compliance evidence for this
project. It is not related to [Molecule](#testing): Molecule only proves
the `rhel_stig` role's own logic converges and is idempotent; Evaluate-STIG
is what actually scans a live host and produces checklist evidence
(CKL/CKLB) against the real DISA benchmarks.

**Coverage of this project's six targets** (checked against the bundled
`Modules/Scan-*_Checks/` — run `--ListSupportedProducts` for the full,
current list):

| OS                 | Native support                                                                                              |
| ------------------ | ----------------------------------------------------------------------------------------------------------- |
| RHEL 8 / 9 / 10    | Yes — `Scan-RHEL8`, `Scan-RHEL9`, `Scan-RHEL10`                                                             |
| Oracle Linux 8 / 9 | Yes — `Scan-Oracle8`, `Scan-Oracle9` (Oracle Linux, confirmed by module content — not Oracle DB)            |
| Alma Linux 9       | No native module — confirmed no `Alma` entry exists anywhere in `xml/STIGList.xml`. Two options, see below. |

**Alma Linux 9 — two scanning options, real tradeoff between them:**

1. **Manual XCCDF drop-in.** `StigContent/Manual/` is
   Evaluate-STIG's drop-in location for STIGs it doesn't natively support,
   so `tools/stig/U_CL_AlmaLinux_OS_9_STIG_V1R7_Manual-xccdf.xml` is
   symlinked there (`StigContent/Manual/U_CL_AlmaLinux_OS_9_STIG_V1R7_Manual-xccdf.xml`)
   — keeps `tools/stig/` as the single source of truth instead of a second
   copy that can drift. Gets you the *correct* Alma STIG V-IDs in the
   checklist, but there is no PowerShell check module behind a
   manually-dropped STIG, so nothing is actually evaluated automatically —
   every finding lands as "Not Reviewed" pending manual review.
1. **`--ForceSTIG RHEL9`** (the actual default —
   `roles/evaluate_stig/defaults/main.yml`'s `evaluate_stig_alma_mode: force_rhel9`, chosen so a real Alma run produces *something* to look
   at rather than an all-"Not Reviewed" checklist). RHEL9's entry in
   `xml/STIGList.xml` gates
   itself with `<DetectionCode>Test-IsRunningOS -Version RHEL9</DetectionCode>`,
   which normally excludes Alma. `--ForceSTIG` (`Ignore detection of STIG applicability and forcefully run a scan of selected STIG(s)`) bypasses
   that gate and runs the real, automated `Scan-RHEL9_Checks` module
   against the Alma host — actual Pass/Fail results, not a static
   checklist. The cost: results come back labeled under RHEL9's benchmark
   and V-IDs, not Alma's official ones, and Evaluate-STIG logs its own
   warning when this is used — `Evaluate-STIG results are not guaranteed with this option. Use at own risk.` — since RHEL9-specific check logic
   (paths, package names, defaults) isn't guaranteed to hold on Alma even
   though the two are binary-compatible.

Option (2) has been tested against Alma Linux 9. Treat its findings as
diagnostic and manually review them against the host configuration:
forced RHEL 9 checks can produce false positives or expose genuine gaps,
and some controls may not apply to a particular system. `--ForceSTIG
RHEL9` isn't Alma-exclusive either — an OS
*with* a native module can still be forced onto RHEL9's for a specific
scan by setting `evaluate_stig_select: ""` in that host's `host_vars`
(see `inventory/vlab/host_vars/oracle9.yml`, and
`roles/evaluate_stig/tasks/main.yml`'s comment on why the `set_fact`
computing that var has to check for an existing value first rather than
unconditionally recomputing it).

**Prerequisite**: Evaluate-STIG's Bash wrapper shells out to PowerShell
(`pwsh`) to run the actual `Evaluate-STIG.ps1` engine — `pwsh` must be
present on whichever host is being scanned (already installed on this dev
host at `/usr/local/bin/pwsh`). `Prerequisites/Test-Prerequisites.sh`
checks this.

**Manual invocation** (run locally on the host being scanned — this tool
inspects local system state, it isn't a remote/SSH scanner):

```
cd tools/Evaluate-STIG/Evaluate-STIG_1.2607.0/Evaluate-STIG
sudo ./Evaluate-STIG_Bash.sh --ListApplicableProducts   # preview what would be scanned on this host
sudo ./Evaluate-STIG_Bash.sh --Output CKLB --OutputPath /tmp/evaluate-stig-results
```

**Automated invocation**: `playbooks/maintenance/install-powershell.yml` (`roles/pwsh`)
installs PowerShell from a vendored RPM
(`tools/rpm/powershell-7.6.5-1.rh.x86_64.rpm`) on the target;
`playbooks/stig/evaluate-stig.yml` (`roles/evaluate_stig`) stages the tool,
runs the scan with the right `--SelectSTIG`/`--ForceSTIG` for that host's
OS (`roles/evaluate_stig/vars/select_stig_map.yml`), and fetches CKLB
results back to the controller under `evaluate-stig-results/<inventory_hostname>/`
(gitignored — host-specific evidence, not source):

```
tools/scripts/ansible-playbook-logged -i inventory/vlab/inventory.ini playbooks/maintenance/install-powershell.yml --limit rhel9
tools/scripts/ansible-playbook-logged -i inventory/vlab/inventory.ini playbooks/stig/evaluate-stig.yml --limit rhel9
```

### Evaluate-STIG answer files

The scan playbook can optionally deploy answer files before scanning. Put
product-specific XML files in
`roles/evaluate_stig/files/answerfiles/<os_stig_id>/`; the directory must
contain at least one XML file for each target being pushed. Evaluate-STIG
matches the file's root `<STIGComments Name="...">` to its product
ShortName (for example, `RHEL9`), so keep files for each STIG product needed
by that OS in the same directory. The vendored Evaluate-STIG
`AnswerFiles/Template_AnswerFile.xml` documents the XML schema.

To push the files and scan in one run, opt in explicitly:

```bash
tools/scripts/ansible-playbook-logged \
  -i inventory/vlab/inventory.ini \
  playbooks/stig/evaluate-stig.yml \
  --limit rhel9 \
  -e evaluate_stig_push_answerfile=true
```

The default is disabled. To deploy files without scanning, use
`playbooks/stig/evaluate-stig-answerfile-push.yml` after the scanner has been
staged on the targets. Both workflows copy XMLs to
`/opt/evaluate-stig/Evaluate-STIG/AnswerFiles/`; they do not remove files
already there. Review and remove obsolete answer files deliberately.

An answer's `ExpectedStatus` must match Evaluate-STIG's initial status for
that finding or the answer is ignored. Treat any `ValidTrueStatus` or
`ValidFalseStatus` that changes the checklist result as a compliance
disposition requiring review. Test new answer files on representative hosts
first. The deployment task suppresses copy details in Ansible output, while
the run log still records the task result and deployment count.

Success is verified by diffing the target's output directory before and
after the scan runs, not by trusting the wrapper script's exit code — a
missing prerequisite can make the underlying `pwsh` engine fail within
seconds while the wrapper still reports success.

## Secrets (ansible-vault)

A handful of controls need a real secret, not just a config value —
currently just the GRUB bootloader superuser password
(`roles/rhel_stig/vars/vault_bootloader.yml`, V-257787). These live
`ansible-vault`-encrypted and are safe to commit in that state.

The vault's own decryption key is deliberately **not** in this repo —
`ansible.cfg`'s `vault_password_file` points at
`~/.ansible/vault-ansible-stig.pass`, a random key generated once
(`openssl rand -base64 32`) and kept outside version control. With that
file present, `ansible-vault`/`ansible-playbook` pick it up automatically
— no `--vault-password-file` or `--ask-vault-pass` flag needed. If that
key file is ever lost, existing vaulted content can't be recovered —
generate a new key and re-encrypt affected files with fresh values (for
`vault_bootloader.yml`, that means generating a new GRUB password hash
per the section below and vault-encrypting it under the new key).

**Adding a new vaulted value**: write the plaintext YAML to a scratch
file, then `ansible-vault encrypt scratch.yml --output roles/rhel_stig/vars/vault_<name>.yml` (or `ansible-vault create` directly, if an
editor is available) — never pass plaintext secret content through a
non-vault `Write`. **The plaintext password itself should never be
generated by, or pass through, Ansible/an AI agent** — see
`system_hardening/grub.yml`'s header for why `grub2-mkpasswd-pbkdf2` (a
human runs it interactively, by hand, and only the resulting one-way
hash gets vaulted) is the pattern to follow for any future secret in
this same category.

## Status

All ten control topics (`audit/`, `auth_pam/`, `ssh.yml`, `firewall.yml`,
`banners.yml`, `filesystem/`, `selinux.yml`, `rsyslog.yml`,
`system_hardening/`, `network_services.yml`) are implemented and passing
`molecule test` across all six platforms. Some supported systems have also
received live-host validation. See `docs/roadmap.md` for planned work and
`docs/waiver/` for documented exceptions. Inventory examples may contain
placeholder host entries; review them before using against a real fleet.

Tasks that can't run meaningfully inside a Molecule/Podman container
(service starts, `augenrules --load`, `grubby` kernel args, package
installs where the UBI substitute images lack the package entirely) are
guarded by `rhel_stig_in_container` (`roles/rhel_stig/defaults/main.yml`)
and skipped there — config file content still gets deployed and
idempotency-tested regardless. Real service/kernel/package behavior is
Evaluate-STIG's job against real vlab/production hosts.
