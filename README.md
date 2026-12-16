# ansible — STIG remediation

Ansible playbooks that remediate DISA STIG findings on Alma Linux, Oracle
Linux 8/9, and RHEL 8/9/10, across two operating contexts:

- **vlab** — flat lab network, VMs only, no environment segmentation
  (`inventory/vlab/`)
- **production** — hosts grouped by VLAN, operating system, and device
  class (`inventory/production/`)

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

Hosts are assigned groups along these axes:

- `os_<name>` — alma, ol8, ol9, rhel8, rhel9, rhel10
- `env_<name>` — vlab, dev, ...
- `class_<name>` — laptop, workstation, server, vm (production only — vlab
  is VMs-only, so it's omitted there)

Ansible merges the matching `group_vars` onto each host. OS and class values
live in the repository's root `group_vars/` directory. They are shared across
environments. Environment values live inside their inventory directories:
`inventory/vlab/group_vars/` and `inventory/production/group_vars/`.

`playbooks/stig/group_vars` and `playbooks/maintenance/group_vars` are
symlinks to the root `group_vars/`. Ansible loads vars from directories next
to the inventory or playbook; it does not search the whole repository. Without
these symlinks, OS and class vars are silently missing during a regular
`ansible-playbook` run.

Other commands can hide this problem. `ansible-inventory` and ad hoc
`ansible -m debug` use different base-directory rules. Molecule injects the
values as host vars. Each playbook directory used as an entry point needs its
own `group_vars` symlink. Keep these as symlinks so shared values don't drift
between copies.

Run against a slice with standard Ansible group math, e.g.:

```bash
tools/scripts/ansible-playbook-logged \
  -i inventory/production/inventory.ini \
  playbooks/stig/apply-stig.yml \
  --limit os_rhel10

tools/scripts/ansible-playbook-logged \
  -i inventory/production/inventory.ini \
  playbooks/stig/apply-stig.yml \
  --limit "env_dev:&class_laptop"
```

The wrapper writes Ansible's displayed output to a separate log for each run.
Logs are stored under `/tmp/log/ansible/` on the control node. If needed, the
wrapper creates that directory with mode `0700`.

Set `ANSIBLE_RUN_LOG_DIR` to use a different location. Logs can contain
sensitive task output. Review secret-handling tasks and use `no_log: true`
where appropriate. Avoid printing secrets with debug tasks.

**Before applying the role to a real host, configure an ECDSA or RSA SSH
key.** The FIPS policy task in `ssh.yml` (V-257989/etc.) restricts sshd to
FIPS-approved public-key algorithms. Ed25519 is not one of them. An admin
using only an Ed25519 key will lose key-based access after the task runs.
Password authentication still works if it is enabled. This is intended FIPS
behavior; see the comment above the task in `ssh.yml`.

## Testing

`roles/rhel_stig/molecule/default/` tests whether the role converges and is
idempotent in Podman. It does not assess STIG compliance. Use Evaluate-STIG
against real systems for compliance evidence.

Molecule covers Alma Linux 9, Oracle Linux 8/9, and RHEL 8/9/10. The RHEL
containers use Red Hat's UBI-init images. They require a subscription for some
packages and have a smaller package set, so these tests check role behavior,
not compliance on a full RHEL system.

```bash
cd roles/rhel_stig
~/.venv/bin/molecule test
```

See `roles/rhel_stig/molecule/README-molecule.md` for setup instructions,
running one control topic during development, and tuning parallelism.

### Swapping in real RHEL images (requires a Red Hat subscription)

The RHEL 8/9/10 platforms use `registry.access.redhat.com/ubiN/ubi-init`.
These images are free to pull but contain a minimal package set. With an
active Red Hat subscription, you can use full RHEL images from
`registry.redhat.io`. That registry requires authentication.

1. **Confirm Simple Content Access (SCA) is enabled.** It lets an account
   pull entitled content without attaching a subscription manifest. Many
   newer subscriptions have it enabled by default. Check Subscriptions at
   [access.redhat.com](https://access.redhat.com) if you're unsure.
1. **Create a registry service account** at
   [access.redhat.com/terms-based-registry](https://access.redhat.com/terms-based-registry/).
   Use its registry-scoped username and token instead of your personal SSO
   password. You can revoke the service account independently.
1. **Log in with Podman:**
   ```bash
   podman login registry.redhat.io
   ```
   Enter the service account username and token when prompted. Podman stores
   them in `~/.config/containers/auth.json`. Do not commit that file or put
   the token in an inventory or playbook.
1. **Look up the repository and tag** for each RHEL version in the
   [Red Hat Ecosystem Catalog](https://catalog.redhat.com) by searching for
   "Red Hat Enterprise Linux." Image paths and `-init` variants can differ
   by release. Confirm the current path in the catalog, then test it with a
   pull. For example:
   ```bash
   podman pull registry.redhat.io/rhel8/rhel-init:latest
   ```
1. **Update the image** in `roles/rhel_stig/molecule/default/molecule.yml`
   for the RHEL platform entries. Then rerun `molecule test` to check
   convergence against those images.

## Compliance scanning (Evaluate-STIG)

`tools/Evaluate-STIG/Evaluate-STIG_1.2607.0/Evaluate-STIG/` contains DISA's
official scanner. It produces checklist evidence (CKL/CKLB) against the
benchmarks on live systems.

Molecule and Evaluate-STIG have different jobs. Molecule checks whether the
`rhel_stig` role converges and is idempotent. Evaluate-STIG checks the live
system's configuration against the STIG.

The table summarizes native scanner coverage for this project's six OS
targets. It is based on the bundled `Modules/Scan-*_Checks/` modules. Run
`--ListSupportedProducts` for the scanner's current product list.

| OS | Native scanner support |
| --- | --- |
| RHEL 8/9/10 | Yes: `Scan-RHEL8`, `Scan-RHEL9`, `Scan-RHEL10` |
| Oracle Linux 8/9 | Yes: `Scan-Oracle8`, `Scan-Oracle9` (the OS, not the database) |
| Alma Linux 9 | No native module; see the options below. |

Alma Linux 9 has no native Evaluate-STIG module. Choose one of these options:

1. **Drop in the Alma XCCDF file for manual review.** Evaluate-STIG reads
   unsupported STIGs from `StigContent/Manual/`. This repo symlinks
   `tools/stig/U_CL_AlmaLinux_OS_9_STIG_V1R7_Manual-xccdf.xml` into that
   directory, keeping `tools/stig/` as the source of truth. The checklist
   uses Alma's V-IDs, but there is no check module to evaluate findings.
   They remain "Not Reviewed" until reviewed manually.
1. **Force the RHEL 9 scanner.** This is the default, set by
   `evaluate_stig_alma_mode: force_rhel9` in
   `roles/evaluate_stig/defaults/main.yml`. Evaluate-STIG normally excludes
   Alma because the RHEL 9 product checks the operating system version.
   `--ForceSTIG RHEL9` bypasses that detection and runs the RHEL 9 checks on
   Alma.

   The scan produces automated results, but labels them with the RHEL 9
   benchmark and V-IDs. RHEL 9 check logic may not fit Alma's paths, package
   names, or defaults. Evaluate-STIG also warns that results from a forced
   scan are not guaranteed.

The forced RHEL 9 scan has been tested on Alma Linux 9. Treat its results as
diagnostic and review them against the host. It can produce false positives,
miss real gaps, or report controls that do not apply.

You can also force the RHEL 9 scanner on a host with native support. Set
`evaluate_stig_select: ""` in that host's `host_vars`, as in
`inventory/vlab/host_vars/oracle9.yml`. The role preserves that explicit
override when it determines which product to scan.

**Prerequisite**: Evaluate-STIG's Bash wrapper shells out to PowerShell
(`pwsh`) to run the actual `Evaluate-STIG.ps1` engine. Install `pwsh` on
each scan target; `Prerequisites/Test-Prerequisites.sh` checks for it.

Run the scanner locally on the target. It inspects local system state; it is
not a remote or SSH scanner.

```bash
cd tools/Evaluate-STIG/Evaluate-STIG_1.2607.0/Evaluate-STIG
sudo ./Evaluate-STIG_Bash.sh --ListApplicableProducts   # preview what would be scanned on this host
sudo ./Evaluate-STIG_Bash.sh --Output CKLB --OutputPath /tmp/evaluate-stig-results
```

For an automated scan, first run
`playbooks/maintenance/install-powershell.yml`. The `roles/pwsh` role
installs PowerShell from the vendored RPM at
`tools/rpm/powershell-7.6.5-1.rh.x86_64.rpm`.

Then run `playbooks/stig/evaluate-stig.yml`. The `roles/evaluate_stig` role
stages the scanner and selects the product for the target OS using
`roles/evaluate_stig/vars/select_stig_map.yml`. It fetches the CKLB results
to `evaluate-stig-results/<inventory_hostname>/` on the controller. That
directory is gitignored because the checklists are host-specific evidence.

```bash
tools/scripts/ansible-playbook-logged \
  -i inventory/vlab/inventory.ini \
  playbooks/maintenance/install-powershell.yml \
  --limit rhel9

tools/scripts/ansible-playbook-logged \
  -i inventory/vlab/inventory.ini \
  playbooks/stig/evaluate-stig.yml \
  --limit rhel9
```

### Evaluate-STIG answer files

The scan playbook can deploy answer files before scanning. Put product XML
files in `roles/evaluate_stig/files/answerfiles/<os_stig_id>/`. Create this
directory if it does not exist. Include at least one XML file before pushing
to a target.

Evaluate-STIG matches each file's root `<STIGComments Name="...">` to the
product ShortName, such as `RHEL9`. Keep files for every STIG product needed
by that OS in the same directory. The vendored
`AnswerFiles/Template_AnswerFile.xml` documents the XML schema.

To push the files and scan in one run, opt in explicitly:

```bash
tools/scripts/ansible-playbook-logged \
  -i inventory/vlab/inventory.ini \
  playbooks/stig/evaluate-stig.yml \
  --limit rhel9 \
  -e evaluate_stig_push_answerfile=true
```

Answer-file deployment is disabled by default. To deploy without scanning,
use `playbooks/stig/evaluate-stig-answerfile-push.yml` after staging the
scanner on the targets.

Both workflows copy XML files to
`/opt/evaluate-stig/Evaluate-STIG/AnswerFiles/`. They leave existing files
there, including obsolete ones. Review and remove obsolete files deliberately.

An answer's `ExpectedStatus` must match the finding's initial status, or
Evaluate-STIG ignores that answer. A `ValidTrueStatus` or `ValidFalseStatus`
can change the checklist result. Treat such changes as compliance dispositions
that need review. Test new answer files on representative hosts first.

Ansible suppresses file-copy details in its output. The run log still records
the task result and how many files were deployed.

The playbook checks the target's output directory before and after scanning
to confirm that a new checklist was created. This matters because a missing
prerequisite can make the PowerShell engine fail while the wrapper still
returns a successful exit code.

## Secrets (ansible-vault)

One control currently needs a secret: the GRUB bootloader superuser password
(`roles/rhel_stig/vars/vault_bootloader.yml`, V-257787). The file is encrypted
with Ansible Vault and is safe to commit in that state.

The decryption key is not stored in this repository. `ansible.cfg` points
to `~/.ansible/vault-ansible-stig.pass`, which must be created separately
and kept out of version control. Once present, Ansible uses it automatically.
If the key is lost, the vaulted content cannot be recovered. Generate a new
key and re-encrypt the affected files with fresh values.

To add a vaulted value, write its YAML to a temporary file and encrypt it:

```bash
ansible-vault encrypt scratch.yml \
  --output roles/rhel_stig/vars/vault_<name>.yml
```

For the GRUB password, generate the hash interactively with
`grub2-mkpasswd-pbkdf2`. Store only the hash in the vaulted file. See the
comments in `system_hardening/grub.yml` for details.

## Status

All ten control topics are implemented and pass `molecule test` across the
six supported platforms. Some systems have also received live-host
validation. See `docs/roadmap.md` for planned work and `docs/waiver/` for
documented exceptions.

Inventory examples may contain placeholders. Review them before using this
repository against a real fleet.

Some tasks cannot run meaningfully inside Molecule's Podman containers. These
include service starts, `augenrules --load`, `grubby` kernel arguments, and
package installs for packages missing from the UBI images. The role skips
those tasks when `rhel_stig_in_container` is set, but still deploys and
idempotency-tests the configuration files.

Evaluate-STIG checks real service, kernel, and package behavior on target
systems.
