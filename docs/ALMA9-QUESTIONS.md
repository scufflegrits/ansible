# Questions / blockers — AlmaLinux 9 diff pass (2026-08-16)

Written by the autonomous Alma9 session per its instructions ("write
questions to a file instead of asking interactively"). See
`TODO-DISA-ALMA9.md` for full context.

## 1. RESOLVED — SSH access was never actually lost to a rollback

Was misdiagnosed as a possible snapshot rollback. Actual cause: the
already-documented FIPS/Ed25519 SSH lockout (`ssh.yml`'s "OPERATIONAL
WARNING" comment, `README.md`, commit `2ba2e86` — first hit against
`rhel9`). The FIPS crypto-policy task correctly excludes Ed25519 from
both `PubkeyAcceptedAlgorithms` and the host's offered host-key
algorithms, which produced both symptoms originally reported here. No
data loss — the earlier real remediation changes were confirmed still on
disk. Resolved by provisioning an ECDSA key
(`~/.ssh/id_ecdsa`). See `TODO-DISA-ALMA9.md`'s "Resolved" section for
the full corrected writeup.

## 2. RESOLVED — V-257843–848 (separate-filesystem asserts) on single-partition VMs

User decision: exempt VM-class hosts. Added `device_class != 'vm'` to the
six asserts (not the "find mount entry" lookups, which `mount_options.yml`
still needs) in
`roles/rhel_stig/tasks/filesystem/separate_partitions.yml`, matching the
existing USBGuard/wireless-disable/removable-media exemption pattern
elsewhere in the role. Real servers/workstations/laptops still get the
hard stop. Unblocks `alma9`'s remediation past this point.

## 3. RESOLVED — TuxCare ESU/FIPS packages (V-269125/V-269126)

User decision: waive. This environment has no TuxCare subscription.
Written as `docs/waiver/alma/V-269125.md` and `V-269126.md` following the
existing waiver format.
