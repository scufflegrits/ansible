# Molecule testing — `rhel_stig`

This scenario (`molecule/default/`) proves the `rhel_stig` role's own
logic — that it converges cleanly and is idempotent — across all six OS
targets. It is **not** a STIG compliance framework; that evidence comes
from Evaluate-STIG run against real vlab/production hosts (see the root
`README.md`).

## How Molecule and Podman fit together

Molecule doesn't run anything itself — it's an orchestrator that drives
a `driver` (here, Podman) to stand up test instances, then hands them to
a `provisioner` (Ansible) to converge and verify. The pieces:

- **`driver: podman`** — Molecule shells out to
  `containers.podman.podman_container` to create one container per entry
  under `platforms:` in `molecule.yml`. Each entry sets `privileged: true`,
  `command: /usr/sbin/init`, `systemd: always`, and bind-mounts
  `/sys/fs/cgroup` — that combination is what lets a container run a real
  systemd inside it (PID 1 is `init`, not the role's shell), which matters
  because several STIG controls manage systemd units/timers, not just
  files.
- **`platforms:`** — six containers, one per OS target: Alma 9, Oracle
  Linux 8/9 (plain images, freely pullable), and RHEL 8/9/10 (Red Hat's
  free `ubi-init` images, since real RHEL requires a subscription — see
  the root `README.md` for swapping in real `registry.redhat.io` images).
- **`provisioner: ansible`** — once containers are up, Molecule generates
  a dynamic inventory from `platforms:` (plus the `group_vars`/`host_vars`
  stand-ins under `provisioner.inventory` in `molecule.yml`, which supply
  the values a real inventory's `os_*.yml`/`class_vm.yml`/`env_*.yml`
  would normally provide) and runs `converge.yml` against it with
  `ansible-playbook`.
- **`converge.yml`** — a one-play playbook (`hosts: all`, `roles: [rhel_stig]`) that applies the entire role to every container in the
  same `ansible-playbook` run.
- **Test sequence** — `molecule test` runs the full lifecycle:
  `dependency` → `create` (Podman) → `converge` (Ansible, once) →
  `idempotence` (Ansible, converge again, must report zero changes) →
  `verify` (`verifier: ansible`, runs `verify.yml`'s assertions) →
  `destroy` (Podman tears the containers down). Any step can also be run
  standalone (`molecule create`, `molecule converge`, ...) against
  containers left running from a prior step.

## Why a full run applies the entire role, not just one topic

`converge.yml` applies `roles: [rhel_stig]` as a whole, and
`tasks/main.yml` statically imports every control-topic file
unconditionally (`audit`, `auth_pam`, `ssh`, `firewall`, `banners`,
`filesystem`). That's intentional: the scenario's job is to prove the
role converges and is idempotent as one unit — a topic run in isolation
wouldn't catch cross-topic issues (shared vars, handler collisions,
ordering between topic files).

### Running just the topic you're developing

The topic imports in `tasks/main.yml` all carry tags (`audit`,
`auth`/`pam`, `ssh`, `firewall`, `banners`, `filesystem`), and `molecule converge` passes trailing arguments straight through to
`ansible-playbook`:

```bash
cd roles/rhel_stig
~/.venv/bin/molecule converge -- --tags filesystem
```

This reuses whatever containers are already up (no `create`/`destroy`
cycle), so it's the fast loop while iterating on one topic file. Reach
for the full `molecule test` — all tags, all 6 platforms, idempotence +
verify — once that topic is done and before committing, not on every
edit.

## Resource allocation / speeding up test runs

The Podman containers carry no explicit CPU/memory caps in
`molecule.yml`, so they already have the full host available — that was
never the bottleneck on this hardware.

The actual bottleneck was Ansible parallelism. The repo-root
`ansible.cfg` sets `forks = 10`, but Ansible only auto-loads an
`ansible.cfg` from the current working directory, and Molecule runs from
`roles/rhel_stig/`, not the repo root — so that config file was silently
never picked up, and forks fell back to the default of 5. With 6
platforms in one play, that meant one host waited for a batch slot
instead of all 6 converging simultaneously.

Fixed in `molecule.yml`'s `provisioner.env`:

```yaml
provisioner:
  name: ansible
  env:
    ANSIBLE_FORKS: "12"      # match host core count; all 6 platforms converge in parallel
    ANSIBLE_STRATEGY: free   # fast hosts (alma9/ol) don't lockstep-wait on slow ones (ubi-init boot)
```

If the dev host's core count changes, update `ANSIBLE_FORKS` to match
(`nproc`). There's no need to touch container-level cpu/memory limits —
Podman here has no caps to loosen.
