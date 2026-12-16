# Ansible run logging

This project captures Ansible output in a separate log file for each run when
you invoke playbooks through `tools/scripts/ansible-playbook-logged`. The log is
written on the control node: the machine running Ansible.

## Run a playbook

Use the wrapper in place of `ansible-playbook`, keeping the same options and
playbook arguments:

```bash
tools/scripts/ansible-playbook-logged \
  -i inventory/production/inventory.ini \
  playbooks/stig/apply-stig.yml \
  --limit os_rhel10
```

The wrapper sets Ansible's `ANSIBLE_LOG_PATH` for that invocation. Ansible's
output remains visible in the terminal, and the wrapper returns the playbook's
exit status. A direct `ansible-playbook` invocation bypasses this wrapper and
does not get a per-run log from this setup.

## Log location and access

By default, logs go to `/var/log/ansible/`. The directory must be writable by
the account running Ansible. For example, an administrator can provision an
owner-only directory for the current user with:

```bash
sudo install -d -o "$USER" -g "$USER" -m 0700 /var/log/ansible
```

The wrapper also attempts to create the directory with mode `0700` if it is
missing. It does not change permissions on an existing directory. Each log
file is created exclusively with owner-only permissions (`0600`).

Set `ANSIBLE_RUN_LOG_DIR` to use a different writable directory:

```bash
ANSIBLE_RUN_LOG_DIR="$HOME/ansible-logs" \
  tools/scripts/ansible-playbook-logged \
  -i inventory/vlab/inventory.ini \
  playbooks/stig/audit-stig.yml --check --diff
```

Log names include the run timestamp, playbook name, and a unique suffix, for
example `20261215T143000_apply-stig.yml_a1B2c3.log`. The wrapper prints the
chosen log path to standard error before launching Ansible.

## What the log contains

Ansible's log contains the output Ansible displays for plays, tasks, results,
and errors. The detail depends on the run's verbosity and configured callback
plugins. It is useful for reviewing an invocation, but it is not a recording of
all activity on the target host. Target system logs and audit records remain
separate. Evaluate-STIG checklist files are also separate artifacts managed by
the Evaluate-STIG playbooks.

For more detail, see [Ansible's logging documentation](https://docs.ansible.com/projects/ansible/latest/reference_appendices/logging.html).

## Protect sensitive output

Treat run logs as potentially sensitive: task results can contain host details
or values that should not be broadly visible. Ansible does not automatically
identify every secret.

- Mark tasks that handle sensitive values with `no_log: true` where appropriate.
- Avoid printing secrets with `debug` tasks. Explicit debug output needs special
  care; `no_log` is not a substitute for checking what a debug task prints.
- Review custom callback plugins and avoid verbose connection debugging when
  secrets could appear in the output.
- Keep log directory ownership and permissions limited to the operators who
  need access.

The task that deploys the vaulted GRUB password hash is marked `no_log: true`.
Review new secret-bearing tasks as they are added.

## Retention

The wrapper does not delete or rotate logs. Choose and configure a retention
policy for the control node, including whether logs should be archived or
removed after a defined period.
