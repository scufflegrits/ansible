# Waiver conventions

A waiver documents a STIG control that will not be remediated on a given
scope, with justification (POA&M reference, compensating control, N/A
rationale, etc.).

## OS-wide waivers (default)

Most waivers apply to an OS everywhere it runs. File them directly under
that OS's directory, one file per control:

```
docs/waiver/<os>/V-XXXXXX.md
```

`<os>` is one of: `alma`, `ol8`, `ol9`, `rhel8`, `rhel9`, `rhel10`.

## Scoped waivers (exception, not default)

Occasionally a waiver only applies in one environment or to one device
class — e.g. a control waived only in `vlab` because supporting PKI
infrastructure doesn't exist there yet, or a control waived only for `vm`
because it targets physical hardware. For those, nest under the OS
directory:

```
docs/waiver/<os>/env/<env_name>/V-XXXXXX.md
docs/waiver/<os>/class/<class_name>/V-XXXXXX.md
```

Create `env/` or `class/` subdirectories **only when a real scoped waiver
exists** — do not pre-create the full OS × environment × class matrix.

Situational differences that are really just "different config value, still
remediated" belong in `group_vars` (e.g. `group_vars/env_vlab.yml`), not in
a waiver — a waiver means the control is *not* being remediated on that
scope, not that it's remediated differently.

## Waiver file format

Keep each waiver file to: control ID + title, justification, scope
(OS-wide vs. env/class-scoped), and a review/expiration date if one
applies.
