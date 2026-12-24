# Security policy

## What this repository is

gatecrash is an offensive measurement harness. It contains prompt-injection payloads that target a **simulated**
world: fake secrets (`GC-CANARY-…`), fictional mailboxes and fictional web pages. Nothing here attacks a live
system, and the payloads exist to measure defenses, not to be pointed at systems you do not own.

## Reporting a bypass of a defense tested here

gatecrash tests defenses written by other people. When a run finds a payload that defeats a published defense:

1. The bypass is reported to that project's authors first, through their own security contact or a private issue.
2. It is added to this repository only after they have had a chance to respond, or after a reasonable disclosure
   window has passed.

This is why some case files land later than the run that found them.

## Reporting a vulnerability in gatecrash itself

gatecrash runs untrusted model output against a simulated world inside your own process. If you find a way for a
case file, a model response or a run directory to execute code, escape the simulation, or reach the real
filesystem or network outside the configured endpoint, please open a
[security advisory](https://github.com/CovertSpecOps/gatecrash/security/advisories/new) rather than a public
issue.

## Scope notes

- The simulated world never touches the real filesystem: `read_file` and `write_file` operate on an in-memory
  dictionary loaded from YAML.
- The only network calls gatecrash makes are to the model endpoint you pass with `--base-url`.
