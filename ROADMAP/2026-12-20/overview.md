# passgate: the plan on 2026-12-20

passgate 0.3.0 is out with fifteen and a half of the sixteen items jackbird asked of it (details
and their numbers in RECORD 2026-12-20.passgate-0-3). This plan carries what is left.

## Goals

- Applications moving from webauthn-rs 0.5 keep their users' passkeys.
- jackbird can replace its own sign-in with passgate.

## Scope

- **0.3.1: import webauthn-rs 0.5 passkeys** (item 1's second half). A conversion from the
  passkey JSON webauthn-rs 0.5 serialised to what passgate stores, in Rust, and in Go if the same
  JSON can be read there; tests with a real 0.5 passkey; README.
- **jackbird adopting passgate**: planned and approved in jackbird, not here. passgate's part is
  to answer what jackbird's plan finds missing, as new items here.

## Not in it

- New factors or stores beyond what jackbird's adoption needs.

## Risks

- webauthn-rs 0.5's serialised `Passkey` may hold internals 0.6 does not read back
  (`danger-credential-internals`): to check first, before promising the import.

## Schedule

Dates are estimates; each step is shown to the owner before the next.

```mermaid
gantt
    title passgate
    dateFormat YYYY-MM-DD
    axisFormat %d %b
    section 0.3.0 (released)
    Items 1-10, 12, 15 (stores, sessions, SQLite, email)   :done, a1, 2026-12-18, 2d
    Items 13, 14, 16 (hooks, API keys, step-up by email)   :done, a2, 2026-12-19, 2d
    Item 11 (EphemeralStore)                               :done, a3, 2026-12-20, 1d
    Release v0.3.0                                         :milestone, done, m1, 2026-12-20, 0d
    section 0.3.1
    What webauthn-rs 0.5 stored, against 0.6               :b1, 2026-12-21, 1d
    The import, Rust and Go, with tests                    :b2, after b1, 2d
    Release v0.3.1                                         :milestone, m2, after b2, 0d
    section jackbird
    jackbird's plan to adopt passgate (in jackbird)        :c1, after m2, 3d
```
