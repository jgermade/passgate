# passgate: the plan on 2026-12-28

passgate 0.4.1 is out. 0.4.0 and 0.4.1 went to security (RECORD 2026-12-26.security-review and
2026-12-28.passkey-fixes), so what the plan of 2026-12-20 set for 0.3.1 is still to do.

## Goals

- Applications moving from webauthn-rs 0.5 keep their users' passkeys.
- jackbird can replace its own sign-in with passgate.

## Scope

- **Import webauthn-rs 0.5 passkeys** (0.5.0). A conversion from the passkey JSON webauthn-rs
  0.5 serialised to what passgate stores, in Rust, and in Go if the same JSON can be read there;
  tests with a real 0.5 passkey; README. An imported passkey that is not discoverable cannot
  be used to sign in without naming its account: the README must say so.
- **jackbird adopting passgate**: planned and approved in jackbird, not here. passgate's part is
  to answer what jackbird's plan finds missing, as new items here.

## Not scheduled

- Password sign-up telling that an address has an account (`409`).
- Newer `rsa` and `p256`, once stable, to leave their advisories behind.
- Trusted proxies by address and `SameSite=Strict` (2026-12-28.passkey-fixes says why not now).

## Risks

- webauthn-rs 0.5's serialised `Passkey` may hold internals 0.6 does not read back
  (`danger-credential-internals`): to check first, before promising the import.

## Schedule

Dates are estimates, not commitments; each step is shown to the owner before the next.

```mermaid
gantt
    title passgate
    dateFormat YYYY-MM-DD
    axisFormat %d %b
    section Released
    v0.3.0                                                 :milestone, done, m1, 2026-12-20, 0d
    Security review, v0.4.0                                :done, a1, 2026-12-26, 2d
    Passkey fixes, v0.4.1                                  :done, a2, 2026-12-28, 1d
    section 0.5.0
    What webauthn-rs 0.5 stored, against 0.6               :b1, 2027-01-04, 1d
    The import, Rust and Go, with tests                    :b2, after b1, 2d
    Release v0.5.0                                         :milestone, m2, after b2, 0d
    section jackbird
    jackbird's plan to adopt passgate (in jackbird)        :c1, after m2, 3d
```
