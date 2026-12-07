## What & why

<!-- One paragraph: the problem and the change. Link the roadmap phase or issue. -->

## How it was tested

- [ ] `make check` passes
- [ ] Tried against the lab / live model (if relevant): `make doctor`

## Security checklist

- [ ] No secret, token or real personal data added
- [ ] Untrusted data (logs, alerts) never reaches a prompt without the guard layer
- [ ] No action can run without going through the policy engine
