# gitleaks rules

`gitleaks.toml` is `config/gitleaks.toml` from [gitleaks](https://github.com/gitleaks/gitleaks)
(MIT, see `LICENSE`), fetched 2026-10-07. Only the rule data is used; the gitleaks program
isn't bundled. `worker/jobs/security/gitleaks.py` reads it and translates the few Go
regex features Python lacks (`(?i)` mid-pattern, `\z`).
