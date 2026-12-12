# Security policy

## Reporting a vulnerability

Report a vulnerability in this copy of Simplex, or any bug that could affect
the safety of users' funds, privately through GitHub's vulnerability reporting
on the Sequentia node repository: the **Report a vulnerability** button under
its **Security** tab
(<https://github.com/ConcatenaLabs/Sequentia/security/advisories/new>). Name
this repository (`smplx`) in the report. The report is visible only to the
maintainers until it is published.

Please do not report security issues through public issues, pull requests or
chat channels.

In your report, include as much as you can:

- a description of the vulnerability and how it could be exploited
- its potential impact (theft of funds, a contract that can be spent by the
  wrong party, denial of service, privacy leak)
- steps or a test that reproduce it
- a proposed patch, if you have one

and a way for us to reach you with follow-up questions. Stack traces and
exploit scripts should never contain private keys or personal data.

## Flaws that are also in upstream Simplex

This repository is a fork of [Simplex](https://github.com/BlockstreamResearch/smplx)
by Blockstream Research. A flaw that also exists in upstream Simplex should be
reported to its maintainers as well, as described in upstream's own
[SECURITY.md](https://github.com/BlockstreamResearch/smplx/blob/master/SECURITY.md).
