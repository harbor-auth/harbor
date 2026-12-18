# Plan: secure regional recovery proxy transport

## Objective

Require harbor-hot to reach regional management recovery over authenticated private HTTPS with hybrid TLS, bounded requests, and no redirects.

## Work

- Require an HTTPS management URL and private CA path; derive TLS server name from the management service URL.
- Build a dedicated cloned transport using private roots, hybrid TLS settings, timeouts, and redirects disabled.
- Continue stripping browser credential headers and inject only the configured proxy token.
- Add focused tests for credential injection, unsafe configuration, CA/name validation, and hybrid TLS policy.
- Run focused tests, commit, rebase, and push.
