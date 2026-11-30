# Security Policy

## Trust Boundaries

`spreading-bench` enforces fail-closed controls across SEC EDGAR retrieval, local caches, clean-room source policies, and private benchmark partitions. Review the boundaries below before enabling live collection or evaluating third-party manifests.

### SEC Fair-Access Identity

Live SEC EDGAR collection requires a valid contact address supplied via the `SPREADING_BENCH_SEC_CONTACT` environment variable or a local macOS Keychain entry (`spreading-bench-sec-contact`). `spreading-bench sec contact-check` validates format without printing the address. Never commit contact addresses or `.env` files to Git.

### External Raw Cache Isolation

All `spreading-bench sec` collection commands refuse any `--cache-root` located inside the repository checkout and verify a recorded, hash-matched collection gate before resolving contact credentials or constructing an HTTP transport.

### Clean-Room Source Policy and Denylist Pinning

`spreading_bench.cleanroom.guard` restricts outbound collection URLs to HTTPS hosts registered in `REGISTERED_SOURCE_HOSTS` and rejects any source or URL matching `configs/cleanroom-denylist.yaml`. The repository scanner verifies the SHA-256 hash of `configs/cleanroom-denylist.yaml` against `configs/project.yaml` and rejects symlinked repository material.

### Private Holdback and Release Gates

By default, `configs/project.yaml` blocks collection, remote creation, push, model execution, freeze timestamp submission, and publication. Release verification rejects any release candidate containing files matching private test partitions.

## Reporting a Vulnerability

Report security issues privately via GitHub Security Advisories on this repository. Include reproduction steps, OS and Python versions, and the relevant CLI or test output.
