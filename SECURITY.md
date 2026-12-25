# Security Policy

## Supported versions

The v0.2.0 branch is the active development line for security-related fixes. No stable v0.2.0 release has been tagged yet.

| Version or branch | Support status |
| --- | --- |
| v0.2.0 development branch | Active; security fixes are considered here. |
| v0.1.x | Legacy baseline; no ongoing fixes are guaranteed. |
| Earlier versions and untagged snapshots | Unsupported. |
| main | Integration/default branch; active v0.2.0 development work is maintained on v0.2.0. |

A version is considered a stable release only after a release tag and published release notes exist.

## Reporting a vulnerability

Please do not publish details of an exploitable vulnerability in a public issue.

Use GitHub's **Report a vulnerability** option in the repository's Security tab when private vulnerability reporting is available. If that option is unavailable, contact the repository owner through their GitHub profile and request a private channel for the report.

Include, where possible:

- The affected HexForge commit or version and operating system.
- The exact command and relevant input conditions.
- Steps to reproduce the issue.
- Expected behavior and actual behavior.
- A proof of concept or sample file, provided it does not expose private or sensitive data.

Do not include secrets, personal data, or files you are not authorized to share.

## Security scope

HexForge is a local binary inspection and analysis utility. It treats input files as read-only and does not intentionally execute inspected content. Export writes to a separate destination and refuses to overwrite an existing file.

The format readers inspect selected headers only, including basic Mach-O thin and universal header fields. They are not full validators. String extraction, repeated-pattern analysis, and offset mapping use explicit output or memory limits, but users should still treat untrusted files as untrusted input and keep HexForge and the Rust toolchain updated.

File-signature matches, entropy values, and checksums are not malware verdicts or proof of authenticity. Compare checksums against trusted references and do not execute a file merely because HexForge recognizes its signature.

Reports will be reviewed when possible; no specific response or resolution time is guaranteed.
