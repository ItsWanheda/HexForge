# Security Policy

## Supported versions

Security fixes are currently considered for the latest version only.

| Version | Support |
| --- | --- |
| 0.1.x | Current development line |

This policy may change as release branches are introduced.

## Reporting a vulnerability

Please do not publish details of an exploitable vulnerability in a public issue.

Use GitHub's **Report a vulnerability** option in the repository's Security tab when private vulnerability reporting is available. If that option is unavailable, contact the repository owner through their GitHub profile and request a private channel for the report.

Include, where possible:

- The affected HexForge version and operating system.
- The exact command and relevant input conditions.
- Steps to reproduce the issue.
- Expected behavior and actual behavior.
- A proof of concept or sample file, provided it does not expose private or sensitive data.

Do not include secrets, personal data, or files you are not authorized to share.

## Security scope

HexForge 0.1.x is a local, read-only file inspection utility. It does not intentionally execute inspected files or modify their contents. Treat files from untrusted sources as untrusted input, and keep the application and Rust toolchain updated.

A report is not a guarantee of a particular response or resolution time, but reports will be reviewed when possible.
