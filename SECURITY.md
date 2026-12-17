# Security Policy

## Supported versions

The v0.2.0 development branch is the active development line for security-related fixes.

| Version | Status |
| --- | --- |
| 0.2.0 development branch | Active development; security fixes are considered here. |
| 0.1.x | Legacy baseline; fixes are not guaranteed. |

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

HexForge is a local binary inspection and analysis utility. It does not intentionally execute inspected files or modify input files. The export command writes to a separate destination and refuses to overwrite an existing file.

File-signature matches and entropy values are indicators only. They are not malware detections, file validation, or safety guarantees. Treat files from untrusted sources as untrusted input, keep the application and Rust toolchain updated, and do not execute a file merely because HexForge recognizes its signature.

Reports will be reviewed when possible; no specific response or resolution time is guaranteed.
