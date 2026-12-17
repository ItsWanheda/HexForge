# Accessibility

HexForge aims to make binary file inspection usable from a range of terminal environments and assistive technologies. This document describes the accessibility considerations and known limitations of the current command-line interface.

## Current interface

HexForge 0.1.x is a command-line application. It does not currently provide a graphical interface, interactive terminal controls, animations, or color-dependent status indicators.

The current output is plain text and does not require color to understand:

- File name, size, and starting offset are printed as labeled text.
- Byte values are displayed as hexadecimal, decimal, binary, or a combination of these formats.
- Each row includes a hexadecimal offset.
- The ASCII preview is supplementary; it is not the only way byte values are represented.
- Errors are written to standard error as text.

## Assistive technology and terminal use

HexForge relies on the terminal and operating system for screen-reader, magnification, high-contrast, keyboard, and other accessibility support.

For a more compact output, use a smaller row width:

```bash
hexforge sample.bin --width 8
```

Choose the representation that is easiest to review:

```bash
hexforge sample.bin --format decimal
hexforge sample.bin --format hex
hexforge sample.bin --format binary
```

The `--help` option describes available command-line options without requiring interactive navigation:

```bash
hexforge --help
```

## Current limitations

- HexForge has not yet been formally audited against WCAG or a terminal accessibility standard.
- Screen-reader behavior depends on the terminal, operating system, and assistive technology in use; compatibility has not been comprehensively tested.
- Wide rows and binary output can produce long lines that may be difficult to navigate with magnification or screen readers.
- The ASCII preview replaces non-printable bytes with periods. It is only a visual aid and must not be used as a substitute for the numeric byte columns.
- HexForge does not currently provide configurable labels, delimiters, machine-readable output, or a one-byte-per-line mode.
- The application does not currently provide localization or user-configurable output language.

## Reporting an accessibility barrier

Accessibility feedback and feature requests are welcome.

Please open an issue in the [HexForge repository](https://github.com/ItsWanheda/HexForge/issues) and include, where possible:

- The command you ran and a small description of the output.
- Your operating system and terminal application.
- The assistive technology involved, including its version when known.
- What you expected to happen and what happened instead.
- A suggested improvement, if you have one.

Do not include private data or the contents of sensitive files in a public issue. For a private or sensitive report, use the reporting guidance in [SECURITY.md](SECURITY.md).

## Accessibility goals

As HexForge develops, accessibility improvements may include:

- A one-byte-per-line output mode for easier assistive-technology navigation.
- Stable, machine-readable output such as JSON.
- Configurable separators and column selection.
- Tests or manual checks with commonly used screen readers and terminal combinations.
- Clear documentation of terminal-specific limitations.

These are future considerations, not features currently available.
