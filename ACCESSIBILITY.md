# Accessibility

HexForge aims to make binary file inspection usable from a range of terminal environments and assistive technologies. This document describes the accessibility considerations and known limitations of the v0.2.0 command-line interface.

## Current interface

HexForge is a command-line application. It does not provide a graphical interface, interactive terminal controls, animations, or color-dependent status indicators. Output is plain text, with labels for files, sizes, offsets, counts, and analysis values.

## Manage output volume

Use smaller inspection rows:

~~~bash
hexforge inspect sample.bin --width 8
~~~

Limit verbose analysis output:

~~~bash
hexforge strings sample.bin --max-strings 30
hexforge nulls sample.bin --max-regions 20
hexforge patterns sample.bin --max-patterns 20
hexforge map sample.bin --max-segments 40
~~~

Use a narrower histogram:

~~~bash
hexforge histogram sample.bin --width 20
~~~

All analysis commands support versioned JSON output for scripting and downstream inspection. Aggregate file-level analysis can also be exported as text or JSON:

~~~bash
hexforge export sample.bin --analysis all --format text --output report.txt
~~~

The export destination must not already exist. Advanced focused analysis commands support `--json` for machine-readable output; text remains the default.

## Assistive technology and terminal use

HexForge relies on the terminal and operating system for screen-reader, magnification, high-contrast, keyboard, and other accessibility support. Screen-reader behavior depends on the terminal, operating system, and assistive technology in use.

Terminal output is plain text and does not require ANSI color support. The histogram uses repeated # characters and is not color-dependent. Numeric byte values and offsets accompany visual bars. Offset-map values are labeled rather than represented only through visual position.

## Current limitations

- HexForge has not been formally audited against WCAG or a terminal accessibility standard.
- Screen-reader compatibility has not been comprehensively tested.
- Long extracted strings, binary output, histograms, and structural details can still be verbose.
- The ASCII preview replaces non-printable bytes with periods. It is not a substitute for numeric byte representations.
- There is no one-byte-per-line or configurable-column mode yet.
- The application does not currently provide localization or user-configurable output language.

## Reporting an accessibility barrier

Please open an issue in the [HexForge repository](https://github.com/ItsWanheda/HexForge/issues). Include the command, operating system, terminal, assistive technology, expected behavior, and actual behavior. Do not include private data or sensitive file contents in a public issue. For private reports, follow [SECURITY.md](SECURITY.md).

## Future accessibility goals

Potential improvements include a one-byte-per-line mode, configurable output columns, stable machine-readable schemas for advanced commands, and manual checks with commonly used screen readers and terminal combinations. These are future considerations, not current features.
