# Accessibility

HexForge aims to make binary file inspection usable from a range of terminal environments and assistive technologies. This document describes the accessibility considerations and known limitations of the v0.2.0 command-line interface.

## Current interface

HexForge is a command-line application. It does not currently provide a graphical interface, interactive terminal controls, animations, or color-dependent status indicators.

The output is plain text and does not require color to understand. Commands provide labels for files, sizes, offsets, counts, and analysis values. The ASCII preview is supplementary; byte values are also represented numerically.

## More manageable output

Use a smaller inspection width to shorten rows:

~~~bash
hexforge inspect sample.bin --width 8
~~~

Choose the representation that is easiest to review:

~~~bash
hexforge inspect sample.bin --format decimal
hexforge inspect sample.bin --format hex
hexforge inspect sample.bin --format binary
~~~

Limit the number of detailed search matches or comparison rows:

~~~bash
hexforge search sample.bin --ascii "header" --max-matches 20
hexforge compare original.bin modified.bin --max-diffs 20
~~~

Analysis can be exported to plain text or JSON for review in other tools:

~~~bash
hexforge export sample.bin --analysis all --format text --output report.txt
hexforge export sample.bin --analysis all --format json --output report.json
~~~

The export destination must not already exist.

## Assistive technology and terminal use

HexForge relies on the terminal and operating system for screen-reader, magnification, high-contrast, keyboard, and other accessibility support. Screen-reader behavior depends on the terminal, operating system, and assistive technology in use.

## Current limitations

- HexForge has not been formally audited against WCAG or a terminal accessibility standard.
- Screen-reader compatibility has not been comprehensively tested.
- Wide byte rows, binary output, full frequency tables, and JSON output can be verbose.
- The ASCII preview replaces non-printable bytes with periods. It is not a substitute for numeric byte representations.
- There is no one-byte-per-line or configurable-column mode yet.
- The application does not currently provide localization or user-configurable output language.

## Reporting an accessibility barrier

Please open an issue in the [HexForge repository](https://github.com/ItsWanheda/HexForge/issues) and include, where possible:

- The command you ran and a small description of the output.
- Your operating system and terminal application.
- The assistive technology involved, including its version when known.
- What you expected to happen and what happened instead.
- A suggested improvement, if you have one.

Do not include private data or the contents of sensitive files in a public issue. For a private or sensitive report, use the reporting guidance in [SECURITY.md](SECURITY.md).

## Future accessibility goals

Potential improvements include a one-byte-per-line mode, configurable output columns, stable output schemas, and manual checks with commonly used screen readers and terminal combinations. These are future considerations, not features currently available.
