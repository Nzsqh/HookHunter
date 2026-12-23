# HookHunter

HookHunter is a desktop application that looks for network indicators in suspicious files. It was written with information stealers in mind: many of them send stolen data to a Discord webhook or a Telegram bot, and the address is often still readable in the file.

Analysis is static and local. Files are read as bytes, never executed, and HookHunter does not contact anything it finds. There is no telemetry.

![HookHunter main window](assets/screenshot.png)

## Features

- Drag and drop of one or more files, analysed in the background
- Discord webhooks, including incomplete webhook endpoints
- Telegram Bot API references and bot tokens
- URLs, domains, IPv4 and IPv6 addresses
- ASCII, UTF-16LE and UTF-16BE strings
- Base64 strings that decode to readable text or to a Windows executable, with two levels of nesting
- YARA rules, with a small bundled set that you can extend
- MD5, SHA-1 and SHA-256 hashes
- A severity and a stated reason for each result
- JSON and TXT reports with credentials masked
- Deletion of a Discord webhook that you own or administer

### Indicators are not connections

Every result is a static indicator: the data is present in the file. That does not show that the program uses it, or that a connection was ever made. HookHunter does not capture traffic, so it never reports a communication as confirmed, and the reports say so explicitly. Confirming one requires a sandbox or a network capture.

Severity is there to help you decide what to read first. It is not a verdict on the file.

## Installation

Requirements: Windows 10 or 11, 64-bit, and Python 3.10 to 3.13. Python 3.14 is not supported yet because `yara-python` has no Windows package for it.

```bat
git clone https://github.com/Nzsqh/HookHunter.git
cd HookHunter
install.bat
```

`install.bat` creates a virtual environment in `.venv` and installs `requirements.txt`.

The code has no Windows-specific dependency. On Linux or macOS, create a virtual environment and install `requirements.txt` with pip.

## Usage

```bat
.venv\Scripts\python.exe main.py
```

Drop files on the window or select **Add files**. Select a result to see its source, its offsets in the file and the reason for its severity. **Export report** saves every analysed file as JSON or TXT.

Handle samples in an isolated virtual machine. HookHunter does not run them, but having them on disk is a risk in itself, and your antivirus may block or remove them.

### Masked values

Webhook tokens, bot tokens, URL passwords and common secret parameters are masked in the interface, in the clipboard and in reports. Webhook and bot tokens are replaced by a short hash, such as `[redacted:1a2b3c4d]`, so that you can tell whether two files share the same one. Reports contain file names but not full paths.

Masking relies on known formats. Read a report before you share it.

### Deleting a webhook

Select a complete Discord webhook, then **Delete webhook**. You have to state that you own it or are authorised to delete it, and type its ID. HookHunter then sends a single request to `discord.com`, which will see your IP address. This is the only feature that uses the network.

Do not use it on a webhook that belongs to someone else. Report it to Discord instead, since deleting it can also destroy evidence.

### Custom YARA rules

Rules are loaded at startup from the `.yar` and `.yara` files in `rules/`. The compiled application also reads a `rules` folder placed next to `HookHunter.exe`. A file that does not compile is skipped and reported as a warning. `include` statements are disabled.

HookHunter reads two metadata fields:

```yara
rule Example
{
    meta:
        description = "Shown as the reason for the result"
        severity = "medium"  // info, low, medium or high
    strings:
        $a = "example"
    condition:
        $a
}
```

## Building

Run `install.bat` once, then:

```bat
builder.bat
```

The result is `dist\HookHunter.exe`, a single file built with PyInstaller. It is not signed, so SmartScreen may show a warning. Antivirus products sometimes flag PyInstaller executables, and this one also contains detection rules that mention stealer strings.

## Limitations

- Packed, encrypted or compressed content is not unpacked. This includes archives and the scripts inside PyInstaller executables. An empty result does not mean that a file is safe.
- Strings that are built, reversed or decrypted at run time are generally missed. Base64 is the only encoding that is decoded.
- Only printable ASCII characters are extracted from the file, in 8-bit and UTF-16 form.
- Domains without a URL scheme are reported only in lowercase and for a fixed list of suffixes. Some code identifiers, such as `anchors.top`, still look like domains.
- Version numbers can look like IPv4 addresses. The obvious cases are filtered out.
- Files are limited to 256 MB and loaded in memory. At most 5,000 distinct indicators are kept per file.
- Tokens are recognised by their format. HookHunter does not check whether they are valid.

## Contributing

Issues and pull requests are welcome. To set up a development environment:

```bat
.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.venv\Scripts\python.exe -m pytest
```

Please add a test for any change in detection, and use synthetic data only. Never commit malware samples, real webhooks or real tokens. For a false positive, the string that caused it and some surrounding context are usually enough.

The code is organised as follows:

| Path | Content |
| --- | --- |
| `hookhunter/core/` | Extraction, detection, classification and reports, without any Qt dependency |
| `hookhunter/network/` | Webhook deletion |
| `hookhunter/ui/` | PySide6 interface |
| `rules/` | Bundled YARA rules |
| `tests/` | Unit and interface tests |

## License

HookHunter is released under the [MIT License](LICENSE).
