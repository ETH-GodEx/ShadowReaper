# ShadowReaper 🕷️

> A lightweight reconnaissance CLI written in Go, built for authorised web and DNS security assessments.

![Version](https://img.shields.io/badge/version-v0.5--beta-333333) ![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white) ![Platform](https://img.shields.io/badge/platform-Linux%20amd64-FCC624?logo=linux&logoColor=black)

ShadowReaper brings HTTP content discovery and DNS subdomain enumeration into a single terminal workflow. It supports custom wordlists, response filtering, interactive configuration and plain-text reporting.

## 🎬 Demo

![ShadowReaper local lab demo](assets/shadowreaper-demo.gif)

Recorded output from a controlled localhost test using the v0.5-beta source compiled on Windows: four candidates, three successful responses, zero errors. The GIF replays that output; temporary paths are shortened for readability.

## 🔍 Features

| Capability | Description |
| --- | --- |
| HTTP discovery | Wordlist-driven discovery of web paths |
| DNS enumeration | Resolves candidate subdomains and reports DNS results |
| Response filters | Match or exclude HTTP status codes and response sizes |
| Catch-all detection | Identifies repeated responses that can produce false positives |
| Wordlists | Custom files, SecLists presets and saved paths |
| Interactive mode | Guided setup, path browsing and tab completion on Unix |
| Reporting | Live results, optional text report and error log |

## Getting started

The included v0.5-beta release is a Linux x86_64 executable built with Go 1.26.5. Review its help before running it in your own lab.

```bash
chmod +x shadowreaper_v0.5
./shadowreaper_v0.5 -h
```

| Option | Purpose |
| --- | --- |
| `-h` | Display available options |
| `-settings` / `-s` | Set default wordlists, filters and output paths |
| `-o` | Save a text report |
| `-O` | Append errors to a log |

Settings are stored in `~/.config/shadowreaper/config.json`. The terminal reports response length, timing, status and redirect details. Review results manually; a response match is not proof of a vulnerability.

## Build from source

Install Go from [go.dev/dl](https://go.dev/dl/), then clone this repository and open its directory in a terminal.

```bash
git clone https://github.com/Umang-004/ShadowReaper.git
cd ShadowReaper
```

| Platform | Native build command | Display help |
| --- | --- | --- |
| Linux | `go build -o shadowreaper main.go` | `./shadowreaper -h` |
| Windows (PowerShell) | `go build -o shadowreaper.exe main.go` | `.\shadowreaper.exe -h` |
| macOS | `go build -o shadowreaper main.go` | `./shadowreaper -h` |

Run the command on the corresponding operating system. The included prebuilt binary is Linux amd64 only; Windows and macOS users can build from source. Windows terminal menus have limitations; macOS execution has not been tested.

## 📦 Release details

| | |
| --- | --- |
| Version | v0.5-beta |
| Platform | Linux (amd64) |
| SHA-256 | `D9B6F89ECB223678F164F7E00884EE4FF5BEB7907F32234AC322E63E55E5A2AA` |

### Known limitations

- This beta supports status and response-size filtering, but has no dedicated extension filter.
- TLS certificate verification is disabled in the current implementation; HTTPS failures can trigger HTTP fallback. Do not use credentials or sensitive data with this build.
- Report files are overwritten when the same output path is reused.
- The interactive update check still points to an older repository location.

## Responsible use

Only test systems you own or have explicit permission to assess. Follow the agreed scope, respect service capacity and validate findings responsibly.

**Maintainer:** [Umang Patel](https://github.com/Umang-004)
