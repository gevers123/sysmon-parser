# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Status

The parser (`parser.py`) is implemented and working. **When resuming, read [STATE.md](STATE.md) first** for the current working state (git status, what runs, next steps); [HANDOFF.md](HANDOFF.md) has the fuller orientation and design rationale. The Commands section below is still a TODO.

## Project purpose

A Python tool that parses Sysmon XML event logs and extracts key fields from **Event ID 1 (Process Creation)** events into JSON.

- **Input**: Sysmon events as XML (exported/rendered event records).
- **Scope**: only Event ID 1 (Process Creation). Other event IDs are out of scope unless the spec changes.
- **Output**: JSON — a single object per event, or a JSON array when multiple events are parsed.

## Fields to extract (Event ID 1)

Extract exactly these fields from each Process Creation event:

- `EventID`
- `UtcTime`
- `Image` — process path
- `CommandLine`
- `User`
- `IntegrityLevel`
- `ParentImage`
- `ParentCommandLine`
- `Computer`
- `Hashes`

Notes for implementers:
- In rendered Sysmon XML, most of these live as `<Data Name="...">value</Data>` elements under `<EventData>`; `Computer` is an element under `<System>`. Map by the `Name` attribute, not by element position.
- Sysmon XML typically uses the Windows Event schema namespace (`http://schemas.microsoft.com/win/2004/08/events/event`). Handle the namespace when querying, or strip/ignore it consistently.
- `Hashes` is a single comma-separated string (e.g. `SHA256=...,MD5=...`); decide whether to keep it raw or split into a sub-object, and keep that choice consistent.
- A field may be missing on some events — emit a stable key set (e.g. `null` for absent fields) rather than dropping keys.

## Commands

_To fill in once code exists — the run/test/lint/format commands and the main entry point._
