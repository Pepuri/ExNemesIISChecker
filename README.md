# ExNemesIISChecker

Review Exchange Server logs for evidence associated with NemesIIS (CVE-2026-142748). Generate a standalone PowerShell checker or use the Codex skill to explain existing evidence. Independent community tool under the MIT license.

**[Read a fictional investigation](skills/exchange-nemesiis/references/example.md)** · [Microsoft sources and rule limits](skills/exchange-nemesiis/references/guidance.md) · [Skill instructions](skills/exchange-nemesiis/SKILL.md)

## What deserves a closer look?

The checker places IIS requests around each of the first ten matching Defender detections. It also reviews tracked path families across the entire interval, even when no alert exists.

| Pattern | Local rule | What to verify |
|---|---|---|
| MixedPaths | At least two tracked families | Compare crawler, OWA error, health and unrelated resource requests against proxy logs. |
| ResourceProbe | Unexpected resource such as /.env or /.git/config | Check other requests and response details. A 404 does not identify an exploit. |
| RepeatedPathFamily | Five or more crawler or error-page requests in a single-family group | Compare normal frequency and redirects. |
| HealthOnly | Only health probes among tracked paths | Verify monitor address and cadence. |

Groups use the IIS directory, observed peer and fixed UTC minute. Mixed groups take precedence. Unknown peers remain unclassified. Check adjacent minutes for split sequences. Multiple clients can share a proxy. These rules are triage aids and do not assign a malware verdict.

## Generate a checker

From the repository root on Windows, use Windows PowerShell 5.1 or PowerShell 7. Choose an existing private working directory outside this repository. The generator refuses to overwrite files and prints SHA-256.

~~~powershell
$case = Join-Path $env:LOCALAPPDATA ('ExchangeReview-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $case
$checker = Join-Path $case 'Invoke-ExNemesIIS.ps1'
.\skills\exchange-nemesiis\scripts\New-Checker.ps1 -Destination $checker -Days 30 -WindowSeconds 60
~~~

Choose one mode. Replace example paths with local folders for one server. Collection requires access to the selected channels, including Security. The checker reads local evidence and writes new reports. It does not upload data, probe endpoints or change server settings.

~~~powershell
# Archived evidence. Either input root may be omitted.
& $checker -Offline -EvtxRoot .\Events -IisRoot .\IIS -OutputRoot $case

# Local channels and the default IIS directory. Specify -IisRoot for custom locations.
& $checker -Live -OutputRoot $case

# Compatible prior JSONL export
& $checker -ReviewFolder .\Export -OutputRoot $case
~~~

The lookback ends at run time. Use -Days 1 through 3650 and -WindowSeconds 1 through 600. W3C .log files require a #Fields header with date and time. Include c-ip, cs-method, cs-uri-stem and sc-status. JSONL mode expects Events.jsonl with Id and XML, Requests.jsonl with UTC, IP, Method, URI, Status, Source and Line, and optional Summary.csv with Source and Status.

## Read the private results

- Start with Summary.html. Timeline groups combine identical displayed routes, methods, times and statuses across peers. Unlisted paths are collapsed. The preview retains up to 100 groups per episode.
- Check Coverage.csv, EventCounts.csv and Gaps.csv before interpreting silence. Gaps cover only missing dates between a directory's first and last observed requests.
- Use Findings.csv for event references, IISContext.csv for selected requests, ContextIPs.csv for selected peer counts and RequestPatterns.csv for all tracked groups. Context timestamps are relative to the nearest eligible event, which may differ from the alert in the HTML.
- Keep **all outputs private**. CSVs can contain internal paths, hostnames, IP addresses and event evidence. High-volume monitoring can produce large files. Restrict input scope and check available disk.

## Use with Codex

Copy the entire skills/exchange-nemesiis directory into your Codex skills directory and start a new session. Try these prompts.

> $exchange-nemesiis Generate a standalone 14-day checker with a 90-second window. Do not run it.

> $exchange-nemesiis Review this report folder. Explain the first and follow-up detections, unusual paths, plausible alternatives and missing evidence.

## Validation

Run .\tests\Smoke.ps1 from the repository root. It creates synthetic inputs and reports under the Windows temporary directory. Tests cover offline JSONL and W3C parsing, time offsets, repetition, invalid rows and separation of health probes from mixed activity. Live Exchange and archived EVTX require environment-specific validation.
