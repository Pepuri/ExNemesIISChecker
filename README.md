# ExNemesIISChecker

Review Exchange Server logs for evidence associated with NemesIIS (CVE-2026-142748). Generate a standalone PowerShell checker or use the Codex skill to explain existing evidence. Independent community tool under the MIT license.

**[Read a fictional investigation](skills/exchange-nemesiis/references/example.md)** · [Microsoft sources and rule limits](skills/exchange-nemesiis/references/guidance.md) · [Skill instructions](skills/exchange-nemesiis/SKILL.md)

## Microsoft Guidance Coverage Matrix

This table maps the [Microsoft Security investigation guidance](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) to this independent checker. The indicator snapshot is dated **15 December 2026**. The checker does not refresh it online.

| Investigation question | Coverage | Evidence and limits |
|---|---|---|
| Did Defender flag an exploit or a payload? | Automated · selected names | Findings.csv lists Defender 1116–1119 matches for IISNemes, Convagent DA/DB and related names. Match actions by detection ID during review. An alert alone cannot establish execution. |
| Did Sysmon record a published payload hash? | Automated · logged hashes | KnownSHA256 compares four SHA-256 values with Sysmon 1 and 7. Files on disk are not scanned. |
| Was campaign infrastructure observed? | Automated · logged destinations | NetworkIndicator compares five domains and two IPs with Sysmon 3 and 22. A DNS lookup alone cannot establish a connection. |
| Did an IIS worker start an unexpected child after compilation? | Partial | ChainGUID links Sysmon 1/7 by host and worker GUID within 0–10 seconds of either vbc.exe or an App_Web DLL load. ChainPID uses Security 4688 and is weaker. |
| Is the stronger CVE-2026-142748 sequence present? | Manual correlation | Confirm repeated vbc.exe starts, an App_Web_default.aspx.*.dll load and a suspicious child on the same worker in endpoint telemetry. The checker does not count bursts or require all three. |
| Is there evidence specific to CVE-2026-105519? | Partial | Review IISLeak or IISMemLeak detections and worker errors separately. Correlate request, crash and authorization data manually. Do not merge these alerts into a NemesIIS verdict. |
| Is Exchange AMSI working? | Manual verification | Follow [Microsoft Learn](https://learn.microsoft.com/exchange/antispam-and-antimalware/amsi-integration-with-exchange) to verify the provider, overrides, module and body scanning settings. |
| Were transport agents or the Exchange Auth Certificate involved? | Manual investigation | Compare approved agent inventory and changes with audit evidence. Check certificate access or export events through incident response. Never collect private keys in reports. |
| Are updates installed, or was there memory-only execution? | Outside checker scope | Verify applicable updates from inventory. Memory analysis requires separate evidence and tooling. |

**Interpretation:** Automated rules depend on retained fields and enabled channels. Check Coverage.csv and EventCounts.csv for the relevant interval. A zero count can reflect absent telemetry.

### Project-specific analysis

The default ±60-second IIS timeline, peer grouping, one-minute path patterns, P1–P3 priorities and gap reports are local triage choices. Microsoft does not define these thresholds. The timeline window is independent of the 10-second worker correlation. Verify proxy roles before identifying WAP traffic.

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
