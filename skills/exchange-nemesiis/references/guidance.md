# Microsoft guidance and local rules

The [Microsoft Security analysis and hunting queries](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) are the primary source. The checker embeds the 15 December 2026 snapshot of four SHA-256 values, five domains and two IPs. These are public campaign indicators. Never contact them. Check for revisions before operational decisions.

## Evidence strength

- For [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748), prioritize a burst of vbc.exe activity, App_Web_default.aspx.*.dll loading and an unusual child of the same w3wp.exe worker. Verify the full sequence in Defender XDR process and image-load telemetry. The local approximation accepts either compilation or an App_Web DLL followed by a child within ten seconds. ChainGUID uses Sysmon 1/7. ChainPID uses Security 4688 and can be affected by PID reuse. Neither measures burst intensity. Review application deployments.
- Separate exploit detections such as IISNemes.A!exchg from payload detections such as Convagent.DA/DB and Worm:Win32/IISNemes.A. IISLeak and IISMemLeak require separate investigation of [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519). An alert for one does not establish the other.
- Validate Sysmon 1/7 hashes, 3/22 destinations and 11 writes against process lineage. DNS alone cannot establish a connection. Check scheduled tasks, services, Defender exclusion changes and script blocks against approved changes. Verify Exchange transport agents and certificate access through incident response if execution is corroborated.
- P1 means urgent validation, P2 additional review, P3 supporting context. These priorities, path families and request windows are project heuristics. The checker implements only a subset of Microsoft's hunting guidance. It cannot inspect memory, establish exfiltration or verify patch compliance.

## Exchange checks

Verify applicable Windows, .NET Framework and Exchange updates against current Microsoft guidance. Check active antivirus, current security intelligence, AMSI provider, overrides and HttpRequestFilteringModule using [Exchange AMSI verification](https://learn.microsoft.com/exchange/antispam-and-antimalware/amsi-integration-with-exchange#how-to-verify-the-exchange-server-amsi-integration). Verify body scanning separately. Preserve evidence before remediation.

[Microsoft's load balancing guidance](https://learn.microsoft.com/exchange/architecture/client-access/load-balancing) documents per-protocol healthcheck.htm probes. Look for stable cadence and known monitor peers. A crawler may request robots.txt. An OWA error page may follow a legitimate redirect. Check the preceding response and compare against local baselines. Unrelated resource probes can signal broad scanning without identifying a specific exploit.
