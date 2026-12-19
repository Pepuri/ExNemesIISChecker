# Worked example · Exchange behind Web Application Proxy

All observations below are invented. The fictional network inventory identifies Proxy A as a WAP peer. The original clients are unknown. Times are UTC on a fictional day. The example uses a 60-second window on either side of each alert.

## 1. What the host recorded

Defender recorded two exploit detections. Only the first has a corresponding action record. The available process log contains no matching worker child. Image-load telemetry is missing. Execution remains unresolved.

## 2. Requests through Proxy A

### First observed detection

| UTC | Request or event | HTTP | Count | Delta |
|---|---|---:|---:|---:|
| 03:10:02 | GET /owa/ | 302 | 1 | −6.4 s |
| 03:10:03 | GET /owa/auth/logon.aspx | 200 | 1 | −5.4 s |
| **03:10:08.400** | **Defender 1116 · IISNemes.A!exchg** | | | **0 s** |

The redirect and login page fit an ordinary sign-in flow. A 200 response for the login page says nothing about authentication success. Check the associated Defender action before describing the outcome.

### Follow-up detection · highest priority for request review

| UTC | Request or event | HTTP | Count | Delta |
|---|---|---:|---:|---:|
| 06:42:10 | GET /owa/robots.txt | 404 | 3 | −4.2 s |
| 06:42:12 | GET /owa/auth/errorCD.aspx | 302 | 2 | −2.2 s |
| 06:42:13 | GET /owa/healthcheck.htm | 200 | 1 | −1.2 s |
| **06:42:14.200** | **Defender 1116 · IISNemes.A!gen** | | | **0 s** |
| 06:42:16 | GET /owa/ | 302 | 1 | +1.8 s |

Three path families appeared within three seconds. Repeated crawler requests and direct error-page access warrant checking for automated discovery. The health request could be a scheduled probe. A shared proxy can combine traffic from unrelated clients. The missing Defender action makes this window the first one to investigate.

**Next check** — Compare WAP request IDs and upstream clients with the monitor schedule and redirect history. Then inspect worker activity around the alert. The displayed fractional differences come from subtracting timestamps with different precision. They do not imply subsecond IIS accuracy.

## 3. Activity without an alert

A separate peer requested only the health endpoint at a steady interval. Its schedule matched the approved monitor. Keep that activity as baseline context. Escalate if the peer changes behavior or independent host evidence appears.

## 4. Conclusion

The records support two detections and one unusual traffic cluster. Neither request attribution nor successful execution is established. Obtain the missing action and image-load records before closing the investigation.
