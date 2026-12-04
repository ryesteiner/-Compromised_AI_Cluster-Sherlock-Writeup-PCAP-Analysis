# Investigating Suspicious Activity in an AI Cluster

Network traffic analysis · Wireshark · HTTP stream analysis · Incident documentation

> Portfolio case study based on a Hack The Box Sherlock lab. Draft reconstructed from analyst screenshots and the analyst’s account; not a production incident. Sherlock title remains to be confirmed. Contains lab spoilers.

## Executive summary

Reviewed evidence from a simulated Ray AI-cluster investigation shows command-oriented job submissions, a reverse-shell payload, and shell output reporting root privileges. An additional job requested access to `/home/secret.txt`. These artifacts support an assessment of command execution and attempted file access in the lab environment. A separate screenshot shows recovered text, but the underlying network response and export steps still need to be linked before this report treats file-content recovery as independently validated packet evidence.

The case study demonstrates interpretation of application-layer traffic and translation of technical observations into defensible security findings. Its scope is the supplied screenshots, not an independent re-analysis of the original capture.

## Skills demonstrated by the available artifacts

- **Traffic triage:** inspecting endpoint conversations and a host-focused packet view.
- **HTTP analysis:** examining Ray API request bodies, job status responses, and submission identifiers.
- **Evidence interpretation:** distinguishing accepted job submission, reported job state, and interactive shell output.
- **Incident communication:** separating observed activity, challenge-provided conclusions, and unresolved evidence gaps.

## Investigation context

The challenge scenario describes unusual traffic involving an externally accessible Ray service used for AI and machine-learning workloads. The task was to investigate the activity and assess its implications for the cluster.

The challenge answer screenshots identify Ray version `2.8.0`, public endpoint `3.72.0.226:8265`, and internal system `172.31.30.230` appears in the traffic and job metadata. The version and public/private relationship need their direct packet evidence documented; they are not independently established here from a deployment inventory.

**Evidence basis:** ten screenshots provided by the analyst. Their December 3, 2026 filenames reflect screenshot collection, not incident time. Visible HTTP response dates refer to April 12, 2024. Screenshot order and challenge-question order are not substitutes for an incident timeline.

## Selected investigation evidence

### Initial traffic overview

![Wireshark Conversations table showing endpoint pairs, ports and traffic statistics](assets/01-conversations.png)

*Figure 1 — Conversations overview (E02). I used this view to review communicating endpoints and service ports before narrowing the investigation. The open context menu partially obscures the selected conversation; this screenshot is not proof of scanning.*

### Exploit-related content in the captured traffic

![Captured HTTP stream excerpt containing Ray-related CVE text and usage examples](assets/02-exploit-context.png)

*Figure 2 — Transferred exploit-related content (E01). The captured text references Ray and CVE-2023-48022. It is an artifact observed during the investigation, not an authoritative advisory or proof that the exploit executed. The cropped excerpt omits unrelated repository metadata.*

## Key findings

### 1. Ray job responses expose command-oriented activity

An HTTP `200 OK` response displays job records with entrypoints including `whoami`, `ls`, and `pwd`. Visible records report `SUCCEEDED` and a driver exit code of `0`.

**Assessment:** the API response reports successful completion of these jobs. Their purpose and association with the suspected actor need to be established through the surrounding requests and source addresses.

**Security relevance:** these entrypoints warrant investigation when evaluating possible interactive discovery through a job-submission service.

![HTTP response containing Ray jobs with whoami, ls and pwd entrypoints](assets/03-api-job-records.png)

*Figure 3 — Command-oriented API job records (E04). The response lists discovery commands and reports successful job completion. Recognizing `whoami` as user-context discovery prompted my review of additional jobs.*

**Evidence:** E04.

### 2. A job contains a reverse-shell payload

A job-detail response contains a Bash entrypoint using `/dev/tcp/52.150.25.174/1337`, with status `RUNNING`. A separate stream screenshot shows shell commands and responses: `whoami` returns `root`, and `id` returns `uid=0(root) gid=0(root) groups=0(root)`.

**Assessment:** the artifacts support a reverse-shell interpretation and show a shell session reporting root privileges. The connecting evidence—socket endpoints, stream identifier, and timestamps—must be added to conclusively associate the shell screenshot with this specific job.

**Security relevance:** execution in the displayed root context could allow broad access within that execution environment. The screenshots do not establish host-versus-container boundaries or compromise of other cluster nodes.

![Ray job-detail request and response containing a reverse-shell entrypoint to 52.150.25.174 port 1337](assets/04-reverse-shell-job.png)

*Figure 4 — Reverse-shell job payload (E05). The highlighted destination provided an IP address for pivoting through the capture. The API reports the job as `RUNNING`; this response alone does not prove the network connection succeeded.*

![Captured shell dialogue showing whoami returning root and id reporting uid zero](assets/05-shell-output.png)

*Figure 5 — Shell output reporting root privileges (E06). The dialogue also shows directory enumeration. This is execution-context evidence; it does not independently establish host-versus-container boundaries or fully correlate the session with Figure 4.*

**Evidence:** E05 and E06.

### 3. A submitted job requests a local file

A `POST /api/jobs/` request contains the entrypoint `/usr/bin/cat /home/secret.txt`. The server responds `200 OK` and returns submission identifier `raysubmit_7WZE36LAkVxbNc1x`. The window identifies TCP stream `32708`.

**Assessment:** the request and response establish acceptance of a file-read job. They do not, alone, prove successful file access or content transfer. A later terminal screenshot shows a locally recovered text artifact; its connection to a specific captured response remains to be documented.

**Security relevance:** investigate whether the service was used to retrieve data outside legitimate workload requirements. The lab filename alone does not establish real-world data sensitivity.

![HTTP POST to the Ray jobs API submitting a command to read home secret dot txt and receiving a submission identifier](assets/06-file-read-job.png)

*Figure 6 — File-read job submission (E07). The request submits `/usr/bin/cat /home/secret.txt`, and the response returns a job identifier. Acceptance is distinct from successful file access and return of its contents. The original screenshot identifies TCP stream 32708; the cropped image focuses on the exchange.*

![Local terminal command inspecting exported text and displaying the recovered lab message](assets/07-recovered-message.png)

*Figure 7 — Inspection of recovered content (E08). I reported extracting this content through Wireshark’s HTTP object export feature. The crop excludes local account and host identifiers. The exact originating HTTP response and its association with the job remain unverified; this terminal image alone does not show network provenance.*

**Evidence:** E07 and E08.

## Selected time anchors

These are visible server-supplied HTTP `Date` values, not independently verified request timestamps. Do not infer the complete incident sequence from this table.

| Server-reported time (UTC) | Visible artifact | Evidence |
| --- | --- | --- |
| 2024-04-12 15:53:47 | Response containing completed command-oriented jobs | E04 |
| 2024-04-12 16:01:27 | Acceptance response for the file-read job | E07 |
| 2024-04-12 16:05:56 | Job-detail response reporting a running reverse-shell entrypoint | E05 |

The reverse-shell status was observed after the file-read acceptance response. This does not establish when the shell was first initiated.

## Business-oriented assessment

**Supported concern:** use of the job service for shell-oriented activity, shell output reporting root privileges, and a submitted local-file read.

**Potential impact:** unauthorized access to information available in the job execution context and interference with workloads. These are potential consequences, not demonstrated outcomes for the wider cluster.

**Not established:** disruption to model training, persistence, compromise of other nodes, production credentials exposure, or the extent of any data transfer.

**Recommended follow-up, not actions performed:**

1. Correlate the suspicious jobs with Ray service logs, authentication records, and host or container telemetry.
2. Establish the actual access controls and exposure of the job-submission endpoint; restrict access according to operational requirements.
3. Identify the shell's execution boundary and review the need for its reported privileges.
4. Recover the job output and associated network responses to establish what data was accessed and returned.
5. Preserve the capture and relevant logs before changing the environment.

## Investigation approach

The following sequence reflects the analyst's account of their workflow, supported where possible by the screenshots. It describes investigation order, not incident chronology.

1. **Establish an overview.** I began in Wireshark's Conversations view and sorted by port to review familiar and less familiar service ports.
2. **Develop an initial hypothesis.** A burst of exchanges involving one address prompted suspicion of port enumeration. I treated this as a lead, not a confirmed finding based on volume alone.
3. **Investigate API traffic.** After noticing API access, I examined HTTP GET request sources and narrowed the traffic with a contains filter for the string `ray`. The complete filter expression remains to be documented.
4. **Inspect relevant content.** I followed the traffic to investigate the resources being accessed and identified content containing CVE information and exploit-related code. That content informed the investigation but did not by itself prove exploitation.
5. **Expand from discovery to execution activity.** I identified `whoami` in the API job records as user-context discovery. Reviewing other jobs revealed a reverse-shell entrypoint directed at `52.150.25.174:1337`.
6. **Pivot and recover content.** I filtered by the reverse-shell destination and investigated related activity, identifying a file-retrieval operation and the associated address. I used Wireshark's HTTP object export feature to save recovered content locally and inspect its message. This was extraction from the capture, not a fresh download from a live endpoint.

**Remaining verification:** link the exported object to its originating response and file-read job, confirm the retrieval address, and reconcile the analyst's recalled filename `secrets.txt` with the request transcription `/home/secret.txt`. Working details and remaining questions are in [the analyst notes](ANALYST-NOTES.md).

A detailed [evidence register](EVIDENCE.md) records the screenshots, their support for each finding, and verification gaps. Seven cropped screenshot derivatives are included in `assets/` beside the findings they support. Original screenshots remain unchanged outside this draft. Challenge answer pages and lab credentials are excluded; nothing has been published to GitHub.

## Limitations and publication status

This is a screenshot-based draft, not a verified PCAP re-analysis. The analyst no longer has the original PCAP or exported content, so missing packet-level links cannot currently be reproduced. No filters, capture statistics, first-seen times, packet totals, CVE applicability, or actor attribution have been independently tested. Challenge-accepted answers are recorded separately in the evidence register and are not presented as independently reproduced findings.

Before publication: confirm the Sherlock title and applicable write-up permissions, resolve outstanding reasoning and transcription questions where the screenshots allow, and review the included image crops. Packet-level gaps must remain explicit unless the capture becomes available again. Remove this draft notice only after those checks.
