# CADMUS CR-20 - Denial of Service (DoS)

### Cyber Range sandbox definition and provisioning

**Course:** CR-20 - Denial of Service (DoS)  
**Level:** Intermediate  
**Delivery:** Online, self-paced  
**Course duration:** 24 hours over two weeks  
**Technical source baseline:** v2.3.2 (December 2026)

This repository provides the **sandbox topology, Ansible provisioning and lab software** for the [CADMUS](https://cybersecurity-training.cti.gr/) CR-20 training course. Learners investigate application-layer denial-of-service incidents, distinguish attack traffic from normal demand, apply web application firewall (WAF) controls, examine network and application telemetry, and produce evidence-based incident reports.

The laboratory is designed for the CADMUS Cyber Range platform. It implements **one reusable sandbox architecture** supporting **six separate practical exercises**. The Moodle learning materials, knowledge quizzes and six Cyber Range training definitions are maintained as complementary course resources rather than duplicated in this Git repository.

> **Training environment only.** Traffic generation, network inspection and protection experiments must run only in authorized, isolated lab environments. Do not direct the exercise tools at external services or networks.

## At a glance

| Item | Implementation |
|---|---|
| Sandbox identifier | `cr-wdos-int-001` in `topology.yml` |
| Lab nodes | 4 Ubuntu 24.04 hosts plus a router |
| Traffic analysis | Zeek, packet capture and Filebeat |
| Application protection | Nginx, ModSecurity and OWASP Core Rule Set |
| Central monitoring | Elasticsearch and Kibana |
| Exercise support | Python tools for traffic, scenarios, measurements and evidence |
| Learner evidence | Guided Markdown notes, technical records, captures and exported ZIPs |
| Learning platform | Moodle with six External Tool (LTI) activities |
| Live integration | Requires a CADMUS training instance, sandbox pool and confirmed LTI settings |

## 1. Architecture

```text
                      CADMUS Cyber Range
                        sandbox network

              WAN / internet-connection
                         |
                     router
                    10.10.0.1
                         |
                dos-switch /24
                   10.10.0.0/24
                         |
       +-----------------+-----------------+-----------------+
       |                 |                 |                 |
   attacker           web-waf           sensor             siem
  10.10.0.40         10.10.0.30       10.10.0.20       10.10.0.10
       |                 |                 |                 |
  Traffic tools    Nginx + CRS       Zeek + PCAP       Elasticsearch
                    ModSecurity       + Filebeat         + Kibana
                    + Filebeat                            + evidence
```

All four laboratory hosts use the `ubuntu-noble-x86_64` image in the supplied definition. The separate router connects the lab network. The CADMUS platform manages the control infrastructure, including any MAN services required for command logging.

| Node | IP address | Flavor in the supplied definition | Function |
|---|---|---|---|
| `siem` | `10.10.0.10` | `standard.large` | Elasticsearch, Kibana, evidence collection and export |
| `sensor` | `10.10.0.20` | `standard.small` | Packet capture, Zeek processing and telemetry forwarding |
| `web-waf` | `10.10.0.30` | `standard.small` | Training web application, Nginx, ModSecurity, CRS and access/audit records |
| `attacker` | `10.10.0.40` | `standard.small` | Bounded traffic generation for authorized experiments |
| `router` | `10.10.0.1` | `standard.small` | Routing for the lab network |

The example flavor configuration requires approximately **6 vCPUs, 24 GB RAM and 400 GB of disk** for the five explicitly defined nodes, excluding infrastructure overhead. Availability and resource limits must be confirmed on the target CADMUS installation before a pool is allocated.

### Monitoring and evidence flow

```mermaid
flowchart LR
    A[Attacker VM] --> W[Web application and WAF]
    W -->|Nginx and ModSecurity records| F[Filebeat]
    S[Sensor VM] -->|PCAP and Zeek logs| Z[Filebeat]
    F --> E[Elasticsearch on SIEM]
    Z --> E
    E --> K[Kibana dashboards]
    W --> C[Evidence collection]
    S --> C
    K --> L[Trainee investigation]
    C --> N[Guided notes on SIEM]
    N --> X[Evidence ZIP]
    X --> M[Moodle evidence submission]
```

## 2. Six practical exercises

The **same sandbox definition** supports six separately imported Cyber Range training definitions. These JSON files are supplied in the separate CR-20 technical course package under `02_CR/training_definition/`.

| Exercise | Focus | Estimated duration |
|---|---|---|
| `CR-DOS-01` | Check service health and establish normal traffic baseline | 180 min |
| `CR-DOS-02` | Detect an application DoS incident using traffic, logs and dashboards | 180 min |
| `CR-DOS-03` | Apply and evaluate protective controls and their impact on legitimate clients | 180 min |
| `CR-DOS-04` | Investigate an incident, construct a timeline and document response | 180 min |
| `CR-DOS-05` | Compare attacker and defender strategies across three rounds | 180 min |
| `CR-DOS-06` | Respond to a mixed incident and prepare final evidence and report | 150 min |

Each exercise defines its own practical tasks and expected evidence. See `provisioning/files/stage_checks.json` for the stage-specific technical completion markers and required filenames. The CR training JSON files are **not part of this sandbox-source repository** and must be imported separately if they are not already registered on the platform.

The latest Moodle course is designed for **self-paced completion**. Knowledge checks are automatically graded. Practical progress and evidence submissions do not rely on trainer approval as a prerequisite. A completed Moodle submission does not, by itself, establish that every technical finding is correct.

## 3. Software and design choices

- **Nginx + ModSecurity + OWASP CRS** provide baseline and protected profiles for controlled request filtering and application-rate experiments.
- **Zeek** processes captured network traffic on the sensor, with Filebeat forwarding resulting records.
- **Elasticsearch + Kibana** centralize observations and support searches and dashboards for investigation.
- **Python lab tools** generate controlled workloads, collect observations, apply authorized protection profiles, capture records and export evidence.
- **Guided evidence notes** help trainees interpret recorded data using concrete questions, without automatically inventing a security conclusion.
- **Vendored CADMUS/CyberRangeCZ logging roles** support shell command logging when enabled. Upstream attribution and licenses are documented in [`THIRD_PARTY.md`](THIRD_PARTY.md).

Selected versions and settings are defined in [`provisioning/group_vars/all.yml`](provisioning/group_vars/all.yml). The supplied baseline specifies Elasticsearch/Filebeat `8.12.2` and Zeek image `zeek/zeek:8.1`. These are package settings, not a claim that the latest upstream versions have been tested.

The experimental traffic and captures are constrained by the lab scripts and are intended only for the isolated course environment.

## 4. Repository layout

```text
README.md                         Course overview and deployment guidance
THIRD_PARTY.md                    Third-party roles, licensing and attribution
topology.yml                      Lab hosts, router, networks, groups and addresses
provisioning/
  playbook.yml                    Main multi-stage Ansible provisioning
  group_vars/all.yml              Shared lab settings and non-secret configuration
  files/
    backend.py                    Training application
    traffic.py                    Controlled application traffic
    set_mitigation.py             WAF/Nginx protection profiles
    modsecurity.conf              ModSecurity/CRS configuration
    capture.py                    Packet capture workflow
    capture_api.py                WAF-side capture and record export
    bootstrap_siem.py             SIEM health and dashboard bootstrap
    dashboards.ndjson             Kibana saved objects
    filebeat-waf.yml              WAF log forwarding
    filebeat-zeek.yml             Zeek log forwarding
    evidence.py                   Collect and export technical evidence
    notes.py                      Guided trainee investigation notes
    verify_stage.py               Check technical stage prerequisites
    stage_checks.json             Six-stage requirements and completion markers
    ...                           Additional scenario and monitoring utilities
  roles/
    trainee_access/               Trainee OS account and access setup
    common/                       Shared packages, aliases and helpers
    web_waf/                      Web service, WAF and log shipping
    sensor/                       Zeek and network capture
    siem/                         Elasticsearch, Kibana and dashboards
    attacker/                     Controlled traffic tools
    sandbox-logging*/             Vendored command-logging roles
  templates/
    siem-bootstrap.sh.j2          SIEM container bootstrap
```

## 5. Deploy on CADMUS Cyber Range

### Prerequisites

1. An authorized CADMUS account with the appropriate sandbox designer and organizer permissions, or assistance from the platform administrator.
2. Access to this Git repository from the CADMUS provisioning infrastructure.
3. Availability of the Ubuntu 24.04 image, the configured flavors and sufficient pool capacity.
4. **Ansible Core 2.16 or newer** on the provisioning controller, as required by the supplied `playbook.yml` for Python 3.12 targets.
5. Platform-generated trainee SSH public-key input. When command logging is enabled, the MAN host and platform-provided sandbox/pool identifiers must also be available.
6. Network access or internal mirrors for the required OS packages and pinned Docker images.

### Sandbox setup

1. In **Sandboxes > Definition**, register the Git URL:

   ```text
   https://github.com/stamatiu/cadmus-cr20-DoS-intermediate-new.git
   ```

2. Select the **full SHA of the reviewed Git commit**, rather than assuming that a pre-existing definition automatically follows subsequent changes on `main`.
3. Verify that `topology.yml` is recognized and that host images, flavors and networks match the target site.
4. Create a **test pool** from the reviewed definition and allocate only the resources needed for the initial CR-DOS-01 pilot.
5. Inspect provisioning logs for successful Ansible, service-health and telemetry initialization before distributing access to trainees.
6. Import the **six individual training JSON files** from the CR-20 technical package, or reuse the already released definitions if your account has access to them.
7. Create a training instance for CR-DOS-01 and associate the appropriate sandbox pool. Repeat for later stages when the pilot is successful.

> **Existing CADMUS registration:** Sandbox definition **41** has been used for CR-20 and points to this repository. Its displayed revision may still refer to an earlier commit. Confirm the effective revision with the CADMUS administrator before provisioning. Do not assume that editing GitHub updates an already allocated sandbox.

The earlier testing pool was removed to conserve resources. This is separate from the Git source and training definitions, which can remain registered.

### Resource conservation

Start with a single CR-DOS-01 test pool. The six exercises share the same underlying sandbox architecture, so six simultaneous running pools are not necessary for initial integration testing. Whether a pool can be reused between training instances depends on the platform's scheduling and isolation rules. Confirm that behavior with the administrator.

## 6. Trainee investigation and evidence

Learners access their assigned sandbox through CADMUS and use the course-specific operating-system account defined in the provisioning settings and **private learner guidance**. Administrative credentials and passwords are intentionally not repeated in this public README.

On the **SIEM VM**, run the tools below using the actual stage and run identifier from the exercise. The example uses a placeholder run ID.

```bash
# Collect original evidence from the lab nodes
python3 /opt/cr-dos/evidence.py sync --stage CR-DOS-01 --run-id YOUR_RUN_ID

# List the editable and automatically generated evidence files
python3 /opt/cr-dos/notes.py --stage CR-DOS-01 --list-files

# Display the questions for one investigation note
python3 /opt/cr-dos/notes.py --stage CR-DOS-01 --file baseline.md --show-guide

# Open an interactive note entry for the same file
python3 /opt/cr-dos/notes.py --stage CR-DOS-01 --file baseline.md

# Package the collected records and written notes
python3 /opt/cr-dos/evidence.py export --stage CR-DOS-01 --run-id YOUR_RUN_ID
```

The exported file is written to:

```text
~/exports/CR-DOS-01_YOUR_RUN_ID.zip
```

The ZIP may include packet captures, application/WAF logs, Zeek observations, measured results, guided notes and stage-specific CSV files. Its exact contents depend on the completed exercise and collected observations. For example, incident and capstone stages can generate a timeline CSV, while the comparison stage can generate round-by-round data.

**Important:** Creating the evidence ZIP inside the sandbox does **not** automatically download it to the trainee's computer. The organizer must validate a supported file-transfer route, and the trainee must download the ZIP locally before the sandbox expires. The ZIP is then uploaded through the corresponding Moodle assignment.

## 7. Moodle LMS and LTI integration

The CADMUS CR-20 Moodle course contains six **External Tool** activities, one for each practical exercise. The intended flow is:

```text
Moodle lesson and knowledge quiz
           |
           v
Moodle External Tool activity
           |
           v
CADMUS training instance for CR-DOS-0X
           |
           v
Assigned sandbox and exercise tasks
           |
           v
Evidence export and local ZIP download
           |
           v
Evidence submission back in Moodle
```

To activate these links, the LMS and Cyber Range administrators must confirm the site's approved LTI tool, learner-identity mapping and **stage-specific training-instance binding**. Never reuse an unrelated course's LTI instance ID, URL or secret. If grades are returned to Moodle, verify the score mapping and normalization before enabling it in production.

The self-paced Moodle progression policy is authoritative for the learning course. The six Cyber Range JSONs remain authoritative for the technical exercise steps. **LTI launch, evidence transfer and full learner progression require end-to-end testing** on the target CADMUS/Moodle installation.

## 8. Acceptance checks before releasing the course

- [ ] The chosen CADMUS definition references the reviewed Git commit, not an outdated revision.
- [ ] The sandbox allocates successfully with the target platform's Ansible version and logging inventory.
- [ ] All four lab hosts and the router become accessible through the approved learner workflow.
- [ ] The web application and WAF respond correctly in baseline and protected profiles.
- [ ] Zeek captures traffic and Filebeat forwards WAF/Zeek records to Elasticsearch.
- [ ] Kibana dashboards and time-filtered searches show real observations.
- [ ] `notes.py` provides stage-specific guidance and preserves trainee entries.
- [ ] `evidence.py sync` collects records and `evidence.py export` creates a valid ZIP.
- [ ] The learner can download the ZIP to a local computer using an administrator-approved route.
- [ ] Moodle launches CR-DOS-01 through the correct LTI binding and accepts its evidence submission.
- [ ] The same checks are repeated for the remaining five exercises before general release.

**Validation status:** Source/archive consistency checks and cross-package mapping have been performed. A complete live CR-20 deployment and Moodle-to-Cyber-Range trainee test are still required before describing this implementation as production validated.

## 9. Troubleshooting and operational notes

| Symptom | First checks |
|---|---|
| Definition shows an older revision | Compare the stored commit SHA with the intended Git commit. Ask the administrator whether a new definition or explicit revision update is required. |
| Ansible fails early on Ubuntu 24.04 | Confirm Ansible Core 2.16+, platform inventory variables, MAN connectivity and the trainee public key. |
| Services are running but Kibana is empty | Check clock synchronization, Filebeat containers, Zeek output and the Elasticsearch indices. |
| Protected WAF mode does not block requests | Inspect `modsecurity.conf`, the selected protection profile, Nginx configuration and actual audit records. |
| Evidence notes do not show questions | Check the deployed `/opt/cr-dos/notes.py` version and the installed `stage_checks.json`. |
| Evidence ZIP exists but cannot be downloaded | Confirm the approved SIEM-to-browser/local-computer transfer mechanism with the organizer. |
| Moodle cannot launch the exercise | Check the LTI tool registration, per-activity instance binding, sandbox pool and trainee authorization. |

## 10. Security and maintenance

- Keep production secrets, tokens, private keys and learner submissions out of Git history.
- The repository contains training configuration intended for a controlled environment. Review the shared trainee-account configuration and rotate credentials before public deployment.
- Use **pinned commits** for reproducible sandbox builds. Update definitions deliberately after code changes and record which commit each pilot used.
- Review resource quotas before allocating pools. Remove unused pools when the platform administrator requests it.
- Preserve the licenses of bundled third-party Ansible roles as documented in [`THIRD_PARTY.md`](THIRD_PARTY.md).

## Related resources

- [CADMUS CR-20 sandbox source repository](https://github.com/stamatiu/cadmus-cr20-DoS-intermediate-new)
- [CADMUS Cyber Range portal](https://cr.cybersecurity-training.cti.gr/)
- [CyberRangeCZ platform documentation](https://docs.platform.cyberrange.cz/)
- [Example CADMUS CR-14 sandbox README](https://github.com/aradovanJava/cadmus-cr-14-sandbox-definition)

---

**CADMUS - Cultivating Cybersecurity Defence Expertise with Mindful Readiness and Skills**  
Co-funded by the European Union under the Digital Europe Programme, Grant Agreement **101190006**.

*Views and opinions expressed are those of the authors and do not necessarily reflect those of the European Union or the European Health and Digital Executive Agency (HaDEA). Neither the European Union nor the granting authority can be held responsible for them.*
