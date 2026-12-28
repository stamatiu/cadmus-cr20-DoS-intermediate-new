# CADMUS CR-20 - Denial of Service (DoS)

### Cyber Range sandbox definition and provisioning

**Level:** Intermediate  
**Delivery:** Online, self-paced  
**Course duration:** 24 hours over two weeks  
**Technical baseline:** CR-20 v2.3.2

This repository provides the **sandbox topology, Ansible provisioning and supporting software** for the CADMUS CR-20 course. The training focuses on recognizing application-layer denial-of-service incidents, examining real laboratory telemetry, applying protective controls and documenting an evidence-based response.

One reusable sandbox architecture supports **six separate Cyber Range exercises**. Their training-definition JSON files, the Moodle course and student submissions are managed separately from this repository.

## At a glance

| Component | Implementation |
|---|---|
| Sandbox | `cr-wdos-int-001` |
| Machines | Four Ubuntu 24.04 laboratory hosts and one router |
| Web protection | Nginx, ModSecurity and OWASP Core Rule Set (CRS) |
| Monitoring | Zeek, Filebeat, Elasticsearch and Kibana |
| Practical work | Controlled traffic, analysis, mitigation and incident response |
| Evidence | Logs, captures, guided Markdown notes and exportable ZIP files |
| Learning platform | Moodle with six External Tool (LTI) activities |

## 1. Laboratory architecture

```text
                      CADMUS Cyber Range
                              |
                      router (10.10.0.1)
                              |
                      dos-switch /24
                         10.10.0.0/24
                              |
       +----------------------+----------------------+
       |                      |                      |
   attacker                 web-waf                sensor
  10.10.0.40               10.10.0.30             10.10.0.20
  traffic tools         Nginx, WAF, CRS          Zeek, PCAP
       |                 and Filebeat             Filebeat
       +----------------------+----------------------+
                              |
                            siem
                         10.10.0.10
                  Elasticsearch, Kibana,
                    evidence collection
```

| Node | Address | Flavor | Main role |
|---|---|---|---|
| `attacker` | `10.10.0.40` | `standard.small` | Authorized, bounded traffic generation |
| `web-waf` | `10.10.0.30` | `standard.small` | Web application and application protection |
| `sensor` | `10.10.0.20` | `standard.small` | Packet capture and Zeek observations |
| `siem` | `10.10.0.10` | `standard.large` | Search, dashboards and evidence export |
| `router` | `10.10.0.1` | `standard.small` | Laboratory routing |

The provisioned image is `ubuntu-noble-x86_64`. Host names, groups, network mappings and flavors are declared in [`topology.yml`](topology.yml). Resource availability must be checked against the target CADMUS installation.

### Monitoring and evidence flow

```mermaid
flowchart LR
    A[Attacker] --> W[Web application and WAF]
    W -->|Application and WAF records| F[Filebeat]
    S[Sensor and Zeek] -->|Network observations| F
    F --> E[Elasticsearch]
    E --> K[Kibana]
    W --> C[Evidence collection on SIEM]
    S --> C
    C --> N[Guided investigation notes]
    N --> Z[Evidence ZIP]
    Z --> M[Moodle submission]
```

## 2. Six practical exercises

The same sandbox design supports six independently registered CADMUS training definitions.

| Stage | Training focus | Duration |
|---|---|---|
| `CR-DOS-01` | Verify lab readiness and establish a normal traffic baseline | 180 min |
| `CR-DOS-02` | Detect and investigate an application-layer DoS incident | 180 min |
| `CR-DOS-03` | Apply WAF controls and assess protective effects | 180 min |
| `CR-DOS-04` | Reconstruct an incident timeline and response | 180 min |
| `CR-DOS-05` | Compare attacker and defender strategies | 180 min |
| `CR-DOS-06` | Complete a mixed-incident investigation and report | 150 min |

The individual `training_CR-DOS-01.json` through `training_CR-DOS-06.json` files are distributed in the separate CR-20 technical course package under `02_CR/training_definition/`. Stage-specific technical checks and note filenames are in [`stage_checks.json`](provisioning/files/stage_checks.json).

## 3. Software and design

- **Nginx, ModSecurity and OWASP CRS:** configurable protection and controlled web-layer mitigation tests.
- **Zeek and packet capture:** network observations and protocol-level evidence.
- **Filebeat, Elasticsearch and Kibana:** centralized log ingestion, searches and dashboards.
- **Python utilities:** test scenarios, measurements, mitigation profiles and evidence collection.
- **Guided investigation:** `notes.py` presents stage-specific prompts, while `evidence.py` collects and exports records.

Component versions and configuration are maintained in [`provisioning/group_vars/all.yml`](provisioning/group_vars/all.yml). Vendored command-logging components and third-party acknowledgments are described in [`THIRD_PARTY.md`](THIRD_PARTY.md).

## 4. Repository structure

```text
topology.yml                         Network, hosts and Ansible groups
THIRD_PARTY.md                       Third-party attribution
provisioning/
  playbook.yml                       Main Ansible playbook
  group_vars/all.yml                 Shared deployment settings
  files/
    backend.py                       Laboratory web application
    traffic.py                       Controlled traffic generation
    modsecurity.conf                 WAF configuration
    set_mitigation.py                Protection profiles
    capture.py, capture_api.py       Capture and log collection
    filebeat-waf.yml                 Web/WAF log forwarding
    filebeat-zeek.yml                Zeek log forwarding
    dashboards.ndjson                Kibana saved objects
    stage_checks.json                Exercise checks and note filenames
    verify_stage.py                  Technical stage verification
    notes.py                         Guided evidence notes
    evidence.py                      Evidence collection and ZIP export
    ...                              Additional lab utilities
  roles/
    trainee_access/                  Training-machine access
    common/                          Shared configuration
    web_waf/                         Web service and WAF
    sensor/                          Network monitoring
    siem/                            Central monitoring
    attacker/                        Traffic generation
    sandbox-logging*/                Command-logging roles
  templates/                         Provisioning templates
```

## 5. Deploy on CADMUS Cyber Range

1. Obtain the required CADMUS designer/organizer permissions and confirm that the platform can access this Git repository.
2. Check the image/flavor catalogue, resource capacity and the **Ansible Core 2.16+** requirement of the supplied `playbook.yml`.
3. Register or select a sandbox definition using this repository and a **reviewed Git commit SHA**. Do not assume that an existing definition automatically follows changes on `main`.
4. Check the topology and provisioning inventory, including platform-generated variables and MAN support if command logging is enabled.
5. Create one test sandbox pool, then inspect the provisioning logs and application/monitoring services.
6. Import or reuse the six individual CADMUS training definitions from the separate technical package.
7. Create a training instance for `CR-DOS-01`, associate the appropriate sandbox pool and perform a learner-level pilot before enabling the other stages.

Resource pools can be provisioned when needed instead of maintaining six simultaneously active laboratory environments. Pool reuse and allocation policies depend on the CADMUS installation.

## 6. Learner evidence workflow

The exercise scripts are installed on the laboratory machines. On the **SIEM VM**, a trainee can run, using the run identifier assigned for the exercise:

```bash
python3 /opt/cr-dos/evidence.py sync --stage CR-DOS-01 --run-id YOUR_RUN_ID
python3 /opt/cr-dos/notes.py --stage CR-DOS-01 --list-files
python3 /opt/cr-dos/notes.py --stage CR-DOS-01 --file baseline.md --show-guide
python3 /opt/cr-dos/notes.py --stage CR-DOS-01 --file baseline.md
python3 /opt/cr-dos/evidence.py export --stage CR-DOS-01 --run-id YOUR_RUN_ID
```

The export is stored as `~/exports/CR-DOS-01_YOUR_RUN_ID.zip`. Trainees must download this file to their own computer through a **platform-approved transfer method**, then submit it in Moodle. Exporting a ZIP inside the VM does not automatically transfer it to the trainee's computer.

## 7. Moodle and Cyber Range integration

The Moodle CR-20 course contains six **External Tool** activities. Each must be linked through the site's approved **LTI configuration** to the corresponding CADMUS training instance.

```text
Moodle lesson and automated quiz
                |
       External Tool (LTI)
                |
      CADMUS training instance
                |
       Assigned sandbox and VMs
                |
      Export and download evidence
                |
       Moodle evidence submission
```

The platform administrator must confirm LTI registration, trainee identity mapping, per-stage instance binding and any grade-return settings. The Moodle learning path is designed to be **self-paced**, without a discussion-forum requirement or instructor-approved progression. End-to-end launches and evidence transfers still require testing on the target installation.

## Security and project information

Use this configuration **only in authorized and isolated training environments**. Keep passwords, tokens, private keys and trainee evidence out of public Git history. Rotate shared laboratory credentials before deployment, and refer to private trainee instructions for VM access details.

**CADMUS - Cultivating Cybersecurity Defence Expertise with Mindful Readiness and Skills**  
Digital Europe Programme, Grant Agreement **101190006**.

Related resources: [CADMUS](https://cybersecurity-training.cti.gr/) | [Cyber Range](https://cr.cybersecurity-training.cti.gr/) | [CyberRangeCZ documentation](https://docs.platform.cyberrange.cz/)

*Views and opinions are those of the authors and do not necessarily reflect those of the European Union or the European Health and Digital Executive Agency (HaDEA). Neither the European Union nor the granting authority can be held responsible for them.*
