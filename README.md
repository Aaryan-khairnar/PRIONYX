# PRIONYX - Digital Forensic & Triage tool for Linux
---

PRIONYX is a lightweight Linux triage and system inspection tool written in C. It helps defenders, incident responders and forensic analysts quickly assess the state of a host during the early stages of an investigation.

The collector is a single binary that depends only on libc and avoids external shell utilities (no `ps`, `ss`, `crontab`, `getcap`, `last`, `dmesg`). It reads `/proc`, `/sys`, extended attributes, login records and log files directly, which makes it usable on minimal installs, containers, embedded systems, or hosts where the standard tooling may be missing or untrusted.

PRIONYX focuses on structured visibility, not exploitation. It collects host facts, scores security-relevant findings, and writes everything to a machine-readable `output.json`. A companion script, `prionyx_report.py`, then reads that JSON, throws away the noise, and tells you whether an intrusion happened and, if so, the path the attacker took.

```
                 +--------------------+      output.json      +------(TO BE DONE)-----+       (TO BE DONE)
 target host --> |  prionyx (C)       | --------------------> |  prionyx_report.py    | --> verdict + attack path
                 |  8 collector       |   scored findings     |  false-positive filter|     IOCs, next actions,
                 |  modules           |   per module          |  + cross-module links |     blind spots
                 +--------------------+                       +-----------------------+
```

---

## Objectives

* Enable fast and reliable system triage during incident response
* Provide a consolidated snapshot of host-level information
* Identify risky configurations and artifacts, and score them for prioritisation
* Reconstruct the attacker's path from independent pieces of evidence
* State clearly what the scan could *not* see, so "nothing found" is never over-trusted
* Work in environments with limited tooling or restricted access

PRIONYX is not a replacement for full forensic workflows. It is an initial assessment layer that tells you where to dig.

---

## Modules

| Module | What it collects |
|---|---|
| `system_info` | User identity, effective privileges, group memberships, hostname, kernel, architecture, process identifiers |
| `env_scan` | Environment variables classified by importance (execution paths, privilege transitions, session context) |
| `file_perm_enum` | SUID/SGID files, world-writable executables, executables in temp directories, hidden executables |
| `process_scan` | Processes from `/proc`: binary path, uid, ppid, cwd, command line, file descriptors, plus heuristics (execution from `/tmp`, memfd, deleted binaries, `/dev/tcp`, base64 decoding, name mismatch) |
| `network_scan` | Sockets from `/proc/net/{tcp,udp,raw,packet}` mapped to owning processes, interfaces and promiscuous mode, resolver config, `/etc/hosts` overrides |
| `cron_scan` | `/etc/crontab`, `cron.d`, per-user crontabs, `cron.{hourly,daily,weekly,monthly}` (script contents are scanned), anacron, `at` jobs, systemd timers (system and per-user) |
| `capability_scan` | File capabilities decoded from the `security.capability` xattr (no libcap), per-process capability sets, and the abuse potential of each capability |
| `log_collector` | Incident-relevant lines from auth/system/audit/kernel logs, kernel ring buffer, `wtmp`/`btmp`/`utmp` login records, shell history, log-tampering indicators |

### Details worth knowing

* **network_scan** resolves addresses and service names with `getnameinfo()` using `NI_NUMERICHOST`. It never performs DNS lookups, so it cannot hang or leak queries from a suspect host. Run as root to attribute sockets to processes.
* **cron_scan** does not just list jobs: it finds the real payload behind wrappers such as `bash -c`, `flock` or `nice`, checks whether it exists, who owns it and whether it is writable, and scans scripts for download-and-execute, reverse shells, SUID changes and account tampering.
* **capability_scan** knows about the capabilities that are effectively root (`CAP_SETUID`, `CAP_SYS_ADMIN`, `CAP_DAC_READ_SEARCH`, ...) and carries a one-line abuse note for each. Interpreters carrying capabilities are scored as direct privilege escalation.
* **log_collector** reads only the newest window of each log, keeps lines that match incident patterns, and counts every match so totals stay accurate. Captured text is reduced to printable ASCII because log content is attacker-controlled. Binary systemd journal files are inventoried but **not parsed**.

---

## Installation

Compile all modules into a single executable:

```bash
gcc -Wall -Wextra -O2 main.c modules/*.c -o prionyx
```

The analyzer needs only Python 3.8+ and the standard library.

The output location is set by the `OUTPUT_PATH` macro near the top of each module. `network_scan`, `cron_scan`, `capability_scan` and `log_collector` guard it with `#ifndef`, so `-DOUTPUT_PATH='"output.json"'` overrides it at build time. If an older module defines it unconditionally, change that one line in the source so every module writes to the same file.

Each module can also be built standalone for testing, for example:

```bash
cd modules
gcc -Wall -Wextra -O2 -DNETWORK_SCAN_STANDALONE network_scan.c -o /tmp/network_scan
```

(`-DCRON_SCAN_STANDALONE`, `-DCAPABILITY_SCAN_STANDALONE`, `-DLOG_COLLECTOR_STANDALONE` work the same way.)

---

## Usage

Collect:

```bash
sudo ./prionyx
```

This gives output.json, which is a collection of information collected, which then can further be used for analysis

> A report 

**Run the collector as root, on the host you are investigating.** Unprivileged runs cannot read other users' processes, `btmp`, `audit.log` or protected directories.  
A run inside a container or user namespace sees the container's filesystem, not the host's.  
The analyzer detects both situations and lowers the report's assurance score accordingly.

---

## Output format

The collector prints a summary per module to the terminal and merges one block per module into `output.json`:

```json
{
  "schema_version": "0.1.0",
  "tool": { "name": "PRIONYX", "version": "0.1" },
  "modules": {
    "system_info":     { "status": "ok",      "started_at": "...", "errors": [], "data": { } },
    "process_scan":    { "status": "partial", "started_at": "...", "errors": [ { "code": "EACCES", "target": "/proc/1/exe", "message": "...", "count": 1 } ], "data": { } },
    "network_scan":    { },
    "cron_scan":       { },
    "capability_scan": { },
    "log_collector":   { }
  }
}
```

* `status` is `ok` when everything was readable and `partial` when some paths were denied; `errors` aggregates denials by code and target with a count.
* Every flagged item carries `score`, `severity` and `issues[{tag, weight}]`. Severity is `high` for score >= 6, `medium` for >= 3, otherwise `low`.
* Items share ids across modules so the same thing can be joined:

| Id | Appears in |
|---|---|
| `proc:<pid>:<start_ticks>` | `process_scan`, `capability_scan` |
| `file:<path>` | `file_perm_enum`, `capability_scan`, `cron_scan` (payload links) |
| `net:<tcp\|udp>:<local port>` | `network_scan`, `process_scan` network links |
| `cron:<file>:<line>`, `timer:<unit file>` | `cron_scan` |
| `log:<path>`, `logevt:<n>`, `login:<n>` | `log_collector` |

---

## Reading raw findings: common false positives

| Finding | Usually means |
|---|---|
| `ORPHAN_ROOT` on many daemons with uid 65534 | You are looking at host root through a rootless user namespace (distrobox/podman): 65534 is the unmapped "overflow" uid |
| `NONROOT_EFFECTIVE_CAPS` with full capability sets | Same cause: capability sets are relative to a user namespace, so they are not host privileges |
| `NAME_MISMATCH` on `entrypoint`, `cpuUsage.sh`, ... | A script running under `bash`/`python`: the process name is the script, the binary is the interpreter |
| `SUID_ROOT` on `sudo`, `passwd`, `mount`, `pkexec`, ... | Standard distribution binaries |
| `RAW_SOCKET` | `ping`, NetworkManager, chrony and similar use raw ICMP sockets |
| `LISTEN_ANY` on 5353, 5355, 1900 | mDNS, LLMNR and SSDP discovery |
| `LOG_EMPTY` on `wtmp`/`btmp`/`lastlog` | Distributions that keep login history only in journald |

---

## Project Structure

```text
PRIONYX/
├── LICENSE
├── README.md
├── main.c
├── prionyx                  # compiled collector
├── prionyx_report.py        # attack-path analyzer
├── output.json              # collector output (generated)
├── modules/
│   ├── json_output.h        # shared JSON merge helper
│   ├── system_info.c /.h
│   ├── env_scan.c /.h
│   ├── file_perm_enum.c /.h
│   ├── process_scan.c /.h
│   ├── network_scan.c /.h
│   ├── cron_scan.c /.h
│   ├── capability_scan.c /.h
│   └── log_collector.c /.h
└── research/                # design notes and write-ups
```

---

## Limitations

* **Linux only**, and it trusts what the running kernel reports through `/proc` and the filesystem. A kernel-level rootkit can falsify all of it; for that threat model repeat key checks from trusted media.
* **Container and namespace views.** Inside a container the process and network views may be host-wide while file-based modules see only the container's filesystem. The analyzer flags this, but the right fix is to run PRIONYX on the host.
* **systemd journal files are not parsed.** On hosts without text auth logs, brute-force and login evidence lives there; the report tells you which `journalctl` commands to run.
* **Heuristics, not proof.** The patterns, weights and allow-lists are plain tables at the top of each file and of `prionyx_report.py`, meant to be tuned to your environment. The analyzer is rule-based: it reduces noise and connects evidence, it does not replace an analyst.
* **Shell history has no timestamps** in the common configurations, so history-derived steps are placed by kill-chain stage rather than by time.
* `jo_merge_module()` rewrites `output.json` non-atomically, so modules must run sequentially (as `main.c` does).

---

## Future Work

* PDF report generation from the analyzer's JSON (`-f json`), the originally planned reporting layer
* Parsing of binary systemd journals without external libraries
* Recording the user namespace of each process so capability and uid findings can be judged exactly instead of heuristically
* Hashing of flagged binaries and comparison between two scans of the same host (drift detection)
* Additional persistence locations (shell profiles, `ld.so.preload`, SSH `authorized_keys`, systemd services)

---

## License

This project is released under the MIT License and is intended for educational, research, and defensive security use.
