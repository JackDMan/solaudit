# solaudit

A read-only, offline security audit for Oracle Solaris 10 and 11, in the spirit of [Lynis](https://github.com/CISOfy/lynis).

It is a single `ksh` script with no dependencies. It runs around 180 checks and writes one self-contained HTML report. For every check the report shows:

- the exact command(s) that were run
- their output
- a plain summary of what was found
- a suggested fix

Sample reports: [Solaris 10](sample-solaris10.html) and [OpenIndiana](sample-openindiana.html). Download and open them in a browser.

## Safe to run in production

- **Read-only.** Only commands that display state are run. Nothing is installed, restarted, enabled, disabled or edited.
- **Fixes are never applied.** Suggested fixes appear in the report as text for you to review and apply through your own change process.
- **Offline.** No command that opens a network connection is used: no DNS lookups, no pings, no package repository access. Home directories on NFS or autofs are skipped so the automounter is not triggered. The report loads no external resources.
- **Only the report is written.** The script writes the report file and a private temporary directory beside it, which is removed on exit. Both are created with `umask 077`.
- **Bounded.** Every command runs with standard input closed and under a timeout.
- **No secrets in the report.** Password hashes and SNMP community strings are never copied into it.

If Solaris auditing is enabled on the host, the system's own audit trail will record the commands the script runs, as it does for any other process.

## Requirements

| | |
|---|---|
| Operating system | Oracle Solaris 10 or 11 (SunOS 5.10 / 5.11), or an illumos distribution such as OpenIndiana |
| Shell | `/usr/bin/ksh` (ksh88 on Solaris 10, ksh93 on Solaris 11) |
| Privileges | root for full coverage; works as a normal user with reduced coverage |
| Other software | none |

## Quick start

Copy `solaudit.sh` to the host, then:

```sh
chmod +x solaudit.sh
mkdir /var/tmp/audit
./solaudit.sh -o /var/tmp/audit
```

The output directory must already exist. A standard run takes about three minutes.

When it finishes it prints a summary and the report path:

```
Checks: 180   High: 2   Medium: 15   Low: 56   Passed: 99   Info: 8   Skipped: 0
Hardening index: 82 / 100
Report written to: /var/tmp/audit/solaudit-myhost-20261201-171502.html
```

Copy the HTML file to your workstation and open it in any browser.

## Options

```
./solaudit.sh [-o DIR] [--deep] [-t SECONDS] [-q]
```

| Option | Meaning |
|---|---|
| `-o DIR` | Directory for the report. Must exist and be writable. Default: current directory. |
| `-d`, `--deep` | Also scan all local filesystems for setuid, world-writable and unowned files. See below. |
| `-t SECONDS` | Timeout for each command. Default 60, minimum 5. |
| `-q` | Quiet: do not print one line per check. |
| `-V`, `--version` | Print the version and exit. |
| `-h`, `--help` | Print usage and exit. |

### Examples

Standard audit as root:

```sh
./solaudit.sh -o /var/tmp/audit
```

Full audit including the filesystem scan:

```sh
./solaudit.sh --deep -o /var/tmp/audit
```

Quiet run with a longer timeout, for a slow or heavily loaded host:

```sh
./solaudit.sh -q -t 120 -o /var/tmp/audit
```

### Deep mode

`--deep` walks every local filesystem, which is I/O heavy. It runs at the lowest CPU priority and never crosses into NFS or other remote filesystems, but on a host with a lot of storage consider running it outside peak hours.

### Running without root

As a normal user the script still runs. Checks that need to read protected files, such as `/etc/shadow`, are reported as SKIPPED rather than guessed.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Audit completed. Findings do not change the exit code. |
| 1 | Unsupported operating system, or the report could not be created. |
| 2 | Invalid option or timeout value. |

## Reading the report

Each check has one of these results:

| Result | Meaning |
|---|---|
| HIGH | A serious weakness that should be fixed first |
| MEDIUM | A weakness worth fixing |
| LOW | A minor weakness or hardening opportunity |
| PASS | The check found the expected secure setting |
| INFO | Information for review; not scored |
| SKIPPED | The check could not run, usually because it needs root or the feature is not installed |

The report opens with a summary and a list of issues by severity. You can filter by result, search the text, and expand any check to see its commands, output and suggested fix. It prints cleanly for filing.

The **hardening index** is the share of points earned by the scored checks, from 0 to 100. Use it to track progress between runs on the same host. It is not a compliance statement.

The report lists account names, network settings and weaknesses of the host, so treat it as confidential.

## What is checked

| Area | Examples |
|---|---|
| System | Release, vendor support status, uptime |
| Boot and physical access | Firmware and boot loader password, single-user login, serial logins, keyboard abort |
| Kernel hardening | Non-executable stack and heap, ASLR, core dumps, runtime linker configuration |
| Accounts and authentication | Password policy and hashing algorithm, empty passwords, duplicate UIDs, RBAC, sudo, cron access, home directory permissions |
| File permissions | System file ownership and modes; setuid, world-writable and unowned files with `--deep` |
| Network | IP forwarding, source routing, redirects, firewall, NFS shares and mounts |
| Services | telnet, FTP, r-commands, RPC, SNMP, sendmail, X11/XDMCP and other legacy services |
| SSH | Root login, protocol version, weak ciphers and MACs, key permissions |
| Cryptography and certificates | Weak or expiring certificates, readable private keys, Kerberos and IPsec algorithms, web server TLS |
| Logging and auditing | syslog rules, remote logging, Solaris auditing and its policy, login logging |
| Time synchronisation | Time synchronisation service |
| Filesystems and storage | Separate `/var`, `/tmp` size limit, nearly full filesystems |
| Software and patching | Patch or SRU level, recent patch activity, installed compilers |
| Zones | Zones with extra privileges or devices |

Checks draw on the CIS Oracle Solaris benchmarks, the DISA STIG for Solaris 11 and Oracle's security guidelines.

## Tested on

| Platform | Result |
|---|---|
| Oracle Solaris 10 1/13 x86 (ksh88) | Tested as root, as a normal user and with `--deep` |
| OpenIndiana Hipster (illumos, ksh93) | Tested as root, as a normal user and with `--deep` |
| Oracle Solaris 11.4 | Not yet tested on a real system |
| SPARC | Not yet tested |

On each tested platform a before/after comparison of the filesystem confirmed that the script changed nothing outside its report directory.

## Notes

- Keep Unix (LF) line endings in `solaudit.sh`. The included `.gitattributes` does this for Git on Windows. If you copy the file by another route and it arrives with CRLF endings, ksh will fail with syntax errors.
- On Solaris 10 the script prefers the tools in `/usr/xpg4/bin` (package `SUNWxcu4`). Without them it still runs but prints a note, as some pattern matches may be less accurate.
- Suggested fixes are starting points. Test them on a non-production host before applying them.

## License

MIT. See [LICENSE](LICENSE).
