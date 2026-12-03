# solaudit, rhaudit and debaudit

Read-only, offline security audits in the spirit of [Lynis](https://github.com/CISOfy/lynis):

| Script | For | Shell |
|---|---|---|
| `solaudit.sh` | Oracle Solaris 10 and 11, illumos | ksh |
| `rhaudit.sh` | Red Hat Enterprise Linux 7, 8, 9 and 10 and compatible distributions (CentOS, AlmaLinux, Rocky Linux, Oracle Linux); Amazon Linux 2 and 2023; SUSE Linux Enterprise Server 12 SP5, 15 and 16 and openSUSE Leap | bash |
| `debaudit.sh` | Debian 11, 12 and 13 and Ubuntu 20.04, 22.04, 24.04 and 26.04 LTS | bash |

Each is a single self-contained file; copy only the one that matches the host. All three follow the same flow, take the same options and write the same kind of report. Most of this page describes `solaudit.sh`; the [Red Hat section](#rhaudit-red-hat-enterprise-linux) and the [Debian and Ubuntu section](#debaudit-debian-and-ubuntu) list what differs.

## solaudit

A read-only, offline security audit for Oracle Solaris 10 and 11.

It is a single `ksh` script with no dependencies. It runs around 220 checks, including local privilege escalation paths and known vulnerabilities (CVEs), and writes one self-contained HTML report. For every check the report shows:

- the exact command(s) that were run
- their output
- a plain summary of what was found
- a suggested fix

Sample reports: [Solaris 10](sample-solaris10.html), [OpenIndiana](sample-openindiana.html), [AlmaLinux 9](sample-almalinux9.html), [CentOS 7](sample-centos7.html), [Amazon Linux 2023](sample-amazonlinux2023.html), [openSUSE Leap 15.6](sample-opensuse-leap156.html), [Ubuntu 24.04](sample-ubuntu2404.html) and [Debian 12](sample-debian12.html). Download and open them in a browser.

## Safe to run in production

- **Read-only.** Only commands that display state are run. Nothing is installed, restarted, enabled, disabled or edited.
- **Fixes are never applied.** Suggested fixes appear in the report as text for you to review and apply through your own change process.
- **Offline.** No command that opens a network connection is used: no DNS lookups, no pings, no package repository access. Home directories on NFS or autofs are skipped so the automounter is not triggered. The report loads no external resources.
- **Only the report is written.** The script writes the report file and a private temporary directory beside it, which is removed on exit. Both are created with `umask 077`.
- **Bounded.** Every command runs with standard input closed and under a timeout.
- **No secrets in the report.** Password hashes and SNMP community strings are never copied into it. Where a check looks for passwords in history or configuration files, only the file name and a count of matching lines are shown.
- **Nothing is exploited.** Vulnerability checks compare version and patch data with a list built into the script. No exploit code is included or run.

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

The output directory must already exist. A standard run takes about four minutes.

When it finishes it prints a summary and the report path:

```
Checks: 220   High: 8   Medium: 16   Low: 58   Passed: 126   Info: 11   Skipped: 1
Hardening index: 81 / 100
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
| `-d`, `--deep` | Also scan all local filesystems for setuid, world-writable and unowned files, and analyse the setuid programs found. See below. |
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
| Privilege escalation paths | See below |
| Network | IP forwarding, source routing, redirects, firewall, NFS shares and mounts |
| Services | telnet, FTP, r-commands, RPC, SNMP, sendmail, X11/XDMCP and other legacy services |
| SSH | Root login, protocol version, weak ciphers and MACs, key permissions |
| Cryptography and certificates | Weak or expiring certificates, readable private keys, Kerberos and IPsec algorithms, web server TLS |
| Logging and auditing | syslog rules, remote logging, Solaris auditing and its policy, login logging |
| Time synchronisation | Time synchronisation service |
| Filesystems and storage | Separate `/var`, `/tmp` size limit, nearly full filesystems |
| Software and patching | Patch or SRU level, recent patch activity, installed compilers |
| Zones | Zones with extra privileges or devices |
| Known vulnerabilities | See below |

Checks draw on the CIS Oracle Solaris benchmarks, the DISA STIG for Solaris 11, Oracle's security guidelines and Oracle's Critical Patch Update advisories.

### Privilege escalation paths

These checks look for ways a local user could become root. They cover the ground of Linux enumeration tools such as LinEnum and linuxprivchecker, translated to Solaris: RBAC and privileges in place of capabilities, SMF in place of systemd, zones in place of containers.

| Area | What is checked |
|---|---|
| sudo | Rules for programs that can start a shell or overwrite files, wildcards, `!` exclusions, kept environment variables; sudoers files and permitted programs that a non-root user can modify; a writable ticket directory or tickets shared between terminals |
| RBAC and privileges | Programs in `exec_attr` that a non-root user can modify; rights granted to every user in `policy.conf`; accounts with root-equivalent privileges such as `file_dac_write` or `proc_owner` |
| Running processes | Executables of root processes, and their parent directories, that a non-root user can modify |
| cron and log rotation | Every path in root's crontab and `logadm.conf`, including parent directories; files in `/tmp`; wildcards passed to tar, chown, rsync and similar |
| Search paths and libraries | Writable or relative directories on root's `PATH`; writable library directories; writable Perl and Python module directories; `LD_*` variables in start-up files; with `--deep`, unsafe `RPATH`/`RUNPATH` in setuid programs |
| Services and boot | SMF method programs, the SMF repository, manifests, `/etc/inittab` and `inetd.conf` programs |
| Setuid programs (`--deep`) | Writable setuid files, setuid shells, interpreters and scripts, and setuid files that no package delivered |
| Kernel and devices | Kernel modules and `/etc/system`; raw disk and kernel memory devices; regular accounts in the `sys` group, which can read raw disks |
| Zones | Zone paths open to global-zone users |
| Credentials | Readable shell histories and histories containing passwords, stored credentials in home directories, installation files with password hashes, Kerberos keytabs, LDAP and IPsec secrets, passwords in world-readable files under `/etc`; access control lists that let other users read the shadow file or key files; root's `screen` and `tmux` sessions |

For every file checked, the script also checks each parent directory, because a user who can write to a directory can replace the file inside it. The write test reads access control lists as well as permission bits (ZFS and UFS), so a root-owned file that an ACL lets another user modify is reported.

### Known vulnerabilities

The script compares the host with a built-in list of well-known Solaris vulnerabilities. It works offline, so the list is only as current as the script: data is as of December 2026.

| Platform | Compared | Vulnerabilities covered |
|---|---|---|
| Solaris 10 | Kernel patch level from `uname -v` and installed patch revisions from `showrev -p` | Kernel: CVE-2017-3623 (EBBISLAND), CVE-2012-0217, CVE-2017-3629/3630 (Stack Clash), CVE-2018-1171. Others: CVE-2020-14871 (libpam through SSH), CVE-2017-3622 (dtappgather, EXTREMEPARR), CVE-2019-2832 (dtprintinfo), CVE-2020-2696, CVE-2020-2851 and CVE-2021-2167 (dtsession), CVE-2020-2771 (whodo), CVE-2007-0882 (telnet) |
| Solaris 11.4 | SRU number from `uname -v` | Missed Critical Patch Updates, CVE-2018-14665 (Xorg), CVE-2019-3010 (xscreensaver), CVE-2020-14871, CVE-2020-2771, CVE-2021-4034 (pkexec) |
| Solaris 11.0 to 11.3 | Version of the `entire` package | Stack Clash, CVE-2019-3010, CVE-2020-2944, CVE-2020-2851, CVE-2020-14871, CVE-2021-3156 |
| illumos | Build date of the kernel package | CVE-2020-27678, CVE-2023-31284, CVE-2026-114586 |
| All | sudo and bash versions, or their patch level for Oracle's own packages | sudo: CVE-2019-14287, CVE-2019-18634, CVE-2021-3156, CVE-2023-22809, CVE-2025-32462, CVE-2025-32463. bash: Shellshock (CVE-2014-6271 and follow-ups) |

Limits to keep in mind:

- A pass means the host is not affected by the vulnerabilities in the list. It does not mean the host is fully patched.
- Oracle keeps old version numbers on its own sudo and bash packages and delivers fixes as patches, so those are judged by patch revision or SRU, not by version number.
- A Solaris 10 finding names the patch that delivered the fix. If a later patch replaced it, the report may still flag the host; check the patch history before acting.
- Where the affected component is a setuid program that is not installed, or its setuid bit has been removed, the check passes.

## Tested on

| Platform | Result |
|---|---|
| Oracle Solaris 10 1/13 x86 (ksh88) | Tested as root, as a normal user and with `--deep` |
| OpenIndiana Hipster (illumos, ksh93) | Tested as root, as a normal user and with `--deep` |
| Oracle Solaris 11.4 | Not yet tested on a real system. Its vulnerability checks were exercised only by simulating an 11.4 kernel version on OpenIndiana |
| SPARC | Not yet tested |

The privilege escalation checks were validated by planting each weakness in a test VM and confirming it was reported. On each tested platform a before/after comparison of the filesystem confirmed that the script changed nothing outside its report directory.

## rhaudit: Red Hat Enterprise Linux

`rhaudit.sh` is used exactly like `solaudit.sh`:

```sh
chmod +x rhaudit.sh
mkdir /var/tmp/audit
./rhaudit.sh -o /var/tmp/audit
```

The options (`-o`, `--deep`, `-t`, `-q`, `-V`, `-h`), exit codes, result levels, hardening index and report layout are the same. A standard run takes about ten seconds; `--deep` takes a minute or two on a small system. It runs around 200 checks.

The script detects the distribution family from `/etc/os-release` and adjusts itself: Red Hat and its rebuilds, Amazon Linux, or SUSE. There is one script for all three because they share rpm and systemd.

### Safety on Linux

The rules are the same as for Solaris: nothing is changed, nothing is sent, fixes are text only. Some Linux tools have side effects even when they only display information, so the script avoids them:

- **No `yum`, `dnf`, `zypper` or `subscription-manager`.** They contact repositories and write caches.
- **rpm runs without root privileges.** Run by root, even a query makes rpm write lock files into its database directory. The script runs every rpm command, including the `--deep` package verification, as user `nobody`.
- **Firewall rules are only listed when the firewall module is already loaded,** because listing them would otherwise load it.
- **`modprobe` is only used in dry-run mode** (`-n`).
- **Python is started with `-B`,** so it cannot write compiled files.

### What is checked

| Area | Examples |
|---|---|
| System | Release, support status (for example CentOS 7 and 8 end of life), reboot pending for a newer kernel |
| Boot and physical access | GRUB password, rescue mode authentication, Ctrl-Alt-Del, kernel command line, Secure Boot |
| Kernel hardening | ASLR, pointer and dmesg restrictions, ptrace scope, link protections, unprivileged BPF, core dumps, CPU vulnerability mitigations, rarely used modules |
| SELinux | Mode now and at boot, policy type, unconfined services |
| Accounts and authentication | Password hashing, pwquality, history, aging, faillock, `su` and sudo settings, PAM, SSSD and LDAP transport security, home directories |
| File permissions | Critical files; with `--deep`, setuid, world-writable and unowned files, and packaged binaries whose checksum changed |
| Network | IPv4 and IPv6 kernel parameters, firewalld, nftables or iptables, NFS exports and mounts, SNMP, listening ports |
| Services | Telnet, FTP, r-services, NIS, rpcbind, Samba, the systemd debug shell and other services a server rarely needs |
| SSH | Root login, effective settings from `sshd -T`, weak algorithms, host keys, authorized keys |
| Cryptography and certificates | System crypto policy, certificates, private keys, Kerberos, web server TLS |
| Logging and auditing | rsyslog and journald, remote logging, auditd, audit rule coverage and retention, AIDE |
| Time, filesystems, software | chrony, separate filesystems and mount options, last update, package signature checking, repositories |
| Privilege escalation paths | As for Solaris, plus polkit rules, file capabilities, systemd units and D-Bus services, container sockets, the docker, disk and libvirt groups, kickstart and cloud-init leftovers, credentials in `/etc/fstab` |
| Known vulnerabilities | See below |

### Amazon Linux and SUSE

| Area | What differs |
|---|---|
| Support status | Amazon Linux 2 end of support (30 June 2026) and Amazon Linux 2023; SUSE service packs in general support, LTSS only, or unsupported; openSUSE Leap end of life |
| Mandatory access control | SUSE 12 and 15 use AppArmor, so the AppArmor checks from `debaudit.sh` run there; SUSE 16 and Amazon Linux use SELinux |
| PAM | SUSE's `common-auth` and `common-password` layout; on SUSE the hash algorithm comes from `login.defs` |
| sudo | SUSE ships `Defaults targetpw` with `ALL ALL=(ALL) ALL`, which makes sudo ask for root's password from every account. This is reported (LOW); the same `ALL ALL=` rule without `targetpw` is reported as HIGH on any distribution |
| Packages | zypper repositories and `gpgcheck` settings under `/etc/zypp` |
| Installation leftovers | AutoYaST profiles as well as kickstart and cloud-init files |
| Known vulnerabilities | Amazon's fixed builds per kernel stream (4.14, 5.4, 5.10, 5.15 on Amazon Linux 2; 6.1, 6.12, 6.18 on 2023) and SUSE's first fixed builds per service pack |

On SUSE the running kernel is matched to its package with `rpm -qf` on the kernel image, because `uname -r` leaves out the last part of the package release. SUSE's azure and real-time kernels use different numbering and are not compared. One SUSE-specific vulnerability is included: CVE-2025-6018, where the PAM configuration gives console rights to SSH users.

### Known vulnerabilities on Red Hat

Red Hat backports fixes without changing the upstream version number, so the script compares Red Hat's own version-release strings. The running kernel and the sudo, polkit, glibc, openssh-server, bash, dhclient and libblockdev packages are compared with the first fixed build, taken from the Red Hat Security Data API (data as of December 2026).

The comparison is made per minor release, because a host on an older minor release with extended support has its own fixed builds. A build is compared with the fix for its own minor release; a minor release newer than every listed fix is treated as fixed; an older one that never received a fix is reported as such.

Covered: Dirty COW, Stack Clash, the DCCP and PIE kernel bugs, Mutagen Astronomy, the ptrace bug (CVE-2019-13272), Sequoia, the netfilter and nf_tables bugs (CVE-2021-22555, CVE-2022-32250, CVE-2023-32233, CVE-2024-1086), CVE-2022-0185, Dirty Pipe, CVE-2022-2588, the OverlayFS bug (CVE-2023-0386), CVE-2024-36971, CVE-2025-21756, CVE-2025-38352, Copy Fail (CVE-2026-31431), Dirty Frag (CVE-2026-43284), PwnKit, the polkit bypass (CVE-2021-3560), Baron Samedit and four other sudo bugs, Looney Tunables, regreSSHion, Shellshock, the DHCP client bug (CVE-2018-1111) and the libblockdev bug (CVE-2025-6019). Each is checked only on the major releases Red Hat lists as affected.

Limits:

- CentOS Stream, real-time kernels, Oracle's UEK kernel and third-party kernels use different numbering. Their kernel checks are skipped; the package checks still run.
- AlmaLinux and Rocky Linux normally use the same version-release strings as RHEL. Where a rebuild numbers a package differently the comparison can be wrong.
- Inside a container the kernel is the host's, there is no systemd, and many checks are skipped. Run the script on the host.

### Tested on

| Platform | Result |
|---|---|
| CentOS Linux 7.9 | Tested as root, as a normal user and with `--deep` |
| AlmaLinux 8.10 | Tested as root, as a normal user and with `--deep` |
| AlmaLinux 9.9 | Tested as root, as a normal user and with `--deep`; weaknesses were planted and confirmed reported |
| AlmaLinux 10.3 | Tested as root, as a normal user and with `--deep` |
| Amazon Linux 2 | Tested as root, as a normal user and with `--deep` |
| Amazon Linux 2023 | Tested as root, as a normal user and with `--deep` |
| openSUSE Leap 15.6 | Tested as root, as a normal user and with `--deep` |
| Red Hat Enterprise Linux itself, Rocky Linux, Oracle Linux, SUSE Linux Enterprise Server, SUSE 12 and 16 | Not yet tested |

On each tested platform a before/after comparison of the filesystem confirmed that the script changed nothing outside its report directory: only the system's own logs changed, and rpm's database files were untouched.

## debaudit: Debian and Ubuntu

`debaudit.sh` is used exactly like the other two:

```sh
chmod +x debaudit.sh
mkdir /var/tmp/audit
./debaudit.sh -o /var/tmp/audit
```

It runs around 200 checks. A standard run takes about ten seconds.

### Safety on Debian and Ubuntu

- **No `apt`, `apt-get`, `snap` or `pro`.** They write caches and can contact mirrors. Package facts are read with `dpkg-query` and, with `--deep`, `dpkg --verify`, which only read the dpkg database.
- **`ufw status` is not run,** because it lists firewall rules and that can load the firewall module. ufw is judged from its configuration file, and rules are listed only when the module is already loaded.
- **Pending updates are read from a file the system wrote earlier** (`/var/lib/update-notifier/updates-available`, Ubuntu only). The script contacts no repository.

### What differs from the Red Hat checks

| Area | Debian and Ubuntu version |
|---|---|
| Mandatory access control | AppArmor: enabled in the kernel, profiles in enforce mode, profiles in complain mode, unconfined processes |
| Accounts and PAM | The `common-auth`, `common-password` layout; yescrypt; `pam_faillock`, which is not enabled by default; `pam_wheel` with the `sudo` group |
| Support status | Ubuntu LTS standard support and ESM; Debian security support and LTS; `/var/run/reboot-required` |
| File permissions | Shadow files readable by group `shadow`; apt configuration; changed packaged binaries from `dpkg --verify` |
| Firewall | ufw, firewalld, nftables or iptables |
| Services | Debian unit names (`ssh`, `apache2`, `smbd`, `isc-dhcp-server` and so on), inetd, snapd |
| Software | apt signature settings (`trusted=yes`, `AllowUnauthenticated`), repositories, unattended-upgrades, pending updates |
| Privilege escalation | The `lxd`, `docker`, `disk` and `staff` groups; installer, preseed and cloud-init leftovers; netplan and Wi-Fi configuration files with passwords; snap and LXD sockets |

Debian makes `/usr/local` writable by group `staff` by design. The write test therefore accepts group `staff`, and membership of that group by a regular account is reported as root-equivalent instead.

### Known vulnerabilities on Debian and Ubuntu

Installed package versions are compared with the first fixed version for the host's release, using `dpkg --compare-versions`. The data comes from the Ubuntu security tracker and the Debian security tracker (as of December 2026). A check appears only on releases the tracker lists as affected.

Covered, kernel: CVE-2021-3493 and GameOver(lay) (Ubuntu OverlayFS), CVE-2021-22555, Sequoia, CVE-2022-0185, Dirty Pipe, CVE-2022-2588, CVE-2022-32250, CVE-2023-0386, CVE-2023-32233, CVE-2024-1086, CVE-2024-36971, CVE-2024-50264, CVE-2024-53141, CVE-2025-21756, CVE-2025-38236, CVE-2025-38352, Copy Fail, Dirty Frag and Fragnesia.

Covered, packages: PwnKit and the polkit bypass, Baron Samedit and three other sudo bugs, Looney Tunables, regreSSHion, the needrestart bugs (CVE-2024-48990 and related), two snap-confine bugs, the libblockdev bug (CVE-2025-6019) and the apport core dump leak (CVE-2025-5054).

Limits:

- Only the standard kernel of the release can be compared: Ubuntu's generic kernel (5.4, 5.15, 6.8 or 7.0) and Debian's own kernel. Ubuntu HWE, AWS, Azure, GCP and low-latency kernels and Debian backports kernels use their own version numbers; their kernel checks are skipped.
- On Ubuntu 20.04, fixes released after May 2025 exist only in the Ubuntu Pro (ESM) repository. A host without Pro is reported as vulnerable to those, which is accurate.
- Debian 11 hosts running the 6.1 kernel from `linux-6.1` are not compared.

### Tested on

| Platform | Result |
|---|---|
| Ubuntu 22.04 LTS | Tested as root, as a normal user and with `--deep`; an old kernel version was simulated to exercise the vulnerability checks |
| Ubuntu 24.04 LTS | Tested as root, as a normal user and with `--deep`; weaknesses were planted and confirmed reported |
| Debian 12 | Tested as root, as a normal user and with `--deep` |
| Debian 13 | Tested as root, as a normal user and with `--deep` |
| Ubuntu 20.04 and 26.04, Debian 11 | Not yet tested |

On each tested platform a before/after comparison of the filesystem confirmed that only the system's own logs and journal changed; the dpkg database was untouched.

## Notes

- Keep Unix (LF) line endings in both scripts. The included `.gitattributes` does this for Git on Windows. If you copy the file by another route and it arrives with CRLF endings, the shell will fail with syntax errors.
- On Solaris 10 the script prefers the tools in `/usr/xpg4/bin` (package `SUNWxcu4`). Without them it still runs but prints a note, as some pattern matches may be less accurate.
- Suggested fixes are starting points. Test them on a non-production host before applying them.

## License

MIT. See [LICENSE](LICENSE).
