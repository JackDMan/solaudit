#!/bin/bash
#
# rhaudit - read-only, offline security audit for Red Hat Enterprise Linux
#
# For RHEL 7, 8, 9 and 10 and the distributions built from them (CentOS,
# AlmaLinux, Rocky Linux, Oracle Linux), for Amazon Linux 2 and 2023, and for
# SUSE Linux Enterprise Server and openSUSE Leap. It follows the same flow as its
# Solaris sibling, solaudit: it produces one self-contained HTML report that
# shows, for every check: the exact command(s) run, their output, a summary of
# the finding and a suggested fix.
#
# SAFETY DESIGN
#   * Read-only. Only "show/list/get" style commands are run. Nothing is
#     installed, restarted, enabled, disabled or edited. Fixes are printed in
#     the report as text only - they are never executed.
#   * The only things written are the report file and a private temporary
#     directory next to it (removed on exit). Both are created with umask 077.
#   * Offline. No command that opens a network connection is used: no DNS
#     lookups, no pings, no yum/dnf/zypper, no subscription-manager. Home directories
#     on NFS/autofs/CIFS mounts are skipped so the automounter is not
#     triggered. The HTML report loads no external resources.
#   * No kernel state is changed. Firewall rules are listed only when the
#     firewall module is already loaded, because listing them would otherwise
#     load it. "modprobe" is only ever used in dry-run mode (-n).
#   * Package queries (rpm -q) run without root privileges where possible, so
#     rpm cannot create or refresh lock files in its database directory.
#   * Every command runs with stdin from /dev/null and under a timeout.
#   * The full filesystem scan (setuid, world-writable, unowned files, file
#     capabilities, package verification) is I/O heavy, so it only runs with
#     --deep, at the lowest CPU and I/O priority, and only on local
#     filesystems.
#   * Password hashes and SNMP community strings are never copied into the
#     report. Where files are searched for passwords, only file names and
#     match counts are reported.
#   * Known vulnerabilities (CVEs) are found by comparing kernel and package
#     versions with a list built into the script. No exploit is included or
#     run.
#
# USAGE
#   ./rhaudit.sh [-o DIR] [--deep] [-t SECONDS] [-q]
#
#     -o DIR        directory for the report (default: current directory)
#     -d, --deep    also run the full local-filesystem scan
#     -t SECONDS    per-command timeout (default 60)
#     -q            quiet: do not print one line per check
#     -h, --help    this text
#
#   Run as root for full coverage. As a normal user the checks that need to
#   read protected files are reported as SKIPPED.
#

VERSION="1.0.0"

PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
LANG=C
export LC_ALL LANG
unset ENV BASH_ENV CDPATH LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT PYTHONPATH PERL5LIB
umask 077

OUTDIR=.
DEEP=0
QUIET=0
FORCE_OS=0
AS_REL=""
AS_KREL=""
CMD_TIMEOUT=60
DEEP_TIMEOUT=7200
MAXL=200

usage() {
  sed -n '2,/^$/p' "$0" | sed -e 's/^# \{0,1\}//' -e 's/^#$//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    -o) shift; OUTDIR=$1 ;;
    -d|--deep) DEEP=1 ;;
    -t) shift; CMD_TIMEOUT=$1 ;;
    -q) QUIET=1 ;;
    --force-os) FORCE_OS=1 ;;
    --as-release) shift; AS_REL=$1 ;;
    --as-krel) shift; AS_KREL=$1 ;;
    -V|--version) printf 'rhaudit %s\n' "$VERSION"; exit 0 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'Unknown option: %s (try --help)\n' "$1" >&2; exit 2 ;;
  esac
  shift
done

isnum() {
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
  esac
  return 0
}

have() { type "$1" >/dev/null 2>&1; }

if ! isnum "$CMD_TIMEOUT" || [ "$CMD_TIMEOUT" -lt 5 ]; then
  printf 'Timeout must be a number of seconds (5 or more).\n' >&2
  exit 2
fi

# ---------------------------------------------------------------------------
# Platform
# ---------------------------------------------------------------------------
OS=$(uname -s)
KREL=$(uname -r)
ARCH=$(uname -m)
HOST=$(uname -n)
OS_ID=""; OS_LIKE=""; OS_VER=""; OSDESC=""
if [ -r /etc/os-release ]; then
  OS_ID=$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"' | sed -n '1p')
  OS_LIKE=$(sed -n 's/^ID_LIKE=//p' /etc/os-release | tr -d '"' | sed -n '1p')
  OS_VER=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"' | sed -n '1p')
  OSDESC=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release | tr -d '"' | sed -n '1p')
fi
if [ -z "$OSDESC" ] && [ -r /etc/redhat-release ]; then OSDESC=$(sed -n '1p' /etc/redhat-release); fi
if [ -z "$OSDESC" ]; then OSDESC="$OS $KREL"; fi
# EL = major release of the RHEL family (7, 8, 9, 10); 0 = not a RHEL family system
# FAM = distribution family: rhel, amzn (Amazon Linux) or suse. Amazon Linux
# and SUSE take the generic code paths of the RHEL release they are closest
# to; what differs is decided by FAM.
EL=0
FAM=rhel
case "$OS_ID" in
  rhel|centos|almalinux|rocky|ol|scientific|eurolinux|circle|virtuozzo|cloudlinux)
    EL=${OS_VER%%.*} ;;
  amzn)
    FAM=amzn
    case "$OS_VER" in
      2) EL=7 ;;
      20[0-9][0-9]*) EL=9 ;;
    esac ;;
  sles|sled|sles_sap|opensuse-leap|sle-micro|sl-micro|sle_hpc)
    FAM=suse
    case "$OS_VER" in
      12*|15*) EL=8 ;;
      16*) EL=9 ;;
    esac ;;
esac
if ! isnum "$EL"; then EL=0; fi
if [ "$OS" != "Linux" ] || [ "$EL" -lt 7 ]; then
  if [ "$FORCE_OS" -eq 1 ]; then
    EL=9
  else
    printf 'This script supports Red Hat Enterprise Linux 7 to 10 and compatible distributions, Amazon Linux 2 and 2023, and SUSE Linux Enterprise / openSUSE Leap 12, 15 and 16 only (found %s).\n' "$OSDESC" >&2
    exit 1
  fi
fi
# Testing aids (undocumented): take the code paths of another major release,
# or compare a given kernel release string with the vulnerability list.
case "$AS_REL" in
  7|8|9|10) EL=$AS_REL ;;
esac
if [ -n "$AS_KREL" ]; then KREL=$AS_KREL; fi
# CentOS Stream runs ahead of RHEL and Oracle's UEK kernel has its own
# numbering, so their kernels cannot be compared with Red Hat's fixed builds.
STREAM=0
if grep -i 'stream' /etc/os-release >/dev/null 2>&1; then STREAM=1; fi
UEK=0
case "$KREL" in *uek*) UEK=1 ;; esac
CONTAINER=""
if [ -f /run/.containerenv ]; then CONTAINER=podman; fi
if [ -f /.dockerenv ]; then CONTAINER=docker; fi
if [ -z "$CONTAINER" ] && grep -E 'docker|kubepods|libpod|lxc' /proc/1/cgroup >/dev/null 2>&1; then CONTAINER=container; fi
MYUID=$(id -u)
MYNAME=$(id -un)
if [ "$MYUID" = "0" ]; then PROMPT='#'; else PROMPT='$'; fi
HAVE_SD=0
if have systemctl && [ -d /run/systemd/system ]; then HAVE_SD=1; fi

# ---------------------------------------------------------------------------
# Output locations
# ---------------------------------------------------------------------------
if [ ! -d "$OUTDIR" ] || [ ! -w "$OUTDIR" ]; then
  printf 'Output directory %s does not exist or is not writable.\n' "$OUTDIR" >&2
  exit 1
fi
STAMP=$(date '+%Y%m%d-%H%M%S')
STARTED=$(date '+%Y-%m-%d %H:%M:%S %Z')
REPORT="$OUTDIR/rhaudit-$HOST-$STAMP.html"
TMP="$OUTDIR/.rhaudit.$$.$STAMP"
if ls -d "$REPORT" >/dev/null 2>&1; then
  printf 'Report %s already exists.\n' "$REPORT" >&2
  exit 1
fi
if ! mkdir "$TMP"; then
  printf 'Cannot create temporary directory %s\n' "$TMP" >&2
  exit 1
fi
cleanup() {
  case "$TMP" in
    */.rhaudit.*) [ -d "$TMP" ] && rm -rf "$TMP" ;;
  esac
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

O="$TMP/out"          # output of the last command
EV="$TMP/evidence"    # evidence HTML of the current check
BODY="$TMP/body"      # all findings
ISS_H="$TMP/iss_h"; ISS_M="$TMP/iss_m"; ISS_L="$TMP/iss_l"
SCAN="$TMP/fsscan"
: > "$BODY"; : > "$ISS_H"; : > "$ISS_M"; : > "$ISS_L"

N_PASS=0; N_HIGH=0; N_MEDIUM=0; N_LOW=0; N_INFO=0; N_SKIP=0; N_CMD=0
PTS=0; PTS_MAX=0
LAST_CAT=""

# ---------------------------------------------------------------------------
# Framework
# ---------------------------------------------------------------------------
esc() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }

# begin ID CATEGORY TITLE
begin() {
  C_ID=$1; C_CAT=$2; C_TITLE=$3
  SEV=""; MSG=""
  : > "$EV"
  : > "$O"
  RC=0
}

# cmd 'shell pipeline' [timeout]  - runs it read-only, records it as evidence.
# Output is left in $O, exit status in $RC.
cmd() {
  C_CMD=$1
  c_t=${2:-$CMD_TIMEOUT}
  rm -f "$TMP/to"
  # The watchdog only acts while this flag file exists. It is removed as soon
  # as the command returns, so a watchdog that outlives the command (ksh88 can
  # lose the kill below) stops by itself and can never signal a reused PID.
  c_flag="$TMP/run.$N_CMD"
  : > "$c_flag"
  ( eval "$C_CMD" ) > "$O" 2>&1 < /dev/null &
  c_pid=$!
  ( c_n=0
    while [ $c_n -lt $c_t ] && [ -f "$c_flag" ]; do sleep 1; c_n=$((c_n+1)); done
    if [ -f "$c_flag" ]; then
      : > "$TMP/to"
      pkill -TERM -P $c_pid
      kill -TERM $c_pid
    fi ) > /dev/null 2>&1 &
  c_wd=$!
  wait $c_pid
  RC=$?
  rm -f "$c_flag"
  kill $c_wd 2>/dev/null
  wait $c_wd 2>/dev/null
  N_CMD=$((N_CMD+1))
  if [ -f "$TMP/to" ]; then
    printf '[rhaudit: command stopped after the %s second timeout]\n' "$c_t" >> "$O"
    rm -f "$TMP/to"
  fi
  c_lines=$(awk 'END{print NR}' "$O")
  {
    printf '<div class="ev"><div class="cl"><span class="pr">%s</span> ' "$PROMPT"
    printf '%s\n' "$C_CMD" | esc
    printf '</div><pre>'
    if [ "$c_lines" -gt 0 ]; then
      sed -n "1,${MAXL}p" "$O" | esc
      if [ "$c_lines" -gt "$MAXL" ]; then
        printf '<span class="mu">[output truncated: first %s of %s lines shown]</span>\n' "$MAXL" "$c_lines"
      fi
    else
      printf '<span class="mu">(no output)</span>\n'
    fi
    printf '</pre><div class="rc">exit status %s</div></div>\n' "$RC"
  } >> "$EV"
}

# result STATUS SUMMARY [FIX]   STATUS = PASS | HIGH | MEDIUM | LOW | INFO | SKIP
# In FIX, lines starting with "$ " are commands and "+ " are config lines.
result() {
  R_ST=$1; R_SUM=$2; R_FIX=$3
  r_open=""; r_lost=-1
  case "$R_ST" in
    PASS)   N_PASS=$((N_PASS+1)); r_cls=pass; r_lost=0 ;;
    HIGH)   N_HIGH=$((N_HIGH+1)); r_cls=high; r_lost=3; r_open=" open" ;;
    MEDIUM) N_MEDIUM=$((N_MEDIUM+1)); r_cls=medium; r_lost=2; r_open=" open" ;;
    LOW)    N_LOW=$((N_LOW+1)); r_cls=low; r_lost=1; r_open=" open" ;;
    INFO)   N_INFO=$((N_INFO+1)); r_cls=info ;;
    *)      R_ST=SKIP; N_SKIP=$((N_SKIP+1)); r_cls=skip ;;
  esac
  if [ $r_lost -ge 0 ]; then
    PTS_MAX=$((PTS_MAX+3))
    PTS=$((PTS+3-r_lost))
  fi
  if [ "$QUIET" -eq 0 ]; then
    printf '  [%-6s] %-9s %s\n' "$R_ST" "$C_ID" "$C_TITLE"
  fi
  r_title=$(printf '%s\n' "$C_TITLE" | esc)
  if [ "$C_CAT" != "$LAST_CAT" ]; then
    if [ -n "$LAST_CAT" ]; then printf '</section>\n' >> "$BODY"; fi
    printf '<section class="cat"><h2>%s</h2>\n' "$C_CAT" >> "$BODY"
    LAST_CAT=$C_CAT
  fi
  {
    printf '<details class="f" data-s="%s" id="%s"%s>\n' "$r_cls" "$C_ID" "$r_open"
    printf '<summary><span class="b b-%s">%s</span><span class="id">%s</span><span class="t">%s</span></summary>\n' \
      "$r_cls" "$R_ST" "$C_ID" "$r_title"
    printf '<div class="fb">\n<h4>Summary</h4>\n<div class="sum">'
    printf '%s\n' "$R_SUM" | esc
    printf '</div>\n'
    if [ -s "$EV" ]; then
      printf '<h4>Commands run and output</h4>\n'
      cat "$EV"
    fi
    if [ -n "$R_FIX" ]; then
      printf '<h4>Suggested fix</h4>\n<div class="fix">'
      printf '%s\n' "$R_FIX" | esc | awk '
        /^\$ / { printf "<code class=\"c\">%s</code>\n", substr($0,3); next }
        /^\+ / { printf "<code class=\"l\">%s</code>\n", substr($0,3); next }
               { printf "<span>%s</span>\n", $0 }'
      printf '</div>\n'
    fi
    printf '</div>\n</details>\n'
  } >> "$BODY"
  case "$R_ST" in
    HIGH) r_f=$ISS_H ;;
    MEDIUM) r_f=$ISS_M ;;
    LOW) r_f=$ISS_L ;;
    *) r_f="" ;;
  esac
  if [ -n "$r_f" ]; then
    printf '<tr><td><span class="b b-%s">%s</span></td><td><a href="#%s">%s</a></td><td>%s</td><td>%s</td></tr>\n' \
      "$r_cls" "$R_ST" "$C_ID" "$C_ID" "$C_CAT" "$r_title" >> "$r_f"
  fi
}

need_root() {
  if [ "$MYUID" = "0" ]; then return 0; fi
  result SKIP "This check needs root privileges to read protected files. Re-run the script as root to include it." ""
  return 1
}

# Accumulate several problems inside one check.
sev_up() {
  case "$SEV:$1" in
    :*|LOW:MEDIUM|LOW:HIGH|MEDIUM:HIGH) SEV=$1 ;;
  esac
}
add_msg() {
  MSG="$MSG$1
"
}

# value of KEY=value from the last command output
ov() {
  awk -F= -v k="$1" '$1==k { v=$2 } END { gsub(/[ \t"]/, "", v); print v }' "$O"
}
# join the lines of a file as "a, b, c" (first 15)
oneline() {
  awk 'NR<=15 { printf "%s%s", (NR>1 ? ", " : ""), $0 } END { if (NR>15) printf " ... (%d more)", NR-15; print "" }' "$1"
}
olines() { awk 'END{print NR}' "$O"; }
# cmd_ok [min-failing-status]: when the last command failed, report the check
# as SKIP instead of mistaking its error message for a finding.
cmd_ok() {
  if [ "$RC" -lt "${1:-1}" ]; then return 0; fi
  result SKIP "The command failed (see its output), so this check could not be evaluated." ""
  return 1
}

# Home directories from /etc/passwd that are on local storage. Anything under
# an NFS/autofs mount point is left out so the automounter is never triggered.
REMOTE_MOUNTS=$(awk '$3 ~ /^(nfs|nfs4|autofs|cifs|smb3|ceph|glusterfs|lustre|gpfs|fuse\.sshfs|9p)$/ { print $2 }' /proc/mounts 2>/dev/null)
# "local_homes N" limits the list to root and accounts with UID >= N.
local_homes() {
  awk -F: -v min="${1:-0}" '$6 != "" && ($3 >= min || $1 == "root") { print $6 }' /etc/passwd | sort -u | while read lh_d; do
    lh_skip=0
    for lh_m in $REMOTE_MOUNTS; do
      case "$lh_d/" in
        "$lh_m"/*) lh_skip=1; break ;;
      esac
    done
    if [ $lh_skip -eq 0 ] && [ -d "$lh_d" ]; then printf '%s\n' "$lh_d"; fi
  done
}

# Helpers for the privilege-escalation checks (described in the report footer).
# lsl: "ls -ldL" of every existing path read from standard input.
lsl() { while read ll_p; do ls -ldL "$ll_p" 2>/dev/null; done; }
# parents: every path read plus each of its parent directories.
parents() {
  awk '/^\// { p = $0; sub(/\/+$/, "", p); while (p != "") { print p; sub(/\/[^\/]*$/, "", p) } print "/" }' | sort -u
}
# acl_who w|r PATH: users and groups, other than root (and the groups root,
# sys and bin), that an access control list lets write (w) or read (r) PATH.
# Reads POSIX ACLs with getfacl (the first branch handles NFSv4-style
# listings and simply produces nothing on Linux).
acl_who() {
  {
    ls -dV "$2" 2>/dev/null | awk -F: -v m="$1" 'NF >= 5 && $NF == "allow" {
      t = $1; gsub(/[ \t]/, "", t); if (t != "user" && t != "group") next
      if (t == "user" && $2 == "root") next
      if (t == "group" && ($2 == "root" || $2 == "sys" || $2 == "bin")) next
      p = $3
      if (m == "w" && (substr(p,2,1) == "w" || substr(p,4,1) == "p" || substr(p,12,1) == "C" || substr(p,13,1) == "o")) print t ":" $2
      if (m == "r" && substr(p,1,1) == "r") print t ":" $2
    }'
    getfacl "$2" 2>/dev/null | awk -F: -v m="$1" '($1 == "user" || $1 == "group") && $2 != "" {
      if ($1 == "user" && $2 == "root") next
      if ($1 == "group" && ($2 == "root" || $2 == "sys" || $2 == "bin")) next
      p = $3; e = $0; if (sub(/.*#effective:/, "", e)) p = e
      if (p ~ m) print $1 ":" $2
    }'
  } | sort -u | tr '\012' ' '
}
# risky: keep the "ls -l" lines of files a non-root user could change: not
# owned by root, writable by others, writable by a group other than root, sys
# or bin (membership of those groups is judged by ESC-061), or carrying an
# access control list (a "+" after the mode) that gives someone write access.
risky() {
  awk '$1 ~ /^[-dbcps]/ {
    if ($3 != "root" || substr($1,9,1) == "w" || (substr($1,6,1) == "w" && $4 != "root" && $4 != "sys" && $4 != "bin")) print
    else if ($1 ~ /\+$/) print "ACL?" $0
  }' | while read -r rk_l; do
    case "$rk_l" in
      "ACL?"*)
        rk_l=${rk_l#"ACL?"}
        rk_w=$(acl_who w "${rk_l##* }")
        if [ -n "$rk_w" ]; then printf '%s   [ACL gives write access to: %s]\n' "$rk_l" "$rk_w"; fi ;;
      *) printf '%s\n' "$rk_l" ;;
    esac
  done
  return 0
}
# go_read: keep the "ls -l" lines of files readable by group or others.
go_read() { awk '$1 ~ /^-/ && (substr($1,5,1) == "r" || substr($1,8,1) == "r")'; }
# abspaths: every word of the input that is an absolute path (not /dev).
abspaths() {
  awk '{ gsub(/[^A-Za-z0-9_.\/+-]/, " "); for (i = 1; i <= NF; i++) if ($i ~ /^\/[A-Za-z0-9_.]/ && $i !~ /^\/dev\//) print $i }' | sort -u
}
# suid_files: setuid/setgid regular files from the --deep scan listing.
suid_files() { awk '$3 ~ /^-/ && (substr($3,4,1) ~ /[sS]/ || substr($3,7,1) ~ /[sS]/)' "$SCAN"; }
sudoers_files() {
  for sf_f in /etc/sudoers /etc/sudoers.d/* /usr/local/etc/sudoers /usr/local/etc/sudoers.d/*; do
    if [ -f "$sf_f" ]; then printf '%s\n' "$sf_f"; fi
  done
}

if [ "$QUIET" -eq 0 ]; then
  printf 'rhaudit %s - read-only offline audit of %s (%s)\n' "$VERSION" "$HOST" "$OSDESC"
  if [ "$MYUID" != "0" ]; then
    printf 'NOTE: not running as root - some checks will be skipped.\n'
  fi
fi

# ---------------------------------------------------------------------------
# Helpers for the Red Hat checks
# ---------------------------------------------------------------------------
# rpmq: read-only rpm query. Run by root, rpm would create or refresh lock and
# cache files in /var/lib/rpm; the query is therefore executed as the
# unprivileged user "nobody" when setpriv is available.
RPM_UID=$(id -u nobody 2>/dev/null)
RPM_GID=$(id -g nobody 2>/dev/null)
RPM_DROP=0
if [ "$MYUID" = "0" ] && have setpriv && isnum "$RPM_UID" && isnum "$RPM_GID"; then
  if setpriv --reuid="$RPM_UID" --regid="$RPM_GID" --clear-groups rpm -q rpm >/dev/null 2>&1; then RPM_DROP=1; fi
fi
rpmq() {
  if [ "$RPM_DROP" -eq 1 ]; then
    setpriv --reuid="$RPM_UID" --regid="$RPM_GID" --clear-groups rpm "$@"
  else
    rpm "$@"
  fi
}
HAVE_RPM=0
if have rpm && rpmq -q rpm >/dev/null 2>&1; then HAVE_RPM=1; fi
# Package manager commands for the suggested fixes (never run by the script).
PKGI="dnf install"; PKGR="dnf remove"; PKGU="dnf upgrade"
if [ "$EL" -eq 7 ]; then PKGI="yum install"; PKGR="yum remove"; PKGU="yum update"; fi
if [ "$FAM" = "suse" ]; then PKGI="zypper install"; PKGR="zypper remove"; PKGU="zypper update"; fi
# SUSE uses the common-* PAM layout and, up to release 15, AppArmor.
SUSE_AA=0
if [ "$FAM" = "suse" ] && [ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" = "Y" ]; then SUSE_AA=1; fi
# pkg_vr NAME: version-release of an installed package (newest if several)
pkg_vr() { rpmq -q --qf '%{VERSION}-%{RELEASE}\n' "$1" 2>/dev/null | grep -v 'not installed' | sort -V | tail -1; }
pkg_has() { [ "$HAVE_RPM" -eq 1 ] && rpmq -q "$1" >/dev/null 2>&1; }

# not_sysowned: from "ls -l" lines keep those owned by a regular account
# (UID 1000 or higher) or writable by group or others. Directories that
# belong to a service account are the normal case and are dropped.
not_sysowned() {
  awk 'NR == FNR { if ($3 >= 1000 && $3 != 65534) reg[$1] = 1; next } ($3 in reg) || $3 ~ /^[0-9]+$/ || substr($1,6,1) == "w" || substr($1,9,1) == "w"' FS=: /etc/passwd FS=' ' -
}

isint() {
  case "$1" in
    -[0-9]*) isnum "${1#-}" ;;
    *) isnum "$1" ;;
  esac
}

SYSCTL_FIX="Create a file such as /etc/sysctl.d/90-hardening.conf with the line below and load it. Make sure no other file in /etc/sysctl.d, /usr/lib/sysctl.d or /etc/sysctl.conf sets a different value:"

# sysctl_check ID KEY op:value SEVERITY "why"      op = eq | ge | le
sysctl_check() {
  k_id=$1; k_key=$2; k_op=${3%%:*}; k_val=${3##*:}; k_sev=$4; k_why=$5
  begin "$k_id" "$CAT" "Kernel parameter $k_key"
  cmd "sysctl $k_key"
  k_cur=$(awk -F' = ' '{ print $2; exit }' "$O")
  if [ $RC -ne 0 ] || ! isint "$k_cur"; then
    result SKIP "The kernel does not provide $k_key on this system (see output), so it was not checked." ""
    return
  fi
  k_ok=0
  case "$k_op" in
    eq) if [ "$k_cur" -eq "$k_val" ]; then k_ok=1; fi; k_rec="$k_val" ;;
    ge) if [ "$k_cur" -ge "$k_val" ]; then k_ok=1; fi; k_rec="$k_val or higher" ;;
    le) if [ "$k_cur" -le "$k_val" ]; then k_ok=1; fi; k_rec="$k_val or lower" ;;
  esac
  if [ $k_ok -eq 1 ]; then
    result PASS "$k_key is $k_cur. $k_why" ""
  else
    result "$k_sev" "$k_key is $k_cur; recommended is $k_rec. $k_why" \
"$SYSCTL_FIX
+ $k_key = $k_val
$ sysctl --system"
  fi
}

# svc_check ID "unit unit ..." "Name" SEVERITY "why"
svc_check() {
  v_id=$1; v_units=$2; v_name=$3; v_sev=$4; v_why=$5
  begin "$v_id" "$CAT" "Service: $v_name"
  if [ "$HAVE_SD" -eq 0 ]; then
    result SKIP "systemd is not running here (for example inside a container), so services could not be queried." ""
    return
  fi
  cmd "for u in $v_units; do printf '%s enabled=%s active=%s\n' \$u \"\$(systemctl is-enabled \$u 2>/dev/null | sed -n 1p)\" \"\$(systemctl is-active \$u 2>/dev/null | sed -n 1p)\"; done"
  v_on=$(awk '$2 == "enabled=enabled" || $2 == "enabled=enabled-runtime" || $3 == "active=active" { print $1 }' "$O" > "$TMP/l"; oneline "$TMP/l")
  if [ -n "$v_on" ]; then
    result "$v_sev" "Enabled or running: $v_on. $v_why" \
"If the service is not required, stop and disable it:
$ systemctl disable --now <unit>"
  else
    result PASS "$v_name: not enabled and not running." ""
  fi
}

# ===========================================================================
# SYSTEM
# ===========================================================================
CAT="System"

begin SYS-001 "$CAT" "Operating system release"
cmd 'cat /etc/redhat-release 2>/dev/null; grep -E "^(NAME|VERSION|ID|ID_LIKE|PLATFORM_ID)=" /etc/os-release; uname -srm'
result INFO "Release information, for reference. The checks below take the code paths for major release $EL." ""

begin SYS-002 "$CAT" "Release is under vendor support"
cmd 'sed -n 1p /etc/redhat-release 2>/dev/null; grep -E "^(ID|VERSION_ID)=" /etc/os-release'
if [ "$FAM" = "amzn" ]; then
  case "$OS_VER" in
    2)
      result HIGH "Amazon Linux 2 reached its end of support on 30 June 2026. AWS no longer commits to security updates for it, so vulnerabilities found since then may remain open." \
"Migrate the workload to Amazon Linux 2023 (there is no in-place upgrade; build new instances from an AL2023 image and redeploy)." ;;
    2023*)
      result PASS "Amazon Linux 2023 is in standard support until 30 June 2027 and in maintenance until 30 June 2029." "" ;;
    *)
      result INFO "The support status of this Amazon Linux release is not in the built-in list. Check the AWS release notes." "" ;;
  esac
elif [ "$FAM" = "suse" ]; then
  case "$OS_ID:$OS_VER" in
    opensuse-leap:15.*)
      result HIGH "openSUSE Leap $OS_VER is end of life (Leap 15.5 since 31 December 2024, Leap 15.6 since 30 April 2026). No security updates are published for it, so every vulnerability found since then remains open." \
"Upgrade to openSUSE Leap 16.0, or migrate to SUSE Linux Enterprise Server, which shares the same packages and is still maintained." ;;
    opensuse-leap:16*)
      result PASS "openSUSE Leap $OS_VER is a maintained release." "" ;;
    *:12.5)
      result MEDIUM "SUSE Linux Enterprise 12 SP5 left general support on 31 October 2024. Security fixes are only available with a Long Term Service Pack Support (LTSS) subscription, until 31 October 2027; without it this host receives no fixes." \
"Plan the migration to SUSE Linux Enterprise 15 SP7 or 16, or confirm the LTSS repository is registered and enabled (SUSEConnect --status-text)." ;;
    *:12*|*:15|*:15.0|*:15.1|*:15.2|*:15.3)
      result HIGH "This SUSE Linux Enterprise service pack ($OS_VER) is out of support, including Long Term Service Pack Support (15 SP3 LTSS ended on 31 December 2025). It receives no security fixes." \
"Migrate to the current service pack (zypper migration), which is 15 SP7." ;;
    *:15.4|*:15.5|*:15.6)
      result MEDIUM "SUSE Linux Enterprise 15 service pack ${OS_VER#15.} is out of general support. Security fixes are only available with a Long Term Service Pack Support (LTSS) subscription: SP4 until 31 December 2026, SP5 until 31 December 2027, SP6 until 31 December 2028. Without LTSS this host receives no fixes." \
"Migrate to 15 SP7 (zypper migration), or confirm the LTSS repository is registered and enabled (SUSEConnect --status-text)." ;;
    *:15.7|*:16*)
      result PASS "This SUSE Linux Enterprise release ($OS_VER) is in general support." "" ;;
    *)
      result INFO "The support status of this SUSE release is not in the built-in list. Check https://www.suse.com/lifecycle/." "" ;;
  esac
else
case "$OS_ID:$EL" in
  centos:7|centos:8)
    if [ "$STREAM" -eq 1 ]; then
      result MEDIUM "This is CentOS Stream $EL, which has reached its end of life and receives no further updates." \
"Migrate to a supported release: RHEL, or a rebuild such as AlmaLinux or Rocky Linux (each provides an in-place conversion tool)."
    else
      result HIGH "CentOS Linux $EL is end of life (CentOS 8 since 31 December 2021, CentOS 7 since 30 June 2024). No security updates are published for it, so every vulnerability found since then remains open." \
"Migrate to a supported release: RHEL (convert2rhel), AlmaLinux (ELevate / almalinux-deploy) or Rocky Linux (migrate2rocky), then upgrade to a current major release."
    fi ;;
  *:7)
    result HIGH "Major release 7 left maintenance support on 30 June 2024. Security fixes are now available only to hosts with a paid Extended Life Cycle Support (ELS) subscription; without it every vulnerability found since then remains open." \
"Plan the upgrade to a supported major release (the leapp utility performs an in-place upgrade), or confirm an ELS subscription is attached and its repository enabled." ;;
  *:8)
    result INFO "Major release 8 is in maintenance support until 31 May 2029 and receives security fixes; only the last minor release (8.10) is updated. Confirm the host is on 8.10." "" ;;
  *)
    result PASS "Major release $EL is within its full or maintenance support period." "" ;;
esac
fi

begin SYS-003 "$CAT" "Running kernel is the newest installed kernel"
cmd 'uname -r; ls -1 /lib/modules 2>/dev/null | sort -V; uptime'
s_new=$(sed -n '2,$p' "$O" | grep -E '^[0-9]+\.[0-9]+' | grep -v debug | sort -V | tail -1)
if [ -z "$s_new" ] || [ -n "$CONTAINER" ]; then
  result SKIP "The installed kernels could not be listed (normal inside a container, which uses the host's kernel)." ""
elif [ "$s_new" = "$(uname -r)" ]; then
  result PASS "The running kernel ($(uname -r)) is the newest one installed." ""
else
  result MEDIUM "A newer kernel is installed ($s_new) than the one running ($(uname -r)). Kernel security fixes only take effect after a reboot, so the fixes in the newer kernel are not active." \
"Schedule a reboot. If the host must not reboot, consider kernel live patching (kpatch) for critical fixes."
fi

begin SYS-004 "$CAT" "Virtualisation and container context"
cmd 'systemd-detect-virt 2>/dev/null; ls -l /.dockerenv /run/.containerenv 2>/dev/null; sed -n 1,3p /proc/1/cgroup'
if [ -n "$CONTAINER" ]; then
  result INFO "The script is running inside a container ($CONTAINER). Kernel, boot, firewall and service checks describe the container, not the host, and several are skipped; run the script on the host as well." ""
else
  result INFO "Virtualisation type of this host, for reference (\"none\" means bare metal)." ""
fi

# ===========================================================================
# BOOT
# ===========================================================================
CAT="Boot and physical access"

begin BOOT-001 "$CAT" "Boot loader password"
if need_root; then
  cmd 'grep -l -E "^[[:space:]]*GRUB2_PASSWORD=grub\.pbkdf2|password_pbkdf2[[:space:]]+[^[:space:]]+[[:space:]]+grub\.pbkdf2" /boot/grub2/user.cfg /boot/grub2/grub.cfg /boot/efi/EFI/*/user.cfg /boot/efi/EFI/*/grub.cfg /etc/grub.d/* 2>/dev/null'
  if [ -n "$CONTAINER" ]; then
    result SKIP "Containers have no boot loader of their own." ""
  elif [ -s "$O" ]; then
    result PASS "A GRUB password is configured (the hash itself is not shown)." ""
  else
    result MEDIUM "GRUB has no password. Anyone at the console (or the virtual console of the hypervisor) can edit the kernel command line at boot, for example adding 'init=/bin/bash' or 'rd.break', and get a root shell without a password." \
"Set a boot loader password (this writes /boot/grub2/user.cfg; booting the default entry still needs no password):
$ grub2-setpassword"
  fi
fi

begin BOOT-002 "$CAT" "Boot loader configuration permissions"
cmd 'ls -lL /boot/grub2/grub.cfg /boot/grub2/user.cfg /boot/efi/EFI/*/grub.cfg /boot/efi/EFI/*/user.cfg 2>/dev/null'
b_bad=$(awk '$1 ~ /^-/ && $NF !~ /\/efi\// && (substr($1,5,6) != "------" || $3 != "root") { print $NF }' "$O" > "$TMP/l"; oneline "$TMP/l")
if [ ! -s "$O" ]; then
  result SKIP "No GRUB configuration found (normal inside a container)." ""
elif [ -n "$b_bad" ]; then
  result LOW "Boot loader files readable by users other than root: $b_bad. They can contain the boot password hash and reveal kernel parameters. (Files on the EFI system partition are FAT and are protected by its mount options instead.)" \
"$ chown root:root <file>
$ chmod 600 <file>"
else
  result PASS "The GRUB configuration files are readable by root only." ""
fi

begin BOOT-003 "$CAT" "Authentication for rescue and emergency mode"
cmd 'grep -h -E "^ExecStart=" /usr/lib/systemd/system/rescue.service /usr/lib/systemd/system/emergency.service /etc/systemd/system/rescue.service /etc/systemd/system/emergency.service /etc/systemd/system/rescue.service.d/*.conf /etc/systemd/system/emergency.service.d/*.conf 2>/dev/null'
if [ ! -s "$O" ]; then
  result SKIP "The rescue and emergency units were not found." ""
elif grep -v -E 'sulogin|^ExecStart=$' "$O" | grep . >/dev/null; then
  result HIGH "The rescue or emergency unit starts something other than sulogin (see output), so single-user mode gives a root shell without asking for the root password." \
"Remove the override so the units use the shipped definition, which runs systemd-sulogin-shell:
$ rm /etc/systemd/system/rescue.service /etc/systemd/system/emergency.service
$ systemctl daemon-reload"
else
  result PASS "Rescue and emergency mode ask for the root password (sulogin)." ""
fi

begin BOOT-004 "$CAT" "Ctrl-Alt-Del reboot"
if [ "$HAVE_SD" -eq 1 ]; then
  cmd 'systemctl is-enabled ctrl-alt-del.target 2>&1; grep -h -E "^[[:space:]]*CtrlAltDelBurstAction" /etc/systemd/system.conf /etc/systemd/system.conf.d/*.conf 2>/dev/null'
  if sed -n '1p' "$O" | grep masked >/dev/null; then
    result PASS "ctrl-alt-del.target is masked, so the key combination does not reboot the system." ""
  else
    result LOW "Pressing Ctrl-Alt-Del at the console reboots the system without logging in. On a physical or remotely managed console this is an easy way to cause an outage." \
"$ systemctl mask ctrl-alt-del.target
Also set in /etc/systemd/system.conf:
+ CtrlAltDelBurstAction=none"
  fi
else
  result SKIP "systemd is not running here, so this was not checked." ""
fi

begin BOOT-005 "$CAT" "Kernel command line"
cmd 'cat /proc/cmdline'
MSG=""; SEV=""
if grep -E '(^| )selinux=0( |$)' "$O" >/dev/null; then sev_up HIGH; add_msg "selinux=0 switches SELinux off completely."; fi
if grep -E '(^| )enforcing=0( |$)' "$O" >/dev/null; then sev_up HIGH; add_msg "enforcing=0 starts SELinux in permissive mode."; fi
if grep -E '(^| )mitigations=off( |$)|nospectre_v2|nopti|spectre_v2=off|l1tf=off|mds=off' "$O" >/dev/null; then sev_up MEDIUM; add_msg "CPU vulnerability mitigations are switched off (mitigations=off or a similar option)."; fi
if grep -E '(^| )audit=0( |$)' "$O" >/dev/null; then sev_up MEDIUM; add_msg "audit=0 disables the audit subsystem."; fi
if grep -E '(^| )(init=|rd\.break|single( |$)|emergency( |$))' "$O" >/dev/null; then sev_up MEDIUM; add_msg "The system was booted with a recovery option (init=, rd.break, single or emergency)."; fi
if grep -E 'vsyscall=emulate|vsyscall=native' "$O" >/dev/null; then sev_up LOW; add_msg "vsyscall emulation is enabled, which gives exploits a fixed address to jump to."; fi
if [ -n "$MSG" ]; then
  result "$SEV" "The kernel was booted with options that weaken security:
$MSG" \
"Remove the option from every boot entry and reboot:
$ grubby --update-kernel=ALL --remove-args=\"<option>\""
else
  result PASS "The kernel command line contains no option that disables SELinux, auditing or CPU vulnerability mitigations." ""
fi

begin BOOT-006 "$CAT" "UEFI Secure Boot"
cmd 'ls -d /sys/firmware/efi 2>&1; od -An -t u1 /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null'
if [ -n "$CONTAINER" ]; then
  result SKIP "Not applicable inside a container." ""
elif [ ! -d /sys/firmware/efi ]; then
  result INFO "The system was booted in legacy BIOS mode, so UEFI Secure Boot is not available. On hardware or a hypervisor that supports it, Secure Boot stops unsigned boot loaders and kernel modules from loading." ""
elif sed -n '2p' "$O" | awk '{ exit ($NF == 1 ? 0 : 1) }'; then
  result PASS "UEFI Secure Boot is enabled." ""
else
  result LOW "The system boots through UEFI but Secure Boot is off (or its state could not be read). Without it, a modified boot loader, kernel or unsigned kernel module loads without complaint." \
"Enable Secure Boot in the firmware setup (or the virtual machine settings). Check afterwards with:
$ mokutil --sb-state"
fi

# ===========================================================================
# KERNEL HARDENING
# ===========================================================================
CAT="Kernel hardening"

sysctl_check KRNL-001 kernel.randomize_va_space eq:2 MEDIUM "Full address space layout randomisation makes memory-corruption exploits much less reliable."
sysctl_check KRNL-002 kernel.kptr_restrict ge:1 LOW "Hiding kernel addresses from unprivileged users removes information that kernel exploits depend on."
sysctl_check KRNL-003 kernel.dmesg_restrict eq:1 LOW "The kernel log reveals addresses and hardware details; restricting it to root denies them to a local attacker."
sysctl_check KRNL-004 kernel.yama.ptrace_scope ge:1 LOW "With scope 0 any process can attach to any other process of the same user and read its memory, for example passwords held by ssh-agent or sudo sessions."
sysctl_check KRNL-005 fs.protected_hardlinks eq:1 MEDIUM "Stops users hard-linking to files they do not own, a building block of many privilege-escalation attacks on programs that work in shared directories."
sysctl_check KRNL-006 fs.protected_symlinks eq:1 MEDIUM "Stops privileged programs following symbolic links planted in sticky directories such as /tmp."
sysctl_check KRNL-007 fs.suid_dumpable eq:0 LOW "Core dumps of setuid programs can contain password hashes and keys that the invoking user must not see. (Value 2, the default where systemd-coredump is used, writes such dumps readable by root only; 1 is unsafe.)"
sysctl_check KRNL-008 kernel.sysrq eq:0 LOW "The magic SysRq key lets anyone at the console reboot the host, kill processes or dump memory."
sysctl_check KRNL-009 kernel.unprivileged_bpf_disabled ge:1 MEDIUM "Unprivileged eBPF has been the entry point for a long series of kernel privilege-escalation bugs."
sysctl_check KRNL-010 net.core.bpf_jit_harden ge:1 LOW "Hardening the BPF JIT compiler makes JIT-spraying attacks against the kernel harder."
sysctl_check KRNL-011 kernel.perf_event_paranoid ge:2 LOW "Restricts the perf subsystem, another frequent source of kernel privilege-escalation bugs, to privileged users."
sysctl_check KRNL-012 vm.mmap_min_addr ge:4096 MEDIUM "Prevents processes mapping the lowest memory pages, which turns kernel NULL-pointer bugs into privilege escalation."
sysctl_check KRNL-013 fs.protected_fifos ge:1 LOW "Stops privileged programs writing into FIFOs planted by other users in sticky directories."
sysctl_check KRNL-014 fs.protected_regular ge:1 LOW "Stops privileged programs writing into regular files planted by other users in sticky directories."

begin KRNL-020 "$CAT" "Core dumps"
cmd 'grep -h -E "^[^#]*[[:space:]]core[[:space:]]" /etc/security/limits.conf /etc/security/limits.d/*.conf 2>/dev/null; sysctl kernel.core_pattern; grep -h -E "^[[:space:]]*(Storage|ProcessSizeMax)" /etc/systemd/coredump.conf /etc/systemd/coredump.conf.d/*.conf 2>/dev/null'
if grep -E 'hard[[:space:]]+core[[:space:]]+0' "$O" >/dev/null || grep -E '^[[:space:]]*Storage[[:space:]]*=[[:space:]]*none' "$O" >/dev/null; then
  result PASS "Core dumps are restricted (hard core limit 0 or systemd-coredump Storage=none)." ""
else
  result LOW "Core dumps are not restricted. A crashing process writes its memory to disk, where passwords, keys and personal data it held can be read later; systemd-coredump keeps them under /var/lib/systemd/coredump." \
"Add to /etc/security/limits.d/90-core.conf:
+ * hard core 0
And in /etc/systemd/coredump.conf:
+ Storage=none
+ ProcessSizeMax=0"
fi

begin KRNL-021 "$CAT" "CPU vulnerability mitigations"
cmd 'grep -H . /sys/devices/system/cpu/vulnerabilities/* 2>/dev/null | sed "s,/sys/devices/system/cpu/vulnerabilities/,,"'
if [ ! -s "$O" ]; then
  result SKIP "The kernel does not report CPU vulnerability status." ""
elif grep -E ':Vulnerable' "$O" >/dev/null; then
  k_sev=MEDIUM
  if ! grep -E ':Vulnerable' "$O" | grep -v '^spec_store_bypass' >/dev/null; then k_sev=LOW; fi
  result "$k_sev" "The kernel reports the CPU as vulnerable, without mitigation, to: $(grep -E ':Vulnerable' "$O" | sed 's/:.*//' > "$TMP/l"; oneline "$TMP/l"). These hardware flaws (Spectre, Meltdown, MDS and their successors) let one process or virtual machine read memory of another. (Inside a virtual machine the hypervisor may simply not pass a mitigation through; spec_store_bypass on its own is common there.)" \
"Install current microcode and kernel updates and remove any mitigations=off style boot option. Where the report says the microcode is missing:
$ rpm -q microcode_ctl linux-firmware"
else
  result PASS "Every CPU vulnerability known to this kernel is either not applicable or mitigated." ""
fi

begin KRNL-022 "$CAT" "Uncommon filesystems and network protocols can be loaded"
cmd 'for m in cramfs freevxfs jffs2 hfs hfsplus squashfs udf dccp sctp rds tipc; do printf "%s: " $m; modprobe -n -v $m 2>&1 | sed -n 1p; done'
k_bad=$(awk -F': ' '$2 ~ /^insmod / { print $1 }' "$O" > "$TMP/l"; oneline "$TMP/l")
if [ -n "$CONTAINER" ]; then
  result SKIP "Kernel modules are controlled by the host, not the container." ""
elif [ -n "$k_bad" ]; then
  result LOW "These rarely needed kernel modules can be loaded on demand: $k_bad. Any user can trigger loading of a filesystem or protocol module (by mounting an image or opening a socket), and little-used modules such as dccp, sctp, rds and tipc have repeatedly contained privilege-escalation bugs. ('modprobe -n' is a dry run; nothing was loaded.)" \
"Disable each module that is not needed, in /etc/modprobe.d/hardening.conf:
+ install <module> /bin/false
+ blacklist <module>"
else
  result PASS "The uncommon filesystem and protocol modules are disabled or not available." ""
fi

begin KRNL-023 "$CAT" "USB mass storage"
cmd 'modprobe -n -v usb-storage 2>&1 | sed -n 1p; lsmod | grep -E "^(usb_storage|uas) "'
if [ -n "$CONTAINER" ]; then
  result SKIP "Kernel modules are controlled by the host, not the container." ""
elif grep -E '^insmod ' "$O" >/dev/null; then
  result LOW "The usb-storage driver can be loaded, so a USB stick plugged into the server is usable: a route for taking data out and bringing malicious files in." \
"If USB storage is not needed on this host, in /etc/modprobe.d/hardening.conf:
+ install usb-storage /bin/false
+ blacklist usb-storage"
else
  result PASS "The usb-storage driver is disabled or not available." ""
fi

begin KRNL-024 "$CAT" "Kernel lockdown and module signature enforcement"
cmd 'cat /sys/kernel/security/lockdown 2>&1; cat /sys/module/module/parameters/sig_enforce 2>&1; cat /proc/sys/kernel/modules_disabled 2>&1'
if grep -E '\[(integrity|confidentiality)\]' "$O" >/dev/null || grep '^Y' "$O" >/dev/null; then
  result PASS "The kernel is in lockdown mode or enforces module signatures, so root cannot load unsigned code into the kernel." ""
else
  result INFO "Kernel lockdown is off and unsigned kernel modules can be loaded. This is the default when Secure Boot is not in use; with Secure Boot enabled both are switched on automatically and a root compromise can no longer hide in the kernel as easily." ""
fi

if [ "$SUSE_AA" -eq 1 ]; then
# ---------------------------------------------------------------------------
# AppArmor
# ---------------------------------------------------------------------------
CAT="AppArmor"

begin APP-001 "$CAT" "AppArmor status"
cmd 'cat /sys/module/apparmor/parameters/enabled 2>&1; systemctl is-active apparmor 2>&1; awk "{ print \$NF }" /sys/kernel/security/apparmor/profiles 2>/dev/null | sort | uniq -c'
x_en=$(sed -n '1p' "$O")
x_enf=$(awk '$2 == "(enforce)" { print $1 }' "$O")
if [ -n "$CONTAINER" ]; then
  result SKIP "AppArmor is controlled by the host; inside a container its state cannot be judged." ""
elif [ "$x_en" != "Y" ]; then
  result HIGH "AppArmor is not enabled in the kernel (see output). SUSE ships profiles that confine network-facing services and tools; without AppArmor an exploited service has the full access of its user account." \
"Install and enable it, then reboot (the kernel parameter is only needed if it was switched off there):
$ zypper install apparmor-parser apparmor-profiles apparmor-utils
$ systemctl enable --now apparmor"
elif [ "$MYUID" != "0" ]; then
  result PASS "AppArmor is enabled in the kernel. (The list of loaded profiles can only be read by root.)" ""
elif ! isnum "$x_enf" || [ "$x_enf" -eq 0 ]; then
  result MEDIUM "AppArmor is enabled but no profile is in enforce mode, so nothing is actually confined." \
"Load the packaged profiles:
$ systemctl restart apparmor
$ aa-status"
else
  result PASS "AppArmor is enabled with $x_enf profile(s) in enforce mode." ""
fi

begin APP-002 "$CAT" "Profiles in complain mode and unconfined processes"
if [ -n "$CONTAINER" ]; then
  result SKIP "Not applicable inside a container." ""
elif need_root; then
  if have aa-status; then
    cmd 'aa-status 2>&1 | grep -E "profiles are in complain mode|processes are in complain mode|processes are unconfined but have a profile defined|processes are in kill mode"'
    x_c=$(awk '/profiles are in complain mode/ { print $1 }' "$O")
    x_u=$(awk '/unconfined but have a profile defined/ { print $1 }' "$O")
    if { isnum "$x_u" && [ "$x_u" -gt 0 ]; } || { isnum "$x_c" && [ "$x_c" -gt 0 ]; }; then
      result LOW "${x_c:-0} profile(s) are in complain mode (violations are logged, not blocked) and ${x_u:-0} running process(es) have a profile but are not confined by it, usually because they were started before the profile was loaded." \
"Put finished profiles into enforce mode and restart the unconfined services:
$ aa-enforce /etc/apparmor.d/<profile>
$ aa-status"
    else
      result PASS "No profile is in complain mode and every process that has a profile is confined by it." ""
    fi
  else
    result SKIP "aa-status is not installed, so profile modes could not be listed." ""
  fi
fi
else
# ---------------------------------------------------------------------------
# SELinux
# ---------------------------------------------------------------------------
CAT="SELinux"

begin SEL-001 "$CAT" "SELinux mode"
cmd 'getenforce 2>&1; grep -E "^(SELINUX|SELINUXTYPE)=" /etc/selinux/config 2>&1'
x_run=$(sed -n '1p' "$O")
x_cfg=$(sed -n 's/^SELINUX=//p' "$O" | sed -n '1p')
if [ -n "$CONTAINER" ]; then
  result SKIP "SELinux is controlled by the host; inside a container its state cannot be judged." ""
elif [ "$x_run" = "Enforcing" ] && [ "$x_cfg" = "enforcing" ]; then
  result PASS "SELinux is enforcing now and configured to be enforcing at boot." ""
elif [ "$x_run" = "Enforcing" ]; then
  result MEDIUM "SELinux is enforcing now, but /etc/selinux/config sets SELINUX=$x_cfg, so it will not be enforcing after the next reboot." \
"Edit /etc/selinux/config:
+ SELINUX=enforcing"
elif [ "$x_run" = "Permissive" ]; then
  result HIGH "SELinux is in permissive mode: policy violations are logged but not blocked. The confinement that stops a compromised service (web server, database, sshd) from reading or changing the rest of the system is not in effect." \
"Check the audit log for denials that would break applications, fix them, then switch to enforcing:
$ ausearch -m AVC,USER_AVC -ts recent
$ setenforce 1
And in /etc/selinux/config:
+ SELINUX=enforcing"
else
  result HIGH "SELinux is disabled (getenforce reports '$x_run'). Red Hat ships a policy that confines every network service; with SELinux off, a single exploited service has the full access of its user account." \
"Set SELINUX=enforcing (or first permissive, to collect denials) in /etc/selinux/config and reboot; the filesystem is relabelled at that boot, which can take a while:
+ SELINUX=enforcing
$ touch /.autorelabel"
fi

begin SEL-002 "$CAT" "SELinux policy type"
cmd 'grep -E "^SELINUXTYPE=" /etc/selinux/config 2>&1; sestatus 2>/dev/null | grep -E "policy name|Policy MLS"'
case "$(sed -n 's/^SELINUXTYPE=//p' "$O" | sed -n '1p')" in
  targeted|mls) result PASS "The targeted (or mls) policy is configured." "" ;;
  "") result SKIP "SELINUXTYPE is not set (SELinux is probably not installed)." "" ;;
  *) result MEDIUM "SELINUXTYPE is neither 'targeted' nor 'mls'. Other policies (for example 'minimum') leave most services unconfined." \
"Edit /etc/selinux/config:
+ SELINUXTYPE=targeted" ;;
esac

begin SEL-003 "$CAT" "Unconfined services and permissive domains"
cmd 'ps -eZ 2>/dev/null | grep -E "unconfined_service_t|initrc_t" | awk "{ print \$1, \$NF }" | sort | uniq -c'
x_n=$(olines)
cmd 'semanage permissive -l 2>/dev/null | grep -v -E "^$|Permissive Types"'
if [ -n "$CONTAINER" ] || ! have getenforce || [ "$(getenforce 2>/dev/null)" = "Disabled" ]; then
  result SKIP "SELinux is not active here, so process confinement was not examined." ""
elif [ "$x_n" -gt 0 ] || [ -s "$O" ]; then
  result LOW "$x_n kind(s) of daemon run without SELinux confinement (unconfined_service_t or initrc_t, first output), and $(olines) SELinux domain(s) are set permissive (second output). Typically these are third-party services installed outside the packaged locations; if one is compromised SELinux does not contain it." \
"Install the software from packages that ship a policy, or give its executable the correct file context so it runs in a confined domain. Remove permissive domains that are no longer being debugged:
$ semanage permissive -d <domain>"
else
  result PASS "No daemon runs unconfined and no domain is permissive." ""
fi
fi

# ===========================================================================
# ACCOUNTS AND AUTHENTICATION
# ===========================================================================
CAT="Accounts and authentication"
PAM_FILES="/etc/pam.d/system-auth /etc/pam.d/password-auth"
if [ "$FAM" = "suse" ]; then PAM_FILES="/etc/pam.d/common-auth /etc/pam.d/common-password /etc/pam.d/common-account"; fi

begin AUTH-001 "$CAT" "Accounts with an empty password"
if need_root; then
  cmd 'awk -F: '\''$2 == "" { print $1 }'\'' /etc/shadow'
  if [ -s "$O" ]; then
    result HIGH "Accounts with an empty password field: $(oneline "$O"). Anyone can log in to them without a password wherever empty passwords are accepted (nullok)." \
"Lock each account or give it a password:
$ passwd -l <account>"
  else
    result PASS "No account has an empty password field." ""
  fi
fi

begin AUTH-002 "$CAT" "Accounts with UID 0 other than root"
cmd 'awk -F: '\''$3 == 0 { print $1 }'\'' /etc/passwd'
a_x=$(grep -v '^root$' "$O" > "$TMP/l"; oneline "$TMP/l")
if [ -n "$a_x" ]; then
  result HIGH "Accounts other than root have UID 0: $a_x. They are fully equivalent to root but are missed by controls that test for the name 'root'." \
"Give each account its own UID and grant privilege through sudo instead:
$ usermod -u <new-uid> <account>"
else
  result PASS "root is the only account with UID 0." ""
fi

begin AUTH-003 "$CAT" "Duplicate UIDs, user names and group names"
cmd 'cut -d: -f3 /etc/passwd | sort -n | uniq -d | sed "s/^/duplicate UID: /"; cut -d: -f1 /etc/passwd | sort | uniq -d | sed "s/^/duplicate user name: /"; cut -d: -f1 /etc/group | sort | uniq -d | sed "s/^/duplicate group name: /"; cut -d: -f3 /etc/group | sort -n | uniq -d | sed "s/^/duplicate GID: /"'
if [ -s "$O" ]; then
  result MEDIUM "Duplicates exist in the account files (see output). Accounts that share a UID are the same identity to the kernel, so actions cannot be attributed and file ownership is ambiguous." \
"Assign unique IDs and names:
$ usermod -u <new-uid> <account>
$ groupmod -g <new-gid> <group>"
else
  result PASS "User names, UIDs, group names and GIDs are unique." ""
fi

begin AUTH-004 "$CAT" "Password and group file consistency"
if need_root; then
  cmd 'pwck -r 2>&1 | grep -v -E "^pwck: no changes|directory .* does not exist"; grpck -r 2>&1 | grep -v "^grpck: no changes"'
  if [ -s "$O" ]; then
    result LOW "pwck/grpck (run in read-only mode) report inconsistencies in the account files (see output), such as malformed entries or accounts without a shadow entry." \
"Review each message and correct the entry with usermod, groupmod or vipw."
  else
    result PASS "pwck and grpck report no inconsistencies (missing home directories of system accounts are ignored)." ""
  fi
fi

begin AUTH-005 "$CAT" "Password hashing algorithm for new passwords"
cmd "grep -h -E '^[[:space:]]*ENCRYPT_METHOD' /etc/login.defs /usr/etc/login.defs 2>/dev/null; grep -h -E '^[[:space:]]*password[[:space:]].*pam_unix' $PAM_FILES 2>/dev/null; grep -E '^[[:space:]]*crypt_style' /etc/libuser.conf 2>/dev/null"
a_m=$(awk '$1 == "ENCRYPT_METHOD" { print toupper($2) }' "$O" | sed -n '1p')
# (On SUSE pam_unix takes the algorithm from login.defs, so its line carries no option.)
if grep -E 'pam_unix.*(md5|bigcrypt|blowfish)' "$O" >/dev/null || { [ "$FAM" != "suse" ] && ! grep -E 'pam_unix.*(sha512|yescrypt|sha256|gost_yescrypt)' "$O" >/dev/null && grep pam_unix "$O" >/dev/null; }; then
  result HIGH "pam_unix is not told to use a strong hash (no sha512 or yescrypt option on its password line, or an explicit weak one). New passwords are then stored as MD5 or DES crypt, which are cracked quickly once the shadow file leaks." \
"Select a profile that sets it (RHEL 8+), or add sha512 to the pam_unix password line (RHEL 7: authconfig --passalgo=sha512 --update):
$ authselect current"
elif [ "$a_m" = "MD5" ] || [ "$a_m" = "DES" ]; then
  result HIGH "ENCRYPT_METHOD in /etc/login.defs is $a_m. Tools that follow login.defs (useradd, chpasswd, newusers) store new passwords with this weak hash." \
"Edit /etc/login.defs:
+ ENCRYPT_METHOD SHA512"
else
  result PASS "New passwords are hashed with SHA-512 or yescrypt (ENCRYPT_METHOD ${a_m:-default}, pam_unix options as shown)." ""
fi

begin AUTH-006 "$CAT" "Existing passwords stored with a weak hash"
if need_root; then
  cmd 'awk -F: '\''$2 ~ /^\$1\$/ { print $1 ": MD5" } $2 ~ /^\$2[abxy]?\$/ { print $1 ": Blowfish" } $2 ~ /^[A-Za-z0-9.\/]{13}$/ { print $1 ": DES" } $2 ~ /^_/ { print $1 ": BSDi DES" }'\'' /etc/shadow'
  if [ -s "$O" ]; then
    result HIGH "$(olines) account(s) still have a password stored with a weak hash (see output; the hashes are not shown). These were set before the algorithm was changed and stay weak until the password is next changed." \
"Force a password change so the password is re-hashed with the current algorithm:
$ chage -d 0 <account>"
  else
    result PASS "No password in /etc/shadow uses MD5, DES or Blowfish crypt." ""
  fi
fi

begin AUTH-007 "$CAT" "Password length and complexity (pwquality)"
cmd "grep -h -E '^[[:space:]]*(minlen|minclass|dcredit|ucredit|lcredit|ocredit|dictcheck|enforce_for_root|maxrepeat|maxsequence|difok)' /etc/security/pwquality.conf /etc/security/pwquality.conf.d/*.conf 2>/dev/null; grep -h -E 'pam_pwquality|pam_cracklib' $PAM_FILES 2>/dev/null"
a_len=$(awk -F= '$1 ~ /minlen/ { gsub(/[ \t]/, "", $2); v = $2 } END { print v }' "$O")
if [ -z "$a_len" ]; then a_len=$(sed -n 's/.*minlen=\([0-9]*\).*/\1/p' "$O" | sed -n '1p'); fi
MSG=""; SEV=""
if ! grep -E 'pam_pwquality|pam_cracklib' "$O" >/dev/null; then
  sev_up MEDIUM; add_msg "No password quality module (pam_pwquality) is in the PAM password stack, so any password is accepted."
fi
if ! isnum "$a_len" || [ "$a_len" -lt 14 ]; then
  sev_up MEDIUM; add_msg "minlen is ${a_len:-not set (the default is 8)}; current guidance (CIS, NIST) is at least 14 characters."
fi
if ! grep -E '^[[:space:]]*(minclass|dcredit|ucredit|lcredit|ocredit)' "$O" >/dev/null && ! grep -E 'minclass=|credit=' "$O" >/dev/null; then
  sev_up LOW; add_msg "No character-class requirement (minclass or the *credit settings) is configured."
fi
if [ -n "$MSG" ]; then
  result "$SEV" "$MSG" \
"Set in /etc/security/pwquality.conf:
+ minlen = 14
+ minclass = 4
+ enforce_for_root"
else
  result PASS "pam_pwquality is active with a minimum length of $a_len and character-class requirements." ""
fi

begin AUTH-008 "$CAT" "Password history"
cmd "grep -h -E 'pam_pwhistory|pam_unix.*remember' $PAM_FILES 2>/dev/null; grep -h -E '^[[:space:]]*remember' /etc/security/pwhistory.conf 2>/dev/null"
a_r=$(sed -n 's/.*remember[ =]*\([0-9][0-9]*\).*/\1/p' "$O" | sort -n | tail -1)
if isnum "$a_r" && [ "$a_r" -ge 5 ]; then
  result PASS "The last $a_r passwords are remembered and cannot be reused." ""
else
  result LOW "Password history is ${a_r:-not configured} (recommended: remember at least 5). Users can switch straight back to an old, possibly compromised, password." \
"RHEL 8 and later:
$ authselect enable-feature with-pwhistory
Then in /etc/security/pwhistory.conf:
+ remember = 5"
fi

begin AUTH-009 "$CAT" "Default password aging"
cmd 'grep -h -E "^[[:space:]]*PASS_(MAX|MIN|WARN)_(DAYS|AGE)" /etc/login.defs /usr/etc/login.defs 2>/dev/null; useradd -D | grep INACTIVE'
a_max=$(awk '$1 == "PASS_MAX_DAYS" { print $2 }' "$O" | sed -n '1p')
a_min=$(awk '$1 == "PASS_MIN_DAYS" { print $2 }' "$O" | sed -n '1p')
a_ina=$(sed -n 's/^INACTIVE=//p' "$O" | sed -n '1p')
MSG=""
if ! isnum "$a_max" || [ "$a_max" -gt 365 ]; then add_msg "PASS_MAX_DAYS is ${a_max:-not set}: passwords of new accounts never have to be changed (recommended: 365 or less)."; fi
if ! isnum "$a_min" || [ "$a_min" -lt 1 ]; then add_msg "PASS_MIN_DAYS is ${a_min:-not set}: users can change a password repeatedly in one go to cycle through the history and return to the old one (recommended: 1)."; fi
if [ "${a_ina:--1}" = "-1" ] || { isnum "$a_ina" && [ "$a_ina" -gt 45 ]; }; then add_msg "INACTIVE is ${a_ina:--1}: accounts whose password has expired are never locked (recommended: 45 days or less)."; fi
if [ -n "$MSG" ]; then
  result LOW "$MSG" \
"Edit /etc/login.defs (applies to accounts created afterwards; use chage for existing ones):
+ PASS_MAX_DAYS 365
+ PASS_MIN_DAYS 1
$ useradd -D -f 45"
else
  result PASS "Default password aging is set (maximum $a_max days, minimum $a_min, inactive lock after $a_ina days)." ""
fi

begin AUTH-010 "$CAT" "Accounts whose password never expires"
if need_root; then
  cmd 'awk -F: '\''$2 ~ /^\$/ && ($5 == "" || $5 >= 99999) { print $1 }'\'' /etc/shadow'
  if [ -s "$O" ]; then
    result LOW "$(olines) account(s) with a usable password have no maximum password age: $(oneline "$O"). A password that leaks stays valid indefinitely." \
"$ chage -M 365 <account>"
  else
    result PASS "Every account with a usable password has a maximum password age." ""
  fi
fi

begin AUTH-011 "$CAT" "System accounts cannot log in"
if need_root; then
  cmd 'awk -F: '\''NR == FNR { if ($2 ~ /^\$/) pw[$1] = 1; next } $3 > 0 && $3 < 1000 && $1 != "sync" && $1 != "shutdown" && $1 != "halt" && ($7 !~ /(nologin|false)$/ || ($1 in pw)) { print $1 " shell=" $7 (($1 in pw) ? " (has a password)" : "") }'\'' /etc/shadow /etc/passwd'
  if [ -s "$O" ]; then
    result MEDIUM "$(olines) system account(s) (UID below 1000) have a login shell or a usable password (see output). Service accounts are meant to own processes and files, not to be logged in to; a usable one is an unmonitored way in." \
"$ usermod -s /sbin/nologin <account>
$ passwd -l <account>"
  else
    result PASS "No system account has a login shell or a usable password." ""
  fi
fi

begin AUTH-012 "$CAT" "Account lockout after failed logins"
cmd "grep -h -E 'pam_faillock|pam_tally2' $PAM_FILES 2>/dev/null | grep -v '^[[:space:]]*#'; grep -h -E '^[[:space:]]*(deny|unlock_time|even_deny_root)' /etc/security/faillock.conf 2>/dev/null"
if grep -E 'pam_faillock|pam_tally2' "$O" >/dev/null; then
  a_d=$(sed -n 's/.*deny[ =]*\([0-9][0-9]*\).*/\1/p' "$O" | sort -n | tail -1)
  if isnum "$a_d" && [ "$a_d" -gt 5 ]; then
    result LOW "Lockout is active but allows $a_d failed attempts (recommended: 5 or fewer)." \
"In /etc/security/faillock.conf:
+ deny = 5
+ unlock_time = 900"
  else
    result PASS "Accounts are locked after repeated failed logins (pam_faillock or pam_tally2, deny ${a_d:-3 by default})." ""
  fi
else
  result MEDIUM "No account lockout module (pam_faillock) is in the PAM stack, so passwords can be guessed without limit at the console, through su and through any service that uses PAM." \
"RHEL 8 and later:
$ authselect enable-feature with-faillock
Then in /etc/security/faillock.conf:
+ deny = 5
+ unlock_time = 900"
fi

begin AUTH-013 "$CAT" "Use of su restricted to the wheel group"
cmd 'grep -E "pam_wheel" /etc/pam.d/su; getent group wheel'
if grep -E '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel.so' "$O" >/dev/null; then
  result PASS "Only members of the wheel group may use su (pam_wheel is required)." ""
else
  result LOW "Any user may attempt 'su' to root; the pam_wheel line in /etc/pam.d/su is commented out. Every account on the system is then a platform for guessing the root password." \
"Uncomment in /etc/pam.d/su:
+ auth required pam_wheel.so use_uid"
fi

begin AUTH-014 "$CAT" "Empty passwords accepted by PAM (nullok)"
cmd "grep -H -E 'pam_unix.*nullok' $PAM_FILES 2>/dev/null | grep -v ':[[:space:]]*#'"
if [ -s "$O" ]; then
  result LOW "pam_unix is configured with 'nullok', so an account with an empty password field can log in without a password. This is the Red Hat default; it becomes dangerous the moment any such account exists (see AUTH-001)." \
"RHEL 8 and later:
$ authselect enable-feature without-nullok"
else
  result PASS "pam_unix does not accept empty passwords (no nullok)." ""
fi

begin AUTH-015 "$CAT" "PAM: always-succeed and host-trust modules"
cmd 'grep -H -E "pam_rhosts|pam_permit|pam_listfile.*sense=allow" /etc/pam.d/* 2>/dev/null | grep -E ":(auth|-auth)[[:space:]]" | grep -E "pam_rhosts|pam_listfile|(sufficient|success=)[^#]*pam_permit"'
if [ -s "$O" ]; then
  result HIGH "An authentication stack contains pam_rhosts (trusts the client host) or uses pam_permit as a sufficient step (always succeeds) - see output. The services concerned can be used without a password. (pam_permit as a plain 'required' line, as in the stacks of the account management tools, is not flagged.)" \
"Remove the line from the PAM file, or the feature that added it (on RHEL 8 and later check with 'authselect current')."
else
  result PASS "No PAM authentication stack uses pam_rhosts or a sufficient pam_permit." ""
fi

begin AUTH-016 "$CAT" "Trust files (.rhosts, .netrc, .shosts, hosts.equiv)"
if need_root; then
  cmd 'for f in /etc/hosts.equiv /etc/shosts.equiv; do [ -f $f ] && grep -v -E "^[[:space:]]*(#|$)" $f >/dev/null && ls -l $f; done; local_homes | while read d; do ls -l "$d/.rhosts" "$d/.shosts" "$d/.netrc" 2>/dev/null; done'
  if [ -s "$O" ]; then
    result MEDIUM "$(olines) trust or stored-password file(s) exist (see output). .rhosts/.shosts and hosts.equiv allow logins without a password from other hosts; .netrc stores FTP and HTTP passwords in clear text." \
"Remove the files after confirming nothing depends on them:
$ rm <file>"
  else
    result PASS "No hosts.equiv, .rhosts, .shosts or .netrc files found." ""
  fi
fi

begin AUTH-017 "$CAT" "Home directory permissions and ownership"
if need_root; then
  cmd 'awk -F: '\''($3 >= 1000 || $1 == "root") && $3 != 65534 && $7 !~ /(nologin|false)$/ { print $1 " " $6 }'\'' /etc/passwd | while read u d; do [ -d "$d" ] && ls -ldn "$d" | awk -v u="$u" -v d="$d" -v id="$(id -u $u)" '\''{ p = ""; if (substr($1,6,1) == "w" || substr($1,9,1) == "w") p = "writable by group/others"; else if (substr($1,8,3) != "---") p = "accessible to others"; if ($3 != id) p = (p == "" ? "" : p ", ") "not owned by " u; if (p != "") print d ": " $1 " (" p ")" }'\''; done'
  if grep -E 'writable|not owned' "$O" >/dev/null; then
    result MEDIUM "Home directories with unsafe permissions or the wrong owner (see output). Whoever can write to a home directory can replace .bashrc or .ssh/authorized_keys and take over the account." \
"$ chown <user> <home>
$ chmod 700 <home>"
  elif [ -s "$O" ]; then
    result LOW "$(olines) home directory(ies) are readable or searchable by all users (see output). Files in them, including history and configuration files, are exposed to every local account." \
"$ chmod 700 <home>"
  else
    result PASS "Home directories of root and regular accounts are owned by their users and closed to others." ""
  fi
fi

begin AUTH-018 "$CAT" "sudo: rules without a password and global settings"
if need_root; then
  cmd 'sudoers_files | while read f; do grep -H -E "NOPASSWD|!authenticate" "$f" | grep -v ":[[:space:]]*#"; done'
  a_np=$(olines)
  cmd 'sudoers_files | while read f; do grep -h -E "^[[:space:]]*Defaults.*(use_pty|logfile|log_input|log_output|timestamp_timeout|requiretty)" "$f"; done'
  MSG=""; SEV=""
  if [ "$a_np" -gt 0 ]; then sev_up LOW; add_msg "$a_np sudo rule(s) need no password (NOPASSWD or !authenticate). A hijacked session of such a user becomes root with no further check."; fi
  if [ -n "$(sudoers_files)" ] && ! grep use_pty "$O" >/dev/null; then sev_up LOW; add_msg "'Defaults use_pty' is not set, so a program run through sudo can keep running in the background on the user's terminal after sudo exits."; fi
  if [ -n "$(sudoers_files)" ] && ! grep -E 'logfile|log_input|log_output' "$O" >/dev/null; then sev_up LOW; add_msg "No dedicated sudo log file is configured; sudo use is then recorded only in the general authentication log."; fi
  if [ -z "$(sudoers_files)" ]; then
    result PASS "sudo is not configured on this host (no sudoers file found)." ""
  elif [ -n "$MSG" ]; then
    result "$SEV" "$MSG" \
"Edit with visudo (never directly):
+ Defaults use_pty
+ Defaults logfile=\"/var/log/sudo.log\"
Remove NOPASSWD from rules that do not need it."
  else
    result PASS "No password-less sudo rules; use_pty and a sudo log are configured." ""
  fi
fi

begin AUTH-030 "$CAT" "sudo: rule that covers every user"
if need_root; then
  cmd 'sudoers_files | while read f; do grep -H -E "^[[:space:]]*ALL[[:space:]]+ALL[[:space:]]*=|^[[:space:]]*Defaults[[:space:]]+(targetpw|rootpw)" "$f"; done'
  if ! grep -E ':[[:space:]]*ALL[[:space:]]+ALL[[:space:]]*=' "$O" >/dev/null; then
    result PASS "No sudo rule applies to every user (no 'ALL ALL=' line)." ""
  elif grep -E 'Defaults[[:space:]]+(targetpw|rootpw)' "$O" >/dev/null; then
    result LOW "sudoers lets every user run any command, protected only by asking for the target user's (root's) password ('Defaults targetpw' with 'ALL ALL=(ALL) ALL'; this is the SUSE default). sudo then works like su: the root password must be shared among administrators, and anyone who learns it has full access from any account." \
"Give named administrators their own rule (or put them in a group with one), then remove the two default lines with visudo:
+ %wheel ALL=(ALL) ALL
and delete:
+ Defaults targetpw
+ ALL ALL=(ALL) ALL"
  else
    result HIGH "sudoers contains a rule for every user ('ALL ALL=...') and does not ask for the target user's password, so every account on the system, including service and application accounts, can become root with its own password." \
"Remove the 'ALL ALL=' line with visudo and grant sudo to named administrators or an administrators' group only."
  fi
fi

begin AUTH-019 "$CAT" "cron and at restricted to authorised users"
cmd 'ls -l /etc/cron.allow /etc/at.allow /etc/cron.deny /etc/at.deny 2>&1'
if [ -f /etc/cron.allow ] && [ -f /etc/at.allow ]; then
  result PASS "cron.allow and at.allow exist, so only listed users may schedule jobs." ""
else
  result LOW "/etc/cron.allow or /etc/at.allow does not exist. Every user not named in the deny files can schedule jobs, which is a common way to keep a foothold after an account is compromised." \
"Create allow lists with the accounts that need scheduling (check existing crontabs in /var/spool/cron first) and remove the deny files:
$ echo root > /etc/cron.allow; echo root > /etc/at.allow
$ chmod 600 /etc/cron.allow /etc/at.allow
$ rm -f /etc/cron.deny /etc/at.deny"
fi

begin AUTH-020 "$CAT" "Idle shell session timeout"
cmd 'grep -H -E "^[[:space:]]*(readonly |export |declare -x? ?)?TMOUT=" /etc/profile /etc/bashrc /etc/profile.d/*.sh 2>/dev/null'
a_t=$(sed -n 's/.*TMOUT=\([0-9]*\).*/\1/p' "$O" | sed -n '1p')
if isnum "$a_t" && [ "$a_t" -gt 0 ] && [ "$a_t" -le 900 ]; then
  result PASS "Idle shells are closed after $a_t seconds." ""
else
  result LOW "No shell idle timeout of 15 minutes or less is set (TMOUT is ${a_t:-not set}). Unattended root or administrator sessions stay open indefinitely." \
"Create /etc/profile.d/tmout.sh:
+ readonly TMOUT=900; export TMOUT"
fi

begin AUTH-021 "$CAT" "Login warning banners"
cmd 'ls -l /etc/issue /etc/issue.net /etc/motd 2>&1; grep -c -E "\\\\[mrsv]|Kernel|Red Hat|CentOS|AlmaLinux|Rocky" /etc/issue /etc/issue.net 2>/dev/null'
if grep -E '^/etc/issue(\.net)?:[1-9]' "$O" >/dev/null; then
  result LOW "/etc/issue or /etc/issue.net shows the operating system or kernel version (the shipped default) instead of a legal notice. This tells an unauthenticated visitor which exploits to try, and most policies require a warning that access is for authorised users only." \
"Replace the contents of /etc/issue and /etc/issue.net with your organisation's notice, for example:
+ Authorised users only. All activity may be monitored and reported."
elif [ -s /etc/issue ]; then
  result PASS "/etc/issue contains a banner that does not disclose version information." ""
else
  result LOW "/etc/issue is empty or missing. A banner stating that access is for authorised users only supports legal action against misuse." \
"Put your organisation's notice into /etc/issue and /etc/issue.net."
fi

begin AUTH-022 "$CAT" "Default umask"
cmd 'grep -H -E "^[[:space:]]*(UMASK|umask)[[:space:]]" /etc/login.defs /etc/profile /etc/bashrc /etc/profile.d/*.sh 2>/dev/null'
if awk '{ v = $NF; if (v !~ /^[0-7]+$/) next; if (substr(v, length(v) - 1, 1) < 2 || substr(v, length(v), 1) < 2) bad = 1 } END { exit bad ? 0 : 1 }' "$O"; then
  result LOW "A default umask weaker than 027/022 is set (see output), so files created by users or by root are writable by group or others unless the creating program restricts them." \
"Use 027 (or at least 022) in /etc/login.defs, /etc/profile and /etc/bashrc:
+ UMASK 027"
else
  result PASS "No start-up file sets a umask that makes new files group- or world-writable." ""
fi

begin AUTH-023 "$CAT" "Members of privileged groups"
cmd 'getent group root wheel sudo adm 2>/dev/null; awk -F: '\''$4 == 0 && $1 !~ /^(root|sync|shutdown|halt|operator)$/ { print "primary group root: " $1 }'\'' /etc/passwd'
if grep -E '^root:[^:]*:0:.+|^primary group root' "$O" >/dev/null; then
  result LOW "Accounts other than root belong to group root (GID 0, see output). They get group access to every file owned by group root." \
"$ gpasswd -d <account> root"
else
  result INFO "Members of the administrative groups, for review (wheel normally means full sudo rights). Confirm each member is a named person who still needs the access." ""
fi

begin AUTH-024 "$CAT" "Writable dot files in home directories"
if need_root; then
  cmd 'local_homes 1000 | while read d; do ls -ld "$d"/.[a-zA-Z]* 2>/dev/null; done | awk '\''$1 !~ /^l/ && (substr($1,6,1) == "w" || substr($1,9,1) == "w")'\'''
  if [ -s "$O" ]; then
    result MEDIUM "$(olines) start-up or configuration file(s) in home directories are writable by group or others (see output). Whoever can write a .bashrc, .bash_profile or .ssh directory can run commands as that user at their next login." \
"$ chmod go-w <file>"
  else
    result PASS "No dot file in a home directory of root or a regular account is writable by group or others." ""
  fi
fi

begin AUTH-025 "$CAT" "Legacy '+' entries and password hashes in /etc/passwd"
cmd 'grep -H "^+" /etc/passwd /etc/shadow /etc/group 2>/dev/null; awk -F: '\''$2 != "x" && $2 != "*" && $2 != "!!" && $2 != "" { print "/etc/passwd holds a password field for: " $1 }'\'' /etc/passwd'
if [ -s "$O" ]; then
  result HIGH "The account files contain NIS '+' entries or a password hash stored directly in the world-readable /etc/passwd (see output; hashes are not shown). The first can let NIS accounts in unintentionally; the second exposes the hash to every user." \
"Remove the '+' lines, and move passwords into /etc/shadow:
$ pwconv"
else
  result PASS "No '+' entries, and no password hashes in /etc/passwd." ""
fi

begin AUTH-026 "$CAT" "Direct root logins"
cmd 'ls -l /etc/securetty 2>&1; grep -h -E "pam_securetty" /etc/pam.d/login /etc/pam.d/remote 2>/dev/null; passwd -S root 2>/dev/null | awk "{ print \$1, \$2 }"'
if grep -E '^root (LK|L)' "$O" >/dev/null; then
  result PASS "The root password is locked; administrators must log in as themselves and use sudo, so every privileged action is attributable." ""
else
  result INFO "root has a usable password, so root can log in directly at the console (network logins are judged by the SSH checks). Consider locking it once named administrators have sudo rights, to make every privileged action attributable. Keep a tested way in for recovery (rescue mode asks for the root password)." ""
fi

begin AUTH-027 "$CAT" "Centralised authentication (SSSD / LDAP) transport security"
cmd 'grep -H -E "^[[:space:]]*(id_provider|auth_provider|ldap_uri|ldap_id_use_start_tls|ldap_tls_reqcert|ldap_auth_disable_tls_never_use_in_production|cache_credentials)" /etc/sssd/sssd.conf /etc/sssd/conf.d/*.conf 2>/dev/null; grep -H -E "^[[:space:]]*(uri|ssl|tls_reqcert|TLS_REQCERT)" /etc/nslcd.conf /etc/openldap/ldap.conf 2>/dev/null'
if [ ! -s "$O" ]; then
  result PASS "No SSSD or LDAP client configuration is readable or present." ""
elif grep -E 'ldap_auth_disable_tls_never_use_in_production[[:space:]]*=[[:space:]]*[Tt]rue|(tls_reqcert|TLS_REQCERT)[[:space:]=]+(never|allow)|ldap_tls_reqcert[[:space:]]*=[[:space:]]*(never|allow)' "$O" >/dev/null; then
  result HIGH "The directory client does not verify the server certificate, or sends passwords without TLS (see output). Anyone on the network path can impersonate the directory server and capture or forge logins." \
"In /etc/sssd/sssd.conf, per domain:
+ ldap_tls_reqcert = demand
+ ldap_id_use_start_tls = true"
elif grep -E 'ldap://' "$O" >/dev/null && ! grep -E 'ldap_id_use_start_tls[[:space:]]*=[[:space:]]*[Tt]rue|^[^:]*:[[:space:]]*ssl[[:space:]]+start_tls' "$O" >/dev/null; then
  result MEDIUM "A directory server is addressed with ldap:// and StartTLS is not requested for identity lookups, so account data crosses the network unencrypted." \
"Use ldaps:// URIs or set, per domain:
+ ldap_id_use_start_tls = true"
else
  result PASS "The directory client uses TLS and verifies the server certificate." ""
fi

begin AUTH-028 "$CAT" "Graphical automatic login and XDMCP"
cmd 'grep -H -i -E "^[[:space:]]*(AutomaticLoginEnable|TimedLoginEnable|Enable)[[:space:]]*=" /etc/gdm/custom.conf 2>/dev/null'
if grep -i -E '(AutomaticLoginEnable|TimedLoginEnable)[[:space:]]*=[[:space:]]*true' "$O" >/dev/null; then
  result HIGH "GDM logs a user in automatically without a password. Anyone with console access gets that user's session." \
"In /etc/gdm/custom.conf, section [daemon]:
+ AutomaticLoginEnable=false
+ TimedLoginEnable=false"
elif grep -i -E ':[[:space:]]*Enable[[:space:]]*=[[:space:]]*true' "$O" >/dev/null; then
  result HIGH "GDM answers XDMCP requests, offering graphical logins over the network with passwords sent in clear text." \
"In /etc/gdm/custom.conf, section [xdmcp]:
+ Enable=false"
else
  result PASS "No automatic graphical login and no XDMCP (or GDM is not installed)." ""
fi

begin AUTH-029 "$CAT" "Mail forwarding files (.forward)"
if need_root; then
  cmd 'local_homes | while read d; do ls -l "$d/.forward" 2>/dev/null; done'
  if [ -s "$O" ]; then
    result LOW "$(olines) .forward file(s) exist. They can send mail outside the organisation or pipe it into a program run as the user." \
"Review each file and remove it if not needed."
  else
    result PASS "No .forward files in local home directories." ""
  fi
fi

# ===========================================================================
# FILE PERMISSIONS
# ===========================================================================
CAT="File permissions"

begin FILE-001 "$CAT" "Permissions of critical system files"
cmd 'stat -L -c "%A %U %G %n" /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/passwd- /etc/group- /etc/shadow- /etc/gshadow- /etc/security/opasswd /etc/sudoers /etc/sudoers.d /etc/ssh/sshd_config /etc/crontab /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /etc/anacrontab /etc/fstab /etc/sysctl.conf /etc/selinux/config /etc/pam.d /etc/security /etc/login.defs /etc/hosts /etc/systemd/system 2>/dev/null'
awk '{
  bad = ""
  if (substr($1,6,1) == "w" || substr($1,9,1) == "w") bad = "writable by group/others"
  if ($NF ~ /shadow|opasswd/ && (substr($1,8,3) != "---" || substr($1,6,1) == "w" || (substr($1,5,3) != "---" && $3 != "shadow"))) bad = "accessible to group/others"
  if ($NF ~ /sudoers$|sshd_config$/ && substr($1,8,3) != "---") bad = (bad == "" ? "" : bad ", ") "readable by others"
  if ($2 != "root") bad = (bad == "" ? "" : bad ", ") "not owned by root"
  if (bad != "") print $NF " (" bad ")"
}' "$O" > "$TMP/l"
if [ -s "$TMP/l" ]; then
  f_sev=MEDIUM
  if grep -E 'shadow|passwd |sudoers' "$TMP/l" >/dev/null; then f_sev=HIGH; fi
  result "$f_sev" "Unsafe ownership or permissions: $(oneline "$TMP/l"). Write access to these files is equivalent to root access; read access to the shadow files exposes all password hashes." \
"Restore the standard ownership and modes:
$ chown root:root /etc/shadow /etc/gshadow; chmod 000 /etc/shadow /etc/gshadow
$ chown root <file>; chmod go-w <file>"
else
  result PASS "Critical system files are owned by root and not writable by group or others; the shadow files are closed to everyone but root." ""
fi

begin FILE-002 "$CAT" "World-writable files in system directories"
cmd 'find /etc /usr/bin /usr/sbin /usr/lib/systemd /usr/lib64/security /boot -xdev \( -type f -o -type d \) -perm -0002 ! -perm -1000 -print 2>/dev/null' 600
if [ -s "$O" ]; then
  result HIGH "$(olines) world-writable file(s) or directories exist in system directories (see output). Any local user can modify them and so alter system behaviour or gain root." \
"Remove world write permission after confirming nothing depends on it:
$ chmod o-w <path>"
else
  result PASS "No world-writable files or directories in /etc, /usr/bin, /usr/sbin, /usr/lib/systemd, the PAM module directory or /boot." ""
fi

begin FILE-003 "$CAT" "Sticky bit on shared temporary directories"
cmd 'ls -ld /tmp /var/tmp /dev/shm'
f_bad=$(awk '$1 ~ /^d/ && substr($1,9,1) == "w" && substr($1,10,1) !~ /[tT]/ { print $NF }' "$O" > "$TMP/l"; oneline "$TMP/l")
if [ -n "$f_bad" ]; then
  result HIGH "No sticky bit on: $f_bad. Users can delete or replace each other's temporary files, enabling symlink and race-condition attacks." \
"$ chmod 1777 /tmp /var/tmp"
else
  result PASS "/tmp, /var/tmp and /dev/shm have the sticky bit set." ""
fi

begin FILE-004 "$CAT" "Permissions of user crontabs and at jobs"
if need_root; then
  cmd 'ls -ld /var/spool/cron /var/spool/at 2>/dev/null; ls -l /var/spool/cron 2>/dev/null'
  f_bad=$(awk '$1 ~ /^[-d]/ && (substr($1,6,1) == "w" || substr($1,9,1) == "w") { print $NF }' "$O" > "$TMP/l"; oneline "$TMP/l")
  if [ -n "$f_bad" ]; then
    result MEDIUM "Crontab files or spool directories writable by group or others: $f_bad. Whoever can write them can run commands as the owning user." \
"$ chmod 600 /var/spool/cron/<file>
$ chmod 700 /var/spool/cron"
  else
    result PASS "The cron and at spool directories and files are not writable by group or others." ""
  fi
fi

if [ "$DEEP" -eq 1 ]; then
  begin FILE-100 "$CAT" "Full local filesystem scan"
  if need_root; then
    f_io=""
    if have ionice; then f_io="ionice -c3 "; fi
    cmd "nice -n 19 ${f_io}find / \\( -fstype nfs -o -fstype nfs4 -o -fstype cifs -o -fstype smb3 -o -fstype autofs -o -fstype ceph -o -fstype glusterfs -o -fstype lustre -o -fstype gpfs -o -fstype fuse.sshfs -o -fstype 9p -o -fstype virtiofs -o -fstype vboxsf -o -fstype fuse.vmhgfs-fuse -o -fstype drvfs -o -fstype proc -o -fstype sysfs -o -fstype devtmpfs -o -fstype devpts -o -fstype cgroup -o -fstype cgroup2 -o -fstype overlay -o -path /var/lib/docker -o -path /var/lib/containers \\) -prune -o ! -type l \\( -perm -4000 -o -perm -2000 -o -perm -0002 -o -nouser -o -nogroup \\) -ls > $SCAN 2>/dev/null; wc -l < $SCAN" "$DEEP_TIMEOUT"
    result INFO "One pass over all local filesystems (network, pseudo and container overlay filesystems are pruned) at the lowest CPU and I/O priority. The matched entries are analysed by the checks that follow; the temporary listing is deleted when the script exits." ""

    begin FILE-101 "$CAT" "Setuid / setgid programs"
    cmd "awk '\$3 ~ /^-/ && (substr(\$3,4,1) ~ /[sS]/ || substr(\$3,7,1) ~ /[sS]/)' $SCAN"
    f_odd=$(awk '$11 ~ /^\/(tmp|var\/tmp|dev\/shm|home|root|run)\// { print $11 }' "$O" > "$TMP/l"; oneline "$TMP/l")
    if [ -n "$f_odd" ]; then
      result HIGH "Setuid/setgid files exist in user-writable or unusual locations: $f_odd. Legitimate privileged programs are never installed there; this is a strong indicator of compromise or a privilege-escalation backdoor." \
"Investigate the origin of each file before touching it (owner, timestamps, checksum), then remove the privilege bits:
$ chmod ug-s <file>"
    else
      result INFO "$(olines) setuid/setgid file(s) found, none in user-writable locations. The privilege escalation checks further down analyse them in detail." ""
    fi

    begin FILE-102 "$CAT" "World-writable files and directories without sticky bit"
    cmd "awk '(\$3 ~ /^-/ && substr(\$3,9,1) == \"w\") || (\$3 ~ /^d/ && substr(\$3,9,1) == \"w\" && substr(\$3,10,1) !~ /[tT]/)' $SCAN"
    if [ -s "$O" ]; then
      result MEDIUM "$(olines) world-writable file(s) or non-sticky world-writable directories exist on local filesystems. Any user can modify or replace them." \
"For files remove world write; for shared directories add the sticky bit:
$ chmod o-w <file>
$ chmod +t <directory>"
    else
      result PASS "No world-writable files or non-sticky world-writable directories on local filesystems." ""
    fi

    begin FILE-103 "$CAT" "Files without a valid owner or group"
    cmd "awk '\$5 ~ /^[0-9]+\$/ || \$6 ~ /^[0-9]+\$/' $SCAN"
    if [ -s "$O" ]; then
      result LOW "$(olines) file(s) belong to a UID or GID that has no account. A future account that is given that number silently inherits them." \
"Assign each file to the correct owner or remove it:
$ chown <user>:<group> <file>"
    else
      result PASS "Every file on local filesystems has a valid owner and group." ""
    fi

    if [ "$HAVE_RPM" -eq 1 ]; then
      begin FILE-104 "$CAT" "Packaged programs changed since installation"
      # Run unprivileged (rpmq): as root, rpm would write lock files into its
      # database directory. Files only root can read are then not verified.
      cmd "nice -n 19 ${f_io}rpmq -Va --noscripts --nomtime --nosize --nolinkto --nordev 2>/dev/null | awk '\$1 ~ /^..5/ && \$2 != \"c\" && \$NF ~ /^\\/(usr\\/(bin|sbin|lib|lib64|libexec)|bin|sbin|lib|lib64)\\//'" "$DEEP_TIMEOUT"
      if [ -s "$O" ]; then
        result HIGH "$(olines) program or library file(s) delivered by packages no longer match the checksum recorded at installation (see output; configuration files are left out). Unless they were replaced on purpose, for example by a vendor hot-fix or prelink, a changed system binary means tampering." \
"Find the owning package, compare with a known-good copy and reinstall it:
$ rpm -qf <file>
$ dnf reinstall <package>"
      else
        result PASS "Every packaged program and library under /usr and /bin that could be read matches its recorded checksum. (The verification runs without root privileges so that rpm cannot write to its database; the few files only root can read are not covered.)" ""
      fi
    fi
  fi
else
  begin FILE-100 "$CAT" "Full local filesystem scan"
  result SKIP "The scan for setuid/setgid, world-writable and unowned files across all local filesystems, and the verification of packaged binaries, were not run because they are I/O intensive. Re-run with --deep in a quiet period to include them." ""
fi

# ===========================================================================
# NETWORK
# ===========================================================================
CAT="Network"

sysctl_check NET-101 net.ipv4.ip_forward eq:0 MEDIUM "A host that is not a router should not forward packets between its interfaces; forwarding lets it be used to bypass network segmentation. (Container and virtualisation hosts need it switched on.)"
sysctl_check NET-102 net.ipv4.conf.all.send_redirects eq:0 LOW "Only routers need to send ICMP redirects; on a host they can be used to redirect other machines' traffic."
sysctl_check NET-103 net.ipv4.conf.default.send_redirects eq:0 LOW "The default applies to interfaces that appear later."
sysctl_check NET-104 net.ipv4.conf.all.accept_source_route eq:0 MEDIUM "Source-routed packets let the sender dictate the path and can be used to bypass filtering."
sysctl_check NET-105 net.ipv4.conf.all.accept_redirects eq:0 MEDIUM "Accepting ICMP redirects lets a host on the local network rewrite this system's routing table."
sysctl_check NET-106 net.ipv4.conf.default.accept_redirects eq:0 MEDIUM "The default applies to interfaces that appear later."
sysctl_check NET-107 net.ipv4.conf.all.secure_redirects eq:0 LOW "Redirects from listed gateways are still redirects; a spoofed gateway address is enough."
sysctl_check NET-108 net.ipv4.conf.all.log_martians eq:1 LOW "Logging packets with impossible source addresses reveals spoofing attempts and misconfiguration."
sysctl_check NET-109 net.ipv4.icmp_echo_ignore_broadcasts eq:1 LOW "Answering broadcast pings lets the host be used in amplification attacks."
sysctl_check NET-110 net.ipv4.icmp_ignore_bogus_error_responses eq:1 LOW "Ignoring malformed ICMP errors keeps them from filling the log."
sysctl_check NET-111 net.ipv4.conf.default.rp_filter ge:1 MEDIUM "Reverse-path filtering drops packets whose source address could not have arrived on that interface, which blocks address spoofing."
sysctl_check NET-112 net.ipv4.tcp_syncookies eq:1 MEDIUM "SYN cookies keep the host accepting connections during a SYN flood."
sysctl_check NET-113 net.ipv6.conf.all.accept_ra eq:0 LOW "A server with static IPv6 configuration should not accept router advertisements, which any host on the link can forge to capture traffic."
sysctl_check NET-114 net.ipv6.conf.all.accept_redirects eq:0 MEDIUM "Accepting ICMPv6 redirects lets a host on the local link rewrite this system's routing table."
sysctl_check NET-115 net.ipv6.conf.all.accept_source_route eq:0 MEDIUM "IPv6 source routing allows traffic amplification and filter bypass."
sysctl_check NET-116 net.ipv6.conf.all.forwarding eq:0 MEDIUM "A host that is not a router should not forward IPv6 packets."

begin NET-020 "$CAT" "Host firewall"
if [ -n "$CONTAINER" ]; then
  result SKIP "The firewall belongs to the host's network stack; it was not examined from inside the container." ""
else
  # Listing rules would load the firewall kernel module if it were not loaded
  # yet, so each tool is only queried when its module is already present.
  n_fw=""
  if [ "$HAVE_SD" -eq 1 ] && [ "$(systemctl is-active firewalld 2>/dev/null)" = "active" ]; then
    n_fw=firewalld
    cmd 'firewall-cmd --state; firewall-cmd --get-default-zone; firewall-cmd --list-all 2>&1'
  elif [ -d /sys/module/nf_tables ] && have nft; then
    cmd 'ls -d /sys/module/nf_tables; nft list ruleset 2>&1 | sed -n "1,120p"'
    if grep -E '^[[:space:]]*(chain|table) ' "$O" >/dev/null; then n_fw=nftables; fi
  elif [ -s /proc/net/ip_tables_names ] && have iptables; then
    cmd 'for t in $(cat /proc/net/ip_tables_names); do iptables -t $t -S 2>&1; done'
    if grep -E '^-A ' "$O" >/dev/null; then n_fw=iptables; fi
  else
    cmd 'systemctl is-active firewalld nftables iptables 2>&1; ls -d /sys/module/nf_tables /sys/module/ip_tables 2>&1'
  fi
  case "$n_fw" in
    firewalld)
      if sed -n '2p' "$O" | grep -E '^trusted$' >/dev/null || grep -E 'target: ACCEPT' "$O" >/dev/null; then
        result HIGH "firewalld is running but its default zone accepts all traffic (zone 'trusted' or target ACCEPT), so it filters nothing." \
"$ firewall-cmd --set-default-zone=public"
      else
        result PASS "firewalld is running with a default zone that rejects traffic not explicitly allowed. Review the allowed services and ports in the output." ""
      fi ;;
    nftables|iptables)
      result PASS "A packet filter rule set is loaded ($n_fw). Review it in the output: confirm the input policy is drop/reject and only required ports are open." "" ;;
    *)
      result MEDIUM "No host firewall is active: firewalld is not running and no nftables or iptables rules are loaded. Every listening service is reachable from every network the host is attached to, and nothing limits the damage if perimeter filtering fails." \
"$ $PKGI firewalld
$ systemctl enable --now firewalld
$ firewall-cmd --list-all" ;;
  esac
fi

begin NET-030 "$CAT" "NFS exports"
cmd 'grep -v -E "^[[:space:]]*(#|$)" /etc/exports /etc/exports.d/*.exports 2>/dev/null'
awk '{
  bad = ""
  if ($0 ~ /no_root_squash/) bad = bad " root on clients keeps root rights (no_root_squash);"
  if ($0 ~ /[[:space:]]\*\(|[[:space:]]\*[[:space:]]|[[:space:]]\*$/ || NF == 1) bad = bad " exported to every host;"
  if ($0 ~ /[(,]insecure[,)]/) bad = bad " accepts requests from unprivileged ports (insecure);"
  if (bad != "") print $1 ":" bad
}' "$O" | sed 's/^[^:]*exports[^:]*://' > "$TMP/l"
if [ ! -s "$O" ]; then
  result PASS "No filesystems are exported over NFS." ""
elif [ -s "$TMP/l" ]; then
  n_sev=MEDIUM
  if grep no_root_squash "$TMP/l" >/dev/null; then n_sev=HIGH; fi
  result "$n_sev" "Risky NFS export options: $(oneline "$TMP/l") With no_root_squash, root on any client can create setuid-root files on the export and use them on this server to become root here; exports to every host give that ability to the whole network." \
"Edit /etc/exports: name the client hosts or networks, remove no_root_squash and insecure, then re-export:
+ /export/data 10.1.2.0/24(rw,sync,root_squash)
$ exportfs -ra"
else
  result INFO "Filesystems are exported with client restrictions and root squashing. Review the client lists in the output." ""
fi

begin NET-031 "$CAT" "Network filesystems mounted without nosuid / nodev"
cmd 'awk '\''$3 ~ /^(nfs|nfs4|cifs|smb3)$/ && ($4 !~ /(^|,)nosuid/ || $4 !~ /(^|,)nodev/) { print $1, $2, $3, $4 }'\'' /proc/mounts'
if [ -s "$O" ]; then
  result MEDIUM "$(olines) network filesystem(s) are mounted without nosuid or nodev (see output). A setuid-root program or device file placed on the server by its administrator, or by anyone who compromises it, works on this host." \
"Add nosuid,nodev to the mount options in /etc/fstab or the automounter map and remount."
else
  result PASS "No NFS or CIFS filesystem is mounted without nosuid and nodev." ""
fi

begin NET-032 "$CAT" "SNMP default community strings"
if need_root; then
  cmd 'grep -c -i -E "^[[:space:]]*(rocommunity|rwcommunity|com2sec)[^#]*[[:space:]](public|private)([[:space:]]|$)" /etc/snmp/snmpd.conf 2>/dev/null; grep -c -i -E "^[[:space:]]*rwcommunity" /etc/snmp/snmpd.conf 2>/dev/null'
  if [ ! -f /etc/snmp/snmpd.conf ]; then
    result PASS "No SNMP agent configuration (/etc/snmp/snmpd.conf) exists." ""
  elif [ "$(sed -n '1p' "$O")" != "0" ]; then
    result HIGH "snmpd.conf uses the default community string 'public' or 'private' (matching lines are counted, not shown). Anyone who can reach UDP port 161 can read the full system inventory, and with a read-write community change settings." \
"Use SNMPv3 with authentication and privacy, or at least a long random community restricted to the monitoring host:
+ rocommunity <random-string> <monitoring-host>"
  elif [ "$(sed -n '2p' "$O")" != "0" ]; then
    result MEDIUM "snmpd.conf defines a read-write community. SNMP v1/v2c sends it in clear text; whoever captures it can change settings on the host." \
"Remove rwcommunity lines; use SNMPv3 for write access."
  else
    result PASS "snmpd.conf does not use the default community strings and defines no read-write community." ""
  fi
fi

begin NET-040 "$CAT" "Listening network ports"
cmd 'ss -tulnp 2>/dev/null | sed -n "1,120p"'
n_n=$(awk 'NR > 1 && $5 !~ /^(127\.|\[::1\]|::1)/ { n++ } END { print n + 0 }' "$O")
if [ ! -s "$O" ]; then
  result SKIP "The ss command is not available." ""
else
  result INFO "$n_n socket(s) listen on addresses other than loopback. Compare the list with the services this host is meant to provide; each unexpected one is attack surface." ""
fi

begin NET-041 "$CAT" "Interfaces in promiscuous mode"
cmd 'ip -o link show 2>/dev/null | grep -i promisc'
if [ -s "$O" ]; then
  result MEDIUM "A network interface is in promiscuous mode (see output), which means something is capturing all traffic on that segment. That is expected on bridge members of virtualisation hosts and during a packet capture; otherwise it suggests a sniffer." \
"Identify the process that put the interface into promiscuous mode (tcpdump, a bridge, a monitoring agent) and stop it if it is not expected."
else
  result PASS "No interface is in promiscuous mode." ""
fi

begin NET-042 "$CAT" "Wireless and Bluetooth interfaces"
cmd 'ls -d /sys/class/net/*/wireless /sys/class/bluetooth/hci* 2>/dev/null'
if [ -s "$O" ]; then
  result LOW "Wireless or Bluetooth hardware is present and visible to the kernel (see output). On a server these radios are an unmanaged way onto the host that bypasses the wired network's controls." \
"Disable the radios if they are not needed:
$ nmcli radio all off"
else
  result PASS "No wireless or Bluetooth interfaces." ""
fi

# ===========================================================================
# SERVICES
# ===========================================================================
CAT="Services"

svc_check SVC-001 "telnet.socket telnet@.service" "Telnet" HIGH "Telnet sends passwords and the whole session in clear text; use SSH instead."
svc_check SVC-002 "vsftpd.service proftpd.service pure-ftpd.service" "FTP" MEDIUM "FTP sends passwords and data in clear text; use sftp/scp instead."
svc_check SVC-003 "rsh.socket rlogin.socket rexec.socket" "r-services (rsh, rlogin, rexec)" HIGH "The r-services authenticate by source address and send everything in clear text."
svc_check SVC-004 "tftp.socket tftp.service" "TFTP" MEDIUM "TFTP has no authentication; it is only needed on network boot servers."
svc_check SVC-005 "xinetd.service" "xinetd" LOW "xinetd exists to start legacy network services; on a current system nothing should need it."
svc_check SVC-006 "ypserv.service ypbind.service yppasswdd.service" "NIS" MEDIUM "NIS distributes password hashes and maps without authentication or encryption."
svc_check SVC-007 "avahi-daemon.service avahi-daemon.socket" "Avahi (multicast DNS)" LOW "Avahi advertises this host and its services on the local network; servers do not need it."
svc_check SVC-008 "cups.service cups.socket cups-browsed.service" "CUPS printing" LOW "Print services are rarely needed on servers and cups-browsed has had remotely exploitable flaws."
svc_check SVC-009 "rpcbind.service rpcbind.socket" "rpcbind" LOW "rpcbind is only needed for NFSv3 and NIS. It answers anyone who asks which RPC services run here and has been used for amplification attacks."
svc_check SVC-010 "nfs-server.service" "NFS server" LOW "Confirm this host is meant to be a file server; the export options are judged by NET-030."
svc_check SVC-011 "smb.service nmb.service" "Samba" LOW "SMB servers are a frequent attack target; confirm it is needed and restricted to the networks that use it."
svc_check SVC-012 "snmpd.service" "SNMP agent" LOW "SNMP exposes detailed system information; confirm it is needed and uses SNMPv3."
svc_check SVC-013 "named.service dhcpd.service dnsmasq.service squid.service" "DNS, DHCP and proxy servers" LOW "Infrastructure services should run only on the hosts designated for them."
svc_check SVC-014 "httpd.service apache2.service nginx.service" "Web server" LOW "A web server is running or enabled. Confirm it is intended on this host, patched, and restricted by the firewall."
svc_check SVC-015 "dovecot.service cyrus-imapd.service" "IMAP / POP3 server" LOW "Mail access services should run only on designated mail servers."
svc_check SVC-016 "autofs.service" "Automounter (autofs)" LOW "The automounter mounts remote filesystems on demand; if it is not used, disabling it removes a way to attach untrusted storage."
svc_check SVC-017 "bluetooth.service" "Bluetooth" LOW "Bluetooth has no use on a server and adds a radio attack surface."
svc_check SVC-018 "rsyncd.service rsyncd.socket" "rsync daemon" MEDIUM "The rsync daemon protocol is unencrypted and often configured without authentication; use rsync over SSH."
svc_check SVC-019 "vncserver@:1.service xrdp.service tigervnc.socket" "Remote desktop (VNC, RDP)" MEDIUM "Remote desktop services give full graphical access, often with weak password protection."
svc_check SVC-020 "cockpit.socket" "Cockpit web console" LOW "Cockpit offers root-capable administration over HTTPS on port 9090; confirm it is wanted and firewalled to administrators."
svc_check SVC-021 "debug-shell.service" "systemd debug shell" HIGH "debug-shell.service opens a root shell without a password on the ninth virtual console (tty9) at every boot."
svc_check SVC-022 "slapd.service" "LDAP server" LOW "Directory servers should run only on the hosts designated for them."
svc_check SVC-023 "kdump.service" "kdump crash dumps" LOW "kdump writes the complete kernel memory to disk after a crash, including keys and passwords; confirm the dump location is protected or disable it where dumps are not analysed."

begin SVC-030 "$CAT" "Legacy server packages installed"
if [ "$HAVE_RPM" -eq 1 ]; then
  cmd 'rpmq -q telnet-server rsh-server ypserv tftp-server talk-server xinetd rsh ypbind talk 2>/dev/null | grep -v "not installed"'
  if [ -s "$O" ]; then
    result LOW "Packages for obsolete, unencrypted services are installed: $(oneline "$O"). Even while disabled they can be switched on by mistake or by an intruder, and their client programs invite sending passwords in clear text." \
"$ $PKGR <package>"
  else
    result PASS "None of the legacy telnet, rsh, NIS, tftp, talk or xinetd packages are installed." ""
  fi
else
  result SKIP "The rpm database is not available." ""
fi

begin SVC-031 "$CAT" "Mail server accepts local connections only"
cmd 'postconf -h inet_interfaces 2>/dev/null; ss -tln 2>/dev/null | awk '\''$4 ~ /:25$/'\'''
if awk '$4 ~ /:25$/ && $4 !~ /^(127\.|\[::1\])/' "$O" | grep . >/dev/null; then
  result MEDIUM "A mail server listens on port 25 on a network address. Unless this host is a designated mail relay, it should only accept mail from local programs." \
"For Postfix, in /etc/postfix/main.cf:
+ inet_interfaces = loopback-only
$ systemctl restart postfix"
else
  result PASS "No mail server listens on port 25 on a network address." ""
fi

begin SVC-032 "$CAT" "Failed services"
if [ "$HAVE_SD" -eq 1 ]; then
  cmd 'systemctl list-units --state=failed --no-legend --no-pager 2>&1'
  if [ -s "$O" ]; then
    result LOW "$(olines) systemd unit(s) are in the failed state (see output). A failed security service (auditd, firewalld, chronyd, rsyslog) silently leaves a gap." \
"Read why each unit failed, fix the cause and restart it:
$ systemctl status <unit>
$ journalctl -u <unit>"
  else
    result PASS "No systemd unit is in the failed state." ""
  fi
else
  result SKIP "systemd is not running here." ""
fi

begin SVC-033 "$CAT" "Graphical desktop on a server"
if [ "$HAVE_SD" -eq 1 ]; then
  cmd 'systemctl get-default; ls /usr/bin/Xorg /usr/bin/gnome-shell /usr/libexec/Xorg 2>/dev/null'
  if sed -n '1p' "$O" | grep graphical >/dev/null; then
    result LOW "The system boots into the graphical target. A desktop adds a large amount of software (display server, browser components, automounting of removable media) that a server does not need." \
"If the desktop is not required:
$ systemctl set-default multi-user.target"
  else
    result PASS "The default boot target is not graphical." ""
  fi
else
  result SKIP "systemd is not running here." ""
fi

# ===========================================================================
# SSH
# ===========================================================================
CAT="SSH"
SSHD_CFG=/etc/ssh/sshd_config
SSHD_BIN=/usr/sbin/sshd
# sshd can print its effective settings, defaults and included files resolved
# (root only, read-only test mode).
: > "$TMP/sshd_eff"
if [ "$MYUID" = "0" ] && [ -r "$SSHD_CFG" ] && [ -x "$SSHD_BIN" ]; then
  "$SSHD_BIN" -T > "$TMP/sshd_eff" 2>/dev/null < /dev/null
fi
SSH_RESTART="Check the syntax, then reload (existing sessions stay connected; keep one open until you have verified a new login works):
$ sshd -t
$ systemctl reload sshd"

# ssh_check ID Keyword mode(eq|le|pos|set) want default SEVERITY "why" [value-for-fix]
ssh_check() {
  s_id=$1; s_key=$2; s_mode=$3; s_want=$4; s_def=$5; s_sev=$6; s_why=$7; s_fixv=${8:-$4}
  s_lk=$(printf '%s\n' "$s_key" | tr 'A-Z' 'a-z')
  begin "$s_id" "$CAT" "sshd: $s_key"
  if [ -s "$TMP/sshd_eff" ]; then
    cmd "sshd -T | grep -i '^$s_lk '"
    s_note=" (effective value from 'sshd -T')"
  else
    cmd "grep -h -i -E '^[[:space:]]*$s_key[[:space:]]' $SSHD_CFG /etc/ssh/sshd_config.d/*.conf 2>/dev/null"
    s_note=" (from the configuration files)"
  fi
  s_v=$(awk '{ print tolower($2); exit }' "$O")
  if [ -z "$s_v" ]; then s_v=$s_def; s_note=" (not set; the built-in default applies)"; fi
  s_ok=0
  case "$s_mode" in
    eq)  if [ "$s_v" = "$s_want" ]; then s_ok=1; fi; s_rec="'$s_want'" ;;
    le)  if isnum "$s_v" && [ "$s_v" -le "$s_want" ]; then s_ok=1; fi; s_rec="$s_want or lower" ;;
    pos) if isnum "$s_v" && [ "$s_v" -gt 0 ]; then s_ok=1; fi; s_rec="a value greater than 0" ;;
    set) if [ -n "$s_v" ] && [ "$s_v" != "none" ]; then s_ok=1; fi; s_rec="a configured value" ;;
  esac
  if [ $s_ok -eq 1 ]; then
    result PASS "$s_key is '$s_v'$s_note. $s_why" ""
  else
    result "$s_sev" "$s_key is '${s_v:-not set}'$s_note; recommended is $s_rec. $s_why" \
"Set in $SSHD_CFG (or a file in /etc/ssh/sshd_config.d that is read first):
+ $s_key $s_fixv
$SSH_RESTART"
  fi
}

if [ ! -r "$SSHD_CFG" ]; then
  begin SSH-001 "$CAT" "sshd configuration"
  cmd "ls -l $SSHD_CFG"
  result SKIP "$SSHD_CFG does not exist or is not readable (run as root), so the SSH daemon settings were not checked." ""
else
  begin SSH-002 "$CAT" "sshd: PermitRootLogin"
  if [ -s "$TMP/sshd_eff" ]; then
    cmd "sshd -T | grep -i '^permitrootlogin '"
  else
    cmd "grep -h -i -E '^[[:space:]]*PermitRootLogin[[:space:]]' $SSHD_CFG /etc/ssh/sshd_config.d/*.conf 2>/dev/null"
  fi
  # Built-in default when the keyword is not set (the effective value is only
  # available to root): OpenSSH uses prohibit-password; the Red Hat builds of
  # releases 7 and 8 use yes.
  SSH_PRL_DEF=prohibit-password
  if [ "$EL" -le 8 ]; then SSH_PRL_DEF=yes; fi
  s_prl=$(awk '{ print tolower($2); exit }' "$O")
  if [ -z "$s_prl" ]; then s_prl=$SSH_PRL_DEF; fi
  case "$s_prl" in
    no) result PASS "root cannot log in over SSH." "" ;;
    without-password|prohibit-password|forced-commands-only)
      result LOW "root can log in over SSH with a key (not with a password). Direct root logins hide which administrator acted; logging in as a named user and using sudo keeps actions attributable." \
"+ PermitRootLogin no
$SSH_RESTART" ;;
    *)
      result HIGH "root can log in over SSH with a password. The root account exists on every system, so it is the first target of password guessing, and a direct root login leaves no record of who it was." \
"Make sure a named administrator can log in and use sudo first, then set:
+ PermitRootLogin no
$SSH_RESTART" ;;
  esac

  ssh_check SSH-003 PermitEmptyPasswords eq no no HIGH "Accounts with an empty password must never be reachable over the network."
  ssh_check SSH-004 IgnoreRhosts eq yes yes MEDIUM "Per-user .rhosts/.shosts files must not grant password-less access."
  ssh_check SSH-005 HostbasedAuthentication eq no no MEDIUM "Host-based authentication trusts the client machine instead of the user."
  ssh_check SSH-006 PermitUserEnvironment eq no no MEDIUM "Letting users set environment variables can bypass access restrictions (for example through LD_PRELOAD)."
  ssh_check SSH-007 StrictModes eq yes yes MEDIUM "StrictModes makes sshd refuse keys kept in files or directories that other users can write."
  ssh_check SSH-008 MaxAuthTries le 4 6 LOW "Limits password guesses per connection."
  ssh_check SSH-009 X11Forwarding eq no no LOW "X11 forwarding lets a compromised server-side account attack the X display of connecting administrators."
  ssh_check SSH-010 ClientAliveInterval pos 0 0 LOW "Without a keep-alive interval, dead and idle sessions are never cleaned up." 300
  ssh_check SSH-011 Banner set x none LOW "A pre-login legal notice is required by most security policies." /etc/issue.net
  ssh_check SSH-012 LogLevel eq info info LOW "INFO (or VERBOSE) is needed to record logins and key fingerprints." INFO
  ssh_check SSH-014 GatewayPorts eq no no LOW "With GatewayPorts enabled, ports forwarded by any user are reachable from the network, turning the server into an unmanaged relay."
  ssh_check SSH-015 UsePAM eq yes yes MEDIUM "Without PAM, account lockout, password aging and access restrictions are not applied to SSH logins."
  ssh_check SSH-016 LoginGraceTime le 60 120 LOW "A short grace time limits how long unauthenticated connections can occupy the daemon."
  ssh_check SSH-020 AllowAgentForwarding eq no yes LOW "With agent forwarding, root on this server can use the keys of every administrator who is logged in with a forwarded agent."

  begin SSH-013 "$CAT" "sshd: weak ciphers, MACs and key exchange algorithms"
  if [ -s "$TMP/sshd_eff" ]; then
    cmd "sshd -T | grep -i -E '^(ciphers|macs|kexalgorithms|hostkeyalgorithms) '"
    awk '{ k = $1; n = split($2, a, ","); for (i = 1; i <= n; i++) {
        v = a[i]; w = ""
        if (k == "ciphers" && v ~ /arcfour|3des|blowfish|cast128|-cbc/) w = v
        if (k == "macs" && v ~ /md5|-96|ripemd/) w = v
        if (k == "kexalgorithms" && v ~ /group1-sha1|group14-sha1|group-exchange-sha1/) w = v
        if (k == "hostkeyalgorithms" && v ~ /^ssh-dss/) w = v
        if (w != "") print k ": " w } }' "$O" > "$TMP/l"
    if [ -s "$TMP/l" ]; then
      s_sev=LOW
      if grep -E 'arcfour|3des|blowfish|cast128|md5|group1-sha1|ssh-dss' "$TMP/l" >/dev/null; then s_sev=MEDIUM; fi
      result "$s_sev" "sshd offers weak algorithms: $(oneline "$TMP/l"). RC4, 3DES, MD5, 1024-bit key exchange and DSA are broken or close to it; CBC-mode ciphers, truncated MACs and SHA-1 key exchange have known weaknesses and little margin (some are still in the DEFAULT crypto policy of older releases for compatibility)." \
"On RHEL 8 and later the list comes from the system-wide crypto policy; use DEFAULT or FUTURE and do not override it for sshd:
$ update-crypto-policies --show
On RHEL 7 set in $SSHD_CFG:
+ Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
+ MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
+ KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group-exchange-sha256
$SSH_RESTART"
    else
      result PASS "sshd offers no CBC or RC4 ciphers, no MD5 or truncated MACs and no SHA-1 key exchange." ""
    fi
  else
    result SKIP "The effective algorithm lists come from 'sshd -T', which needs root." ""
  fi

  begin SSH-017 "$CAT" "sshd: logins limited to named users or groups"
  if [ -s "$TMP/sshd_eff" ]; then
    cmd "sshd -T | grep -i -E '^(allowusers|allowgroups|denyusers|denygroups) '"
  else
    cmd "grep -h -i -E '^[[:space:]]*(AllowUsers|AllowGroups|DenyUsers|DenyGroups)[[:space:]]' $SSHD_CFG /etc/ssh/sshd_config.d/*.conf 2>/dev/null"
  fi
  if grep -i -E 'allowusers|allowgroups' "$O" >/dev/null; then
    result PASS "SSH logins are limited with AllowUsers or AllowGroups." ""
  else
    result LOW "Neither AllowUsers nor AllowGroups is set, so every account with a valid password or key, including service and application accounts, can log in over SSH." \
"+ AllowGroups sshusers
$SSH_RESTART"
  fi

  begin SSH-018 "$CAT" "SSH host keys: type, size and permissions"
  cmd 'for f in /etc/ssh/ssh_host_*_key.pub; do [ -f "$f" ] && ssh-keygen -l -f "$f"; done; ls -l /etc/ssh/ssh_host_*_key 2>/dev/null'
  MSG=""; SEV=""
  if awk '$NF == "(DSA)" || ($NF == "(RSA)" && $1 < 2048)' "$O" | grep . >/dev/null; then sev_up MEDIUM; add_msg "A DSA host key or an RSA host key shorter than 2048 bits is present; both can be broken with realistic effort."; fi
  if awk '$1 ~ /^-/ && $3 == "root" && substr($1,8,3) != "---"' "$O" | grep . >/dev/null; then sev_up HIGH; add_msg "A private host key is readable by all users; anyone who copies it can impersonate this server."; fi
  if [ -n "$MSG" ]; then
    result "$SEV" "$MSG" \
"Remove weak keys and generate new ones; restrict the private keys:
$ chmod 600 /etc/ssh/ssh_host_*_key
$ ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ''"
  else
    result PASS "Host keys are RSA 2048 bits or more, ECDSA or Ed25519, and the private keys are not world-readable." ""
  fi

  begin SSH-019 "$CAT" "Weak key types in authorized_keys files"
  if need_root; then
    cmd 'local_homes | while read d; do for f in "$d/.ssh/authorized_keys" "$d/.ssh/authorized_keys2"; do [ -f "$f" ] && ssh-keygen -l -f "$f" 2>/dev/null | sed "s|^|$f: |"; done; done | awk '\''$NF == "(DSA)" || ($NF == "(RSA)" && $2 < 2048)'\'''
    if [ -s "$O" ]; then
      result MEDIUM "$(olines) authorised key(s) are DSA or short RSA keys (see output). Such keys can be factored or forged, giving access to the account without the private key." \
"Have each owner generate a new key and replace the entry:
$ ssh-keygen -t ed25519"
    else
      result PASS "No DSA or short RSA keys in authorized_keys files of local home directories." ""
    fi
  fi
fi

begin SSH-030 "$CAT" "SSH client defaults (ssh_config)"
cmd 'grep -h -i -E "^[[:space:]]*(StrictHostKeyChecking|HostbasedAuthentication|ForwardAgent|ForwardX11Trusted|Ciphers|MACs)[[:space:]=]" /etc/ssh/ssh_config /etc/ssh/ssh_config.d/*.conf 2>/dev/null'
awk '{ k = tolower($1); v = tolower($2)
  if (k == "stricthostkeychecking" && v == "no") print "StrictHostKeyChecking no (unknown and changed host keys are accepted silently)"
  if (k == "forwardagent" && v == "yes") print "ForwardAgent yes (remote hosts can use the keys in the user'"'"'s agent)"
  if (k == "hostbasedauthentication" && v == "yes") print "HostbasedAuthentication yes"
  if ((k == "ciphers" || k == "macs") && v ~ /arcfour|3des|blowfish|-cbc|md5|-96/) print "weak " k " list"
}' "$O" > "$TMP/l"
if [ -s "$TMP/l" ]; then
  result LOW "System-wide SSH client defaults weaken outgoing connections: $(oneline "$TMP/l")." \
"Edit /etc/ssh/ssh_config (or the file in ssh_config.d) and remove or correct the listed settings, for example:
+ StrictHostKeyChecking ask
+ ForwardAgent no"
else
  result PASS "No insecure defaults in the system-wide SSH client configuration." ""
fi

# ===========================================================================
# CRYPTOGRAPHY
# ===========================================================================
CAT="Cryptography and certificates"

begin CRYPT-001 "$CAT" "System-wide cryptographic policy"
if [ -r /etc/crypto-policies/config ]; then
  cmd 'cat /etc/crypto-policies/config; cat /etc/crypto-policies/state/current 2>/dev/null; cat /proc/sys/crypto/fips_enabled 2>/dev/null; grep -H -E "^[[:space:]]*CRYPTO_POLICY=" /etc/sysconfig/sshd 2>/dev/null'
  c_p=$(grep -v '^#' "$O" | sed -n '1p')
  case "$c_p" in
    LEGACY*)
      result MEDIUM "The system-wide crypto policy is $c_p. LEGACY re-enables SHA-1 signatures, 1024-bit keys, TLS 1.0/1.1 and other algorithms that are no longer safe, for every program that uses the system libraries." \
"Find out which peer needs the old algorithms and upgrade it, then return to the default:
$ update-crypto-policies --set DEFAULT" ;;
    *SHA1*|*AD-SUPPORT-LEGACY*)
      result LOW "The crypto policy is $c_p, which re-enables SHA-1 or RC4 for compatibility. Both are broken for signatures and should be a temporary exception." \
"$ update-crypto-policies --set DEFAULT" ;;
    *)
      if grep -E 'CRYPTO_POLICY=' "$O" >/dev/null; then
        result LOW "The system crypto policy is $c_p, but /etc/sysconfig/sshd sets CRYPTO_POLICY, which takes the SSH daemon out of it. sshd then uses whatever algorithm lists its own configuration contains." \
"Remove the CRYPTO_POLICY line from /etc/sysconfig/sshd and reload sshd."
      else
        result PASS "The system-wide crypto policy is $c_p (FIPS mode flag: $(cat /proc/sys/crypto/fips_enabled 2>/dev/null))." ""
      fi ;;
  esac
else
  cmd 'ls -l /etc/crypto-policies/config 2>&1; cat /proc/sys/crypto/fips_enabled 2>/dev/null'
  result INFO "This release has no system-wide crypto policy (introduced with RHEL 8). Algorithm choices are made per application; the SSH and web server checks look at the important ones." ""
fi

OPENSSL=""
if have openssl; then OPENSSL=openssl; fi
# Certificate files under /etc, leaving out the bundled CA trust stores.
cert_files() {
  find /etc -xdev -type f \( -name '*.crt' -o -name '*.cer' -o -name '*.cert' -o -name '*.pem' \) -print 2>/dev/null |
    grep -v -E '^/etc/(pki/ca-trust|pki/trust|ssl/ca-bundle|pki/java|pki/nssdb|pki/entitlement|pki/product|pki/product-default|pki/consumer|ssl/certs|rhsm/ca|ca-certificates|insights-client|pki/tls/certs/ca-bundle|pki/tls/cert\.pem|pki/fwupd|pki/rpm-gpg)|ca-bundle|cacert|/dhparam' |
    sed -n '1,300p'
}
# One line per certificate: file, signature algorithm, key type and size, expiry.
cert_info() {
  ci_e=valid
  if ! openssl x509 -in "$1" -noout -checkend 0 >/dev/null 2>&1; then
    ci_e=EXPIRED
  elif ! openssl x509 -in "$1" -noout -checkend 2592000 >/dev/null 2>&1; then
    ci_e=EXPIRES-WITHIN-30-DAYS
  fi
  openssl x509 -in "$1" -noout -text 2>/dev/null | awk -v f="$1" -v e="$ci_e" '
    /Signature Algorithm:/ && s == "" { s = $NF }
    /Public Key Algorithm:/ && a == "" { a = $NF }
    /Public.Key: *\(/ && b == "" { b = $0; sub(/.*\(/, "", b); sub(/ .*/, "", b) }
    /Not After *:/ { n = $0; sub(/.*Not After *: */, "", n) }
    END { if (s != "") print f " | sig=" s " | key=" a " " b " bit | notAfter=" n " | " e }'
}

begin CRYPT-002 "$CAT" "Certificates: weak signatures, short keys, expiry"
if [ -z "$OPENSSL" ]; then
  result SKIP "No openssl command found." ""
else
  cmd 'cert_files | while read f; do cert_info "$f"; done' 600
  awk '{ w = ""; l = tolower($0)
    if (l ~ /sig=[^ ]*(md2|md4|md5|sha1)/) w = w " weak signature hash;"
    if (l ~ /key=(rsaencryption|dsaencryption|rsa|dsa) /) { b = l; sub(/.*key=[^ ]* /, "", b); if (b + 0 > 0 && b + 0 < 2048) w = w " key shorter than 2048 bits;" }
    if ($0 ~ /EXPIRED$/) w = w " expired;"
    if ($0 ~ /EXPIRES-WITHIN/) w = w " expires within 30 days;"
    if (w != "") { f = $0; sub(/ \| .*/, "", f); print f ":" w } }' "$O" > "$TMP/l"
  if [ ! -s "$O" ]; then
    result PASS "No certificate files found under /etc outside the bundled CA trust stores." ""
  elif [ -s "$TMP/l" ]; then
    c_sev=LOW
    if grep -E 'weak signature|shorter|expired' "$TMP/l" >/dev/null; then c_sev=MEDIUM; fi
    result "$c_sev" "Certificate problems: $(oneline "$TMP/l") MD5 and SHA-1 signatures can be forged by collision attacks, RSA/DSA keys under 2048 bits can be broken, and expired certificates make clients either fail or train users to ignore warnings." \
"Issue a replacement with a 2048-bit or larger RSA key (or ECDSA P-256) and a SHA-256 signature, install it in place of the listed file and restart the service that uses it:
$ openssl req -new -newkey rsa:2048 -sha256 -nodes -keyout <name>.key -out <name>.csr"
  else
    result PASS "$(olines) certificate(s) checked: SHA-2 signatures, adequate key sizes, none expired or expiring within 30 days." ""
  fi
fi

begin CRYPT-003 "$CAT" "Private keys readable by all users"
cmd 'find /etc -xdev -type f \( -name "*.key" -o -name "*.pem" -o -name "ssh_host_*_key" \) -perm -0004 -exec grep -l "PRIVATE KEY" {} \; 2>/dev/null' 600
if [ -s "$O" ]; then
  result HIGH "$(olines) private key file(s) under /etc are world-readable (see output). Any local user can copy the key and impersonate the service or decrypt its traffic." \
"Restrict the file to its service account, then treat the key as compromised: generate a new key and certificate and revoke the old one.
$ chmod 600 <keyfile>"
else
  result PASS "No world-readable private key files (*.key, *.pem, SSH host keys) under /etc." ""
fi

begin CRYPT-004 "$CAT" "Kerberos: weak encryption types"
cmd 'grep -H -E "^[[:space:]]*(allow_weak_crypto|default_tkt_enctypes|default_tgs_enctypes|permitted_enctypes)" /etc/krb5.conf /etc/krb5.conf.d/* 2>/dev/null'
if grep -E 'allow_weak_crypto[[:space:]]*=[[:space:]]*(true|yes|1)|enctypes.*(des-|des3|arcfour|rc4)' "$O" >/dev/null; then
  result MEDIUM "The Kerberos client allows weak encryption types (DES, 3DES or RC4; see output). Tickets encrypted with them can be cracked offline to recover the service or user key." \
"In /etc/krb5.conf, section [libdefaults]:
+ allow_weak_crypto = false
and remove des, des3 and arcfour/rc4 entries from the enctype lists."
else
  result PASS "Kerberos is not configured to allow DES, 3DES or RC4 (or is not configured)." ""
fi

begin CRYPT-005 "$CAT" "Web server TLS protocols and ciphers"
cmd 'grep -H -i -E "^[[:space:]]*(SSLProtocol|SSLCipherSuite|ssl_protocols|ssl_ciphers)[[:space:]]" /etc/httpd/conf/*.conf /etc/httpd/conf.d/*.conf /etc/nginx/nginx.conf /etc/nginx/conf.d/*.conf 2>/dev/null'
if [ ! -s "$O" ]; then
  result PASS "No Apache or nginx TLS settings found (no web server is configured, or it uses the system crypto policy defaults)." ""
elif grep -i -E 'ssl_protocols.*(SSLv3|TLSv1([^.]|$)|TLSv1\.1)|SSLProtocol.*\+(SSLv3|TLSv1([^.]|$)|TLSv1\.1)|SSLProtocol[[:space:]]+all[[:space:]]*$|(SSLCipherSuite|ssl_ciphers).*(RC4|3DES|:DES|MD5|EXPORT|NULL)[^!]*$' "$O" | grep -v -E '!RC4|!3DES|!MD5|-SSLv3' >/dev/null; then
  result MEDIUM "A web server enables SSLv3, TLS 1.0, TLS 1.1 or weak ciphers (see output). These protocol versions have practical attacks (POODLE, BEAST) and fail compliance scans." \
"Apache (ssl.conf):
+ SSLProtocol -all +TLSv1.2 +TLSv1.3
nginx:
+ ssl_protocols TLSv1.2 TLSv1.3;"
else
  result PASS "The configured web server TLS settings do not enable SSLv3, TLS 1.0/1.1 or weak ciphers." ""
fi

# ===========================================================================
# LOGGING AND AUDITING
# ===========================================================================
CAT="Logging and auditing"

begin LOG-001 "$CAT" "System logging service"
if [ "$HAVE_SD" -eq 1 ]; then
  cmd 'systemctl is-active rsyslog systemd-journald 2>&1; grep -h -E "^[[:space:]]*(Storage|ForwardToSyslog|Compress)" /etc/systemd/journald.conf /etc/systemd/journald.conf.d/*.conf 2>/dev/null; ls -d /var/log/journal 2>&1'
  l_r=$(sed -n '1p' "$O"); l_j=$(sed -n '2p' "$O")
  if [ "$l_r" = "active" ]; then
    result PASS "rsyslog is running, so messages are written to the files under /var/log." ""
  elif [ "$l_j" = "active" ] && { [ -d /var/log/journal ] || grep -E 'Storage[[:space:]]*=[[:space:]]*persistent' "$O" >/dev/null; }; then
    result PASS "rsyslog is not running, but the systemd journal is and keeps its data on disk (/var/log/journal)." ""
  else
    result MEDIUM "rsyslog is not running and the systemd journal is not persistent, so log messages are kept only in memory and are lost at reboot. After an incident there is nothing to examine." \
"$ $PKGI rsyslog; systemctl enable --now rsyslog
or make the journal persistent, in /etc/systemd/journald.conf:
+ Storage=persistent"
  fi
else
  result SKIP "systemd is not running here." ""
fi

begin LOG-002 "$CAT" "Logs are forwarded to a remote log host"
cmd 'grep -h -E "^[^#]*(@@?[A-Za-z0-9\[(]|omfwd|omrelp|omkafka|omelasticsearch)" /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null; systemctl is-enabled systemd-journal-upload 2>/dev/null | grep enabled; ls /etc/audit/plugins.d/au-remote.conf /etc/audisp/plugins.d/au-remote.conf 2>/dev/null'
if grep -E '@|omfwd|omrelp|omkafka|omelastic|^enabled' "$O" >/dev/null; then
  result PASS "Log messages are forwarded to another system (see output)." ""
else
  result LOW "No rule forwards log messages to another machine. An intruder with root can erase the local logs, and a host that fails completely takes its logs with it." \
"Forward to a central log host over TCP, in /etc/rsyslog.d/remote.conf:
+ *.* @@loghost.example.com:514
$ systemctl restart rsyslog"
fi

begin LOG-003 "$CAT" "Permissions of log files"
if need_root; then
  cmd 'find /var/log -xdev \( -type f -o -type d \) \( -perm -0002 -o \( -type f -perm -0004 \( -name "secure*" -o -name "messages*" -o -name "audit.log*" -o -name "sudo*" -o -name "btmp*" -o -name "maillog*" \) \) \) -exec ls -ld {} \; 2>/dev/null' 300
  if [ -s "$O" ]; then
    result MEDIUM "$(olines) log file(s) or directories are world-writable, or sensitive logs (secure, messages, audit, sudo, btmp) are world-readable (see output). Writable logs can be falsified; readable ones disclose user names, hosts and sometimes passwords typed into the user name field." \
"$ chmod o-rwx <file>"
  else
    result PASS "No world-writable entries under /var/log and the sensitive logs are not world-readable." ""
  fi
fi

begin LOG-004 "$CAT" "Audit daemon"
if [ -n "$CONTAINER" ]; then
  result SKIP "Auditing is done by the host's kernel and audit daemon, not inside the container." ""
elif [ "$HAVE_SD" -eq 1 ]; then
  cmd 'systemctl is-enabled auditd 2>&1; systemctl is-active auditd 2>&1; grep -o -E "audit=[0-9]|audit_backlog_limit=[0-9]+" /proc/cmdline'
  l_e=$(sed -n '1p' "$O"); l_a=$(sed -n '2p' "$O")
  if [ "$l_a" != "active" ]; then
    result HIGH "The audit daemon is not running (enabled: $l_e, active: $l_a). There is no record of who ran privileged commands, changed accounts or was denied access, so an intrusion cannot be reconstructed." \
"$ $PKGI audit
$ systemctl enable --now auditd"
  elif ! grep 'audit=1' "$O" >/dev/null; then
    result LOW "auditd is running, but the kernel was not booted with audit=1, so processes that start before auditd are never audited." \
"$ grubby --update-kernel=ALL --args=\"audit=1 audit_backlog_limit=8192\""
  else
    result PASS "auditd is enabled and running, and auditing is switched on from boot (audit=1)." ""
  fi
else
  result SKIP "systemd is not running here." ""
fi

begin LOG-005 "$CAT" "Audit rules cover security-relevant events"
if [ -n "$CONTAINER" ]; then
  result SKIP "Not applicable inside a container." ""
elif need_root; then
  cmd 'auditctl -l 2>&1 | sed -n "1,150p"; auditctl -s 2>&1 | grep -E "^enabled"'
  : > "$TMP/l"
  for l_t in "account files (/etc/passwd, /etc/shadow, /etc/group):/etc/(passwd|shadow|group)" "sudo configuration (/etc/sudoers):/etc/sudoers" "time changes (adjtimex, settimeofday):adjtimex|settimeofday|clock_settime" "permission changes (chmod, chown, setxattr):chmod|chown|setxattr" "failed file access (EACCES, EPERM):EACCES|EPERM" "kernel module loading:init_module|finit_module|/sbin/modprobe|kmod" "file deletion (unlink, rename):unlink|rename" "mounts:[ ,]mount" "login records (lastlog, faillock):lastlog|faillock|tallylog"; do
    if ! grep -E -- "${l_t#*:}" "$O" >/dev/null; then printf '%s\n' "${l_t%%:*}" >> "$TMP/l"; fi
  done
  if grep -E 'No rules' "$O" >/dev/null || [ "$(grep -c -E '^-[aw] ' "$O")" -eq 0 ]; then
    result MEDIUM "No audit rules are loaded. auditd then records only logins and SELinux denials; changes to accounts, sudoers, permissions and kernel modules leave no trace." \
"Install a rule set, for example the STIG or CIS-style samples shipped with the audit package, into /etc/audit/rules.d and load it:
$ ls /usr/share/audit/sample-rules/
$ augenrules --load"
  elif [ -s "$TMP/l" ]; then
    result LOW "Audit rules are loaded but do not cover: $(oneline "$TMP/l")." \
"Add rules for the missing event types to a file in /etc/audit/rules.d (samples: /usr/share/audit/sample-rules/) and load them:
$ augenrules --load"
  elif ! grep -E '^enabled 2' "$O" >/dev/null; then
    result LOW "The audit rules cover the main event types, but the configuration is not locked (enabled is not 2). An intruder with root can remove the rules without a reboot." \
"Make the rules immutable until the next reboot by ending the last rules file with:
+ -e 2"
  else
    result PASS "Audit rules cover account, sudo, time, permission, access, module, deletion, mount and login events, and the configuration is immutable." ""
  fi
fi

begin LOG-006 "$CAT" "Audit log retention"
if need_root && [ -r /etc/audit/auditd.conf ]; then
  cmd 'grep -E "^[[:space:]]*(max_log_file|max_log_file_action|num_logs|space_left_action|admin_space_left_action|disk_full_action|disk_error_action)[[:space:]]*=" /etc/audit/auditd.conf'
  l_m=$(awk -F= '$1 ~ /max_log_file_action/ { gsub(/[ \t]/, "", $2); print tolower($2) }' "$O")
  l_s=$(awk -F= '$1 ~ /^[ \t]*space_left_action/ { gsub(/[ \t]/, "", $2); print tolower($2) }' "$O")
  MSG=""
  case "$l_m" in rotate|"") add_msg "max_log_file_action is '${l_m:-rotate}': the oldest audit log is deleted when the limit is reached, so a burst of events (or an attacker generating noise) pushes the evidence out." ;; esac
  case "$l_s" in ignore|syslog|"") add_msg "space_left_action is '${l_s:-syslog}': nobody is actively told when the audit disk is filling up." ;; esac
  if [ -n "$MSG" ]; then
    result LOW "$MSG" \
"In /etc/audit/auditd.conf (make sure the audit log filesystem is large enough, or logs are shipped off the host):
+ max_log_file_action = keep_logs
+ space_left_action = email
+ admin_space_left_action = single"
  else
    result PASS "Audit logs are kept when the size limit is reached and low disk space raises an alert." ""
  fi
elif [ "$MYUID" = "0" ]; then
  result SKIP "/etc/audit/auditd.conf does not exist (the audit package is not installed)." ""
fi

begin LOG-007 "$CAT" "File integrity monitoring (AIDE)"
cmd 'ls -l /usr/sbin/aide /usr/bin/aide /var/lib/aide/aide.db.gz /var/lib/aide/aide.db 2>&1 | grep -v "No such"; grep -r -l aide /etc/cron.d /etc/cron.daily /etc/cron.weekly /etc/crontab /var/spool/cron 2>/dev/null; systemctl is-enabled aidecheck.timer 2>/dev/null'
if ! grep -E '/usr/s?bin/aide' "$O" >/dev/null; then
  result LOW "AIDE is not installed. Without a file integrity tool, a replaced system binary or changed configuration file is only noticed by accident." \
"$ $PKGI aide
$ aide --init && mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz
Then schedule a regular 'aide --check' from cron or a systemd timer."
elif ! grep 'aide.db' "$O" >/dev/null; then
  result LOW "AIDE is installed but its database has not been initialised, so it cannot detect changes." \
"$ aide --init && mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz"
elif ! grep -E '^/|^enabled' "$O" | grep -v -E 'aide\.db|/usr/s?bin/aide' | grep . >/dev/null; then
  result LOW "AIDE is installed and initialised, but no cron job or timer runs the check regularly." \
"Add to root's crontab:
+ 0 5 * * * /usr/sbin/aide --check"
else
  result PASS "AIDE is installed, initialised and scheduled." ""
fi

begin LOG-008 "$CAT" "Login records"
cmd 'ls -l /var/log/wtmp /var/log/btmp /var/log/lastlog /var/run/utmp 2>&1'
if awk '$1 ~ /^-/ && (substr($1,9,1) == "w" || ($NF ~ /btmp/ && substr($1,8,1) == "r"))' "$O" | grep . >/dev/null; then
  result MEDIUM "A login record file is world-writable, or btmp (failed logins) is world-readable (see output). Writable records can be erased to hide a login; btmp often contains passwords typed in place of user names." \
"$ chmod 664 /var/log/wtmp; chmod 600 /var/log/btmp"
elif grep 'No such' "$O" >/dev/null; then
  result LOW "A login record file is missing (see output), so logins or failed logins are not being recorded there." \
"$ touch /var/log/btmp; chmod 600 /var/log/btmp; chown root:utmp /var/log/btmp"
else
  result PASS "wtmp, btmp and lastlog exist with safe permissions." ""
fi

# ===========================================================================
# TIME
# ===========================================================================
CAT="Time synchronisation"

begin TIME-001 "$CAT" "Time synchronisation service"
if [ -n "$CONTAINER" ]; then
  result SKIP "A container uses the host's clock." ""
elif [ "$HAVE_SD" -eq 1 ]; then
  cmd 'systemctl is-active chronyd ntpd systemd-timesyncd 2>&1; grep -h -E "^[[:space:]]*(server|pool|peer|sourcedir)[[:space:]]" /etc/chrony.conf /etc/chrony.d/*.conf /etc/ntp.conf 2>/dev/null'
  if ! sed -n '1,3p' "$O" | grep '^active' >/dev/null; then
    result MEDIUM "No time synchronisation service is running (chronyd, ntpd or systemd-timesyncd). Clocks drift; log timestamps then cannot be correlated between systems, and Kerberos and certificate validation fail once the error grows." \
"$ $PKGI chrony
$ systemctl enable --now chronyd"
  elif ! grep -E '^[[:space:]]*(server|pool|peer|sourcedir)' "$O" >/dev/null; then
    result LOW "A time service is running but no time source (server or pool line) is configured in its files; it may rely on sources handed out by DHCP." \
"Add your organisation's time servers to /etc/chrony.conf:
+ server ntp1.example.com iburst"
  else
    result PASS "A time synchronisation service is running with configured sources." ""
  fi
else
  result SKIP "systemd is not running here." ""
fi

# ===========================================================================
# FILESYSTEMS
# ===========================================================================
CAT="Filesystems and storage"

begin FS-001 "$CAT" "Separate filesystems for variable data"
cmd 'for d in /tmp /var /var/tmp /var/log /var/log/audit /home; do if awk -v d="$d" '\''$2 == d { f = 1 } END { exit f ? 0 : 1 }'\'' /proc/mounts; then echo "$d: separate filesystem"; else echo "$d: part of its parent filesystem"; fi; done'
if [ -n "$CONTAINER" ]; then
  result SKIP "Filesystem layout is decided by the container runtime." ""
elif grep 'part of' "$O" >/dev/null; then
  result LOW "These directories are not separate filesystems: $(grep 'part of' "$O" | sed 's/:.*//' > "$TMP/l"; oneline "$TMP/l"). Logs, temporary files or user data can then fill the root filesystem and stop the system, and restrictive mount options (nosuid, noexec) cannot be applied to them." \
"Create separate logical volumes when the system is next rebuilt, or migrate the directory to a new volume in a maintenance window."
else
  result PASS "/tmp, /var, /var/tmp, /var/log, /var/log/audit and /home are separate filesystems." ""
fi

begin FS-002 "$CAT" "Mount options of user-writable filesystems"
cmd 'awk '\''$2 == "/tmp" || $2 == "/var/tmp" || $2 == "/dev/shm" || $2 == "/home" || $2 == "/var/log" || $2 == "/var/log/audit" || $2 == "/boot" { print $2, $3, $4 }'\'' /proc/mounts'
awk '{
  want = "nodev,nosuid,noexec"
  if ($1 == "/home" || $1 == "/boot") want = "nodev,nosuid"
  n = split(want, w, ","); miss = ""
  for (i = 1; i <= n; i++) if (("," $3 ",") !~ ("," w[i] ",")) miss = miss " " w[i]
  if (miss != "") print $1 " lacks" miss ";"
}' "$O" > "$TMP/l"
if [ -n "$CONTAINER" ]; then
  result SKIP "Mount options are decided by the container runtime." ""
elif [ -s "$TMP/l" ]; then
  result LOW "Missing mount options: $(oneline "$TMP/l") Without nosuid a setuid program placed there is honoured; without noexec an attacker can run tools dropped into /tmp or /dev/shm; without nodev a device node created there gives raw access to disks." \
"Add the options in /etc/fstab (for /dev/shm add a line if none exists) and remount:
+ tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0
$ mount -o remount /dev/shm"
else
  result PASS "The separately mounted /tmp, /var/tmp, /dev/shm, /home, /var/log and /boot filesystems carry the recommended nodev, nosuid and noexec options." ""
fi

begin FS-003 "$CAT" "Local filesystems nearly full"
cmd 'df -P -l -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null'
f_full=$(awk 'NR > 1 { p = $5; sub(/%/, "", p); if (p + 0 >= 90) print $6 " (" $5 ")" }' "$O" > "$TMP/l"; oneline "$TMP/l")
if [ -n "$f_full" ]; then
  result LOW "Filesystems at 90% or more: $f_full. A full filesystem stops logging and auditing and can halt services." \
"Free space or extend the volume."
else
  result PASS "No local filesystem is more than 90% full." ""
fi

# ===========================================================================
# SOFTWARE AND PATCHING
# ===========================================================================
CAT="Software and patching"

begin PKG-001 "$CAT" "Most recent package installation"
if [ "$HAVE_RPM" -eq 1 ]; then
  cmd 'rpmq -qa --qf "%{INSTALLTIME} %{INSTALLTIME:date} %{NAME}-%{VERSION}-%{RELEASE}\n" | sort -n | tail -5 | cut -d" " -f2-'
  p_last=$(rpmq -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | sort -n | tail -1)
  p_now=$(date +%s)
  if isnum "$p_last"; then
    p_days=$(( (p_now - p_last) / 86400 ))
    if [ "$p_days" -gt 90 ]; then
      result MEDIUM "No package has been installed or updated for $p_days days. Red Hat publishes security errata continuously, so this system is very likely missing security updates. (The script works offline and cannot list them.)" \
"Review and apply the outstanding security errata, then reboot if the kernel, glibc or systemd changed:
$ dnf updateinfo list --security
$ dnf upgrade --security"
    else
      result PASS "Packages were installed or updated $p_days day(s) ago. The script works offline and cannot tell whether every available erratum is applied." ""
    fi
  else
    result SKIP "The package installation dates could not be read." ""
  fi
else
  result SKIP "The rpm database is not available." ""
fi

begin PKG-002 "$CAT" "Package signature checking"
cmd 'grep -H -E "^[[:space:]]*(gpgcheck|repo_gpgcheck|localpkg_gpgcheck|pkg_gpgcheck)[[:space:]]*=" /etc/yum.conf /etc/dnf/dnf.conf /etc/zypp/zypp.conf 2>/dev/null; awk '\''FNR == 1 { id = "" } /^\[/ { id = $0; en[FILENAME id] = 1 } /^[[:space:]]*enabled[[:space:]]*=[[:space:]]*0/ { en[FILENAME id] = 0 } /^[[:space:]]*gpgcheck[[:space:]]*=[[:space:]]*(0|no|off)/ { bad[FILENAME id] = 1 } END { for (k in bad) if (en[k]) print "gpgcheck=0 in enabled repository: " k }'\'' $(ls /etc/yum.repos.d/*.repo /etc/zypp/repos.d/*.repo 2>/dev/null) 2>/dev/null'
if grep -E '^/etc/(yum\.conf|dnf/dnf\.conf|zypp/zypp\.conf):[[:space:]]*(pkg_)?gpgcheck[[:space:]]*=[[:space:]]*(0|no|off)|gpgcheck=0 in enabled' "$O" >/dev/null; then
  result HIGH "Signature checking is switched off globally or for an enabled repository (see output). Packages from that source are installed as root without proof of origin; anyone who can tamper with the repository or the connection to it can run code on this host." \
"Set gpgcheck=1 in /etc/dnf/dnf.conf (or /etc/yum.conf) and in the repository file, and import the vendor's key:
+ gpgcheck=1"
else
  result PASS "gpgcheck is on globally and for every enabled repository." ""
fi

begin PKG-003 "$CAT" "Configured package repositories"
cmd 'awk '\''/^\[/ { id = $0 } /^[[:space:]]*(baseurl|mirrorlist|metalink)[[:space:]]*=/ { u[FILENAME " " id] = $0 } /^[[:space:]]*enabled[[:space:]]*=[[:space:]]*0/ { off[FILENAME " " id] = 1 } END { for (k in u) if (!(k in off)) print k " " u[k] }'\'' $(ls /etc/yum.repos.d/*.repo /etc/zypp/repos.d/*.repo 2>/dev/null) 2>/dev/null | sed -e "s,/etc/yum.repos.d/,," -e "s,/etc/zypp/repos.d/,," | sort'
if [ "$FAM" != "suse" ] && grep -E '=[[:space:]]*(http|ftp)://' "$O" >/dev/null; then
  result LOW "An enabled repository is fetched over plain HTTP or FTP (see output). Package signatures still protect the packages, but the metadata can be withheld or replayed so the host never learns about security updates." \
"Change the repository URL to https:// where the provider offers it."
else
  result INFO "Enabled repositories, for review. Each third-party repository is a party that can install software as root on this host; keep only those that are needed." ""
fi

begin PKG-004 "$CAT" "Automatic security updates"
if [ "$HAVE_SD" -eq 1 ]; then
  cmd 'systemctl is-enabled dnf-automatic.timer dnf-automatic-install.timer dnf5-automatic.timer yum-cron.service os-update.timer transactional-update.timer 2>&1; grep -H -E "^[[:space:]]*(upgrade_type|apply_updates)" /etc/dnf/automatic.conf /etc/yum/yum-cron.conf 2>/dev/null'
  if grep -E '^enabled' "$O" >/dev/null; then
    result PASS "An automatic update timer is enabled (see its settings in the output)." ""
  else
    result INFO "No automatic update mechanism (dnf-automatic) is enabled. That is a valid choice where patching is done centrally, for example through Satellite or a scheduled maintenance process; otherwise consider enabling automatic installation of security errata." ""
  fi
else
  result SKIP "systemd is not running here." ""
fi

begin PKG-005 "$CAT" "Compilers and development tools"
cmd 'ls -l /usr/bin/gcc /usr/bin/cc /usr/bin/g++ /usr/bin/clang /usr/bin/rustc /usr/bin/go 2>/dev/null'
if [ -s "$O" ]; then
  result LOW "A compiler is installed. On a production server they make it easier for an intruder to build exploits and tools locally." \
"Remove them where software is not built on this host:
$ $PKGR gcc gcc-c++ make"
else
  result PASS "No compiler found in the standard location." ""
fi

# ===========================================================================
# PRIVILEGE ESCALATION PATHS
# ===========================================================================
# Ways a local non-root user could become root: what enumeration tools such as
# LinEnum and linuxprivchecker look for, checked read-only.
CAT="Privilege escalation paths"

E_FIXOWN="Give the file or directory back to root and remove write access for others (check the owning package first with 'rpm -qf'; a wrong owner on a packaged file can also mean tampering):
$ chown root <path>
$ chmod go-w <path>"
E_SHELLS='sh|bash|dash|ksh|ksh93|csh|tcsh|zsh|vi|vim|view|rvim|ed|ex|more|less|pg|man|find|awk|gawk|perl|python[0-9.]*|ruby|lua|tclsh|expect|env|nice|ionice|time|timeout|stdbuf|strace|ltrace|xargs|tar|cpio|zip|unzip|ftp|sftp|scp|ssh|rsync|nmap|gdb|script|tee|dd|cp|mv|ln|chmod|chown|chgrp|install|sed|su|pkexec|crontab|at|mount|umount|systemctl|journalctl|docker|podman|usermod|useradd|passwd|visudo|rpm|yum|dnf|make|wget|curl|nc|ncat|socat|telnet|emacs|pico|nano|mailx|sendmail|openssl|base64|git|nsenter|unshare|chroot|setpriv|capsh|busybox'

begin ESC-001 "$CAT" "sudo: rules that allow more than they appear to"
if need_root; then
  if [ -z "$(sudoers_files)" ]; then
    result PASS "sudo is not configured on this host (no sudoers file found)." ""
  else
    cmd 'sudoers_files | while read f; do awk -v f="$f" '\''!/^[ \t]*#/ && NF { print f ": " $0 }'\'' "$f"; done'
    awk -v sh="$E_SHELLS" '{
      l = $0; sub(/^[^:]*: /, "", l); sub(/[ \t]#.*/, "", l); r = ""
      if (l ~ /^[ \t]*Defaults/) {
        if (l ~ /!env_reset/) r = r " [HIGH: the environment is not reset]"
        if (l ~ /!authenticate/) r = r " [HIGH: no password is asked]"
        if (l ~ /env_keep.*(LD_|PATH|PYTHON|PERL|RUBY|BASH_ENV|ENV[^_A-Z])/) r = r " [HIGH: a variable that controls program loading is kept]"
        if (l ~ /(^|[ \t,])setenv/) r = r " [users may set any environment variable]"
      } else if (l ~ /=/) {
        c = l; sub(/^[^=]*=/, "", c)
        if (c ~ /SETENV:/) r = r " [the user may set any environment variable]"
        if (c ~ /!/) r = r " [an exclusion list (!) is easy to bypass]"
        if (c ~ /\*/) r = r " [wildcard in a command]"
        if (c ~ ("/(" sh ")([ ,\t]|$)")) r = r " [the program can start a shell or overwrite any file]"
      }
      if (r != "") print $0 "\n   ->" r
    }' "$O" > "$TMP/l"
    if [ -s "$TMP/l" ]; then
      e_sev=MEDIUM
      if grep 'HIGH:' "$TMP/l" >/dev/null; then e_sev=HIGH; fi
      result "$e_sev" "Some sudo rules give the user full root even though they name specific commands or settings:
$(sed -n '1,30p' "$TMP/l")
Editors, pagers, interpreters, archivers, service managers and file-copy tools can all start a shell or replace system files, so a rule for one of them equals unrestricted root. Wildcards and '!' exclusions can be defeated with crafted arguments or by copying a program to another name." \
"Replace such rules with purpose-built scripts owned by root. Keep env_reset on and do not keep LD_*, PATH or interpreter variables. Always edit with visudo:
$ visudo"
    else
      result PASS "No sudo rule names a shell-capable program, uses wildcards or exclusions, or weakens the environment reset. (Rules that grant ALL commands are plain administrator access and are not flagged here.)" ""
    fi
  fi
fi

begin ESC-002 "$CAT" "sudo: configuration and permitted programs are protected"
if need_root; then
  if [ -z "$(sudoers_files)" ]; then
    result PASS "sudo is not configured on this host (no sudoers file found)." ""
  else
    cmd 'sudoers_files | parents | lsl | risky'
    e_a=$(olines)
    cmd 'sudoers_files | while read f; do grep -v "^[[:space:]]*#" "$f"; done | abspaths | parents | lsl | risky'
    e_b=$(olines)
    if [ "$e_a" -gt 0 ] || [ "$e_b" -gt 0 ]; then
      result HIGH "A non-root user can modify the sudo configuration ($e_a path(s)) or a program, script or directory that sudo rules allow to run as root ($e_b path(s)); see output. Replacing such a file gives root at the next permitted sudo call." "$E_FIXOWN"
    else
      result PASS "The sudoers files, every program named in them and all their parent directories can only be changed by root." ""
    fi
  fi
fi

begin ESC-003 "$CAT" "sudo: authentication tickets"
if need_root; then
  if [ -z "$(sudoers_files)" ]; then
    result PASS "sudo is not configured on this host (no sudoers file found)." ""
  else
    cmd 'printf "%s\n" /run/sudo /run/sudo/ts /var/run/sudo/ts /var/db/sudo /var/db/sudo/ts /var/lib/sudo /var/lib/sudo/ts | lsl'
    awk '$1 ~ /^d/ && ($3 != "root" || substr($1,6,1) == "w" || substr($1,9,1) == "w") { print $NF }' "$O" > "$TMP/l"
    cmd 'sudoers_files | while read f; do grep -v "^[[:space:]]*#" "$f" | grep -E "!tty_tickets|timestamp_timeout[[:space:]]*=[[:space:]]*-|timestamp_type[[:space:]]*=[[:space:]]*global"; done'
    if [ -s "$TMP/l" ]; then
      result HIGH "The directory where sudo records who has recently authenticated can be modified by a non-root user: $(oneline "$TMP/l"). A user who can create or alter a ticket there runs sudo commands without knowing any password." \
"$ chown root <directory>
$ chmod 700 <directory>"
    elif [ -s "$O" ]; then
      result MEDIUM "sudoers weakens the authentication ticket (see second output): tickets shared between terminals or tickets that never expire. Any process running as that user, in any session, can then use sudo without the password after the user has authenticated once." \
"Remove these settings to return to per-terminal tickets that expire after a few minutes. Edit with visudo."
    else
      result PASS "sudo's ticket directory is writable by root only, and sudoers keeps per-terminal tickets that expire." ""
    fi
  fi
fi

begin ESC-004 "$CAT" "polkit: rules that grant privileged actions"
cmd 'grep -l -E "polkit\.Result\.YES|ResultAny=yes|ResultActive=yes|ResultInactive=yes" /etc/polkit-1/rules.d/*.rules /etc/polkit-1/localauthority/*/*.pkla 2>/dev/null; printf "%s\n" /etc/polkit-1 /etc/polkit-1/rules.d /usr/share/polkit-1/rules.d /usr/share/polkit-1/actions | parents | lsl | risky | grep -v " polkitd "'
if grep -E '^[-d]' "$O" >/dev/null; then
  result HIGH "A polkit rule or action directory can be modified by a non-root user (see output). polkit decides who may perform privileged actions through systemd, NetworkManager, udisks and pkexec; whoever writes its rules can authorise themselves." "$E_FIXOWN"
elif [ -s "$O" ]; then
  result LOW "$(olines) locally added polkit rule file(s) grant actions without authentication (they return 'yes'; see output). Depending on the action and the group named, this lets unprivileged users manage services, mount disks or run programs as root without a password." \
"Read each file and confirm the action and the group it applies to are intended. Remove rules that are no longer needed."
else
  result PASS "No locally added polkit rule grants actions without authentication, and the polkit directories can only be changed by root." ""
fi

begin ESC-020 "$CAT" "Programs of running root processes are protected"
if need_root; then
  cmd 'ps -e -o uid= -o pid= | awk '\''$1 == 0 { print $2 }'\'' | while read p; do readlink /proc/$p/exe 2>/dev/null; done | sed "s/ (deleted)$//" | sort -u | parents | lsl | risky' 300
  if [ -s "$O" ]; then
    result HIGH "$(olines) executable(s) of processes currently running as root, or directories leading to them, can be modified by a non-root user (see output). Replacing the file gives root the next time the process starts." "$E_FIXOWN"
  else
    result PASS "The executable of every process running as root, and each of its parent directories, can only be changed by root." ""
  fi
fi

E_CRON='cat /etc/crontab /etc/anacrontab /etc/cron.d/* /var/spool/cron/root /var/spool/cron/tabs/root 2>/dev/null | grep -v -E "^[[:space:]]*(#|$)"'
begin ESC-030 "$CAT" "Files and directories used by root's scheduled jobs"
if need_root; then
  cmd "( $E_CRON; ls -d /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/* /etc/cron.d/* 2>/dev/null ) | abspaths | parents | lsl | risky"
  if awk '$NF != "/tmp" && $NF != "/var/tmp" && $NF != "/dev/shm"' "$O" | grep . >/dev/null; then
    result HIGH "The system crontabs and root's crontab refer to $(olines) file(s) or directories that a non-root user can modify (see output). This covers every path on each line, the scripts in the cron.hourly/daily/weekly/monthly directories, and all parent directories: a writable directory lets a user swap the file inside it." "$E_FIXOWN"
  elif [ -s "$O" ]; then
    result MEDIUM "A root cron job reads or writes files in a shared temporary directory. A local user can create that file name first, as a symbolic link, and make root overwrite or read a file of the user's choosing (fs.protected_symlinks blocks the simplest form of this)." \
"Change the job to use a directory only root can write to, for example /run or a private directory under /var/lib."
  else
    result PASS "Every path named in the system crontabs and root's crontab, and each parent directory, can only be changed by root." ""
  fi
fi

begin ESC-031 "$CAT" "Wildcards in root's cron commands"
if need_root; then
  cmd "( $E_CRON ) | grep -E '(tar|cpio|chown|chmod|chgrp|rsync|zip|scp) [^|;&]*\\*' | grep -v -E '^[[:space:]]*[A-Z_]+='"
  if [ -s "$O" ]; then
    result LOW "$(olines) root cron job(s) pass a shell wildcard to tar, cpio, chown, chmod, rsync, zip or scp (lines whose only '*' is in the schedule fields are also shown; check the command part). If any user can create files in the directory the wildcard expands in, a file whose name looks like an option (for example '--checkpoint-action=...' or '--reference=...') is treated as one, which can lead to command execution or changed ownership as root." \
"Use an explicit path prefix so file names cannot be mistaken for options (./* instead of *), or pass '--' before the wildcard."
  else
    result PASS "No root cron job passes a wildcard to an archive, copy or ownership command." ""
  fi
fi

begin ESC-032 "$CAT" "Directories in root's command search path"
e_cmd='grep -H -E "^[[:space:]]*(export[[:space:]]+)?PATH=|^[[:space:]]*Defaults.*secure_path|^[[:space:]]*(ENV_SUPATH|ENV_PATH)" /etc/environment /etc/profile /etc/bashrc /etc/profile.d/*.sh /root/.bash_profile /root/.bashrc /root/.profile /etc/login.defs /etc/sudoers /etc/crontab 2>/dev/null'
cmd "$e_cmd"
awk '{
  v = $0; sub(/^[^=]*=[ \t]*/, "", v); gsub(/["\047]/, "", v); sub(/[ \t;].*/, "", v)
  if (v == "") next
  n = split(v, d, ":")
  for (i = 1; i <= n; i++) if (d[i] == "" || d[i] == ".") { print; break }
}' "$O" > "$TMP/l"
cmd "( $e_cmd ) | sed 's/^[^:]*://' | abspaths | parents | lsl | risky"
if [ -s "$O" ]; then
  result HIGH "$(olines) directory(ies) on a search path used by root (login shells, su, sudo or cron) can be modified by a non-root user (see output). A program planted there under the name of a common command runs as root the next time root types that command." "$E_FIXOWN"
elif [ -s "$TMP/l" ]; then
  result MEDIUM "A search path used by root contains the current directory or an empty element: $(oneline "$TMP/l"). Root then runs whatever program of that name sits in the directory root happens to be in." \
"Use absolute system directories only, for example:
+ PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin"
else
  result PASS "Every directory on the search paths configured for root can only be changed by root, and none is relative." ""
fi

begin ESC-033 "$CAT" "Log rotation works in protected directories"
if need_root; then
  cmd 'printf "%s\n" /etc/logrotate.conf /etc/logrotate.d /etc/logrotate.d/* | lsl | risky; grep -h -v -E "^[[:space:]]*#" /etc/logrotate.conf /etc/logrotate.d/* 2>/dev/null | grep -E "^[[:space:]]*/|^[[:space:]]*\"/" | abspaths | sed "s,/[^/]*$,," | sort -u | lsl | risky | not_sysowned'
  if grep -E ' /etc/logrotate' "$O" >/dev/null; then
    result HIGH "The logrotate configuration can be modified by a non-root user (see output). logrotate runs as root and executes the scripts in its configuration." "$E_FIXOWN"
  elif [ -s "$O" ]; then
    result LOW "logrotate runs as root and rotates logs in $(olines) directory(ies) that a regular user owns, or that group or others can write to (see output; directories owned by a service account are left out). Unless the configuration uses the 'su' directive for that log, the directory owner can swap the log for a link and have root create or overwrite a file elsewhere (the 'logrotten' technique)." \
"Add a 'su <user> <group>' line to the logrotate stanza of each such log so rotation runs as the log's owner, or make the directory root-owned."
  else
    result PASS "The logrotate configuration and every directory it rotates logs in can only be changed by root." ""
  fi
fi

begin ESC-034 "$CAT" "Module search paths of Python and Perl"
# Python is started with -B so that it cannot write compiled (.pyc) files.
cmd 'for p in /usr/bin/python3 /usr/bin/python /usr/bin/python2 /usr/libexec/platform-python /usr/local/bin/python3; do [ -x $p ] && $p -B -E -c '\''import sys; print("\n".join(sys.path))'\'' 2>/dev/null; done; for p in /usr/bin/perl /usr/local/bin/perl; do [ -x $p ] && $p -e '\''print join("\n", @INC), "\n"'\'' 2>/dev/null; done' 120
if [ ! -s "$O" ]; then
  result PASS "No Python or Perl interpreter was found in the standard locations." ""
else
  cmd "( $C_CMD ) | grep '^/' | sort -u | parents | lsl | risky" 180
  if [ -s "$O" ]; then
    result HIGH "$(olines) directory(ies) from which Python or Perl load modules can be modified by a non-root user (see second output). Root runs many Python and Perl programs (dnf, firewalld, tuned, cron jobs); a module planted in such a directory is loaded and run as root." "$E_FIXOWN"
  else
    result PASS "Every directory on the Python and Perl module search paths, and each parent directory, can only be changed by root." ""
  fi
fi

begin ESC-040 "$CAT" "systemd units and the programs they start are protected"
cmd 'printf "%s\n" /etc/systemd /etc/systemd/system /usr/lib/systemd/system /run/systemd/system /etc/systemd/system.conf /etc/systemd/user /usr/lib/systemd/user /etc/rc.d /etc/rc.d/rc.local /etc/rc.d/init.d /etc/init.d /etc/xinetd.d /etc/dbus-1/system.d /usr/share/dbus-1/system-services | parents | lsl | risky; find /etc/systemd/system /usr/lib/systemd/system /etc/rc.d /etc/dbus-1/system.d /usr/share/dbus-1/system-services -xdev \( -type f -o -type d \) \( ! -user root -o -perm -0002 -o -perm -0020 \) -exec ls -ld {} \; 2>/dev/null | risky' 300
e_a=$(olines)
cmd 'grep -h -E "^[[:space:]]*(ExecStart|ExecStartPre|ExecStartPost|ExecStop|ExecStopPost|ExecReload|Exec)[[:space:]]*=" /etc/systemd/system/*.service /etc/systemd/system/*/*.service /usr/lib/systemd/system/*.service /run/systemd/system/*.service /usr/share/dbus-1/system-services/*.service 2>/dev/null | sed -e "s/^[^=]*=[-@:+!]*//" | awk '\''{ print $1 }'\'' | grep "^/" | sort -u | parents | lsl | risky; ls /etc/rc.d/rc.local /etc/rc.d/init.d/* 2>/dev/null | parents | lsl | risky' 300
e_b=$(olines)
if [ "$e_a" -gt 0 ] || [ "$e_b" -gt 0 ]; then
  result HIGH "systemd unit files, init scripts or D-Bus service definitions ($e_a path(s), first output) or the programs they start ($e_b path(s), second output) can be modified by a non-root user. Most services start as root, so changing the unit or its program gives root at the next restart or boot." "$E_FIXOWN"
else
  result PASS "Unit files, init scripts, D-Bus system service definitions and every program they start can only be changed by root." ""
fi

begin ESC-050 "$CAT" "Shared library directories and linker configuration"
cmd '( printf "%s\n" /etc/ld.so.conf /etc/ld.so.conf.d /etc/ld.so.preload /etc/ld.so.cache /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib /usr/local/lib64; cat /etc/ld.so.conf /etc/ld.so.conf.d/*.conf 2>/dev/null | grep "^/"; ls /etc/ld.so.conf.d/*.conf 2>/dev/null ) | parents | lsl | risky'
e_a=$(olines)
cp "$O" "$TMP/l"
cmd 'cat /etc/ld.so.preload 2>/dev/null | grep -v "^[[:space:]]*#"; grep -H -E "LD_(PRELOAD|LIBRARY_PATH|AUDIT)[[:space:]]*=" /etc/environment /etc/profile /etc/bashrc /etc/profile.d/*.sh /root/.bashrc /root/.bash_profile 2>/dev/null | grep -v ":[[:space:]]*#"'
if [ "$e_a" -gt 0 ]; then
  result HIGH "$e_a directory(ies) or file(s) that the dynamic linker uses to find shared libraries can be modified by a non-root user: $(awk '{ print $NF }' "$TMP/l" > "$TMP/l2"; oneline "$TMP/l2"). A library planted there is loaded into privileged programs." "$E_FIXOWN"
elif [ -s "$O" ]; then
  result MEDIUM "A library is preloaded into every program through /etc/ld.so.preload, or a start-up file sets an LD_* variable (see output). This is used by a few monitoring and security agents, and equally by rootkits to hide themselves; if the library or its directory is writable it is also a path to root." \
"Confirm the library belongs to software you installed (rpm -qf <library>). If not, investigate before removing the entry."
else
  result PASS "The library directories and linker configuration can only be changed by root, nothing is preloaded system-wide and no start-up file sets an LD_* variable." ""
fi

if [ "$DEEP" -eq 1 ] && [ "$MYUID" = "0" ] && [ -s "$SCAN" ]; then
  begin ESC-051 "$CAT" "Setuid programs: writable files, shells and scripts"
  cmd "suid_files | awk 'substr(\$3,6,1) == \"w\" || substr(\$3,9,1) == \"w\"'"
  e_a=$(olines)
  cmd "suid_files | awk '{ n = split(\$11, a, \"/\"); if (a[n] ~ /^($E_SHELLS)\$/ && a[n] !~ /^(su|mount|umount|pkexec|crontab|at|passwd)\$/) print }'"
  e_b=$(olines)
  cmd "suid_files | awk '{ print \$11 }' | xargs -r file 2>/dev/null | grep -i -E 'script|text executable'" 600
  e_c=$(olines)
  if [ "$e_a" -gt 0 ] || [ "$e_b" -gt 0 ]; then
    result HIGH "$e_a setuid/setgid file(s) are writable by group or others, and $e_b are a shell, interpreter, editor or file tool (see output). The first can be overwritten with any program; the second give the file owner's identity to whoever runs them (each has a documented escape, see GTFOBins). Neither occurs on a clean system." \
"Investigate where each file came from before changing it, then remove the privilege bits:
$ chmod ug-s <file>"
  elif [ "$e_c" -gt 0 ]; then
    result LOW "$e_c setuid/setgid file(s) are scripts (see output). Linux ignores the setuid bit on scripts, so they do not grant privilege, but the bit shows someone expected them to; check how they are really run (for example through sudo)." \
"$ chmod ug-s <file>"
  else
    result PASS "No setuid/setgid file is writable by group or others, or is a shell, interpreter or editor." ""
  fi

  begin ESC-052 "$CAT" "Setuid programs that no package delivered"
  if [ "$HAVE_RPM" -eq 1 ]; then
    cmd "suid_files | awk '{ print \$11 }' | while read f; do rpmq -qf \"\$f\" >/dev/null 2>&1 || echo \"\$f\"; done" 900
    if [ -s "$O" ]; then
      result MEDIUM "$(olines) setuid/setgid file(s) do not belong to any installed package (see output). They were added by hand or by third-party installers. Each one is an unreviewed way to run code with another identity." \
"Confirm what installed each file. Remove the privilege bits from any that do not need them:
$ chmod ug-s <file>"
    else
      result PASS "Every setuid/setgid file on local filesystems belongs to an installed package." ""
    fi
  else
    result SKIP "The rpm database is not available." ""
  fi

  begin ESC-053 "$CAT" "Setuid programs: library search paths (RPATH / RUNPATH)"
  if ! have readelf; then
    result SKIP "readelf (package binutils) is not installed, so the library search paths recorded in setuid programs could not be read." ""
  else
    cmd "suid_files | awk '{ print \$11 }' | while read f; do readelf -d \"\$f\" 2>/dev/null | awk -v f=\"\$f\" '/\\((RPATH|RUNPATH)\\)/ { v = \$0; sub(/.*\\[/, \"\", v); sub(/\\].*/, \"\", v); print f \": \" v }'; done | sort -u > $TMP/rp; awk '{ n = split(\$NF, d, \":\"); for (i = 1; i <= n; i++) if (d[i] !~ /^[\\/\$]/) { print; break } }' $TMP/rp" 900
    e_a=$(olines)
    cmd "awk '{ print \$NF }' $TMP/rp | tr ':' '\\012' | grep '^/' | sort -u | parents | lsl | risky"
    if [ "$e_a" -gt 0 ] || [ -s "$O" ]; then
      result HIGH "Setuid/setgid programs search for shared libraries in unsafe places: $e_a program(s) have a relative or empty search path element (first output), and $(olines) search directory(ies) can be modified by a non-root user (second output). A library planted there runs with the program's privilege." \
"Rebuild the program with a search path of root-owned absolute directories, or remove the setuid bit."
    else
      result PASS "The library search paths recorded in setuid/setgid programs are absolute and point to directories only root can change." ""
    fi
  fi

  begin ESC-054 "$CAT" "File capabilities"
  if ! have getcap; then
    result SKIP "getcap (package libcap) is not installed, so file capabilities could not be listed." ""
  else
    cmd "nice -n 19 getcap -r / 2>/dev/null | grep -v -E '^/(proc|sys|snap|var/lib/snapd|var/lib/docker|var/lib/containers)/'" "$DEEP_TIMEOUT"
    grep -i -E 'cap_(setuid|setgid|dac_override|dac_read_search|sys_admin|sys_ptrace|sys_module|fowner|chown|setfcap|sys_rawio|bpf)| =[eip]+$|[ =]all[ =]' "$O" | grep -v -E '^/usr/(bin|sbin|libexec|lib/snapd)/(newuidmap|newgidmap|snap-confine|sssd/[a-z0-9_]+)[ =]' > "$TMP/l"
    if [ -s "$TMP/l" ]; then
      result HIGH "$(awk 'END { print NR }' "$TMP/l") file(s) carry a capability that is equivalent to root: $(sed 's/ .*//' "$TMP/l" > "$TMP/l2"; oneline "$TMP/l2"). cap_setuid, cap_dac_override, cap_sys_admin, cap_sys_ptrace, cap_sys_module and their like let the program, and anyone who can make it run code (an interpreter, a debugger, an editor), take over the system. (newuidmap, newgidmap, snap-confine and the SSSD helper programs legitimately carry such capabilities and are left out.)" \
"Remove the capability unless the program was designed to hold it:
$ setcap -r <file>"
    elif [ -s "$O" ]; then
      result INFO "$(olines) file(s) carry capabilities, none of them root-equivalent (typically cap_net_raw or cap_net_bind_service on network tools). Listed for review." ""
    else
      result PASS "No file on local filesystems carries capabilities." ""
    fi
  fi
fi

begin ESC-060 "$CAT" "Raw disk and kernel memory devices"
cmd 'ls -lL /dev/mem /dev/kmem /dev/port 2>/dev/null; ls -l /dev 2>/dev/null | awk '\''$1 ~ /^b/ && $NF !~ /^(loop|ram|sr|fd)/ { print $1, $3, $4 }'\'' | sort | uniq -c'
if awk '{ m = ($1 ~ /^[0-9]+$/) ? $2 : $1; if (m ~ /^[bc]/ && substr(m,8,2) != "--") print }' "$O" | grep . >/dev/null; then
  result HIGH "Disk or kernel memory devices are readable or writable by every user (see the modes in the output). Reading a raw disk bypasses all file permissions, including those on /etc/shadow; writing to it gives root." \
"Device permissions are set by udev. Find the rule that loosens them and remove it:
$ grep -r MODE /etc/udev/rules.d"
else
  result PASS "Disk and kernel memory devices are not accessible to other users. Members of the owning group (normally disk) can still read raw disks; ESC-061 lists them." ""
fi

begin ESC-061 "$CAT" "Regular accounts in powerful groups"
cmd 'awk -F: '\''FNR == NR { if ($1 ~ /^(disk|shadow|docker|podman|lxd|libvirt|kvm|mem|kmem|root|sys|adm|systemd-journal|dialout|tape|video|wireshark|mock)$/) { g[$3] = $1; m[$1] = $4 } next } $3 >= 1000 && $3 != 65534 { r[$1] = 1; if ($4 in g) print "group " g[$4] " (primary group): " $1 } END { for (n in m) { k = split(m[n], a, ","); for (i = 1; i <= k; i++) if (a[i] in r) print "group " n ": " a[i] } }'\'' /etc/group /etc/passwd | sort'
if grep -E '^group (disk|shadow|docker|lxd|libvirt|mem|kmem|root|mock)' "$O" >/dev/null; then
  result HIGH "Regular accounts are members of groups that are equivalent to root (see output). disk reads and writes raw disks; docker and lxd can start a container with the host's filesystem mounted; libvirt can attach host disks to a virtual machine; shadow reads the password hashes; mock runs commands as root in a chroot." \
"Remove the accounts from the group (name the groups the account should keep), and grant the specific task through sudo instead:
$ gpasswd -d <account> <group>"
elif [ -s "$O" ]; then
  result LOW "Regular accounts are members of groups with extra access (see output): adm and systemd-journal read all logs, video and tape reach the console framebuffer and backup media, wireshark captures network traffic." \
"$ gpasswd -d <account> <group>"
else
  result PASS "No regular account belongs to the disk, shadow, docker, lxd, libvirt, adm or similar groups." ""
fi

begin ESC-062 "$CAT" "Container runtime sockets"
cmd 'ls -lL /var/run/docker.sock /run/docker.sock /run/containerd/containerd.sock /run/podman/podman.sock /run/crio/crio.sock 2>/dev/null; grep -H -E "^[[:space:]]*(ExecStart=.*-H[[:space:]]*tcp|\"hosts\")" /etc/systemd/system/docker.service.d/*.conf /usr/lib/systemd/system/docker.service /etc/docker/daemon.json 2>/dev/null'
if awk '$1 ~ /^s/ && substr($1,8,3) != "---"' "$O" | grep . >/dev/null; then
  result HIGH "A container runtime socket is accessible to all users (see output). Anyone who can talk to the Docker, containerd or Podman API can start a privileged container with the host filesystem mounted, which is root on the host." \
"$ chmod 660 <socket>"
elif grep -E 'tcp://|"hosts"' "$O" >/dev/null; then
  result HIGH "The Docker daemon is configured to listen on a TCP port (see output). Unless that port is protected by mutual TLS, anyone who can reach it is root on this host." \
"Remove the -H tcp:// option or the \"hosts\" entry, or protect the port with --tlsverify and client certificates."
elif [ -s "$O" ]; then
  result INFO "A container runtime is present; its socket is restricted to root and its group. Members of that group are root-equivalent (see ESC-061)." ""
else
  result PASS "No container runtime socket found." ""
fi

begin ESC-070 "$CAT" "Unprivileged user namespaces"
cmd 'sysctl user.max_user_namespaces 2>&1; sysctl kernel.unprivileged_userns_clone 2>/dev/null'
e_n=$(awk -F' = ' '/max_user_namespaces/ { print $2 }' "$O")
if isnum "$e_n" && [ "$e_n" -eq 0 ]; then
  result PASS "Unprivileged user namespaces are disabled (user.max_user_namespaces = 0)." ""
else
  result INFO "Unprivileged users can create user namespaces (user.max_user_namespaces = ${e_n:-unknown}). Rootless containers and browser sandboxes need this, but it also exposes kernel code that is otherwise reserved for root: most recent kernel privilege-escalation exploits (nf_tables, overlayfs, fs_context) start by creating a user namespace. On a server that runs no rootless containers, setting it to 0 removes that whole class." \
"If nothing on the host needs rootless containers:
+ user.max_user_namespaces = 0
$ sysctl --system"
fi

begin ESC-080 "$CAT" "Kernel modules and module configuration are protected"
cmd 'printf "%s\n" /lib/modules /usr/lib/modules /boot /etc/modprobe.d /etc/modules-load.d /usr/lib/modprobe.d /etc/sysctl.conf /etc/sysctl.d /etc/dracut.conf /etc/dracut.conf.d /etc/default/grub /etc/kernel | parents | lsl | risky; ls -d /etc/modprobe.d/* /etc/modules-load.d/* /etc/sysctl.d/* /boot/vmlinuz* /boot/initramfs* 2>/dev/null | lsl | risky'
e_a=$(olines)
cmd 'find /lib/modules/$(uname -r) -xdev \( -type f -o -type d \) \( ! -user root -o -perm -0002 -o -perm -0020 \) -exec ls -ld {} \; 2>/dev/null | risky' 600
if [ "$e_a" -gt 0 ] || [ -s "$O" ]; then
  result HIGH "Kernel or boot configuration ($e_a path(s)) or kernel modules ($(olines) path(s)) can be modified by a non-root user (see output). A changed module, modprobe 'install' line or initramfs runs with full kernel or root privilege at the next load or boot." "$E_FIXOWN"
else
  result PASS "The kernel module tree, modprobe and sysctl configuration and the boot images can only be changed by root." ""
fi

begin ESC-090 "$CAT" "Shell history files"
if need_root; then
  cmd 'local_homes | while read d; do ls -ld "$d"/.bash_history "$d"/.sh_history "$d"/.zsh_history "$d"/.history "$d"/.mysql_history "$d"/.psql_history "$d"/.python_history "$d"/.viminfo "$d"/.lesshst 2>/dev/null; done | go_read'
  e_a=$(olines)
  cmd 'local_homes | while read d; do for h in .bash_history .sh_history .zsh_history .history; do [ -f "$d/$h" ] && grep -c -i -E "(passw(or)?d|pwd|secret|token)[a-z_]*=[^ ]|sshpass|mysql .*-p[^ ]|sqlplus +[^ /]+/[^ @]|--pass(word)?[= ]|curl .*(-u|--user) +[^ ]+:[^ ]|PGPASSWORD|ldap(search|modify|add) .*-w +[^ ]" "$d/$h" /dev/null; done; done | grep -v ":0$"'
  if [ "$e_a" -gt 0 ] && [ -s "$O" ]; then
    result HIGH "$e_a history file(s) are readable by other users (first output), and command lines that look like they carry a password were found in history files (second output: file and number of matching lines; the lines themselves are deliberately not shown)." \
"Make history files private, change every password that was typed on a command line, and remove the lines:
$ chmod 600 <history-file>"
  elif [ -s "$O" ]; then
    result MEDIUM "Command lines that look like they carry a password were found in shell history files (see output: file and number of matching lines; the lines themselves are deliberately not shown). Anyone who later gains access to the account, or to a backup of its home directory, obtains those credentials." \
"Change the passwords concerned, remove the lines from the history file, and pass secrets through prompts or protected files instead of command arguments."
  elif [ "$e_a" -gt 0 ]; then
    result MEDIUM "$e_a shell or tool history file(s) are readable by other users. Histories reveal host names, account names and sometimes passwords typed by mistake." \
"$ chmod 600 <history-file>"
  else
    result PASS "History files in local home directories are private and no command line in them looks like it carries a password." ""
  fi
fi

begin ESC-091 "$CAT" "Stored credentials in home directories"
if need_root; then
  cmd 'local_homes | while read d; do ls -ld "$d"/.pgpass "$d"/.my.cnf "$d"/.mylogin.cnf "$d"/.git-credentials "$d"/.aws/credentials "$d"/.azure/accessTokens.json "$d"/.config/gcloud/credentials.db "$d"/.docker/config.json "$d"/.kube/config "$d"/.smbcredentials "$d"/.s3cfg "$d"/.boto "$d"/.wgetrc "$d"/.curlrc "$d"/.ldaprc "$d"/.pypirc "$d"/.npmrc "$d"/.vnc/passwd "$d"/.ansible/vault_pass "$d"/.vault-token "$d"/.ssh/id_rsa "$d"/.ssh/id_dsa "$d"/.ssh/id_ecdsa "$d"/.ssh/id_ed25519 2>/dev/null; done'
  go_read < "$O" > "$TMP/l"
  if [ -s "$TMP/l" ]; then
    result HIGH "Credential files readable by other users: $(awk '{ print $NF }' "$TMP/l" > "$TMP/l2"; oneline "$TMP/l2"). Any local user can copy the key or password and act as that account here and on every system that trusts it." \
"Make the file private and treat the credential as exposed (replace the key or change the password):
$ chmod 600 <file>"
  elif [ -s "$O" ]; then
    result INFO "$(olines) credential file(s) exist in home directories (SSH private keys, database, cloud or tool passwords), all readable by their owner only. Each one lets whoever takes over that account move on to other accounts or systems; confirm they are still needed and that private keys have a passphrase." ""
  else
    result PASS "No SSH private keys or stored tool credentials were found in local home directories." ""
  fi
fi

begin ESC-092 "$CAT" "Installation files that contain password hashes"
cmd 'for f in /root/anaconda-ks.cfg /root/original-ks.cfg /root/initial-setup-ks.cfg /root/ks.cfg /tmp/ks.cfg /var/log/anaconda/ks-script*.log /root/autoinst.xml /root/autoyast.xml /var/adm/autoinstall/cache/*.xml /root/cloud-init*.cfg /etc/cloud/cloud.cfg.d/*.cfg /var/lib/cloud/instance/user-data.txt; do [ -f "$f" ] && grep -c -i -E "^[[:space:]]*(rootpw|user .*--password|bootloader .*--password)|passwd:|password:|chpasswd|<user_password" "$f" /dev/null; done 2>/dev/null | grep -v ":0$"'
if [ -s "$O" ]; then
  sed 's/:[0-9]*$//' "$O" > "$TMP/l2"
  cmd "ls -l $(tr '\012' ' ' < "$TMP/l2")"
  if go_read < "$O" | grep . >/dev/null; then
    result MEDIUM "Installation or cloud-init files that contain account passwords or password hashes are readable by other users (see output). A hash can be cracked offline, and installation passwords are often reused across many hosts." \
"Remove the file once the installation is complete, or restrict it:
$ chmod 600 <file>"
  else
    result INFO "Kickstart or cloud-init files containing account passwords or hashes remain on the system, readable by root only (see output). They are no longer needed after installation; the same password is often used on every host built from that profile." ""
  fi
else
  result PASS "No leftover kickstart or cloud-init file containing a password was found (or they are not readable without root)." ""
fi

begin ESC-093 "$CAT" "Passwords in world-readable configuration files"
cmd 'find /etc /usr/local/etc -xdev -type f -perm -0004 -size -400 ! -name "openssl*.cnf*" ! -path "/etc/pki/*" ! -path "/etc/selinux/*" 2>/dev/null | xargs -r grep -c -i -E "^[^#;]*(password|passwd|secret|bindpw)[a-z_]*[[:space:]]*[=:][[:space:]]*[^[:space:]<$%{]" /dev/null 2>/dev/null | grep -v -E ":0$|^/etc/(pam\.d/|login\.defs|security/|nsswitch\.conf|services|postfix/|mime\.types|sudoers|dnf/|yum|libuser\.conf|rc\.d/|init\.d/|profile\.d/|bash_completion|authselect/|sssd/|smartmontools/|lvm/|multipath|krb5|samba/smb\.conf|cloud/)"' 600
if [ -s "$O" ]; then
  result LOW "$(olines) world-readable file(s) under /etc contain what looks like a password or secret assignment (see output: file and number of matching lines; the values are deliberately not shown). Some will be harmless settings; any that hold a real credential expose it to every local user." \
"Review each file. Where it holds a real secret, restrict it to the account that needs it:
$ chmod 600 <file>"
else
  result PASS "No world-readable file under /etc or /usr/local/etc contains a password-style assignment (well-known files that only mention the word are left out)." ""
fi

begin ESC-094 "$CAT" "System credential stores"
cmd 'ls -ldL /etc/krb5.keytab /etc/sssd/sssd.conf /etc/sssd/conf.d /etc/security/opasswd /etc/ipsec.secrets /etc/ipsec.d/*.secrets /etc/nslcd.conf /etc/openldap/slapd.d /etc/ppp/pap-secrets /etc/ppp/chap-secrets /etc/NetworkManager/system-connections /etc/NetworkManager/system-connections/* /etc/sysconfig/network-scripts/keys-* /etc/pki/tls/private /etc/pki/tls/private/* /etc/chrony.keys /etc/wireguard /etc/wireguard/* /var/lib/sss/secrets /var/lib/sss/db /etc/cifs.creds /etc/samba/smbpasswd /var/lib/samba/private /etc/tuned/bootcmdline 2>/dev/null | grep -v " /etc/tuned/"'
awk '($1 ~ /^-/ && (substr($1,8,3) != "---" || substr($1,6,1) == "w")) || ($1 ~ /^d/ && substr($1,9,1) == "w") { print $NF }' "$O" > "$TMP/l"
if [ -s "$TMP/l" ]; then
  result HIGH "System files that hold keys or password material are accessible to other users: $(oneline "$TMP/l"). Kerberos keytabs, the SSSD configuration (directory bind password), IPsec and WireGuard keys, NetworkManager connection secrets, TLS private keys and the old-password file all let a local user impersonate the host or recover passwords." \
"$ chmod 600 <file>     (700 for directories)"
elif [ -s "$O" ]; then
  result PASS "The system credential stores present on this host are closed to other users." ""
else
  result PASS "None of the checked system credential stores exist on this host." ""
fi

begin ESC-095 "$CAT" "Access control lists on password and key files"
if need_root; then
  if ! have getfacl; then
    result SKIP "getfacl (package acl) is not installed, so access control lists could not be read." ""
  else
    cmd 'for f in /etc/shadow /etc/gshadow /etc/security/opasswd /etc/sudoers /etc/sudoers.d/* /etc/krb5.keytab /etc/sssd/sssd.conf /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_ed25519_key /root/.ssh/id_rsa /root/.ssh/id_ecdsa /root/.ssh/id_ed25519 /etc/pki/tls/private/*; do [ -f "$f" ] && w=$(acl_who r "$f") && [ -n "$w" ] && echo "$f: readable through its ACL by $w"; done'
    if [ -s "$O" ]; then
      result HIGH "$(olines) file(s) holding password hashes or private keys carry an access control list that lets other users or groups read them (see output). The ordinary permission bits look correct, so this is easy to overlook; 'ls -l' shows only a '+' after the mode." \
"Remove the extra entries:
$ setfacl -b <file>"
    else
      result PASS "No access control list gives other users or groups read access to the shadow files, sudoers, host keys or other key files." ""
    fi
  fi
fi

begin ESC-096 "$CAT" "Shared terminal sessions of root (screen, tmux)"
if need_root; then
  cmd 'ls -ldL /tmp/tmux-0 /tmp/tmux-0/* /run/screen/S-root /run/screen/S-root/* /var/run/screen/S-root /tmp/screens/S-root /tmp/screens/S-root/* /root/.screen /root/.screen/* 2>/dev/null'
  awk '$3 != "root" || ($1 ~ /^d/ && substr($1,5,6) != "------") { print $NF }' "$O" > "$TMP/l"
  if [ -s "$TMP/l" ]; then
    result HIGH "A screen or tmux session of root is reachable by other users: $(oneline "$TMP/l"). Whoever can open the session socket can attach to root's terminal and type commands as root." \
"Close the session, or restrict it:
$ chmod 700 <directory>"
  elif [ -s "$O" ]; then
    result INFO "root has detached screen or tmux session(s), reachable by root only. A session left open stays usable by anyone who later gains root's terminal; close sessions that are no longer needed." ""
  else
    result PASS "root has no screen or tmux session sockets." ""
  fi
fi

begin ESC-097 "$CAT" "Credentials in /etc/fstab and mount units"
cmd 'grep -c -E "(password|pass)=[^, ]" /etc/fstab 2>/dev/null; grep -o -E "credentials=[^, ]+" /etc/fstab /etc/auto.* 2>/dev/null | sed "s/.*credentials=//" | sort -u | lsl'
if [ "$(sed -n '1p' "$O")" != "0" ] && [ -n "$(sed -n '1p' "$O")" ]; then
  result HIGH "/etc/fstab, which every user can read, contains a password in the mount options (matching lines are counted, not shown)." \
"Move the user name and password into a credentials file readable by root only and reference it:
+ //server/share /mnt/share cifs credentials=/root/.smbcred,nosuid,nodev 0 0
$ chmod 600 /root/.smbcred"
elif sed -n '2,$p' "$O" | go_read | grep . >/dev/null; then
  result HIGH "A credentials file referenced from /etc/fstab or an automounter map is readable by other users (see output)." \
"$ chmod 600 <credentials-file>"
else
  result PASS "No password in /etc/fstab, and any referenced credentials files are private." ""
fi

begin ESC-101 "$CAT" "Setuid programs allowed on user-writable filesystems"
cmd 'awk '\''($2 == "/tmp" || $2 == "/var/tmp" || $2 == "/dev/shm" || $2 ~ /^\/home/ || $2 ~ /^\/(media|mnt|run\/media)\//) && $3 != "autofs" && $4 !~ /(^|,)nosuid/ { print $2, $3, $4 }'\'' /proc/mounts'
if [ -n "$CONTAINER" ]; then
  result SKIP "Mount options are decided by the container runtime." ""
elif [ -s "$O" ]; then
  result LOW "Filesystems that ordinary users write to are mounted without nosuid: $(awk '{ print $1 }' "$O" > "$TMP/l"; oneline "$TMP/l"). Setuid files placed there are honoured, which is what makes several attacks work: a setuid file written through a no_root_squash NFS export, from a container with the directory mounted, or from removable media becomes usable." \
"Add nosuid (and nodev) to the mount options in /etc/fstab and remount:
$ mount -o remount,nosuid,nodev <mountpoint>"
else
  result PASS "User-writable filesystems that are separate mounts (/tmp, /var/tmp, /dev/shm, /home, removable media) are mounted nosuid." ""
fi

begin ESC-110 "$CAT" "Tools that help an intruder"
cmd 'for t in gdb strace ltrace nc ncat netcat nmap socat tcpdump tshark wget curl expect; do for d in /usr/bin /usr/sbin /usr/local/bin; do [ -x $d/$t ] && echo $d/$t; done; done'
if [ -s "$O" ]; then
  result INFO "Debuggers, network tools and download clients present: $(oneline "$O"). None is a weakness in itself (curl is part of every installation), but each makes it easier to bring in or build an exploit after a first foothold. On a hardened production host, remove the ones nobody needs. (Compilers are covered by PKG-005.)" ""
else
  result INFO "None of the checked debuggers, network tools or download clients is installed in the standard directories." ""
fi

# ===========================================================================
# KNOWN VULNERABILITIES
# ===========================================================================
# The running kernel and a few packages compared with the first fixed Red Hat
# build of well-known vulnerabilities. Red Hat backports fixes, so upstream
# version numbers mean nothing here: the comparison uses Red Hat's own
# version-release strings, per minor-release stream, from the Red Hat Security
# Data API. Nothing is probed or exploited, and nothing is looked up online.
CAT="Known vulnerabilities"
V_ASOF="December 2026"
V_NOTE="This result comes from comparing version-release strings with a list built into the script (Red Hat security data as of $V_ASOF). Nothing was probed or exploited, and vulnerabilities published later are not in the list."

# vr_eval INSTALLED KIND MINVR "FIX FIX ..."  ->  OK | NA | VULN <fixed-build>
# The fixes are per stream: a build is compared with the fix for its own minor
# release (the _N after elN; for RHEL 7 kernels the build-number family). A
# stream newer than every listed fix is fixed; an older one without a fix of
# its own never received one.
vr_eval() {
  awk -v inst="$1" -v kind="$2" -v minvr="$3" -v fixes="$4" '
    function tok(s, arr,   n) { n = 0; while (match(s, /[0-9]+|[A-Za-z]+/)) { arr[++n] = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH) } return n }
    function vcmp(a, b,   x, y, n, m, i) {
      n = tok(a, x); m = tok(b, y)
      for (i = 1; i <= n && i <= m; i++) {
        if (x[i] ~ /^[0-9]/ && y[i] ~ /^[0-9]/) { if (x[i] + 0 != y[i] + 0) return (x[i] + 0 < y[i] + 0) ? -1 : 1 }
        else if (x[i] != y[i]) { if (x[i] ~ /^[0-9]/) return 1; if (y[i] ~ /^[0-9]/) return -1; return (x[i] < y[i]) ? -1 : 1 }
      }
      return (n < m) ? -1 : ((n > m) ? 1 : 0)
    }
    function key(v,   k) {
      if (match(v, /\.el[0-9]+_[0-9]+/)) { k = substr(v, RSTART, RLENGTH); sub(/.*_/, "", k); return k + 0 }
      if (kind == "kernel7") { k = v; sub(/^[^-]*-/, "", k); sub(/[^0-9].*/, "", k); return k + 0 }
      return -1
    }
    BEGIN {
      if (minvr != "" && vcmp(inst, minvr) < 0) { print "NA"; exit }
      n = split(fixes, f, " "); k = key(inst); newer = 0
      if (k >= 0) {
        for (i = 1; i <= n; i++) {
          fk = key(f[i])
          if (fk == k) { print (vcmp(inst, f[i]) < 0) ? "VULN " f[i] : "OK"; exit }
          if (fk > k) newer = 1
        }
        print newer ? "VULN (no fix was released for this minor release; update to a later one)" : "OK"; exit
      }
      print (vcmp(inst, f[1]) < 0) ? "VULN " f[1] : "OK"
    }'
}

V_KVR=$(printf '%s\n' "$KREL" | sed -e 's/\.\(x86_64\|aarch64\|ppc64le\|s390x\|i686\)$//' -e 's/[+]debug$//')
V_KOK=1
case "$KREL" in *.rt[0-9]*|*uek*|*.elrepo*|*+*) V_KOK=0 ;; esac
case "$V_KVR" in *.el[0-9]*) ;; *) V_KOK=0 ;; esac
if [ "$STREAM" -eq 1 ]; then V_KOK=0; fi

if [ "$FAM" = "rhel" ]; then
begin CVE-LEVEL "$CAT" "Kernel build and minor release"
cmd 'uname -r; cat /etc/redhat-release 2>/dev/null'
if [ -n "$CONTAINER" ]; then
  result INFO "Inside a container the kernel belongs to the host. The kernel comparisons below describe the host's kernel as seen from here; package comparisons describe the container image." ""
elif [ "$V_KOK" -eq 0 ]; then
  result INFO "The running kernel ($KREL) is not a standard Red Hat kernel build (CentOS Stream, a real-time kernel, Oracle UEK, a third-party or a custom kernel), so it cannot be compared with Red Hat's fixed builds. The kernel checks below are skipped; the package checks still run." ""
else
  case "$EL" in
    7) v_last="3.10.0-1160.172.1.el7"; v_lm="7.9 (extended life cycle support builds only)" ;;
    8) v_last="4.18.0-553.191.1.el8_10"; v_lm="8.10" ;;
    9) v_last="5.14.0-741.29.1.el9_9"; v_lm="9.9" ;;
    10) v_last="6.12.0-264.22.1.el10_3"; v_lm="10.3" ;;
    *) v_last=""; v_lm="" ;;
  esac
  v_tag=$(printf '%s\n' "$v_last" | sed -n 's/.*\(\.el[0-9_]*\)$/\1/p')
  case "$V_KVR" in
    *"$v_tag")
      if [ "$(printf '%s\n%s\n' "$V_KVR" "$v_last" | sort -V | tail -1)" = "$V_KVR" ]; then
        result PASS "The running kernel $V_KVR is at or beyond the newest build in the built-in list for release $v_lm ($v_last). $V_NOTE" ""
      else
        result LOW "The running kernel is $V_KVR; the newest build in the built-in list for release $v_lm is $v_last. Kernel errata are published every few weeks and most contain security fixes. $V_NOTE" \
"$ $PKGU kernel
then reboot at a maintenance window."
      fi ;;
    *)
      result MEDIUM "The running kernel $V_KVR belongs to an older minor release than the current one ($v_lm, kernel $v_last). Red Hat only fixes the latest minor release, unless the host has an Extended Update Support subscription for its minor release and that repository is enabled. Without it, this kernel receives no further fixes. $V_NOTE" \
"Update to the current minor release and reboot:
$ dnf upgrade
If the host is deliberately held on this minor release, confirm the EUS repository is enabled (subscription-manager release --show)." ;;
  esac
fi
fi

# cve ID PACKAGE SEVERITY MINVR "FIXES" "TITLE" "TEXT"
cve() {
  c_id=$1; c_pkg=$2; c_sev=$3; c_min=$4; c_fix=$5
  begin "$c_id" "$CAT" "$6"
  if [ "$c_pkg" = "kernel" ]; then
    cmd 'uname -r'
    if [ "$V_KOK" -eq 0 ]; then
      result SKIP "The running kernel is not a standard Red Hat build, so it cannot be compared (see CVE-LEVEL)." ""
      return
    fi
    c_vr=$V_KVR; c_kind=tag
    if [ "$EL" -eq 7 ]; then c_kind=kernel7; fi
    c_what="The running kernel is $c_vr"
    c_how="$ $PKGU kernel
then reboot into the new kernel."
  else
    if [ "$HAVE_RPM" -eq 0 ]; then
      result SKIP "The rpm database is not available, so the package version could not be read." ""
      return
    fi
    cmd "rpmq -q $c_pkg"
    c_vr=$(pkg_vr "$c_pkg")
    if [ -z "$c_vr" ]; then
      result PASS "Package $c_pkg is not installed, so this host is not exposed." ""
      return
    fi
    c_kind=tag
    c_what="Installed is $c_pkg-$c_vr"
    c_how="$ $PKGU $c_pkg"
  fi
  c_res=$(vr_eval "$c_vr" "$c_kind" "$c_min" "$c_fix")
  case "$c_res" in
    OK) result PASS "$c_what, which contains the fix (first fixed build for this stream or an earlier one: $(printf '%s\n' "$c_fix" | sed 's/ .*//'))." "" ;;
    NA) result PASS "$c_what, which predates the introduction of the flaw in this major release; Red Hat lists it as not affected." "" ;;
    *)  result "$c_sev" "$7 $c_what; fixed in ${c_res#VULN }. $V_NOTE" "$c_how" ;;
  esac
}

K8="4.18.0"; K9="5.14.0"; K10="6.12.0"; K7="3.10.0"
if [ "$FAM" = "rhel" ] && [ "$EL" -eq 7 ]; then
  cve CVE-2016-5195 kernel HIGH "" "$K7-327.36.3.el7" "Dirty COW kernel local root (CVE-2016-5195)" "A race in the kernel's copy-on-write handling lets any local user write to read-only files, including setuid programs and /etc/passwd. Reliable public exploits exist and it has been used in real attacks."
  cve CVE-2017-6074 kernel HIGH "" "$K7-514.6.2.el7 $K7-327.49.2.el7" "DCCP double free, kernel local root (CVE-2017-6074)" "A double free in the DCCP protocol module gives a local user root; a public exploit exists. The module loads on demand unless it is disabled (see KRNL-022)."
  cve CVE-2017-1000364 kernel HIGH "" "$K7-514.21.2.el7 $K7-327.55.2.el7" "Stack Clash, kernel side (CVE-2017-1000364)" "The stack guard page can be jumped over, so a local user can make a setuid program's stack collide with other memory and gain root. Public exploits exist."
  cve CVE-2017-1000366 glibc HIGH "" "2.17-157.el7_3.4 2.17-106.el7_2.9" "Stack Clash, glibc side (CVE-2017-1000366)" "The glibc part of the Stack Clash attack: environment variable handling in the dynamic loader lets a local user corrupt memory of setuid programs."
  cve CVE-2017-1000253 kernel HIGH "" "$K7-693.el7 $K7-327.59.3.el7 $K7-514.32.3.el7" "PIE binary loading, kernel local root (CVE-2017-1000253)" "Position-independent setuid programs can be loaded so that their data overlaps the stack, which gives a local user root. A public exploit exists and the flaw is on the CISA list of exploited vulnerabilities."
  cve CVE-2018-14634 kernel MEDIUM "" "$K7-862.14.4.el7 $K7-327.76.1.el7 $K7-514.61.1.el7 $K7-693.43.1.el7" "Mutagen Astronomy, kernel local root (CVE-2018-14634)" "An integer overflow when the kernel builds the argument area of a new program gives a local user root on 64-bit hosts with a lot of memory (about 32 GB or more). A public exploit exists."
  cve CVE-2021-33909 kernel HIGH "" "$K7-1160.36.2.el7 $K7-327.98.2.el7 $K7-514.90.2.el7 $K7-693.90.2.el7 $K7-957.78.2.el7 $K7-1062.52.2.el7" "Sequoia, kernel local root (CVE-2021-33909)" "A size conversion error in the kernel's filesystem layer lets a local user who creates a very deep directory tree write outside a kernel buffer and become root. A public exploit exists."
  cve CVE-2021-22555 kernel MEDIUM "" "$K7-1160.41.1.el7 $K7-327.100.1.el7 $K7-514.92.1.el7 $K7-693.94.1.el7 $K7-957.84.1.el7 $K7-1062.56.1.el7" "netfilter out-of-bounds write (CVE-2021-22555)" "A heap out-of-bounds write in netfilter. On release 7 Red Hat states that only a user who already holds network administration rights can trigger it, so it mainly matters for containers and delegated administrators."
  cve CVE-2022-2588 kernel HIGH "" "$K7-1160.80.1.el7 $K7-693.106.1.el7 $K7-957.99.1.el7 $K7-1062.76.1.el7" "cls_route use-after-free, kernel local root (CVE-2022-2588)" "A use-after-free in the network traffic classifier gives root to a local user who can create a user namespace. A public exploit exists."
  cve CVE-2022-32250 kernel HIGH "" "$K7-1160.71.1.el7 $K7-514.104.1.el7 $K7-693.104.1.el7 $K7-957.95.1.el7 $K7-1062.68.1.el7" "nf_tables use-after-free, kernel local root (CVE-2022-32250)" "A use-after-free in nf_tables gives root to a local user who can create user and network namespaces. A public exploit exists."
  cve CVE-2023-32233 kernel HIGH "" "$K7-1160.102.1.el7 $K7-693.112.1.el7 $K7-957.105.1.el7 $K7-1062.79.1.el7" "nf_tables anonymous sets, kernel local root (CVE-2023-32233)" "A use-after-free in nf_tables batch processing gives root to a local user who can create a user namespace. A public exploit exists."
  cve CVE-2024-1086 kernel HIGH "" "$K7-1160.114.2.el7 $K7-957.113.1.el7 $K7-1062.88.1.el7" "nf_tables verdict use-after-free, kernel local root (CVE-2024-1086)" "A use-after-free in nf_tables gives root to a local user who can create a user namespace. A very reliable public exploit exists and the flaw is used in real attacks, including by ransomware groups."
  cve CVE-2024-36971 kernel HIGH "" "$K7-1160.123.1.el7 $K7-1062.90.1.el7" "Network route use-after-free (CVE-2024-36971)" "A use-after-free in the kernel's network route handling, exploited in real attacks. On release 7 the fix is only available with an extended life cycle support subscription."
  cve CVE-2025-38352 kernel MEDIUM "" "$K7-1160.139.1.el7" "posix-cpu-timers race (CVE-2025-38352)" "A race in the kernel's CPU timer handling that has been exploited in real attacks. On release 7 the fix is only available with an extended life cycle support subscription."
  cve CVE-2021-4034 polkit HIGH "" "0.112-26.el7_9.1 0.112-12.el7_3.1 0.112-12.el7_4.2 0.112-18.el7_6.3 0.112-22.el7_7.2" "PwnKit, polkit pkexec local root (CVE-2021-4034)" "The setuid-root pkexec program mishandles an empty argument list, which lets any local user become root. Trivial, reliable public exploits exist and it is used in real attacks."
  cve CVE-2021-3156 sudo HIGH "" "1.8.23-10.el7_9.1 1.8.6p7-17.el7_2.3 1.8.6p7-23.el7_3.3 1.8.19p2-12.el7_4.2 1.8.23-3.el7_6.2 1.8.23-4.el7_7.3" "Baron Samedit, sudo local root (CVE-2021-3156)" "A heap overflow in sudo's argument handling lets any local user become root, with no sudo rule needed. Public exploits exist and it is used in real attacks."
  cve CVE-2019-14287 sudo MEDIUM "" "1.8.23-4.el7_7.1 1.8.6p7-17.el7_2.2 1.8.6p7-23.el7_3.2 1.8.19p2-12.el7_4.1 1.8.19p2-14.el7_5.1 1.8.23-3.el7_6.1" "sudo run-as bypass (CVE-2019-14287)" "A sudo rule that lets a user run commands as anyone except root, such as '(ALL, !root)', can be bypassed with 'sudo -u#-1'. It only matters where such a rule exists."
  cve CVE-2023-22809 sudo MEDIUM "" "1.8.23-10.el7_9.3 1.8.19p2-12.el7_4.3 1.8.23-3.el7_6.3 1.8.23-4.el7_7.4" "sudoedit arbitrary file edit (CVE-2023-22809)" "A user who is allowed to edit one file with sudoedit can edit any file, by placing extra arguments in the EDITOR variable. It only matters where a sudoedit rule exists."
  cve CVE-2014-7169 bash HIGH "" "4.2.45-5.el7_0.4" "bash Shellshock (CVE-2014-6271, CVE-2014-7169)" "bash runs commands hidden in environment variables, so anything that passes outside input to a bash script in the environment (CGI programs, DHCP client scripts, restricted SSH commands) lets an attacker run commands."
  cve CVE-2018-1111 dhclient HIGH "" "4.2.5-68.el7_5.1 4.2.5-42.el7_2.1 4.2.5-47.el7_3.1 4.2.5-58.el7_4.4" "DHCP client script command injection (CVE-2018-1111)" "The NetworkManager script shipped with the DHCP client runs commands contained in a malicious DHCP reply as root. Anyone on the same network segment can exploit it against a host that uses DHCP; a public exploit exists."
  cve CVE-2025-6019 libblockdev MEDIUM "" "2.18-5.el7_9.1" "libblockdev / udisks local root (CVE-2025-6019)" "A user with an active console session can become root through the disk management service. On Red Hat systems remote (SSH) users do not have that status by default, so this is a console-user-to-root flaw. Public exploit code exists."
fi
if [ "$FAM" = "rhel" ] && [ "$EL" -eq 8 ]; then
  cve CVE-2019-13272 kernel HIGH "" "$K8-80.7.2.el8_0" "ptrace credential handling, kernel local root (CVE-2019-13272)" "The kernel records the wrong credentials when a process asks its parent to trace it, which lets a local user take over a setuid program and become root. Public exploits exist."
  cve CVE-2021-33909 kernel HIGH "" "$K8-305.10.2.el8_4 $K8-147.51.2.el8_1 $K8-193.60.2.el8_2" "Sequoia, kernel local root (CVE-2021-33909)" "A size conversion error in the kernel's filesystem layer lets a local user who creates a very deep directory tree write outside a kernel buffer and become root. A public exploit exists."
  cve CVE-2021-22555 kernel HIGH "" "$K8-305.12.1.el8_4 $K8-147.52.1.el8_1 $K8-193.64.1.el8_2" "netfilter out-of-bounds write, kernel local root (CVE-2021-22555)" "A heap out-of-bounds write in netfilter gives root to a local user who can create user and network namespaces. A public exploit exists and it is used in real attacks."
  cve CVE-2022-0185 kernel HIGH "$K8-305" "$K8-348.12.2.el8_5 $K8-305.34.2.el8_4" "Filesystem context heap overflow, kernel local root (CVE-2022-0185)" "A heap overflow in the kernel's mount option parsing gives root to a local user who can create a user namespace, and lets a container break out. A public exploit exists."
  cve CVE-2022-0847 kernel HIGH "" "$K8-348.20.1.el8_5 $K8-147.64.1.el8_1 $K8-193.79.1.el8_2 $K8-305.40.2.el8_4" "Dirty Pipe, kernel local root (CVE-2022-0847)" "An uninitialised flag in the kernel's pipe code lets any local user overwrite the cached contents of files they can only read, including setuid programs. Simple, reliable public exploits exist and it is used in real attacks."
  cve CVE-2022-32250 kernel HIGH "" "$K8-372.19.1.el8_6 $K8-147.70.1.el8_1 $K8-193.87.1.el8_2 $K8-305.57.1.el8_4" "nf_tables use-after-free, kernel local root (CVE-2022-32250)" "A use-after-free in nf_tables gives root to a local user who can create user and network namespaces. A public exploit exists."
  cve CVE-2022-2588 kernel HIGH "" "$K8-372.32.1.el8_6 $K8-147.76.1.el8_1 $K8-193.93.1.el8_2 $K8-305.65.1.el8_4" "cls_route use-after-free, kernel local root (CVE-2022-2588)" "A use-after-free in the network traffic classifier gives root to a local user who can create a user namespace. A public exploit exists."
  cve CVE-2023-0386 kernel HIGH "$K8-372" "$K8-425.19.2.el8_7 $K8-372.51.1.el8_6" "OverlayFS setuid copy-up, kernel local root (CVE-2023-0386)" "OverlayFS copies a setuid file from a user-controlled filesystem without resetting its owner, so a local user who can create a user namespace obtains a setuid-root program. A public exploit exists and it is used in real attacks."
  cve CVE-2023-32233 kernel HIGH "" "$K8-477.13.1.el8_8 $K8-147.85.1.el8_1 $K8-193.109.1.el8_2 $K8-305.97.1.el8_4 $K8-372.64.1.el8_6" "nf_tables anonymous sets, kernel local root (CVE-2023-32233)" "A use-after-free in nf_tables batch processing gives root to a local user who can create a user namespace. A public exploit exists."
  cve CVE-2024-1086 kernel HIGH "" "$K8-513.24.1.el8_9 $K8-193.135.1.el8_2 $K8-305.131.1.el8_4 $K8-372.93.1.el8_6 $K8-477.51.1.el8_8" "nf_tables verdict use-after-free, kernel local root (CVE-2024-1086)" "A use-after-free in nf_tables gives root to a local user who can create a user namespace. A very reliable public exploit exists and the flaw is used in real attacks, including by ransomware groups."
  cve CVE-2024-36971 kernel HIGH "" "$K8-553.16.1.el8_10 $K8-193.138.1.el8_2 $K8-305.138.1.el8_4 $K8-372.118.1.el8_6 $K8-477.67.1.el8_8" "Network route use-after-free (CVE-2024-36971)" "A use-after-free in the kernel's network route handling that has been exploited in real attacks."
  cve CVE-2025-21756 kernel HIGH "" "$K8-553.53.1.el8_10 $K8-305.157.1.el8_4 $K8-372.145.1.el8_6 $K8-477.97.1.el8_8" "vsock use-after-free, kernel local root (CVE-2025-21756)" "A use-after-free in the virtual machine socket (vsock) code gives a local user root. A public exploit exists."
  cve CVE-2025-38352 kernel MEDIUM "" "$K8-553.74.1.el8_10 $K8-193.168.1.el8_2 $K8-305.172.1.el8_4 $K8-372.160.1.el8_6 $K8-477.110.1.el8_8" "posix-cpu-timers race (CVE-2025-38352)" "A race in the kernel's CPU timer handling that has been exploited in real attacks."
  cve CVE-2026-31431 kernel HIGH "" "$K8-553.123.1.el8_10 $K8-305.190.1.el8_4 $K8-372.191.1.el8_6 $K8-477.139.1.el8_8" "Copy Fail, kernel local root (CVE-2026-31431)" "The kernel's crypto socket interface (AF_ALG, algif_aead) overwrites cached file contents during an in-place operation, which lets a local user alter files they can only read and become root. A public exploit exists and it is on the CISA list of exploited vulnerabilities."
  cve CVE-2026-43284 kernel HIGH "" "$K8-553.124.1.el8_10 $K8-305.191.1.el8_4 $K8-372.192.1.el8_6 $K8-477.140.1.el8_8" "Dirty Frag, kernel local root (CVE-2026-43284)" "IPsec (ESP) decryption in place on shared memory pages overwrites cached file contents, which lets a local user alter files they can only read and become root. A public exploit exists."
  cve CVE-2021-3560 polkit HIGH "" "0.115-11.el8_4.1 0.115-9.el8_1.1 0.115-11.el8_2.1" "polkit authentication bypass (CVE-2021-3560)" "By disconnecting at the right moment a local user makes polkit treat a request as coming from root, and can for example create an administrator account. A simple public exploit exists and it is used in real attacks."
  cve CVE-2021-4034 polkit HIGH "" "0.115-13.el8_5.1 0.115-9.el8_1.2 0.115-11.el8_2.2 0.115-11.el8_4.2" "PwnKit, polkit pkexec local root (CVE-2021-4034)" "The setuid-root pkexec program mishandles an empty argument list, which lets any local user become root. Trivial, reliable public exploits exist and it is used in real attacks."
  cve CVE-2021-3156 sudo HIGH "" "1.8.29-6.el8_3.1 1.8.25p1-8.el8_1.2 1.8.29-5.el8_2.1" "Baron Samedit, sudo local root (CVE-2021-3156)" "A heap overflow in sudo's argument handling lets any local user become root, with no sudo rule needed. Public exploits exist and it is used in real attacks."
  cve CVE-2019-14287 sudo MEDIUM "" "1.8.25p1-8.el8_1 1.8.25p1-4.el8_0.2" "sudo run-as bypass (CVE-2019-14287)" "A sudo rule that lets a user run commands as anyone except root, such as '(ALL, !root)', can be bypassed with 'sudo -u#-1'. It only matters where such a rule exists."
  cve CVE-2023-22809 sudo MEDIUM "" "1.8.29-8.el8_7.1 1.8.25p1-8.el8_1.3 1.8.29-5.el8_2.2 1.8.29-7.el8_4.2 1.8.29-8.el8_6.1" "sudoedit arbitrary file edit (CVE-2023-22809)" "A user who is allowed to edit one file with sudoedit can edit any file, by placing extra arguments in the EDITOR variable. It only matters where a sudoedit rule exists."
  cve CVE-2025-32462 sudo LOW "" "1.9.5p2-1.el8_10.1 1.8.29-5.el8_2.3 1.8.29-7.el8_4.3 1.9.5p2-1.el8_6.1 1.9.5p2-1.el8_8.1" "sudo host option bypass (CVE-2025-32462)" "A sudo rule written for another host can be used on this one with the -h option. It only matters where sudoers files are shared between hosts and contain host-specific rules."
  cve CVE-2023-4911 glibc HIGH "2.28-164" "2.28-225.el8_8.6 2.28-189.6.el8_6" "Looney Tunables, glibc local root (CVE-2023-4911)" "A buffer overflow in the dynamic loader's handling of the GLIBC_TUNABLES variable lets any local user become root through any setuid program. Public exploits exist and it is used in real attacks."
  cve CVE-2025-6019 libblockdev MEDIUM "" "2.28-7.el8_10 2.19-13.el8_2 2.24-6.el8_4 2.24-9.el8_6 2.28-3.el8_8" "libblockdev / udisks local root (CVE-2025-6019)" "A user with an active console session can become root through the disk management service. On Red Hat systems remote (SSH) users do not have that status by default, so this is a console-user-to-root flaw. Public exploit code exists."
fi
if [ "$FAM" = "rhel" ] && [ "$EL" -eq 9 ]; then
  cve CVE-2022-32250 kernel HIGH "" "$K9-70.17.1.el9_0" "nf_tables use-after-free, kernel local root (CVE-2022-32250)" "A use-after-free in nf_tables gives root to a local user who can create user and network namespaces. A public exploit exists."
  cve CVE-2023-0386 kernel HIGH "" "$K9-162.23.1.el9_1 $K9-70.53.1.el9_0" "OverlayFS setuid copy-up, kernel local root (CVE-2023-0386)" "OverlayFS copies a setuid file from a user-controlled filesystem without resetting its owner, so a local user who can create a user namespace obtains a setuid-root program. A public exploit exists and it is used in real attacks."
  cve CVE-2023-32233 kernel HIGH "" "$K9-284.18.1.el9_2 $K9-70.58.1.el9_0" "nf_tables anonymous sets, kernel local root (CVE-2023-32233)" "A use-after-free in nf_tables batch processing gives root to a local user who can create a user namespace. A public exploit exists."
  cve CVE-2024-1086 kernel HIGH "" "$K9-427.13.1.el9_4 $K9-70.101.1.el9_0 $K9-284.55.1.el9_2" "nf_tables verdict use-after-free, kernel local root (CVE-2024-1086)" "A use-after-free in nf_tables gives root to a local user who can create a user namespace. A very reliable public exploit exists and the flaw is used in real attacks, including by ransomware groups."
  cve CVE-2024-36971 kernel HIGH "" "$K9-427.31.1.el9_4 $K9-70.112.1.el9_0 $K9-284.79.1.el9_2" "Network route use-after-free (CVE-2024-36971)" "A use-after-free in the kernel's network route handling that has been exploited in real attacks."
  cve CVE-2025-21756 kernel HIGH "" "$K9-570.17.1.el9_6 $K9-70.132.1.el9_0 $K9-284.117.1.el9_2 $K9-427.68.2.el9_4" "vsock use-after-free, kernel local root (CVE-2025-21756)" "A use-after-free in the virtual machine socket (vsock) code gives a local user root. A public exploit exists."
  cve CVE-2025-38352 kernel MEDIUM "" "$K9-570.42.2.el9_6 $K9-70.146.1.el9_0 $K9-284.137.1.el9_2 $K9-427.88.1.el9_4" "posix-cpu-timers race (CVE-2025-38352)" "A race in the kernel's CPU timer handling that has been exploited in real attacks."
  cve CVE-2026-31431 kernel HIGH "" "$K9-611.54.1.el9_7 $K9-687.5.3.el9_8 $K9-70.178.1.el9_0 $K9-284.169.1.el9_2 $K9-427.124.1.el9_4 $K9-570.112.1.el9_6" "Copy Fail, kernel local root (CVE-2026-31431)" "The kernel's crypto socket interface (AF_ALG, algif_aead) overwrites cached file contents during an in-place operation, which lets a local user alter files they can only read and become root. A public exploit exists and it is on the CISA list of exploited vulnerabilities."
  cve CVE-2026-43284 kernel HIGH "" "$K9-611.55.1.el9_7 $K9-687.5.3.el9_8 $K9-70.179.1.el9_0 $K9-284.170.1.el9_2 $K9-427.125.1.el9_4 $K9-570.113.1.el9_6" "Dirty Frag, kernel local root (CVE-2026-43284)" "IPsec (ESP) decryption in place on shared memory pages overwrites cached file contents, which lets a local user alter files they can only read and become root. A public exploit exists."
  cve CVE-2023-22809 sudo MEDIUM "" "1.9.5p2-7.el9_1.1 1.9.5p2-7.el9_0.2" "sudoedit arbitrary file edit (CVE-2023-22809)" "A user who is allowed to edit one file with sudoedit can edit any file, by placing extra arguments in the EDITOR variable. It only matters where a sudoedit rule exists."
  cve CVE-2025-32462 sudo LOW "" "1.9.5p2-10.el9_6.1 1.9.5p2-7.el9_0.5 1.9.5p2-9.el9_2.3 1.9.5p2-10.el9_4.1" "sudo host option bypass (CVE-2025-32462)" "A sudo rule written for another host can be used on this one with the -h option. It only matters where sudoers files are shared between hosts and contain host-specific rules."
  cve CVE-2023-4911 glibc HIGH "" "2.34-60.el9_2.7 2.34-28.el9_0.4" "Looney Tunables, glibc local root (CVE-2023-4911)" "A buffer overflow in the dynamic loader's handling of the GLIBC_TUNABLES variable lets any local user become root through any setuid program. Public exploits exist and it is used in real attacks."
  cve CVE-2024-6387 openssh-server HIGH "" "8.7p1-38.el9_4.1 8.7p1-12.el9_0.1 8.7p1-30.el9_2.4" "regreSSHion, OpenSSH remote code execution (CVE-2024-6387)" "A race in sshd's login timeout handler can give an unauthenticated network attacker code execution as root. Exploitation takes many hours of connection attempts and has been shown mainly on 32-bit systems, but the flaw is reachable before login from anywhere that can reach the SSH port."
  cve CVE-2025-6019 libblockdev MEDIUM "" "2.28-14.el9_6 2.25-12.el9_0 2.28-5.el9_2 2.28-11.el9_4" "libblockdev / udisks local root (CVE-2025-6019)" "A user with an active console session can become root through the disk management service. On Red Hat systems remote (SSH) users do not have that status by default, so this is a console-user-to-root flaw. Public exploit code exists."
fi
if [ "$FAM" = "rhel" ] && [ "$EL" -eq 10 ]; then
  cve CVE-2025-21756 kernel HIGH "" "$K10-55.13.1.el10_0" "vsock use-after-free, kernel local root (CVE-2025-21756)" "A use-after-free in the virtual machine socket (vsock) code gives a local user root. A public exploit exists."
  cve CVE-2025-38352 kernel MEDIUM "" "$K10-55.32.1.el10_0" "posix-cpu-timers race (CVE-2025-38352)" "A race in the kernel's CPU timer handling that has been exploited in real attacks."
  cve CVE-2026-31431 kernel HIGH "" "$K10-124.55.1.el10_1 $K10-211.7.3.el10_2 $K10-55.71.1.el10_0" "Copy Fail, kernel local root (CVE-2026-31431)" "The kernel's crypto socket interface (AF_ALG, algif_aead) overwrites cached file contents during an in-place operation, which lets a local user alter files they can only read and become root. A public exploit exists and it is on the CISA list of exploited vulnerabilities."
  cve CVE-2026-43284 kernel HIGH "" "$K10-124.56.1.el10_1 $K10-211.7.3.el10_2 $K10-55.73.1.el10_0" "Dirty Frag, kernel local root (CVE-2026-43284)" "IPsec (ESP) decryption in place on shared memory pages overwrites cached file contents, which lets a local user alter files they can only read and become root. A public exploit exists."
  cve CVE-2025-32463 sudo HIGH "" "1.9.15-8.p5.el10_0.2" "sudo chroot option local root (CVE-2025-32463)" "sudo's --chroot option loads a name service configuration from a directory the user controls, which lets any local user load code as root with no sudo rule needed. A public exploit exists and it is on the CISA list of exploited vulnerabilities. The same update fixes CVE-2025-32462."
  cve CVE-2025-6019 libblockdev MEDIUM "" "3.2.0-4.el10_0" "libblockdev / udisks local root (CVE-2025-6019)" "A user with an active console session can become root through the disk management service. On Red Hat systems remote (SSH) users do not have that status by default, so this is a console-user-to-root flaw. Public exploit code exists."
fi

# ---------------------------------------------------------------------------
# Known vulnerabilities on Amazon Linux and SUSE
# ---------------------------------------------------------------------------
# Same idea as above with the vendors' own fixed builds: Amazon Linux Security
# Center advisories (per kernel stream) and SUSE security advisories (per
# service pack; first fixed build, cross-checked against SUSE's OSV data).
if [ "$FAM" != "rhel" ]; then
  F_KOK=1; F_KVR=""; F_KKEY=""; F_PKEY=$OS_VER; F_KLAST=""; F_KNOTE=""
  if [ "$FAM" = "amzn" ]; then
    F_KVR=$(printf '%s\n' "$KREL" | sed -e 's/\.\(x86_64\|aarch64\)$//')
    F_KKEY="${OS_VER%%.*}:$(printf '%s\n' "$KREL" | cut -d. -f1,2)"
    case "$KREL" in *.amzn2*) ;; *) F_KOK=0 ;; esac
    F_HOW="$ $PKGU kernel
then reboot into the new kernel."
  else
    case "$KREL" in *-default) ;; *) F_KOK=0 ;; esac
    if [ -n "$AS_KREL" ]; then
      F_KVR=${KREL%-default}
    elif [ "$HAVE_RPM" -eq 1 ]; then
      # uname drops the last part of the package release; ask rpm which
      # package owns the running kernel image to get the exact string.
      for f_i in "/boot/vmlinuz-$KREL" "/usr/lib/modules/$KREL/vmlinuz"; do
        if [ -z "$F_KVR" ] && [ -e "$f_i" ]; then
          F_KVR=$(rpmq -qf "$f_i" --qf '%{VERSION}-%{RELEASE}\n' 2>/dev/null | grep -E '^[0-9]' | sed -n '1p')
        fi
      done
    fi
    if [ -z "$F_KVR" ]; then
      F_KVR="${KREL%-default}.9999"
      F_KNOTE=" (The exact package release could not be read, so the comparison uses the release shown by uname; its last component is unknown.)"
    fi
    F_KKEY=$(printf '%s\n' "$F_KVR" | sed -n 's/.*-\(1[0-9][0-9][0-9][0-9][0-9]\)\..*/\1/p')
    if [ -z "$F_KKEY" ]; then
      case "$F_KVR" in
        4.12.14-*) F_KKEY=12.5 ;;
        5.3.18-*) F_KKEY=150300 ;;
        *) F_KOK=0 ;;
      esac
    fi
    F_HOW="$ zypper patch
then reboot into the new kernel."
  fi
  case "$F_KKEY" in
    2:4.14) F_KLAST="4.14.355-287.771.amzn2" ;;
    2:5.4) F_KLAST="5.4.302-229.521.amzn2" ;;
    2:5.10) F_KLAST="5.10.273-275.1137.amzn2" ;;
    2:5.15) F_KLAST="5.15.224-160.267.amzn2" ;;
    2023:6.1) F_KLAST="6.1.190-237.446.amzn2023" ;;
    2023:6.12) F_KLAST="6.12.115-140.213.amzn2023" ;;
    2023:6.18) F_KLAST="6.18.62-127.181.amzn2023" ;;
    12.5) F_KLAST="4.12.14-122.339.1" ;;
    150400) F_KLAST="5.14.21-150400.24.249.1" ;;
    150500) F_KLAST="5.14.21-150500.55.198.1" ;;
    150600) F_KLAST="6.4.0-150600.23.146.1" ;;
    150700) F_KLAST="6.4.0-150700.53.90.1" ;;
    160000) F_KLAST="6.12.0-160000.41.1" ;;
  esac

  begin CVE-LEVEL "$CAT" "Kernel build compared with the newest known build"
  if [ "$FAM" = "suse" ]; then
    cmd "uname -r; rpmq -qf /boot/vmlinuz-$KREL 2>&1 | sed -n 1p"
  else
    cmd 'uname -r'
  fi
  if [ -n "$CONTAINER" ]; then
    result INFO "Inside a container the kernel belongs to the host. The kernel comparisons below describe the host's kernel as seen from here; package comparisons describe the container image." ""
  elif [ "$F_KOK" -eq 0 ]; then
    result INFO "The running kernel ($KREL) is not the vendor's standard kernel (for example a SUSE azure or real-time kernel, or a custom build), so it cannot be compared with the built-in list. The kernel checks below are skipped; the package checks still run." ""
  elif [ -z "$F_KLAST" ]; then
    result INFO "The running kernel is $F_KVR (stream $F_KKEY). The built-in list has no newest-build entry for this stream.$F_KNOTE $V_NOTE" ""
  elif [ "$(vr_eval "$F_KVR" tag "" "$F_KLAST")" = "OK" ]; then
    result PASS "The running kernel $F_KVR is at or beyond the newest build in the built-in list for its stream ($F_KLAST).$F_KNOTE $V_NOTE" ""
  else
    result LOW "The running kernel is $F_KVR; the newest build in the built-in list for its stream is $F_KLAST. Kernel updates are published every few weeks and most contain security fixes. (On SUSE service packs that are out of general support, and on Amazon Linux 2, the newest builds need the vendor's extended support.)$F_KNOTE $V_NOTE" "$F_HOW"
  fi

  # fcve ID PACKAGE SEVERITY "KEY=FIXED KEY=FIXED ..." "TITLE" "TEXT"
  # For the kernel, KEY is the kernel stream (Amazon: release:series, SUSE:
  # the service pack code in the package release). For packages, KEY is
  # VERSION_ID. A key that is not listed is not affected and the check is
  # then not shown; "none" means affected with no vendor fix.
  fcve() {
    if [ "$2" = "kernel" ]; then f_key=$F_KKEY; else f_key=$F_PKEY; fi
    f_fix=""
    for f_e in $4; do
      case "$f_e" in "$f_key"=*) f_fix=${f_e#*=} ;; esac
    done
    if [ -z "$f_fix" ]; then return; fi
    begin "$1" "$CAT" "$5"
    if [ "$2" = "kernel" ]; then
      cmd 'uname -r'
      if [ "$F_KOK" -eq 0 ]; then
        result SKIP "The running kernel is not the vendor's standard kernel, so it cannot be compared (see CVE-LEVEL)." ""
        return
      fi
      f_vr=$F_KVR
      f_what="The running kernel is $f_vr"
      f_how=$F_HOW
    else
      if [ "$HAVE_RPM" -eq 0 ]; then
        result SKIP "The rpm database is not available, so the package version could not be read." ""
        return
      fi
      cmd "rpmq -q $2"
      f_vr=$(pkg_vr "$2")
      if [ -z "$f_vr" ]; then
        result PASS "Package $2 is not installed, so this host is not exposed." ""
        return
      fi
      f_what="Installed is $2-$f_vr"
      f_how="$ $PKGU $2"
    fi
    if [ "$f_fix" = "none" ]; then
      result "$3" "$6 $f_what; the vendor released no fix for this release, which is out of support. $V_NOTE" "Migrate to a supported release or service pack."
    elif [ "$(vr_eval "$f_vr" tag "" "$f_fix")" = "OK" ]; then
      result PASS "$f_what, which contains the fix (fixed in $f_fix)." ""
    else
      result "$3" "$6 $f_what; fixed in $f_fix.$F_KNOTE $V_NOTE" "$f_how"
    fi
  }

  T_NS="gives root to a local user who can create a user namespace"
  fcve CVE-2021-22555 kernel HIGH "2:4.14=4.14.231-173.360.amzn2 12.5=4.12.14-122.80.1 150300=5.3.18-59.16.1" "netfilter out-of-bounds write, kernel local root (CVE-2021-22555)" "A heap out-of-bounds write in netfilter $T_NS. A public exploit exists and it is used in real attacks."
  fcve CVE-2021-33909 kernel HIGH "2:4.14=4.14.238-182.422.amzn2 2:5.4=5.4.129-63.229.amzn2 2:5.10=5.10.50-44.132.amzn2 12.5=4.12.14-122.80.1 150300=5.3.18-59.16.1" "Sequoia, kernel local root (CVE-2021-33909)" "A size conversion error in the kernel's filesystem layer lets a local user who creates a very deep directory tree write outside a kernel buffer and become root. A public exploit exists."
  fcve CVE-2022-0185 kernel HIGH "2:5.4=5.4.172-90.336.amzn2 2:5.10=5.10.93-87.444.amzn2 150300=5.3.18-150300.59.43.1" "Filesystem context heap overflow, kernel local root (CVE-2022-0185)" "A heap overflow in the kernel's mount option parsing $T_NS, and lets a container break out. A public exploit exists."
  fcve CVE-2022-0847 kernel HIGH "2:5.10=5.10.102-99.473.amzn2 150300=5.3.18-150300.59.54.1" "Dirty Pipe, kernel local root (CVE-2022-0847)" "An uninitialised flag in the kernel's pipe code lets any local user overwrite the cached contents of files they can only read, including setuid programs. Simple, reliable public exploits exist and it is used in real attacks."
  fcve CVE-2022-32250 kernel HIGH "2:4.14=4.14.285-215.501.amzn2 2:5.4=5.4.201-111.359.amzn2 2:5.10=5.10.126-117.518.amzn2 2:5.15=5.15.50-23.125.amzn2 150300=5.3.18-150300.59.90.1 150400=5.14.21-150400.24.21.2" "nf_tables use-after-free, kernel local root (CVE-2022-32250)" "A use-after-free in nf_tables $T_NS. A public exploit exists."
  fcve CVE-2022-2588 kernel HIGH "2:4.14=4.14.291-218.527.amzn2 2:5.4=5.4.209-116.367.amzn2 2:5.10=5.10.144-127.601.amzn2 2:5.15=5.15.69-37.134.amzn2 12.5=4.12.14-122.133.1 150300=5.3.18-150300.59.93.1 150400=5.14.21-150400.24.21.2" "cls_route use-after-free, kernel local root (CVE-2022-2588)" "A use-after-free in the network traffic classifier $T_NS. A public exploit exists."
  fcve CVE-2023-0386 kernel HIGH "2:5.15=5.15.93-55.139.amzn2 150400=5.14.21-150400.24.63.1" "OverlayFS setuid copy-up, kernel local root (CVE-2023-0386)" "OverlayFS copies a setuid file from a user-controlled filesystem without resetting its owner, so a local user who can create a user namespace obtains a setuid-root program. A public exploit exists and it is used in real attacks."
  fcve CVE-2023-32233 kernel HIGH "2:4.14=4.14.314-238.539.amzn2 2:5.4=5.4.242-156.349.amzn2 2:5.10=5.10.179-168.710.amzn2 2:5.15=5.15.110-70.143.amzn2 2023:6.1=6.1.29-47.49.amzn2023 150300=5.3.18-150300.59.124.1 150400=5.14.21-150400.24.66.1 150500=5.14.21-150500.55.7.1" "nf_tables anonymous sets, kernel local root (CVE-2023-32233)" "A use-after-free in nf_tables batch processing $T_NS. A public exploit exists."
  fcve CVE-2024-1086 kernel HIGH "2:4.14=4.14.336-256.559.amzn2 2:5.4=5.4.268-181.370.amzn2 2:5.10=5.10.209-198.858.amzn2 2:5.15=5.15.148-97.161.amzn2 2023:6.1=6.1.77-99.164.amzn2023 12.5=4.12.14-122.194.1 150300=5.3.18-150300.59.150.1 150400=5.14.21-150400.24.108.1 150500=5.14.21-150500.55.49.1" "nf_tables verdict use-after-free, kernel local root (CVE-2024-1086)" "A use-after-free in nf_tables $T_NS. A very reliable public exploit exists and the flaw is used in real attacks, including by ransomware groups."
  fcve CVE-2024-36971 kernel HIGH "2:4.14=4.14.350-266.564.amzn2 2:5.4=5.4.278-191.377.amzn2 2:5.10=5.10.219-208.866.amzn2 2:5.15=5.15.161-106.159.amzn2 2023:6.1=6.1.94-99.176.amzn2023 150300=5.3.18-150300.59.179.1 150400=5.14.21-150400.24.125.1 150500=5.14.21-150500.55.73.1 150600=6.4.0-150600.23.14.2" "Network route use-after-free (CVE-2024-36971)" "A use-after-free in the kernel's network route handling that has been exploited in real attacks."
  fcve CVE-2025-21756 kernel HIGH "2:5.10=5.10.235-227.919.amzn2 2:5.15=5.15.179-121.185.amzn2 2023:6.1=6.1.131-143.221.amzn2023 150400=5.14.21-150400.24.170.2 150500=5.14.21-150500.55.113.1 150600=6.4.0-150600.23.47.2" "vsock use-after-free, kernel local root (CVE-2025-21756)" "A use-after-free in the virtual machine socket (vsock) code gives a local user root; no user namespace is needed. A public exploit exists."
  fcve CVE-2025-38352 kernel MEDIUM "2:4.14=4.14.355-280.679.amzn2 2:5.4=5.4.295-216.421.amzn2 2:5.10=5.10.239-236.958.amzn2 2:5.15=5.15.186-128.192.amzn2 2023:6.1=6.1.144-170.251.amzn2023 2023:6.12=6.12.35-55.103.amzn2023 12.5=4.12.14-122.272.1 150300=5.3.18-150300.59.218.1 150400=5.14.21-150400.24.176.1 150500=5.14.21-150500.55.121.2 150600=6.4.0-150600.23.65.1 150700=6.4.0-150700.53.11.1 160000=6.12.0-160000.6.1" "posix-cpu-timers race (CVE-2025-38352)" "A race in the kernel's CPU timer handling that has been exploited in real attacks; public exploit code exists."
  fcve CVE-2026-31431 kernel HIGH "2:4.14=4.14.355-281.727.amzn2 2:5.4=5.4.302-223.469.amzn2 2:5.10=5.10.252-250.1016.amzn2 2:5.15=5.15.202-142.235.amzn2 2023:6.1=6.1.168-203.330.amzn2023 2023:6.12=6.12.80-106.156.amzn2023 2023:6.18=6.18.20-41.237.amzn2023 12.5=4.12.14-122.302.1 150300=none 150400=5.14.21-150400.24.205.1 150500=5.14.21-150500.55.149.1 150600=6.4.0-150600.23.100.1 150700=6.4.0-150700.53.40.1 160000=6.12.0-160000.29.1" "Copy Fail, kernel local root (CVE-2026-31431)" "The kernel's crypto socket interface (AF_ALG, algif_aead) overwrites cached file contents during an in-place operation, which lets a local user alter files they can only read and become root. A public exploit exists."
  fcve CVE-2026-43284 kernel HIGH "2:4.14=4.14.355-282.728.amzn2 2:5.4=5.4.302-224.470.amzn2 2:5.10=5.10.253-252.1015.amzn2 2:5.15=5.15.204-143.230.amzn2 2023:6.1=6.1.170-210.320.amzn2023 2023:6.12=6.12.83-113.160.amzn2023 2023:6.18=6.18.25-55.108.amzn2023 12.5=4.12.14-122.307.1 150300=none 150400=5.14.21-150400.24.209.1 150500=5.14.21-150500.55.163.1 150600=6.4.0-150600.23.103.1 150700=6.4.0-150700.53.45.1 160000=6.12.0-160000.30.1" "Dirty Frag, kernel local root (CVE-2026-43284)" "IPsec (ESP) decryption in place on shared memory pages overwrites cached file contents, which lets a local user alter files they can only read and become root. A public exploit exists."
  fcve CVE-2026-46300 kernel HIGH "2:4.14=4.14.355-282.729.amzn2 2:5.4=5.4.302-224.471.amzn2 2:5.10=5.10.253-252.1016.amzn2 2:5.15=5.15.204-143.231.amzn2 2023:6.1=6.1.170-213.321.amzn2023 2023:6.12=6.12.83-115.161.amzn2023 2023:6.18=6.18.25-57.109.amzn2023 12.5=4.12.14-122.307.1 150300=none 150400=5.14.21-150400.24.214.1 150500=5.14.21-150500.55.163.1 150600=6.4.0-150600.23.109.1 150700=6.4.0-150700.53.52.1 160000=6.12.0-160000.31.1" "Fragnesia, kernel local root (CVE-2026-46300)" "A follow-up to Dirty Frag: the kernel loses track of shared memory pages when merging network buffers, which again lets a local user overwrite cached file contents and become root. Public exploit code exists. (openSUSE Leap 15.6 reached end of life before this fix and never received it.)"
  fcve CVE-2021-3560 polkit HIGH "12.5=0.113-5.21.1 15.3=0.116-3.3.1" "polkit authentication bypass (CVE-2021-3560)" "By disconnecting at the right moment a local user makes polkit treat a request as coming from root, and can for example create an administrator account. A simple public exploit exists and it is used in real attacks."
  fcve CVE-2021-4034 polkit HIGH "2=0.112-26.amzn2.1 12.5=0.113-5.24.1 15.3=0.116-3.6.1" "PwnKit, polkit pkexec local root (CVE-2021-4034)" "The setuid-root pkexec program mishandles an empty argument list, which lets any local user become root. Trivial, reliable public exploits exist and it is used in real attacks."
  fcve CVE-2021-3156 sudo HIGH "2=1.8.23-4.amzn2.2.1 12.5=1.8.27-4.6.1" "Baron Samedit, sudo local root (CVE-2021-3156)" "A heap overflow in sudo's argument handling lets any local user become root, with no sudo rule needed. Public exploits exist and it is used in real attacks."
  fcve CVE-2023-22809 sudo MEDIUM "2=1.8.23-10.amzn2.3.1 12.5=1.8.27-4.33.1 15.3=1.9.5p2-150300.3.19.1 15.4=1.9.9-150400.4.12.1" "sudoedit arbitrary file edit (CVE-2023-22809)" "A user who is allowed to edit one file with sudoedit can edit any file, by placing extra arguments in the EDITOR variable. It only matters where a sudoedit rule exists."
  fcve CVE-2025-32462 sudo LOW "2=1.8.23-10.amzn2.3.8 2023=1.9.15-1.p5.amzn2023.0.2 12.5=1.8.27-4.54.1 15.3=1.9.5p2-150300.3.36.1 15.4=1.9.9-150400.4.39.1 15.5=1.9.12p1-150500.7.13.1 15.6=1.9.15p5-150600.3.9.1 15.7=1.9.15p5-150600.3.9.1" "sudo host option bypass (CVE-2025-32462)" "A sudo rule written for another host can be used on this one with the -h option. It only matters where sudoers files are shared between hosts and contain host-specific rules."
  fcve CVE-2025-32463 sudo HIGH "2023=1.9.15-1.p5.amzn2023.0.2 15.6=1.9.15p5-150600.3.9.1 15.7=1.9.15p5-150600.3.9.1" "sudo chroot option local root (CVE-2025-32463)" "sudo's --chroot option loads a name service configuration from a directory the user controls, which lets any local user load code as root with no sudo rule needed. A public exploit exists and it is on the CISA list of exploited vulnerabilities."
  fcve CVE-2023-4911 glibc HIGH "2023=2.34-52.amzn2023.0.6" "Looney Tunables, glibc local root (CVE-2023-4911)" "A buffer overflow in the dynamic loader's handling of the GLIBC_TUNABLES variable lets any local user become root through any setuid program. Public exploits exist and it is used in real attacks."
  fcve CVE-2024-6387 openssh-server HIGH "2023=8.7p1-8.amzn2023.0.11 15.6=9.6p1-150600.6.3.1" "regreSSHion, OpenSSH remote code execution (CVE-2024-6387)" "A race in sshd's login timeout handler can give an unauthenticated network attacker code execution as root. Exploitation takes many hours of connection attempts and has been shown mainly on 32-bit systems, but the flaw is reachable before login from anywhere that can reach the SSH port."
  fcve CVE-2025-6018 pam MEDIUM "12.5=1.1.8-24.71.1 15.3=1.3.0-150000.6.83.1 15.4=1.3.0-150000.6.83.1 15.5=1.3.0-150000.6.83.1 15.6=1.3.0-150000.6.83.1 15.7=1.3.0-150000.6.83.1" "SUSE PAM grants console rights to remote users (CVE-2025-6018)" "On SUSE the PAM configuration lets a user who logs in over SSH set variables that make the system treat the session as a local console session. That session may then perform polkit actions reserved for the person at the console, and combined with CVE-2025-6019 it becomes root. Public exploit code exists. The complete fix also updates pam-config and gdm."
  fcve CVE-2025-6019 libblockdev MEDIUM "2=2.18-4.amzn2.0.2 2023=3.2.1-1.amzn2023.0.3" "libblockdev / udisks local root (CVE-2025-6019)" "A user with an active console session can become root through the disk management service. Remote (SSH) users do not normally have that status, so this is a console-user-to-root flaw. Public exploit code exists."
  fcve CVE-2025-6019 libblockdev2 HIGH "15.3=2.22-150200.3.3.1 15.4=2.26-150400.3.5.1 15.5=2.26-150400.3.5.1 15.6=2.26-150400.3.5.1 15.7=2.26-150400.3.5.1" "libblockdev / udisks local root (CVE-2025-6019)" "A user with an active console session can become root through the disk management service. On SUSE, CVE-2025-6018 gives that status to users who log in over SSH, so together the two flaws take any SSH user to root. Public exploit code exists."
fi

# ===========================================================================
# REPORT
# ===========================================================================
if [ -n "$LAST_CAT" ]; then printf '</section>\n' >> "$BODY"; fi
FINISHED=$(date '+%Y-%m-%d %H:%M:%S %Z')
N_ISSUES=$((N_HIGH+N_MEDIUM+N_LOW))
N_TOTAL=$((N_ISSUES+N_PASS+N_INFO+N_SKIP))
IDX=0
if [ $PTS_MAX -gt 0 ]; then IDX=$((PTS*100/PTS_MAX)); fi
if [ $IDX -ge 80 ]; then IDXC=pass; elif [ $IDX -ge 60 ]; then IDXC=low; else IDXC=high; fi
if [ "$DEEP" -eq 1 ]; then MODE="standard + deep filesystem scan"; else MODE="standard (no full filesystem scan)"; fi
if [ "$MYUID" = "0" ]; then RUNAS="root"; else RUNAS="$MYNAME (uid $MYUID) - not root, some checks skipped"; fi
H_HOST=$(printf '%s\n' "$HOST" | esc)
H_OS=$(printf '%s\n' "$OSDESC" | esc)

{
cat <<'EOF_HEAD'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
EOF_HEAD
printf '<title>Red Hat security audit - %s</title>\n' "$H_HOST"
cat <<'EOF_CSS'
<style>
:root{--bg:#f4f5f7;--card:#fff;--fg:#1c2330;--mu:#5d6778;--bd:#d9dde4;--code:#f0f2f5;--codefg:#1c2330;
--high:#b3261e;--medium:#c25e00;--low:#8a6d00;--pass:#1e7b3c;--info:#1f5fa8;--skip:#6b7280;--link:#1f5fa8}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--card:#1b2029;--fg:#e4e8ef;--mu:#9aa5b5;--bd:#303745;--code:#11141a;--codefg:#d6dbe4;
--high:#f2726a;--medium:#f0a24f;--low:#dcc04a;--pass:#5fc986;--info:#74aef0;--skip:#9aa3b0;--link:#74aef0}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.wrap{max-width:1100px;margin:0 auto;padding:24px 16px 60px}
h1{font-size:24px;margin:0 0 4px}
h2{font-size:18px;margin:32px 0 10px;padding-bottom:6px;border-bottom:2px solid var(--bd)}
h4{font-size:12px;text-transform:uppercase;letter-spacing:.06em;color:var(--mu);margin:16px 0 6px}
a{color:var(--link)}
.sub{color:var(--mu);margin:0 0 18px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:16px;margin-bottom:16px}
.meta{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:0}
.meta dt{color:var(--mu)}.meta dd{margin:0;word-break:break-word}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:10px;margin-bottom:16px}
.tile{background:var(--card);border:1px solid var(--bd);border-top:4px solid var(--c);border-radius:8px;padding:10px 12px}
.tile b{display:block;font-size:26px;line-height:1.1;color:var(--c)}
.tile span{font-size:12px;color:var(--mu);text-transform:uppercase;letter-spacing:.05em}
.idx{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.idx b{font-size:34px;color:var(--c)}
.bar{flex:1;min-width:160px;height:12px;background:var(--code);border-radius:6px;overflow:hidden;border:1px solid var(--bd)}
.bar i{display:block;height:100%;background:var(--c)}
.note{font-size:13px;color:var(--mu);margin:8px 0 0}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--bd);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--mu)}
.scroll{overflow-x:auto}
.b{display:inline-block;min-width:66px;text-align:center;font-size:11px;font-weight:700;letter-spacing:.04em;padding:2px 8px;border-radius:4px;color:#fff;background:var(--c)}
@media (prefers-color-scheme:dark){.b{color:#12151b}}
.b-high,.c-high{--c:var(--high)}.b-medium,.c-medium{--c:var(--medium)}.b-low,.c-low{--c:var(--low)}
.b-pass,.c-pass{--c:var(--pass)}.b-info,.c-info{--c:var(--info)}.b-skip,.c-skip{--c:var(--skip)}
.tools{position:sticky;top:0;z-index:2;background:var(--bg);padding:10px 0;display:flex;gap:6px;flex-wrap:wrap;align-items:center;border-bottom:1px solid var(--bd)}
.tools button{font:inherit;font-size:13px;padding:5px 12px;border:1px solid var(--bd);border-radius:16px;background:var(--card);color:var(--fg);cursor:pointer}
.tools button.on{background:var(--fg);color:var(--bg);border-color:var(--fg)}
.tools input{font:inherit;font-size:13px;padding:5px 10px;border:1px solid var(--bd);border-radius:6px;background:var(--card);color:var(--fg);flex:1;min-width:140px}
details.f{background:var(--card);border:1px solid var(--bd);border-left:4px solid var(--c);border-radius:6px;margin:8px 0}
details.f[data-s=high]{--c:var(--high)}details.f[data-s=medium]{--c:var(--medium)}details.f[data-s=low]{--c:var(--low)}
details.f[data-s=pass]{--c:var(--pass)}details.f[data-s=info]{--c:var(--info)}details.f[data-s=skip]{--c:var(--skip)}
summary{cursor:pointer;padding:10px 12px;display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
summary .id{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;color:var(--mu);min-width:72px}
summary .t{font-weight:600;flex:1;min-width:200px}
.fb{padding:0 14px 14px;border-top:1px solid var(--bd)}
.sum{white-space:pre-wrap}
.ev{border:1px solid var(--bd);border-radius:6px;margin:8px 0;overflow:hidden}
.cl{background:var(--code);color:var(--codefg);font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;padding:8px 10px;white-space:pre-wrap;word-break:break-all;border-bottom:1px solid var(--bd);font-weight:600}
.pr{color:var(--mu);user-select:none}
pre{margin:0;padding:8px 10px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px;line-height:1.45;overflow-x:auto;max-height:380px;background:var(--card);color:var(--codefg)}
.rc{font-size:11px;color:var(--mu);padding:3px 10px;border-top:1px solid var(--bd)}
.mu{color:var(--mu);font-style:italic}
.fix span{display:block;min-height:.6em}
.fix code{display:block;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;background:var(--code);color:var(--codefg);padding:5px 10px;margin:3px 0;border-radius:4px;white-space:pre-wrap;word-break:break-all;border-left:3px solid var(--pass)}
.fix code.l{border-left-color:var(--info)}
footer{margin-top:40px;font-size:13px;color:var(--mu)}
@media print{.tools{display:none}body{background:#fff}pre{max-height:none}details.f{break-inside:avoid}}
</style>
</head>
<body>
<div class="wrap">
EOF_CSS
printf '<h1>Red Hat security audit: %s</h1>\n' "$H_HOST"
printf '<p class="sub">Read-only, offline audit generated by rhaudit %s</p>\n' "$VERSION"
printf '<div class="card"><dl class="meta">\n'
printf '<dt>Host</dt><dd>%s</dd>\n' "$H_HOST"
printf '<dt>Operating system</dt><dd>%s (kernel %s, %s)</dd>\n' "$H_OS" "$KREL" "$ARCH"
printf '<dt>Container</dt><dd>%s</dd>\n' "${CONTAINER:-no}"
printf '<dt>Run as</dt><dd>%s</dd>\n' "$RUNAS"
printf '<dt>Mode</dt><dd>%s</dd>\n' "$MODE"
printf '<dt>Started</dt><dd>%s</dd>\n' "$STARTED"
printf '<dt>Finished</dt><dd>%s</dd>\n' "$FINISHED"
printf '<dt>Checks / commands</dt><dd>%s checks, %s commands executed</dd>\n' "$N_TOTAL" "$N_CMD"
printf '</dl></div>\n'
printf '<div class="card c-%s"><div class="idx"><div><b>%s</b> / 100</div><div class="bar"><i style="width:%s%%"></i></div></div>\n' "$IDXC" "$IDX" "$IDX"
printf '<p class="note">Hardening index: share of points earned by the scored checks (a passed check earns 3 points; a LOW, MEDIUM or HIGH issue loses 1, 2 or 3). INFO and SKIPPED checks are not scored. It is an indicator for tracking progress between runs, not a compliance statement.</p></div>\n'
printf '<div class="tiles">\n'
printf '<div class="tile c-high"><b>%s</b><span>High</span></div>\n' "$N_HIGH"
printf '<div class="tile c-medium"><b>%s</b><span>Medium</span></div>\n' "$N_MEDIUM"
printf '<div class="tile c-low"><b>%s</b><span>Low</span></div>\n' "$N_LOW"
printf '<div class="tile c-pass"><b>%s</b><span>Passed</span></div>\n' "$N_PASS"
printf '<div class="tile c-info"><b>%s</b><span>Info</span></div>\n' "$N_INFO"
printf '<div class="tile c-skip"><b>%s</b><span>Skipped</span></div>\n' "$N_SKIP"
printf '</div>\n'
printf '<h2>Issues found (%s)</h2>\n' "$N_ISSUES"
if [ $N_ISSUES -gt 0 ]; then
  printf '<div class="card scroll"><table><thead><tr><th>Severity</th><th>Check</th><th>Area</th><th>Issue</th></tr></thead><tbody>\n'
  cat "$ISS_H" "$ISS_M" "$ISS_L"
  printf '</tbody></table></div>\n'
else
  printf '<div class="card">No issues were found by the checks that ran.</div>\n'
fi
cat <<'EOF_TOOLS'
<h2>All checks</h2>
<div class="tools" id="tools">
<button data-f="all" class="on">All</button>
<button data-f="issue">Issues</button>
<button data-f="high">High</button>
<button data-f="medium">Medium</button>
<button data-f="low">Low</button>
<button data-f="pass">Passed</button>
<button data-f="info">Info</button>
<button data-f="skip">Skipped</button>
<input type="search" id="q" placeholder="Filter by text...">
<button id="xp">Expand all</button>
<button id="cl">Collapse all</button>
</div>
EOF_TOOLS
cat "$BODY"
cat <<'EOF_FOOT'
<footer>
<p><strong>How this report was produced.</strong> Every command listed under "Commands run and output" was executed exactly as shown, with standard input closed and under a timeout. Only commands that display state were used; no configuration, service or file on the system was changed, and no network connection was initiated. Commands under "Suggested fix" were <em>not</em> run: they are proposals to review, test and apply through your normal change process.</p>
<p><code>local_homes</code> in a command stands for the list of home directories from /etc/passwd that are on local storage (directories under NFS, CIFS or autofs mount points are left out so the automounter is not triggered); <code>local_homes 1000</code> limits it to root and accounts with UID 1000 or higher. <code>rpmq</code> is <code>rpm</code> run without root privileges (as user nobody) so that a query cannot create lock or cache files in the package database. <code>cert_files</code> lists certificate files under /etc outside the bundled CA trust stores, and <code>cert_info</code> prints one line per certificate using <code>openssl x509</code>. In the privilege-escalation checks, <code>parents</code> adds every parent directory of each path, <code>lsl</code> runs <code>ls -ldL</code> on each path, and <code>risky</code> keeps the entries a non-root user could change (not owned by root, writable by others, writable by a group other than root, sys or bin, or carrying an access control list that gives another user or group write access, which <code>acl_who</code> reads with <code>getfacl</code>); <code>not_sysowned</code> then drops entries owned by a service account (UID below 1000) unless group or others can write to them; <code>abspaths</code> extracts the absolute paths from a text, <code>go_read</code> keeps files readable by group or others, <code>sudoers_files</code> lists the sudoers files present, and <code>suid_files</code> lists the setuid/setgid files found by the deep scan. Long outputs are truncated in this report. Password hashes and SNMP community strings are never included.</p>
<p>This report contains account names, network settings and security weaknesses of the host. Treat it as confidential.</p>
</footer>
</div>
<script>
(function(){
  var fs=[].slice.call(document.querySelectorAll('details.f')),cur='all',q='';
  var cats=[].slice.call(document.querySelectorAll('section.cat'));
  function apply(){
    fs.forEach(function(d){
      var s=d.getAttribute('data-s');
      var ok=cur==='all'||cur===s||(cur==='issue'&&(s==='high'||s==='medium'||s==='low'));
      if(ok&&q){ok=d.textContent.toLowerCase().indexOf(q)>=0;}
      d.hidden=!ok;
    });
    cats.forEach(function(c){c.hidden=!c.querySelector('details.f:not([hidden])');});
  }
  var bs=[].slice.call(document.querySelectorAll('#tools button[data-f]'));
  bs.forEach(function(b){b.addEventListener('click',function(){
    cur=b.getAttribute('data-f');bs.forEach(function(x){x.className=x===b?'on':'';});apply();});});
  document.getElementById('q').addEventListener('input',function(e){q=e.target.value.toLowerCase();apply();});
  document.getElementById('xp').addEventListener('click',function(){fs.forEach(function(d){d.open=true;});});
  document.getElementById('cl').addEventListener('click',function(){fs.forEach(function(d){d.open=false;});});
  window.addEventListener('beforeprint',function(){fs.forEach(function(d){if(!d.hidden){d.open=true;}});});
})();
</script>
</body>
</html>
EOF_FOOT
} > "$REPORT"

printf '\nChecks: %s   High: %s   Medium: %s   Low: %s   Passed: %s   Info: %s   Skipped: %s\n' \
  "$N_TOTAL" "$N_HIGH" "$N_MEDIUM" "$N_LOW" "$N_PASS" "$N_INFO" "$N_SKIP"
printf 'Hardening index: %s / 100\n' "$IDX"
printf 'Report written to: %s\n' "$REPORT"
exit 0
