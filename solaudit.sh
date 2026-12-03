#!/usr/bin/ksh
#
# solaudit - read-only, offline security audit for Oracle Solaris 10 and 11
#
# An original script in the spirit of Lynis (https://github.com/CISOfy/lynis),
# written for Solaris. It produces one self-contained HTML report that shows,
# for every check: the exact command(s) run, their output, a summary of the
# finding and a suggested fix.
#
# SAFETY DESIGN
#   * Read-only. Only "show/list/get" style commands are run. Nothing is
#     installed, restarted, enabled, disabled or edited. Fixes are printed in
#     the report as text only - they are never executed.
#   * The only things written are the report file and a private temporary
#     directory next to it (removed on exit). Both are created with umask 077.
#   * Offline. No command that opens a network connection is used: no DNS
#     lookups, no pings, no package repository refresh, no ntpq/rpcinfo.
#     Home directories on NFS/autofs mounts are skipped so the automounter is
#     not triggered. The HTML report loads no external resources.
#   * Every command runs with stdin from /dev/null and under a timeout.
#   * The full filesystem scan (setuid, world-writable, unowned files) is
#     I/O heavy, so it only runs with --deep, at the lowest CPU priority, and
#     only on local filesystems.
#   * Password hashes and SNMP community strings are never copied into the
#     report.
#   * Known vulnerabilities (CVEs) are found by comparing kernel, patch and
#     version data with a list built into the script. No exploit is included
#     or run. Where files are searched for passwords, only file names and
#     match counts are reported.
#
# USAGE
#   ./solaudit.sh [-o DIR] [--deep] [-t SECONDS] [-q]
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
# Written for ksh88 (Solaris 10) and ksh93 (Solaris 11).
#

VERSION="1.4.0"

PATH=/usr/xpg4/bin:/usr/sbin:/usr/bin:/sbin
export PATH
LC_ALL=C
LANG=C
export LC_ALL LANG
unset ENV CDPATH LD_PRELOAD LD_LIBRARY_PATH LD_LIBRARY_PATH_32 LD_LIBRARY_PATH_64
umask 077

OUTDIR=.
DEEP=0
QUIET=0
FORCE_OS=0
AS_REL=""
AS_KVER=""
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
    --as-kver) shift; AS_KVER=$1 ;;
    -V|--version) printf 'solaudit %s\n' "$VERSION"; exit 0 ;;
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

# nawk exists on every Solaris release; the fallback only matters when the
# script is syntax-tested on another OS with --force-os.
if ! have nawk; then
  nawk() { awk "$@"; }
fi

# ---------------------------------------------------------------------------
# Platform
# ---------------------------------------------------------------------------
OS=$(uname -s)
REL=$(uname -r)
KVER=$(uname -v)
ARCH=$(uname -p 2>/dev/null)
HOST=$(uname -n)
SOL=0
case "$REL" in
  5.10) SOL=10 ;;
  5.11) SOL=11 ;;
esac
if [ "$OS" != "SunOS" ] || [ "$SOL" -eq 0 ]; then
  if [ "$FORCE_OS" -eq 1 ]; then
    SOL=11
  else
    printf 'This script supports Solaris 10 and 11 only (found %s %s).\n' "$OS" "$REL" >&2
    exit 1
  fi
fi
if [ -n "$AS_KVER" ]; then KVER=$AS_KVER; fi
# Testing aid (undocumented): take the Solaris 10 or 11 code paths regardless
# of what uname reports, e.g. to exercise the Solaris 10 branches on illumos.
case "$AS_REL" in
  10) SOL=10 ;;
  11) SOL=11 ;;
esac
if [ "$SOL" -eq 10 ] && [ ! -x /usr/xpg4/bin/grep ] && [ "$FORCE_OS" -eq 0 ]; then
  printf 'NOTE: /usr/xpg4/bin is missing (package SUNWxcu4); some pattern matches may be less accurate.\n' >&2
fi
S114=0
ILLUMOS=0
case "$KVER" in
  11.4*) S114=1 ;;
  illumos*|omnios*|joyent*|oi_*) ILLUMOS=1 ;;
esac
ZONE=global
if have zonename; then ZONE=$(zonename); fi
MYUID=$(id | sed 's/^uid=\([0-9]*\).*/\1/')
MYNAME=$(id | sed 's/^uid=[0-9]*(\([^)]*\)).*/\1/')
if [ "$MYUID" = "0" ]; then PROMPT='#'; else PROMPT='$'; fi
OSDESC="$OS $REL $KVER"
if [ -r /etc/release ]; then
  OSDESC=$(sed -n '1p' /etc/release | sed 's/^ *//')
fi

# ---------------------------------------------------------------------------
# Output locations
# ---------------------------------------------------------------------------
if [ ! -d "$OUTDIR" ] || [ ! -w "$OUTDIR" ]; then
  printf 'Output directory %s does not exist or is not writable.\n' "$OUTDIR" >&2
  exit 1
fi
STAMP=$(date '+%Y%m%d-%H%M%S')
STARTED=$(date '+%Y-%m-%d %H:%M:%S %Z')
REPORT="$OUTDIR/solaudit-$HOST-$STAMP.html"
TMP="$OUTDIR/.solaudit.$$.$STAMP"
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
    */.solaudit.*) [ -d "$TMP" ] && rm -rf "$TMP" ;;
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
    printf '[solaudit: command stopped after the %s second timeout]\n' "$c_t" >> "$O"
    rm -f "$TMP/to"
  fi
  c_lines=$(nawk 'END{print NR}' "$O")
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
      printf '%s\n' "$R_FIX" | esc | nawk '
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
  nawk -F= -v k="$1" '$1==k { v=$2 } END { gsub(/[ \t"]/, "", v); print v }' "$O"
}
# join the lines of a file as "a, b, c" (first 15)
oneline() {
  nawk 'NR<=15 { printf "%s%s", (NR>1 ? ", " : ""), $0 } END { if (NR>15) printf " ... (%d more)", NR-15; print "" }' "$1"
}
olines() { nawk 'END{print NR}' "$O"; }
# cmd_ok [min-failing-status]: when the last command failed, report the check
# as SKIP instead of mistaking its error message for a finding.
cmd_ok() {
  if [ "$RC" -lt "${1:-1}" ]; then return 0; fi
  result SKIP "The command failed (see its output), so this check could not be evaluated." ""
  return 1
}

# Home directories from /etc/passwd that are on local storage. Anything under
# an NFS/autofs mount point is left out so the automounter is never triggered.
REMOTE_MOUNTS=$(nawk '$3=="nfs" || $3=="nfs3" || $3=="nfs4" || $3=="autofs" || $3=="smbfs" || $3=="cachefs" { print $2 }' /etc/mnttab 2>/dev/null)
# "local_homes N" limits the list to root and accounts with UID >= N.
local_homes() {
  nawk -F: -v min="${1:-0}" '$6 != "" && ($3 >= min || $1 == "root") { print $6 }' /etc/passwd | sort -u | while read lh_d; do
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
  nawk '/^\// { p = $0; sub(/\/+$/, "", p); while (p != "") { print p; sub(/\/[^\/]*$/, "", p) } print "/" }' | sort -u
}
# acl_who w|r PATH: users and groups, other than root (and the groups root,
# sys and bin), that an access control list lets write (w) or read (r) PATH.
# Understands both ZFS/NFSv4 ACLs (ls -dV) and UFS POSIX ACLs (getfacl).
acl_who() {
  {
    ls -dV "$2" 2>/dev/null | nawk -F: -v m="$1" 'NF >= 5 && $NF == "allow" {
      t = $1; gsub(/[ \t]/, "", t); if (t != "user" && t != "group") next
      if (t == "user" && $2 == "root") next
      if (t == "group" && ($2 == "root" || $2 == "sys" || $2 == "bin")) next
      p = $3
      if (m == "w" && (substr(p,2,1) == "w" || substr(p,4,1) == "p" || substr(p,12,1) == "C" || substr(p,13,1) == "o")) print t ":" $2
      if (m == "r" && substr(p,1,1) == "r") print t ":" $2
    }'
    getfacl "$2" 2>/dev/null | nawk -F: -v m="$1" '($1 == "user" || $1 == "group") && $2 != "" {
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
  nawk '$1 ~ /^[-dbcps]/ {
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
go_read() { nawk '$1 ~ /^-/ && (substr($1,5,1) == "r" || substr($1,8,1) == "r")'; }
# abspaths: every word of the input that is an absolute path (not /dev).
abspaths() {
  nawk '{ gsub(/[^A-Za-z0-9_.\/+-]/, " "); for (i = 1; i <= NF; i++) if ($i ~ /^\/[A-Za-z0-9_.]/ && $i !~ /^\/dev\//) print $i }' | sort -u
}
# suid_files: setuid/setgid regular files from the --deep scan listing.
suid_files() { nawk '$3 ~ /^-/ && (substr($3,4,1) ~ /[sS]/ || substr($3,7,1) ~ /[sS]/)' "$SCAN"; }
sudoers_files() {
  for sf_f in /etc/sudoers /etc/sudoers.d/* /usr/local/etc/sudoers /usr/local/etc/sudoers.d/* /opt/csw/etc/sudoers /opt/csw/etc/sudoers.d/* /opt/sfw/etc/sudoers; do
    if [ -f "$sf_f" ]; then printf '%s\n' "$sf_f"; fi
  done
}

if [ "$QUIET" -eq 0 ]; then
  printf 'solaudit %s - read-only offline audit of %s (%s, zone %s)\n' "$VERSION" "$HOST" "$OSDESC" "$ZONE"
  if [ "$MYUID" != "0" ]; then
    printf 'NOTE: not running as root - some checks will be skipped.\n'
  fi
fi

# ===========================================================================
# SYSTEM
# ===========================================================================
CAT="System"

begin SYS-001 "$CAT" "Operating system release"
cmd 'uname -a'
cmd 'cat /etc/release'
result INFO "Solaris $SOL on $ARCH, kernel version $KVER, zone '$ZONE'." ""

begin SYS-002 "$CAT" "Release is under vendor support"
cmd 'uname -rv'
if [ "$ILLUMOS" -eq 1 ]; then
  result INFO "This host runs an illumos distribution ($OSDESC), not Oracle Solaris, so Oracle's support lifecycle does not apply; check the release schedule of the distribution instead. A few checks in this report are specific to Oracle Solaris and are skipped here." ""
elif [ "$SOL" -eq 10 ]; then
  result MEDIUM "This host runs Solaris 10. Premier Support ended in January 2018 and Extended Support is scheduled to end in January 2027; security fixes are only available with an extended support contract and will stop entirely." \
"Confirm the dates against Oracle's Lifetime Support Policy and plan a migration to Solaris 11.4 (Solaris 10 workloads can be moved into a solaris10 branded zone as an interim step)."
elif [ "$S114" -eq 0 ]; then
  result MEDIUM "This host runs a Solaris 11 release older than 11.4 ($KVER). Only Solaris 11.4 receives current Support Repository Updates (SRUs)." \
"Plan an upgrade to Solaris 11.4. With a configured support repository this is done with a new boot environment, which leaves the current one untouched for rollback:
$ pkg update --be-name s11.4 entire@latest"
else
  result PASS "Solaris 11.4 is the currently supported release. Whether the latest SRU is installed is covered by the Software checks." ""
fi

begin SYS-003 "$CAT" "Uptime (pending kernel updates)"
cmd 'uptime'
u_days=$(nawk '{ for (i=2; i<=NF; i++) if ($i ~ /^day/) print $(i-1) }' "$O" | sed -n '1p')
if isnum "$u_days" && [ "$u_days" -gt 365 ]; then
  result LOW "The system has been up for $u_days days. Kernel security fixes only take effect after a reboot, so a kernel patched in the last year is not actually running." \
"Schedule a maintenance reboot after the next patch cycle. On Solaris 11 patch into a new boot environment so the reboot is the only outage."
else
  result PASS "Uptime is under one year (${u_days:-less than 1} day(s))." ""
fi

if [ "$ZONE" = "global" ] && have zoneadm; then
  begin SYS-004 "$CAT" "Zones configured on this host"
  cmd 'zoneadm list -cv'
  result INFO "Listing of zones for reference. Each non-global zone has its own accounts and services and should be audited separately by running this script inside it." ""
fi

# ===========================================================================
# BOOT
# ===========================================================================
CAT="Boot and physical access"

begin BOOT-001 "$CAT" "Firmware / boot loader password"
if [ "$ZONE" != "global" ]; then
  result SKIP "Not applicable inside a non-global zone; the boot environment is controlled by the global zone." ""
elif [ "$ILLUMOS" -eq 1 ]; then
  result SKIP "illumos uses its own boot loader rather than GRUB; its password setting is not checked by this script." ""
elif [ "$ARCH" = "sparc" ]; then
  if need_root; then
    cmd 'eeprom security-mode'
    if grep 'security-mode=none' "$O" >/dev/null; then
      result LOW "The OpenBoot PROM security mode is 'none'. Anyone with console access can change boot parameters or boot from other media and bypass operating system access controls." \
"Set a PROM password (you are prompted for it; record it safely - a lost PROM password requires hardware service):
$ eeprom security-mode=command"
    elif grep 'security-mode=' "$O" >/dev/null; then
      result PASS "An OpenBoot PROM security mode is set." ""
    else
      result SKIP "The PROM security mode could not be read on this platform (for example an LDoms guest domain)." ""
    fi
  fi
else
  if need_root; then
    cmd 'egrep "^[[:space:]]*(password|set superusers)" /rpool/boot/grub/grub.cfg /rpool/boot/grub/menu.lst /boot/grub/menu.lst 2>/dev/null | nawk '\''{ print $1, $2, "[redacted]" }'\'''
    if [ -s "$O" ]; then
      result PASS "A GRUB password / superuser entry is configured." ""
    else
      result LOW "No GRUB password is configured. Anyone with console access can edit the boot entry (for example boot single-user or with an alternate kernel module path)." \
"Solaris 11.1 and later (GRUB 2): add a superuser and password_pbkdf2 entry in a custom file under /etc/grub.d and regenerate the menu with 'bootadm update-archive' / 'bootadm generate-menu'.
Solaris 10 (GRUB legacy): generate a hash with grub-md5-crypt and add this line to menu.lst above the first title:
+ password --md5 <hash>"
    fi
  fi
fi

begin BOOT-002 "$CAT" "Root password required for single-user mode"
cmd 'grep PASSREQ /etc/default/sulogin'
if [ "$(ov PASSREQ)" = "NO" ]; then
  result HIGH "PASSREQ=NO is set in /etc/default/sulogin, so single-user mode gives a root shell without asking for a password." \
"Edit /etc/default/sulogin and set:
+ PASSREQ=YES"
else
  result PASS "Single-user mode asks for the root password (PASSREQ is not set to NO)." ""
fi

begin BOOT-004 "$CAT" "Login prompts on serial ports"
cmd 'svcs -H -o state,fmri svc:/system/console-login:terma svc:/system/console-login:termb'
if grep '^online' "$O" >/dev/null; then
  result LOW "A login service is running on a serial port (see output). Unless a terminal or console server is deliberately attached there, it is an unmonitored way to log in for anyone who can plug into the port." \
"Disable the instances that are not your system console:
$ svcadm disable svc:/system/console-login:terma
$ svcadm disable svc:/system/console-login:termb"
else
  result PASS "No login service is running on the serial ports terma/termb." ""
fi

if [ "$ZONE" = "global" ] && [ "$MYUID" = "0" ] && have consadm; then
  begin BOOT-005 "$CAT" "Auxiliary (remote) consoles"
  cmd 'consadm -p'
  if [ -s "$O" ]; then
    result LOW "Auxiliary console devices are configured (see output). Console messages are copied to them and root can log in there, even though /etc/default/login restricts root to 'the console'." \
"Remove each device that is not needed:
$ consadm -d <device>"
  else
    result PASS "No auxiliary console devices are configured." ""
  fi
fi

begin BOOT-003 "$CAT" "Keyboard abort sequence"
if [ "$ZONE" != "global" ]; then
  result SKIP "Not applicable inside a non-global zone." ""
else
  cmd 'grep KEYBOARD_ABORT /etc/default/kbd'
  if [ "$(ov KEYBOARD_ABORT)" = "disable" ]; then
    result PASS "KEYBOARD_ABORT=disable." ""
  else
    result LOW "The keyboard abort sequence (Stop-A / BREAK, or F1-A on x86) is enabled. Anyone at the console - or anyone who can send a BREAK on a serial console line - can suspend the running system and drop it into the firmware or kernel debugger." \
"Edit /etc/default/kbd (takes effect at next boot, or after 'kbd -i'). On serial consoles consider 'alternate' instead, which requires the sequence CR ~ Ctrl-B:
+ KEYBOARD_ABORT=disable"
  fi
fi

# ===========================================================================
# KERNEL
# ===========================================================================
CAT="Kernel hardening"

begin KRNL-001 "$CAT" "Non-executable stack"
k_nx=""
if have sxadm; then
  cmd 'sxadm status'
  k_nx=$(nawk '$1=="nxstack" { print $2 }' "$O")
fi
if [ -n "$k_nx" ]; then
  if [ "$k_nx" = "enabled" ]; then
    result PASS "The nxstack security extension is enabled." ""
  else
    result MEDIUM "The nxstack security extension is '$k_nx'. Without it, classic stack buffer overflows can execute injected code." \
"Enable it (takes effect for new processes; a reboot applies it system-wide):
$ sxadm enable nxstack"
  fi
else
  cmd 'grep noexec_user_stack /etc/system'
  k_set=$(nawk '{ gsub(/[ \t]/, "") } /^setnoexec_user_stack=1/ { f=1 } END { print f+0 }' "$O")
  if [ "$k_set" = "1" ]; then
    result PASS "noexec_user_stack=1 is set in /etc/system." ""
  else
    result MEDIUM "noexec_user_stack is not enabled in /etc/system. 32-bit processes run with an executable stack, which makes stack buffer overflows directly exploitable." \
"Add these lines to /etc/system and reboot at the next maintenance window:
+ set noexec_user_stack=1
+ set noexec_user_stack_log=1"
  fi
fi

if have sxadm; then
  begin KRNL-002 "$CAT" "Address space layout randomisation (ASLR)"
  cmd 'sxadm status'
  k_aslr=$(nawk '$1=="aslr" { print $2 }' "$O")
  if [ "$k_aslr" = "enabled" ]; then
    result PASS "ASLR is enabled." ""
  elif [ -z "$k_aslr" ]; then
    result SKIP "This release does not report an aslr security extension." ""
  else
    result MEDIUM "ASLR is '$k_aslr'. Fixed memory layouts make memory-corruption exploits considerably more reliable." \
"Re-enable the default (randomise binaries tagged for ASLR):
$ sxadm enable -c model=tagged-files aslr"
  fi
fi

begin KRNL-003 "$CAT" "Core dumps of setuid programs"
cmd 'coreadm'
if [ $RC -ne 0 ] && [ ! -s "$O" ]; then
  result SKIP "coreadm could not be run." ""
else
  k_pat=$(nawk -F': *' '/global core file pattern/ { print $2 }' "$O")
  k_dir=""
  case "$k_pat" in
    /*/*) k_dir=${k_pat%/*} ;;
  esac
  k_fix="Keep setid dumps out of user-reachable directories: send global dumps to a root-only directory and switch per-process setid dumps off (applies immediately, persistent):
$ mkdir -m 700 /var/cores
$ coreadm -g /var/cores/core_%n_%f_%u_%g_%t_%p -e global -e global-setid -e log -d process -d proc-setid"
  if grep 'per-process setid core dumps: enabled' "$O" >/dev/null; then
    result MEDIUM "Per-process core dumps are enabled for setuid/setgid programs. Such a dump is written to the process's current directory and can expose password hashes, keys and other privileged memory to the user who ran the program." "$k_fix"
  elif grep 'global setid core dumps: enabled' "$O" >/dev/null; then
    k_ok=0
    if [ -n "$k_dir" ]; then
      cmd "ls -ldL $k_dir"
      k_ok=$(nawk '$3 == "root" && substr($1,5,6) == "------" { f = 1 } END { print f + 0 }' "$O")
    fi
    if [ "$k_ok" = "1" ]; then
      result PASS "Setid core dumps are only written globally, into $k_dir, which is accessible to root only." ""
    else
      result MEDIUM "Global core dumps of setuid/setgid programs are enabled, but the global core file location (${k_pat:-not set}) is not a directory restricted to root. The dumps can contain password hashes, keys and other privileged memory." "$k_fix"
    fi
  else
    result PASS "Core dumps of setuid/setgid programs are disabled." ""
  fi
fi

if have sxadm; then
  begin KRNL-004 "$CAT" "Non-executable heap"
  cmd 'sxadm status'
  k_nh=$(nawk '$1=="nxheap" { print $2 }' "$O")
  if [ "$k_nh" = "enabled" ]; then
    result PASS "The nxheap security extension is enabled." ""
  elif [ -z "$k_nh" ]; then
    result SKIP "This release does not report an nxheap security extension." ""
  else
    result LOW "The nxheap security extension is '$k_nh'. With an executable heap, heap overflows can run injected code directly." \
"Re-enable the default (applies to binaries tagged for it):
$ sxadm enable -c model=tagged-files nxheap"
  fi
fi

begin KRNL-005 "$CAT" "Crash dump directory permissions"
if [ "$ZONE" != "global" ]; then
  result SKIP "Crash dumps are configured in the global zone." ""
elif need_root; then
  cmd 'dumpadm'
  k_sd=$(nawk -F': *' '/Savecore directory/ { print $2 }' "$O" | nawk '{ print $1 }')
  if [ -z "$k_sd" ] || [ ! -d "$k_sd" ]; then
    result PASS "No savecore directory exists yet, so no kernel crash dumps are stored." ""
  else
    cmd "ls -ldL $k_sd"
    if nawk '$3 == "root" && substr($1,5,6) == "------"' "$O" | grep . >/dev/null; then
      result PASS "The crash dump directory $k_sd is accessible to root only." ""
    else
      result LOW "The crash dump directory $k_sd is not restricted to root. A kernel crash dump is a copy of system memory and contains passwords, keys and data of every process." \
"$ chown root:root $k_sd
$ chmod 700 $k_sd"
    fi
  fi
fi

begin KRNL-006 "$CAT" "Default user privileges (hard links, process visibility)"
cmd 'egrep "^(PRIV_DEFAULT|PRIV_LIMIT)=" /etc/security/policy.conf'
case "$(ov PRIV_DEFAULT)" in
  *'!file_link_any'*)
    result PASS "PRIV_DEFAULT removes file_link_any from the basic privilege set." "" ;;
  *)
    result LOW "PRIV_DEFAULT is '$(ov PRIV_DEFAULT)' (empty means the full basic set). Every user may create hard links to files they do not own (file_link_any), a building block of many local privilege-escalation attacks on programs that write into shared directories, and may see the processes and command lines of all other users (proc_info)." \
"Oracle's security guidelines suggest removing these from the default set. Test with your applications first; a few (for example some backup and build tools) rely on hard links. Edit /etc/security/policy.conf (applies to new logins):
+ PRIV_DEFAULT=basic,!file_link_any,!proc_info" ;;
esac

begin KRNL-007 "$CAT" "Runtime linker configuration"
cmd 'ls -l /var/ld/ld.config /var/ld/64/ld.config 2>/dev/null; crle 2>&1 | egrep "Path|Trusted|Environment"; crle -64 2>&1 | egrep "Path|Trusted|Environment"'
if grep '/var/ld/' "$O" | grep 'ld.config' >/dev/null; then
  result LOW "A system-wide runtime linker configuration file exists (see output), so library search paths, trusted directories or preloaded libraries differ from the defaults for every program, including setuid ones. If any listed directory is writable by a non-root user, that user can inject code into privileged programs." \
"Review the configuration with 'crle' and 'crle -64'. Confirm every directory is owned by root and not group/world-writable. If the file is not needed, remove it to return to the defaults:
$ crle -u
$ rm /var/ld/ld.config"
else
  result PASS "The runtime linker uses its built-in default paths (no /var/ld/ld.config)." ""
fi

# ===========================================================================
# ACCOUNTS AND AUTHENTICATION
# ===========================================================================
CAT="Accounts and authentication"

begin AUTH-001 "$CAT" "Accounts with an empty password"
if need_root; then
  cmd 'logins -p'
  if ! cmd_ok 126; then :
  elif [ -s "$O" ]; then
    result HIGH "These accounts have no password and can be used without authentication: $(nawk '{print $1}' "$O" > "$TMP/l"; oneline "$TMP/l")." \
"Set a password, or lock each account that should not log in:
$ passwd <account>
$ passwd -l <account>"
  else
    result PASS "No account has an empty password." ""
  fi
fi

begin AUTH-002 "$CAT" "Accounts with UID 0 other than root"
cmd 'nawk -F: '\''$3 == 0 { print $1 }'\'' /etc/passwd'
a_x=$(nawk '$1 != "root"' "$O" > "$TMP/l"; oneline "$TMP/l")
if ! cmd_ok; then :
elif [ -n "$a_x" ]; then
  result HIGH "Additional accounts have UID 0 and therefore full root privileges: $a_x. Shared UID 0 defeats accountability and is a common backdoor technique." \
"Give each of these accounts a unique UID and grant privileges through RBAC or sudo instead. Check which files the account owns before changing it:
$ usermod -u <new-uid> <account>"
else
  result PASS "root is the only account with UID 0." ""
fi

begin AUTH-003 "$CAT" "Duplicate UIDs, user names and group names"
cmd 'logins -d'
a_d1=$(olines)
if [ $RC -ne 0 ] && egrep -i 'denied|cannot|not found' "$O" >/dev/null; then a_d1=0; fi
cmd 'cut -d: -f1 /etc/passwd | sort | uniq -d; cut -d: -f1 /etc/group | sort | uniq -d'
a_d2=$(olines)
if [ "$a_d1" -gt 0 ] || [ "$a_d2" -gt 0 ]; then
  result MEDIUM "Duplicate UIDs or duplicate user/group names exist (see output). Duplicates make file ownership and audit records ambiguous." \
"Assign unique UIDs and names; re-own the affected files afterwards:
$ usermod -u <new-uid> <account>
$ find <local-filesystem> -xdev -user <old-uid> -exec chown <account> {} +"
else
  result PASS "No duplicate UIDs, user names or group names." ""
fi

begin AUTH-004 "$CAT" "Password and group file consistency"
if need_root; then
  cmd 'pwck'
  a_r1=$RC
  cmd 'grpck'
  if [ $a_r1 -ne 0 ] || [ $RC -ne 0 ]; then
    result LOW "pwck/grpck reported inconsistencies (see output). Messages about missing home directories of unused system accounts are common and harmless; malformed entries, unknown groups and bad shells should be corrected." \
"Review each message and correct the entry with usermod/groupmod (avoid editing the files by hand):
$ usermod -d <home> -s <shell> <account>
$ groupmod -n <new-name> <group>"
  else
    result PASS "pwck and grpck found no inconsistencies." ""
  fi
fi

begin AUTH-005 "$CAT" "Default password hashing algorithm"
cmd 'egrep "^CRYPT_(DEFAULT|ALGORITHMS_ALLOW|ALGORITHMS_DEPRECATE)=" /etc/security/policy.conf'
a_c=$(ov CRYPT_DEFAULT)
a_fix="Edit /etc/security/policy.conf and set:
+ CRYPT_DEFAULT=6
+ CRYPT_ALGORITHMS_DEPRECATE=__unix__
(On Solaris 10 the SHA-2 types 5 and 6 need the 8/07 update or later - check that they are listed in /etc/security/crypt.conf; otherwise use 2a.)
Existing passwords keep their old hash until they are next changed. To force a change at next login:
$ passwd -f <account>"
case "$a_c" in
  5|6|2a|2b|2y)
    result PASS "New passwords are hashed with crypt type '$a_c' (5 = SHA-256, 6 = SHA-512, 2a = Blowfish)." "" ;;
  1|md5)
    result MEDIUM "New passwords are hashed with MD5-based crypt (CRYPT_DEFAULT=$a_c), which is fast to brute-force with current hardware." "$a_fix" ;;
  __unix__)
    result HIGH "New passwords use the legacy UNIX DES crypt (CRYPT_DEFAULT=__unix__). It only uses the first 8 characters of a password and is trivially cracked." "$a_fix" ;;
  '')
    if [ "$SOL" -eq 10 ]; then
      result HIGH "CRYPT_DEFAULT is not set; on Solaris 10 that means the legacy UNIX DES crypt, which only uses the first 8 characters of a password." "$a_fix"
    else
      result PASS "CRYPT_DEFAULT is not set explicitly; Solaris 11 then defaults to SHA-256." ""
    fi ;;
  *)
    result LOW "CRYPT_DEFAULT is set to an unrecognised value '$a_c'. Confirm it refers to a strong algorithm in /etc/security/crypt.conf." "$a_fix" ;;
esac

begin AUTH-006 "$CAT" "Existing passwords stored with a weak hash"
if need_root; then
  cmd 'nawk -F: '\''length($2)==13 && $2 !~ /^[*N!]/ { print $1 ": legacy DES crypt" } $2 ~ /^\$(1|md5)[$,]/ { print $1 ": MD5 crypt" }'\'' /etc/shadow'
  if ! cmd_ok; then :
  elif [ -s "$O" ]; then
    result MEDIUM "$(olines) account(s) still have a password stored with DES or MD5 crypt (names listed in the output; the hashes themselves are not shown). If the shadow file is ever exposed these passwords can be recovered quickly." \
"After setting a strong CRYPT_DEFAULT (see AUTH-005), have each listed account change its password so it is re-hashed:
$ passwd -f <account>"
  else
    result PASS "No local account uses DES or MD5 crypt." ""
  fi
fi

begin AUTH-022 "$CAT" "Weak password hash algorithms still allowed"
cmd 'egrep "^CRYPT_(DEFAULT|ALGORITHMS_ALLOW|ALGORITHMS_DEPRECATE)=" /etc/security/policy.conf'
a_allow=$(ov CRYPT_ALGORITHMS_ALLOW)
a_dep=$(ov CRYPT_ALGORITHMS_DEPRECATE)
a_weak=$(printf '%s\n' "$a_allow" | tr ',' '\n' | egrep '^(1|md5|__unix__)$' > "$TMP/l"; oneline "$TMP/l")
a_fix="Edit /etc/security/policy.conf so only strong algorithms may be used (add 2a if Blowfish hashes are in use):
+ CRYPT_ALGORITHMS_ALLOW=5,6
+ CRYPT_DEFAULT=6
Accounts with an old hash keep working; they are re-hashed with CRYPT_DEFAULT at their next password change."
if [ -n "$a_weak" ]; then
  result MEDIUM "CRYPT_ALGORITHMS_ALLOW still permits weak algorithms: $a_weak (1 = BSD MD5, md5 = Sun MD5, __unix__ = DES). When an account whose current hash uses an allowed algorithm changes its password, the same weak algorithm is used again instead of CRYPT_DEFAULT, so weak hashes never age out." "$a_fix"
elif [ -z "$a_allow" ] && [ -z "$a_dep" ]; then
  result LOW "Neither CRYPT_ALGORITHMS_ALLOW nor CRYPT_ALGORITHMS_DEPRECATE is set, so every installed crypt algorithm, including DES and MD5, remains acceptable for password changes." "$a_fix"
else
  result PASS "The allowed password hash algorithms ($a_allow${a_dep:+, deprecated: $a_dep}) do not include DES or MD5." ""
fi

A_PWCMD='egrep "^(PASSLENGTH|MAXWEEKS|MINWEEKS|WARNWEEKS|HISTORY|NAMECHECK|MINALPHA|MINDIGIT|MINSPECIAL|MINUPPER|MINLOWER|MINNONALPHA|MINDIFF|MAXREPEATS|DICTIONLIST|DICTIONDBDIR)=" /etc/default/passwd'

begin AUTH-007 "$CAT" "Minimum password length"
cmd "$A_PWCMD"
a_len=$(ov PASSLENGTH)
a_fix="Edit /etc/default/passwd and set (applies to the next password change of each user):
+ PASSLENGTH=14"
if ! isnum "$a_len"; then
  if [ "$S114" -eq 1 ]; then
    result LOW "PASSLENGTH is not set; the Solaris 11.4 default of 8 characters applies. 12 or more is recommended." "$a_fix"
  else
    result MEDIUM "PASSLENGTH is not set; the default minimum of 6 characters applies, which is too short to resist guessing." "$a_fix"
  fi
elif [ "$a_len" -lt 8 ]; then
  result MEDIUM "Minimum password length is $a_len characters, which is too short to resist guessing." "$a_fix"
elif [ "$a_len" -lt 12 ]; then
  result LOW "Minimum password length is $a_len characters. 12 or more is recommended (CIS: 14)." "$a_fix"
else
  result PASS "Minimum password length is $a_len characters." ""
fi

begin AUTH-008 "$CAT" "Password complexity and history"
cmd "$A_PWCMD"
a_hist=$(ov HISTORY)
if ! isnum "$a_hist" || [ "$a_hist" -lt 5 ]; then
  sev_up LOW; add_msg "HISTORY is ${a_hist:-not set}: users can immediately reuse old passwords."
fi
if [ "$(ov NAMECHECK)" = "NO" ]; then
  sev_up LOW; add_msg "NAMECHECK=NO: a password may be the same as the login name."
fi
if [ -z "$(ov MINDIGIT)$(ov MINSPECIAL)$(ov MINNONALPHA)$(ov MINUPPER)$(ov DICTIONLIST)$(ov DICTIONDBDIR)" ]; then
  sev_up LOW; add_msg "No character-class rule (MINDIGIT, MINUPPER, MINSPECIAL, MINNONALPHA) and no dictionary check (DICTIONLIST) is configured."
fi
if [ -n "$SEV" ]; then
  result "$SEV" "$MSG" \
"Edit /etc/default/passwd. A typical baseline (adjust to your policy):
+ HISTORY=10
+ NAMECHECK=YES
+ MINDIFF=3
+ MINUPPER=1
+ MINLOWER=1
+ MINNONALPHA=1
+ MAXREPEATS=3
+ DICTIONLIST=/usr/share/lib/dict/words
+ DICTIONDBDIR=/var/passwd"
else
  result PASS "Password history and complexity rules are configured." ""
fi

begin AUTH-009 "$CAT" "Default password aging"
cmd "$A_PWCMD"
a_max=$(ov MAXWEEKS)
if isnum "$a_max" && [ "$a_max" -gt 0 ] && [ "$a_max" -le 52 ]; then
  result PASS "New accounts get a maximum password age of $a_max week(s)." ""
else
  result LOW "MAXWEEKS is ${a_max:-not set}, so passwords of new accounts never expire. (Current NIST guidance accepts non-expiring passwords only where compromised passwords are detected and changed; many compliance baselines still require aging.)" \
"If your policy requires aging, edit /etc/default/passwd:
+ MAXWEEKS=13
+ MINWEEKS=1
+ WARNWEEKS=2"
fi

begin AUTH-010 "$CAT" "Accounts with a password that never expires"
if need_root; then
  cmd 'passwd -sa | nawk '\''$2 == "PS" && NF < 5 { print $1 }'\'''
  if [ -s "$O" ]; then
    result LOW "$(olines) account(s) with a usable password have no maximum password age: $(oneline "$O"). Service accounts are often intentionally exempt; interactive accounts normally are not." \
"Apply aging to the interactive accounts (maximum 91 days, minimum 7, warn 14 days before):
$ passwd -x 91 -n 7 -w 14 <account>"
  else
    result PASS "Every account with a usable password has a maximum password age." ""
  fi
fi

begin AUTH-011 "$CAT" "System accounts are locked"
if need_root; then
  cmd 'for u in $(nawk -F: '\''$3 < 100 && $1 != "root" { print $1 }'\'' /etc/passwd); do passwd -s "$u"; done 2>&1 | nawk '\''$2 == "PS" || $2 == "NP"'\'''
  if [ -s "$O" ]; then
    result MEDIUM "System accounts (UID below 100) with a usable or empty password: $(nawk '{print $1}' "$O" > "$TMP/l"; oneline "$TMP/l"). These accounts exist to own files and run daemons and should not allow logins." \
"Lock each one. Use -N instead of -l if the account must still run cron jobs:
$ passwd -l <account>
$ passwd -N <account>"
  else
    result PASS "All system accounts other than root are locked or no-login." ""
  fi
fi

begin AUTH-012 "$CAT" "Account lockout after failed logins"
cmd 'egrep "^LOCK_AFTER_RETRIES=" /etc/security/policy.conf; egrep "^RETRIES=" /etc/default/login'
if [ "$(ov LOCK_AFTER_RETRIES)" = "YES" ]; then
  result PASS "Accounts are locked after $(ov RETRIES) failed login attempts (RETRIES; default 5 when empty)." ""
else
  result MEDIUM "LOCK_AFTER_RETRIES is not YES, so password guessing against local accounts is never stopped by a lockout." \
"Edit /etc/security/policy.conf:
+ LOCK_AFTER_RETRIES=YES
and /etc/default/login:
+ RETRIES=5
Exempt root and service accounts so they cannot be locked out deliberately:
$ usermod -K lock_after_retries=no <account>"
fi

begin AUTH-013 "$CAT" "Direct root login restricted to the console"
cmd 'grep "CONSOLE=" /etc/default/login'
if [ -n "$(ov CONSOLE)" ]; then
  result PASS "CONSOLE=$(ov CONSOLE): root can only log in directly on the console (SSH is controlled separately, see the SSH section)." ""
else
  result MEDIUM "The CONSOLE entry in /etc/default/login is missing or commented out, so root may log in directly over any login service such as telnet or rlogin." \
"Edit /etc/default/login and set:
+ CONSOLE=/dev/console"
fi

begin AUTH-014 "$CAT" "Login defaults (/etc/default/login)"
cmd 'egrep "^(PASSREQ|SYSLOG_FAILED_LOGINS|SYSLOG|SLEEPTIME|UMASK|TIMEOUT)=" /etc/default/login'
if [ "$(ov PASSREQ)" = "NO" ]; then
  sev_up MEDIUM; add_msg "PASSREQ=NO: accounts without a password may log in."
fi
a_sfl=$(ov SYSLOG_FAILED_LOGINS)
if ! isnum "$a_sfl" || [ "$a_sfl" -gt 3 ]; then
  sev_up LOW; add_msg "SYSLOG_FAILED_LOGINS is ${a_sfl:-not set (default 5)}: failed logins are only logged after that many attempts, so slow guessing goes unrecorded."
fi
case "$(ov UMASK)" in
  ''|0|00|000|002|0002) sev_up LOW; add_msg "UMASK is '$(ov UMASK)' (empty means 022 from the system default): consider 027 so new files are not world-readable." ;;
esac
a_slp=$(ov SLEEPTIME)
if ! isnum "$a_slp" || [ "$a_slp" -lt 4 ]; then
  sev_up LOW; add_msg "SLEEPTIME is ${a_slp:-not set}: the delay after a failed login should be at least 4 seconds to slow down password guessing (add SLEEPTIME=4)."
fi
if [ -n "$SEV" ]; then
  result "$SEV" "$MSG" \
"Edit /etc/default/login:
+ PASSREQ=YES
+ SYSLOG_FAILED_LOGINS=0
+ UMASK=027"
else
  result PASS "PASSREQ, SYSLOG_FAILED_LOGINS and UMASK are set sensibly." ""
fi

if [ "$SOL" -eq 11 ]; then
  begin AUTH-015 "$CAT" "root is a role"
  cmd 'grep "^root:" /etc/user_attr'
  if grep 'type=role' "$O" >/dev/null; then
    result PASS "root is an RBAC role: nobody can log in as root directly, administrators assume the role and are individually accountable." ""
  else
    result LOW "root is a normal user account rather than a role, so direct root logins are possible and actions are not tied to a named administrator." \
"First give at least one administrator the root role and verify they can 'su - root', then convert root:
$ usermod -R +root <admin-account>
$ usermod -K type=role root"
  fi
fi

begin AUTH-016 "$CAT" "Trust files (.rhosts, .netrc, hosts.equiv)"
if need_root; then
  cmd 'local_homes | while read d; do for f in .rhosts .shosts .netrc; do [ ! -f "$d/$f" ] || ls -l "$d/$f"; done; done; for f in /etc/hosts.equiv /etc/shosts.equiv /etc/ssh/shosts.equiv; do [ ! -f "$f" ] || ls -l "$f"; done'
  if [ -s "$O" ]; then
    result MEDIUM "Host-based trust or stored-credential files exist (see output). .rhosts/hosts.equiv allow password-less logins based only on the source address; .netrc holds clear-text passwords." \
"Review each file with its owner and remove it if it is not needed (move it aside first if unsure):
$ mv <file> <file>.disabled"
  else
    result PASS "No .rhosts, .shosts, .netrc or hosts.equiv files on local home directories." ""
  fi
fi

begin AUTH-017 "$CAT" "Home directory permissions"
cmd 'local_homes 100 | while read d; do ls -ld "$d"; done | nawk '\''$1 ~ /^d....w/ || $1 ~ /^d.......w/'\'''
if [ -s "$O" ]; then
  result MEDIUM "$(olines) home director(ies) of root or regular accounts (UID 100 and above) are writable by group or others (see output). Another user could plant .profile, .ssh/authorized_keys or .rhosts files and take over the account." \
"Remove group/world write permission:
$ chmod go-w <home-directory>"
else
  result PASS "No local home directory of root or a regular account is group- or world-writable." ""
fi

begin AUTH-018 "$CAT" "sudo rules without password"
if need_root; then
  cmd 'for f in /etc/sudoers /etc/sudoers.d/* /usr/local/etc/sudoers /opt/csw/etc/sudoers /opt/sfw/etc/sudoers; do [ ! -f "$f" ] || grep NOPASSWD "$f" /dev/null | grep -v ":[[:space:]]*#"; done'
  if [ -s "$O" ]; then
    result LOW "$(olines) sudo rule(s) use NOPASSWD. A compromised session of such a user becomes root without any further authentication." \
"Review each rule; remove NOPASSWD or narrow the rule to specific commands. Always edit with visudo so syntax errors cannot lock you out:
$ visudo"
  else
    result PASS "No NOPASSWD sudo rules found (or sudo is not configured)." ""
  fi
fi

begin AUTH-019 "$CAT" "cron and at restricted to authorised users"
cmd 'ls -l /etc/cron.d/cron.allow /etc/cron.d/at.allow /etc/cron.d/cron.deny /etc/cron.d/at.deny'
if grep '/etc/cron.d/cron.allow$' "$O" | grep -v 'No such' >/dev/null; then
  result PASS "cron.allow exists, so only listed users may use cron." ""
else
  result LOW "/etc/cron.d/cron.allow does not exist. Every user who is not named in cron.deny can schedule jobs." \
"Create allow lists containing only the accounts that need scheduling (check existing crontabs first with 'ls /var/spool/cron/crontabs'):
$ echo root > /etc/cron.d/cron.allow
$ echo root > /etc/cron.d/at.allow
$ chown root:root /etc/cron.d/cron.allow /etc/cron.d/at.allow
$ chmod 400 /etc/cron.d/cron.allow /etc/cron.d/at.allow"
fi

begin AUTH-020 "$CAT" "Idle shell session timeout"
cmd 'egrep "TMOUT|autologout" /etc/profile /etc/.login | grep -v ":[[:space:]]*#"'
if [ -s "$O" ]; then
  result PASS "A shell idle timeout is configured." ""
else
  result LOW "No shell idle timeout (TMOUT) is set in /etc/profile. Unattended root or administrator sessions stay open indefinitely." \
"Add to /etc/profile (15 minutes):
+ TMOUT=900; readonly TMOUT; export TMOUT"
fi

begin AUTH-021 "$CAT" "Login warning banner"
cmd 'ls -l /etc/issue /etc/motd'
if [ -s /etc/issue ]; then
  result PASS "/etc/issue exists and is not empty." ""
else
  result LOW "/etc/issue is missing or empty. A banner stating that access is for authorised users only is required by most policies and supports legal action against misuse." \
"Create the banner text in /etc/issue (and reference it from sshd_config with 'Banner /etc/issue'):
$ vi /etc/issue"
fi

# ===========================================================================
# (accounts and authentication, continued)
begin AUTH-023 "$CAT" "Accounts in the root group (GID 0)"
cmd 'nawk -F: '\''$4 == 0 && $1 != "root" { print "primary group 0: " $1 }'\'' /etc/passwd; nawk -F: '\''$3 == 0 && $4 != "" && $4 != "root" { print "members of group " $1 ": " $4 }'\'' /etc/group'
if [ -s "$O" ]; then
  result LOW "Accounts other than root belong to GID 0 (see output). They get group access to every file owned by group root, including files that are group-writable." \
"Move each account to an appropriate group:
$ usermod -g <group> <account>"
else
  result PASS "No account other than root is in GID 0." ""
fi

begin AUTH-024 "$CAT" "Default PATH for logins and su"
cmd 'egrep "^(PATH|SUPATH)=" /etc/default/login /etc/default/su'
a_bad=$(nawk '{ p = $0; sub(/^[^=]*=/, "", p); n = split(p, d, ":"); for (i = 1; i <= n; i++) if (d[i] !~ /^\//) { print; break } }' "$O" > "$TMP/l"; oneline "$TMP/l")
if [ -n "$a_bad" ]; then
  result MEDIUM "A default search path contains the current directory, an empty element or a relative directory: $a_bad. A user (or root after su) who runs a command in a directory someone else can write to may execute a planted program instead." \
"Edit the file and use absolute system directories only, for example:
+ SUPATH=/usr/sbin:/usr/bin"
else
  result PASS "PATH and SUPATH defaults contain absolute directories only (or are not overridden)." ""
fi

begin AUTH-025 "$CAT" "Writable dot files in home directories"
if need_root; then
  cmd 'local_homes 100 | while read d; do ls -ld "$d"/.[a-zA-Z]* 2>/dev/null; done | nawk '\''$1 !~ /^l/ && (substr($1,6,1) == "w" || substr($1,9,1) == "w")'\'''
  if [ -s "$O" ]; then
    result MEDIUM "$(olines) start-up or configuration file(s) in home directories are writable by group or others (see output). Whoever can write a .profile, .bashrc or .ssh directory can run commands as that user at their next login." \
"$ chmod go-w <file>"
  else
    result PASS "No dot file in a local home directory of root or a regular account is writable by group or others." ""
  fi
fi

begin AUTH-026 "$CAT" "Programs run from root's crontab are protected"
if need_root; then
  cmd 'nawk '\''$1 !~ /^#/ && NF > 5 { print $6 }'\'' /var/spool/cron/crontabs/root | grep "^/" | sort -u | while read f; do ls -lLd "$f"; done 2>&1 | nawk '\''$1 ~ /^[-d]/ && ($3 != "root" || substr($1,6,1) == "w" || substr($1,9,1) == "w")'\'''
  if [ -s "$O" ]; then
    result HIGH "Root's crontab runs program(s) that a non-root user can modify (not owned by root, or writable by group/others - see output). Changing such a file gives that user root at the next scheduled run." \
"$ chown root <file>
$ chmod go-w <file>"
  else
    result PASS "Every program started directly from root's crontab is owned by root and not writable by others." ""
  fi
fi

begin AUTH-027 "$CAT" "PAM: host-trust and always-succeed modules"
cmd 'egrep "pam_rhosts_auth|pam_allow" /etc/pam.conf /etc/pam.d/* 2>/dev/null | grep -v ":[[:space:]]*#"'
# (the gdm-autologin stack ships with pam_allow and is judged by AUTH-042)
if nawk '/pam_allow/ && /auth/ && !/gdm-autologin/' "$O" | grep . >/dev/null; then
  result HIGH "pam_allow is used in an auth stack (see output). That module always succeeds, so the affected service accepts logins without checking a password." \
"Remove the pam_allow auth line from the listed file and restore the standard stack for that service (compare with /etc/pam.conf-winbind or a pristine copy from installation media)."
elif grep pam_rhosts_auth "$O" >/dev/null; then
  result LOW "pam_rhosts_auth is active for the services shown. It lets rlogin/rsh users in without a password based on .rhosts and hosts.equiv. It only matters while r-services are enabled, but leaves the door open if they are ever switched on." \
"Comment out the pam_rhosts_auth lines for rlogin and rsh in /etc/pam.conf (or /etc/pam.d/rlogin and /etc/pam.d/rsh):
+ #rlogin  auth sufficient  pam_rhosts_auth.so.1
+ #rsh     auth sufficient  pam_rhosts_auth.so.1"
else
  result PASS "Neither pam_rhosts_auth nor pam_allow is used for authentication." ""
fi

begin AUTH-028 "$CAT" "Name services: NIS not used for accounts"
cmd 'egrep "^(passwd|group|netgroup|hosts|ipnodes)[:[:space:]]" /etc/nsswitch.conf'
if egrep '^(passwd|group|netgroup)' "$O" | egrep '[:[:space:]]nis(plus)?([[:space:]]|$)' >/dev/null; then
  result MEDIUM "Account information is taken from NIS (see output). NIS sends password hashes to any client that asks, without encryption or server authentication, and typically serves legacy DES hashes." \
"Migrate accounts to LDAP over TLS (or local files) and then change the entries. Solaris 10: edit the passwd, group and netgroup lines in /etc/nsswitch.conf. Solaris 11:
$ svccfg -s svc:/system/name-service/switch setprop config/password = astring: '\"files ldap\"'
$ svcadm refresh svc:/system/name-service/switch"
else
  result PASS "passwd, group and netgroup are not resolved through NIS." ""
fi

if [ -f /var/ldap/ldap_client_file ]; then
  begin AUTH-029 "$CAT" "LDAP client authentication and transport security"
  if need_root; then
    cmd 'ldapclient list | egrep -v "BINDPASSWD"'
    a_auth=$(nawk -F= '$1 ~ /NS_LDAP_AUTH$/ { print tolower($2) }' "$O" | sed 's/^ *//')
    a_cred=$(nawk -F= '$1 ~ /NS_LDAP_CREDENTIAL_LEVEL/ { print tolower($2) }' "$O" | sed 's/^ *//')
    case "$a_auth" in
      *tls:*|*sasl/gssapi*) ;;
      *) sev_up MEDIUM; add_msg "NS_LDAP_AUTH is '${a_auth:-not set}': the bind and all account data, including password hashes or clear-text simple-bind passwords, cross the network unencrypted." ;;
    esac
    case "$a_cred" in
      *anonymous*) sev_up LOW; add_msg "NS_LDAP_CREDENTIAL_LEVEL allows anonymous access to the directory." ;;
    esac
    if [ -n "$SEV" ]; then
      result "$SEV" "$MSG" \
"Reconfigure the client profile to use TLS with a proxy account (the server certificate must first be in the client's certificate database /var/ldap):
$ ldapclient mod -a authenticationMethod=tls:simple -a credentialLevel=proxy"
    else
      result PASS "The LDAP client binds over TLS or GSSAPI." ""
    fi
  fi
fi

begin AUTH-030 "$CAT" "Secure RPC: default 'nobody' keys disabled"
cmd 'grep ENABLE_NOBODY_KEYS /etc/default/keyserv'
if [ "$(ov ENABLE_NOBODY_KEYS)" = "NO" ]; then
  result PASS "ENABLE_NOBODY_KEYS=NO." ""
elif [ ! -f /etc/default/keyserv ]; then
  result SKIP "/etc/default/keyserv does not exist on this system." ""
else
  result LOW "ENABLE_NOBODY_KEYS is not set to NO, so keyserv hands out the well-known default key of user 'nobody' for Secure RPC, which weakens AUTH_DES authentication (NFS with sec=dh, NIS+)." \
"Edit /etc/default/keyserv:
+ ENABLE_NOBODY_KEYS=NO"
fi

begin AUTH-031 "$CAT" "Default umask for login shells"
cmd 'egrep -i "^[[:space:]]*umask[[:space:]]" /etc/profile /etc/.login 2>/dev/null'
if [ ! -s "$O" ]; then
  result LOW "Neither /etc/profile nor /etc/.login sets a umask, so shells use whatever the login service passes on (022 by default): new files are readable by every user." \
"Add to /etc/profile and /etc/.login (CIS recommends 027, the DISA STIG 077):
+ umask 027"
elif nawk '{ v = $NF } v !~ /7$/' "$O" | grep . >/dev/null; then
  result LOW "A system-wide shell start-up file sets a permissive umask (see output): new files are readable, or even writable, by other users." \
"Change the value in the listed file (CIS recommends 027, the DISA STIG 077):
+ umask 027"
else
  result PASS "The system-wide shell start-up files set a umask that keeps new files from other users." ""
fi

begin AUTH-032 "$CAT" "Inactive accounts are locked automatically"
cmd 'grep definact /usr/sadm/defadduser'
a_in=$(ov definact)
if isnum "$a_in" && [ "$a_in" -gt 0 ] && [ "$a_in" -le 90 ]; then
  result PASS "New accounts are locked after $a_in days without a login." ""
else
  result LOW "No inactivity limit is set for new accounts (definact is ${a_in:-not set}). Accounts of people who have left or changed role stay usable indefinitely, which is a common way in for intruders." \
"Set the default for new accounts (35 days is the usual baseline) and apply it to existing interactive accounts:
$ useradd -D -f 35
$ usermod -f 35 <account>"
fi

begin AUTH-033 "$CAT" "Home directories are owned by their users"
if need_root; then
  cmd 'local_homes 100 | while read d; do ls -ldL "$d"; done'
  nawk 'NR == FNR { if ($3 >= 100 && $3 != 60001 && $3 != 60002 && $3 != 65534 && $6 != "/") h[$6] = $1; next } ($NF in h) && $3 != h[$NF] { print $NF " (owner " $3 ", account " h[$NF] ")" }' FS=: /etc/passwd FS=' ' "$O" > "$TMP/l"
  if [ -s "$TMP/l" ]; then
    result MEDIUM "Home directories owned by someone other than their user: $(oneline "$TMP/l"). The owner can read the user's files and plant start-up or SSH key files to take over the account." \
"$ chown <account> <home-directory>"
  else
    result PASS "Every local home directory of a regular account is owned by that account." ""
  fi
fi

begin AUTH-034 "$CAT" "Mail forwarding files (.forward)"
if need_root; then
  cmd 'local_homes | while read d; do [ ! -f "$d/.forward" ] || ls -l "$d/.forward"; done'
  if [ -s "$O" ]; then
    result LOW ".forward files exist (see output). They can send mail, including system notifications, to outside addresses or pipe it into programs that run as the user." \
"Review each file with its owner and remove it if it is not needed:
$ rm <home-directory>/.forward"
  else
    result PASS "No .forward files in local home directories." ""
  fi
fi

begin AUTH-035 "$CAT" "Legacy '+' entries in account files"
cmd 'grep "^+" /etc/passwd /etc/shadow /etc/group 2>/dev/null | cut -d: -f1,2'
if [ -s "$O" ]; then
  result MEDIUM "The account files contain '+' entries (see output). They merge in accounts from NIS; if NIS is not in use or is spoofed, a '+' line can be interpreted as an account with no password." \
"Remove the '+' lines (use an editor that locks the file, and check with pwck afterwards):
$ pwck"
else
  result PASS "No '+' entries in /etc/passwd, /etc/shadow or /etc/group." ""
fi

begin AUTH-036 "$CAT" "Wildcard trust ('+') in hosts.equiv and .rhosts"
if need_root; then
  cmd '{ for f in /etc/hosts.equiv /etc/shosts.equiv; do echo "$f"; done; local_homes | while read d; do echo "$d/.rhosts"; echo "$d/.shosts"; done; } | while read f; do [ ! -f "$f" ] || grep -l "^[[:space:]]*+" "$f"; done'
  if [ -s "$O" ]; then
    result HIGH "A host-trust file contains a '+' wildcard (see output). '+' alone trusts every host, and '+ +' every user on every host: anyone who can reach an r-service or host-based SSH logs in without a password." \
"Remove the '+' lines, or the whole file if it is not needed:
$ mv <file> <file>.disabled"
  else
    result PASS "No '+' wildcard in hosts.equiv, .rhosts or .shosts files." ""
  fi
fi

begin AUTH-037 "$CAT" "Group IDs are consistent"
cmd 'nawk -F: '\''NR == FNR { g[$3] = 1; next } !($4 in g) { print $1 ": primary GID " $4 " is not defined in /etc/group" }'\'' /etc/group /etc/passwd; cut -d: -f3 /etc/group | sort | uniq -d | sed "s/^/duplicate GID /"'
if [ -s "$O" ]; then
  result LOW "Group inconsistencies (see output). Files of an account whose GID has no group belong to whichever group is later given that number, and duplicate GIDs make group ownership ambiguous." \
"Create the missing group or move the account to an existing one; give duplicate groups unique GIDs:
$ groupadd -g <gid> <group>
$ groupmod -g <new-gid> <group>"
else
  result PASS "Every primary GID exists in /etc/group and no GID is used twice." ""
fi

begin AUTH-038 "$CAT" "Copies of the shadow file"
cmd 'ls -l /etc/*shadow* /etc/security/*shadow* 2>/dev/null'
nawk '$1 ~ /^-/ && substr($1,5,6) != "------" { print $NF }' "$O" > "$TMP/l"
if [ -s "$TMP/l" ]; then
  result HIGH "Shadow file copies readable by group or others: $(oneline "$TMP/l"). Backup copies left by editors or scripts expose every password hash to local users for offline cracking." \
"Delete copies that are not needed; restrict the rest:
$ rm <copy>
$ chmod 400 <copy>"
else
  result PASS "No copy of the shadow file under /etc is readable by group or others." ""
fi

begin AUTH-039 "$CAT" "root home directory"
cmd 'nawk -F: '\''$1 == "root" { print $6 }'\'' /etc/passwd'
a_rh=$(sed -n '1p' "$O")
if [ "$a_rh" = "/" ]; then
  result LOW "root's home directory is /. Root's shell history, SSH keys and dot files then live in the top-level directory, which is world-readable, and any tool that writes to the home directory litters the root filesystem." \
"Give root a private home directory (move the dot files across first):
$ mkdir -m 700 /root
$ usermod -d /root root"
elif [ -n "$a_rh" ] && [ -d "$a_rh" ]; then
  cmd "ls -ldL $a_rh"
  if nawk 'substr($1,8,3) != "---" || substr($1,6,1) == "w"' "$O" | grep . >/dev/null; then
    result LOW "root's home directory $a_rh is accessible to other users. It typically holds command history, keys and scripts with credentials." \
"$ chmod 700 $a_rh"
  else
    result PASS "root's home directory $a_rh is not accessible to other users." ""
  fi
else
  result SKIP "root's home directory could not be determined." ""
fi

begin AUTH-040 "$CAT" "Accounts with administrative rights (RBAC)"
cmd 'grep -v "^#" /etc/user_attr | grep -v "^root:" | egrep "Primary Administrator|System Administrator|profiles=All|roles=[^;]*root|solaris\.\*|defaultpriv=[^;]*all|limitpriv"'
if [ -s "$O" ]; then
  result INFO "$(olines) account(s) other than root hold broad administrative rights through RBAC (root role, administrator profiles, wildcard authorizations or extra privileges). Confirm each one is still needed and belongs to a named person." ""
else
  result PASS "No account other than root holds broad RBAC rights in /etc/user_attr." ""
fi

if [ -f /etc/ftpd/ftpusers ]; then
  begin AUTH-041 "$CAT" "System accounts are denied FTP access"
  cmd 'nawk -F: '\''$3 < 100 { print $1 }'\'' /etc/passwd | while read u; do grep "^$u\$" /etc/ftpd/ftpusers >/dev/null || echo "$u"; done'
  if [ -s "$O" ]; then
    a_sev=LOW
    if grep '^root$' "$O" >/dev/null; then a_sev=MEDIUM; fi
    result "$a_sev" "System accounts missing from /etc/ftpd/ftpusers and therefore allowed to use FTP if the service is enabled: $(oneline "$O"). FTP sends the password in clear text." \
"Add each account name on its own line to /etc/ftpd/ftpusers."
  else
    result PASS "root and all system accounts are listed in /etc/ftpd/ftpusers." ""
  fi
fi

begin AUTH-042 "$CAT" "Graphical automatic login"
cmd 'egrep -i "^[[:space:]]*(AutomaticLoginEnable|TimedLoginEnable)" /etc/gdm/custom.conf 2>/dev/null; grep -v "^[[:space:]]*#" /etc/pam.d/gdm-autologin 2>/dev/null | grep .'
if egrep -i 'LoginEnable[[:space:]]*=[[:space:]]*true' "$O" >/dev/null; then
  result HIGH "The GDM display manager logs a user in automatically without a password (see output). Anyone with console access gets that user's session." \
"Edit /etc/gdm/custom.conf and set, in the [daemon] section:
+ AutomaticLoginEnable=false
+ TimedLoginEnable=false"
elif [ -s "$O" ]; then
  result LOW "The PAM stack for GDM automatic login (/etc/pam.d/gdm-autologin) is active. Automatic login is not switched on in GDM now, but nothing in PAM would stop it if it were." \
"Comment out every line in /etc/pam.d/gdm-autologin."
else
  result PASS "Graphical automatic login is not configured." ""
fi

# ===========================================================================
# FILE PERMISSIONS
# ===========================================================================
CAT="File permissions"

begin FILE-001 "$CAT" "Permissions of critical system files"
cmd 'ls -lLd /etc/passwd /etc/shadow /etc/group /etc/system /etc/vfstab /etc/default /etc/security /etc/security/policy.conf /etc/user_attr /etc/inet/inetd.conf /etc/inet/hosts /etc/ssh/sshd_config /etc/syslog.conf /etc/cron.d /var/spool/cron/crontabs 2>/dev/null'
nawk '$NF ~ /^\// {
  bad = ""
  if (substr($1,6,1) == "w" || substr($1,9,1) == "w") bad = "writable by group/others"
  if ($NF == "/etc/shadow" && substr($1,5,6) != "------") bad = "readable by group/others"
  if ($3 != "root") bad = (bad == "" ? "" : bad ", ") "not owned by root"
  if (bad != "") print $NF " (" bad ")"
}' "$O" > "$TMP/l"
if [ -s "$TMP/l" ]; then
  f_sev=MEDIUM
  if grep shadow "$TMP/l" >/dev/null; then f_sev=HIGH; fi
  result "$f_sev" "Unsafe ownership or permissions: $(oneline "$TMP/l"). Write access to these files is equivalent to root access; read access to /etc/shadow exposes all password hashes." \
"Restore the standard ownership and modes:
$ chown root:sys /etc/shadow; chmod 400 /etc/shadow
$ chown root <file>; chmod go-w <file>"
else
  result PASS "Critical system files are owned by root and not writable by group or others; /etc/shadow is readable by root only." ""
fi

begin FILE-002 "$CAT" "World-writable files in system directories"
cmd 'find /etc /sbin /usr/sbin /usr/bin /usr/lib/security /kernel -xdev \( -type f -o -type d \) -perm -0002 ! -perm -1000 -print 2>/dev/null' 600
if [ -s "$O" ]; then
  result HIGH "$(olines) world-writable file(s) or directories exist in system directories (see output). Any local user can modify them and so alter system behaviour or gain root." \
"Remove world write permission after confirming nothing depends on it:
$ chmod o-w <path>"
else
  result PASS "No world-writable files or directories in /etc, /sbin, /usr/sbin, /usr/bin, /usr/lib/security or /kernel." ""
fi

begin FILE-005 "$CAT" "Boot scripts and service methods are protected"
cmd 'find /etc/init.d /etc/rc0.d /etc/rc1.d /etc/rc2.d /etc/rc3.d /etc/rcS.d /lib/svc/method /lib/svc/bin -xdev \( -type f -o -type d \) \( -perm -0002 -o -perm -0020 -o ! -user root \) -exec ls -ld {} \; 2>/dev/null' 300
if [ -s "$O" ]; then
  result HIGH "$(olines) start-up script(s) or SMF method(s) are not owned by root or are writable by group/others (see output). They run as root at boot and whenever a service restarts, so whoever can modify them gains root." \
"$ chown root <file>
$ chmod go-w <file>"
else
  result PASS "All rc scripts and SMF service methods are owned by root and not writable by group or others." ""
fi

begin FILE-003 "$CAT" "Sticky bit on shared temporary directories"
cmd 'ls -ld /tmp /var/tmp'
f_bad=$(nawk '$1 ~ /^d/ && substr($1,10,1) !~ /[tT]/ { print $NF }' "$O" > "$TMP/l"; oneline "$TMP/l")
if [ -n "$f_bad" ]; then
  result HIGH "No sticky bit on: $f_bad. Users can delete or replace each other's temporary files, enabling symlink and race-condition attacks." \
"$ chmod 1777 /tmp /var/tmp"
else
  result PASS "/tmp and /var/tmp have the sticky bit set." ""
fi

begin FILE-004 "$CAT" "Permissions of crontab and at job files"
if need_root; then
  cmd 'ls -l /var/spool/cron/crontabs /var/spool/cron/atjobs'
  f_bad=$(nawk '$1 ~ /^-/ && (substr($1,6,1) == "w" || substr($1,9,1) == "w") { print $NF }' "$O" > "$TMP/l"; oneline "$TMP/l")
  if [ -n "$f_bad" ]; then
    result MEDIUM "Crontab/at files writable by group or others: $f_bad. Whoever can write them can run commands as the owning user." \
"$ chmod 400 /var/spool/cron/crontabs/<file>"
  else
    result PASS "No crontab or at job file is writable by group or others." ""
  fi
fi

if [ "$DEEP" -eq 1 ]; then
  begin FILE-100 "$CAT" "Full local filesystem scan"
  if need_root; then
    cmd "nice -n 19 find / \\( ! -local -o -fstype autofs -o -fstype proc -o -fstype ctfs -o -fstype objfs -o -fstype mntfs -o -fstype devfs -o -fstype dev -o -fstype fd -o -fstype sharefs \\) -prune -o ! -type l \\( -perm -4000 -o -perm -2000 -o -perm -0002 -o -nouser -o -nogroup \\) -ls > $SCAN 2>/dev/null; wc -l < $SCAN" "$DEEP_TIMEOUT"
    result INFO "One pass over all local filesystems (remote and pseudo filesystems are pruned) at the lowest CPU priority. The matched entries are analysed by the next three checks; the temporary listing is deleted when the script exits." ""

    begin FILE-101 "$CAT" "Setuid / setgid programs"
    cmd "nawk '\$3 ~ /^-/ && (substr(\$3,4,1) ~ /[sS]/ || substr(\$3,7,1) ~ /[sS]/)' $SCAN"
    f_odd=$(nawk '$11 ~ /^\/(tmp|var\/tmp|home|export\/home)\// { print $11 }' "$O" > "$TMP/l"; oneline "$TMP/l")
    if [ -n "$f_odd" ]; then
      result HIGH "Setuid/setgid files exist in user-writable locations: $f_odd. Legitimate privileged programs are never installed there; this is a strong indicator of compromise or a privilege-escalation backdoor." \
"Investigate the origin of each file before touching it (owner, timestamps, checksum), then remove the privilege bits:
$ chmod ug-s <file>"
    else
      result INFO "$(olines) setuid/setgid file(s) found, none in user-writable locations. Compare the list with a known-good baseline; on Solaris 11 'pkg verify' reports files whose mode differs from the package manifest." ""
    fi

    begin FILE-102 "$CAT" "World-writable files and directories without sticky bit"
    cmd "nawk '(\$3 ~ /^-/ && substr(\$3,9,1) == \"w\") || (\$3 ~ /^d/ && substr(\$3,9,1) == \"w\" && substr(\$3,10,1) !~ /[tT]/)' $SCAN"
    if [ -s "$O" ]; then
      result MEDIUM "$(olines) world-writable file(s) or non-sticky world-writable directories exist on local filesystems. Any user can modify or replace them." \
"For files remove world write; for shared directories add the sticky bit:
$ chmod o-w <file>
$ chmod +t <directory>"
    else
      result PASS "No world-writable files or non-sticky world-writable directories on local filesystems." ""
    fi

    begin FILE-103 "$CAT" "Files without a valid owner or group"
    cmd "nawk '\$5 ~ /^[0-9]+\$/ || \$6 ~ /^[0-9]+\$/' $SCAN"
    if [ -s "$O" ]; then
      result LOW "$(olines) file(s) belong to a UID or GID that has no account. A future account that is given that number silently inherits them." \
"Assign each file to the correct owner or remove it:
$ chown <user>:<group> <file>"
    else
      result PASS "Every file on local filesystems has a valid owner and group." ""
    fi
  fi
else
  begin FILE-100 "$CAT" "Full local filesystem scan"
  result SKIP "The scan for setuid/setgid, world-writable and unowned files across all local filesystems was not run because it is I/O intensive. Re-run with --deep in a quiet period to include it." ""
fi

# ===========================================================================
# PRIVILEGE ESCALATION PATHS
# ===========================================================================
# Ways a local non-root user could become root. Modelled on what Linux
# enumeration tools look for (sudo, setuid, cron, PATH, libraries, secrets),
# translated to their Solaris counterparts (RBAC, privileges, SMF, zones).
CAT="Privilege escalation paths"

E_RH=$(nawk -F: '$1 == "root" { print $6 }' /etc/passwd 2>/dev/null | sed -n '1p')
if [ "$E_RH" = "/" ]; then E_RH=""; fi
E_FIXOWN="Give the file or directory back to root and remove write access for others (check the owning package first; a wrong owner on a delivered file can also mean tampering):
$ chown root <path>
$ chmod go-w <path>"

begin ESC-001 "$CAT" "sudo: rules that allow more than they appear to"
if need_root; then
  if [ -z "$(sudoers_files)" ]; then
    result PASS "sudo is not configured on this host (no sudoers file found)." ""
  else
    cmd 'sudoers_files | while read f; do nawk -v f="$f" '\''!/^[ \t]*#/ && NF { print f ": " $0 }'\'' "$f"; done'
    nawk '{
      l = $0; sub(/^[^:]*: /, "", l); r = ""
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
        if (c ~ /\/(sh|ksh|ksh93|bash|csh|tcsh|zsh|vi|vim|view|ed|ex|more|less|pg|man|find|awk|nawk|gawk|perl|python[0-9.]*|ruby|tclsh|expect|env|nice|xargs|tar|gtar|cpio|zip|unzip|ftp|sftp|scp|ssh|rsync|nmap|gdb|mdb|dbx|truss|dtrace|script|tee|dd|cp|mv|ln|chmod|chown|chgrp|install|sed|su|pfexec|crontab|at|mount|svccfg|zlogin|zoneadm|usermod|useradd|rolemod|passwd|visudo|pkgadd|pkg|patchadd|crle|ld|make|wget|curl|nc|telnet|emacs|pico|nano|mailx|sendmail)([ ,\t]|$)/) r = r " [the program can start a shell or overwrite any file]"
      }
      if (r != "") print $0 "\n   ->" r
    }' "$O" > "$TMP/l"
    if [ -s "$TMP/l" ]; then
      e_sev=MEDIUM
      if grep 'HIGH:' "$TMP/l" >/dev/null; then e_sev=HIGH; fi
      result "$e_sev" "Some sudo rules give the user full root even though they name specific commands or settings:
$(sed -n '1,30p' "$TMP/l")
Editors, pagers, interpreters, archivers and file-copy tools can all start a shell or replace system files, so a rule for one of them equals unrestricted root. Wildcards and '!' exclusions can be defeated with crafted arguments or by copying a program to another name." \
"Replace such rules with purpose-built scripts owned by root, or grant a narrow RBAC profile instead. Keep env_reset on and do not keep LD_*, PATH or interpreter variables. Always edit with visudo:
$ visudo"
    else
      result PASS "No sudo rule names a shell-capable program, uses wildcards or exclusions, or weakens the environment reset." ""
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
    cmd 'printf "%s\n" /var/run/sudo /var/run/sudo/ts /run/sudo/ts /var/db/sudo /var/db/sudo/ts /var/lib/sudo /var/lib/sudo/ts /var/adm/sudo /var/opt/csw/sudo | lsl'
    nawk '$1 ~ /^d/ && ($3 != "root" || substr($1,6,1) == "w" || substr($1,9,1) == "w") { print $NF }' "$O" > "$TMP/l"
    cmd 'sudoers_files | while read f; do grep -v "^[[:space:]]*#" "$f" | egrep "!tty_tickets|timestamp_timeout[[:space:]]*=[[:space:]]*-|timestamp_type[[:space:]]*=[[:space:]]*global"; done'
    if [ -s "$TMP/l" ]; then
      result HIGH "The directory where sudo records who has recently authenticated can be modified by a non-root user: $(oneline "$TMP/l"). A user who can create or alter a ticket there runs sudo commands without knowing any password." \
"$ chown root <directory>
$ chmod 700 <directory>"
    elif [ -s "$O" ]; then
      result MEDIUM "sudoers weakens the authentication ticket (see second output): tickets shared between terminals (!tty_tickets or timestamp_type=global) or tickets that never expire (negative timestamp_timeout). Any process running as that user, in any session, can then use sudo without the password after the user has authenticated once." \
"Remove these settings to return to per-terminal tickets that expire after a few minutes. Edit with visudo:
$ visudo"
    else
      result PASS "sudo's ticket directory is writable by root only, and sudoers keeps per-terminal tickets that expire." ""
    fi
  fi
fi

begin ESC-010 "$CAT" "RBAC: programs run with privilege are protected"
cmd 'cat /etc/security/exec_attr /etc/security/exec_attr.d/* 2>/dev/null | nawk -F: '\''!/^#/ && $6 ~ /^\// && $7 ~ /(uid|gid|privs)=/ { p = $6; sub(/\/\*$/, "", p); print p }'\'' | parents | lsl | risky' 300
if [ -s "$O" ]; then
  result HIGH "$(olines) program(s) or directories that rights profiles (exec_attr) run as root or with extra privileges can be modified by a non-root user (see output). Anyone who can change such a file gains those privileges when a profile holder, or a service using the profile, runs it." "$E_FIXOWN"
else
  result PASS "Every program that a rights profile runs with a privileged UID, GID or privilege set, and each of its parent directories, can only be changed by root." ""
fi

begin ESC-011 "$CAT" "RBAC: rights granted to every user"
cmd 'egrep "^(PROFS_GRANTED|AUTHS_GRANTED|AUTH_PROFS_GRANTED|CONSOLE_USER)=" /etc/security/policy.conf'
e_p=$(ov PROFS_GRANTED); e_a=$(ov AUTHS_GRANTED); e_c=$(ov CONSOLE_USER)
MSG=""
case "$e_p" in ''|BasicSolarisUser) ;; *) add_msg "PROFS_GRANTED gives every user more than the Basic Solaris User profile." ;; esac
case "$e_a" in ''|solaris.device.cdrw) ;; *) add_msg "AUTHS_GRANTED gives every user authorizations beyond the default (solaris.device.cdrw)." ;; esac
case "$e_c" in ''|ConsoleUser) ;; *) add_msg "CONSOLE_USER gives whoever is logged in at the console a non-default profile." ;; esac
if [ -n "$MSG" ]; then
  result MEDIUM "${MSG}Rights listed in policy.conf apply to all accounts, including service accounts and any account an attacker takes over." \
"Grant profiles and authorizations to named users or roles (usermod -P / -A) and return /etc/security/policy.conf to the defaults:
+ PROFS_GRANTED=Basic Solaris User
+ CONSOLE_USER=Console User"
else
  result PASS "policy.conf grants all users only the default profile and authorizations." ""
fi

begin ESC-012 "$CAT" "RBAC: accounts with root-equivalent privileges"
cmd 'cat /etc/user_attr /etc/user_attr.d/* 2>/dev/null | grep -v "^#" | grep "defaultpriv=" | grep -v "^root:"'
nawk -F: '{
  v = $0; sub(/.*defaultpriv=/, "", v); sub(/;.*/, "", v); gsub(/\\/, "", v)
  n = split(v, a, ","); bad = ""
  for (i = 1; i <= n; i++)
    if (a[i] ~ /^(all|zone|file_dac_read|file_dac_write|file_dac_search|file_chown|file_chown_self|file_owner|file_setid|proc_owner|proc_setid|proc_zone|sys_mount|sys_config|sys_devices|sys_admin|sys_linkdir|sys_res_config|dtrace_kernel|dtrace_proc|net_rawaccess)$/) bad = bad " " a[i]
  if (bad != "") print $1 ":" bad
}' "$O" > "$TMP/l"
if [ -s "$TMP/l" ]; then
  result HIGH "Accounts other than root start every process with privileges that bypass file permissions or process ownership: $(oneline "$TMP/l"). Privileges such as file_dac_write, proc_owner, sys_config or dtrace_kernel are enough to take full control of the system, so these accounts are root in all but name." \
"Remove the privilege from the account and grant it to the one program that needs it through a rights profile instead:
$ usermod -K defaultpriv=basic <account>"
else
  result PASS "No account other than root has a root-equivalent privilege in its default privilege set." ""
fi

begin ESC-020 "$CAT" "Programs of running root processes are protected"
if need_root; then
  cmd 'ps -e -o uid= -o pid= | nawk '\''$1 == 0 { print $2 }'\'' | while read p; do ls -l /proc/$p/path/a.out 2>/dev/null; done | nawk '\''{ print $NF }'\'' | sort -u | parents | lsl | risky' 300
  if [ -s "$O" ]; then
    result HIGH "$(olines) executable(s) of processes currently running as root, or directories leading to them, can be modified by a non-root user (see output). Replacing the file gives root the next time the process starts." "$E_FIXOWN"
  else
    result PASS "The executable of every process running as root, and each of its parent directories, can only be changed by root." ""
  fi
fi

begin ESC-030 "$CAT" "Files and directories used by root's crontab"
if need_root; then
  if [ -f /var/spool/cron/crontabs/root ]; then
    cmd 'grep -v "^#" /var/spool/cron/crontabs/root | abspaths | parents | lsl | risky'
    if nawk '$NF != "/tmp" && $NF != "/var/tmp"' "$O" | grep . >/dev/null; then
      result HIGH "Root's crontab refers to $(olines) file(s) or directories that a non-root user can modify (see output). This covers every path on each line, including scripts passed as arguments and output files, and all parent directories: a writable directory lets a user swap the file inside it." "$E_FIXOWN"
    elif [ -s "$O" ]; then
      result MEDIUM "Root's crontab reads or writes files in a shared temporary directory (/tmp or /var/tmp). A local user can create that file name first, as a symbolic link, and make root overwrite or read a file of the user's choosing." \
"Change the job to use a directory only root can write to, for example /var/run or a private directory under /var."
    else
      result PASS "Every path named in root's crontab, and each parent directory, can only be changed by root." ""
    fi
  else
    result PASS "root has no crontab." ""
  fi
fi

begin ESC-031 "$CAT" "Wildcards in root's cron commands"
if need_root; then
  if [ -f /var/spool/cron/crontabs/root ]; then
    cmd 'grep -v "^#" /var/spool/cron/crontabs/root | nawk '\''{ c = $0; for (i = 1; i <= 5; i++) sub(/^[ \t]*[^ \t]+/, "", c); if (c ~ /(tar|cpio|chown|chmod|chgrp|rsync|zip|scp) [^|;&]*\*/) print }'\'''
    if [ -s "$O" ]; then
      result LOW "$(olines) job(s) in root's crontab pass a shell wildcard to tar, cpio, chown, chmod, rsync, zip or scp. If any user can create files in the directory the wildcard expands in, a file whose name looks like an option (for example '--checkpoint-action=...' or '-R') is treated as one by the command, which can lead to command execution or changed ownership as root." \
"Use an explicit path prefix so file names cannot be mistaken for options (./* instead of *), or pass '--' before the wildcard where the command supports it."
    else
      result PASS "No job in root's crontab passes a wildcard to an archive, copy or ownership command." ""
    fi
  else
    result PASS "root has no crontab." ""
  fi
fi

begin ESC-032 "$CAT" "Directories in root's command search path"
e_cmd="egrep \"^(PATH|SUPATH)=\" /etc/default/login /etc/default/su /etc/default/cron 2>/dev/null; grep \"PATH=\" /etc/profile $E_RH/.profile $E_RH/.bashrc $E_RH/.bash_profile $E_RH/.kshrc 2>/dev/null | grep -v LD_ | grep -v \":[[:space:]]*#\""
cmd "$e_cmd"
nawk '{
  v = $0; sub(/.*PATH=/, "", v); gsub(/["\047]/, "", v); sub(/[ \t;].*/, "", v)
  if (v == "") next
  n = split(v, d, ":")
  for (i = 1; i <= n; i++) if (d[i] == "" || d[i] == ".") { print; break }
}' "$O" > "$TMP/l"
cmd "( $e_cmd ) | sed 's/^[^:=]*://' | abspaths | parents | lsl | risky"
if [ -s "$O" ]; then
  result HIGH "$(olines) directory(ies) on a search path used by root (login, su, cron or root's own profile) can be modified by a non-root user (see output). A program planted there under the name of a common command runs as root the next time root types that command." "$E_FIXOWN"
elif [ -s "$TMP/l" ]; then
  result MEDIUM "A search path used by root contains the current directory or an empty element: $(oneline "$TMP/l"). Root then runs whatever program of that name sits in the directory root happens to be in." \
"Use absolute system directories only, for example:
+ PATH=/usr/sbin:/usr/bin"
else
  result PASS "Every directory on the search paths configured for root can only be changed by root, and none is relative." ""
fi

begin ESC-033 "$CAT" "Log rotation works in protected directories"
if [ -f /etc/logadm.conf ]; then
  cmd 'grep -v "^#" /etc/logadm.conf | abspaths | parents | lsl | risky | grep -v " /var/lp"'
  if [ -s "$O" ]; then
    result LOW "logadm runs as root from cron and rotates logs, or runs commands, in $(olines) location(s) that a non-root user can modify (see output). The owner of such a directory can replace a log with a link to another file and have root truncate, move or re-own it. The print spooler's own directories under /var/lp, which belong to the lp account on every system, are left out." \
"Where the directory does not have to belong to the service account, give it to root and let the service write through group permission:
$ chown root <directory>"
  else
    result PASS "Every log file, directory and command in /etc/logadm.conf sits in a location only root can change." ""
  fi
else
  result SKIP "/etc/logadm.conf does not exist." ""
fi

begin ESC-034 "$CAT" "Module search paths of Perl and Python"
# Python is started with -B so that it cannot write compiled (.pyc) files; a
# Python too old to know -B fails and is simply not examined.
cmd 'for p in /usr/bin/perl /usr/perl5/bin/perl /usr/local/bin/perl; do [ -x $p ] && $p -e '\''print join("\n", @INC), "\n"'\'' 2>/dev/null; done; for p in /usr/bin/python /usr/bin/python2 /usr/bin/python3 /usr/local/bin/python3; do [ -x $p ] && $p -B -E -c '\''import sys; print("\n".join(sys.path))'\'' 2>/dev/null; done' 120
if [ ! -s "$O" ]; then
  result PASS "No Perl or Python interpreter was found in the standard locations (or none could report its search path)." ""
else
  e_dot=$(grep -c '^\.$' "$O")
  cmd "( $C_CMD ) | grep '^/' | sort -u | parents | lsl | risky" 180
  if [ -s "$O" ]; then
    result HIGH "$(olines) directory(ies) from which Perl or Python load modules can be modified by a non-root user (see second output). Root runs many Perl and Python scripts (package tools, cron jobs, service methods); a module planted in such a directory is loaded and run as root." "$E_FIXOWN"
  elif [ "$e_dot" -gt 0 ]; then
    result LOW "Perl searches the current directory ('.') for modules, as every Perl before 5.26 does. A root-run Perl script started in a directory another user can write to, such as /tmp, may load a module planted there (CVE-2016-1238)." \
"Do not run Perl scripts as root from shared directories; have root's scripts change to a safe directory first. A current Perl (5.26 or later) no longer searches '.'."
  else
    result PASS "Every directory on the Perl and Python module search paths, and each parent directory, can only be changed by root." ""
  fi
fi

begin ESC-040 "$CAT" "Programs started by SMF services are protected"
cmd 'svcs -aH -o fmri | xargs svcprop -p start/exec -p stop/exec -p refresh/exec -p inetd_start/exec 2>/dev/null | nawk '\''{ p = $3; gsub(/[\\"]/, "", p); if (p ~ /^\//) print p }'\'' | sort -u | parents | lsl | risky' 300
if [ -s "$O" ]; then
  result HIGH "$(olines) program(s) that SMF starts for a service (start, stop, refresh or inetd methods), or directories leading to them, can be modified by a non-root user (see output). Most services start as root, so changing the program gives root at the next restart or boot." "$E_FIXOWN"
else
  result PASS "The method program of every SMF service, and each of its parent directories, can only be changed by root." ""
fi

begin ESC-041 "$CAT" "SMF repository, manifests, inittab and inetd configuration are protected"
cmd 'printf "%s\n" /etc/svc/repository.db /etc/svc/manifest /etc/svc/profile /lib/svc/manifest /var/svc/manifest /var/svc/profile /lib/svc/method /lib/svc/bin /etc/inittab /etc/inet/inetd.conf | parents | lsl | risky'
e_a=$(olines)
cmd 'grep -v "^#" /etc/inittab /etc/inet/inetd.conf 2>/dev/null | sed "s/^[^:]*://" | abspaths | parents | lsl | risky'
e_b=$(olines)
cmd 'ls -l /etc/svc/repository.db'
if [ "$e_a" -gt 0 ] || [ "$e_b" -gt 0 ]; then
  result HIGH "The service configuration ($e_a path(s)) or a program started from /etc/inittab or inetd.conf ($e_b path(s)) can be modified by a non-root user (see output). These define what runs as root at boot." "$E_FIXOWN"
elif nawk '$1 ~ /^-/ && substr($1,5,6) != "------"' "$O" | grep . >/dev/null; then
  result MEDIUM "The SMF repository /etc/svc/repository.db is readable by users other than root. Service properties can hold passwords and keys." \
"$ chmod 600 /etc/svc/repository.db"
else
  result PASS "The SMF repository, manifest and profile directories, /etc/inittab, inetd.conf and the programs they start can only be changed by root." ""
fi

begin ESC-050 "$CAT" "Shared library directories and linker environment"
cmd '( printf "%s\n" /lib /lib/64 /lib/secure /usr/lib /usr/lib/64 /usr/lib/secure /usr/lib/security /etc/lib /var/ld /var/ld/ld.config /var/ld/64/ld.config /usr/local/lib /usr/sfw/lib /usr/gnu/lib /opt/csw/lib; crle 2>/dev/null | egrep "Path|Trusted" | abspaths; crle -64 2>/dev/null | egrep "Path|Trusted" | abspaths ) | parents | lsl | risky'
e_a=$(olines)
cp "$O" "$TMP/l"
cmd "egrep \"LD_(PRELOAD|LIBRARY_PATH|AUDIT|CONFIG|RUN_PATH)[_0-9]*=\" /etc/profile /etc/.login /etc/default/login /etc/default/su /etc/default/cron $E_RH/.profile $E_RH/.bashrc $E_RH/.kshrc 2>/dev/null | grep -v \":[[:space:]]*#\""
if [ "$e_a" -gt 0 ]; then
  result HIGH "$e_a directory(ies) that the runtime linker searches for shared libraries can be modified by a non-root user: $(nawk '{ print $NF }' "$TMP/l" > "$TMP/l2"; oneline "$TMP/l2"). A library planted there is loaded into privileged programs, including setuid ones." "$E_FIXOWN"
elif [ -s "$O" ]; then
  result MEDIUM "A system-wide start-up file sets a runtime linker variable (LD_PRELOAD, LD_LIBRARY_PATH or similar; see output). Every login shell, or root's shell, then loads libraries from a non-default place, which is both a persistence technique and a path to root if that place is writable." \
"Remove the setting. Record a needed library path in the program itself (link with -R) or in a wrapper script for that one program."
else
  result PASS "The library directories searched by the runtime linker can only be changed by root, and no system-wide start-up file sets an LD_* variable." ""
fi

if [ "$DEEP" -eq 1 ] && [ "$MYUID" = "0" ] && [ -s "$SCAN" ]; then
  begin ESC-051 "$CAT" "Setuid programs: writable files, shells and scripts"
  cmd "suid_files | nawk 'substr(\$3,6,1) == \"w\" || substr(\$3,9,1) == \"w\"'"
  e_a=$(olines)
  cmd "suid_files | nawk '{ n = split(\$11, a, \"/\"); if (a[n] ~ /^(sh|ksh|ksh93|bash|csh|tcsh|zsh|jsh|pfsh|perl|python[0-9.]*|ruby|tclsh|expect|vi|vim|view|ed|more|less|find|awk|nawk|gawk|env|xargs|tar|gtar|cpio|cp|mv|dd|tee|chmod|chown|nmap|gdb|mdb|truss|dtrace)\$/) print }'"
  e_b=$(olines)
  cmd "suid_files | nawk '{ print \$11 }' | xargs file 2>/dev/null | egrep -i 'script|commands text'" 600
  e_c=$(olines)
  if [ "$e_a" -gt 0 ] || [ "$e_b" -gt 0 ]; then
    result HIGH "$e_a setuid/setgid file(s) are writable by group or others, and $e_b are copies of a shell, interpreter, editor or file tool (see output). The first can be overwritten with any program and keep their privilege; the second give the file owner's identity to whoever runs them. Neither occurs on a clean system." \
"Investigate where each file came from before changing it, then remove the privilege bits:
$ chmod ug-s <file>"
  elif [ "$e_c" -gt 0 ]; then
    result MEDIUM "$e_c setuid/setgid file(s) are scripts (see output). Solaris honours the setuid bit on scripts; interpreters were not written to run with privilege, and environment variables, start-up files and argument handling regularly give a way out to a shell." \
"Replace the script with a rights profile entry for the command it runs, and remove the bit:
$ chmod ug-s <file>"
  else
    result PASS "No setuid/setgid file is writable by group or others, is a shell, interpreter or editor, or is a script." ""
  fi

  begin ESC-052 "$CAT" "Setuid programs that no package delivered"
  E_ZP=$(zoneadm list -cp 2>/dev/null | nawk -F: '$2 != "global" && $4 != "" { printf "%s%s/", (n++ ? "|" : ""), $4 }')
  if [ -z "$E_ZP" ]; then E_ZP="/nonexistent/"; fi
  if [ "$SOL" -eq 10 ] && [ "$ILLUMOS" -eq 0 ]; then
    cmd "suid_files | nawk '{ print \$11 }' | egrep -v '^($E_ZP)' | sort > $TMP/su1; nawk '(\$2 ~ /^[fev]\$/ && \$4 ~ /^[2-6][0-7][0-7][0-7]\$/) || \$2 == "l" { sub(/=.*/, "", \$1); print \$1 }' /var/sadm/install/contents | sort -u > $TMP/su2; comm -23 $TMP/su1 $TMP/su2" 600
  else
    cmd "suid_files | nawk '{ print \$11 }' | egrep -v '^($E_ZP)|^/media/\.hal-mtab-lock\$' | sort > $TMP/su1; find /var/pkg/publisher/*/pkg -type f 2>/dev/null | xargs egrep -h '^hardlink |^file .*mode=0*[2-6][0-7][0-7][0-7]' 2>/dev/null | sed -n 's/.* path=\\([^ ]*\\).*/\\/\\1/p' | sort -u > $TMP/su2; comm -23 $TMP/su1 $TMP/su2" 1200
  fi
  if [ ! -s "$TMP/su2" ]; then
    result SKIP "The package database could not be read, so setuid files could not be compared with what packages deliver." ""
  elif [ -s "$O" ]; then
    result MEDIUM "$(olines) setuid/setgid file(s) are not recorded as setuid or setgid in the package database (see output; hard links to packaged files and files inside zone roots are left out). They were added by hand or by third-party installers, or had the bit set after installation. Each one is an unreviewed way to run code with another identity." \
"Confirm what installed each file. Remove the privilege bits from any that do not need them:
$ chmod ug-s <file>"
  else
    result PASS "Every setuid/setgid file on local filesystems is recorded with that mode in the package database." ""
  fi

  E_ELF=""
  for e_p in /usr/bin/elfdump /usr/ccs/bin/elfdump; do
    if [ -x "$e_p" ]; then E_ELF=$e_p; break; fi
  done
  begin ESC-053 "$CAT" "Setuid programs: library search paths (RPATH / RUNPATH)"
  if [ -z "$E_ELF" ]; then
    result SKIP "elfdump is not installed, so the library search paths recorded in setuid programs could not be read." ""
  else
    cmd "suid_files | nawk '{ print \$11 }' | while read f; do $E_ELF -d \"\$f\" 2>/dev/null | nawk -v f=\"\$f\" '\$2 == \"RPATH\" || \$2 == \"RUNPATH\" { print f \": \" \$NF }'; done | sort -u > $TMP/rp; nawk '{ n = split(\$NF, d, \":\"); for (i = 1; i <= n; i++) if (d[i] !~ /^[\\/\$]/) { print; break } }' $TMP/rp" 900
    e_a=$(olines)
    cmd "nawk '{ print \$NF }' $TMP/rp | tr ':' '\\012' | grep '^/' | sort -u | parents | lsl | risky"
    if [ "$e_a" -gt 0 ] || [ -s "$O" ]; then
      result HIGH "Setuid/setgid programs search for shared libraries in unsafe places: $e_a program(s) have a relative or empty search path element (first output), and $(olines) search directory(ies) can be modified by a non-root user (second output). A library planted there runs with the program's privilege." \
"Rebuild the program with a search path of root-owned absolute directories, or remove the setuid bit. Fix the directory ownership:
$ chown root <directory>; chmod go-w <directory>"
    else
      result PASS "The library search paths recorded in setuid/setgid programs are absolute and point to directories only root can change." ""
    fi
  fi
fi

begin ESC-060 "$CAT" "Raw disk and kernel memory devices"
cmd 'ls -lL /dev/mem /dev/kmem /dev/allkmem /dev/dsk /dev/rdsk /dev/md/dsk /dev/md/rdsk 2>/dev/null | nawk '\''$1 ~ /^[bc]/ { print $1, $3, $4 }'\'' | sort | uniq -c'
if [ ! -s "$O" ]; then
  result SKIP "No disk or memory device nodes are visible here (normal inside a non-global zone)." ""
elif nawk 'substr($2,8,2) != "--"' "$O" | grep . >/dev/null; then
  result HIGH "Some disk or kernel memory devices are readable or writable by every user (see the modes in the output). Reading a raw disk bypasses all file permissions, including those on /etc/shadow; writing to it gives root." \
"Device permissions come from /etc/minor_perm. Restore the defaults (0640 root:sys for disks, 0640 root:sys for mem/kmem) and find out what changed them:
$ grep -v '^#' /etc/minor_perm"
else
  result PASS "Disk and kernel memory devices are not accessible to other users. Members of the owning group (see output, normally sys) can still read raw disks; ESC-061 lists them." ""
fi

begin ESC-061 "$CAT" "Regular accounts in system groups"
cmd 'nawk -F: '\''FNR == NR { if ($1 ~ /^(sys|bin|adm|uucp|daemon|lp|tty|mail)$/) { g[$3] = $1; m[$1] = $4 } next } $3 >= 100 && $3 != 60001 && $3 != 60002 && $3 != 65534 { r[$1] = 1; if ($4 in g) print "group " g[$4] " (primary group): " $1 } END { for (n in m) { k = split(m[n], a, ","); for (i = 1; i <= k; i++) if (a[i] in r) print "group " n ": " a[i] } }'\'' /etc/group /etc/passwd'
if grep '^group sys' "$O" >/dev/null; then
  result MEDIUM "Regular accounts are members of system groups (see output), including group sys. Group sys can read the raw disk devices, and with them every file on the system regardless of permissions, and owns much of /etc and /var/adm." \
"Remove the accounts from the group (list the groups the account should keep):
$ usermod -G <other-groups> <account>"
elif [ -s "$O" ]; then
  result LOW "Regular accounts are members of system groups (see output). These groups own system files, logs, printer and terminal devices, so membership gives access that ordinary file permissions were meant to prevent." \
"Remove the accounts from the group (list the groups the account should keep):
$ usermod -G <other-groups> <account>"
else
  result PASS "No regular account belongs to the sys, bin, adm, uucp, daemon, lp, tty or mail groups." ""
fi

if [ "$ZONE" = "global" ] && have zoneadm && [ -n "$(zoneadm list -cp 2>/dev/null | nawk -F: '$2 != "global" && $4 != ""')" ]; then
  begin ESC-070 "$CAT" "Zone root directories are closed to global-zone users"
  cmd 'zoneadm list -cp | nawk -F: '\''$2 != "global" && $4 != "" { print $4 }'\'' | lsl'
  if nawk '$3 != "root" || substr($1,5,6) != "------"' "$O" | grep . >/dev/null; then
    result HIGH "A zone path is accessible to users other than root (see output; it must be mode 700). The administrator of that zone can create a setuid-root program inside it, and an unprivileged user in the global zone can then run it through the zone path and become root in the global zone." \
"$ chmod 700 <zonepath>
$ chown root <zonepath>"
  else
    result PASS "Every zone path is owned by root with mode 700, so global-zone users cannot reach files inside the zones." ""
  fi
fi

begin ESC-080 "$CAT" "Kernel modules and kernel configuration are protected"
cmd 'printf "%s\n" /kernel /usr/kernel /platform /boot /etc/system /etc/system.d /etc/name_to_major /etc/driver_aliases /etc/driver_classes /etc/minor_perm /etc/security/device_policy /etc/security/extra_privs /etc/devlink.tab /etc/path_to_inst | parents | lsl | risky; grep -v "^\*" /etc/system 2>/dev/null | grep -i moddir | abspaths | parents | lsl | risky'
e_a=$(olines)
cmd 'find /kernel /usr/kernel /platform -xdev \( -type f -o -type d \) \( ! -user root -o -perm -0002 -o -perm -0020 \) -exec ls -ld {} \; 2>/dev/null | risky' 600
if [ "$e_a" -gt 0 ] || [ -s "$O" ]; then
  result HIGH "Kernel configuration files or directories ($e_a path(s)) or kernel modules ($(olines) path(s)) can be modified by a non-root user (see output). A changed module or /etc/system entry runs in the kernel at the next boot or module load." "$E_FIXOWN"
else
  result PASS "The kernel module directories, /etc/system and the driver configuration files can only be changed by root." ""
fi

begin ESC-090 "$CAT" "Shell history files"
if need_root; then
  cmd 'local_homes | while read d; do ls -ld "$d"/.sh_history "$d"/.bash_history "$d"/.history "$d"/.zsh_history "$d"/.mysql_history "$d"/.psql_history "$d"/.python_history "$d"/.viminfo 2>/dev/null; done | go_read'
  e_a=$(olines)
  cmd 'local_homes | while read d; do for h in .sh_history .bash_history .history .zsh_history; do [ -f "$d/$h" ] && egrep -c -i "(passw(or)?d|pwd|secret|token)[a-z_]*=[^ ]|sshpass|mysql .*-p[^ ]|sqlplus +[^ /]+/[^ @]|--pass(word)?[= ]|curl .*(-u|--user) +[^ ]+:[^ ]|PGPASSWORD|ldap(search|modify|add) .*-w +[^ ]" "$d/$h" /dev/null; done; done | grep -v ":0$"'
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
  cmd 'local_homes | while read d; do ls -ld "$d"/.pgpass "$d"/.my.cnf "$d"/.mylogin.cnf "$d"/.git-credentials "$d"/.aws/credentials "$d"/.azure/accessTokens.json "$d"/.docker/config.json "$d"/.smbcredentials "$d"/.s3cfg "$d"/.boto "$d"/.wgetrc "$d"/.curlrc "$d"/.ldaprc "$d"/.pypirc "$d"/.npmrc "$d"/.vnc/passwd "$d"/.ssh/id_rsa "$d"/.ssh/id_dsa "$d"/.ssh/id_ecdsa "$d"/.ssh/id_ed25519 2>/dev/null; done'
  go_read < "$O" > "$TMP/l"
  if [ -s "$TMP/l" ]; then
    result HIGH "Credential files readable by other users: $(nawk '{ print $NF }' "$TMP/l" > "$TMP/l2"; oneline "$TMP/l2"). Any local user can copy the key or password and act as that account here and on every system that trusts it." \
"Make the file private and treat the credential as exposed (replace the key or change the password):
$ chmod 600 <file>"
  elif [ -s "$O" ]; then
    result INFO "$(olines) credential file(s) exist in home directories (SSH private keys, database, cloud or tool passwords), all readable by their owner only. Each one lets whoever takes over that account move on to other accounts or systems; confirm they are still needed and that private keys have a passphrase." ""
  else
    result PASS "No SSH private keys or stored tool credentials were found in local home directories." ""
  fi
fi

begin ESC-092 "$CAT" "Installation files that contain password hashes"
cmd 'for f in /etc/sysidcfg /sysidcfg /a/etc/sysidcfg /etc/svc/profile/site/*.xml /etc/svc/profile/sysconfig/*.xml; do [ -f "$f" ] && egrep -c -i "root_password|name=.password." "$f" /dev/null; done | grep -v ":0$"'
if [ -s "$O" ]; then
  sed 's/:[0-9]*$//' "$O" > "$TMP/l2"
  cmd "ls -l $(tr '\012' ' ' < "$TMP/l2")"
  if go_read < "$O" | grep . >/dev/null; then
    result MEDIUM "Unattended-installation files that contain account password hashes are readable by other users (see output). A hash can be cracked offline, and installation passwords are often reused across many hosts." \
"Remove the file once the installation is complete, or restrict it:
$ chmod 400 <file>"
  else
    result INFO "Unattended-installation files containing account password hashes remain on the system, readable by root only (see output). They are no longer needed after installation; the same password is often used on every host built from that profile." ""
  fi
else
  result PASS "No leftover installation file (sysidcfg, system configuration profile) containing a password was found." ""
fi

begin ESC-093 "$CAT" "Passwords in world-readable configuration files"
cmd 'find /etc /usr/local/etc -xdev -type f -perm -0004 -size -400 ! -name "openssl.cnf*" 2>/dev/null | xargs egrep -c -i "^[^#]*(password|passwd|secret)[a-z_]*[[:space:]]*=[[:space:]]*[^[:space:]]" /dev/null 2>/dev/null | grep -v ":0$"' 600
if [ -s "$O" ]; then
  result LOW "$(olines) world-readable file(s) under /etc contain what looks like a password or secret assignment (see output: file and number of matching lines; the values are deliberately not shown). Some will be harmless settings; any that hold a real credential expose it to every local user." \
"Review each file. Where it holds a real secret, restrict it to the account that needs it:
$ chmod 600 <file>"
else
  result PASS "No world-readable file under /etc or /usr/local/etc contains a password-style assignment." ""
fi

begin ESC-094 "$CAT" "System credential stores"
cmd 'ls -ldL /etc/krb5/krb5.keytab /etc/krb5/kadm5.keytab /var/ldap/ldap_client_cred /etc/inet/secret /etc/inet/secret/ike.preshared /etc/inet/secret/ipseckeys /etc/ppp/pap-secrets /etc/ppp/chap-secrets /var/smb/smbpasswd /etc/sfw/private/smbpasswd /etc/inet/ntp.keys /etc/security/passhistory 2>/dev/null'
nawk '$1 ~ /^[-d]/ && ($3 != "root" || substr($1,5,6) != "------") { print $NF }' "$O" > "$TMP/l"
if [ -s "$TMP/l" ]; then
  result HIGH "System files that hold keys or password material are accessible to users other than root: $(oneline "$TMP/l"). Kerberos keytabs, the LDAP proxy credential, IPsec/IKE keys, PPP secrets and the password history all let a local user impersonate the host or recover passwords." \
"$ chown root <file>
$ chmod 600 <file>"
elif [ -s "$O" ]; then
  result PASS "The system credential stores present on this host are owned by root and closed to other users." ""
else
  result PASS "None of the checked system credential stores (Kerberos keytab, LDAP client credential, IPsec keys, PPP secrets) exist on this host." ""
fi

begin ESC-095 "$CAT" "Access control lists on password and key files"
if need_root; then
  cmd 'for f in /etc/shadow /etc/security/passhistory /etc/sudoers /usr/local/etc/sudoers /etc/svc/repository.db /etc/krb5/krb5.keytab /var/ldap/ldap_client_cred /etc/inet/secret/ike.preshared /etc/inet/secret/ipseckeys /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_dsa_key /etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_ed25519_key '"$E_RH"'/.ssh/id_rsa '"$E_RH"'/.ssh/id_dsa '"$E_RH"'/.ssh/id_ecdsa '"$E_RH"'/.ssh/id_ed25519; do [ -f "$f" ] && w=`acl_who r "$f"` && [ -n "$w" ] && echo "$f: readable through its ACL by $w"; done'
  if [ -s "$O" ]; then
    result HIGH "$(olines) file(s) holding password hashes or private keys carry an access control list that lets other users or groups read them (see output). The ordinary permission bits look correct, so this is easy to overlook; 'ls -l' shows only a '+' after the mode." \
"Remove the extra entries. On ZFS, strip the ACL back to the permission bits; on UFS, delete it:
$ chmod A- <file>
$ setfacl -d user:<name> <file>"
  else
    result PASS "No access control list gives other users or groups read access to the shadow file, the SMF repository, host keys or other key files." ""
  fi
fi

begin ESC-096 "$CAT" "Shared terminal sessions of root (screen, tmux)"
if need_root; then
  cmd 'ls -ldL /tmp/tmux-0 /tmp/tmux-0/* /tmp/screens/S-root /tmp/screens/S-root/* /tmp/uscreens/S-root /tmp/uscreens/S-root/* /var/run/screen/S-root /var/run/screen/S-root/* '"$E_RH"'/.screen '"$E_RH"'/.screen/* 2>/dev/null'
  nawk '$3 != "root" || ($1 ~ /^d/ && substr($1,5,6) != "------") { print $NF }' "$O" > "$TMP/l"
  if [ -s "$TMP/l" ]; then
    result HIGH "A screen or tmux session of root is reachable by other users: $(oneline "$TMP/l"). Whoever can open the session socket can attach to root's terminal and type commands as root." \
"Close the session, or restrict it:
$ chmod 700 <directory>
$ chmod 600 <socket>"
  elif [ -s "$O" ]; then
    result INFO "root has $(nawk '$1 !~ /^d/' "$O" | nawk 'END { print NR }') detached screen or tmux session(s), reachable by root only. A session left open stays usable by anyone who later gains root's terminal; close sessions that are no longer needed." ""
  else
    result PASS "root has no screen or tmux session sockets." ""
  fi
fi

begin ESC-101 "$CAT" "Setuid programs allowed on user-writable filesystems"
cmd 'nawk '\''($2 == "/tmp" || $2 == "/var/tmp" || $2 ~ /^\/(export\/)?home/) && $3 != "autofs" && $4 !~ /(^|,)nosuid/ { print $2, $3, $4 }'\'' /etc/mnttab'
if [ -s "$O" ]; then
  result LOW "Filesystems that ordinary users write to are mounted without nosuid: $(nawk '{ print $1 }' "$O" > "$TMP/l"; oneline "$TMP/l"). Setuid files placed there are honoured, which is what makes several attacks work: a setuid file written through a root-enabled NFS export or from a zone, or one restored from an archive, becomes usable." \
"Add nosuid to the mount options. For /tmp, in /etc/vfstab:
+ swap - /tmp tmpfs - yes nosuid
For a ZFS home filesystem:
$ zfs set setuid=off <dataset>"
else
  result PASS "/tmp and home filesystems that are separate mounts are mounted nosuid (or are not separate filesystems)." ""
fi

begin ESC-110 "$CAT" "Tools that help an intruder"
cmd 'for t in gdb dbx nc netcat ncat nmap socat wget curl tcpdump expect; do for d in /usr/bin /usr/sbin /usr/sfw/bin /usr/local/bin /opt/csw/bin /usr/gnu/bin; do [ -x $d/$t ] && echo $d/$t; done; done'
if [ -s "$O" ]; then
  result INFO "Debuggers, network tools and download clients present: $(oneline "$O"). None is a weakness in itself, but each makes it easier to bring in or build an exploit after a first foothold. On a hardened production host, remove the ones nobody needs. (Compilers are covered by PKG-003.)" ""
else
  result INFO "None of the checked debuggers, network tools or download clients is installed in the standard directories." ""
fi

# ===========================================================================
# NETWORK
# ===========================================================================
CAT="Network"

begin NET-001 "$CAT" "IP forwarding and routing"
cmd 'routeadm -p | egrep "forwarding|routing"'
n_fwd=$(nawk '$1 ~ /forwarding/ && /current=enabled/ { print $1 }' "$O" > "$TMP/l"; oneline "$TMP/l")
if { [ ! -s "$O" ] || [ $RC -gt 1 ]; } && [ "$SOL" -eq 10 ] && [ "$MYUID" = "0" ]; then
  # Early Solaris 10 updates have no "routeadm -p"; read the kernel directly.
  cmd 'for p in ip_forwarding ip6_forwarding; do printf "%s current=" "$p"; ndd -get /dev/ip "$p"; done | sed -e "s/current=1/current=enabled/" -e "s/current=0/current=disabled/"'
  n_fwd=$(nawk '$1 ~ /forwarding/ && /current=enabled/ { print $1 }' "$O" > "$TMP/l"; oneline "$TMP/l")
fi
if [ ! -s "$O" ] || [ $RC -gt 1 ]; then
  result SKIP "routeadm did not return forwarding settings." ""
elif [ -n "$n_fwd" ]; then
  if [ "$SOL" -eq 11 ]; then
    n_fix="$ ipadm set-prop -p forwarding=off ipv4
$ ipadm set-prop -p forwarding=off ipv6"
  else
    n_fix="$ routeadm -d ipv4-forwarding -d ipv6-forwarding
$ routeadm -u"
  fi
  result MEDIUM "IP forwarding is enabled ($n_fwd): the host routes packets between its interfaces and can be used to bypass network segmentation. This is expected only on routers, firewalls and some hosts that route for zones or LDoms." \
"If this host is not meant to route:
$n_fix"
else
  result PASS "IP forwarding is disabled." ""
fi

# net_param ID ndd-device ndd-name ipadm-proto ipadm-name want(eq:N|ge:N) SEVERITY "why"
net_param() {
  n_id=$1; n_dev=$2; n_n10=$3; n_p11=$4; n_n11=$5; n_want=$6; n_sev=$7; n_why=$8
  n_op=${n_want%%:*}; n_val=${n_want##*:}
  if [ "$SOL" -eq 11 ]; then
    begin "$n_id" "$CAT" "Network parameter $n_n11 ($n_p11)"
    cmd "ipadm show-prop -p $n_n11 -co current $n_p11"
    n_raw=$(sed -n '1p' "$O")
    case "$n_raw" in
      on|off|[0-9]*) ;;
      *)
        case "$n_n11" in
          _*) ;;
          *) n_n11="_$n_n11"
             cmd "ipadm show-prop -p $n_n11 -co current $n_p11"
             n_raw=$(sed -n '1p' "$O") ;;
        esac ;;
    esac
    n_set=$n_val
    case "$n_raw" in
      on) n_cur=1; if [ "$n_val" = "0" ]; then n_set=off; else n_set=on; fi ;;
      off) n_cur=0; if [ "$n_val" = "0" ]; then n_set=off; else n_set=on; fi ;;
      *) n_cur=$n_raw ;;
    esac
    n_fix="Applies immediately and persists across reboots:
$ ipadm set-prop -p $n_n11=$n_set $n_p11"
  else
    begin "$n_id" "$CAT" "Network parameter $n_n10"
    if [ "$MYUID" != "0" ]; then
      result SKIP "Reading ndd parameters needs root privileges." ""
      return
    fi
    cmd "ndd -get /dev/$n_dev $n_n10"
    n_raw=$(sed -n '1p' "$O"); n_cur=$n_raw
    n_fix="Applies immediately:
$ ndd -set /dev/$n_dev $n_n10 $n_val
ndd settings are lost at reboot. Make it persistent by adding the same command to a boot-time script or SMF service (for example /etc/init.d/nddconfig linked into /etc/rc2.d)."
    if [ "$n_n10" = "tcp_strong_iss" ]; then
      n_fix="Edit /etc/default/inetinit (used at boot) and set:
+ TCP_STRONG_ISS=2
To apply without a reboot:
$ ndd -set /dev/tcp tcp_strong_iss 2"
    fi
  fi
  if ! isnum "$n_cur"; then
    result SKIP "The parameter could not be read on this release (it may have been renamed or removed)." ""
    return
  fi
  n_ok=0
  if [ "$n_op" = "eq" ] && [ "$n_cur" -eq "$n_val" ]; then n_ok=1; fi
  if [ "$n_op" = "ge" ] && [ "$n_cur" -ge "$n_val" ]; then n_ok=1; fi
  if [ $n_ok -eq 1 ]; then
    result PASS "Current value is '$n_raw', as recommended. $n_why" ""
  else
    if [ "$n_op" = "ge" ]; then n_rec="$n_val or higher"; else n_rec="$n_val"; fi
    result "$n_sev" "Current value is '$n_raw'; recommended is $n_rec. $n_why" "$n_fix"
  fi
}

net_param NET-101 ip ip_forward_src_routed ipv4 _forward_src_routed eq:0 MEDIUM "Source-routed packets let the sender dictate the path and can be used to reach networks the host would not otherwise forward to."
net_param NET-102 ip ip6_forward_src_routed ipv6 _forward_src_routed eq:0 MEDIUM "IPv6 source routing (routing header type 0) allows traffic amplification and filter bypass."
net_param NET-103 ip ip_forward_directed_broadcasts ip _forward_directed_broadcasts eq:0 MEDIUM "Forwarding directed broadcasts lets the host be used as an amplifier in smurf-style denial-of-service attacks."
net_param NET-104 ip ip_respond_to_echo_broadcast ip _respond_to_echo_broadcast eq:0 LOW "Answering broadcast pings aids network mapping and amplification attacks."
net_param NET-105 ip ip_respond_to_timestamp ip _respond_to_timestamp eq:0 LOW "ICMP timestamp replies reveal the system clock, which helps attacks on time-based protocols."
net_param NET-106 ip ip_respond_to_timestamp_broadcast ip _respond_to_timestamp_broadcast eq:0 LOW "Answering broadcast timestamp requests aids network mapping and amplification."
net_param NET-107 ip ip_respond_to_address_mask_broadcast ip _respond_to_address_mask_broadcast eq:0 LOW "Address-mask replies disclose the subnet layout."
net_param NET-108 ip ip_ignore_redirect ipv4 _ignore_redirect eq:1 MEDIUM "Accepting ICMP redirects lets a host on the local network rewrite this system's routing table and intercept traffic."
net_param NET-109 ip ip6_ignore_redirect ipv6 _ignore_redirect eq:1 MEDIUM "Accepting ICMPv6 redirects lets a host on the local link rewrite this system's routing table and intercept traffic."
net_param NET-110 ip ip_send_redirects ipv4 send_redirects eq:0 LOW "Only routers need to send ICMP redirects; sending them discloses routing information."
if [ "$SOL" -eq 11 ]; then
  begin NET-111 "$CAT" "Strict multihoming (hostmodel)"
  cmd 'ipadm show-prop -p hostmodel -co current ipv4; ipadm show-prop -p hostmodel -co current ipv6'
  if grep -v strong "$O" | grep . >/dev/null; then
    result LOW "hostmodel is not 'strong' for IPv4 and/or IPv6. On a host with several interfaces, packets are accepted on one interface for an address that belongs to another, which weakens network separation. Not relevant on single-homed hosts." \
"On multihomed hosts (test first - asymmetric routing setups and some cluster/IPMP configurations rely on the weak model):
$ ipadm set-prop -p hostmodel=strong ipv4
$ ipadm set-prop -p hostmodel=strong ipv6"
  else
    result PASS "hostmodel is 'strong' for IPv4 and IPv6." ""
  fi
else
  net_param NET-111 ip ip_strict_dst_multihoming ipv4 _strict_dst_multihoming eq:1 LOW "On a multihomed host, packets arriving on one interface for an address of another interface should be dropped to preserve network separation."
  net_param NET-119 ip ip6_strict_dst_multihoming ipv6 _strict_dst_multihoming eq:1 LOW "On a multihomed host, IPv6 packets arriving on one interface for an address of another interface should be dropped to preserve network separation."
fi
net_param NET-112 tcp tcp_rev_src_routes tcp _rev_src_routes eq:0 MEDIUM "Reversing source routes on TCP connections lets an attacker spoof a trusted address and still receive the replies."
net_param NET-113 tcp tcp_conn_req_max_q0 tcp _conn_req_max_q0 ge:4096 LOW "A larger queue of half-open connections makes SYN-flood denial of service harder."
net_param NET-114 tcp tcp_conn_req_max_q tcp _conn_req_max_q ge:1024 LOW "A larger queue of completed connections awaiting accept() makes connection-exhaustion attacks harder."
net_param NET-115 tcp tcp_strong_iss tcp _strong_iss eq:2 MEDIUM "Value 2 selects RFC 1948 initial sequence numbers; weaker settings make TCP sessions easier to spoof or hijack."

net_param NET-116 ip ip_respond_to_echo_multicast ipv4 _respond_to_echo_multicast eq:0 LOW "Answering multicast pings lets one packet enumerate every host on the segment and can be used for amplification."
net_param NET-117 ip ip6_respond_to_echo_multicast ipv6 _respond_to_echo_multicast eq:0 LOW "Answering IPv6 multicast pings lets one packet enumerate every host on the link."
net_param NET-118 ip ip6_send_redirects ipv6 send_redirects eq:0 LOW "Only routers need to send ICMPv6 redirects; sending them discloses routing information."

begin NET-033 "$CAT" "NFS filesystems mounted without nosuid"
cmd 'nawk '\''($3 == "nfs" || $3 == "nfs3" || $3 == "nfs4") && $4 !~ /nosuid/ && $1 !~ /:vold\(pid/ { print $1 " on " $2 " (" $4 ")" }'\'' /etc/mnttab'
if [ -s "$O" ]; then
  result MEDIUM "$(olines) NFS filesystem(s) are mounted without the nosuid option (see output). Anyone with root on the NFS server, or on any client allowed to write there as root, can place a setuid-root program on the share and run it here to become root." \
"Add nosuid to the mount options in /etc/vfstab or the automounter map, then remount at a convenient time:
$ mount -o remount,nosuid <mountpoint>"
else
  result PASS "No NFS filesystem is mounted without nosuid (or none is mounted)." ""
fi

begin NET-020 "$CAT" "Host firewall"
cmd 'svcs -H -o state,fmri svc:/network/ipfilter:default svc:/network/firewall:default'
n_fw=$(nawk '$1 == "online" { print $2 }' "$O" | sed -n '1p')
n_fwfix="Solaris 11.4 (PF): write a default-deny rule set in /etc/firewall/pf.conf, check it with 'pfctl -nf /etc/firewall/pf.conf', then:
$ svcadm enable svc:/network/firewall:default
Solaris 10 / 11.0-11.3 (IP Filter): write rules in /etc/ipf/ipf.conf, then:
$ svcadm enable svc:/network/ipfilter:default
Always keep a console session open while enabling a firewall so a rule mistake cannot lock you out."
if [ -z "$n_fw" ]; then
  if [ "$ZONE" != "global" ]; then
    result LOW "No host firewall service is online in this zone. For shared-IP zones filtering is done in the global zone - confirm it is in place there." "$n_fwfix"
  else
    result MEDIUM "No host firewall (IP Filter or PF) is online. Every listening service is reachable from any network that can route to this host." "$n_fwfix"
  fi
elif [ "$MYUID" != "0" ]; then
  result PASS "Firewall service $n_fw is online. (The rule set was not inspected because that needs root.)" ""
else
  case "$n_fw" in
    *ipfilter*) cmd 'ipfstat -io'; n_rules=$(grep -v 'empty list' "$O" | nawk 'END{print NR}') ;;
    *) cmd 'pfctl -sr'; n_rules=$(olines) ;;
  esac
  if [ "$n_rules" -gt 0 ]; then
    result PASS "Firewall service $n_fw is online with $n_rules active rule(s). Review the rules in the output for a default-deny inbound policy." ""
  else
    result MEDIUM "Firewall service $n_fw is online but no rules are loaded, so nothing is filtered." "$n_fwfix"
  fi
fi

if [ "$S114" -eq 0 ]; then
  begin NET-021 "$CAT" "TCP wrappers for inetd services"
  cmd 'inetadm -p | grep tcp_wrappers; ls -l /etc/hosts.allow /etc/hosts.deny'
  if grep -i 'tcp_wrappers=TRUE' "$O" >/dev/null; then
    result PASS "TCP wrappers are enabled for inetd-managed services." ""
  else
    result LOW "TCP wrappers are not enabled for inetd services, so /etc/hosts.allow and /etc/hosts.deny are not applied to them." \
"Create /etc/hosts.allow (permitted networks) and /etc/hosts.deny ('ALL: ALL') first, then:
$ inetadm -M tcp_wrappers=TRUE"
  fi
fi

begin NET-030 "$CAT" "NFS exports"
cmd 'cat /etc/dfs/sharetab'
nawk '$3 == "nfs" {
  n = split($4, o, ","); bad = ""
  for (i = 1; i <= n; i++) {
    if (o[i] == "rw") bad = bad " read-write to every host;"
    if (o[i] == "anon=0") bad = bad " anonymous users mapped to root;"
    if (o[i] ~ /^root=/) bad = bad " root access granted to clients;"
  }
  if (bad != "") print $1 ":" bad
}' "$O" > "$TMP/l"
if [ ! -s "$O" ] || [ $RC -ne 0 ]; then
  result PASS "No filesystems are shared." ""
elif [ -s "$TMP/l" ]; then
  result MEDIUM "Risky NFS export options: $(oneline "$TMP/l") Unrestricted or root-enabled exports let any host that can reach this server read or alter the data." \
"Restrict each share to named clients and drop root/anon=0 unless essential. Solaris 11 (ZFS):
$ zfs set share.nfs.rw=@10.1.2.0/24 <dataset>
Solaris 10: edit the share options (zfs sharenfs property or /etc/dfs/dfstab), e.g. rw=client1:client2, then re-share."
else
  result INFO "$(olines) filesystem(s) are shared, all with client restrictions and without root access. Review the client lists in the output." ""
fi

begin NET-031 "$CAT" "SNMP default community strings"
cmd 'egrep -i "^[[:space:]]*(rocommunity|rwcommunity|rocommunity6|rwcommunity6|com2sec|read-community|write-community)" /etc/sma/snmp/snmpd.conf /etc/net-snmp/snmp/snmpd.conf /etc/snmp/conf/snmpd.conf 2>/dev/null | egrep -i "public|private"'
n_snmp=$(olines)
if [ "$n_snmp" -gt 0 ]; then
  cmd 'svcs -H -o state,fmri svc:/application/management/sma svc:/application/management/snmpdx svc:/application/management/net-snmp'
fi
if [ "$n_snmp" -gt 0 ] && ! grep '^online' "$O" >/dev/null; then
  result LOW "An SNMP agent configuration file contains the default community string 'public' or 'private', but no SNMP agent is currently running. It becomes a real exposure the moment the agent is enabled." \
"Replace the default community with a long random string restricted to the monitoring station (or configure SNMPv3) before the agent is ever enabled."
elif [ "$n_snmp" -gt 0 ]; then
  result MEDIUM "A running SNMP agent uses the default community string 'public' or 'private'. Anyone on the network can read (or with a write community, change) system information." \
"Replace the community with a long random string restricted to the monitoring station, or move to SNMPv3 with authentication, then restart the agent. Disable the agent if SNMP is not used:
$ svcadm disable svc:/application/management/net-snmp:default"
else
  result PASS "No default SNMP community strings found in the standard agent configuration files." ""
fi

begin NET-032 "$CAT" "SNMPv3 users with weak algorithms"
cmd 'for f in /etc/sma/snmp/snmpd.conf /etc/net-snmp/snmp/snmpd.conf /var/sma_snmp/snmpd.conf /var/net-snmp/snmpd.conf; do [ ! -f "$f" ] || nawk '\''tolower($1) == "createuser" { print FILENAME ": createUser " $2 " " $3 " [passphrase hidden] " $5 }'\'' "$f"; done'
if egrep -i ' (MD5|DES)( |$)' "$O" >/dev/null; then
  result LOW "SNMPv3 users are defined with MD5 authentication or DES privacy (see output). Both are obsolete; captured SNMPv3 traffic can be attacked offline to recover the passphrases." \
"Recreate each user with SHA authentication and AES privacy (stop the agent first, add the line to the persistent snmpd.conf, start the agent):
+ createUser <user> SHA <auth-passphrase> AES <priv-passphrase>"
else
  result PASS "No SNMPv3 user is defined with MD5 or DES." ""
fi

begin NET-040 "$CAT" "Listening TCP ports"
cmd 'netstat -an -f inet -P tcp | grep LISTEN; netstat -an -f inet6 -P tcp | grep LISTEN'
result INFO "$(olines) listening TCP socket(s). Every entry bound to *.port or a non-loopback address is reachable from the network; confirm each one is required." ""

# ===========================================================================
# SERVICES
# ===========================================================================
CAT="Services"

# svc_check ID "fmri [fmri...]" "Label" SEVERITY "why"
svc_check() {
  begin "$1" "$CAT" "$3 disabled"
  cmd "svcs -H -o state,fmri $2"
  s_on=$(nawk '$2 ~ /^svc:/ && $1 != "disabled" && $1 != "uninitialized" { print $2 " (" $1 ")" }' "$O" > "$TMP/l"; oneline "$TMP/l")
  if [ -n "$s_on" ]; then
    s_fix=$(nawk '$2 ~ /^svc:/ && $1 != "disabled" && $1 != "uninitialized" { print "$ svcadm disable " $2 }' "$O")
    # inetd services bound only to the loopback transports (ticlts, ticots,
    # ticotsord - what "netservices limited" sets) are not network-reachable.
    s_net=0; s_lo=""
    for s_f in $(nawk '$2 ~ /^svc:/ && $1 != "disabled" && $1 != "uninitialized" { print $2 }' "$O"); do
      s_p=$(inetadm -l "$s_f" 2>/dev/null | nawk -F'"' '$1 ~ /proto=/ { v = $2; gsub(/ticotsord|ticots|ticlts|,/, "", v); print (v == "" && $2 != "") ? "lo" : "net" }')
      if [ "$s_p" = "lo" ]; then s_lo="$s_lo $s_f"; else s_net=1; fi
    done
    if [ $s_net -eq 0 ] && [ -n "$s_lo" ]; then
      cmd "for f in$s_lo; do inetadm -l \$f | grep proto=; done"
      result LOW "Enabled, but only on the local loopback transport, so not reachable from the network: $s_on. Local users can still connect. $5" \
"Confirm nothing depends on it ('svcs -D <fmri>' lists dependents), then disable it:
$s_fix"
    else
      result "$4" "Enabled: $s_on. $5" \
"Confirm nothing depends on it ('svcs -D <fmri>' lists dependents), then disable it:
$s_fix"
    fi
  else
    result PASS "$3: not installed or disabled." ""
  fi
}

svc_check SVC-001 "svc:/network/telnet:default" "Telnet" HIGH "Telnet sends passwords and the whole session in clear text; use SSH instead."
svc_check SVC-002 "svc:/network/ftp:default" "FTP" MEDIUM "FTP sends passwords and data in clear text; use sftp/scp instead."
svc_check SVC-003 "svc:/network/login:rlogin svc:/network/shell:default svc:/network/rexec:default" "r-services (rlogin, rsh, rexec)" HIGH "The r-services authenticate by source address or clear-text password and are trivially abused; use SSH instead."
svc_check SVC-004 "svc:/network/tftp/udp6:default" "TFTP" MEDIUM "TFTP has no authentication; it is only needed on network boot/install servers."
svc_check SVC-005 "svc:/network/finger:default" "finger" LOW "finger discloses account names and login activity to anyone who asks."
svc_check SVC-006 "svc:/network/rpc/rex:default svc:/network/rpc/rstat:default svc:/network/rpc/rusers:default svc:/network/rpc/wall:default svc:/network/rpc/spray:default" "Legacy RPC services (rex, rstat, rusers, wall, spray)" MEDIUM "These unauthenticated RPC services disclose system and user information; rexd allows remote command execution."
svc_check SVC-007 "svc:/network/echo svc:/network/discard svc:/network/daytime svc:/network/chargen svc:/network/time" "inetd test services (echo, discard, daytime, chargen, time)" LOW "These diagnostic services have no production use and can be abused for traffic amplification."
svc_check SVC-008 "svc:/network/talk svc:/network/comsat" "talk and comsat" LOW "Legacy user-messaging services with no production use."
svc_check SVC-009 "svc:/network/nis/server svc:/network/nis/client" "NIS" MEDIUM "NIS distributes password hashes and maps without authentication or encryption; LDAP with TLS is the supported replacement."
svc_check SVC-010 "svc:/network/rpc/cde-ttdbserver svc:/network/rpc/cde-calendar-manager" "CDE RPC services (ToolTalk, calendar manager)" HIGH "These services have a long history of remotely exploitable vulnerabilities and are not needed on servers."
svc_check SVC-011 "svc:/application/graphical-login/cde-login svc:/application/graphical-login/gdm svc:/application/gdm2-login" "Graphical login" LOW "A graphical desktop adds a large amount of exposed software (X11, XDMCP); servers should be administered over SSH."
svc_check SVC-012 "svc:/system/webconsole svc:/application/management/webmin" "Web management consoles" LOW "Web administration consoles expose root-level management over HTTP(S) and are rarely patched."
svc_check SVC-013 "svc:/application/management/sma svc:/application/management/snmpdx svc:/application/management/net-snmp" "SNMP agents" LOW "SNMP v1/v2c is unauthenticated apart from a clear-text community string. Keep it only if monitoring requires it, restricted to the monitoring station."
svc_check SVC-014 "svc:/network/uucp" "UUCP" LOW "UUCP is obsolete and has no use on current networks."
svc_check SVC-015 "svc:/network/slp svc:/network/dns/multicast" "Service discovery (SLP, multicast DNS)" LOW "Discovery services advertise this host and its services to the local network."

svc_check SVC-016 "svc:/application/print/server svc:/application/print/ipp-listener svc:/application/print/rfc1179 svc:/application/cups/scheduler svc:/application/cups/in-lpd" "Print services" LOW "Print spoolers accept jobs from the network and have a long vulnerability history; they are not needed on hosts that do not print."
svc_check SVC-017 "svc:/system/filesystem/rmvolmgr svc:/system/filesystem/volfs svc:/network/rpc/smserver" "Removable media management" LOW "Automatic mounting of removable media lets anyone with physical access introduce files (including setuid programs unless mounted nosuid) and is not needed on servers."
svc_check SVC-018 "svc:/network/rarp svc:/network/rpc/bootparams" "Network boot services (rarp, bootparams)" LOW "These answer unauthenticated boot requests and are only needed on install/boot servers."
svc_check SVC-019 "svc:/network/smb/server svc:/network/samba svc:/network/wins" "SMB file sharing" LOW "SMB servers are a frequent attack target. Keep the service only where Windows file sharing is required, restricted by firewall to the client networks."

svc_check SVC-026 "svc:/network/rpc/keyserv" "Secure RPC key server (keyserv)" LOW "keyserv stores Secure RPC (AUTH_DES) keys, which rest on weak 192-bit Diffie-Hellman and DES. It is only needed for NIS+ or NFS with sec=dh."
svc_check SVC-027 "svc:/network/rpc/gss svc:/network/security/ktkt_warn" "Kerberos helper services (gss, ktkt_warn)" LOW "These are only needed on hosts that use Kerberos; elsewhere they are network-reachable RPC services with no purpose."
svc_check SVC-028 "svc:/system/filesystem/autofs" "Automounter (autofs)" LOW "The automounter mounts remote filesystems on demand, by default including any export of any host under /net. Keep it only where automounted home or data directories are used."
svc_check SVC-029 "svc:/network/http" "Web server" LOW "A web server is running. Confirm it is intended on this host, patched, and restricted by firewall to its users."
svc_check SVC-032 "svc:/application/x11/xvnc-inetd svc:/application/vncserver" "VNC remote desktop" MEDIUM "VNC gives full desktop access with weak password-only authentication (8 significant characters) and no encryption unless tunnelled through SSH."

if [ "$SOL" -eq 10 ]; then
  # Services that only exist on Solaris 10.
  svc_check SVC-040 "svc:/network/cde-spc:default" "CDE subprocess control (dtspcd)" MEDIUM "dtspcd runs commands for remote CDE clients as root, relies on host-based trust and has a history of remote root exploits. It is not needed on servers."
  svc_check SVC-041 "svc:/application/x11/xfs:default svc:/network/rpc/cde-printinfo" "X font server and CDE print info" LOW "Network-reachable desktop helper services with no use on a server."
  svc_check SVC-042 "svc:/application/management/wbem svc:/application/management/seaport svc:/application/management/dmi" "Legacy management agents (WBEM, Solaris Management Console, DMI)" LOW "These agents expose system management over the network and are no longer maintained; the Solaris Management Console tools that used them are obsolete."
  svc_check SVC-043 "svc:/network/rpc/nisplus svc:/network/rpc/ocfserv" "NIS+ and smart card RPC services" LOW "NIS+ is obsolete and depends on weak Secure RPC keys; ocfserv is an RPC service with no purpose on servers without smart card readers."

  begin SVC-045 "$CAT" "CDE login does not answer XDMCP requests"
  cmd 'svcs -H -o state,fmri svc:/application/graphical-login/cde-login'
  if grep '^online' "$O" >/dev/null; then
    cmd 'svcprop -p dtlogin/args svc:/application/graphical-login/cde-login 2>&1; egrep "^[[:space:]]*Dtlogin\.requestPort" /etc/dt/config/Xconfig /usr/dt/config/Xconfig 2>/dev/null'
    if egrep 'udpPort\\? +0|requestPort:[[:space:]]*0' "$O" >/dev/null; then
      result PASS "dtlogin is online but its XDMCP port is disabled." ""
    else
      result MEDIUM "The CDE login manager is online and listens for XDMCP requests (UDP 177). Any host that can reach the port is offered a graphical login screen, and XDMCP sessions - passwords included - are unencrypted." \
"Either disable the graphical login, or switch XDMCP off (takes effect when dtlogin restarts, which ends running desktop sessions):
$ svccfg -s svc:/application/graphical-login/cde-login setprop 'dtlogin/args = astring: \"-udpPort 0\"'
$ svcadm refresh svc:/application/graphical-login/cde-login"
    fi
  else
    result PASS "The CDE login manager is not running." ""
  fi
fi

begin SVC-037 "$CAT" "NFS server accepts requests from privileged ports only"
cmd 'svcs -H -o state,fmri svc:/network/nfs/server:default'
if grep '^online' "$O" >/dev/null; then
  cmd 'cat /etc/system /etc/system.d/* 2>/dev/null | grep nfs_portmon'
  if nawk '{ gsub(/[ \t]/, "") } /^setnfssrv:nfs_portmon=1/ { f = 1 } END { exit f ? 0 : 1 }' "$O"; then
    result PASS "nfssrv:nfs_portmon=1 is set: the NFS server ignores requests from unprivileged source ports." ""
  else
    result LOW "The NFS server is online and nfs_portmon is not enabled, so it accepts requests from any source port. An ordinary user on an allowed client can then talk to the server with a program of their own and forge the user identity in the request." \
"Add this line to /etc/system (takes effect at the next reboot; all clients must send from reserved ports, which Solaris and Linux clients do by default):
+ set nfssrv:nfs_portmon = 1"
  fi
else
  result PASS "The NFS server is not running." ""
fi

begin SVC-033 "$CAT" "Automounter -hosts map (/net)"
cmd 'grep -v "^[[:space:]]*#" /etc/auto_master | grep -- "-hosts"'
if [ -s "$O" ]; then
  result LOW "The automounter's -hosts map is active (see output). Any user can make this system mount every export of any NFS server simply by changing into /net/<hostname>, including servers they control." \
"Comment out the -hosts line in /etc/auto_master, then reload the maps (existing mounts stay until idle):
+ #/net  -hosts  -nosuid,nobrowse
$ automount -v"
else
  result PASS "The automounter -hosts map (/net) is not active." ""
fi

begin SVC-034 "$CAT" "sendmail privacy options"
cmd 'grep -i "PrivacyOptions" /etc/mail/sendmail.cf'
if [ ! -f /etc/mail/sendmail.cf ]; then
  result PASS "sendmail is not configured on this system (no /etc/mail/sendmail.cf)." ""
elif nawk '$0 !~ /^[ \t]*#/ { l = tolower($0); if (l ~ /goaway/ || (l ~ /novrfy/ && l ~ /noexpn/)) f = 1 } END { exit f ? 0 : 1 }' "$O"; then
  result PASS "sendmail refuses VRFY and EXPN (PrivacyOptions includes goaway, or novrfy and noexpn)." ""
else
  result LOW "sendmail's PrivacyOptions do not disable the VRFY and EXPN commands, so anyone who can reach the SMTP port can test which account names exist and expand aliases." \
"Set the option in the .mc source and rebuild sendmail.cf, or edit /etc/mail/sendmail.cf directly, then restart sendmail:
+ O PrivacyOptions=goaway,noetrn,restrictmailq,restrictqrun
$ svcadm restart svc:/network/smtp:sendmail"
fi

begin SVC-035 "$CAT" "Legacy run-control (rc) services"
cmd 'svcs -H -o state,stime,fmri | nawk '\''$1 == "legacy_run"'\'''
if [ -s "$O" ]; then
  result INFO "$(olines) service(s) were started from legacy /etc/rc*.d scripts. SMF does not supervise, restart or restrict them, and they are easy to overlook in reviews. Confirm each is required; rename the S* script to disable one." ""
else
  result PASS "No services are started from legacy rc scripts." ""
fi

begin SVC-036 "$CAT" "Default umask of system daemons"
cmd 'svcprop -p umask/umask svc:/system/environment:init 2>&1; grep CMASK /etc/default/init 2>&1'
s_um=$(nawk '/^[0-9]+$/ { print; exit }' "$O")
if [ -z "$s_um" ]; then s_um=$(ov CMASK); fi
case "$s_um" in
  022|0022|027|0027|077|0077)
    result PASS "Daemons start with umask $s_um." "" ;;
  '')
    result SKIP "The daemon umask setting was not found on this release (the built-in default is 022)." "" ;;
  *)
    result MEDIUM "System daemons start with umask $s_um, so files they create can be writable by group or others." \
"Solaris 11:
$ svccfg -s svc:/system/environment:init setprop umask/umask = astring: 022
$ svcadm refresh svc:/system/environment:init
Solaris 10: edit /etc/default/init:
+ CMASK=022
Daemons pick the value up when they are next restarted." ;;
esac

begin SVC-023 "$CAT" "X server does not listen on TCP"
cmd 'svcprop -p options/tcp_listen svc:/application/x11/x11-server'
if grep true "$O" >/dev/null; then
  result MEDIUM "The X server accepts connections over TCP (port 6000+). X11 traffic is unencrypted and a connected client can capture keystrokes and screen contents." \
"$ svccfg -s svc:/application/x11/x11-server setprop options/tcp_listen = false
The change applies when the X server is next restarted. Use 'ssh -X' for remote X clients."
else
  result PASS "The X server is not installed or does not listen on TCP." ""
fi

begin SVC-024 "$CAT" "Legacy entries in inetd.conf"
cmd 'grep -v "^[[:space:]]*#" /etc/inet/inetd.conf | grep .'
if [ -s "$O" ]; then
  result LOW "/etc/inet/inetd.conf contains active entries (see output). They are converted into SMF services the next time 'inetconv' runs, which can silently re-enable network services nobody reviews." \
"Comment out the entries that are not needed. For those that are, confirm the converted service exists and is in the intended state:
$ inetadm | grep <service-name>"
else
  result PASS "No active legacy entries in /etc/inet/inetd.conf." ""
fi

begin SVC-025 "$CAT" "Mail aliases that run programs"
cmd 'grep -v "^[[:space:]]*#" /etc/mail/aliases | grep "|"'
if [ -s "$O" ]; then
  result LOW "Mail aliases pipe incoming mail into programs (see output). Anyone who can send mail to the alias feeds input to that program; the classic 'decode' alias allowed remote file overwrite." \
"Comment out the aliases that are not needed in /etc/mail/aliases, then rebuild the alias database:
$ newaliases"
else
  result PASS "No mail alias delivers to a program." ""
fi

begin SVC-020 "$CAT" "sendmail accepts local connections only"
cmd 'svcs -H -o state,fmri svc:/network/smtp:sendmail'
if grep '^online' "$O" >/dev/null; then
  cmd 'svcprop -p config/local_only svc:/network/smtp:sendmail'
  s_lo=$RC
  if [ $s_lo -ne 0 ]; then
    # Solaris 10 updates before 10/08 have no local_only property.
    cmd 'netstat -an -f inet -P tcp | nawk '\''$1 ~ /\.25$/ && /LISTEN/'\'''
  fi
  if [ $s_lo -eq 0 ] && grep true "$O" >/dev/null; then
    result PASS "sendmail is online and listens on the loopback address only." ""
  elif [ $s_lo -ne 0 ] && ! grep '^\*\.25' "$O" >/dev/null; then
    result PASS "sendmail is online but no SMTP listener is bound to all addresses (see output)." ""
  else
    result MEDIUM "sendmail is online and config/local_only is not true, so it accepts SMTP connections from the network. Unless this host is a mail relay, that is unnecessary exposure of a root-privileged daemon." \
"$ svccfg -s svc:/network/smtp:sendmail setprop config/local_only = true
$ svcadm refresh svc:/network/smtp:sendmail
$ svcadm restart svc:/network/smtp:sendmail"
  fi
else
  result PASS "sendmail is not running." ""
fi

begin SVC-021 "$CAT" "rpcbind accepts local connections only"
cmd 'svcs -H -o state,fmri svc:/network/rpc/bind:default'
if grep '^online' "$O" >/dev/null; then
  cmd 'svcprop -p config/local_only svc:/network/rpc/bind:default'
  if [ $RC -ne 0 ]; then
    result SKIP "This release has no config/local_only property for rpcbind (it was added in Solaris 10 11/06), so the setting could not be read." ""
  elif grep true "$O" >/dev/null; then
    result PASS "rpcbind is online and answers local requests only." ""
  else
    result MEDIUM "rpcbind is online and answers requests from the network. It reveals every registered RPC service and is a known DDoS amplifier. It must stay network-reachable only on NFS/NIS servers and clients using NFSv3." \
"If this host does not serve NFS/NIS to other machines:
$ svccfg -s svc:/network/rpc/bind setprop config/local_only = true
$ svcadm refresh svc:/network/rpc/bind:default"
  fi
else
  result PASS "rpcbind is not running." ""
fi

begin SVC-022 "$CAT" "syslogd does not accept remote messages"
cmd 'svcprop -p config/log_from_remote svc:/system/system-log:default'
s_lfr=$(sed -n '1p' "$O")
if [ "$s_lfr" != "true" ] && [ "$s_lfr" != "false" ]; then
  cmd 'grep LOG_FROM_REMOTE /etc/default/syslogd'
  if [ "$(ov LOG_FROM_REMOTE)" = "NO" ]; then s_lfr=false; else s_lfr=true; fi
fi
if [ "$s_lfr" = "false" ]; then
  result PASS "syslogd does not listen for messages from the network." ""
else
  result MEDIUM "syslogd accepts log messages from the network (UDP 514). Unless this host is the central log server, anyone can inject forged entries or fill the log filesystem." \
"$ svccfg -s svc:/system/system-log setprop config/log_from_remote = false
$ svcadm refresh svc:/system/system-log:default
On older Solaris 10 updates without this property set LOG_FROM_REMOTE=NO in /etc/default/syslogd and restart system-log."
fi

begin SVC-030 "$CAT" "Services in maintenance or degraded state"
cmd 'svcs -x'
if [ -s "$O" ]; then
  result LOW "SMF reports services that are enabled but not running (see output). A failed security service (auditing, firewall, logging) silently removes a control." \
"Read the log file named in the output, correct the cause, then clear the state:
$ svcadm clear <fmri>"
else
  result PASS "All enabled services are running." ""
fi

begin SVC-031 "$CAT" "Enabled inetd services"
cmd 'inetadm | nawk '\''$1 == "enabled"'\'''
result INFO "$(olines) inetd-managed service(s) are enabled. Each is started on demand for any client that connects; disable those that are not needed with 'inetadm -d <fmri>'." ""

# ===========================================================================
# SSH
# ===========================================================================
CAT="SSH"
SSHD_CFG=/etc/ssh/sshd_config
SSHD_BIN=/usr/lib/ssh/sshd
if [ ! -x "$SSHD_BIN" ] && [ -x /usr/sbin/sshd ]; then SSHD_BIN=/usr/sbin/sshd; fi
# OpenSSH can print its effective settings, built-in defaults included (root
# only, read-only test mode). SunSSH cannot; the file is then left empty.
: > "$TMP/sshd_eff"
if [ "$MYUID" = "0" ] && [ -r "$SSHD_CFG" ]; then
  "$SSHD_BIN" -T > "$TMP/sshd_eff" 2>/dev/null < /dev/null
fi
SSH_RESTART="Check the syntax, then restart (existing sessions stay connected; keep one open until you have verified a new login works):
$ $SSHD_BIN -t
$ svcadm restart svc:/network/ssh:default"

# ssh_check ID Keyword mode(eq|le|pos|set) want default SEVERITY "why" [value-for-fix]
ssh_check() {
  s_id=$1; s_key=$2; s_mode=$3; s_want=$4; s_def=$5; s_sev=$6; s_why=$7; s_fixv=${8:-$4}
  s_lk=$(printf '%s\n' "$s_key" | tr '[A-Z]' '[a-z]')
  begin "$s_id" "$CAT" "sshd_config: $s_key"
  cmd "nawk 'tolower(\$1) == \"$s_lk\"' $SSHD_CFG"
  s_v=$(nawk '{ print tolower($2); exit }' "$O")
  s_note=""
  if [ -z "$s_v" ]; then
    s_v=$(nawk -v k="$s_lk" 'tolower($1) == k { print tolower($2); exit }' "$TMP/sshd_eff")
    if [ -n "$s_v" ]; then
      s_note=" (not set in the file; effective value reported by 'sshd -T')"
    else
      s_v=$s_def
      s_note=" (not set in the file; the built-in default applies)"
    fi
  fi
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
"Edit $SSHD_CFG and set:
+ $s_key $s_fixv
$SSH_RESTART"
  fi
}

if [ ! -r "$SSHD_CFG" ]; then
  begin SSH-001 "$CAT" "sshd configuration"
  cmd "ls -l $SSHD_CFG"
  result SKIP "$SSHD_CFG does not exist or is not readable, so the SSH daemon settings were not checked." ""
else
  begin SSH-001 "$CAT" "sshd_config: Protocol"
  cmd "nawk 'tolower(\$1) == \"protocol\"' $SSHD_CFG"
  if nawk '{ print $2 }' "$O" | grep 1 >/dev/null; then
    result HIGH "SSH protocol version 1 is allowed. Protocol 1 has known cryptographic flaws that allow session hijacking and credential recovery." \
"Edit $SSHD_CFG and set:
+ Protocol 2
$SSH_RESTART"
  elif [ ! -s "$O" ] && [ "$SOL" -eq 10 ] && [ "$ILLUMOS" -eq 0 ]; then
    result LOW "No Protocol line is set. The SunSSH daemon of Solaris 10 then falls back to its built-in default, which also permits protocol version 1 (it becomes usable as soon as a version 1 host key, /etc/ssh/ssh_host_key, exists). Protocol 1 has known cryptographic flaws." \
"Edit $SSHD_CFG and set:
+ Protocol 2
$SSH_RESTART"
  else
    result PASS "Only SSH protocol version 2 is in use." ""
  fi

  begin SSH-002 "$CAT" "sshd_config: PermitRootLogin"
  cmd "nawk 'tolower(\$1) == \"permitrootlogin\"' $SSHD_CFG"
  s_v=$(nawk '{ print tolower($2); exit }' "$O")
  s_fix="Make sure an administrator account can log in and become root (su/RBAC/sudo) first. Then edit $SSHD_CFG and set:
+ PermitRootLogin no
$SSH_RESTART"
  case "$s_v" in
    no) result PASS "Direct root login over SSH is disabled." "" ;;
    yes) result HIGH "root can log in directly over SSH with a password. This exposes the most privileged account to password guessing and removes individual accountability." "$s_fix" ;;
    '') result LOW "PermitRootLogin is not set, so the behaviour depends on the SSH implementation's built-in default (SunSSH and OpenSSH differ). Set it explicitly." "$s_fix" ;;
    *) result LOW "PermitRootLogin is '$s_v': root can still log in directly with a key or forced command. Acceptable for tightly controlled automation, otherwise disable it." "$s_fix" ;;
  esac

  ssh_check SSH-003 PermitEmptyPasswords eq no no HIGH "Accounts with an empty password must never be reachable over the network."
  ssh_check SSH-004 IgnoreRhosts eq yes yes MEDIUM "Per-user .rhosts/.shosts files must not grant password-less access."
  ssh_check SSH-005 HostbasedAuthentication eq no no MEDIUM "Host-based authentication trusts the client machine instead of the user."
  ssh_check SSH-006 PermitUserEnvironment eq no no MEDIUM "Letting users set environment variables can bypass access restrictions (for example through LD_PRELOAD)."
  ssh_check SSH-007 StrictModes eq yes yes MEDIUM "StrictModes makes sshd refuse keys kept in files or directories that other users can write."
  ssh_check SSH-008 MaxAuthTries le 6 6 LOW "Limits password guesses per connection."
  ssh_check SSH-009 X11Forwarding eq no no LOW "X11 forwarding lets a compromised server-side account attack the X display of connecting administrators. Disable it unless needed."
  ssh_check SSH-010 ClientAliveInterval pos 0 0 LOW "Without a keep-alive interval, dead and idle sessions are never cleaned up." 300
  ssh_check SSH-011 Banner set x "" LOW "A pre-login legal notice is required by most security policies." /etc/issue
  ssh_check SSH-012 LogLevel eq info info LOW "INFO (or VERBOSE) is needed to record logins and key fingerprints." INFO

  begin SSH-013 "$CAT" "sshd: weak ciphers, MACs, key exchange and host key algorithms"
  s_eff=0
  if [ "$MYUID" = "0" ]; then
    # OpenSSH can print its effective settings (defaults included); SunSSH cannot.
    cmd "$SSHD_BIN -T 2>/dev/null | egrep -i '^(ciphers|macs|kexalgorithms|hostkeyalgorithms) '"
    if [ -s "$O" ]; then s_eff=1; fi
  fi
  if [ $s_eff -eq 0 ]; then
    cmd "nawk 'tolower(\$1) == \"ciphers\" || tolower(\$1) == \"macs\" || tolower(\$1) == \"kexalgorithms\" || tolower(\$1) == \"hostkeyalgorithms\"' $SSHD_CFG"
  fi
  nawk '{ k = tolower($1); n = split($2, a, ",")
    for (i = 1; i <= n; i++) { v = a[i]; w = 0
      if (k == "ciphers" && v ~ /arcfour|3des|blowfish|cast128|-cbc|^des/) w = 1
      if (k == "macs" && v ~ /md5|-96|ripemd|umac-64/) w = 1
      if (k == "kexalgorithms" && v ~ /sha1$/) w = 1
      if (k == "hostkeyalgorithms" && v ~ /^ssh-dss|^ssh-rsa(-cert|$)/) w = 1
      if (w) print k ": " v } }' "$O" > "$TMP/l"
  s_fix="Edit $SSHD_CFG and list only strong algorithms that your SSH version supports ('ssh -Q cipher', 'ssh -Q mac', 'ssh -Q kex' show them on OpenSSH). For OpenSSH:
+ Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
+ MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
+ KexAlgorithms curve25519-sha256,ecdh-sha2-nistp384,diffie-hellman-group-exchange-sha256
For SunSSH on Solaris 10 (it has no GCM ciphers, and hmac-sha2 MACs only exist at later patch levels - list only what 'man sshd_config' on this host names, because sshd refuses to start on an unknown algorithm):
+ Ciphers aes256-ctr,aes192-ctr,aes128-ctr
+ MACs hmac-sha1
$SSH_RESTART"
  if [ -s "$TMP/l" ]; then
    s_sev=LOW
    if egrep 'arcfour|3des|md5|group1-|ssh-dss|: des' "$TMP/l" >/dev/null; then s_sev=MEDIUM; fi
    result "$s_sev" "The SSH server offers weak algorithms: $(oneline "$TMP/l"). RC4 (arcfour), DES/3DES, CBC-mode ciphers, MD5 or truncated MACs, SHA-1 key exchange and DSA / RSA-SHA1 host key signatures have known weaknesses, and a client or an attacker in the path can negotiate them." "$s_fix"
  elif [ $s_eff -eq 1 ]; then
    result PASS "The effective cipher, MAC, key exchange and host key algorithm lists contain no weak algorithms." ""
  elif [ -s "$O" ]; then
    result PASS "No weak algorithms in the configured lists. Lists that are not set fall back to the SSH implementation's defaults, which could not be read here." ""
  elif [ "$SOL" -eq 10 ] && [ "$ILLUMOS" -eq 0 ]; then
    result MEDIUM "Ciphers and MACs are not set in $SSHD_CFG, so the SunSSH built-in defaults apply. On Solaris 10 these offer arcfour (RC4), 3des-cbc, blowfish-cbc and AES in CBC mode, and the MACs hmac-md5, hmac-md5-96 and hmac-sha1-96. A client or an attacker in the path can negotiate them." "$s_fix"
  else
    result INFO "Ciphers, MACs and KexAlgorithms are not set in the file and the effective defaults could not be read (that needs root and OpenSSH). On Solaris 10 (SunSSH) the defaults still include CBC and arcfour ciphers and MD5 MACs; set explicit lists." "$s_fix"
  fi

  ssh_check SSH-014 GatewayPorts eq no no LOW "With GatewayPorts enabled, ports forwarded by any user are reachable from the network, turning the server into an uncontrolled relay."

  ssh_check SSH-020 X11UseLocalhost eq yes yes LOW "When set to no, forwarded X11 displays listen on all interfaces and can be reached by other hosts."
  ssh_check SSH-021 GSSAPIAuthentication eq no yes LOW "On Oracle Solaris the built-in default for GSSAPI (Kerberos) authentication is yes. On hosts that do not use Kerberos it only adds pre-authentication attack surface."
  ssh_check SSH-022 PrintLastLog eq yes yes LOW "Showing the previous login time and source at login lets users notice when someone else has used their account."

  begin SSH-015 "$CAT" "sshd_config: LoginGraceTime"
  cmd "nawk 'tolower(\$1) == \"logingracetime\"' $SSHD_CFG"
  s_v=$(nawk '{ v = tolower($2); n = v + 0; if (v ~ /m$/) n *= 60; if (v ~ /h$/) n *= 3600; print n; exit }' "$O")
  if [ -z "$s_v" ] && [ "$SOL" -eq 11 ]; then
    result PASS "LoginGraceTime is not set; the OpenSSH default of 120 seconds applies." ""
  elif isnum "$s_v" && [ "$s_v" -gt 0 ] && [ "$s_v" -le 120 ]; then
    result PASS "Unauthenticated connections are dropped after $s_v seconds." ""
  else
    result LOW "LoginGraceTime is ${s_v:-not set (SunSSH default: 600)} seconds (0 means no limit). Unauthenticated connections that stay open that long make it easier to exhaust the connection slots of sshd." \
"Edit $SSHD_CFG and set:
+ LoginGraceTime 60
$SSH_RESTART"
  fi

  begin SSH-016 "$CAT" "sshd_config: logins limited to named users or groups"
  cmd "nawk 'tolower(\$1) ~ /^(allowusers|allowgroups|denyusers|denygroups)\$/' $SSHD_CFG"
  if [ -s "$O" ]; then
    result PASS "SSH access is restricted with Allow/Deny directives." ""
  else
    result LOW "No AllowUsers, AllowGroups, DenyUsers or DenyGroups directive is set, so every account with valid credentials - including service and application accounts - can log in over SSH." \
"Create a group for people who need shell access, add them, then edit $SSHD_CFG (make sure your own account is in the group first):
+ AllowGroups sshusers
$SSH_RESTART"
  fi

  begin SSH-017 "$CAT" "SSH host keys: type and size"
  cmd 'for f in /etc/ssh/ssh_host_*_key.pub; do [ ! -f "$f" ] || { printf "%s: " "$f"; ssh-keygen -l -f "$f"; }; done'
  nawk '{ f = $1; sub(/:$/, "", f); bits = $2 + 0
    if (f ~ /ssh_host_dsa_key/) print "DSA host key " f
    else if (f ~ /ssh_host_rsa/ && bits > 0 && bits < 2048) print bits "-bit RSA host key " f
  }' "$O" > "$TMP/l"
  if [ -s "$TMP/l" ]; then
    result MEDIUM "Weak SSH host keys: $(oneline "$TMP/l"). DSA keys are limited to 1024 bits with SHA-1, and RSA keys under 2048 bits can be factored with realistic resources; either allows the server to be impersonated." \
"Generate a strong replacement, remove the weak key and its HostKey line from $SSHD_CFG, and tell users the host key fingerprint will change:
$ ssh-keygen -t rsa -b 4096 -N '' -f /etc/ssh/ssh_host_rsa_key
$ mv /etc/ssh/ssh_host_dsa_key /etc/ssh/ssh_host_dsa_key.disabled
$ mv /etc/ssh/ssh_host_dsa_key.pub /etc/ssh/ssh_host_dsa_key.pub.disabled
$SSH_RESTART"
  elif [ -s "$O" ]; then
    result PASS "No DSA host key and no RSA host key shorter than 2048 bits." ""
  else
    result SKIP "No SSH host public keys were found in /etc/ssh." ""
  fi

  begin SSH-018 "$CAT" "Weak key types in authorized_keys files"
  if need_root; then
    cmd 'local_homes | while read d; do for f in "$d/.ssh/authorized_keys" "$d/.ssh/authorized_keys2"; do [ ! -f "$f" ] || nawk -v f="$f" '\''/^[^#]/ { for (i = 1; i <= NF; i++) if ($i ~ /^(ssh-|ecdsa-|sk-)/) { n[$i]++; break } } END { for (t in n) print f ": " n[t] " " t " key(s)" }'\'' "$f"; done; done'
    if grep 'ssh-dss' "$O" >/dev/null; then
      result MEDIUM "DSA (ssh-dss) public keys are authorised for login (see output). DSA is limited to 1024-bit keys with SHA-1 and is disabled in current OpenSSH releases." \
"Have each owner create an Ed25519 or 4096-bit RSA key pair, install the new public key and delete the ssh-dss line:
$ ssh-keygen -t ed25519"
    elif [ -s "$O" ]; then
      result INFO "Authorised keys per account and key type are listed in the output; no DSA keys. Confirm every key still belongs to a current user or automation job." ""
    else
      result PASS "No authorized_keys files in local home directories." ""
    fi
  fi

  begin SSH-019 "$CAT" "SSH client defaults (ssh_config)"
  cmd 'egrep -i "^[[:space:]]*(Protocol|Ciphers|MACs|StrictHostKeyChecking|HostbasedAuthentication|ForwardAgent)[[:space:]=]" /etc/ssh/ssh_config'
  nawk '{ k = tolower($1); v = tolower($2)
    if (k == "protocol" && v ~ /1/) print "Protocol 1 allowed"
    if (k == "stricthostkeychecking" && v == "no") print "StrictHostKeyChecking no (unknown and changed host keys are accepted silently)"
    if (k == "forwardagent" && v == "yes") print "ForwardAgent yes (remote hosts can use the keys in the user'"'"'s agent)"
    if (k == "hostbasedauthentication" && v == "yes") print "HostbasedAuthentication yes"
    if ((k == "ciphers" || k == "macs") && v ~ /arcfour|3des|blowfish|-cbc|md5|-96/) print "weak " k " list"
  }' "$O" > "$TMP/l"
  if [ -s "$TMP/l" ]; then
    result LOW "System-wide SSH client defaults weaken outgoing connections: $(oneline "$TMP/l")." \
"Edit /etc/ssh/ssh_config and remove or correct the listed settings, for example:
+ StrictHostKeyChecking ask
+ ForwardAgent no"
  else
    result PASS "No insecure defaults in /etc/ssh/ssh_config." ""
  fi
fi

# ===========================================================================
# CRYPTOGRAPHY
# ===========================================================================
CAT="Cryptography and certificates"
OPENSSL=""
if have openssl; then
  OPENSSL=openssl
elif [ -x /usr/sfw/bin/openssl ]; then
  OPENSSL=/usr/sfw/bin/openssl
fi
CHECKEND=0
if [ -n "$OPENSSL" ] && "$OPENSSL" x509 -help 2>&1 | grep checkend >/dev/null; then CHECKEND=1; fi

# Certificate files under /etc, leaving out the bundled CA trust stores.
cert_files() {
  find /etc -xdev -type f \( -name '*.crt' -o -name '*.cer' -o -name '*.cert' -o -name '*.pem' \) -print 2>/dev/null |
    egrep -v '^/etc/(certs/CA|certs/ca-certificates|openssl|ssl/certs|sfw/openssl/certs|pki|ca-certificates)/|ca-certificates\.crt$|ca-bundle|cacert' |
    sed -n '1,300p'
}
# One line per certificate: file, signature algorithm, key type and size, expiry.
cert_info() {
  ci_e="expiry-not-checked"
  if [ "$CHECKEND" -eq 1 ]; then
    ci_e=valid
    if ! "$OPENSSL" x509 -in "$1" -noout -checkend 0 >/dev/null 2>&1; then
      ci_e=EXPIRED
    elif ! "$OPENSSL" x509 -in "$1" -noout -checkend 2592000 >/dev/null 2>&1; then
      ci_e=EXPIRES-WITHIN-30-DAYS
    fi
  fi
  "$OPENSSL" x509 -in "$1" -noout -text 2>/dev/null | nawk -v f="$1" -v e="$ci_e" '
    /Signature Algorithm:/ && s == "" { s = $NF }
    /Public Key Algorithm:/ && a == "" { a = $NF }
    /Public.Key: *\(/ && b == "" { b = $0; sub(/.*\(/, "", b); sub(/ .*/, "", b) }
    /Not After *:/ { n = $0; sub(/.*Not After *: */, "", n) }
    END { if (s != "") print f " | sig=" s " | key=" a " " b " bit | notAfter=" n " | " e }'
}

begin CRYPT-001 "$CAT" "OpenSSL version"
if [ -z "$OPENSSL" ]; then
  result SKIP "No openssl command found, so the OpenSSL version and certificate checks were not run." ""
else
  cmd "$OPENSSL version"
  case "$(sed -n '1p' "$O")" in
    *" 0.9."*|*" 1.0."*)
      result LOW "The system OpenSSL is from an old branch ($(sed -n '1p' "$O")). The 0.9.x branch has no TLS 1.2 and the 1.0.x branch no TLS 1.3; both are out of upstream support and only safe if the OS vendor still backports fixes to this exact package." \
"Apply the latest OS patches/SRU, which carry the vendor's OpenSSL fixes. For Internet-facing services on Solaris 10 consider a separately maintained current OpenSSL build." ;;
    *)
      result INFO "OpenSSL version for reference. Whether it has the latest security fixes depends on the installed patch/SRU level." "" ;;
  esac
fi

begin CRYPT-002 "$CAT" "Certificates: weak signatures, short keys, expiry"
if [ -z "$OPENSSL" ]; then
  result SKIP "No openssl command found." ""
else
  cmd 'cert_files | while read f; do cert_info "$f"; done' 600
  nawk '{ w = ""; l = tolower($0)
    if (l ~ /sig=[^ ]*(md2|md4|md5|sha1)/) w = w " weak signature hash;"
    if (l ~ /key=(rsaencryption|dsaencryption|rsa|dsa) /) { b = l; sub(/.*key=[^ ]* /, "", b); if (b + 0 > 0 && b + 0 < 2048) w = w " key shorter than 2048 bits;" }
    if ($0 ~ /EXPIRED$/) w = w " expired;"
    if ($0 ~ /EXPIRES-WITHIN/) w = w " expires within 30 days;"
    if (w != "") { f = $0; sub(/ \| .*/, "", f); print f ":" w } }' "$O" > "$TMP/l"
  if [ ! -s "$O" ]; then
    result PASS "No certificate files found under /etc outside the bundled CA trust stores." ""
  elif [ -s "$TMP/l" ]; then
    c_sev=LOW
    if egrep 'weak signature|shorter|expired' "$TMP/l" >/dev/null; then c_sev=MEDIUM; fi
    result "$c_sev" "Certificate problems: $(oneline "$TMP/l") MD5 and SHA-1 signatures can be forged by collision attacks, RSA/DSA keys under 2048 bits can be broken, and expired certificates make clients either fail or train users to ignore warnings. (A self-signed root certificate's own signature hash is not security relevant; if a listed file is a private trust anchor, only its key size and expiry matter.)" \
"Issue a replacement with a 2048-bit or larger RSA key (or ECDSA P-256) and a SHA-256 signature, install it in place of the listed file and restart the service that uses it. To create the key and signing request:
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
cmd 'egrep -i "allow_weak_crypto|enctypes" /etc/krb5/krb5.conf /etc/krb5.conf 2>/dev/null | grep -v ":[[:space:]]*[#;]"'
if nawk '{ l = tolower($0) } l ~ /allow_weak_crypto *= *(true|yes|1)/ || (l ~ /enctypes/ && l ~ /des-|des3|arcfour|rc4/)' "$O" | grep . >/dev/null; then
  result MEDIUM "The Kerberos configuration permits weak encryption types (single DES, 3DES or RC4/arcfour - see output). Tickets protected with them can be cracked offline, exposing the passwords of users and services." \
"Edit the [libdefaults] section of krb5.conf (and make sure the KDC and service keytabs have AES keys first):
+ allow_weak_crypto = false
+ default_tkt_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
+ default_tgs_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96
+ permitted_enctypes = aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96"
else
  result PASS "No weak Kerberos encryption types are explicitly enabled (or Kerberos is not configured)." ""
fi

begin CRYPT-005 "$CAT" "IPsec / IKE: weak algorithms"
cmd 'egrep -i "auth_alg|encr_alg|oakley_group|p2_pfs" /etc/inet/ike/config /etc/inet/ike/ikev2.config /etc/inet/ipsecinit.conf 2>/dev/null | grep -v ":[[:space:]]*#"'
if nawk '{ l = tolower($0) } l ~ /md5/ || l ~ /(^|[^a-z0-9])3?des([^a-z0-9]|$)/ || l ~ /blowfish/ || l ~ /(oakley_group|p2_pfs)[ \t]+[125]([^0-9]|$)/' "$O" | grep . >/dev/null; then
  result MEDIUM "The IPsec/IKE policy uses weak algorithms (MD5, DES/3DES, Blowfish, or Diffie-Hellman groups 1, 2 or 5 - see output). Tunnels negotiated with them do not give the confidentiality the policy implies." \
"Edit the listed file to use AES with SHA-2 and DH group 14 or higher (both peers must be changed together), for example in /etc/inet/ike/config:
+ p1_xform { auth_method preshared oakley_group 14 auth_alg sha256 encr_alg aes }
+ p2_pfs 14
then check the syntax and refresh:
$ /usr/lib/inet/in.iked -c -f /etc/inet/ike/config
$ svcadm refresh svc:/network/ipsec/ike:default"
else
  result PASS "No weak algorithms in the IKE and IPsec policy files (or IPsec is not configured)." ""
fi

begin CRYPT-006 "$CAT" "Web server TLS protocols and ciphers"
cmd 'find /etc/apache2 /etc/apache /etc/httpd /etc/nginx /etc/lighttpd -type f \( -name "*.conf" -o -name "*.conf.d" \) -exec egrep -i "^[[:space:]]*(SSLProtocol|SSLCipherSuite|ssl_protocols|ssl_ciphers)[[:space:]]" {} /dev/null \; 2>/dev/null' 300
nawk '{ line = $0; l = tolower($0); w = ""
  n = split(l, t, /[ \t:+;]+/)
  for (i = 1; i <= n; i++) { v = t[i]
    if (v ~ /^[!-]/) continue
    if (l ~ /sslprotocol|ssl_protocols/ && (v == "sslv2" || v == "sslv3" || v == "tlsv1" || v == "tlsv1.0" || v == "tlsv1.1")) w = w " " v
    if (l ~ /ciphersuite|ssl_ciphers/ && v ~ /^(rc4|des|3des|md5|null|anull|enull|export|exp|low|adh)/) w = w " " v }
  if (w != "") print line "   <-- weak:" w }' "$O" > "$TMP/l"
if [ ! -s "$O" ]; then
  result PASS "No web server TLS protocol or cipher directives found in the standard configuration directories." ""
elif [ -s "$TMP/l" ]; then
  result MEDIUM "Web server TLS settings enable obsolete protocols or weak cipher suites: $(oneline "$TMP/l")" \
"Apache (mod_ssl) - edit the listed file, check with 'apachectl configtest' and restart:
+ SSLProtocol -all +TLSv1.2 +TLSv1.3
+ SSLCipherSuite HIGH:!aNULL:!MD5:!3DES:!RC4
+ SSLHonorCipherOrder on
nginx:
+ ssl_protocols TLSv1.2 TLSv1.3;
+ ssl_ciphers HIGH:!aNULL:!MD5:!3DES:!RC4;"
else
  result PASS "The configured web server TLS protocols and cipher suites exclude SSLv2/SSLv3, TLS 1.0/1.1 and weak ciphers. Note that 'SSLProtocol all' relies on the build's defaults." ""
fi

# ===========================================================================
# LOGGING AND AUDITING
# ===========================================================================
CAT="Logging and auditing"

begin LOG-001 "$CAT" "System logging service"
cmd 'svcs -H -o state,fmri svc:/system/system-log'
SYSLOG_CONF=/etc/syslog.conf
if nawk '$1 == "online" && $2 ~ /rsyslog/' "$O" | grep . >/dev/null; then SYSLOG_CONF=/etc/rsyslog.conf; fi
if grep '^online' "$O" >/dev/null; then
  result PASS "The system-log service is online." ""
else
  result HIGH "No system-log instance is online. Authentication failures, su usage and daemon errors are not being recorded." \
"$ svcadm enable svc:/system/system-log:default
If it is in maintenance, read /var/svc/log/system-system-log:default.log, fix the cause and run 'svcadm clear'."
fi

begin LOG-002 "$CAT" "Authentication events are logged to a file or log host"
cmd "grep -v '^#' $SYSLOG_CONF | grep auth"
l_ok=$(nawk '/auth\.(info|notice|debug)/ && (($NF ~ /^\// && $NF !~ /^\/dev\//) || /@/) { f=1 } END { print f+0 }' "$O")
if [ "$l_ok" = "1" ]; then
  result PASS "auth messages at notice level or lower are written to a log file or forwarded." ""
else
  result LOW "No active rule in $SYSLOG_CONF writes auth.notice / auth.info messages to a file or log host. Failed logins and su attempts then only reach the console." \
"Add this line to /etc/syslog.conf (the separator must be TABs), create the file and refresh syslog:
+ auth.info	/var/log/authlog
$ touch /var/log/authlog; chmod 600 /var/log/authlog
$ svcadm refresh svc:/system/system-log:default"
fi

begin LOG-003 "$CAT" "Logs are forwarded to a remote log host"
cmd "grep -v '^#' $SYSLOG_CONF | grep '@'; grep loghost /etc/inet/hosts"
l_remote=$(nawk '
  /@/ && !/loghost/ { r=1 }
  /@loghost/ { lh=1 }
  $1 !~ /^#/ && /loghost/ && !/@/ && $1 != "127.0.0.1" && $1 != "::1" { ext=1 }
  END { print (r || (lh && ext)) ? 1 : 0 }' "$O")
if [ "$l_remote" = "1" ]; then
  result PASS "syslog forwards messages to a remote host." ""
else
  result LOW "Logs are kept on this host only (no syslog rule sends them to another machine; 'loghost' is the local host or is not defined). An intruder with root access can erase the evidence, and logs are lost if the disk fails." \
"Point the loghost alias at your central log server in /etc/inet/hosts and forward the important facilities in /etc/syslog.conf (TAB separated):
+ <log-server-ip>	<log-server-name> loghost
+ *.err;auth.info;kern.notice	@loghost
$ svcadm refresh svc:/system/system-log:default"
fi

begin LOG-004 "$CAT" "Failed login attempts are recorded (loginlog)"
cmd 'ls -l /var/adm/loginlog'
if [ -f /var/adm/loginlog ]; then
  result PASS "/var/adm/loginlog exists; repeated failed logins are recorded there." ""
else
  result LOW "/var/adm/loginlog does not exist. login(1) only records repeated failed attempts if this file is present." \
"$ touch /var/adm/loginlog
$ chown root:sys /var/adm/loginlog
$ chmod 600 /var/adm/loginlog"
fi

begin LOG-005 "$CAT" "su attempts are logged"
cmd 'egrep "^(SULOG|SYSLOG)=" /etc/default/su'
if [ -n "$(ov SULOG)" ] && [ "$(ov SYSLOG)" = "YES" ]; then
  result PASS "su attempts are written to $(ov SULOG) and to syslog." ""
else
  result LOW "su logging is incomplete (SULOG='$(ov SULOG)', SYSLOG='$(ov SYSLOG)'). Successful and failed attempts to become another user should be recorded both locally and through syslog." \
"Edit /etc/default/su:
+ SULOG=/var/adm/sulog
+ SYSLOG=YES"
fi

begin LOG-006 "$CAT" "Solaris auditing is enabled"
cmd 'svcs -H -o state,fmri svc:/system/auditd:default'
l_aud=0
if grep '^online' "$O" >/dev/null; then l_aud=1; fi
if [ "$MYUID" = "0" ]; then
  cmd 'auditconfig -getcond'
  if grep 'audit condition = auditing' "$O" >/dev/null; then l_aud=1; else l_aud=0; fi
fi
if [ $l_aud -eq 1 ]; then
  result PASS "The audit service is running." ""
else
  if [ "$SOL" -eq 11 ]; then
    l_fix="$ svcadm enable svc:/system/auditd:default
$ audit -s"
  else
    l_fix="Solaris 10 needs the Basic Security Module switched on from the global zone, followed by a reboot (plan a maintenance window):
$ /etc/security/bsmconv"
  fi
  if [ "$ZONE" != "global" ]; then
    result LOW "Auditing is not running inside this zone. Unless the 'perzone' audit policy is used, auditing of zones is done by the global zone - confirm it is enabled there." "$l_fix"
  else
    result MEDIUM "Solaris auditing is not running. There is no kernel-level record of logins, privilege use or administrative actions, which makes incident investigation very difficult." "$l_fix"
  fi
fi

if [ $l_aud -eq 1 ] && [ "$MYUID" = "0" ]; then
  begin LOG-007 "$CAT" "Audit classes include login and administrative events"
  if [ "$SOL" -eq 11 ]; then
    cmd 'auditconfig -getflags; auditconfig -getnaflags; auditconfig -getpolicy'
    l_fl=$(grep 'user default audit flags' "$O")
    l_fix="$ auditconfig -setflags lo,ad,am,ex
$ auditconfig -setnaflags lo
$ auditconfig -setpolicy +argv"
  else
    cmd 'egrep "^(flags|naflags|minfree):" /etc/security/audit_control'
    l_fl=$(grep '^flags:' "$O")
    l_fix="Edit /etc/security/audit_control, then run 'audit -s':
+ flags:lo,ad,am,ex
+ naflags:lo"
  fi
  case "$l_fl" in
    *lo*) result PASS "The default audit flags include the login/logout class (lo). Review the output to confirm administrative (ad/am) and exec (ex) classes match your policy." "" ;;
    *) result LOW "The default audit flags do not include the login/logout class (lo), so auditing records little of value." "$l_fix" ;;
  esac

  if [ "$SOL" -eq 11 ]; then
    begin LOG-010 "$CAT" "Audit policy and audit trail space"
    cmd 'auditconfig -getpolicy; auditconfig -getplugin audit_binfile'
    if ! grep 'active audit policies' "$O" | grep argv >/dev/null; then
      sev_up LOW; add_msg "The 'argv' policy is off: audit records of executed commands do not include their arguments, so they show that a command ran but not what it did."
    fi
    if ! grep 'active audit policies' "$O" | grep zonename >/dev/null; then
      sev_up LOW; add_msg "The 'zonename' policy is off: records do not say which zone an event happened in."
    fi
    if ! grep 'p_minfree=[1-9]' "$O" >/dev/null; then
      sev_up LOW; add_msg "No p_minfree threshold is set on the audit_binfile plugin, so nobody is warned before the audit filesystem fills up."
    fi
    if [ -n "$SEV" ]; then
      result "$SEV" "$MSG" \
"$ auditconfig -setpolicy +argv,+zonename
$ auditconfig -setplugin audit_binfile active p_minfree=2
$ audit -s"
    else
      result PASS "Audit records include command arguments and the zone name, and a free-space warning threshold is set." ""
    fi
  else
    begin LOG-010 "$CAT" "Audit policy and audit trail space"
    cmd 'auditconfig -getpolicy; egrep "^(dir|minfree):" /etc/security/audit_control; grep -v "^#" /etc/security/audit_startup 2>/dev/null | grep setpolicy'
    if ! grep 'audit polic' "$O" | grep argv >/dev/null; then
      sev_up LOW; add_msg "The 'argv' policy is off: audit records of executed commands do not include their arguments, so they show that a command ran but not what it did."
    fi
    if ! grep '^minfree:[1-9]' "$O" >/dev/null; then
      sev_up LOW; add_msg "No minfree threshold is set in audit_control, so the audit_warn script does not warn before the audit filesystem fills up."
    fi
    if [ -n "$SEV" ]; then
      result "$SEV" "$MSG" \
"Make the policy persistent by adding it to /etc/security/audit_startup, set minfree in /etc/security/audit_control, then re-read the configuration:
+ /usr/sbin/auditconfig -setpolicy +argv
+ minfree:20
$ auditconfig -setpolicy +argv
$ audit -s"
    else
      result PASS "Audit records include command arguments and a free-space warning threshold (minfree) is set." ""
    fi
  fi
fi

if [ "$S114" -eq 0 ]; then
  begin LOG-011 "$CAT" "inetd logs incoming connections"
  cmd 'inetadm -p | grep tcp_trace'
  if grep -i 'tcp_trace=TRUE' "$O" >/dev/null; then
    result PASS "inetd records every connection to its TCP services through syslog (tcp_trace=TRUE)." ""
  elif [ ! -s "$O" ]; then
    result SKIP "inetadm did not report a tcp_trace default on this system." ""
  else
    result LOW "inetd connection tracing is off, so connections to inetd-started services (telnet, ftp, rsh and so on) leave no record of the client address." \
"Applies to connections made after the change (messages go to syslog facility daemon.notice):
$ inetadm -M tcp_trace=TRUE"
  fi
fi

if [ "$ZONE" = "global" ] && [ "$MYUID" = "0" ] && have zoneadm && have zonecfg; then
  z_list=$(zoneadm list -c 2>/dev/null | grep -v '^global$')
  if [ -n "$z_list" ]; then
    begin ZONE-001 "Zones" "Zones with extra privileges or devices"
    cmd 'for z in $(zoneadm list -c | grep -v "^global\$"); do echo "== zone $z"; zonecfg -z "$z" info limitpriv; zonecfg -z "$z" info device; done'
    if nawk '/^limitpriv:/ { v = $2; if (v != "" && v != "default") f = 1 } /^device:/ { f = 1 } END { exit f ? 0 : 1 }' "$O"; then
      result LOW "One or more zones have privileges beyond the default set (limitpriv) or physical devices assigned (see output). Each addition widens what a compromised zone can do to the global zone and to other zones; raw device access can bypass zone isolation entirely." \
"Review whether each addition is still required. To return a zone to the defaults (takes effect at the next zone boot):
$ zonecfg -z <zone> 'clear limitpriv'
$ zonecfg -z <zone> 'remove device match=<device>'"
    else
      result PASS "No non-global zone has extra privileges or assigned devices." ""
    fi
  fi
fi

begin LOG-008 "$CAT" "Permissions of log and audit files"
cmd 'ls -ld /var/adm/messages /var/log/syslog /var/log/authlog /var/adm/sulog /var/adm/loginlog /var/adm/wtmpx /var/cron/log /var/audit 2>/dev/null'
nawk '{ f = $NF; w = ""
  if (substr($1,6,1) == "w" || substr($1,9,1) == "w") w = "writable by group/others"
  else if (f ~ /authlog|sulog|loginlog|cron\/log|\/var\/audit/ && substr($1,8,1) == "r") w = "world-readable"
  if (w != "") print f " (" w ")" }' "$O" > "$TMP/l"
if [ -s "$TMP/l" ]; then
  l_sev=LOW
  if grep writable "$TMP/l" >/dev/null; then l_sev=MEDIUM; fi
  result "$l_sev" "Log files with unsafe permissions: $(oneline "$TMP/l"). Writable logs can be tampered with to hide activity; authentication, su, cron and audit logs reveal account names, mistyped passwords and command lines to any local user who can read them." \
"$ chmod go-w <logfile>
$ chmod 600 /var/log/authlog /var/adm/sulog /var/adm/loginlog /var/cron/log
$ chmod 750 /var/audit"
else
  result PASS "Log and audit files are not writable by others, and the sensitive ones are not world-readable." ""
fi

begin LOG-009 "$CAT" "cron job logging"
cmd 'grep CRONLOG /etc/default/cron'
if [ "$(ov CRONLOG)" = "YES" ]; then
  result PASS "CRONLOG=YES: every cron job start is recorded in /var/cron/log." ""
else
  result LOW "CRONLOG is not YES, so there is no record of which scheduled jobs ran, when, and as which user." \
"Edit /etc/default/cron:
+ CRONLOG=YES"
fi

# ===========================================================================
# TIME
# ===========================================================================
CAT="Time synchronisation"

begin TIME-001 "$CAT" "Time synchronisation service"
if [ "$ZONE" != "global" ]; then
  result SKIP "A non-global zone uses the clock of the global zone." ""
else
  cmd 'svcs -H -o state,fmri svc:/network/ntp svc:/network/ntp4 svc:/network/chrony'
  if grep '^online' "$O" >/dev/null; then
    result PASS "A time synchronisation service is online. (Peers were not queried, to keep this script offline.)" ""
  else
    result LOW "No NTP or chrony service is online. Clock drift breaks Kerberos, certificate validation and the correlation of log and audit records between systems." \
"Create /etc/inet/ntp.conf from /etc/inet/ntp.client with your internal time servers, then:
$ svcadm enable svc:/network/ntp:default"
  fi
fi

if [ "$ZONE" = "global" ] && [ -f /etc/inet/ntp.conf ]; then
  begin TIME-002 "$CAT" "NTP daemon access restrictions"
  cmd 'egrep "^[[:space:]]*(restrict|server|pool|peer|broadcastclient|multicastclient|keys|trustedkey)" /etc/inet/ntp.conf'
  if ! grep restrict "$O" >/dev/null; then
    result LOW "ntp.conf has no 'restrict' lines. Any host that can reach UDP port 123 can query the daemon, and older ntpd versions can then be used for traffic amplification or have their configuration changed remotely." \
"Add default restrictions to /etc/inet/ntp.conf and restart the service:
+ restrict default kod nomodify notrap nopeer noquery
+ restrict -6 default kod nomodify notrap nopeer noquery
+ restrict 127.0.0.1
+ restrict -6 ::1
$ svcadm restart svc:/network/ntp:default"
  elif egrep 'broadcastclient|multicastclient' "$O" >/dev/null && ! grep trustedkey "$O" >/dev/null; then
    result LOW "ntpd accepts broadcast/multicast time without authentication keys, so any host on the local network can set this system's clock." \
"Use explicit 'server' lines instead of broadcastclient/multicastclient, or configure symmetric keys (keys / trustedkey)."
  else
    result PASS "ntp.conf restricts who may query or modify the daemon." ""
  fi
fi

# ===========================================================================
# FILESYSTEMS
# ===========================================================================
CAT="Filesystems and storage"

begin FS-001 "$CAT" "/var is a separate filesystem"
cmd 'df -k / /var'
f_var=$(df -k /var 2>/dev/null | nawk 'NR > 1 && NF > 0 { m = $NF } END { print m }')
if [ -z "$f_var" ]; then
  result SKIP "The filesystem that holds /var could not be determined from the df output." ""
elif [ "$f_var" = "/" ]; then
  result LOW "/var is part of the root filesystem. Runaway logs, audit trails, core files or mail spools can fill / and stop the system." \
"On ZFS root, new installations create a separate rpool/ROOT/<be>/var dataset; for an existing boot environment set a quota or reservation instead. Plan a separate /var at the next rebuild."
else
  result PASS "/var is a separate filesystem (mounted on $f_var)." ""
fi

begin FS-002 "$CAT" "/tmp (tmpfs) has a size limit"
cmd 'nawk '\''$4 == "tmpfs"'\'' /etc/vfstab'
if [ ! -s "$O" ]; then
  result SKIP "No tmpfs entry in /etc/vfstab." ""
elif nawk '$3 == "/tmp" && $7 !~ /size=/' "$O" | grep . >/dev/null; then
  result LOW "/tmp is a tmpfs without a size limit. tmpfs is backed by swap, so any user can exhaust virtual memory by filling /tmp and bring the system to a halt." \
"Edit the /tmp line in /etc/vfstab and add a size option sized for your workload (applies at next boot):
+ swap	-	/tmp	tmpfs	-	yes	size=2048m"
else
  result PASS "The /tmp tmpfs has a size limit." ""
fi

begin FS-003 "$CAT" "Local filesystems nearly full"
cmd '{ df -k -F ufs; df -k -F zfs; } 2>/dev/null | nawk '\''$1 != "Filesystem" && $(NF-1) + 0 >= 90'\'''
if [ -s "$O" ]; then
  result LOW "$(olines) UFS/ZFS filesystem(s) are at or above 90% capacity. A full filesystem stops logging and auditing and can halt services." \
"Find what is using the space and clean up or extend the filesystem:
$ du -dk <mountpoint> | sort -n | tail -20"
else
  result PASS "No UFS or ZFS filesystem is at or above 90% capacity." ""
fi

if have zpool; then
  begin FS-004 "$CAT" "ZFS pool health"
  cmd 'zpool status -x'
  if egrep 'all pools are healthy|no pools available' "$O" >/dev/null; then
    result PASS "All ZFS pools are healthy." ""
  elif [ $RC -ne 0 ] && [ "$(olines)" -le 1 ]; then
    result SKIP "zpool status could not be run in this context." ""
  else
    result MEDIUM "At least one ZFS pool is degraded, faulted or has errors (see output). Redundancy is reduced and a further failure may lose data." \
"Follow the 'action' line in the output. Typically replace the failed device and let it resilver:
$ zpool replace <pool> <failed-device> <new-device>
$ zpool status <pool>"
  fi
fi

# ===========================================================================
# SOFTWARE
# ===========================================================================
CAT="Software and patching"

begin PKG-001 "$CAT" "Installed patch / SRU level"
if [ "$SOL" -eq 11 ]; then
  # The pkg client is deliberately not used: even "pkg list" rewrites files
  # under /var/pkg. The same facts are read straight from the image metadata.
  cmd 'ls /var/pkg/publisher/*/pkg/entire | sed -e "s/%2C/,/g" -e "s/%3A/:/g"'
  cmd 'egrep "^(prefix|origins|mirrors) " /var/pkg/pkg5.image'
  result INFO "The version of the 'entire' package identifies the installed Solaris release and SRU (read from the package image metadata, because the pkg command itself updates files under /var/pkg). This script works offline and cannot tell whether it is the latest; compare it with the current SRU on My Oracle Support (Doc ID 2433412.1 for 11.4)." ""
else
  cmd 'uname -v'
  p_kp=$(sed -n '1p' "$O")
  cmd 'ls -t /var/sadm/patch | sed -n "1,10p"'
  case "$p_kp" in
    Generic_15040[01]-*|Generic_Virtual)
      result INFO "Kernel patch level ($p_kp) and the ten most recently applied patches. This script works offline and cannot tell whether these are current; compare with the latest Recommended patchset / Critical Patch Update on My Oracle Support." "" ;;
    Generic*)
      result MEDIUM "The running kernel is at patch level $p_kp. Kernel fixes for Solaris 10 have for years been delivered in the 150400 (SPARC) / 150401 (x86) patch series, so this kernel predates them and is missing a long list of security fixes." \
"Download the current Recommended patchset from My Oracle Support and apply it to an alternate boot environment with Live Upgrade (lucreate / installpatchset / luactivate), then reboot into it at a maintenance window." ;;
    *)
      result INFO "Kernel version ($p_kp) and the ten most recently applied patches, for reference." "" ;;
  esac

  begin PKG-005 "$CAT" "Partially installed packages"
  cmd 'pkginfo -p'
  if [ -s "$O" ] && [ $RC -eq 0 ]; then
    result LOW "$(olines) package(s) are only partially installed (see output). An interrupted package or patch installation leaves files in an undefined state, and later patches for that package may not apply." \
"Check what is wrong with each one, then reinstall or remove it:
$ pkgchk -n <package>
$ pkgrm <package>"
  else
    result PASS "No partially installed packages." ""
  fi
fi

begin PKG-002 "$CAT" "Recent patch activity"
if [ "$SOL" -eq 11 ]; then
  cmd 'find /var/pkg/state/installed -prune -mtime +180 -print; ls -ld /var/pkg/state/installed'
else
  cmd 'find /var/sadm/patch -prune -mtime +180 -print; ls -ld /var/sadm/patch'
fi
p_old=$(nawk '$1 ~ /^\// && !/No such file/ { n++ } END { print n+0 }' "$O")
if [ "$SOL" -eq 10 ] && [ ! -d /var/sadm/patch ]; then
  result SKIP "/var/sadm/patch does not exist, so the date of the last patch installation could not be determined." ""
elif [ "$p_old" -gt 0 ]; then
  if [ "$SOL" -eq 11 ]; then
    p_fix="With a configured support repository, update into a new boot environment and reboot into it at a maintenance window (the current environment stays available for rollback):
$ pkg update --be-name sru-$(date '+%Y%m%d')"
  else
    p_fix="Download the current Recommended patchset from My Oracle Support and apply it to an alternate boot environment with Live Upgrade (lucreate / installpatchset / luactivate)."
  fi
  result MEDIUM "No package or patch has been installed for more than 180 days. Oracle releases security fixes monthly (SRUs) and quarterly (Critical Patch Updates), so this system is very likely missing security patches." "$p_fix"
else
  result PASS "Packages or patches were installed within the last 180 days." ""
fi

begin PKG-003 "$CAT" "Compilers installed"
cmd 'ls -l /usr/bin/gcc /usr/bin/g++ /usr/bin/cc /usr/sfw/bin/gcc /opt/csw/bin/gcc /usr/local/bin/gcc /opt/SUNWspro/bin/cc /opt/solarisstudio*/bin/cc /opt/developerstudio*/bin/cc 2>/dev/null'
if [ -s "$O" ]; then
  result LOW "A compiler is installed. On production servers a compiler makes it easier for an intruder to build exploits and tools locally." \
"If builds are not done on this host, remove the compiler package or restrict it to a build group:
$ chmod 750 <compiler-binary>; chgrp <build-group> <compiler-binary>"
else
  result PASS "No compiler found in the usual locations." ""
fi

if [ -f /var/pkg/pkg5.image ]; then
  begin PKG-004 "$CAT" "Package signature policy"
  cmd 'egrep "^signature-policy" /var/pkg/pkg5.image'
  case "$(nawk -F= '{ gsub(/[ \t]/, "", $2); print $2 }' "$O" | sed -n '1p')" in
    ignore)
      result LOW "The image signature-policy is 'ignore': signatures on packages are not checked at all, so a tampered or substituted package from a repository or mirror would be installed without warning." \
"Restore the default, which verifies every signature that is present:
$ pkg set-property signature-policy verify" ;;
    *)
      result PASS "Package signatures are verified (signature-policy is not 'ignore'; the default is 'verify')." "" ;;
  esac
fi

# ===========================================================================
# KNOWN VULNERABILITIES
# ===========================================================================
# The kernel, patch and component levels of this host compared with a list of
# well-known Solaris vulnerabilities that is built into the script. Nothing is
# probed or exploited, and nothing is looked up online.
CAT="Known vulnerabilities"
V_ASOF="December 2026"
V_NOTE="This result comes from comparing version and patch data with a list built into the script (data as of $V_ASOF). Nothing was probed or exploited, and vulnerabilities published later are not in the list."
V_FIX10="Apply the patch named above, or better the current Recommended patchset / Critical Patch Update from My Oracle Support, to an alternate boot environment with Live Upgrade and reboot into it at a maintenance window."
V_FIX11="With a configured support repository, update into a new boot environment and reboot into it at a maintenance window:
$ pkg update --be-name sru-$(date '+%Y%m%d')"

# s10_rev "ID ID": highest installed revision of a Solaris 10 patch (the SPARC
# and x86 IDs are both given); empty when it is not installed.
s10_rev() {
  nawk -v ids="$1" 'BEGIN { n = split(ids, w, " ") }
    $1 == "Patch:" { split($2, p, "-"); for (i = 1; i <= n; i++) if (p[1] == w[i] && p[2] + 0 > m) m = p[2] + 0 }
    END { if (m > 0) print m }' "$TMP/patchlist"
}

# cve_s10 ID TITLE SEVERITY FILE "PATCHIDS" MINREV SETUID(0/1) TEXT
cve_s10() {
  begin "$1" "$CAT" "$2"
  v_need=$(printf '%02d' "$6")
  v_alt=$(printf '%s\n' "$5" | tr ' ' '|')
  if [ ! -f "$4" ]; then
    cmd "ls -l $4"
    result PASS "$4 is not installed, so this host is not exposed." ""
    return
  fi
  cmd "ls -l $4; egrep 'Patch: ($v_alt)-' $TMP/patchlist | cut -c1-70"
  v_r=$(s10_rev "$5")
  v_ids=$(printf '%s\n' "$5" | sed 's/ / (SPARC) or /; s/$/ (x86)/')
  if [ "${v_r:-0}" -ge "$6" ]; then
    result PASS "Patch revision -$(printf '%02d' "$v_r") is installed; the fix arrived with revision -$v_need of patch $v_ids." ""
  elif [ "$7" -eq 1 ] && ! sed -n '1p' "$O" | nawk 'substr($1,4,1) ~ /[sS]/' | grep . >/dev/null; then
    result PASS "The fixing patch is not installed, but the setuid bit has been removed from $4, so the flaw cannot be used to gain privilege." ""
  else
    if [ -n "$v_r" ]; then v_have="revision -$(printf '%02d' "$v_r") is installed"; else v_have="the patch is not installed"; fi
    v_fix="$V_FIX10"
    if [ "$7" -eq 1 ]; then
      v_fix="$v_fix
If the program is not used on this host, removing its setuid bit closes the hole straight away:
$ chmod u-s $4"
    fi
    result "$3" "$8 The fix is in patch $v_ids, revision -$v_need or later; $v_have. A later patch that replaces this one would also contain the fix. $V_NOTE" "$v_fix"
  fi
}

# cve_s11 ID TITLE SEVERITY FILE MINSRU SETUID(0/1) TEXT   (Solaris 11.4)
cve_s11() {
  begin "$1" "$CAT" "$2"
  cmd "uname -v; ls -l $4"
  if [ ! -f "$4" ]; then
    result PASS "$4 is not installed, so this host is not exposed." ""
  elif [ "$V_SRU" -ge "$5" ]; then
    result PASS "This host runs Solaris 11.4 SRU $V_SRU; the fix is in SRU $5 and later." ""
  elif [ "$6" -eq 1 ] && ! sed -n '2p' "$O" | nawk 'substr($1,4,1) ~ /[sS]/' | grep . >/dev/null; then
    result PASS "SRU $V_SRU predates the fix, but the setuid bit has been removed from $4, so the flaw cannot be used to gain privilege." ""
  else
    result "$3" "$7 The fix is in Solaris 11.4 SRU $5 and later; this host runs SRU $V_SRU. $V_NOTE" "$V_FIX11"
  fi
}

if [ "$ILLUMOS" -eq 1 ]; then
  begin CVE-ILLUMOS "$CAT" "illumos kernel build compared with known vulnerabilities"
  cmd 'uname -v; sed -n 1p /etc/release; ls /var/pkg/publisher/*/pkg/system%2Fkernel 2>/dev/null | sed -e "s/%2C/,/g" -e "s/%3A/:/g"'
  V_KD=$(nawk -F: 'NF > 1 && $NF ~ /^20[0-9][0-9][01][0-9][0-3][0-9]T/ { d = substr($NF, 1, 8); if (d > m) m = d } END { print m }' "$O")
  if isnum "$V_KD"; then
    MSG=""; SEV=""
    if [ "$V_KD" -lt 20201022 ]; then
      sev_up HIGH; add_msg "CVE-2020-27678: buffer overflow in libpam (parse_user_name), reachable before login through SSH keyboard-interactive authentication and giving root. Public exploits exist. Fixed in illumos on 2020-10-22."
    fi
    if [ "$V_KD" -lt 20230430 ]; then
      sev_up MEDIUM; add_msg "CVE-2023-31284: kernel stack overflow through /dev/net (ddi_parse), reachable from any zone; a crash and possibly privilege escalation. Fixed on 2023-04-30."
    fi
    if [ "$V_KD" -lt 20261201 ]; then
      sev_up HIGH; add_msg "CVE-2026-114586: out-of-bounds read and write in STREAMS (timod, I_FDINSERT, audit_sock) that lets a local user modify kernel memory and become root. Fixed on 2026-12-01."
    fi
    if [ -n "$MSG" ]; then
      result "$SEV" "The installed kernel package was built on $V_KD, before the fix for:
${MSG}Distributions publish a few days after a fix reaches illumos, so a build dated shortly after a fix may still lack it. $V_NOTE" \
"Update to the current release of the distribution into a new boot environment and reboot into it:
$ pkg update"
    else
      result PASS "The installed kernel package was built on $V_KD, after the fixes for the illumos vulnerabilities in the built-in list (CVE-2020-27678, CVE-2023-31284, CVE-2026-114586). A build dated only a few days after a fix may still lack it." ""
    fi
  else
    result SKIP "The build date of the kernel package could not be read from the package metadata, so the kernel could not be compared with known illumos vulnerabilities." ""
  fi

elif [ "$SOL" -eq 10 ]; then
  begin CVE-LEVEL "$CAT" "Patch inventory for the vulnerability checks"
  cmd "showrev -p > $TMP/patchlist 2>/dev/null; wc -l < $TMP/patchlist; uname -v; sed -n 1p /etc/release" 600
  result INFO "The list of installed patches (showrev -p reads the package database, including patches that were already part of the installed update release) is used by the checks that follow. $V_NOTE" ""

  V_KID=$(uname -v | sed -n 's/^Generic_\([0-9][0-9]*\)-\([0-9][0-9]*\).*/\1/p')
  V_KREV=$(uname -v | sed -n 's/^Generic_\([0-9][0-9]*\)-\([0-9][0-9]*\).*/\2/p')
  begin CVE-KERNEL "$CAT" "Kernel patch level compared with known kernel vulnerabilities"
  cmd "uname -v; egrep 'Patch: (15315[34]|15040[01])-' $TMP/patchlist | cut -c1-40"
  if [ -z "$V_KID" ]; then
    result SKIP "The kernel does not report a Generic_<patch>-<revision> level (normal in a branded zone), so it could not be compared." ""
  else
    v_new=$(s10_rev "153153 153154")
    case "$V_KID" in
      153153|153154) v_gen=6 ;;
      150400|150401) v_gen=5 ;;
      148888|148889|147147|147148) v_gen=4 ;;
      147440|147441) v_gen=3 ;;
      *) v_gen=1 ;;
    esac
    MSG=""; SEV=""
    if [ $v_gen -le 1 ]; then
      sev_up HIGH; add_msg "CVE-2017-3623 (EBBISLAND): remote root through the kernel RPC code, with a public exploit. Oracle states that kernels patched after 26 January 2012 are not affected; this kernel line is older."
    fi
    if [ $v_gen -le 1 ] && [ "$ARCH" = "i386" ]; then
      sev_up HIGH; add_msg "CVE-2012-0217: local root on Intel 64-bit processors (sysret). Fixed by the October 2012 Critical Patch Update."
    fi
    if [ $v_gen -eq 3 ]; then
      sev_up MEDIUM; add_msg "This kernel line dates from 2011-2012. Depending on the revision it may still be exposed to CVE-2017-3623 (remote root through RPC, fixed in kernels patched after 26 January 2012) and, on x86, CVE-2012-0217 (local root, fixed October 2012)."
    fi
    if [ $v_gen -lt 5 ] || { [ $v_gen -eq 5 ] && [ "$V_KREV" -lt 52 ]; }; then
      sev_up HIGH; add_msg "CVE-2017-3629 and CVE-2017-3630 (Stack Clash): local root by colliding the stack with other memory; the technique is public. Fixed in 150400-52 (SPARC) / 150401-52 (x86) at the latest."
    fi
    if [ $v_gen -lt 5 ] || { [ $v_gen -eq 5 ] && [ "$V_KREV" -lt 62 ]; }; then
      sev_up MEDIUM; add_msg "CVE-2018-1171: local privilege escalation in the kernel. Fixed in 150400-62 / 150401-62."
    fi
    if [ $v_gen -le 5 ] && [ -z "$v_new" ]; then
      sev_up MEDIUM; add_msg "No patch from the current kernel line 153153 (SPARC) / 153154 (x86) is installed. That line started in October 2020 and carries every kernel security fix since (latest known revision: -09, January 2026)."
    fi
    if [ -n "$MSG" ]; then
      result "$SEV" "The running kernel is at patch level $V_KID-$V_KREV. Compared with the built-in list it lacks:
${MSG}$V_NOTE" "$V_FIX10"
    elif [ -n "$v_new" ] && [ "$v_new" -lt 9 ] || { [ $v_gen -eq 6 ] && [ "$V_KREV" -lt 9 ]; }; then
      result LOW "The kernel is on the current patch line, but a newer revision exists (153153-09 / 153154-09, January 2026). $V_NOTE" "$V_FIX10"
    else
      result PASS "The kernel patch level ($V_KID-$V_KREV${v_new:+, with kernel patch revision -$v_new of the 153153/153154 line installed}) contains the fixes for the kernel vulnerabilities in the built-in list." ""
    fi
  fi

  cve_s10 CVE-2020-14871 "libpam overflow reachable through SSH (CVE-2020-14871)" HIGH /lib/libpam.so.1 "153074 153075" 1 0 \
"A stack overflow in the PAM library (parse_user_name) can be triggered before login through SSH keyboard-interactive authentication and gives root. Public exploits exist and it has been used in real intrusions. Until patched, 'PAMAuthenticationViaKBDInt no' and 'KbdInteractiveAuthentication no' in sshd_config block the SSH route."
  cve_s10 CVE-2017-3622 "CDE dtappgather local root, EXTREMEPARR (CVE-2017-3622)" HIGH /usr/dt/bin/dtappgather "152649 152650" 2 1 \
"The setuid-root CDE helper dtappgather lets any local user become root. The exploit was published in the 2017 Shadow Brokers leak and is included in common attack frameworks."
  cve_s10 CVE-2019-2832 "CDE dtprintinfo local root (CVE-2019-2832)" HIGH /usr/dt/bin/dtprintinfo "153060 153061" 1 1 \
"A buffer overflow in the setuid-root CDE program dtprintinfo lets any local user become root. Public exploits exist for SPARC and x86. Revision -02 of the same patch fixes later dtprintinfo flaws and is preferable."
  cve_s10 CVE-2020-2696 "CDE dtsession local root (CVE-2020-2696, CVE-2020-2851, CVE-2021-2167)" HIGH /usr/dt/bin/dtsession "125279 125280" 10 1 \
"Flaws in the setuid-root CDE session manager dtsession and its library libDtSvc let a local user become root; a public exploit exists for CVE-2020-2696 on x86. Revision -08 fixed CVE-2020-2696, -09 CVE-2020-2851 and -10 CVE-2021-2167."
  cve_s10 CVE-2020-2771 "whodo / w heap overflow (CVE-2020-2771)" MEDIUM /usr/sbin/whodo "142529 142530" 2 0 \
"A heap overflow in the setuid-root programs whodo and w can be triggered by any local user. Oracle rates the impact as low; the researcher who found it describes memory corruption in a setuid-root program."

  begin CVE-2007-0882 "$CAT" "telnet login without a password (CVE-2007-0882)"
  cmd "sed -n 1p /etc/release; egrep 'Patch: (120068|120069)-' $TMP/patchlist | cut -c1-40; svcs -H -o state svc:/network/telnet:default 2>/dev/null"
  v_u=$(sed -n 's/.*_u\([0-9][0-9]*\)wos.*/\1/p' /etc/release | sed -n '1p')
  v_r=$(s10_rev "120068 120069")
  if [ "${v_u:-0}" -ge 4 ] || [ "${v_r:-0}" -ge 2 ]; then
    result PASS "This release (update ${v_u:-unknown}) or the installed patch 120068/120069 contains the in.telnetd fix." ""
  elif grep '^online' "$O" >/dev/null; then
    result HIGH "The telnet service is enabled and in.telnetd predates the fix for CVE-2007-0882: 'telnet -l -froot <host>' logs in as any user, including root, without a password. $V_NOTE" \
"Disable telnet now, then apply patch 120068-02 (SPARC) / 120069-02 (x86) or later:
$ svcadm disable svc:/network/telnet:default"
  else
    result MEDIUM "in.telnetd predates the fix for CVE-2007-0882 (login as any user without a password). The telnet service is not enabled, so the flaw is dormant until someone enables it. $V_NOTE" "$V_FIX10"
  fi

else
  V_SRU=""
  if [ "$S114" -eq 1 ]; then
    V_SRU=$(printf '%s\n' "$KVER" | nawk -F. '{ print $3 }')
  fi
  if isnum "$V_SRU"; then
    begin CVE-LEVEL "$CAT" "Solaris 11.4 SRU level compared with released security updates"
    cmd 'uname -v'
    # SRUs that carried a quarterly Critical Patch Update: 2, 5, 8 ... 89
    # (monthly numbering to SRU 91), then 92, 94 and 96 (October 2026).
    v_miss=$(nawk -v s="$V_SRU" 'BEGIN { n = 0; for (i = 2; i <= 89; i += 3) if (i > s) n++; if (s < 92) n++; if (s < 94) n++; if (s < 96) n++; print n }')
    if [ "$v_miss" -eq 0 ]; then
      result PASS "This host runs Solaris 11.4 SRU $V_SRU, which is at or beyond the newest SRU in the built-in list (SRU 96, October 2026). $V_NOTE" ""
    else
      v_sev=LOW
      if [ "$v_miss" -ge 2 ]; then v_sev=MEDIUM; fi
      if [ "$v_miss" -ge 8 ]; then v_sev=HIGH; fi
      result "$v_sev" "This host runs Solaris 11.4 SRU $V_SRU. $v_miss quarterly Critical Patch Update(s) have been released since, up to SRU 96 (October 2026) in the built-in list. Each one fixes kernel, library and service vulnerabilities; several from 2026 are rated critical for services reachable over the network. $V_NOTE" "$V_FIX11"
    fi

    cve_s11 CVE-2018-14665 "Xorg local root (CVE-2018-14665)" HIGH /usr/bin/Xorg 3 1 \
"The setuid-root X server accepts -logfile and -modulepath from any user, which lets a local user overwrite any file or load code as root. Public exploits exist, including one written for Solaris 11.4."
    cve_s11 CVE-2019-3010 "xscreensaver local root (CVE-2019-3010)" HIGH /usr/bin/xscreensaver 12 1 \
"The setuid-root xscreensaver on Solaris 11.4 lets a local user create files as root and so become root. A public exploit exists."
    cve_s11 CVE-2020-14871 "libpam overflow reachable through SSH (CVE-2020-14871)" MEDIUM /lib/libpam.so.1 26 0 \
"A stack overflow in the PAM library (parse_user_name). On Solaris 9, 10 and 11.0 it gives root before login through SSH; from 11.1 the user name is truncated first, which blocks the known SSH route, but the flaw remains in the library. Published sources disagree on whether late builds of SRU 24 and 25 already contain the fix; SRU 26 certainly does."
    cve_s11 CVE-2020-2771 "whodo / w heap overflow (CVE-2020-2771)" MEDIUM /usr/sbin/whodo 15 0 \
"A heap overflow in the setuid-root programs whodo and w can be triggered by any local user. Oracle rates the impact as low; the researcher who found it describes memory corruption in a setuid-root program."
    cve_s11 CVE-2021-4034 "polkit pkexec (CVE-2021-4034, PwnKit)" MEDIUM /usr/bin/pkexec 42 1 \
"The setuid-root pkexec mishandles an empty argument list. The public exploits rely on a feature of the Linux C library and no Solaris exploit is known, but Oracle lists Solaris 11.4 as affected."
  else
    begin CVE-LEVEL "$CAT" "Solaris 11 release compared with known vulnerabilities"
    cmd 'uname -v; ls /var/pkg/publisher/*/pkg/entire 2>/dev/null | sed -e "s/%2C/,/g" -e "s/%3A/:/g"'
    # 11.3 package versions look like 0.175.3.<SRU>.0.<build>.0; from SRU 36
    # on the build number is the extended-support update level (36.<n>).
    v_e=$(nawk -F- '{ print $NF }' "$O" | nawk -F'[.:]' '$1 == 0 && $2 == 175 { k = $3 * 1000000 + $4 * 1000 + $6; if (k > m) { m = k; v = $3 " " $4 " " $6 } } END { print v }')
    set -- $v_e
    v_min=${1:-}; v_s=${2:-0}; v_b=${3:-0}
    if [ -z "$v_min" ]; then
      result SKIP "The Solaris 11 release level could not be read from the package metadata, so it could not be compared with known vulnerabilities." ""
    else
      MSG=""; SEV=""
      if [ "$v_min" -lt 3 ] || [ "$v_s" -lt 22 ]; then
        sev_up HIGH; add_msg "CVE-2017-3629 / 3630 / 3631 (Stack Clash): local root; a public exploit for Solaris 11 exists. Fixed in 11.3 SRU 22."
      fi
      if [ "$v_min" -lt 3 ] || [ "$v_s" -lt 36 ] || [ "$v_b" -lt 14 ]; then
        sev_up HIGH; add_msg "CVE-2019-3010: local root through the setuid xscreensaver; public exploit. Fixed in 11.3 update 36.14."
      fi
      if [ "$v_min" -lt 3 ] || [ "$v_s" -lt 36 ] || [ "$v_b" -lt 20 ]; then
        sev_up HIGH; add_msg "CVE-2020-2944 and CVE-2020-2851: local root through the setuid CDE programs sdtcm_convert and dtsession; public exploit for the first. Fixed in 11.3 update 36.20."
      fi
      if [ "$v_min" -lt 3 ] || [ "$v_s" -lt 36 ] || [ "$v_b" -lt 22 ]; then
        sev_up HIGH; add_msg "CVE-2020-14871: overflow in the PAM library; on 11.0 it gives root before login through SSH. Fixed in 11.3 update 36.23 (one source says 36.22)."
      fi
      if [ "$v_min" -lt 3 ] || [ "$v_s" -lt 36 ] || [ "$v_b" -lt 25 ]; then
        sev_up HIGH; add_msg "CVE-2021-3156 (sudo, Baron Samedit): any local user becomes root if sudo is installed. Fixed in 11.3 update 36.25."
      fi
      if [ "$v_s" -lt 36 ] || [ "$v_b" -lt 37 ]; then
        sev_up MEDIUM; add_msg "The newest extended-support update for 11.3 in the built-in list is 36.37 (October 2026)."
      fi
      if [ -z "$SEV" ]; then
        result PASS "The newest 'entire' package in the image is Solaris 11.$v_min, SRU $v_s, update level $v_b, which contains the fixes in the built-in list." ""
      else
      result "$SEV" "The newest 'entire' package in the image is Solaris 11.$v_min, SRU $v_s, update level $v_b. Compared with the built-in list it lacks:
${MSG}Solaris 11.0 to 11.3 receive fixes only under extended support, and many fixes exist only in 11.4. $V_NOTE" \
"Upgrade to Solaris 11.4 and its current SRU. If the host must stay on 11.3, apply the latest extended-support update (ESU)."
      fi
    fi
  fi
fi

# --- sudo and bash: third-party builds and illumos carry the upstream version
# number, so that is compared. Oracle's own packages keep an old version
# number and receive fixes as patches, so they are judged by patch or SRU.
begin CVE-SUDO "$CAT" "sudo version compared with known vulnerabilities"
cmd 'for s in /usr/bin/sudo /usr/local/bin/sudo /opt/csw/bin/sudo /opt/sfw/bin/sudo /usr/sfw/bin/sudo; do [ -x $s ] && echo "$s: `$s -V 2>/dev/null | sed -n 1p`"; done'
if [ ! -s "$O" ]; then
  result PASS "sudo is not installed in any of the usual locations." ""
else
  cp "$O" "$TMP/l2"
  MSG=""; SEV=""
  v_pwf=0
  if [ "$MYUID" = "0" ] && [ -n "$(sudoers_files)" ]; then
    cmd 'sudoers_files | while read f; do grep -v "^[[:space:]]*#" "$f" | grep "pwfeedback" | grep -v "!pwfeedback"; done'
    if [ -s "$O" ]; then v_pwf=1; fi
  fi
  while read v_path v_rest; do
    v_path=${v_path%:}
    v_oracle=0
    if [ "$v_path" = "/usr/bin/sudo" ] && [ "$ILLUMOS" -eq 0 ]; then v_oracle=1; fi
    if [ $v_oracle -eq 1 ] && [ "$SOL" -eq 10 ]; then
      v_r=$(s10_rev "152252 152253")
      if [ "${v_r:-0}" -lt 3 ]; then sev_up MEDIUM; add_msg "$v_path: CVE-2019-14287 (a rule that excludes root, such as '(ALL, !root)', can be bypassed with -u#-1). Fixed in patch 152252-03 / 152253-03."; fi
      if [ "${v_r:-0}" -lt 4 ]; then sev_up HIGH; add_msg "$v_path: CVE-2021-3156 (Baron Samedit: any local user becomes root, no sudo rule needed). Fixed in patch 152252-04 / 152253-04 (February 2021). Installed revision: ${v_r:-none}."; fi
    elif [ $v_oracle -eq 1 ] && isnum "$V_SRU"; then
      if [ "$V_SRU" -lt 15 ]; then sev_up MEDIUM; add_msg "$v_path: CVE-2019-14287 (a rule that excludes root can be bypassed with -u#-1). Fixed in 11.4 SRU 15."; fi
      if [ "$V_SRU" -lt 30 ]; then sev_up HIGH; add_msg "$v_path: CVE-2021-3156 (Baron Samedit: any local user becomes root, no sudo rule needed). Fixed in 11.4 SRU 30."; fi
    elif [ $v_oracle -eq 1 ]; then
      add_msg "$v_path: Oracle's Solaris 11.3 sudo package is covered by the release check above (CVE-LEVEL)."
    else
      printf '%s\n' "$v_rest" | nawk -v p="$v_path" -v pwf="$v_pwf" '{
        v = $NF; pl = 0
        if (match(v, /p[0-9]+$/)) { pl = substr(v, RSTART + 1) + 0; v = substr(v, 1, RSTART - 1) }
        n = split(v, a, "."); if (n < 2 || a[1] !~ /^[0-9]+$/) { print "INFO|" p ": version could not be read."; exit }
        k = ((a[1] * 100 + a[2]) * 1000 + a[3]) * 100 + pl
        if ((k >= 10800200 && k < 10803200) || (k >= 10900000 && k < 10900502)) print "HIGH|" p " (" $NF "): CVE-2021-3156 (Baron Samedit: any local user becomes root, no sudo rule needed). Fixed in 1.8.32 and 1.9.5p2."
        if (k >= 10901400 && k < 10901701) print "MEDIUM|" p " (" $NF "): CVE-2025-32463 (the --chroot option lets a local user load code as root; confirmed on Linux, not confirmed on Solaris). Fixed in 1.9.17p1."
        if (k >= 10800000 && k < 10901202) print "MEDIUM|" p " (" $NF "): CVE-2023-22809 (a user allowed to run sudoedit on one file can edit any file). Fixed in 1.9.12p2."
        if (k < 10802800) print "MEDIUM|" p " (" $NF "): CVE-2019-14287 (a rule that excludes root can be bypassed with -u#-1). Fixed in 1.8.28."
        if (k >= 10800800 && k < 10901701) print "LOW|" p " (" $NF "): CVE-2025-32462 (a rule written for another host can be used on this one with -h). Fixed in 1.9.17p1."
        if (pwf == 1 && k >= 10700100 && k < 10803100) print "HIGH|" p " (" $NF "): CVE-2019-18634 (buffer overflow when pwfeedback is set, which it is in sudoers). Fixed in 1.8.31."
      }' > "$TMP/l"
      while IFS='|' read v_s v_m; do
        case "$v_s" in HIGH|MEDIUM|LOW) sev_up "$v_s" ;; esac
        add_msg "$v_m"
      done < "$TMP/l"
    fi
  done < "$TMP/l2"
  if [ -n "$SEV" ]; then
    result "$SEV" "${MSG}$V_NOTE" \
"Update sudo: for Oracle's package through the patch or SRU named above, for a third-party build from its supplier (the current upstream release is at https://www.sudo.ws). If sudo is not needed, remove it and use RBAC."
  elif [ -n "$MSG" ]; then
    result INFO "$MSG" ""
  else
    result PASS "No installed sudo falls in the version or patch range of the sudo vulnerabilities in the built-in list (CVE-2019-14287, CVE-2019-18634, CVE-2021-3156, CVE-2023-22809, CVE-2025-32462, CVE-2025-32463)." ""
  fi
fi

begin CVE-2014-6271 "$CAT" "bash Shellshock (CVE-2014-6271 and follow-ups)"
cmd 'for b in /usr/bin/bash /usr/local/bin/bash /opt/csw/bin/bash /opt/sfw/bin/bash /usr/sfw/bin/bash; do [ -x $b ] && echo "$b: `$b --version 2>/dev/null | sed -n 1p`"; done'
if [ ! -s "$O" ]; then
  result PASS "bash is not installed in any of the usual locations." ""
else
  # First and last patch level of the Shellshock fixes in each bash series.
  nawk '{
    p = $1; sub(/:$/, "", p); v = ""
    for (i = 2; i <= NF; i++) if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+/) { v = $i; break }
    sub(/[^0-9.].*$/, "", v); n = split(v, a, ".")
    if (n < 3) { print "?|" p; next }
    s = a[1] "." a[2]; f = -1; l = -1
    if (s == "3.0") { f = 17; l = 22 } else if (s == "3.1") { f = 18; l = 23 } else if (s == "3.2") { f = 52; l = 57 }
    else if (s == "4.0") { f = 39; l = 44 } else if (s == "4.1") { f = 12; l = 17 } else if (s == "4.2") { f = 48; l = 53 }
    else if (s == "4.3") { f = 25; l = 30 } else if (a[1] < 3) { f = 9999; l = 9999 }
    if (f < 0 || a[3] + 0 >= l) next
    print (a[3] + 0 < f ? "OPEN|" : "PART|") p " (" v ")"
  }' "$O" > "$TMP/l"
  v_r=""
  if [ "$SOL" -eq 10 ] && [ "$ILLUMOS" -eq 0 ] && grep '|/usr/bin/bash ' "$TMP/l" >/dev/null; then
    cmd "egrep 'Patch: (126546|126547)-' $TMP/patchlist | cut -c1-40"
    v_r=$(s10_rev "126546 126547")
    if [ "${v_r:-0}" -ge 8 ]; then
      grep -v '|/usr/bin/bash ' "$TMP/l" > "$TMP/l2"; cp "$TMP/l2" "$TMP/l"
    elif [ "${v_r:-0}" -ge 6 ]; then
      sed 's,^OPEN|/usr/bin/bash ,PART|/usr/bin/bash ,' "$TMP/l" > "$TMP/l2"; cp "$TMP/l2" "$TMP/l"
    fi
  fi
  if grep '^OPEN' "$TMP/l" >/dev/null; then
    result HIGH "A bash without the Shellshock fixes is installed: $(sed -n 's/^OPEN|//p' "$TMP/l" > "$TMP/l2"; oneline "$TMP/l2"). bash runs commands hidden in environment variables, so anything that passes outside input to a bash script in the environment (CGI programs, DHCP client scripts, restricted SSH commands, sudo rules that keep variables) lets an attacker run commands, often as root. $V_NOTE" \
"Update bash. On Solaris 10 apply patch 126546-08 (SPARC) / 126547-08 (x86) or later; on Solaris 11 update to the current SRU; for a third-party build get the last patch level of its series from the supplier."
  elif grep '^PART' "$TMP/l" >/dev/null; then
    result LOW "bash has the first Shellshock fix but not the complete series of follow-up fixes (CVE-2014-7169, -7186, -7187, -6277, -6278): $(sed -n 's/^PART|//p' "$TMP/l" > "$TMP/l2"; oneline "$TMP/l2"). $V_NOTE" \
"Update bash to the last patch level of its series (Solaris 10: patch 126546-08 / 126547-08 or later)."
  elif grep '^?' "$TMP/l" >/dev/null; then
    result INFO "The version of an installed bash could not be read (see output), so it could not be compared." ""
  else
    result PASS "Every installed bash is at a version or patch level that contains the Shellshock fixes." ""
  fi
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
printf '<title>Solaris security audit - %s</title>\n' "$H_HOST"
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
printf '<h1>Solaris security audit: %s</h1>\n' "$H_HOST"
printf '<p class="sub">Read-only, offline audit generated by solaudit %s</p>\n' "$VERSION"
printf '<div class="card"><dl class="meta">\n'
printf '<dt>Host</dt><dd>%s</dd>\n' "$H_HOST"
printf '<dt>Operating system</dt><dd>%s (SunOS %s, %s, %s)</dd>\n' "$H_OS" "$REL" "$KVER" "$ARCH"
printf '<dt>Zone</dt><dd>%s</dd>\n' "$ZONE"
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
<p><code>local_homes</code> in a command stands for the list of home directories from /etc/passwd that are on local storage (directories under NFS or autofs mount points are left out so the automounter is not triggered); <code>local_homes 100</code> limits it to root and accounts with UID 100 or higher. <code>cert_files</code> lists certificate files (*.crt, *.cer, *.cert, *.pem) under /etc outside the bundled CA trust stores and CA bundle files, and <code>cert_info</code> prints one line per certificate using <code>openssl x509 -noout -text</code> and <code>-checkend</code>. In the privilege-escalation checks, <code>parents</code> adds every parent directory of each path, <code>lsl</code> runs <code>ls -ldL</code> on each path, and <code>risky</code> keeps the entries a non-root user could change (not owned by root, writable by others, writable by a group other than root, sys or bin, or carrying an access control list that gives another user or group write access, which <code>acl_who</code> reads with <code>ls -dV</code> and <code>getfacl</code>); <code>abspaths</code> extracts the absolute paths from a text, <code>go_read</code> keeps files readable by group or others, <code>sudoers_files</code> lists the sudoers files present, and <code>suid_files</code> lists the setuid/setgid files found by the deep scan. Long outputs are truncated in this report. Password hashes and SNMP community strings are never included.</p>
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
