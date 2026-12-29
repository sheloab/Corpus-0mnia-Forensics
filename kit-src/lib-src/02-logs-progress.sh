# SPDX-License-Identifier: MIT OR GPL-2.0-or-later
# Copyright (c) 2026 Corpus-0mnia Forensics (C0F) authors

# ======================= two logs, timer, progress bar, error codes (used by c0f.sh) =======================
# Log 1  collector.log                      inside the encrypted archive: everything, with real names
# Log 2  C0F_<run ID>.support.log           beside the archive, not encrypted: the same lines without the identity of the system.
#        Paths stay complete; only the parts that name somebody or something are replaced:
#        /home/<user1>/...  <output>/...  <kit>/...  <host>  <ip>  <mac>  <email>  phone=<id>
# No password is ever written to either log. Log 1 says who <user1> is.

runid_make() { # random; it says nothing about the system
  RUNID=$(head -c 512 /dev/urandom 2>/dev/null | tr -dc 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789' | cut -c1-8)
  [ "${#RUNID}" = 8 ] || RUNID=$(printf '%s %s' "$$" "$(date +%s%N)" | md5sum | tr 'a-f01' 'A-FXY' | cut -c1-8)
}
# accounts that exist on many systems say nothing about a person
common_user() { case "$1" in ''|root|admin|administrator|user|users|test|guest|owner|server|local|linux|ubuntu|debian|centos|fedora|rocky|almalinux|kali|pi|ec2-user|cloud-user|opc|vagrant|ansible|deploy|docker|git|www|web|http|https|ftp|ssh|mail|backup|data|db|sql|mysql|postgres|oracle|mongodb|redis|nginx|apache|tomcat|jenkins|nagios|zabbix|service|system|daemon|nobody|lost+found|log|logs|file|files|home|tmp|run|time|name|line|item|error|copy|kit|the|and|for|not) return 0;; esac; return 1; }
# scrub_setup DIR : writes DIR/scrub.awk (the rules) and DIR/scrub.map (names of this system), longest name first
scrub_setup() {
  SCRUB="$1/scrub.awk"; SCRUBMAP="$1/scrub.map"; _m="$1/scrub.raw"; : > "$_m"
  sm() { [ -n "$1" ] && [ "${#1}" -ge 2 ] && printf '%s\t%s\n' "$1" "$2" >> "$_m"; }
  sm "$WORKBASE" '<output>/work'; sm "$OUTDIR" '<output>'; sm "$KIT" '<kit>'
  for _h in "$HOST_RAW" "$HOST" "$(cat /proc/sys/kernel/hostname 2>/dev/null)" "$(cat /etc/hostname 2>/dev/null | head -n 1)"; do case "$_h" in localhost|localhost.*) ;; *) sm "$_h" '<host>';; esac; done
  _d=$(cat /proc/sys/kernel/domainname 2>/dev/null); case "$_d" in '(none)'|localdomain) ;; *) sm "$_d" '<domain>';; esac
  for _d in $(awk '$1=="search"||$1=="domain"{for(i=2;i<=NF;i++) print $i}' /etc/resolv.conf 2>/dev/null); do case "$_d" in .|local|localdomain|lan|home|internal) ;; *) sm "$_d" '<domain>';; esac; done
  sm "$(cat /etc/machine-id 2>/dev/null)" '<machine-id>'; sm "$NAME" '<archive>'
  # people: accounts with a normal user number, folders in /home, whoever started C0F
  _n=0; : > "$1/scrub.users"
  { [ -n "$C0F_INVOKER" ] && printf '%s\n' "$C0F_INVOKER"
    awk -F: -v m="$(awk '$1=="UID_MIN"{print $2; exit}' /etc/login.defs 2>/dev/null)" 'BEGIN{if(m=="")m=1000} $3+0>=m+0 && $3+0!=65534 && $3+0!=65535{print $1}' /etc/passwd 2>/dev/null
    for _h in /home/*; do [ -d "$_h" ] && printf '%s\n' "${_h##*/}"; done
    for _h in /home/*/*/.bash_history /home/*/*/.bashrc /home/*/*/.profile; do [ -f "$_h" ] && { _h=${_h%/*}; printf '%s\n' "${_h##*/}"; }; done
  } | awk 'NF && !s[$0]++' > "$1/scrub.names"
  for _u in "$DBL_MU" "$DBL_PU"; do common_user "$_u" || sm "$_u" '<db user>'; done
  while IFS= read -r _u; do common_user "$_u" && continue; _n=$((_n+1)); printf '<user%s> = %s\n' "$_n" "$_u" >> "$1/scrub.users"
    sm "/home/$_u" "/home/<user$_n>"; [ "${#_u}" -ge 3 ] && sm "$_u" "<user$_n>"; done < "$1/scrub.names"
  awk -F'\t' '!s[$1]++{print length($1)"\t"$0}' "$_m" | sort -rn | cut -f2- > "$SCRUBMAP"; rm -f "${_m:?}"
  cat > "$SCRUB" <<'AWK'
function an(c) { return c ~ /[A-Za-z0-9]/ || c > "\176" }
function lastc(s) { return substr(s, length(s), 1) }
# names of this system: only where the text stands alone, not inside a longer word
function names(s, f, t,   o, i, n, p, a) { o = ""; n = length(f)
  while ((i = index(s, f)) > 0) { p = i > 1 ? substr(s, i - 1, 1) : lastc(o); a = substr(s, i + n, 1)
    if ((an(substr(f, 1, 1)) && p != "" && an(p)) || (an(substr(f, n, 1)) && a != "" && an(a))) { o = o substr(s, 1, i); s = substr(s, i + 1); continue }
    o = o substr(s, 1, i - 1) t; s = substr(s, i + n) }
  return o s }
function homes(s,   o, u) { o = ""; while (match(s, /\/home\/[^\/ "'|<>,;:]+/)) { u = substr(s, RSTART + 6, RLENGTH - 6); o = o substr(s, 1, RSTART + 5) ((u in KEEP) ? u : "<user>"); s = substr(s, RSTART + RLENGTH) } return o s }
function ip4(s,   o, t, pre, p, a, b, q, ok) { o = ""
  while (match(s, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) { t = substr(s, RSTART, RLENGTH); pre = o substr(s, 1, RSTART - 1); p = lastc(pre); a = substr(s, RSTART + RLENGTH, 1); b = substr(s, RSTART + RLENGTH + 1, 1); split(t, q, ".")
    ok = q[1] < 256 && q[2] < 256 && q[3] < 256 && q[4] < 256 && length(q[1]) < 4 && length(q[4]) < 4 && !(p != "" && (an(p) || p == ".")) && !(a != "" && an(a)) && !(a == "." && b ~ /[0-9]/) && tolower(pre) !~ /version[ =]$/ && t != "127.0.0.1" && t != "0.0.0.0"
    o = pre (ok ? "<ip>" : t); s = substr(s, RSTART + RLENGTH) }
  return o s }
function ip6(s,   o, t, pre, p, a, n, c) { o = ""
  while (match(s, /[0-9A-Fa-f:]*:[0-9A-Fa-f:]+/)) { t = substr(s, RSTART, RLENGTH); pre = o substr(s, 1, RSTART - 1); p = lastc(pre); a = substr(s, RSTART + RLENGTH, 1); c = t; n = gsub(/:/, "", c)
    if ((p != "" && an(p)) || (a != "" && an(a))) ; else if (length(t) == 17 && n == 5 && t ~ /^[0-9A-Fa-f][0-9A-Fa-f]:.*:[0-9A-Fa-f][0-9A-Fa-f]$/) t = "<mac>"
    else if ((index(t, "::") && length(t) > 3 && n >= 2) || n == 7) t = "<ip>"
    o = pre t; s = substr(s, RSTART + RLENGTH) }
  return o s }
function mail(s,   o, t) { o = ""
  while (match(s, /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9.-]*[A-Za-z]/)) { t = substr(s, RSTART, RLENGTH); if (t !~ /\.(service|socket|timer|mount|automount|slice|target|scope|swap|device|path|conf|log|gz|xz|journal|d)$/) t = "<email>"; o = o substr(s, 1, RSTART - 1) t; s = substr(s, RSTART + RLENGTH) }
  return o s }
# key=value of a person or a session
function ids(s,   o, l, k, r) { o = ""
  while (match(s, /[A-Za-z_][A-Za-z0-9_]*=[^ ,;&"'|)<\t]+/)) { k = substr(s, RSTART, index(substr(s, RSTART), "=") - 1); l = tolower(k); r = RSTART
    if (l in KEY) o = o substr(s, 1, r - 1) k "=<id>"; else { o = o substr(s, 1, r - 1) k "="; s = substr(s, r + length(k) + 1); continue }
    s = substr(s, RSTART + RLENGTH) }
  return o s }
BEGIN { n = 0; while ((getline ln < M) > 0) { i = index(ln, "\t"); n++; F[n] = substr(ln, 1, i - 1); R[n] = substr(ln, i + 1) }
  split("me phone phonenumber tel mobile msisdn session sessionid sess sid token access_token refresh_token id_token auth apikey api_key key secret password passwd pwd pass user username userid login email mail account client_id signature sig", w, " "); for (i in w) KEY[w[i]] = 1
  split("root admin administrator user users test guest ubuntu debian centos fedora kali pi ec2-user vagrant docker git www backup postgres mysql oracle * lost+found", w, " "); for (i in w) KEEP[w[i]] = 1 }
{ s = $0; for (i = 1; i <= n; i++) if (index(s, F[i])) s = names(s, F[i], R[i]); s = homes(s); s = mail(s); s = ip4(s); if (index(s, ":")) s = ip6(s); if (index(s, "=")) s = ids(s); print s; fflush() }
AWK
}
_sup() { [ -n "$SUPLOG" ] && { "$BB" awk -v M="$SCRUBMAP" -f "$SCRUB" >> "$SUPLOG"; } 2>/dev/null; return 0; }
# log: both logs. log_id: names the system or a person, only for log 1. logs: many lines from stdin, both logs.
log() { if [ -n "$C0F_LOG" ]; then _ll="$(utc) $*"; printf '%s\n' "$_ll" >> "$C0F_LOG"; printf '%s\n' "$_ll" | _sup; else EARLY="$EARLY$(utc) $*$NL"; fi; }
log_id() { if [ -n "$C0F_LOG" ]; then printf '%s %s\n' "$(utc)" "$*" >> "$C0F_LOG"; else EARLY_ID="$EARLY_ID$(utc) $*$NL"; fi; }
logs() { "$BB" awk -v t="$(utc)" '{print t" "$0}' > "$C0F_TMP/logs.tmp" 2>/dev/null; cat "$C0F_TMP/logs.tmp" >> "$C0F_LOG"; _sup < "$C0F_TMP/logs.tmp"; }

# ---- time: seconds since the start of the system, so a changed clock does not change it ----
up_now() { if { read -r _u _r < /proc/uptime; } 2>/dev/null && [ -n "$_u" ]; then UPC=${_u%%.*}${_u#*.}; UPC=${UPC#0}; else UPC=$(date +%s)00; fi; }
hmsv() { if [ "$1" -ge 3600 ]; then H=$(printf '%dh%02dm%02ds' $(($1/3600)) $(($1/60%60)) $(($1%60))); else H=$(printf '%dm%02ds' $(($1/60)) $(($1%60))); fi; }
hb() { if [ "$1" -ge 1073741824 ]; then HB="$(($1/1073741824)).$(($1%1073741824*10/1073741824)) GB"; elif [ "$1" -ge 1048576 ]; then HB="$(($1/1048576)).$(($1%1048576*10/1048576)) MB"; else HB="$((($1+1023)/1024)) KB"; fi; }
nz() { _z=${1#"${1%%[!0]*}"}; echo "${_z:-0}"; }

# ---- stages: 1-4 are mixed on Linux, because the items run in the order in which their data would be lost ----
STG_N=7; STG=0; stg_name() { case "$1" in 1) SN="Memory dump";; 2) SN="Live state";; 3) SN="Files";; 4) SN="Analysis";; 5) SN="Report";; 6) SN="Hashing";; 7) SN="Archive + test";; *) SN="Start";; esac; }
for _i in 1 2 3 4 5 6 7; do eval "ST_$_i=0; SR_$_i=0"; done
stage_of_item() { case "$dom:$typ" in D03:*) STG=1;; *:COPY) STG=3;; *:DERIVED) STG=4;; *) STG=2;; esac; }
# lap: the time since the last call belongs to stage $1 (and to domain $2)
lap() { up_now; _d=$((UPC - LAP_UP)); LAP_UP=$UPC; eval "ST_$1=\$((ST_$1 + _d)); SR_$1=1"; [ -n "${2:-}" ] && eval "DT_$2=\$((\${DT_$2:-0} + _d))"; return 0; }
total_h() { up_now; hmsv $(( (UPC - RUN_UP) / 100 )); TOT=$H; }
# stage_end N : closes stage 5, 6 or 7 with one line on the screen and in both logs
stage_end() { lap "$1"; eval "hmsv \$((ST_$1 / 100))"; _sh=$H; total_h; stg_name "$1"; say "$SN finished in $_sh | total $TOT"; }
stage_begin() { STG=$1; stg_name "$1"; log "STAGE $1/$STG_N $SN"; ACT_LAST=""; ACT_UP=$UPC; STALLED=0; BEAT_UP=$UPC; P_NOW=""; P_WHAT=""; P_PCT=-1; }
time_table() { # $1 = number of the first stage that is still open (8 = none)
  _i=1; while [ $_i -le $STG_N ]; do stg_name $_i; eval "_t=\$ST_$_i; _r=\$SR_$_i"
    if [ $_i -ge "$1" ]; then _x=follows; elif [ "$_r" = 1 ]; then hmsv $((_t/100)); _x=$H; else _x="not run"; fi
    [ $_i = 1 ] && [ "${RAM_STATE:-}" != OK ] && _x="$_x   (memory dump: ${RAM_STATE:-not run}; time of the per-process memory)"
    printf ' %-16s %s\n' "$SN" "$_x"; _i=$((_i+1)); done
  total_h; if [ "$1" -gt $STG_N ]; then _x=TOTAL; else _x="TOTAL until now"; fi
  printf ' %-16s %s   (from YES %s to %s)\n' "$_x" "$TOT" "$(printf %s "$RUN_START_UTC" | cut -c1-19)Z" "$(utc | cut -c1-19)Z"
}
domain_table() { for d in $DOMAINS; do _k=${d%%:*}; eval "_t=\${DT_$_k:-}"; [ -n "$_t" ] && [ "$_k" != D99 ] && { hmsv $((_t/100)); printf ' %-3s %-24s %s\n' "$_k" "${d#*_}" "$H"; }; done; return 0; }

# ---- progress display ----
LIVE=0
live_clear() { [ "$LIVE" -gt 0 ] && { printf '\r%s[K' "$ESC"; while [ "$LIVE" -gt 1 ]; do printf '%s[1A%s[K' "$ESC" "$ESC"; LIVE=$((LIVE-1)); done; }; LIVE=0; return 0; }
bar10() { BAR='['; _b=0; while [ $_b -lt 10 ]; do if [ "$1" -lt 0 ]; then BAR="$BAR."; elif [ $_b -lt $(($1/10)) ]; then BAR="$BAR#"; else BAR="$BAR-"; fi; _b=$((_b+1)); done; BAR="$BAR]"; }
# prog_show: P_PCT (percent or -1), P_WHAT (counted text), P_DOM (domain text), P_NOW (item and file), P_ACT (changes whenever something moves)
prog_show() {
  up_now; hmsv $(( (UPC - RUN_UP) / 100 )); _tot=$H; bar10 "$P_PCT"; stg_name "$STG"
  L1="$BAR $STG/$STG_N $SN${P_WHAT:+ | $P_WHAT}${P_DOM:+ | $P_DOM}"; hmsv $(( (UPC - ITEM_UP) / 100 )); L1S="$L1 | step $H | total $_tot"
  if [ ${#L1S} -lt "$LIVE_W" ]; then L1=$L1S; else L1="$L1 | total $_tot"; [ ${#L1} -lt "$LIVE_W" ] || L1="$BAR $STG/$STG_N $SN${P_WHAT:+ | $P_WHAT} | total $_tot"; fi
  if [ "$P_ACT" != "$ACT_LAST" ]; then
    [ "$STALLED" = 1 ] && { hmsv $(( (UPC - ACT_UP) / 100 )); log "RESUMED data is moving again after $H: $P_NOW"; live_clear; printf '[C0F] data is moving again after %s\n' "$H"; }
    STALLED=0; ACT_LAST=$P_ACT; ACT_UP=$UPC
  elif [ "$STALLED" = 0 ] && [ $((UPC - ACT_UP)) -ge 12000 ]; then
    STALLED=1; hmsv $(( (UPC - ACT_UP) / 100 )); log "WARNING no new data for $H: $P_NOW"; live_clear; printf '[C0F] WARNING: no new data for %s: %s\n' "$H" "$P_NOW"
  fi
  if [ "$OUT_TTY" = 1 ]; then
    _w=""; [ "$STALLED" = 1 ] && { hmsv $(( (UPC - ACT_UP) / 100 )); _w="  WARNING: no new data for $H"; }
    live_clear
    printf '%s\n%s\n%s\n' "$L1" "${P_NOW:+  now: $P_NOW}" "$_w" | "$BB" awk -v w=$((LIVE_W - 1)) 'NF{ gsub(/[^ -~]/,"?"); if (length($0) > w) { if (NR == 2 && w > 40) $0 = substr($0,1,18) "..." substr($0, length($0) - (w - 21) + 1); else $0 = substr($0,1,w) } printf "%s%s", (n++ ? "\n" : ""), $0 }'
    LIVE=1; [ -n "$P_NOW" ] && LIVE=2; [ -n "$_w" ] && LIVE=$((LIVE+1))
  fi
  if [ $((UPC - BEAT_UP)) -ge 3000 ]; then BEAT_UP=$UPC; log "PROGRESS $L1"; [ -n "$P_NOW" ] && log "NOW $P_NOW"; [ "$OUT_TTY" = 0 ] && printf '[C0F] still working: %s%s\n' "$L1" "${P_NOW:+ | now: $P_NOW}"; fi
  return 0
}
# scan_tree PID: the processes of this item (one session) -> TREE, TREE_ACT (processor time + bytes), TREE_FILE (open file and position).
# Only /proc is read: the file itself is never touched, so a dead network mount cannot block the display.
scan_tree() {
  TREE=$("$BB" cat /proc/[0-9]*/stat 2>/dev/null | "$BB" awk -v s="$1" '{p=$1; sub(/^.*\) /,""); if ($4==s || p==s || $2==s) {l=l" "p; c+=$12+$13}} END{print c+0 l}'); TREE_ACT=${TREE%% *}; case "$TREE" in *' '*) TREE=${TREE#* };; *) TREE="";; esac
  [ -n "$TREE" ] || { TREE_FILE=""; TREE_READ=0; return 0; }
  _io=""; _fd=""; for _q in $TREE; do _io="$_io /proc/$_q/io"; _fd="$_fd /proc/$_q/fd"; done
  TREE_READ=$("$BB" cat $_io 2>/dev/null | "$BB" awk '$1=="rchar:"{r+=$2} $1=="wchar:"{w+=$2} END{printf "%.0f %.0f", r, w}'); TREE_ACT="$TREE_ACT $TREE_READ"; TREE_READ=${TREE_READ%% *}
  _f=$("$BB" ls -l $_fd /dev/null 2>/dev/null | "$BB" awk -v x1="$WORKBASE" -v x2="$KIT" -v all="${2:-0}" '
    /^\/proc\/[0-9]+\/fd:$/ { p=$0; sub(/^\/proc\//,"",p); sub(/\/fd:$/,"",p); next }
    { i=index($0," -> "); if (!i) next; t=substr($0,i+4); h=substr($0,1,i-1); sub(/^.* /,"",h)
      if (t !~ /^\// || t ~ /^\/(dev|sys)\// || (t ~ /^\/proc\// && t !~ /^\/proc\/kcore/)) next
      if (index(t,x2 "/")==1 || t==x2 || (!all && (index(t,x1)==1))) next
      if (all && t ~ /\.7z(\.[0-9]+)?(\.tmp)?$/) next
      r=p" "h" "t } END{ if (r!="") print r }')
  if [ -n "$_f" ]; then _q=${_f%% *}; _f=${_f#* }; _n=${_f%% *}; TREE_FILE=${_f#* }; TREE_POS=0   # an open folder has a position too, but that is not a number of bytes
    while read -r _a _b; do case "$_a" in pos:) TREE_POS=$_b;; flags:) case "$_b" in *[!0-7]*|"") ;; *) [ $(( 0$_b & 0240000 )) = 0 ] || TREE_POS=0;; esac; break;; esac; done 2>/dev/null < "/proc/$_q/fdinfo/$_n"
    case "$TREE_FILE" in /proc/*) TREE_POS=0;; esac   # /proc/kcore: the position is a memory address, not a number of bytes
  else TREE_FILE=""; TREE_POS=0; fi; return 0
}
# prog_file: the current file of c0f-copy -> PF, PF_SIZE, PF_DONE, PF_N
prog_file() { PF=""; _f4=""; { read -r _f1 _f2 _f3 _f4 < "$C0F_PROGRESS"; } 2>/dev/null; [ -n "$_f4" ] || return 1; PF_SIZE=$(nz "$_f1"); PF_DONE=$(nz "$_f2"); PF_N=$(nz "$_f3"); PF=$_f4; return 0; }
file_text() { # path size done -> FT
  FT=$1; if [ "$2" -ge 16777216 ] 2>/dev/null; then hb "$3"; _x=$HB; hb "$2"; FT="$FT   $_x of $HB"; elif [ "$2" = 0 ] && [ "${3:-0}" -ge 16777216 ] 2>/dev/null; then hb "$3"; FT="$FT   $HB read"; fi; }
# watch_bg PID KIND [TOTAL] : shows progress of a program of stage 5-7 until it ends -> its exit code. KIND: count | read | size | text
watch_bg() {
  _wp=$1; _wk=$2; _wt=${3:-0}; _wi=0; up_now; ITEM_UP=$UPC; _wsc=0
  while alive "$_wp"; do
    if [ $_wi -lt 10 ]; then "$BB" usleep 100000; _wi=$((_wi+1)); continue; fi
    "$BB" usleep 1000000; _wi=$((_wi+1)); P_PCT=-1; P_DOM=""
    case "$_wk" in
      count) if prog_file; then [ "$_wt" -gt 0 ] && { P_PCT=$((PF_N*100/_wt)); [ $P_PCT -gt 100 ] && P_PCT=100; }; P_WHAT="$PF_N/$_wt files ${P_PCT}%"; file_text "$PF" "$PF_SIZE" "$PF_DONE"; P_NOW=$FT; P_ACT="$PF_N $PF_DONE $PF"; else P_ACT=$_wi; fi;;
      read) if [ $((_wi - _wsc)) -ge 3 ]; then _wsc=$_wi; scan_tree "$_wp" 1; P_ACT=$TREE_ACT; [ -n "$TREE_FILE" ] && P_NOW=$TREE_FILE; fi
        hb "${TREE_READ:-0}"; P_WHAT="$HB read"; [ "$_wt" -gt 0 ] && [ -n "${TREE_READ:-}" ] && { P_PCT=$("$BB" awk -v r="$TREE_READ" -v t="$_wt" 'BEGIN{p=int(r*100/t); if (p>100) p=100; print p}'); _x=$HB; hb "$_wt"; P_WHAT="$_x of $HB ${P_PCT}%"; };;
      *) [ $((_wi - _wsc)) -ge 3 ] && { _wsc=$_wi; scan_tree "$_wp" 1; P_ACT=$TREE_ACT; };;
    esac
    prog_show
    if [ -n "${WATCH_CHECK:-}" ] && ! $WATCH_CHECK "$_wp"; then break; fi
  done
  live_clear; wait "$_wp" 2>/dev/null
}

# ---- error text -> code, likely cause, fix. The code is part of the guide: never change or reuse a number (the same list as C0F for Windows) ----
why_table() { cat <<'WHY'
1	no_space	the output filesystem is below its free space reserve	use an output folder on larger external media and run C0F again
2	no space left	the output filesystem is full	use an output folder on larger external media and run C0F again
26	xfs_metadump|e2image|debugfs|dumpe2fs	the filesystem is mounted read-write: the tool refuses to copy its metadata	normal on a running system; for the metadata make a disk image offline or from a snapshot
3	interrupted	Ctrl+C was pressed and confirmed	run C0F again to collect the rest
17	lockdown|avml|/proc/kcore|/dev/crash	the kernel does not allow reading memory (Secure Boot lockdown) or the platform is not supported	take the memory from the hypervisor or cloud snapshot; everything else is still collected
8	input/output error|eio	bad disk sector, failing disk or a dead network mount	check dmesg and the disk health; image the disk before it gets worse
27	stale file handle|transport endpoint	a network or FUSE mount is gone	check the mount (NFS/SMB/FUSE); collect that data on the file server
28	server_tool_crashed|tool_crashed|crashed:	a program of this server crashed: damaged or replaced binary, missing library, or a CPU mismatch	treat the program as evidence: compare its hash with the package (rpm -V / debsums) on a trusted system
10	blocked_by_policy	the program may not run: noexec mount, SELinux/AppArmor, fapolicyd or EDR	run C0F from a folder without noexec; check audit.log and the EDR console
25	access denied for user|authentication failed|login	wrong database user or password, or the login is not allowed from this host	check the login with the DBA and run again
13	permission.denied|operation not permitted|permission_denied|denied	no root rights, or SELinux/AppArmor/EDR/immutable protection blocked the read	run as root (sudo ./c0f); check audit.log for AVC denials and the EDR console
15	can.t connect|connection refused|cannot connect|could not connect	the service is not running or listens somewhere else	check that the service runs; its files on disk are collected anyway
29	expected_but_missing|cmd_missing|command not found	a program that belongs to this system is missing: minimal install, or it was removed	check the package database; a missing standard tool can be a sign of tampering
22	timeout|limit 	the item needed longer than its safety limit (busy system, very many files, or a hung mount)	run again when the system is less busy; see the PROGRESS and NOW lines in the log
4	file name too long|enametoolong	the output path is too long	use a short output folder such as /mnt/usb/c0f
12	read-only file system|cannot create destination	the output folder is not writable	choose another output folder
WHY
}
WHY_AWK='function why_load(f,  l,a){ while ((getline l < f) > 0) { split(l,a,"\t"); WN++; WC[WN]=a[1]; WR[WN]=a[2]; WA[WN]=a[3]; WF[WN]=a[4] } }
function why(s,  i,l){ l=tolower(s); for(i=1;i<=WN;i++) if (l ~ WR[i]) return i; return 0 }
function wcode(i){ return sprintf("C0F-E%03d", i?WC[i]:0) }
function wcause(i){ return i?WA[i]:"not in the list of known causes: read the error text and the lines before it in the log" }
function wfix(i){ return i?WF[i]:"run again with --debug and send the support log" }'
# err_block STATUS REASON RC BYTES DURATION_MS NOTE : one failed item, the same block in both logs
err_block() {
  stg_name "$STG"; hmsv $(($5/1000))
  C0F_EB_CMD="$typ $tool | $(printf '%s' "$cmd" | "$BB" tr '\t\n' '  ' | "$BB" cut -c1-400)" C0F_EB_NOTE="$6" "$BB" awk -v W="$C0F_TMP/why.tsv" -v id="$id" -v st="$1" -v rs="$2" -v rc="$3" -v by="$4" -v el="$H" -v part="$STG/$STG_N $SN, domain $dom $(domdir "$dom")" -v sec="$SEC_NAMES" "$WHY_AWK"'
    BEGIN { why_load(W); n=ENVIRON["C0F_EB_NOTE"]; c=ENVIRON["C0F_EB_CMD"]; i=why(rs " " st " " n " " c); 
      print "ERROR " wcode(i) " " id " | " st (rs!="" ? " (" rs ")" : ""); print "  part   : " part; print "  input  : " c
      print "  output : exit code " rc ", " by " bytes, " el (n!="" ? " | " n : ""); print "  cause  : " wcause(i); print "  fix    : " wfix(i)
      if (sec!="" && i && (WC[i]==10||WC[i]==12||WC[i]==13||WC[i]==17)) print "  check  : possible cause, not proven: a security product blocked it (found on this system: " sec ")" }' </dev/null | logs
}
# err_files: files of the last item that could not be copied, one line each (at most 100 per item; all of them are in failures.csv)
err_files() {
  # parts of an item that failed while the item itself went on (one database of three, one container)
  [ -s "$C0F_SUB" ] && { "$BB" awk -F'\t' -v W="$C0F_TMP/why.tsv" -v id="$id" "$WHY_AWK"'
    BEGIN { why_load(W) } $1!="FAILED" && $1!="DENIED" && $1!="TIMEOUT" { next }
    { n++; if (n<=100) print "ERROR " wcode(why($2 " " $1 " " $3)) " " id " | part of the item: " $1 " (" $2 ") | output: " substr($3,1,200) }' "$C0F_SUB" > "$C0F_TMP/ef.tmp"; [ -s "$C0F_TMP/ef.tmp" ] && logs < "$C0F_TMP/ef.tmp"; }
  [ -s "$ITEM_META" ] || return 0
  "$BB" awk -F'\t' -v W="$C0F_TMP/why.tsv" -v id="$id" "$WHY_AWK"'
    function un(s){ gsub(/\\t/," ",s); gsub(/\\n/," ",s); gsub(/\\\\/,"\\",s); return s }
    BEGIN { why_load(W) } $1=="status" || $1=="OK" || $1=="EMPTY" || $1=="CHANGED_DURING_COPY" || $1=="NOT_FOUND" || $1 ~ /^SKIPPED/ { next }
    { n++; if (n<=100) print "ERROR " wcode(why($1 " " $20)) " " id " | file: " un($2) " | output: " $1 ($20!="-" ? ": " un($20) : "") } END { if (n>100) print "ERROR " id " | " n-100 " more files, see failures.csv in the archive" }' "$ITEM_META" > "$C0F_TMP/ef.tmp"
  [ -s "$C0F_TMP/ef.tmp" ] && logs < "$C0F_TMP/ef.tmp"; return 0
}

# ---- long paths: Windows programs and browsers stop at 260 characters, and the analyst's own folder needs a part of that ----
# Files whose path inside the collection is longer than 100 characters (or whose name is longer than 75) move, with a total of at most 100, to <domain>/_long/<number of their folder>/<name>.
# 99_custody/long-paths.csv and manifest.csv keep the original path. Files of one folder stay together and keep their names; only a very long name is cut.
long_paths() { # OUTROOT
  LP="$1/99_custody/long-paths.csv"; LPM="$C0F_TMP/long.tsv"; : > "$LPM"; ( cd "$1" && find . -type f 2>/dev/null ) | "$BB" awk -v OFS='\t' '
    function cut_name(b,m,  e,i,h,k,c){ if (m>75) m=75; if (length(b)<=m) return b; h=0; for(i=1;i<=length(b);i++) h=(h*31+index(CH,substr(b,i,1)))%16777213; e=""; if (match(b,/\.[A-Za-z0-9]+$/) && RLENGTH<=16) e=substr(b,RSTART)
      k=m-7-length(e); while (k>1 && substr(b,k+1,1) >= "\200" && substr(b,k+1,1) < "\300") k--; return substr(b,1,k) "~" sprintf("%06x",h) e }
    BEGIN{ for(i=33;i<256;i++) CH=CH sprintf("%c",i) }
    { p=substr($0,3); n=split(p,a,"/"); b=a[n]; d=substr(p,1,length(p)-length(b)-1); if ((length(p)<=100 && length(b)<=75) || n<2 || a[1]=="99_custody") next
      if (!(d in N)) N[d]=sprintf("%05d",++c); f=a[1] "/_long/" N[d] "/"; t=f cut_name(b,100-length(f)); if (t in U) t=f sprintf("%04d_",++u) cut_name(b,95-length(f)); U[t]=1; print t, p }' > "$LPM.new"
  [ -s "$LPM.new" ] || { rm -f "${LPM:?}.new"; return 0; }
  while IFS="$TAB" read -r _t _p; do [ -f "$1/$_p" ] || continue; [ -d "$1/${_t%/*}" ] || mkdir -p "$1/${_t%/*}"; mv "$1/$_p" "$1/$_t" 2>/dev/null && printf '%s\t%s\n' "$_t" "$_p" >> "$LPM"; done < "$LPM.new"
  # folders that are empty now only because their files moved
  "$BB" awk -F'\t' '{p=$2; while (sub(/\/[^\/]*$/,"",p) && p ~ /\//) if (!s[p]++) print length(p)"\t"p}' "$LPM" | sort -rn | cut -f2- | while IFS= read -r _p; do rmdir "$1/$_p" 2>/dev/null; done
  rm -f "${LPM:?}.new"; [ -s "$LPM" ] || return 0
  { echo "stored_path,original_path_in_the_collection"; "$BB" awk -F'\t' 'function q(s){gsub(/"/,"\"\"",s); return "\"" s "\""} {print q($1)","q($2)}' "$LPM"; } > "$LP"
  return 0
}
