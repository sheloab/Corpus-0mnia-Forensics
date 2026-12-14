# SPDX-License-Identifier: MIT OR GPL-2.0-or-later
# Copyright (c) 2026 Corpus-0mnia Forensics (C0F) authors

# ======================= D07 / D08 =======================
sessions_now() {
  for u in /var/run/utmp /run/utmp; do [ -f "$u" ] && { c0f-logins utmp "$u" > "$ITEM_OUT/utmp.tsv" 2>"$ITEM_OUT/utmp.stderr.txt"; break; }; done
  has loginctl && { srv loginctl list-sessions --no-pager > "$ITEM_OUT/loginctl-sessions.txt" 2>&1; srv loginctl list-users --no-pager > "$ITEM_OUT/loginctl-users.txt" 2>&1; }
  ps -eo pid,ppid,user:32,tty,lstart,args -ww | awk 'NR==1 || /sshd: |xrdp|Xvnc|vncserver|x11vnc|nxserver|teamviewer|anydesk|rustdesk|screen|tmux|mosh-server|telnetd|dropbear/' > "$ITEM_OUT/remote-session-processes.txt"
  ps -eo pid,ppid,user:32,tty,lstart,comm,args -ww | awk 'NR==1 || ($4!="?" && $9 ~ /^(bash|zsh|sh|ash|dash|ksh|mksh|fish|tcsh|csh)$/)' > "$ITEM_OUT/interactive-shells.txt"
  for p in /proc/[0-9]*; do e=$(tr '\0' '\n' 2>/dev/null < "$p/environ" | grep -E '^(SSH_CONNECTION|SSH_CLIENT)=' | tr '\n' ' '); [ -n "$e" ] && echo "${p##*/} $(cat "$p/comm") $e"; done > "$ITEM_OUT/ssh-connection-env.txt"
  rm_empty "$ITEM_OUT"
  return 0
}
# pam_faillock settings: built-in defaults (linux-pam), then /etc/security/faillock.conf, then arguments on
# pam_faillock.so lines in /etc/pam.d (arguments win). Prints shell assignments FL_*; FL_SRC says where values came from.
faillock_cfg() {
  FL_DENY=3; FL_INT=900; FL_UNLOCK=600; FL_ROOTUNLOCK=; FL_EVENROOT=no; FL_DIR=; FL_SRC=defaults; FL_PAM=no
  if [ -f /etc/security/faillock.conf ]; then
    eval "$(sed 's/#.*//' /etc/security/faillock.conf | awk -F= '{k=$1; v=$2; gsub(/[ \t]/,"",k); gsub(/[ \t]/,"",v)
      if(k=="deny"&&v~/^[0-9]+$/)print "FL_DENY="v; else if(k=="fail_interval"&&v~/^[0-9]+$/)print "FL_INT="v
      else if(k=="unlock_time"){ if(v=="never")v=0; if(v~/^[0-9]+$/)print "FL_UNLOCK="v } else if(k=="root_unlock_time"){ if(v=="never")v=0; if(v~/^[0-9]+$/)print "FL_ROOTUNLOCK="v }
      else if(k=="even_deny_root")print "FL_EVENROOT=yes"; else if(k=="dir"&&v~/^\/[A-Za-z0-9._\/-]+$/)print "FL_DIR="v}')"
    FL_SRC="faillock.conf"
  fi
  if grep -rqsE '^[^#]*pam_faillock\.so' /etc/pam.d /etc/pam.conf; then FL_PAM=yes
    eval "$(grep -rhsE '^[^#]*pam_faillock\.so' /etc/pam.d /etc/pam.conf | sed 's/#.*//' | awk '{for(i=1;i<=NF;i++){ split($i,a,"="); k=a[1]; v=a[2]
      if(k=="deny"&&v~/^[0-9]+$/)print "FL_DENY="v; else if(k=="fail_interval"&&v~/^[0-9]+$/)print "FL_INT="v
      else if(k=="unlock_time"){ if(v=="never")v=0; if(v~/^[0-9]+$/)print "FL_UNLOCK="v } else if(k=="root_unlock_time"){ if(v=="never")v=0; if(v~/^[0-9]+$/)print "FL_ROOTUNLOCK="v }
      else if(k=="even_deny_root")print "FL_EVENROOT=yes"; else if(k=="dir"&&v~/^\/[A-Za-z0-9._\/-]+$/)print "FL_DIR="v }}')"
    FL_SRC="$FL_SRC + pam.d arguments"
  fi
  [ -n "$FL_ROOTUNLOCK" ] || FL_ROOTUNLOCK=$FL_UNLOCK
}
faillock_dirs() { for d in $FL_DIR /run/faillock /var/run/faillock; do [ -d "$d" ] && (cd "$d" && pwd -P); done 2>/dev/null | awk '!s[$0]++'; }
logins_parse() {
  n=0
  for f in /var/run/utmp /run/utmp /var/log/wtmp* /var/log/btmp*; do
    [ -f "$f" ] || continue; b=$(safe "${f#/}")
    case "$f" in *.gz) zcat "$f" > "$C0F_TMP/lg.raw" 2>/dev/null; src="$C0F_TMP/lg.raw";; *.xz) xz -dc "$f" > "$C0F_TMP/lg.raw" 2>/dev/null; src="$C0F_TMP/lg.raw";; *) src=$f;; esac
    c0f-logins utmp "$src" > "$ITEM_OUT/$b.tsv" 2>>"$ITEM_OUT/parser.log" && n=$((n+1))
    rm -f "${C0F_TMP:?}/lg.raw"
  done
  [ -f /var/log/lastlog ] && { c0f-logins lastlog -p /etc/passwd /var/log/lastlog > "$ITEM_OUT/lastlog.tsv" 2>>"$ITEM_OUT/parser.log"; n=$((n+1)); }
  [ -f /var/log/faillog ] && { c0f-logins faillog -p /etc/passwd /var/log/faillog > "$ITEM_OUT/faillog.tsv" 2>>"$ITEM_OUT/parser.log"; n=$((n+1)); }
  [ -f /var/log/tallylog ] && { c0f-logins tallylog -p /etc/passwd /var/log/tallylog > "$ITEM_OUT/tallylog.tsv" 2>>"$ITEM_OUT/parser.log"; n=$((n+1)); }
  faillock_cfg; fl=""; for d in $(faillock_dirs); do for f in "$d"/*; do [ -f "$f" ] && fl="$fl $f"; done; done
  [ -n "$fl" ] && { c0f-logins faillock $fl > "$ITEM_OUT/faillock.tsv" 2>>"$ITEM_OUT/parser.log"; n=$((n+1)); }
  if [ $n -gt 0 ]; then
    { printf 'file\trec\ttime_utc\tanomaly\n'
      for t in "$ITEM_OUT"/*tmp*.tsv; do [ -f "$t" ] && awk -F'\t' -v f="${t##*/}" 'NR>1 && $15!="-" && $15!=""{print f"\t"$1"\t"$14"\t"$15}' "$t"; done; } > "$ITEM_OUT/anomalies.tsv"
    [ "$(wc -l < "$ITEM_OUT/anomalies.tsv")" -le 1 ] && echo "no anomalies in login records" > "$ITEM_OUT/anomalies.tsv"
  fi
  [ $n = 0 ] && { echo "no classic login record files (wtmpdb/lastlog2 systems: see D07-012/013)"; return 11; }; return 0
}
# lockouts.csv: per account, failed-login lockout state at collection time (pam_faillock and pam_tally2 records)
lockouts_table() {
  echo "user,mechanism,failures_in_interval,valid_records,first_fail_utc,last_fail_utc,last_source,deny,unlock_time_s,locked_at_collection,unlock_at_utc,config_source"
  # $1 = file that receives the names of accounts locked at collection time (one per line, raw name)
  lkf=$1; : > "$lkf"
  faillock_cfg; now=$(date +%s); lg="$C0F_OUT/07_accounts_auth/logins"
  r0=" $(awk -F: '$3=="0"{printf "%s ", $1}' /etc/passwd 2>/dev/null)"   # uid 0 accounts: pam_faillock/pam_tally2 exempt them
  [ -f "$lg/faillock.tsv" ] && TZ=UTC awk -F'\t' -v now="$now" -v deny="$FL_DENY" -v iv="$FL_INT" -v ul="$FL_UNLOCK" -v rul="$FL_ROOTUNLOCK" -v er="$FL_EVENROOT" -v r0="$r0" -v lkf="$lkf" -v src="$FL_SRC; pam_faillock in pam.d: $FL_PAM" '
    function q(s){ if(s!="-" && s ~ /^[=+@\t\r-]/) s="\047" s; gsub(/"/,"\"\"",s); return "\"" s "\"" }
    function ts(t){ return strftime("%Y-%m-%dT%H:%M:%SZ",t) }
    NR>1 && $3=="yes" && $7 ~ /^[0-9]+$/ { u=$1; sub(/^\047/,"",u); c[u]++; t[u,c[u]]=$7; if(!(u in hi)||$7+0>hi[u]+0){hi[u]=$7; ls[u]=$5} if(!(u in lo)||$7+0<lo[u]+0) lo[u]=$7 }
    END{ for(u in c){ f=0; for(i=1;i<=c[u];i++) if(hi[u]-t[u,i] < iv) f++
        adm=(index(r0," " u " ")>0); un=adm?rul:ul; lk="no"; ua="-"
        if (adm && er!="yes") { lk="no (uid 0 is not locked without even_deny_root)" }
        else if (deny>0 && f>=deny) { if (un==0) { lk="yes"; ua="never (manual reset: faillock --reset)" } else { ua=ts(hi[u]+un); lk=(hi[u]+un>=now)?"yes":"no (expired)" } }
        if (lk=="yes") print u >> lkf
        print q(u)",faillock,"f","c[u]","ts(lo[u])","ts(hi[u])","q(ls[u])","deny","un","q(lk)","q(ua)","q(src) } }' "$lg/faillock.tsv"
  if [ -f "$lg/tallylog.tsv" ]; then
    td=$(grep -rhsE '^[^#]*pam_tally2?\.so' /etc/pam.d /etc/pam.conf | grep -oE 'deny=[0-9]+' | head -n 1 | cut -d= -f2)
    tu=$(grep -rhsE '^[^#]*pam_tally2?\.so' /etc/pam.d /etc/pam.conf | grep -oE 'unlock_time=[0-9]+' | head -n 1 | cut -d= -f2)
    te=no; grep -rhsE '^[^#]*pam_tally2?\.so' /etc/pam.d /etc/pam.conf | grep -qw even_deny_root && te=yes
    TZ=UTC awk -F'\t' -v now="$now" -v deny="${td:-0}" -v ul="${tu:-0}" -v er="$te" -v lkf="$lkf" -v src="pam_tally2 arguments in pam.d (deny=${td:-not set}, unlock_time=${tu:-not set}, even_deny_root=$te)" '
      function q(s){ if(s!="-" && s ~ /^[=+@\t\r-]/) s="\047" s; gsub(/"/,"\"\"",s); return "\"" s "\"" }
      NR>1 { lk="no"; ua="-"; u=$2; sub(/^\047/,"",u)
        if ($1=="0" && er!="yes") lk="no (uid 0 is not locked without even_deny_root)"
        else if (deny>0 && $3>=deny) { if (ul==0) { lk="yes"; ua="never (manual reset: pam_tally2 --reset)" } else { ua=strftime("%Y-%m-%dT%H:%M:%SZ",$5+ul); lk=($5+ul>=now)?"yes":"no (expired)" } }
        if (lk=="yes") print u >> lkf
        print q(u)",pam_tally2,"$3",-,-,"$4","q($6)","deny","ul","q(lk)","q(ua)","q(src) }' "$lg/tallylog.tsv"
  fi
}
# lock_reason for the account in $u (called inside the users loop: uses $u $pst $expired $stype)
lock_reason() {
  r=""; case "$pst" in LOCKED) r="password-locked(!)";; DISABLED) r="password-disabled(*)";; NO_PASSWORD_SET_OR_LOCKED) r="no-password-or-locked";; esac
  [ "$expired" = YES ] && r="${r:+$r;}account-expired"
  [ "$stype" = no-login ] && r="${r:+$r;}no-login-shell"
  grep -qxF -- "$u" "$st/locked" 2>/dev/null && r="${r:+$r;}failed-login-lockout"
  printf '%s' "${r:--}"
}
# shadow-changes.csv: compare /etc/shadow with /etc/shadow- per account; hashes are never written, only "changed"
shadow_changes() {
  echo "user,change,field,previous,current"
  [ -f /etc/shadow ] && [ -f /etc/shadow- ] || return 0
  TZ=UTC awk -F: '
    function q(s){ if(s!="-" && s ~ /^[=+@\t\r-]/) s="\047" s; gsub(/"/,"\"\"",s); return "\"" s "\"" }
    function d(v){ return (v ~ /^[0-9]+$/ && v>0) ? strftime("%Y-%m-%d",v*86400) " (" v ")" : v }
    function lk(h){ return (substr(h,1,1)=="!") ? "locked(!)" : ((h=="*"||substr(h,1,1)=="*") ? "disabled(*)" : (h=="" ? "empty" : "not-locked")) }
    FNR==NR { o[$1]=$0; next }
    { seen[$1]=1; if (!($1 in o)) { print q($1)",added,-,-,-"; next }
      split(o[$1],a,":"); n=split($0,b,":")
      if (lk(a[2])!=lk(b[2])) print q($1)",lock-state,password,"lk(a[2])","lk(b[2])
      else if (a[2]!=b[2]) print q($1)",password-hash-changed,password,-,-"
      split("lastchg min max warn inactive expire",F," ")
      for (i=3;i<=8;i++) if (a[i]!=b[i]) print q($1)",field-changed,"F[i-2]","q((i==3||i==8)?d(a[i]):a[i])","q((i==3||i==8)?d(b[i]):b[i]) }
    END{ for (u in o) if (!(u in seen)) print q(u)",removed,-,-,-" }' /etc/shadow- /etc/shadow
}
users_table() {
  st="$C0F_TMP/users"; mk "$st"
  umin=$(awk '$1=="UID_MIN"{print $2}' /etc/login.defs 2>/dev/null); umin=${umin:-1000}
  cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | sed 's/#.*//' | grep -vE '^[[:space:]]*$|^[[:space:]]*(Defaults|Cmnd_Alias|Host_Alias|Runas_Alias|User_Alias)' > "$st/sudo-rules"
  ll="$C0F_OUT/07_accounts_auth/logins/lastlog.tsv"
  lockouts_table "$st/locked" > "$ITEM_OUT/lockouts.csv"
  [ -r /etc/passwd ] || return 11
  printf 'user,uid,gid,gecos,home,shell,type,password_status,hash_algorithm,last_password_change,min_days,max_days,warn_days,inactive_days,account_expires,expired,primary_group,groups,sudo,sudo_nopasswd,uid0,home_exists,home_owner,home_mode,authorized_keys,authorized_keys_with_options,crontab,running_processes,last_login_utc,last_login_from,lock_reason\n' > "$ITEM_OUT/users.csv"
  today=$(( $(date +%s) / 86400 ))
  q() { csvq "$1"; }
  awk -F: '{print $1"\037"$3"\037"$4"\037"$5"\037"$6"\037"$7}' /etc/passwd | while IFS="$US" read -r u uid gid gecos home shell; do
    sh=$(awk -F: -v u="$u" '$1==u{print; exit}' /etc/shadow 2>/dev/null)
    pw=$(printf '%s' "$sh" | cut -d: -f2); lc=$(printf '%s' "$sh" | cut -d: -f3); mn=$(printf '%s' "$sh" | cut -d: -f4); mx=$(printf '%s' "$sh" | cut -d: -f5)
    wn=$(printf '%s' "$sh" | cut -d: -f6); ina=$(printf '%s' "$sh" | cut -d: -f7); exp=$(printf '%s' "$sh" | cut -d: -f8)
    case "$pw" in '') pst=EMPTY_NO_PASSWORD;; '!'|'!!'|'*'|'!*'|'*LK*') pst=NO_PASSWORD_SET_OR_LOCKED;; '!'*) pst=LOCKED;; '*'*) pst=DISABLED;; *) pst=ACTIVE;; esac
    [ -z "$sh" ] && pst=NO_SHADOW_ENTRY
    case "$pw" in '!'*) h=${pw#!};; *) h=$pw;; esac
    case "$h" in '$y$'*) alg=yescrypt;; '$gy$'*) alg=gost-yescrypt;; '$7$'*) alg=scrypt;; '$2'?'$'*) alg=bcrypt;; '$6$'*) alg=sha512crypt;; '$5$'*) alg=sha256crypt;; '$1$'*) alg=MD5-WEAK;; '$'*) alg=other;; ''|'*'|'!'|'!!'|'*LK*') alg=-;; *) alg=DES-WEAK;; esac
    lcd=$lc; case "$lc" in ''|0|*[!0-9]*) ;; *) lcd=$(date -u -d "@$((lc*86400))" +%F);; esac
    expd=never; expired=no
    case "$exp" in ''|*[!0-9]*) ;; *) expd=$(date -u -d "@$((exp*86400))" +%F); [ "$exp" -lt "$today" ] && expired=YES;; esac
    case "$shell" in */nologin|*/false|'') stype=no-login;; *) stype=login;; esac
    if [ "$uid" = 0 ]; then typ=root; elif [ "$uid" -ge "$umin" ] 2>/dev/null && [ "$uid" != 65534 ]; then typ=human; else typ=system; fi
    [ "$stype" = login ] && [ "$typ" = system ] && typ="system-with-login-shell"
    pg=$(awk -F: -v g="$gid" '$3==g{print $1; exit}' /etc/group)
    grps=$(awk -F: -v u="$u" '{n=split($4,m,","); for(i=1;i<=n;i++) if(m[i]==u) print $1}' /etc/group | tr '\n' ' ' | sed 's/ $//')
    allg="$pg $grps"; sudo=no; nop=no
    for g in $allg; do case "$g" in sudo|wheel|admin) sudo="yes(group $g)";; esac; done
    sr=$(awk -v n="$u" '{ t=$0; gsub(/[,=]/," ",t); k=split(t,w," "); for(i=1;i<=k;i++) if(w[i]==n){print; next} }' "$st/sudo-rules" 2>/dev/null)
    [ -n "$sr" ] && { sudo="yes(sudoers)"; printf '%s\n' "$sr" | grep -q NOPASSWD && nop=yes; }
    for g in $allg; do sr=$(awk -v n="%$g" '{ t=$0; gsub(/[,=]/," ",t); k=split(t,w," "); for(i=1;i<=k;i++) if(w[i]==n){print; next} }' "$st/sudo-rules" 2>/dev/null)
      [ -n "$sr" ] && { sudo="yes(sudoers %$g)"; printf '%s\n' "$sr" | grep -q NOPASSWD && nop=yes; }; done
    he=no; ho=""; hm=""; [ -d "$home" ] && { he=yes; ho=$(stat -c %U "$home"); hm=$(stat -c %a "$home"); }
    ak=0; ako=0
    for k in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
      [ -f "$k" ] || continue
      ak=$((ak + $(grep -cvE '^[[:space:]]*(#|$)' "$k"))); ako=$((ako + $(grep -cvE '^[[:space:]]*(#|$|(ssh|ecdsa|sk)-)' "$k")))
    done
    case "$pst" in LOCKED|DISABLED|NO_PASSWORD_SET_OR_LOCKED) [ "$ak" -gt 0 ] && echo "$u password_status=$pst authorized_keys=$ak" >> "$st/keylocked";; esac
    [ "$pst" = EMPTY_NO_PASSWORD ] && echo "$u uid=$uid shell=$shell" >> "$st/emptypw"
    [ "$typ" = system-with-login-shell ] && echo "$u uid=$uid shell=$shell" >> "$st/syslogin"
    case "$alg" in *-WEAK) echo "$u $alg" >> "$st/weak";; esac
    [ "$expired" = YES ] && echo "$u expired=$expd" >> "$st/expired"
    ct=no; for c in "/var/spool/cron/crontabs/$u" "/var/spool/cron/$u" "/var/spool/cron/tabs/$u"; do [ -f "$c" ] && ct=yes; done
    np=$(ps -o user= -e 2>/dev/null | grep -cx "$u")
    lt=""; lf=""
    [ -f "$ll" ] && { lt=$(awk -F'\t' -v u="$u" '$2==u{print $3; exit}' "$ll"); lf=$(awk -F'\t' -v u="$u" '$2==u{print $5; exit}' "$ll"); }
    echo "$(q "$u"),$uid,$gid,$(q "$gecos"),$(q "$home"),$(q "$shell"),$typ,$pst,$alg,$lcd,$mn,$mx,$wn,$ina,$expd,$expired,$(q "$pg"),$(q "$grps"),$(q "$sudo"),$nop,$( [ "$uid" = 0 ] && echo yes || echo no),$he,$ho,$hm,$ak,$ako,$ct,$np,$lt,$(q "$lf"),$(lock_reason)" >> "$ITEM_OUT/users.csv"
  done
  printf 'group,gid,members,privileged\n' > "$ITEM_OUT/groups.csv"
  awk -F: 'function q(s){if(s != "-" && s ~ /^[=+@\t\r-]/) s="\047" s; gsub(/"/,"\"\"",s); return "\"" s "\""} {p="no"; if($1 ~ /^(root|sudo|wheel|admin|adm|docker|lxd|incus|disk|shadow|kvm|libvirt|systemd-journal|video|input)$/) p="yes"; print q($1)","$3","q($4)","p}' /etc/group >> "$ITEM_OUT/groups.csv"
  shadow_changes > "$ITEM_OUT/shadow-changes.csv"
  since_d=$(date -u -d "@$(( $(date +%s) - C0F_SINCE*86400 ))" +%F)
  { echo "== UID 0 accounts other than root"; awk -F: '$3==0 && $1!="root"{print}' /etc/passwd
    echo "== duplicate UIDs"; awk -F: '{c[$3]++; n[$3]=n[$3]" "$1} END{for(u in c) if(c[u]>1) print u":"n[u]}' /etc/passwd
    echo "== duplicate GIDs"; awk -F: '{c[$3]++; n[$3]=n[$3]" "$1} END{for(u in c) if(c[u]>1) print u":"n[u]}' /etc/group
    echo "== accounts with an EMPTY password"; cat "$st/emptypw" 2>/dev/null
    echo "== system accounts with a login shell"; cat "$st/syslogin" 2>/dev/null
    echo "== weak password hashes (MD5/DES)"; cat "$st/weak" 2>/dev/null
    echo "== members of root-equivalent groups (docker, lxd, incus, disk, sudo, wheel, admin)"; awk -F: '$1 ~ /^(docker|lxd|incus|disk|sudo|wheel|admin)$/ && $4!=""{print $1": "$4}' /etc/group
    echo "== NOPASSWD sudo rules"; grep -n NOPASSWD "$st/sudo-rules"
    echo "== password changed within $C0F_SINCE days (since $since_d)"; awk -F: -v t=$(( $(date +%s)/86400 - C0F_SINCE )) '$3+0>=t{print $1}' /etc/shadow 2>/dev/null
    echo "== expired accounts"; cat "$st/expired" 2>/dev/null
    echo "== homes without a passwd entry"; for h in /home/*; do [ -d "$h" ] && ! awk -F: -v h="$h" '$6==h{f=1} END{exit !f}' /etc/passwd && echo "$h"; done
    echo "== /etc/passwd vs /etc/passwd- (previous version)"; [ -f /etc/passwd- ] && diff /etc/passwd- /etc/passwd
    echo "== /etc/group vs /etc/group- (previous version)"; [ -f /etc/group- ] && diff /etc/group- /etc/group
    echo "== /etc/shadow vs /etc/shadow- (previous version; field changes per account, never the hash): see shadow-changes.csv"
    [ -f /etc/shadow- ] && awk -F, 'NR>1' "$ITEM_OUT/shadow-changes.csv"
    echo "== password-locked accounts that still have SSH keys (a '!' password lock does not stop key logins)"
    cat "$st/keylocked" 2>/dev/null
    echo "== accounts locked by failed logins at collection time (details: lockouts.csv)"; cat "$st/locked" 2>/dev/null
    echo "== account management evidence in logs (useradd/adduser/usermod/userdel/groupadd/passwd/chage/faillock)"
    lf=$(ls /var/log/auth.log* /var/log/secure* 2>/dev/null)
    [ -z "$lf" ] && has journalctl && { echo "(no auth.log/secure files: read from the journal)"; srv journalctl --no-pager -o short-iso _COMM=useradd + _COMM=userdel + _COMM=usermod + _COMM=groupadd + _COMM=groupdel + _COMM=gpasswd + _COMM=passwd + _COMM=chpasswd + _COMM=chage 2>/dev/null | grep -v '^-- '; }
    for f in $lf; do [ -f "$f" ] || continue; case "$f" in *.gz) zcat "$f";; *) cat "$f";; esac 2>/dev/null | grep -aE 'useradd|adduser|usermod|userdel|groupadd|groupmod|gpasswd|chpasswd|chage|faillock|passwd\[' | sed "s|^|$f: |"; done
  } > "$ITEM_OUT/findings.txt" 2>/dev/null
  rm -rf "${st:?}"; return 0
}
pam_modules_check() {
  printf 'module\tpath\tsha256\tsize\tmtime\tctime\tin_standard_dir\treferenced_in\n'
  grep -rhoE 'pam_[A-Za-z0-9_]+\.so|/[^ ]+\.so' /etc/pam.d /etc/pam.conf 2>/dev/null | sort -u | while read -r m; do
    refs=$(grep -rl -- "$m" /etc/pam.d /etc/pam.conf 2>/dev/null | tr '\n' ' ')
    case "$m" in /*) cands=$m;; *) cands=$(ls -d /lib/security/"$m" /lib64/security/"$m" /usr/lib/security/"$m" /usr/lib64/security/"$m" /lib/*-linux-gnu*/security/"$m" /usr/lib/*-linux-gnu*/security/"$m" 2>/dev/null);; esac
    hit=0; for p in $cands; do [ -f "$p" ] || continue; hit=1
      case "$p" in /lib/security/*|/lib64/security/*|/usr/lib/security/*|/usr/lib64/security/*|/lib/*-linux-gnu*/security/*|/usr/lib/*-linux-gnu*/security/*) std=yes;; *) std=NO;; esac
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$m" "$p" "$(sha "$p")" "$(stat -c %s "$p")" "$(stat -c %y "$p")" "$(stat -c %z "$p")" "$std" "$refs"; done
    [ $hit = 0 ] && printf '%s\t(not found)\t-\t-\t-\t-\t-\t%s\n' "$m" "$refs"
  done
  echo; echo "# security module folders, newest files first:"
  for d in /lib/security /lib64/security /usr/lib/security /usr/lib64/security /lib/*-linux-gnu*/security /usr/lib/*-linux-gnu*/security; do [ -d "$d" ] && ls -lt --time-style=full-iso "$d" 2>/dev/null | head -n 15 | sed "s|^|$d: |"; done
  return 0
}
ssh_user_files() {
  each_home | while IFS="$TAB" read -r u id h s; do
    [ -d "$h/.ssh" ] && { cpo "$ITEM_OUT/$(safe "$u")" -R "$h/.ssh"; echo "$u $h/.ssh"; }
  done > "$ITEM_OUT/users-with-ssh.txt"
  { echo "# ssh-agent / forwarded agent sockets in process environments"
    for p in /proc/[0-9]*; do tr '\0' '\n' 2>/dev/null < "$p/environ" | grep '^SSH_AUTH_SOCK=' | sed "s|^|pid ${p##*/} $(cat "$p/comm" 2>/dev/null) |"; done | sort -u
    ls -la /tmp/ssh-* 2>/dev/null; } > "$ITEM_OUT/agents.txt"
  [ -s "$ITEM_OUT/users-with-ssh.txt" ] && return 0
  rm -f "${ITEM_OUT:?}/users-with-ssh.txt"; return 10
}
ssh_key_inventory() {
  {
    ls /etc/ssh/ssh_host_* /etc/ssh/*.pub /etc/ssh/ssh_known_hosts /etc/ssh/*_ca* /etc/ssh/authorized_keys* 2>/dev/null
    each_home | while IFS="$TAB" read -r u id h s; do [ -d "$h/.ssh" ] && find "$h/.ssh" -maxdepth 2 -type f 2>/dev/null; done
    grep -hE '^[[:space:]]*(AuthorizedKeysFile|TrustedUserCAKeys|RevokedKeys|HostKey)[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | awk '{for(i=2;i<=NF;i++) print $i}' | grep '^/'
  } | sort -u > "$C0F_TMP/sshkeyfiles"
  [ -s "$C0F_TMP/sshkeyfiles" ] || return 10
  tr '\n' '\0' < "$C0F_TMP/sshkeyfiles" | xargs -0 c0f-sshkey 2>&1 | awk 'NR==1 || !/^file\tline\t/'
  return 0
}
rhosts_check() {
  f=0
  for p in /etc/hosts.equiv /etc/shosts.equiv $(each_home | cut -f3 | sed 's|$|/.rhosts|') $(each_home | cut -f3 | sed 's|$|/.shosts|'); do
    [ -f "$p" ] && { echo "== $p"; ls -la --time-style=full-iso "$p"; cat "$p"; f=1; }
  done
  [ $f = 0 ] && echo "none found"; return 0
}
user_systemd_units() {
  n=0
  for h in $(each_home | cut -f3); do [ -d "$h/.config/systemd" ] && { cpo "$ITEM_OUT" -R "$h/.config/systemd"; n=1; }; done
  [ -d /var/lib/systemd/linger ] && cpo "$ITEM_OUT" -R /var/lib/systemd/linger
  [ $n = 0 ] && return 10; return 0
}
user_dotfiles() {
  each_home | while IFS="$TAB" read -r u id h s; do
    for f in "$h"/.[!.]* "$h"/..?*; do [ -f "$f" ] && echo "$f"; done
    for d in .config/autostart .local/bin .bashrc.d .profile.d .config/fish .config/environment.d .oh-my-zsh/custom; do [ -d "$h/$d" ] && echo "$h/$d"; done
  done > "$C0F_TMP/dotlist"
  [ -s "$C0F_TMP/dotlist" ] || return 10
  c0f-copy -M "$ITEM_META" -o "$ITEM_OUT" -e "$C0F_EXCL" -e "$C0F_KITDIR" -R -L "$C0F_TMP/dotlist" 2>>"$C0F_TMP/copy-stderr.log"
  return 0
}
ld_preload_check() {
  f=/etc/ld.so.preload
  echo "stat: $(stat -c '%n size=%s mode=%A mtime=%y ctime=%z' "$f" 2>&1)"
  echo "test -e: $([ -e "$f" ] && echo exists || echo absent)"
  echo "readdir of /etc lists ld.so.preload: $(ls -a /etc | grep -cx ld.so.preload)"
  echo "find: $(find /etc -maxdepth 1 -name ld.so.preload 2>/dev/null)"
  echo "content (cat):"; cat "$f" 2>&1
  echo "content (dd | od):"; dd if="$f" bs=4096 count=16 2>/dev/null | od -c | head -n 40
  echo; echo "== processes with LD_PRELOAD / LD_LIBRARY_PATH / LD_AUDIT in their environment"
  for p in /proc/[0-9]*; do e=$(tr '\0' '\n' 2>/dev/null < "$p/environ" | grep -E '^(LD_PRELOAD|LD_LIBRARY_PATH|LD_AUDIT)=' | tr '\n' ' '); [ -n "$e" ] && echo "${p##*/} $(cat "$p/comm" 2>/dev/null) $e"; done
  echo; echo "== shared libraries mapped from unusual paths (count of processes)"
  cat /proc/[0-9]*/maps 2>/dev/null | awk '$6 ~ /\.so/ && $6 !~ /^\/(usr\/)?(lib|lib64|lib32|libx32)\// {print $6}' | sort | uniq -c | sort -rn | head -n 50
  return 0
}
immutable_attr_scan() {
  for d in /etc /usr/bin /usr/sbin /bin /sbin /usr/lib/systemd /lib/systemd /root /home /var/spool/cron /var/www /srv /opt /tmp /var/tmp /usr/local; do
    [ -d "$d" ] || continue
    lsattr -R -a "$d" 2>/dev/null | awk '$1 ~ /[ia]/ && $1 !~ /^-+$/ {print}' | awk '{ split($1,a,""); f=0; for(i in a) if(a[i]=="i"||a[i]=="a") f=1; if(f) print }'
  done
  return 0
}
git_hooks_scan() {
  find /var/www /srv /opt /home /root /usr/local /etc -xdev -maxdepth 6 -type d -name .git 2>/dev/null | head -n 500 > "$ITEM_OUT/repos.txt"
  [ -s "$ITEM_OUT/repos.txt" ] || { rm -f "${ITEM_OUT:?}/repos.txt"; return 10; }
  while read -r g; do cpo "$ITEM_OUT/repos" -R "$g/hooks" "$g/config" "$g/HEAD" "$g/ORIG_HEAD" "$g/FETCH_HEAD" "$g/logs" "$g/packed-refs"; done < "$ITEM_OUT/repos.txt"
  return 0
}
