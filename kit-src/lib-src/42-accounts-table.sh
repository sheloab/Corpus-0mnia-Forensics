# SPDX-License-Identifier: MIT OR GPL-2.0-or-later
# Copyright (c) 2026 Corpus-0mnia Forensics (C0F) authors

# ======================= one table: who can log in, who is locked, password set/reset, created =======================
# accounts/accounts.csv         one row per account, and one per account that the logs show as deleted (the same columns as C0F for Windows)
# accounts/account-events.csv   every account event of the login logs and the audit log, oldest first
# "created" comes from the best source that exists, and the table names it: the log, else the birth time of the home folder (an estimate).
# /etc/shadow keeps only the day of the last password change. Who reset a password is only known when a log says so.

# time functions for awk: seconds since 1970 of a UTC time; text of such a number
ACC_AWK='function dn(y,m,d,  a){ if (m<=2) { y--; m+=12 } a=int(y/100); return 365*y+int(y/4)-a+int(a/4)+int((153*(m-3)+2)/5)+d-1-719468 }
function isoep(s,  e,z,g){ e=dn(substr(s,1,4)+0,substr(s,6,2)+0,substr(s,9,2)+0)*86400+substr(s,12,2)*3600+substr(s,15,2)*60+substr(s,18,2); if (match(s,/[+-][0-9][0-9]:?[0-9][0-9]$/) && RSTART>19) { z=substr(s,RSTART); g=(substr(z,1,1)=="-")?-1:1; gsub(/[+:-]/,"",z); e-=g*(substr(z,1,2)*3600+substr(z,3,2)*60) } return e }
function iso(t,  z,a,doe,yoe,y,doy,mp,d,m,s){ t=int(t); s=t%86400; if (s<0) s+=86400; z=(t-s)/86400+719468; a=int(z/146097); doe=z-a*146097; yoe=int((doe-int(doe/1460)+int(doe/36524)-int(doe/146096))/365); y=yoe+a*400; doy=doe-(365*yoe+int(yoe/4)-int(yoe/100)); mp=int((5*doy+2)/153); d=doy-int((153*mp+2)/5)+1; m=(mp<10)?mp+3:mp-9; if (m<=2) y++; return sprintf("%04d-%02d-%02dT%02d:%02d:%02dZ",y,m,d,int(s/3600),int(s%3600/60),s%60) }'
# syslog text (auth.log, secure, journal) on stdin -> epoch, source, what, account, by, detail. $1 source name, $2 "YYYY MM DD" of the last change of the file
acc_syslog() {
  awk -v src="$1" -v fy="${2%% *}" -v fmd="${2#* }" "$ACC_AWK"'
    function ev(w,a,b,d){ gsub(/\t/," ",d); print t "\t" src "\t" w "\t" a "\t" b "\t" d }
    function word(s,a,  i,p,n){ i=index(s,a); if(!i) return 0; p=(i>1)?substr(s,i-1,1):" "; n=substr(s,i+length(a),1); return p !~ /[A-Za-z0-9_-]/ && n !~ /[A-Za-z0-9_-]/ }
    function who(tool,a,  k){ for(k=ns;k>0&&k>ns-200;k--) if (t-ST[k]<=300 && t-ST[k]>=-2 && index(SC[k],tool) && (a=="" || word(SC[k],a))) return SU[k]; return "" }
    BEGIN { split(fmd,q," "); fm=q[1]+0; fd=q[2]+0 }
    { if ($1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T/) { t=isoep($1); p=$3; skip=2 }
      else if ($1 ~ /^[A-Z][a-z][a-z]$/ && $3 ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) { mo=(index("JanFebMarAprMayJunJulAugSepOctNovDec",$1)+2)/3; y=fy; if (mo>fm || (mo==fm && $2+0>fd+1)) y--; split($3,h,":"); t=mktime(y " " mo " " $2 " " h[1] " " h[2] " " h[3]); p=$5; skip=4 }
      else next
      if (t<=0) next
      if (!first || t<first) first=t
      i=index($0," " p); m=substr($0,i+length(p)+1); sub(/^ +/,"",m); sub(/(\[|:).*/,"",p); sub(/^.*\//,"",p)
      if (p=="sudo") { if (match(m,/COMMAND=/)) { c=substr(m,RSTART+8); u=m; sub(/^ */,"",u); sub(/ :.*/,"",u); if (m !~ /command not allowed|incorrect password|NOT in sudoers/ && c ~ /(useradd|adduser|userdel|deluser|usermod|passwd|chpasswd|chage|faillock|pam_tally2)/) { ns++; ST[ns]=t; SU[ns]=u; SC[ns]=c } } next }
      if (p ~ /^sshd/ && m ~ /^Accepted /) { if (match(m,/ for [^ ]+ from [^ ]+/)) { split(substr(m,RSTART+1,RLENGTH-1),q," "); print t "\tL\t" q[2] "\t" q[4] } next }
      if (p=="useradd" && match(m,/new user: name=[^,]+/)) { a=substr(m,RSTART+15,RLENGTH-15); d=substr(m,RSTART+RLENGTH+2); b=who("useradd",a); if (b=="") b=who("adduser",a); ev("created",a,b,d); next }
      if (p=="userdel" && match(m,/delete user .[^\047]+/)) { a=substr(m,RSTART+13,RLENGTH-13); b=who("userdel",a); if (b=="") b=who("deluser",a); ev("deleted",a,b,""); next }
      if (p=="usermod" || p=="passwd" || p=="chpasswd" || p=="chage") {
        if (match(m,/unlock user .[^\047]+/)) { a=substr(m,RSTART+13,RLENGTH-13); ev("enabled",a,who("usermod",a),"password unlocked"); next }
        if (match(m,/lock user .[^\047]+/)) { a=substr(m,RSTART+11,RLENGTH-11); ev("disabled",a,who("usermod",a),"password locked"); next }
        if (match(m,/change user name .[^\047]+. to .[^\047]+/)) { a=m; sub(/^.* to ./,"",a); sub(/\047.*/,"",a); d=m; sub(/^.*change user name ./,"",d); sub(/\047.*/,"",d); ev("renamed",a,who("usermod",a),"old name " d); next }
        if (match(m,/change user .[^\047]+. password/)) { a=substr(m,RSTART+13); sub(/\047.*/,"",a); ev("password reset",a,who("usermod",a),"usermod"); next }
        if (match(m,/change user .[^\047]+. expiration/)) { a=substr(m,RSTART+13); sub(/\047.*/,"",a); d=m; sub(/^.* expiration /,"",d); ev("account expiry changed",a,who("usermod",a),d); next }
        if (match(m,/password for .[^\047]+. changed by .[^\047]+/)) { a=m; sub(/^.*password for ./,"",a); sub(/\047.*/,"",a); b=m; sub(/^.* changed by ./,"",b); sub(/\047.*/,"",b); if (b=="root" && (u=who("passwd",a))!="") b=u; ev(a==b?"password changed by the user":"password reset",a,b,"passwd"); next }
        if (match(m,/password changed for [^ ]+/)) { a=substr(m,RSTART+21,RLENGTH-21); if (p=="chpasswd") { b=who("chpasswd",""); ev("password reset",a,b,"chpasswd (needs root)") } else { b=who("passwd",a); if (b!="" && b!=a) ev("password reset",a,b,"passwd"); else ev("password changed",a,"","passwd: by the user or by root, the log does not say who") } next }
        if (match(m,/changed password expiry for [^ ]+/)) { a=substr(m,RSTART+28,RLENGTH-28); ev("password expiry changed",a,who("chage",a),""); next } next }
      if (match(m,/Consecutive login failures for user [^ ]+/)) { a=substr(m,RSTART+36,RLENGTH-36); d=""; if (match(m,/rhost=[^ ]+/)) d=substr(m,RSTART,RLENGTH); ev("locked out by failed logins",a,"",p " " d) } }
    END { if (first) print first "\tF\t" src }'
}
# audit.log on stdin
acc_audit() {
  awk -v src="$1" "$ACC_AWK"'
    function val(k,  s){ if (match($0,"[ \047]" k "=(\"[^\"]*\"|[^ \047]*)")) { s=substr($0,RSTART+length(k)+2,RLENGTH-length(k)-2); return s } return "" }
    function hx(s,  i,o){ o=""; for(i=1;i<length(s);i+=2) o=o sprintf("%c",(index("0123456789ABCDEF",toupper(substr(s,i,1)))-1)*16+index("0123456789ABCDEF",toupper(substr(s,i+1,1)))-1); return o }
    function nm(s){ if (s ~ /^"/) { gsub(/"/,"",s); return s } if (s ~ /^([0-9A-Fa-f][0-9A-Fa-f])+$/ && length(s)>3 && s ~ /[A-Fa-f2-7]/ ) return hx(s); return s }
    BEGIN { while ((getline l < "/etc/passwd") > 0) { split(l,q,":"); if (!(q[3] in U)) U[q[3]]=q[1] } }
    match($0,/audit\([0-9]+/) { t=substr($0,RSTART+6,RLENGTH-6); if (!first || t<first) first=t }
    /^(node=[^ ]* )?type=(ADD_USER|DEL_USER|USER_CHAUTHTOK|USER_MGMT|ACCT_LOCK|ACCT_UNLOCK) / {
      r=val("res"); if (r !~ /^(success|1)/) next
      ty=$1; if (ty !~ /^type=/) ty=$2; sub(/^type=/,"",ty)
      a=nm(val("acct")); if (a=="" || a=="?") { a=val("id"); gsub(/"/,"",a); if (a=="") next; a=(a in U)?U[a]:"uid " a }
      b=val("AUID"); gsub(/"/,"",b); if (b=="" || b=="unset") { b=val("auid"); if (b=="4294967295"||b=="-1"||b=="") b=""; else b=(b in U)?U[b]:"uid " b }
      op=$0; if (match(op,/op=/)) { op=substr(op,RSTART+3); sub(/ (grantors|acct|id|exe)=.*/,"",op) } else op=""; ex=val("exe"); gsub(/"/,"",ex); sub(/^.*\//,"",ex); w=""
      if (ty=="ADD_USER") { if (op ~ /home/) next; w="created" } else if (ty=="DEL_USER") { if (op ~ /home|mail|group/) next; w="deleted" } else if (ty=="ACCT_LOCK") w="disabled"; else if (ty=="ACCT_UNLOCK") w="enabled"
      else if (op ~ /unlock/) w="enabled"; else if (op ~ /lock/) w="disabled"; else if (op ~ /chauthtok|passw/ && op !~ /expir|aging|age/) w=(b!="" && b==a)?"password changed by the user":(b==""?"password changed":"password reset"); else next
      d="audit: " op " (" ex ")"; gsub(/\t/," ",d); print t "\t" src "\t" w "\t" a "\t" b "\t" d }
    END { if (first) print first "\tF\t" src }'
}
accounts_table() {
  st="$C0F_TMP/acct"; mk "$st"; A="$ITEM_DIR/accounts"; L="$ITEM_DIR/logins"; mk "$A"; : > "$st/raw"
  tx() { case "$1" in *.gz) zcat "$1";; *.xz) xz -dc "$1";; *.bz2) bzcat "$1";; *) cat "$1";; esac 2>/dev/null; }
  n=0; for f in /var/log/auth.log* /var/log/secure*; do [ -f "$f" ] || continue; n=$((n+1)); tx "$f" | grep -aE 'useradd|userdel|usermod|passwd|chage|sudo|Accepted |Consecutive login' | acc_syslog "${f##*/}" "$(date -r "$f" '+%Y %m %d' 2>/dev/null || date '+%Y %m %d')" >> "$st/raw"; done
  if [ $n = 0 ] && has journalctl; then srv journalctl --no-pager -o short-iso _COMM=useradd + _COMM=userdel + _COMM=usermod + _COMM=passwd + _COMM=chpasswd + _COMM=chage + _COMM=sudo + _COMM=sshd + _COMM=sshd-session 2>/dev/null | acc_syslog journal "$(date '+%Y %m %d')" >> "$st/raw"; fi
  for f in /var/log/audit/audit.log*; do [ -f "$f" ] || continue; tx "$f" | acc_audit "${f##*/}" >> "$st/raw"; done
  # sorted by time; the same event in two logs once, the line that says who did it wins
  awk -F'\t' '$2!="F" && $2!="L"' "$st/raw" | sort -t "$TAB" -k1,1n | awk -F'\t' -v OFS='\t' '{ sub(/\..*/,"",$1); k=$3 "\t" $4; g=$3; if (g ~ /^password (changed|reset)/) g="pw"; k=g "\t" $4; if ((k in at) && $1-at[k]<=3) { i=ix[k]; split(row[i],q,"\t"); if (q[5]=="" && $5!="") row[i]=q[1] "\t" q[2] "\t" $3 "\t" $4 "\t" $5 "\t" $6; next } n++; row[n]=$0; at[k]=$1; ix[k]=n } END{for(i=1;i<=n;i++) print row[i]}' > "$st/ev"
  awk -F'\t' '$2=="L"{print $1"\t"$3"\t"$4}' "$st/raw" > "$st/logins"
  for f in "$L"/*wtmp*.tsv; do [ -f "$f" ] && awk -F'\t' "$ACC_AWK"' $4=="USER_PROCESS" && $14 ~ /^[0-9][0-9][0-9][0-9]-/ {u=$8; sub(/^\047/,"",u); print isoep(substr($14,1,19) "Z") "\t" u "\t" $9 "\tW"}' "$f" >> "$st/logins"; done
  : > "$st/bad"; for f in "$L"/*btmp*.tsv; do [ -f "$f" ] && awk -F'\t' 'NR>1 && $8!="" && $8!="-"{u=$8; sub(/^\047/,"",u); c[u]++} END{for(u in c) print c[u]"\t"u}' "$f" >> "$st/bad"; done
  # birth time of a home folder that belongs to one account only
  each_home 2>/dev/null | while IFS="$TAB" read -r u id h s; do case "$h" in /home/*|/root|/srv/*|/export/*|/Users/*) b=$(stat -c %W "$h" 2>/dev/null); case "$b" in ''|0|-|*[!0-9]*) ;; *) printf '%s\t%s\n' "$u" "$b";; esac;; esac; done > "$st/birth"
  firstlog=$(awk -F'\t' '$2=="F"{if(!f||$1<f) f=$1} END{printf "%d", f}' "$st/raw")
  { echo "time_utc,source,what,account,by,detail"
    awk -F'\t' "$ACC_AWK"'function q(s){ if(s!="-" && s ~ /^[=+@\t\r-]/) s="\047" s; gsub(/"/,"\"\"",s); return "\"" s "\"" } FILENAME==ARGV[1]{ if ($2=="F") print iso($1) "," q($3) ",\"first line of this log\",\"\",\"\",\"events before this time are not in the log\""; next } { print iso($1) "," q($2) "," q($3) "," q($4) "," q($5) "," q($6) }' "$st/raw" "$st/ev"; } > "$A/account-events.csv"
  [ -s "$A/users.csv" ] || { rm -rf "${st:?}"; echo "accounts/users.csv is missing" >&2; return 11; }
  awk -v now="$(date +%s)" -v first="$firstlog" -v F1="$st/ev" -v F2="$st/logins" -v F3="$st/birth" -v F4="$A/lockouts.csv" -v F5="$st/bad" "$ACC_AWK"'
    function q(s){ if(s!="-" && s ~ /^[=+@\t\r-]/) s="\047" s; gsub(/"/,"\"\"",s); return "\"" s "\"" }
    function csv(l,  i,c,f,inq,n){ n=1; f=""; inq=0; for(i=1;i<=length(l);i++){ c=substr(l,i,1); if(inq){ if(c=="\""){ if(substr(l,i+1,1)=="\""){f=f c;i++} else inq=0 } else f=f c } else if(c=="\"") inq=1; else if(c==","){ V[n++]=f; f="" } else f=f c } V[n]=f; return n }
    function un(s){ sub(/^\047/,"",s); return s }
    function add(n,s){ return n (n==""?"":"; ") s }
    BEGIN {
      while ((getline l < F1) > 0) { ne++; split(l,e,"\t"); T[ne]=e[1]; S[ne]=e[2]; W[ne]=e[3]; A[ne]=e[4]; B[ne]=e[5]; D[ne]=e[6] }
      while ((getline l < F2) > 0) { nl++; split(l,e,"\t"); LT[nl]=e[1]; LU[nl]=e[2]; if (e[4]=="W") cw[e[2]]++; else ca[e[2]]++; if (e[1]>last[e[2]]+0) last[e[2]]=e[1] }
      while ((getline l < F3) > 0) { split(l,e,"\t"); birth[e[1]]=e[2] }
      while ((getline l < F4) > 0) { csv(l); if (V[10]=="yes") { u=un(V[1]); lks[u]=V[6]; lku[u]=V[11]; lkf[u]=V[3] " failed logins, last from " V[7] } }
      while ((getline l < F5) > 0) { split(l,e,"\t"); bad[e[2]]+=e[1] }
      none = first>0 ? "none in the logs" : "no login log"
      print "name,status,locked_since_utc,locked_until_utc,password_last_set_utc,last_password_reset_utc,reset_by,created_utc,created_source,created_by,last_logon_utc,logon_count,bad_password_count,privilege,last_disabled_utc,disabled_by,last_enabled_utc,enabled_by,uid,notes" }
    NR==1 { n=csv($0); for(i=1;i<=n;i++) X[V[i]]=i; next }
    { csv($0); u=un(V[X["user"]]); here[u]=1; ps=V[X["password_status"]]; lr=V[X["lock_reason"]]; nt=""; keys=V[X["authorized_keys"]]+0
      if (ps=="LOCKED") s="disabled (password locked)"; else if (ps=="DISABLED"||ps=="NO_PASSWORD_SET_OR_LOCKED") s=(V[X["type"]]=="human"||V[X["type"]]=="root")?"no password login":"system account, no password login"; else if (ps=="EMPTY_NO_PASSWORD") s="enabled, EMPTY PASSWORD"; else if (ps=="NO_SHADOW_ENTRY") s="unknown (no shadow entry)"; else s="enabled"
      if (V[X["expired"]]=="YES") s=s ", account expired"
      if (lr ~ /no-login-shell/) s=s ", no login shell"
      if (u in lks) { s=s ", locked"; nt=add(nt,"locked by " lkf[u]) }
      if (keys>0) { nt=add(nt, keys " SSH key(s)" (ps ~ /^(LOCKED|DISABLED|NO_PASSWORD)/ ? ": a login with the key is still possible" : "")) }
      if (ps=="EMPTY_NO_PASSWORD") nt=add(nt,"CHECK: empty password")
      cr=re=di=en=pw=lo=0; for(i=1;i<=ne;i++) if (A[i]==u) { if (W[i]=="created") { cr=i; re=di=en=pw=lo=0 } else if (W[i]=="password reset") { if (!(cr && T[i]-T[cr]<=120)) re=i; pw=i } else if (W[i] ~ /^password changed/) pw=i; else if (W[i]=="disabled") di=i; else if (W[i]=="enabled") en=i; else if (W[i]=="locked out by failed logins") lo=i }
      since=lks[u]; if (lo && (u in lks)) since=iso(T[lo])
      p=V[X["last_password_change"]]; if (p=="" ) p="never"; else if (p=="0") p="must be changed at the next login"; else if (pw && substr(iso(T[pw]),1,10)>=substr(p,1,10)) p=iso(T[pw]); else if (p ~ /^[0-9-]+$/) p=p " (day only)"
      c="unknown"; cs="unknown"; if (cr) { c=iso(T[cr]); cs="log " S[cr] } else if (u in birth) { c=iso(birth[u]); cs="home folder birth time (estimate)" }
      if (cr && now-T[cr]<30*86400) nt=add(nt,"CHECK: created in the last 30 days"); else if (!cr && (u in birth) && now-birth[u]<30*86400) nt=add(nt,"home folder created in the last 30 days")
      if (di && en && T[en]>T[di]) nt=add(nt,"CHECK: was disabled, then enabled again")
      if (re) { b=0; for(i=1;i<=nl;i++) if (LU[i]==u && LT[i]>=T[re] && LT[i]-T[re]<=86400 && (!b||LT[i]<b)) b=LT[i]; if (b) nt=add(nt,"CHECK: login at " iso(b) ", " int((b-T[re])/60) " minutes after the password reset") }
      ll=V[X["last_login_utc"]]; if (ll !~ /^[0-9][0-9][0-9][0-9]-/) ll=""; if (last[u]+0>0 && (ll=="" || iso(last[u])>ll)) ll=iso(last[u]); ll=(ll=="")?"never seen":substr(ll,1,19) "Z"
      pr=V[X["uid0"]]=="yes"?"root (uid 0)":(V[X["sudo"]]!="no"?"admin: " V[X["sudo"]]:(V[X["type"]] ~ /^system/?"system":"user"))
      row=q(u) "," q(s) "," since "," q(lku[u]) "," p "," (re?iso(T[re]):none) "," q(re?(B[re]!=""?B[re]:"root, name not in the log"):"") "," c "," q(cs) "," q(cr?(B[cr]!=""?B[cr]:"root, name not in the log"):"") "," ll "," ((u in cw)?cw[u]:ca[u]+0) "," bad[u]+0 "," q(pr) "," (di?iso(T[di]):"") "," q(di?B[di]:"") "," (en?iso(T[en]):"") "," q(en?B[en]:"") "," V[X["uid"]] "," q(nt); if (V[X["type"]] ~ /^system/ && nt !~ /CHECK/) sys[++nsys]=row; else print row }
    END { for(i=1;i<=ne;i++) if (W[i]=="deleted" && !(A[i] in here) && !(A[i] in gone)) { gone[A[i]]=1; cr=re=0; for(j=1;j<=ne;j++) if (A[j]==A[i]) { if (W[j]=="deleted") i2=j; if (W[j]=="created") cr=j; if (W[j]=="password reset") re=j }
        nt="deleted on " iso(T[i2]) (B[i2]!=""?" by " B[i2]:""); if (cr) nt=nt "; CHECK: created and deleted in the period of the logs"
        print q(A[i]) ",deleted,,,," (re?iso(T[re]):none) "," q(re?B[re]:"") "," (cr?iso(T[cr]):"unknown") "," q(cr?"log " S[cr]:"unknown") "," q(cr?B[cr]:"") "," (last[A[i]]+0>0?iso(last[A[i]]):"never seen") "," ((A[i] in cw)?cw[A[i]]:ca[A[i]]+0) "," bad[A[i]]+0 ",,,,,,," q(nt) }
      for(i=1;i<=nsys;i++) print sys[i] }' "$A/users.csv"
  rm -rf "${st:?}"; return 0
}
