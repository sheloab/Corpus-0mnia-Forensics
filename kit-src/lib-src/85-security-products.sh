# SPDX-License-Identifier: MIT OR GPL-2.0-or-later
# Copyright (c) 2026 Corpus-0mnia Forensics (C0F) authors

# ======================= security products: name and version =======================
# Four ways to find one, so a product that is not in the list of known programs is found too:
#   program    a running program of a known product (by its name or its folder)
#   fanotify   any program that watches files through the kernel interface fanotify (on-access scanners need it)
#   module     a loaded kernel module of a known product
#   package    an installed package of a known product
# Version: from the package that owns the program. Finding nothing does not prove that there is nothing.
sec_known() { cat <<'LIST'
falcon-sensor	/opt/CrowdStrike/	CrowdStrike Falcon
wdavdaemon|mdatp	/opt/microsoft/mdatp/	Microsoft Defender for Endpoint
s1-agent|s1-orchestrator|s1-network|s1-scanner|s1-firewall|sentinelone-age	/opt/sentinelone/	SentinelOne
cbagentd|cbdaemon	/opt/carbonblack/|/var/opt/carbonblack/	VMware Carbon Black
elastic-endpoin	/opt/Elastic/Endpoint/	Elastic Defend
elastic-agent	/opt/Elastic/Agent/	Elastic Agent
ds_agent|ds_am|tmxbc	/opt/ds_agent/|/opt/TrendMicro/	Trend Micro (Deep Security / Vision One)
traps_pmd	/opt/traps/|/opt/paloaltonetworks/	Palo Alto Cortex XDR
xagt	/opt/fireeye/	Trellix HX
masvc|mfetpd|mfeespd|mfefwd|isectpd|isecespd	/opt/McAfee/|/opt/isec/|/opt/trellix/	Trellix / McAfee Endpoint Security
savd|savscand|sophos-spl	/opt/sophos-spl/|/opt/sophos-av/	Sophos
kesl|klnagent	/opt/kaspersky/	Kaspersky
esets_daemon	/opt/eset/	ESET
bdsecd|epagd	/opt/bitdefender-security-tools/|/opt/BitDefender	Bitdefender GravityZone
cybereason-sens	/opt/cybereason/	Cybereason
fortiedrcollect	/opt/FortiEDRCollector	Fortinet FortiEDR
fctsched|epctrl	/opt/forticlient/	Fortinet FortiClient
ampdaemon|ampscansvc	/opt/cisco/amp/	Cisco Secure Endpoint
fsaccd|fsicd	/opt/f-secure/|/opt/withsecure/	WithSecure / F-Secure
symcfgd|rtvscand|sisamdagent|sisipsdaemon	/opt/Symantec/	Symantec / Broadcom
TaniumClient|taniumclient	/opt/Tanium/	Tanium
ir_agent	/opt/rapid7/	Rapid7 Insight Agent
qualys-cloud-ag	/usr/local/qualys/	Qualys Cloud Agent
nessusd|nessus-service|nessus-agent-mo	/opt/nessus	Tenable Nessus
zsaservice|zstunnel	/opt/zscaler/	Zscaler
twistlock_defen	/var/lib/twistlock/	Prisma Cloud (Twistlock)
dragent	/opt/draios/	Sysdig
datacollector	/var/lib/lacework/	Lacework
aquasec-agent|slk-enforcer|slk	/opt/aquasec/	Aqua Security
wazuh-agentd|wazuh-execd|ossec-agentd|ossec-analysisd|wazuh-analysisd	/var/ossec/	Wazuh / OSSEC
imunify360-agen|imunify-antivir|imunify360	/opt/imunify360/	Imunify360
monarx-agent		Monarx
osqueryd	/opt/osquery/	osquery
clamd|clamonacc|freshclam		ClamAV
velociraptor		Velociraptor
sysmon	/opt/sysmon/	Microsoft Sysmon for Linux
falco	/usr/bin/falco	Falco
tetragon		Tetragon
tracee		Tracee
fapolicyd		fapolicyd (application control)
crowdsec		CrowdSec
samhain		Samhain
suricata|Suricata-Main		Suricata
snort|snort3		Snort
zeek|bro		Zeek
auditbeat		Elastic Auditbeat
usbguard-daemon		USBGuard
fail2ban-server		fail2ban
auditd		Linux audit daemon (part of the system)
LIST
}
SEC_PKG='^(falcon-sensor|mdatp|sentinelagent|sentinelone.*|cb-psc-sensor|cb-linux.*|elastic-(agent|endpoint)|ds[-_]agent|traps.*|cortex-.*|xagt|mcafee.*|mfe[a-z]*|isec.*|sophos.*|sav-.*|kesl|klnagent.*|esets?|efs|eea|bitdefender.*|cybereason.*|fortiedr.*|forticlient.*|ciscoampconnector|f-secure.*|withsecure.*|sep-.*|symantec.*|taniumclient|rapid7.*|insightagent|qualys-cloud-agent|nessus.*|zscaler.*|draios-agent|lacework.*|wazuh-(agent|manager)|ossec.*|imunify.*|monarx.*|osquery|clamav|clamav-daemon|clamd|clamav-server|maldetect|velociraptor.*|sysmonforlinux|falco|tetragon|tracee|fapolicyd|crowdsec|samhain|suricata|snort|zeek|auditbeat|usbguard|fail2ban|fail2ban-server|aide|tripwire|rkhunter|chkrootkit|lynis|auditd|audit)$'
# package and version that own a program file: "name<TAB>version", or nothing
sec_owner() {
  [ -n "$1" ] || return 1
  if has dpkg-query; then
    for _f in "$1" "/usr$1" "${1#/usr}"; do [ -n "$_f" ] || continue; _k=$(srv dpkg-query -S "$_f" 2>/dev/null | head -n 1 | cut -d: -f1); case "$_k" in ''|diversion*) continue;; esac
      srv dpkg-query -W -f '${Package}\t${Version}\n' "$_k" 2>/dev/null | head -n 1; return 0; done
  fi
  if has rpm && rpm_db_copy; then _k=$(srv rpm --dbpath "$C0F_TMP/rpmdb" -qf --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' "$1" 2>/dev/null | head -n 1); case "$_k" in *"$TAB"*) printf '%s\n' "$_k"; return 0;; esac; fi
  if has apk; then _k=$(pkgq apk info -W -q "$1" 2>/dev/null | head -n 1); [ -n "$_k" ] && { _v=$(printf '%s' "$_k" | sed 's/^.*-\([0-9][^-]*-r[0-9]*\)$/\1/'); printf '%s\t%s\n' "${_k%-"$_v"}" "$_v"; return 0; }; fi
  if has pacman; then _k=$(pkgq pacman -Qo "$1" 2>/dev/null | awk '{print $(NF-1)"\t"$NF}'); [ -n "$_k" ] && { printf '%s\n' "$_k"; return 0; }; fi
  return 1
}
# sec_scan : product, version, state, found by, file (tab separated, one line per find)
sec_scan() {
  _w="$C0F_TMP/sec"; mk "$_w"; sec_known > "$_w/known"; : > "$_w/out"
  for p in /proc/[0-9]*; do { read -r c < "$p/comm"; } 2>/dev/null || continue; e=$(readlink "$p/exe" 2>/dev/null); fa=no; grep -qs '^fanotify ' "$p"/fdinfo/* && fa=yes
    [ -z "$e" ] && [ $fa = no ] && continue; printf '%s\t%s\t%s\t%s\n' "${p#/proc/}" "$c" "${e:--}" "$fa"; done > "$_w/procs"
  awk -F'\t' 'FILENAME==ARGV[1]{n++; C[n]=$1; P[n]=$2; N[n]=$3; next}
    { hit=""; for(i=1;i<=n&&hit=="";i++){ k=split(C[i],a,"|"); for(j=1;j<=k;j++) if(a[j]!=""&&$2==a[j]) hit=N[i]; k=split(P[i],a,"|"); for(j=1;j<=k;j++) if(a[j]!=""&&index($3,a[j])==1) hit=N[i] }
      if (hit=="" && $4!="yes") next; key=hit "\t" $3; if (key in s) next; s[key]=1; print (hit==""?"-":hit) "\t" $1 "\t" $2 "\t" $3 "\t" (hit==""?"fanotify":"program") }' "$_w/known" "$_w/procs" | while IFS="$TAB" read -r prod pid c e by; do
    v=unknown; pk=""; f=${e% (deleted)}
    # the program may live in a container: ask the package database only when the path here is the same file
    if [ -f "$f" ] && [ "$(stat -Lc %d:%i "/proc/$pid/exe" 2>/dev/null)" = "$(stat -Lc %d:%i "$f" 2>/dev/null)" ]; then ow=$(sec_owner "$f"); [ -n "$ow" ] && { pk=${ow%%"$TAB"*}; v=${ow#*"$TAB"}; }; st=running; else st="running, in a container or its own file system"; fi
    case "$e" in *' (deleted)') st="$st, program file deleted";; esac
    [ "$prod" = - ] && prod="${pk:-$c} (type unknown)"
    printf '%s\t%s\t%s\t%s\t%s\n' "$prod" "$v" "$st" "$by" "$e"; [ -n "$pk" ] && echo "$pk" >> "$_w/seen"; done >> "$_w/out"
  awk '$1 ~ /^(falcon_|bmhook|tmhook|dsa_filter|gsch|redirfs|cbsensor|cb_|sentinel|s1_|kav4fs|kesl|eset_|mfe_|mfeaac|cshook|cyser|traps|sophos|ampnetwork|ampavflt|symev|symap|falco|sysdig)/{print $1}' /proc/modules 2>/dev/null | while read -r m; do
    v=$(cat "/sys/module/$m/version" 2>/dev/null); printf '%s\t%s\tkernel module loaded\tmodule\t%s\n' "$(case "$m" in falcon_*) echo "CrowdStrike Falcon";; bmhook|tmhook|dsa_filter|gsch|redirfs) echo "Trend Micro (Deep Security / Vision One)";; cbsensor|cb_*) echo "VMware Carbon Black";; sentinel*|s1_*) echo SentinelOne;; kav4fs|kesl) echo Kaspersky;; eset_*) echo ESET;; mfe*) echo "Trellix / McAfee Endpoint Security";; cshook|cyser*|traps*) echo "Palo Alto Cortex XDR";; sophos*) echo Sophos;; amp*) echo "Cisco Secure Endpoint";; sym*) echo "Symantec / Broadcom";; falco) echo Falco;; sysdig) echo Sysdig;; *) echo "$m (type unknown)";; esac)" "${v:-unknown}" "$m"; done >> "$_w/out"
  : >> "$_w/seen"
  { if has dpkg-query; then srv dpkg-query -W -f '${Package}\t${Version}\t${db:Status-Abbrev}\n' 2>/dev/null | awk -F'\t' '$3 ~ /^.i/{print $1"\t"$2}'
    elif has rpm && rpm_db_copy; then srv rpm --dbpath "$C0F_TMP/rpmdb" -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\n' 2>/dev/null
    elif [ -f /lib/apk/db/installed ]; then awk '/^P:/{p=substr($0,3)} /^V:/{print p"\t"substr($0,3)}' /lib/apk/db/installed
    elif [ -d /var/lib/pacman/local ]; then for d in /var/lib/pacman/local/*/; do awk '/^%NAME%/{getline;n=$0} /^%VERSION%/{getline;v=$0} END{print n"\t"v}' "$d/desc" 2>/dev/null; done; fi
  } | awk -F'\t' -v re="$SEC_PKG" 'FILENAME==ARGV[1]{s[$1]=1;next} tolower($1) ~ re && !($1 in s){n=$1; if (n=="audit"||n=="auditd") n=n " (part of the system)"; print n"\t"$2"\tinstalled, no running program found\tpackage\t" $1}' "$_w/seen" - >> "$_w/out"
  awk '!s[$0]++' "$_w/out"; rm -rf "${_w:?}"
}
# the names for one line on the screen: every product once, parts of the system are left out. $1 = file of sec_scan, $2 = 1 with version
sec_names() { awk -F'\t' -v ver="$2" 'index($1,"(part of the system)"){next} {t=$1 (ver?" version " $2:"")} !($1 in s){s[$1]=1; if ($3 ~ /^installed/) t=t " (installed, not running)"; o=o (o==""?"":", ") t} END{print substr(o,1,1200)}' "$1" 2>/dev/null; }
# D22-004: the result of the scan at the start of the run
security_products() {
  _s="$C0F_TMP/secprod.tsv"; [ -f "$_s" ] || sec_scan > "$_s"
  [ -s "$_s" ] || { echo "no known security product found (this does not prove that there is none)" >&2; return 10; }
  awk -F'\t' 'function q(s){ if(s!="-" && s ~ /^[=+@\t\r-]/) s="\047" s; gsub(/"/,"\"\"",s); return "\"" s "\"" } BEGIN{print "product,version,state,found_by,file"} {print q($1)","q($2)","q($3)","$4","q($5)}' "$_s"; return 0
}
