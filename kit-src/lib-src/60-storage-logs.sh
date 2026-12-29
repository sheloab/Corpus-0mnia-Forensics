# SPDX-License-Identifier: MIT OR GPL-2.0-or-later
# Copyright (c) 2026 Corpus-0mnia Forensics (C0F) authors

# ======================= D11 / D12 =======================
# local disk filesystems (mount point<TAB>device<TAB>type), no pseudo/network filesystems
local_fs() {
  awk '$3 ~ /^(ext2|ext3|ext4|xfs|btrfs|zfs|f2fs|jfs|reiserfs|vfat|exfat|ntfs|ntfs3|fuseblk|hfsplus|nilfs2|bcachefs)$/ {print $2"\t"$1"\t"$3}' /proc/mounts | sed 's/\\040/ /g' | awk -F'\t' '!seen[$2 $1]++'
}
mount_namespace_diff() {
  init=$(readlink /proc/1/ns/mnt)
  echo "PID 1 mount namespace: $init"; echo
  for p in /proc/[0-9]*; do n=$(readlink "$p/ns/mnt" 2>/dev/null) || continue; [ "$n" = "$init" ] && continue
    cg=$(tail -n 1 "$p/cgroup" 2>/dev/null); k=other; case "$cg" in *docker*|*containerd*|*kubepods*|*libpod*|*lxc*|*machine.slice*) k=container;; *.service) k=service-private-namespace;; esac
    printf '%s\t%s\t%s\t%s\n' "$n" "${p##*/}" "$(cat "$p/comm" 2>/dev/null)" "$k"
  done | sort | awk -F'\t' '{if($1!=last){print "== namespace "$1; last=$1} print "   pid "$2" "$3" ("$4")"}'
  echo; echo "== mounts visible to PID 1 that hide (cover) a non-empty directory of the underlying filesystem are not detectable here; see findmnt and mountinfo copies"
  echo "== mountinfo of PID 1 vs this collector:"; diff /proc/1/mountinfo /proc/self/mountinfo 2>&1 | head -n 50
  return 0
}
fs_params() {
  local_fs | while IFS="$TAB" read -r mp dev t; do
    o="$ITEM_OUT/$(safe "${dev#/dev/}")_$(safe "$mp").txt"
    { echo "== $dev mounted on $mp type $t"; df -hT "$mp"; df -i "$mp"
      case "$t" in
        ext2|ext3|ext4) dumpe2fs -h "$dev" 2>&1; echo; tune2fs -l "$dev" 2>&1;;
        xfs) srv xfs_info "$mp" 2>&1;;
        btrfs) srv btrfs filesystem show "$mp" 2>&1; srv btrfs filesystem usage "$mp" 2>&1; srv btrfs subvolume list -t "$mp" 2>&1;;
        zfs) srv zfs get all "$dev" 2>&1;;
      esac; } > "$o" 2>&1
  done
  return 0
}
lvm_state() {
  for c in "pvs -a -o +pv_uuid,dev_size,pv_mda_count" "vgs -o +vg_uuid,vg_mda_count" "lvs -a -o +devices,lv_uuid,origin,snap_percent,lv_time,lv_host,lv_role" "pvdisplay -m" "vgdisplay -v" "lvdisplay -m" "lvmconfig --type full" "lvm version"; do
    n=$(printf '%s' "$c" | cut -d' ' -f1)
    { echo "# lvm $c --readonly"; srv lvm $c --readonly 2>&1 || { echo "# retry without --readonly"; srv lvm $c 2>&1; }; } > "$ITEM_OUT/$n.txt"
  done
  { srv dmsetup ls --tree; echo; srv dmsetup table; echo; srv dmsetup status; echo; srv dmsetup info -c; } > "$ITEM_OUT/dmsetup.txt" 2>&1
  for m in /dev/mapper/*; do [ -e "$m" ] || continue; case "${m##*/}" in control) continue;; esac
    srv cryptsetup status "${m##*/}" 2>/dev/null | grep -q 'type:' && srv cryptsetup status "${m##*/}" > "$ITEM_OUT/cryptsetup-status-$(safe "${m##*/}").txt" 2>&1; done
  for d in $(blkid -t TYPE=crypto_LUKS -o device 2>/dev/null); do srv cryptsetup luksDump "$d" > "$ITEM_OUT/luksDump-$(safe "${d#/dev/}").txt" 2>&1; done
  rm_empty "$ITEM_OUT"; return 0
}
storage_extra() {
  n=0
  has mdadm && [ -s /proc/mdstat ] && grep -q '^md' /proc/mdstat && { n=1; srv mdadm --detail --scan > "$ITEM_OUT/mdadm-scan.txt" 2>&1; for m in /dev/md[0-9]* /dev/md/*; do [ -e "$m" ] && srv mdadm --detail "$m"; done > "$ITEM_OUT/mdadm-detail.txt" 2>&1; }
  has multipath && { n=1; srv multipath -ll > "$ITEM_OUT/multipath.txt" 2>&1; }
  has iscsiadm && { n=1; srv iscsiadm -m session -P 3 > "$ITEM_OUT/iscsi-sessions.txt" 2>&1; srv iscsiadm -m node > "$ITEM_OUT/iscsi-nodes.txt" 2>&1; }
  has zpool && { n=1; srv zpool status -v > "$ITEM_OUT/zpool-status.txt" 2>&1; srv zpool history -il > "$ITEM_OUT/zpool-history.txt" 2>&1; srv zfs list -t all -o name,used,avail,mountpoint,creation > "$ITEM_OUT/zfs-list.txt" 2>&1; has arcstat && srv arcstat > "$ITEM_OUT/arcstat.txt" 2>&1; }
  has repquota && { n=1; srv repquota -a > "$ITEM_OUT/quota.txt" 2>&1; }
  swapon --show > "$ITEM_OUT/swapon.txt" 2>&1
  rm_empty "$ITEM_OUT"; [ $n = 0 ] && return 10; return 0
}
suid_sgid_caps() {
  local_fs | cut -f1 | sort -u > "$C0F_TMP/lfs"
  { printf 'path\tmode\towner\tgroup\tsize\tmtime\tctime\n'
    while read -r m; do find "$m" -xdev \( -path "$C0F_EXCL" -o -path "$C0F_KITDIR" \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -printf '%p\t%M\t%u\t%g\t%s\t%TY-%Tm-%Td %TT\t%CY-%Cm-%Cd %CT\n' 2>/dev/null; done < "$C0F_TMP/lfs"; } > "$ITEM_OUT/suid-sgid.tsv"
  while read -r m; do find "$m" -xdev \( -path "$C0F_EXCL" -o -path "$C0F_KITDIR" \) -prune -o -type f -print0 2>/dev/null | xargs -0 -r getcap 2>/dev/null; done < "$C0F_TMP/lfs" > "$ITEM_OUT/file-capabilities.txt"
  while read -r m; do find "$m" -xdev -type d -perm -0002 ! -perm -1000 -printf '%p\t%M\t%u\t%TY-%Tm-%Td %TT\n' 2>/dev/null; done < "$C0F_TMP/lfs" > "$ITEM_OUT/world-writable-dirs-no-sticky.tsv"
  while read -r m; do find "$m" -xdev \( -path "$C0F_EXCL" -o -path "$C0F_KITDIR" \) -prune -o \( -nouser -o -nogroup \) -printf '%p\t%U\t%G\t%M\t%TY-%Tm-%Td %TT\n' 2>/dev/null | head -n 100000; done < "$C0F_TMP/lfs" > "$ITEM_OUT/no-owner-or-group.tsv"
  while read -r m; do find "$m" -xdev \( -path "$C0F_EXCL" -o -path "$C0F_KITDIR" -o -path /proc \) -prune -o -type f -perm -0002 -printf '%p\t%M\t%u\t%TY-%Tm-%Td %TT\n' 2>/dev/null | head -n 100000; done < "$C0F_TMP/lfs" > "$ITEM_OUT/world-writable-files.tsv"
  rm_empty "$ITEM_OUT"; return 0
}
acl_xattr_scan() {
  dirs="/etc /usr/bin /usr/sbin /bin /sbin /root /home /var/spool/cron /var/www /srv /opt"
  for d in $dirs; do [ -d "$d" ] || continue
    getfacl -R -s -p "$d" 2>/dev/null; done > "$ITEM_OUT/acl-non-default.txt"
  for d in $dirs; do [ -d "$d" ] || continue
    getfattr -R -h -d -m - --absolute-names "$d" 2>/dev/null; done > "$ITEM_OUT/xattr-all.txt"
  grep -B1 'security.capability' "$ITEM_OUT/xattr-all.txt" > "$ITEM_OUT/xattr-security-capability.txt" 2>/dev/null
  [ -d /sys/fs/selinux ] && for d in /usr/bin /usr/sbin /etc /tmp /var/tmp /dev/shm /var/www; do [ -d "$d" ] && ls -laZ "$d" 2>/dev/null; done > "$ITEM_OUT/selinux-labels.txt"
  rm_empty "$ITEM_OUT"; return 0
}
hidden_files_scan() {
  { printf 'path\ttype\tsize\tmode\towner\tmtime\tctime\n'
    find /etc /usr /bin /sbin /lib /lib64 /var /opt /srv /root /home /tmp /dev/shm /run /boot -xdev \( -path "$C0F_EXCL" -o -path "$C0F_KITDIR" -o -path /var/lib/docker -o -path /var/lib/containers \) -prune -o \( -name '.*' -o -name '* ' -o -name '...' -o -name '.. *' \) -printf '%p\t%y\t%s\t%M\t%u\t%TY-%Tm-%Td %TT\t%CY-%Cm-%Cd %CT\n' 2>/dev/null |
      awk -F'\t' '$1 !~ /\/home\/[^/]+\/\.[^/]*\/|\/root\/\.[^/]*\// || $1 ~ /\/\.\.\.|\/\. |\/\.\. /'; } > "$ITEM_OUT/hidden-entries.tsv"
  { printf 'path\tsize\tmode\towner\tmtime\tctime\tsha256\n'
    find /tmp /var/tmp /dev/shm /run /var/run /dev -xdev -type f -perm /111 2>/dev/null | while read -r f; do printf '%s\t%s\n' "$(stat -c '%n%t%s%t%A%t%U%t%y%t%z' "$f" | sed "s/%t/$TAB/g")" "$(sha "$f")"; done; } > "$ITEM_OUT/executables-in-temp-folders.tsv"
  { printf 'path\ttype\tsize\tmtime\n'; find /dev -xdev -type f -printf '%p\t%y\t%s\t%TY-%Tm-%Td %TT\n' 2>/dev/null; } > "$ITEM_OUT/regular-files-in-dev.tsv"
  return 0
}
tmpfs_copy() {
  n=0
  for d in /dev/shm /run/shm /run/user /run/lock /run/screen; do [ -d "$d" ] && { cpo "$ITEM_OUT" -R -x "$d"; n=1; }; done
  for d in /tmp /var/tmp; do case "$(stat -f -c %T "$d" 2>/dev/null)" in tmpfs|ramfs) cpo "$ITEM_OUT" -R -x "$d"; n=1;; esac; done
  [ -d /run ] && { cpo "$ITEM_OUT" -R -x -e /run/log/journal -e /run/containerd -e /run/docker -e /run/k3s -e /run/user -e /run/shm -e /run/udev/data /run; n=1; }
  [ $n = 0 ] && return 10; return 0
}
recent_changes() {
  since=$(date -d "@$(( $(date +%s) - C0F_SINCE*86400 ))" '+%Y-%m-%d %H:%M:%S')
  echo "window: files with mtime or ctime after $since (server local time), --since $C0F_SINCE days" > "$ITEM_OUT/README.txt"
  for d in /etc /usr /bin /sbin /lib /lib64 /opt /root /home /var/www /srv /tmp /var/tmp /dev/shm /boot /var/spool /usr/local; do
    [ -d "$d" ] || continue; [ -L "$d" ] && continue
    { printf 'ctime\tmtime\tsize\tmode\towner\tpath\n'
      find "$d" -xdev \( -path "$C0F_EXCL" -o -path "$C0F_KITDIR" \) -prune -o \( -newermt "$since" -o -newerct "$since" \) -printf '%CY-%Cm-%Cd %CT\t%TY-%Tm-%Td %TT\t%s\t%M\t%u\t%p\n' 2>/dev/null | sort -r; } > "$ITEM_OUT/$(safe "$d").tsv"
  done
  return 0
}
exec_hashes() {
  printf 'path\tsize\tmode\towner\tmtime\tctime\tsha256\n'
  find /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /lib/security /lib64/security /usr/lib/security /usr/lib64/security /lib/*-linux-gnu*/security /usr/lib/*-linux-gnu*/security -xdev -type f 2>/dev/null | sort -u | while read -r f; do
    printf '%s\t%s\n' "$(stat -c '%n%t%s%t%A%t%U%t%y%t%z' "$f" | sed "s/%t/$TAB/g")" "$(sha "$f")"
  done
  return 0
}
fs_timeline() {
  local_fs > "$C0F_TMP/lfs.tl"
  [ -s "$C0F_TMP/lfs.tl" ] || { echo "no local disk filesystem mounted"; return 11; }
  echo "# one TSV per filesystem (c0f-copy -n: statx incl. birth time) + bodyfile.txt for mactime/plaso (TSK 3.x format, epoch seconds)" > "$ITEM_OUT/README.txt"
  bad=0
  while IFS="$TAB" read -r mp dev t; do
    o="$ITEM_OUT/$(safe "${mp}").tsv"
    c0f-copy -n -R -x -e "$C0F_EXCL" -e "$C0F_KITDIR" -B "$ITEM_OUT/bodyfile.txt" -M "$o" "$mp" 2>>"$ITEM_OUT/errors.log" || bad=1
    sub OK - "$mp ($dev, $t): $(($(wc -l < "$o")-1)) entries"
  done < "$C0F_TMP/lfs.tl"
  return 0
}
fs_metadata_images() {
  n=0
  local_fs | while IFS="$TAB" read -r mp dev t; do
    case "$dev" in /dev/*) ;; *) continue;; esac
    b=$(safe "${dev#/dev/}")
    case "$t" in
      ext2|ext3|ext4)
        ic=$(dumpe2fs -h "$dev" 2>/dev/null | awk -F: '/^Inode count/{gsub(/ /,"",$2); print $2}'); is=$(dumpe2fs -h "$dev" 2>/dev/null | awk -F: '/^Inode size/{gsub(/ /,"",$2); print $2}')
        need=$(( ${ic:-0} * ${is:-256} / 1024 ))
        if space_left_ok "$need"; then
          e2image "$dev" "$ITEM_OUT/$b.e2i" > "$ITEM_OUT/$b.e2image.log" 2>&1 && sub OK - "e2image $dev" || sub FAILED EXIT_NONZERO "e2image $dev"
        else sub SKIPPED NO_SPACE "e2image $dev needs ~${need} kB"; fi
        { echo "== stats"; debugfs -R stats "$dev"; echo "== lsdel (deleted inodes still visible)"; debugfs -R lsdel "$dev"; } > "$ITEM_OUT/$b.debugfs-stats-lsdel.txt" 2>&1
        debugfs -R logdump "$dev" > "$ITEM_OUT/$b.debugfs-journal-logdump.txt" 2>&1 ;;
      xfs) if has xfs_metadump; then srv xfs_metadump -o -g "$dev" "$ITEM_OUT/$b.xfs-metadump" > "$ITEM_OUT/$b.xfs_metadump.log" 2>&1 && sub OK - "xfs_metadump $dev" || sub FAILED EXIT_NONZERO "xfs_metadump $dev (often refused on a read-write mounted filesystem)"; else sub "NOT FOUND" CMD_MISSING "xfs_metadump for $dev"; fi;;
      btrfs) sub SKIPPED NOT_APPLICABLE "btrfs-image needs an unmounted filesystem ($dev)";;
      *) sub SKIPPED NOT_APPLICABLE "no metadata imager for $t ($dev)";;
    esac
  done
  return 0
}
journal_export() {
  srv journalctl --list-boots --no-pager > "$ITEM_OUT/boots.txt" 2>&1
  srv journalctl --disk-usage > "$ITEM_OUT/disk-usage.txt" 2>&1
  srv journalctl --header --no-pager > "$ITEM_OUT/header.txt" 2>&1
  srv journalctl --verify > "$ITEM_OUT/verify.txt" 2>&1
  for b in $(awk '$1 ~ /^-?[0-9]+$/{print $1}' "$ITEM_OUT/boots.txt"); do
    srv journalctl -b "$b" --no-pager -o short-iso-precise > "$ITEM_OUT/boot_$(printf '%s' "$b" | tr -d '-' )$( [ "${b#-}" != "$b" ] && echo _minus).txt" 2>&1
  done
  [ -s "$ITEM_OUT/boots.txt" ] || srv journalctl --no-pager -o short-iso-precise > "$ITEM_OUT/all.txt" 2>&1
  return 0
}
logs_outside_varlog() {
  printf 'path\tsize\tmtime\thow_found\n' > "$ITEM_OUT/found.tsv"
  { grep -hE '^[^#$]*[[:space:]]-?/[^ ]+' /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/syslog.conf 2>/dev/null | awk '{print $NF}' | sed 's/^-//; s/;.*//' | awk '{print $0"\tsyslog-config"}'
    grep -hoE 'file\("[^"]+"' /etc/syslog-ng/syslog-ng.conf /etc/syslog-ng/conf.d/*.conf 2>/dev/null | sed 's/file("//; s/"$//' | awk '{print $0"\tsyslog-ng-config"}'
    find /opt /srv /home /root /usr/local /var/www /var/lib /var/opt -xdev \( -path /var/lib/docker -o -path /var/lib/containers -o -path "$C0F_EXCL" -o -path "$C0F_KITDIR" \) -prune -o -type f \( -name '*.log' -o -name '*.log.[0-9]*' -o -name '*_log' -o -name 'catalina.out*' -o -name '*.log.gz' \) -print 2>/dev/null | awk '{print $0"\tfilename-search"}'
  } | awk -F'\t' '$1 !~ /^\/var\/log\// && !seen[$1]++' > "$C0F_TMP/logs.out"
  n=0
  while IFS="$TAB" read -r f how; do [ -f "$f" ] || continue
    printf '%s\t%s\t%s\t%s\n' "$f" "$(stat -c %s "$f")" "$(stat -c %y "$f")" "$how" >> "$ITEM_OUT/found.tsv"; echo "$f"; n=1
  done < "$C0F_TMP/logs.out" > "$C0F_TMP/logs.list"
  [ -s "$C0F_TMP/logs.list" ] || return 10
  c0f-copy -M "$ITEM_META" -o "$ITEM_OUT/files" -e "$C0F_EXCL" -e "$C0F_KITDIR" -L "$C0F_TMP/logs.list" 2>>"$C0F_TMP/copy-stderr.log"
  return 0
}
auditd_state() {
  has auditctl && { srv auditctl -s > "$ITEM_OUT/status.txt" 2>&1; srv auditctl -l > "$ITEM_OUT/rules-active.txt" 2>&1; }
  if has aureport && [ -d /var/log/audit ]; then
    for r in "--summary" "-l" "-au" "-m" "-x --summary" "-f --summary" "-k --summary" "-n" "--failed" "-t" "-e --summary" "-a --summary"; do
      srv aureport -i $r > "$ITEM_OUT/aureport$(printf '%s' "$r" | tr ' -' '__').txt" 2>&1; done
  fi
  has ausearch && srv ausearch -i -m USER_LOGIN,USER_AUTH,USER_CMD,ADD_USER,DEL_USER,ADD_GROUP,USER_MGMT,CRED_ACQ -ts recent > "$ITEM_OUT/ausearch-recent-account-events.txt" 2>&1
  rm_empty "$ITEM_OUT"; return 0
}
log_gap_check() {
  echo "== zero-size log files"; find /var/log -xdev -type f -size 0 2>/dev/null
  echo; echo "== rotated log larger than 3x the current one (possible truncation of the current file)"
  for f in /var/log/*.1 /var/log/*/*.1; do [ -f "$f" ] || continue; c=${f%.1}; [ -f "$c" ] || continue
    a=$(stat -c %s "$f"); b=$(stat -c %s "$c"); [ "$b" -gt 0 ] && [ "$a" -gt $((b*3)) ] && [ "$a" -gt 1048576 ] && echo "$c ($b bytes) vs $f ($a bytes)"; done
  echo; echo "== text logs containing NUL bytes (zeroed regions)"
  for f in /var/log/*.log /var/log/syslog /var/log/messages /var/log/secure /var/log/auth.log /var/log/*/*.log; do [ -f "$f" ] || continue
    z=$(tr -dc '\000' < "$f" | wc -c); [ "$z" -gt 0 ] && echo "$f: $z NUL bytes"; done
  echo; echo "== logs whose change time is far newer than their modification time (timestamp manipulation or rename)"
  find /var/log -xdev -type f -printf '%T@ %C@ %p\n' 2>/dev/null | awk '{if ($2-$1 > 86400*7) printf "%s mtime=%d ctime=%d\n",$3,$1,$2}' | head -n 200
  echo; echo "== gaps longer than 12 hours between consecutive lines (syslog-style files)"
  for f in /var/log/syslog /var/log/messages /var/log/auth.log /var/log/secure; do [ -f "$f" ] || continue
    awk -v f="$f" 'BEGIN{split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec",m," "); for(i=1;i<=12;i++) M[m[i]]=i}
      { if ($1 ~ /^[0-9]{4}-[0-9]{2}-[0-9]{2}T/) { split(substr($1,1,19),a,/[-T:]/); t=((a[2]*31+a[3])*24+a[4])*60+a[5] }
        else if ($1 in M) { split($3,h,":"); t=((M[$1]*31+$2)*24+h[1])*60+h[2] } else next
        if (last && t-last > 720) printf "%s: gap of %d hours before line %d: %s\n", f, (t-last)/60, NR, substr($0,1,60); last=t }' "$f"
  done
  echo; echo "== login record anomalies (from D07-010)"; cat "$C0F_OUT/07_accounts_auth/logins/anomalies.tsv" 2>/dev/null | head -n 200
  echo; echo "== journal verification (from D12-003)"; grep -iE 'fail|corrupt|bad' "$C0F_OUT/12_logs/journal/verify.txt" 2>/dev/null | head -n 100
  echo; echo "== history files that are empty, missing for login users, or linked to /dev/null"
  each_home | while IFS="$TAB" read -r u id h s; do for f in "$h"/.bash_history "$h"/.zsh_history "$h"/.ash_history "$h"/.sh_history; do
    [ -L "$f" ] && echo "$f -> $(readlink "$f")"; [ -f "$f" ] && [ ! -s "$f" ] && echo "$f is EMPTY"; done; done
  return 0
}
auth_summary() {
  # Sources: every auth.log*/secure* file (oldest first) plus journal entries that fall OUTSIDE the time range of
  # those files (journal-only systems, wiped or stopped syslog). Every line gets a UTC epoch (time_basis says how).
  awk_n="$C0F_TMP/authnorm.awk"; awk_f="$C0F_TMP/authfail.awk"
  cat > "$awk_n" <<'EOA'
BEGIN{ split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec",M," "); for(i=1;i<=12;i++) mi[M[i]]=i
  so=(substr(off,1,1)=="-")?-1:1; offs=so*(substr(off,2,2)*3600+substr(off,4,2)*60) }
{ ep="-"; b="unknown"
  if ($1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/) {
    s=$1; e=mktime(substr(s,1,4)" "substr(s,6,2)" "substr(s,9,2)" "substr(s,12,2)" "substr(s,15,2)" "substr(s,18,2))
    z=substr(s,20); sub(/^[.,][0-9]+/,"",z)
    if (z=="Z") { zo=0; b="log-offset" }
    else if (z ~ /^[+-][0-9][0-9]:?[0-9][0-9]$/) { gsub(":","",z); zo=((substr(z,1,1)=="-")?-1:1)*(substr(z,2,2)*3600+substr(z,4,2)*60); b="log-offset" }
    else { zo=offs; b="server-offset-assumed" }
    ep=e-zo
  } else if (($1 in mi) && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) {
    y=yr; if (mi[$1]>mo+0) y=yr-1
    ep=mktime(y" "mi[$1]" "$2" "substr($3,1,2)" "substr($3,4,2)" "substr($3,7,2))-offs; b="server-offset-assumed"
  }
  if (keep=="outside" && ep!="-" && lo!="" && ep+0>=lo+0 && ep+0<=hi+0) next
  gsub(/\t/," "); print ep"\t"b"\t"src"\t"$0 }
EOA
  cat > "$awk_f" <<'EOA'
function fx(v){ if (v!="-" && v ~ /^[=+@-]/) v="'" v; return v }
function after(k,  i){ for(i=1;i<=n;i++) if(w[i]==k) return w[i+1]; return "-" }
function kv(k,  i,v){ for(i=1;i<=n;i++) if(index(w[i],k"=")==1){ v=substr(w[i],length(k)+2); return (v=="")?"-":v } return "-" }
BEGIN{ FS="\t"; OFS="\t"; print "time_utc","epoch","time_basis","host","service","event","user","source_ip","port","tty","log_source","message" }
{ L=$4; n=split(L,w," "); if (w[1] ~ /^[0-9][0-9][0-9][0-9]-/) { h=w[2]; pg=w[3]; ms=4 } else { h=w[4]; pg=w[5]; ms=6 }
  sv=pg; sub(/\[.*$/,"",sv); sub(/:$/,"",sv); ev=""; u="-"; ip="-"; pt="-"; tt="-"
  if (L ~ /Failed (password|publickey|keyboard-interactive\/pam|none|hostbased) for /) {
    for(i=ms;i<=n;i++) if(w[i]=="Failed"){ ev="failed-" w[i+1]; sub(/\/pam$/,"",ev); u=w[i+3]; if(u=="invalid") u=w[i+5]; break }
    ip=after("from"); pt=after("port") }
  else if (L ~ /Invalid user /) { ev="invalid-user"; u=after("user"); ip=after("from"); pt=after("port") }
  else if (L ~ /maximum authentication attempts exceeded for /) { ev="max-auth-attempts"; for(i=ms;i<=n;i++) if(w[i]=="for"){ u=w[i+1]; if(u=="invalid") u=w[i+3]; break } ip=after("from"); pt=after("port") }
  else if (L ~ /(Connection closed|Disconnected) by (authenticating|invalid) user .*\[preauth\]/) { ev="preauth-disconnect"; u=after("user"); for(i=1;i<=n;i++) if(w[i]==u && i>ms){ ip=w[i+1]; break } pt=after("port") }
  else if (L ~ /authentication failure;/) { ev="pam-auth-failure"; if (match(L,/\([a-z0-9_.-]+:auth\)/)) sv=substr(L,RSTART+1,RLENGTH-7); u=kv("user"); if(u=="-") u=kv("ruser"); ip=kv("rhost"); tt=kv("tty") }
  else if (L ~ / incorrect password attempts? ;/) { ev="sudo-incorrect-password"; u=w[ms]; tt=kv("TTY"); sub(/;$/,"",tt) }
  else if (L ~ /FAILED SU /) { ev="su-failed"; for(i=ms;i<=n;i++) if(w[i] ~ /\)$/){ u=w[i+1]; break } tt=after("on") }
  else if (L ~ /FAILED LOGIN/) { ev="console-login-failed"; u=after("FOR"); gsub(/[',]/,"",u); tt=after("on"); gsub(/[',]/,"",tt) }
  else if (L ~ /Consecutive login failures for user .* account temporarily locked/) { ev="faillock-locked"; u=after("user") }
  else if (L ~ /password check failed for user/) { ev="unix_chkpwd-failed"; u=after("user"); gsub(/[()]/,"",u) }
  if (ev=="") next
  t=($1=="-")?"-":strftime("%Y-%m-%dT%H:%M:%SZ",$1)
  m=""; for(i=ms;i<=n;i++) m=m (i>ms?" ":"") w[i]
  print t,$1,$2,fx(h),fx(sv),ev,fx(u),fx(ip),pt,fx(tt),$3,fx(m) }
EOA
  off=$(date +%z); : > "$C0F_TMP/auth.ep"
  for f in $(ls -tr /var/log/auth.log* /var/log/secure* 2>/dev/null); do
    [ -f "$f" ] || continue; mt=$(stat -c %Y "$f"); yr=$(date -d "@$mt" +%Y); mo=$(date -d "@$mt" +%m)
    case "$f" in *.gz) zcat "$f";; *.xz) xz -dc "$f";; *) cat "$f";; esac 2>/dev/null |
      TZ=UTC awk -v src="$f" -v yr="$yr" -v mo="$mo" -v off="$off" -f "$awk_n" >> "$C0F_TMP/auth.ep"
  done
  lo=$(awk -F'\t' '$1!="-"{if(m==""||$1+0<m+0)m=$1} END{print m}' "$C0F_TMP/auth.ep"); hi=$(awk -F'\t' '$1!="-"{if(m==""||$1+0>m+0)m=$1} END{print m}' "$C0F_TMP/auth.ep")
  if has journalctl; then
    srv journalctl --no-pager -o short-iso _COMM=sshd + _COMM=sshd-session + _COMM=sudo + _COMM=su + _COMM=login + _COMM=unix_chkpwd + _COMM=useradd + _COMM=userdel + _COMM=usermod + _COMM=groupadd + _COMM=groupdel + _COMM=passwd + _COMM=chpasswd + _COMM=chage + _COMM=gpasswd 2>/dev/null |
      grep -v '^-- ' | TZ=UTC awk -v src=journal -v keep=outside -v lo="$lo" -v hi="$hi" -v off="$off" -f "$awk_n" >> "$C0F_TMP/auth.ep"
  fi
  [ -s "$C0F_TMP/auth.ep" ] || { rm -f "${C0F_TMP:?}/auth.ep"; echo "no authentication log found"; return 11; }
  auth_lines() { cut -f4- "$C0F_TMP/auth.ep"; }   # the log lines without the added columns (no second copy on the disk: these logs can have many GB)
  { echo "sources (time range per source, UTC):"; TZ=UTC awk -F'\t' '{s=$3; c[s]++; if($1!="-"){ if(!(s in a)||$1+0<a[s]+0)a[s]=$1; if(!(s in z)||$1+0>z[s]+0)z[s]=$1 }} END{for(s in c) printf "  %s lines=%d first=%s last=%s\n", s, c[s], (s in a)?strftime("%Y-%m-%dT%H:%M:%SZ",a[s]):"-", (s in z)?strftime("%Y-%m-%dT%H:%M:%SZ",z[s]):"-"}' "$C0F_TMP/auth.ep" | sort
    echo "journal lines are only added for times OUTSIDE the range of the auth.log/secure files (no double counting)."
    echo "time_basis: log-offset = offset written in the log line; server-offset-assumed = server offset now ($off) applied, year taken from the file date (traditional syslog comes without year/offset)."; } > "$ITEM_OUT/sources.txt"
  { printf 'time\thost\tuser\tsource_ip\tport\tmethod\tkey\n'
    auth_lines | grep -a 'Accepted ' | awk 'function fx(v){ if (v!="-" && v ~ /^[=+@-]/) v="\047" v; return v } {for(i=1;i<=NF;i++){ if($i=="Accepted"){m=$(i+1); u=$(i+3); ip=$(i+5); pt=$(i+7)} if($i ~ /^SHA256:|^MD5:/) k=$i } t=($1 ~ /T/)?$1:$1" "$2" "$3; h=($1 ~ /T/)?$2:$4; print t"\t"fx(h)"\t"fx(u)"\t"fx(ip)"\t"pt"\t"m"\t"fx(k); k=""}'; } > "$ITEM_OUT/ssh-accepted.tsv"
  auth_lines | grep -a 'sudo' | grep -a 'COMMAND=' > "$ITEM_OUT/sudo-commands.txt"
  auth_lines | grep -aE ' su(\[[0-9]+\])?: | su: ' > "$ITEM_OUT/su.txt"
  auth_lines | grep -aE 'useradd|userdel|usermod|groupadd|groupdel|passwd\[|chpasswd|chage|new user|new group|delete user|change user|faillock' | grep -avE 'pam_unix\((sshd|sudo|su|login):session\)' > "$ITEM_OUT/account-changes.txt"
  auth_lines | grep -aE 'session opened|session closed' | tail -n 200000 > "$ITEM_OUT/sessions-opened-closed.txt"
  # the word list holds every text the program looks for: a log with millions of session lines is read much faster
  LC_ALL=C grep -aF -e 'Failed ' -e 'Invalid user ' -e 'maximum authentication attempts' -e '[preauth]' -e 'authentication failure;' -e ' incorrect password attempt' -e 'FAILED ' -e 'Consecutive login failures' -e 'password check failed' "$C0F_TMP/auth.ep" | TZ=UTC awk -f "$awk_f" > "$ITEM_OUT/failed-logins.tsv"
  { printf 'count\tuser\tsource_ip\tfirst_seen_utc\tlast_seen_utc\n'
    awk -F'\t' 'NR>1 && ($6=="failed-password"||$6=="failed-publickey"||$6=="invalid-user"){k=$7"\t"$8; c[k]++; if($2!="-"){ if(!(k in a)||$2+0<a[k]+0){a[k]=$2;at[k]=$1} if(!(k in z)||$2+0>z[k]+0){z[k]=$2;zt[k]=$1} }} END{for(k in c) print c[k]"\t"k"\t"((k in at)?at[k]:"-")"\t"((k in zt)?zt[k]:"-")}' "$ITEM_OUT/failed-logins.tsv" | sort -t"$TAB" -k1,1nr; } > "$ITEM_OUT/ssh-failed-by-user-ip.tsv"
  { printf 'count\tservice\tevent\tuser\tsource_ip_or_tty\tfirst_seen_utc\tlast_seen_utc\n'
    awk -F'\t' 'NR>1{s=($8!="-")?$8:$10; k=$5"\t"$6"\t"$7"\t"s; c[k]++; if($2!="-"){ if(!(k in a)||$2+0<a[k]+0){a[k]=$2;at[k]=$1} if(!(k in z)||$2+0>z[k]+0){z[k]=$2;zt[k]=$1} }} END{for(k in c) print c[k]"\t"k"\t"((k in at)?at[k]:"-")"\t"((k in zt)?zt[k]:"-")}' "$ITEM_OUT/failed-logins.tsv" | sort -t"$TAB" -k1,1nr; } > "$ITEM_OUT/failed-by-service-user.tsv"
  rm -f "${C0F_TMP:?}/auth.ep" "$awk_n" "$awk_f"; rm_empty "$ITEM_OUT"; return 0
}
# snapshots: file system and system snapshots (the state before an incident can still be in one)
# every drive attached now, and every drive the logs and user files still remember
drives_history() {
  _dl="$C0F_TMP/drives.lst"; _dn="$ITEM_OUT/drives-now.tsv"
  # 1. attached now: kernel list (/sys/block) plus what udev recorded; works without lsblk
  printf 'name\tkind\tbus\tremovable\tsize_bytes\tvendor\tmodel\tserial\tfilesystem\tlabel\tuuid\tmounted_at\tstable_names\n' > "$_dn"
  for d in /sys/block/*; do [ -e "$d/dev" ] || continue
    [ "$(cat "$d/size" 2>/dev/null)" = 0 ] && case "$d" in */loop*|*/ram*|*/nbd*|*/zram*) continue;; esac
    printf '%s\tdisk\t%s\n' "$d" "$d"; for q in "$d"/*/partition; do [ -f "$q" ] && printf '%s\tpartition\t%s\n' "${q%/partition}" "$d"; done
  done > "$_dl"
  while IFS="$TAB" read -r d k top; do
    mm=$(cat "$d/dev" 2>/dev/null); sz=$(cat "$d/size" 2>/dev/null); u=/run/udev/data/b$mm; [ -f "$u" ] || u=/dev/null
    case "$(readlink -f "$top" 2>/dev/null)" in */usb[0-9]*) bus=usb;; */nvme*) bus=nvme;; */mmc_host/*) bus=mmc;; */virtio*) bus=virtio;; */virtual/*) bus=virtual;; *) bus=;; esac
    dmn=$(cat "$d/dm/name" 2>/dev/null)   # btrfs: mountinfo gives no disk number (0:NN): there the device name after the " - " decides
    mnt=$(awk -v m="$mm" -v a="/dev/${d##*/}" -v b="/dev/mapper/${dmn:--}" '{ s=""; for (i=7; i<NF; i++) if ($i=="-") { s=$(i+2); break } } $3==m || ($3 ~ /^0:/ && (s==a || s==b)) {printf "%s%s",(n++?" | ":""),$5}' /proc/1/mountinfo 2>/dev/null)
    awk -v name="${d##*/}" -v k="$k" -v bus="$bus" -v rm="$(cat "$top/removable" 2>/dev/null)" -v sz="$((${sz:-0} * 512))" -v v0="$(cat "$top/device/vendor" 2>/dev/null)" -v m0="$(cat "$top/device/model" 2>/dev/null || cat "$top/device/name" 2>/dev/null)" -v s0="$(cat "$top/device/serial" 2>/dev/null)" '
      function c(x){ gsub(/[\t\r\n]/," ",x); gsub(/^ +| +$/,"",x); return x }
      /^E:/{ i=index($0,"="); if(i) e[substr($0,3,i-3)]=substr($0,i+1) }
      END{ if(bus=="") bus=e["ID_BUS"]; v=c(e["ID_VENDOR"]); if(v=="") v=c(v0); m=c(e["ID_MODEL"]); if(m=="") m=c(m0); s=c(e["ID_SERIAL_SHORT"]); if(s=="") s=c(e["ID_SERIAL"]); if(s=="") s=c(s0)
        printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t", name,k,c(bus),(rm=="1"?"yes":"no"),sz,v,m,s,c(e["ID_FS_TYPE"]),c(e["ID_FS_LABEL"]),c(e["ID_FS_UUID"]) }' "$u" >> "$_dn"
    stn=$(sed -n 's/^S:\(disk\/by-id\/.*\)$/\1/p' "$u" | tr '\n' ' '); printf '%s\t%s\n' "$mnt" "$stn" >> "$_dn"
  done < "$_dl"
  { printf 'source\tmounted_at\ttype\toptions\n'; awk '$3 ~ /^(nfs|nfs4|cifs|smb3|smbfs|ncpfs|afs|ceph|glusterfs|9p|virtiofs|davfs|fuse\..*|fuse|autofs|iso9660|udf)$/ {print $1"\t"$2"\t"$3"\t"$4}' /proc/1/mounts; } > "$ITEM_OUT/network-and-other-mounts.tsv" 2>/dev/null
  # 2. places and drives that settings and user files remember (before the logs: large logs may use up the time limit)
  { printf 'source\tuser\ttime\tvalue\n'
    awk '!/^[ \t]*(#|$)/{ gsub(/\t/," "); print "/etc/fstab\t\t\t"$0 }' /etc/fstab 2>/dev/null
    for f in /etc/auto.* /etc/systemd/system/*.mount /etc/systemd/system/*.automount; do [ -f "$f" ] && awk -v f="$f" '/^What=|^Where=|^Type=/ || (f ~ /^\/etc\/auto\./ && !/^[ \t]*(#|$)/) { gsub(/\t/," "); print f"\t\t\t"$0 }' "$f"; done
    for f in /media/* /media/*/* /run/media/*/* /mnt /mnt/*; do [ -d "$f" ] && printf 'mount folder\t%s\t%s\t%s\n' "$(stat -c %U "$f" 2>/dev/null)" "$(stat -c %y "$f" 2>/dev/null)" "$(printf '%s' "$f" | tr '\t\n' '  ')"; done
    each_home | while IFS="$TAB" read -r u _ h _; do
      for f in "$h"/.config/gtk-3.0/bookmarks "$h"/.config/gtk-4.0/bookmarks "$h"/.gtk-bookmarks; do [ -f "$f" ] && awk -v f="$f" -v u="$u" '/^(file:\/\/\/(media|mnt|run\/media)|smb:|sftp:|ftp:|ftps:|dav|nfs:|afp:|mtp:|gphoto2:)/{ gsub(/\t/," "); print f"\t"u"\t\t"$0 }' "$f"; done
      for f in "$h/.local/share/recently-used.xbel" "$h/.recently-used.xbel" "$h/.local/share/user-places.xbel"; do [ -f "$f" ] && awk -v f="$f" -v u="$u" '/<bookmark /{ if (match($0,/href="(file:\/\/\/(media|mnt|run\/media)|smb:|sftp:|ftp:|dav|nfs:|mtp:|gphoto2:)[^"]*"/)) { x=substr($0,RSTART+6,RLENGTH-7); t=""; if (match($0,/visited="[^"]*"/)) t=substr($0,RSTART+9,RLENGTH-10); else if (match($0,/modified="[^"]*"/)) t=substr($0,RSTART+10,RLENGTH-11); gsub(/\t/," ",x); print f"\t"u"\t"t"\t"x } }' "$f"; done
      for f in "$h"/.bash_history "$h"/.zsh_history "$h"/.ash_history "$h"/.sh_history "$h"/.history "$h"/.local/share/fish/fish_history; do [ -f "$f" ] && TZ=UTC awk -v f="$f" -v u="$u" '{ l=$0; t=""; if (l ~ /^#[0-9]+$/) { ts=substr(l,2); next } if (l ~ /^: [0-9]+:[0-9]+;/) { t=l; sub(/^: /,"",t); sub(/:.*/,"",t); sub(/^[^;]*;/,"",l) } sub(/^- cmd: /,"",l); if (l ~ /^ *(sudo +)?((u?mount|udisksctl|sshfs|mount\.[a-z0-9]+|cryptsetup|mkfs[.a-z0-9]*|ntfs-3g|gio +mount|losetup)( |$)|dd .*of=\/dev\/)/) { if (t=="") t=ts; if (t!="") t=strftime("%Y-%m-%dT%H:%M:%SZ",t); gsub(/\t/," ",l); print f"\t"u"\t"t"\t"l } ts="" }' "$f"; done
    done; } > "$ITEM_OUT/remembered-drives.tsv" 2>/dev/null
  # 3. connected before: kernel and udisks lines in the journal and in the text logs, also the rotated ones
  _kf='usb [0-9.-]+: (new .*USB device number|New USB device found|Product:|Manufacturer:|SerialNumber:|USB disconnect)|usb-storage [0-9.-]+:|scsi ?(host)?[0-9]+ ?: (usb-storage|uas)|(sd|sr|scsi) [0-9:]+: .*(Attached|logical blocks|Direct-Access|CD-ROM)|mmc[0-9]+: (new|card [0-9a-f]+ removed)|mmcblk[0-9]+: mmc|nvme nvme[0-9]+: |(EXT[234]|FAT|exFAT|BTRFS|XFS|F2FS|ISOFS|UDF|ntfs3?)(-fs)?:? ?\(?[a-z0-9-]+\)?: |BTRFS.*(device |/dev/)|CIFS: Attempting to mount|udisksd\[?[0-9]*\]?: .*([Mm]ounted|Cleaning)'
  : > "$C0F_TMP/drives.log"; _src=0
  _add() { awk -v src="$1" -v yr="$2" -v mo="$3" '{ if ($1 ~ /^([0-9][0-9][0-9][0-9]-|boot)/) t=$1; else { m=index("JanFebMarAprMayJunJulAugSepOctNovDec",$1); if (!m) next; m=(m+2)/3; y=(m>mo+0)?yr-1:yr; t=sprintf("%s-%02d-%02dT%s (server time, year assumed)",y,m,$2,$3) } gsub(/\t/," "); print src"\t"t"\t"$0 }' >> "$C0F_TMP/drives.log"; }
  if has journalctl; then _src=$((_src + 1)); TZ=UTC srv journalctl --no-pager -o short-iso _TRANSPORT=kernel + SYSLOG_IDENTIFIER=udisksd 2>/dev/null < /dev/null | grep -aE "$_kf" | _add journal 0 0; fi
  _hk=; for f in /var/log/kern.log*; do [ -f "$f" ] && _hk=1; done
  ls -tr /var/log/kern.log* /var/log/messages* /var/log/syslog* 2>/dev/null > "$_dl"
  while IFS= read -r f; do [ -f "$f" ] || continue; _src=$((_src + 1)); _f=$_kf; [ -n "$_hk" ] && case "$f" in */syslog*) _f='udisksd\[?[0-9]*\]?: .*([Mm]ounted|Cleaning)';; esac   # syslog repeats the lines of kern.log
    case "$f" in *.gz) zcat "$f";; *.xz) xz -dc "$f";; *.bz2) bzip2 -dc "$f";; *) cat "$f";; esac 2>/dev/null | grep -aE "$_f" | _add "$f" "$(date -r "$f" +%Y)" "$(date -r "$f" +%m)"
  done < "$_dl"
  [ -s "$C0F_TMP/drives.log" ] || { _src=$((_src + 1)); dmesg 2>/dev/null | sed -n 's/^\[ *\([0-9.]*\)\] /boot+\1s - kernel: /p' | grep -aE "$_kf" | _add dmesg 0 0; }
  { printf 'source\ttime\tlog_line\n'; cat "$C0F_TMP/drives.log"; } > "$ITEM_OUT/drive-events.tsv"
  { printf 'source\tconnected\tdisconnected\tstorage\tusb_port\tvendor_id\tproduct_id\tmanufacturer\tproduct\tserial\tdisk\tsize\tmounted\n'
    awk -F'\t' '
      function out(p){ if (!(p in on)) return; if (ven[p]!="" || st[p]!="") print src[p]"\t"on[p]"\t"off[p]"\t"(st[p]?"yes":"no")"\t"p"\t"ven[p]"\t"prd[p]"\t"man[p]"\t"nam[p]"\t"ser[p]"\t"dsk[p]"\t"siz[p]"\t"mou[p]; delete on[p]; delete off[p]; delete st[p]; delete ven[p]; delete prd[p]; delete man[p]; delete nam[p]; delete ser[p]; delete dsk[p]; delete siz[p]; delete mou[p] }
      function all(  p){ for (p in on) L[p]=1; for (p in L) { out(p); delete L[p] } for (p in host) delete host[p]; for (p in byd) delete byd[p] }
      function new(p,s,t){ out(p); src[p]=s; on[p]=t; off[p]=""; last=p }
      { if ($1!=cur) { all(); cur=$1; last="" }
        i=index($3," kernel: "); if (i) { m=substr($3,i+9); sub(/^\[ *[0-9.]+\] /,"",m) } else { i=index($3,": Mounted "); if (!i) next; m=substr($3,i+2) }
        if (m ~ /^usb [0-9.-]+: /) { split(m,w," "); p=w[2]; sub(/:$/,"",p); r=substr(m,length(p)+7)
          if (r ~ /^new .*USB device number/) new(p,$1,$2)
          else if (r ~ /^New USB device found/) { if (!(p in on) || ven[p]!="") new(p,$1,$2); last=p; v=r; sub(/.*idVendor=/,"",v); sub(/[, ].*/,"",v); ven[p]=v; v=r; sub(/.*idProduct=/,"",v); sub(/[, ].*/,"",v); prd[p]=v }
          else if (!(p in on)) next
          else if (r ~ /^Product: /) nam[p]=substr(r,10); else if (r ~ /^Manufacturer: /) man[p]=substr(r,15); else if (r ~ /^SerialNumber: /) ser[p]=substr(r,15)
          else if (r ~ /^USB disconnect/) { off[p]=$2; out(p) } }
        else if (m ~ /^usb-storage [0-9.-]+:/) { p=m; sub(/^usb-storage /,"",p); sub(/:.*/,"",p); if (p in on) st[p]=1 }
        else if (m ~ /^scsi ?(host)?[0-9]+ ?: (usb-storage|uas)/) { h=m; sub(/^scsi ?(host)?/,"",h); sub(/[^0-9].*/,"",h); p=last; if (m ~ /usb-storage [0-9]/) { p=m; sub(/.*usb-storage /,"",p); sub(/:.*/,"",p) } if (p in on) { host[h]=p; st[p]=1 } }
        else if (m ~ /^(sd|sr) [0-9]+:/) { h=m; sub(/^s[dr] /,"",h); sub(/:.*/,"",h); if (h in host) { p=host[h]; if (p in on) { d=m; if (match(d,/\[[a-z]+[0-9]*\]/)) { d=substr(d,RSTART+1,RLENGTH-2); dsk[p]=d; byd[d]=p } if (m ~ /logical blocks/ && match(m,/\([^)]*\)/)) siz[p]=substr(m,RSTART+1,RLENGTH-2) } } }
        else if (match(m,/\(?sd[a-z]+[0-9]*\)?/)) { d=substr(m,RSTART,RLENGTH); gsub(/[()0-9]/,"",d); if (d in byd) { p=byd[d]; if ((p in on) && m ~ /[Mm]ounted|Mounting/ && m !~ /[Uu]nmount/) mou[p]=mou[p] (mou[p]?" | ":"") $2 " " (m ~ / at \//?substr(m,index(m," at /")+4):"") } } }
      END{ all() }' "$C0F_TMP/drives.log"; } > "$ITEM_OUT/usb-history.tsv"
  echo "drives-now.tsv: $(($(wc -l < "$_dn") - 1)) disks and partitions; usb-history.tsv: $(($(wc -l < "$ITEM_OUT/usb-history.tsv") - 1)) USB connections; drive-events.tsv: $(($(wc -l < "$ITEM_OUT/drive-events.tsv") - 1)) log lines from $_src sources; remembered-drives.tsv: $(($(wc -l < "$ITEM_OUT/remembered-drives.tsv") - 1)) entries. The history reaches back as far as the logs do; Linux keeps no permanent list of drives. Journal times are UTC."
  rm -f "${C0F_TMP:?}/drives.log" "${C0F_TMP:?}/drives.lst"; return 0
}
snapshots_list() {
  n=0
  has snapper && { n=1; { srv snapper --no-dbus list-configs; srv snapper --no-dbus list -a; } > "$ITEM_OUT/snapper.txt" 2>&1; }
  [ -d /etc/snapper ] && { n=1; cpo "$ITEM_OUT/files" -R /etc/snapper; for f in /.snapshots/*/info.xml /home/.snapshots/*/info.xml; do [ -f "$f" ] && cpo "$ITEM_OUT/files" "$f"; done; }
  for f in /etc/timeshift/timeshift.json /etc/timeshift.json /etc/default/timeshift-autosnap; do [ -f "$f" ] && { n=1; cpo "$ITEM_OUT/files" "$f"; }; done
  for d in /timeshift/snapshots /run/timeshift/backup/timeshift/snapshots; do [ -d "$d" ] && { n=1; ls -la --time-style=full-iso "$d" >> "$ITEM_OUT/timeshift.txt" 2>&1; for f in "$d"/*/info.json; do [ -f "$f" ] && cpo "$ITEM_OUT/files" "$f"; done; }; done
  has zfs && { n=1; srv zfs list -H -p -t snapshot -o name,creation,used,referenced > "$ITEM_OUT/zfs-snapshots.tsv" 2>&1; }
  has btrfs && awk '$3=="btrfs"{print $2}' /proc/mounts | awk '!s[$0]++' | while IFS= read -r m; do m=$(printf '%b' "$m"); echo "== $m"; srv btrfs subvolume list -s "$m" 2>&1 < /dev/null; done > "$ITEM_OUT/btrfs-snapshots.txt"
  [ -s "$ITEM_OUT/btrfs-snapshots.txt" ] && n=1
  rm_empty "$ITEM_OUT"; [ $n = 0 ] && return 12; return 0
}
