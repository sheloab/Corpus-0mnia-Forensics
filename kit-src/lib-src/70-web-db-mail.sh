# SPDX-License-Identifier: MIT OR GPL-2.0-or-later
# Copyright (c) 2026 Corpus-0mnia Forensics (C0F) authors

# ======================= D13 / D14 / D15 =======================
web_conf_files() { find /etc/nginx /usr/local/nginx/conf /usr/local/openresty/nginx/conf /etc/apache2 /etc/httpd /usr/local/apache2/conf /etc/lighttpd /etc/caddy -type f 2>/dev/null; }
web_effective_config() {
  has nginx && { srv nginx -T > "$ITEM_OUT/nginx-T.txt" 2>&1; srv nginx -V > "$ITEM_OUT/nginx-V.txt" 2>&1; }
  for a in apache2ctl apachectl httpd; do has "$a" || continue
    srv "$a" -S > "$ITEM_OUT/$a-S.txt" 2>&1; srv "$a" -M > "$ITEM_OUT/$a-M.txt" 2>&1; srv "$a" -t -D DUMP_INCLUDES > "$ITEM_OUT/$a-includes.txt" 2>&1; srv "$a" -V > "$ITEM_OUT/$a-V.txt" 2>&1; break; done
  has php && { srv php -v > "$ITEM_OUT/php-v.txt" 2>&1; srv php -i > "$ITEM_OUT/php-i.txt" 2>&1; }
  rm_empty "$ITEM_OUT"; return 0
}
# log paths named in web server configs (nginx access_log/error_log, Apache CustomLog/ErrorLog/TransferLog, lighttpd, caddy)
web_log_paths() {
  { web_conf_files | while read -r f; do
      grep -hiE '^[[:space:]]*(access_log|error_log|CustomLog|ErrorLog|TransferLog|accesslog\.filename|server\.errorlog)[[:space:]=]' "$f" 2>/dev/null; done
    cat "$C0F_OUT/13_web_servers/effective-config/nginx-T.txt" 2>/dev/null | grep -iE '^[[:space:]]*(access_log|error_log)[[:space:]]'
  } | sed 's/#.*//' | awk '{for(i=2;i<=NF;i++){ g=$i; gsub(/[";]/,"",g); if (g ~ /^\//) {print g; break} }}' | sed 's/\${APACHE_LOG_DIR}/\/var\/log\/apache2/' | sort -u
}
web_logs_from_config() {
  printf 'path_from_config\texists\tunder_var_log\tsize\tmtime\n' > "$ITEM_OUT/found.tsv"
  : > "$C0F_TMP/weblogs.list"
  web_log_paths | while read -r p; do
    for f in "$p" "$p".* "$p"-*; do [ -f "$f" ] || continue
      case "$f" in /var/log/*) u=yes;; *) u=no; echo "$f" >> "$C0F_TMP/weblogs.list";; esac
      printf '%s\tyes\t%s\t%s\t%s\n' "$f" "$u" "$(stat -c %s "$f")" "$(stat -c %y "$f")" >> "$ITEM_OUT/found.tsv"
    done
    [ -e "$p" ] || printf '%s\tno\t-\t-\t-\n' "$p" >> "$ITEM_OUT/found.tsv"
  done
  [ "$(wc -l < "$ITEM_OUT/found.tsv")" -le 1 ] && return 10
  [ -s "$C0F_TMP/weblogs.list" ] && c0f-copy -M "$ITEM_META" -o "$ITEM_OUT/files" -e "$C0F_EXCL" -L "$C0F_TMP/weblogs.list" 2>>"$C0F_TMP/copy-stderr.log"
  return 0
}
web_roots() {
  { web_conf_files | while read -r f; do grep -hiE '^[[:space:]]*(root|alias|DocumentRoot|Alias|server\.document-root)[[:space:]=]' "$f" 2>/dev/null; done
    cat "$C0F_OUT/13_web_servers/effective-config/nginx-T.txt" 2>/dev/null | grep -iE '^[[:space:]]*(root|alias)[[:space:]]'
  } | sed 's/#.*//' | awk '{for(i=2;i<=NF;i++){ g=$i; gsub(/[";]/,"",g); if (g ~ /^\//) {print g; break} }}'
  for d in /var/www /srv/www /srv/http /usr/share/nginx/html /var/lib/tomcat*/webapps /opt/lampp/htdocs /home/*/public_html; do [ -d "$d" ] && echo "$d"; done
}
webroot_inventory() {
  web_roots | sed 's:/*$::' | sort -u | while read -r r; do [ -d "$r" ] && echo "$r"; done > "$C0F_TMP/webroots"
  # drop roots that are inside another listed root
  awk '{a[NR]=$0} END{for(i=1;i<=NR;i++){k=1; for(j=1;j<=NR;j++) if(i!=j && index(a[i],a[j]"/")==1) k=0; if(k) print a[i]}}' "$C0F_TMP/webroots" > "$ITEM_OUT/webroots.txt"
  [ -s "$ITEM_OUT/webroots.txt" ] || { rm -f "${ITEM_OUT:?}/webroots.txt"; echo "no web root found"; return 10; }
  since=$(date -d "@$(( $(date +%s) - C0F_SINCE*86400 ))" '+%Y-%m-%d %H:%M:%S')
  printf 'path\tsize\tmode\towner\tmtime\tctime\tsha256\n' > "$ITEM_OUT/inventory.tsv"; : > "$C0F_TMP/webcopy.list"
  while read -r r; do
    find "$r" -xdev \( -path "$C0F_EXCL" -o -path "$C0F_KITDIR" -o -name node_modules -o -name .git \) -prune -o -type f -print 2>/dev/null | while read -r f; do
      printf '%s\t%s\n' "$(stat -c '%n%t%s%t%A%t%U%t%y%t%z' "$f" | sed "s/%t/$TAB/g")" "$(sha "$f")" >> "$ITEM_OUT/inventory.tsv"
    done
    find "$r" -xdev -type f \( -iname '*.php*' -o -iname '*.phtml' -o -iname '*.jsp*' -o -iname '*.asp*' -o -iname '*.py' -o -iname '*.pl' -o -iname '*.cgi' -o -iname '*.sh' -o -iname '*.rb' -o -iname '*.war' \) \( -newermt "$since" -o -newerct "$since" \) -print 2>/dev/null >> "$C0F_TMP/webcopy.list"
    find "$r" -xdev -type d \( -iname '*upload*' -o -iname 'tmp' -o -iname 'cache' -o -iname 'images' -o -iname 'files' \) -print 2>/dev/null | while read -r u; do
      find "$u" -xdev -type f \( -iname '*.php*' -o -iname '*.phtml' -o -iname '*.jsp*' -o -iname '*.asp*' -o -iname '*.py' -o -iname '*.pl' -o -iname '*.cgi' -o -iname '*.sh' \) -print 2>/dev/null; done >> "$C0F_TMP/webcopy.list"
    find "$r" -xdev -type f \( -name '.env' -o -name '.env.*' -o -name 'wp-config.php' -o -name 'config.php' -o -name 'configuration.php' -o -name 'settings.php' -o -name 'database.yml' -o -name 'application.properties' -o -name '.htaccess' -o -name '.user.ini' -o -name 'web.config' \) -print 2>/dev/null >> "$C0F_TMP/webcopy.list"
  done < "$ITEM_OUT/webroots.txt"
  sort -u "$C0F_TMP/webcopy.list" > "$C0F_TMP/webcopy.sorted"
  [ -s "$C0F_TMP/webcopy.sorted" ] && c0f-copy -M "$ITEM_META" -o "$ITEM_OUT/files" -e "$C0F_EXCL" -L "$C0F_TMP/webcopy.sorted" 2>>"$C0F_TMP/copy-stderr.log"
  echo "copied scripts changed since $since, all scripts in upload/tmp/cache folders, credential/.htaccess files: $(wc -l < "$C0F_TMP/webcopy.sorted")" > "$ITEM_OUT/README.txt"
  return 0
}
tomcat_inventory() {
  for b in /etc/tomcat* /opt/tomcat* /usr/share/tomcat* /var/lib/tomcat*; do [ -d "$b" ] || continue
    for w in "$b/webapps" "$b"/*/webapps; do [ -d "$w" ] && { echo "== $w"; ls -la --time-style=full-iso "$w"; find "$w" -maxdepth 1 -name '*.war' -exec sha256sum {} \; ; }; done
    for l in "$b/logs" "$b"/*/logs; do [ -d "$l" ] && cpo "$ITEM_OUT/logs" -R "$l"; done
  done > "$ITEM_OUT/webapps.txt" 2>&1
  return 0
}
mycnf_value() { cat /etc/my.cnf /etc/mysql/my.cnf /etc/mysql/*.cnf /etc/mysql/conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/my.cnf.d/*.cnf 2>/dev/null | sed 's/#.*//' | awk -F= -v k="$1" '{gsub(/[ \t]/,"",$1); gsub(/-/,"_",$1); if (tolower($1)==k) {v=$2; gsub(/^[ \t"]+|[ \t"]+$/,"",v); print v}}' | tail -n 1; }
# ---- where are the databases? Administrators install them in any folder: running processes, oratab, configuration files and the files
# themselves (ibdata1, PG_VERSION, WiredTiger, *.mdf, spfile*.ora, control files) decide, never the folder name.
db_same_ns() { [ "$(readlink "/proc/$1/ns/mnt" 2>/dev/null)" = "$(readlink /proc/self/ns/mnt)" ]; }   # not a process inside a container
db_proc_pids() { for p in /proc/[0-9]*; do grep -qE "^($1)\$" "$p/comm" 2>/dev/null && db_same_ns "${p##*/}" && echo "${p##*/}"; done; }
db_proc_cwd() { for p in $(db_proc_pids "$1"); do readlink "/proc/$p/cwd" 2>/dev/null; done | sort -u; }
db_proc_filedirs() { for p in $(db_proc_pids "$1"); do for f in "/proc/$p/fd"/*; do t=$(readlink "$f" 2>/dev/null); case "$t" in /dev/*|/proc/*|/sys/*|/run/*|/tmp/*) ;; /*) [ -f "$t" ] && echo "${t%/*}";; esac; done; done | sort -u; }
db_folders_list() { printf '%s\n' "${C0F_DBDIRS:-}" | tr ';' '\n' | sed 's/^ *//; s/ *$//; s#\(.\)/*$#\1#' | while read -r d; do [ -n "$d" ] && [ -d "$d" ] && echo "$d"; done; }
db_sig() { # database files on the local file systems (one search, kept for the other items)
  _l="$C0F_TMP/dbsig.list"
  if [ ! -f "$_l" ]; then
    { awk '$3 ~ /^(ext[234]|xfs|btrfs|zfs|jfs|reiserfs|f2fs|ocfs2|gfs2|vxfs)$/ {print $2}' /proc/mounts | sed 's/\\040/ /g' | grep -vE '^/(var/lib/(docker|containers|kubelet)|run|boot|sysroot)(/|$)' | sort -u; db_folders_list; } | while read -r m; do
      timeout 180 find "$m" -xdev -maxdepth 14 \( -path /proc -o -path /sys -o -path /run -o -path "$C0F_EXCL" -o -path '*/overlay2' -o -path '*/containers/storage' -o -path '*/node_modules' \) -prune -o -type f \( -name ibdata1 -o -name PG_VERSION -o -name WiredTiger -o -iname '*.mdf' -o -iname '*.ndf' -o -iname '*.ldf' -o -name 'spfile*.ora' -o -name 'alert_*.log' -o -name '*.aud' -o -name '*.ctl' -o -name 'redo*.log' -o -name listener.log -o -name listener.ora -o -path '*/alert/log.xml' \) -print 2>/dev/null
    done | grep -vE '_UTC[+-][0-9]{4}/' | sort -u > "$_l"
  fi
  cat "$_l"
}
db_sig_dirs() { db_sig | grep -iE "$1" | sed 's#/[^/]*$##' | sort -u; }
mysql_datadir() { d=$(mycnf_value datadir); [ -n "$d" ] && [ -d "$d" ] && { echo "$d"; return; }; for x in $(db_proc_cwd 'mysqld|mariadbd') /var/lib/mysql /var/lib/mariadb /usr/local/mysql/data; do [ -f "$x/ibdata1" ] || [ -d "$x/mysql" ] || [ "$x" = /var/lib/mysql ] || continue; [ -d "$x" ] && echo "$x" && return; done; db_sig_dirs '/ibdata1$' | grep -v '/_data$' | head -n 1; }
pg_datadirs() { { for d in /var/lib/pgsql/data /var/lib/pgsql/*/data /var/lib/postgresql/*/main /var/lib/postgres/data /usr/local/pgsql/data $(db_proc_cwd 'postgres|postmaster'); do echo "$d"; done; db_sig_dirs '/PG_VERSION$'; } | sort -u | while read -r d; do [ -f "$d/PG_VERSION" ] && [ -d "$d/global" ] && case "$d" in */_data|*/pgdata) ;; *) echo "$d";; esac; done; }
oracle_present() { [ -s /etc/oratab ] || [ -s /var/opt/oracle/oratab ] || [ -f /etc/oraInst.loc ] || [ -d /u01/app/oracle ] || [ -d /opt/oracle ] || proc_has 'ora_pmon_.*|db_pmon_.*|tnslsnr'; }
oracle_dirs() { # "depth<TAB>folder": bases and homes are searched deep, folders of single files only one level
  { for d in /u01 /u02 /opt/oracle /oracle $(db_folders_list); do echo "20	$d"; done
    cat /etc/oratab /var/opt/oracle/oratab 2>/dev/null | grep -v '^#' | awk -F: 'NF>1 && $2 ~ /^\// {print "20\t" $2}'
    for p in $(db_proc_pids 'ora_pmon_.*|db_pmon_.*|tnslsnr'); do tr '\0' '\n' 2>/dev/null < "/proc/$p/environ" | sed -n 's/^ORACLE_\(BASE\|HOME\)=\(\/.*\)/20	\2/p'; done
    db_proc_filedirs 'ora_.*|db_.*_.*|tnslsnr' | sed 's/^/1	/'
    db_sig_dirs '/(spfile[^/]*\.ora|alert_[^/]*\.log|[^/]*\.aud|listener\.(log|ora)|alert/log\.xml)$' | sed 's/^/1	/'
    db_sig | grep -E '/spfile[^/]*\.ora$' | while read -r f; do tr -c '[:print:]' '\n' < "$f" | grep -oE "/[^',)\" ]+"; done | sort -u | while read -r x; do if [ -d "$x" ]; then echo "20	$x"; elif [ -f "$x" ]; then echo "1	${x%/*}"; fi; done   # control file, archive, audit and trace folders named by the parameter file
    if oracle_present || db_sig | grep -qE '/(spfile[^/]*\.ora|alert_[^/]*\.log)$'; then db_sig_dirs '/([^/]*\.ctl|redo[^/]*\.log)$' | sed 's/^/1	/'; fi
  } | sort -u | while IFS="$TAB" read -r n d; do [ -d "$d" ] && [ "$d" != / ] && printf '%s\t%s\n' "$n" "$d"; done
}
oracle_files() { # log | forensic : the files of every Oracle folder, newest limits high enough that audit files cannot push out the logs
  oracle_dirs > "$C0F_TMP/oradirs"
  while IFS="$TAB" read -r n d; do
    if [ "$1" = log ]; then
      find "$d" -maxdepth "$n" -type f \( -name 'alert*.log' -o -name 'log.xml' -o -name 'listener.log' -o -name 'sqlnet.log' -o -name 'listener.ora' -o -name 'tnsnames.ora' -o -name 'sqlnet.ora' -o -name 'init*.ora' \) 2>/dev/null | head -n 2000
      find "$d" -maxdepth "$n" -type f \( -name '*.aud' -o -path '*/adump/*.xml' \) 2>/dev/null | head -n 5000
    else find "$d" -maxdepth "$n" -type f \( -iname 'redo*.log' -o -iname '*.arc' -o -name '[0-9]_[0-9]*_[0-9]*.dbf' -o -iname '*.ctl' -o -name 'spfile*.ora' -o -name 'orapw*' \) -size -4G 2>/dev/null | head -n 2000; fi
  done < "$C0F_TMP/oradirs" | sort -u
}
pg_conf_value() { grep -hE "^[[:space:]]*$1[[:space:]]*=" "$2"/postgresql.conf "$2"/postgresql.auto.conf /etc/postgresql/*/main/postgresql.conf 2>/dev/null | tail -n 1 | sed "s/^[^=]*=[[:space:]]*//; s/[[:space:]]*#.*//; s/'//g"; }
db_logs() {
  n=0; s="$ITEM_OUT/logging-settings.txt"; : > "$s"
  dd=$(mysql_datadir)
  if [ -n "$dd" ] || [ -d /etc/mysql ] || [ -f /etc/my.cnf ]; then n=1
    { echo "== MySQL/MariaDB (datadir=$dd)"; for k in log_error general_log general_log_file slow_query_log slow_query_log_file log_bin server_audit_logging server_audit_file_path audit_log_file; do echo "$k=$(mycnf_value "$k")"; done; } >> "$s"
    for k in log_error general_log_file slow_query_log_file server_audit_file_path audit_log_file; do v=$(mycnf_value "$k"); [ -n "$v" ] || continue; case "$v" in /*) ;; *) v="$dd/$v";; esac; echo "$v"; done > "$C0F_TMP/dblogs"
    ls "$dd"/*.err "$dd"/*.log "$dd"/server_audit.log* "$dd"/audit.log* "$dd"/*-slow.log 2>/dev/null >> "$C0F_TMP/dblogs"
    [ -s "$C0F_TMP/dblogs" ] && c0f-copy -M "$ITEM_META" -o "$ITEM_OUT/mysql" -e "$C0F_EXCL" -L "$C0F_TMP/dblogs" 2>>"$C0F_TMP/copy-stderr.log"
  fi
  oracle_files log > "$C0F_TMP/oralogs"
  if [ -s "$C0F_TMP/oralogs" ]; then n=1; echo "== Oracle: folders searched" >> "$s"; cat "$C0F_TMP/oradirs" >> "$s"
    echo "== Oracle data files (listed, not copied)" >> "$s"; while IFS="$TAB" read -r k d; do find "$d" -maxdepth "$k" -type f -iname '*.dbf' -exec ls -l {} \; 2>/dev/null; done < "$C0F_TMP/oradirs" | sort -u >> "$s"
    c0f-copy -M "$ITEM_META" -o "$ITEM_OUT/oracle" -e "$C0F_EXCL" -L "$C0F_TMP/oralogs" 2>>"$C0F_TMP/copy-stderr.log"; fi
  for d in $(pg_datadirs); do n=1
    ld=$(pg_conf_value log_directory "$d"); case "$ld" in '') ld=log;; esac; case "$ld" in /*) ;; *) ld="$d/$ld";; esac
    { echo "== PostgreSQL $d"; for k in logging_collector log_directory log_filename log_connections log_disconnections log_statement shared_preload_libraries pgaudit.log; do echo "$k=$(pg_conf_value "$k" "$d")"; done; } >> "$s"
    cpo "$ITEM_OUT/postgresql" -R "$ld" "$d/pg_log" "$d/pg_hba.conf" "$d/pg_ident.conf" "$d/postgresql.conf" "$d/postgresql.auto.conf"
  done
  for c in /etc/redis/redis.conf /etc/redis.conf /etc/redis/*.conf; do [ -f "$c" ] || continue; n=1
    lf=$(awk '$1=="logfile"{gsub(/"/,"",$2); print $2}' "$c"); { echo "== Redis $c"; grep -E '^(logfile|requirepass|bind|protected-mode|appendonly|dir|dbfilename|rename-command)' "$c" | sed 's/^requirepass .*/requirepass (set)/'; } >> "$s"
    [ -n "$lf" ] && cpo "$ITEM_OUT/redis" "$lf"
  done
  for c in /etc/mongod.conf /etc/mongodb.conf; do [ -f "$c" ] || continue; n=1
    lp=$(awk '/^[[:space:]]*path:/{print $2}' "$c" | head -n 1); { echo "== MongoDB $c"; grep -A3 -E '^(systemLog|auditLog|security|net):' "$c"; } >> "$s"
    [ -n "$lp" ] && cpo "$ITEM_OUT/mongodb" "$lp" "$lp".*
    ap=$(awk '/auditLog/{f=1} f && /path:/{print $2; exit}' "$c"); [ -n "$ap" ] && cpo "$ITEM_OUT/mongodb" "$ap"
  done
  for d in /var/log/elasticsearch /var/log/opensearch /var/log/clickhouse-server /var/log/cassandra /var/log/influxdb; do [ -d "$d" ] && { n=1; echo "== $d (already copied with /var/log)" >> "$s"; }; done
  [ $n = 0 ] && { rm -f "${s:?}"; return 12; }; return 0
}
db_change_logs() {
  dd=$(mysql_datadir); [ -n "$dd" ] || return 12
  b=$(mycnf_value log_bin); [ -n "$b" ] && case "$b" in /*) bd=${b%/*};; *) bd=$dd;; esac
  ls "${bd:-$dd}"/*bin.[0-9]* "${bd:-$dd}"/*bin.index "$dd"/binlog.[0-9]* "$dd"/binlog.index "$dd"/mysql-bin.* "$dd"/mariadb-bin.* "$dd"/*relay-bin* 2>/dev/null | sort -u > "$C0F_TMP/binlogs"
  [ -s "$C0F_TMP/binlogs" ] || { echo "binary logging not enabled or no binlog files"; return 10; }
  c0f-copy -M "$ITEM_META" -o "$ITEM_OUT" -e "$C0F_EXCL" -L "$C0F_TMP/binlogs" 2>>"$C0F_TMP/copy-stderr.log"; return 0
}
db_wal() {
  n=0; for d in $(pg_datadirs); do for w in "$d/pg_wal" "$d/pg_xlog"; do [ -d "$w" ] && { cpo "$ITEM_OUT" -R "$w"; n=1; }; done; done
  [ $n = 0 ] && return 12; return 0
}
db_data_files() {
  n=0
  for c in /etc/redis/redis.conf /etc/redis.conf /etc/redis/*.conf; do [ -f "$c" ] || continue
    d=$(awk '$1=="dir"{gsub(/"/,"",$2); print $2}' "$c"); [ -n "$d" ] || d=/var/lib/redis
    cpo "$ITEM_OUT/redis" "$d"/*.rdb "$d"/*.aof "$d"/appendonlydir; n=1
  done
  for r in $(cat "$C0F_OUT/13_web_servers/webroot/webroots.txt" 2>/dev/null) /opt /srv; do
    [ -d "$r" ] && find "$r" -xdev -type f \( -name '*.sqlite' -o -name '*.sqlite3' -o -name '*.db' \) -size -2G 2>/dev/null; done | head -n 2000 > "$C0F_TMP/sqlitefiles"
  [ -s "$C0F_TMP/sqlitefiles" ] && { c0f-copy -M "$ITEM_META" -o "$ITEM_OUT/sqlite" -e "$C0F_EXCL" -L "$C0F_TMP/sqlitefiles" 2>>"$C0F_TMP/copy-stderr.log"; n=1; }
  for d in "$(mysql_datadir)" $(pg_datadirs) /var/lib/mongodb /var/lib/elasticsearch; do [ -n "$d" ] && [ -d "$d" ] && { echo "== $d"; du -sh "$d"; find "$d" -maxdepth 2 -type f -printf '%p\t%s\t%TY-%Tm-%Td %TT\n' | head -n 5000; n=1; }; done > "$ITEM_OUT/data-folder-listings.txt" 2>&1
  rm_empty "$ITEM_OUT"; [ $n = 0 ] && return 12; return 0
}
db_client_files() {
  n=0
  each_home | while IFS="$TAB" read -r u id h s; do
    for f in .mysql_history .psql_history .rediscli_history .dbshell .mongorc.js .mongoshrc.js .sqlite_history .my.cnf .pgpass .mylogin.cnf .influx_history .cqlsh_history; do [ -f "$h/$f" ] && echo "$h/$f"; done
    [ -d "$h/.mongodb/mongosh" ] && echo "$h/.mongodb/mongosh"
  done > "$C0F_TMP/dbclient"
  [ -s "$C0F_TMP/dbclient" ] || return 10
  c0f-copy -M "$ITEM_META" -o "$ITEM_OUT" -e "$C0F_EXCL" -R -L "$C0F_TMP/dbclient" 2>>"$C0F_TMP/copy-stderr.log"; return 0
}
user_mail_forward() {
  each_home | while IFS="$TAB" read -r u id h s; do for f in .forward .procmailrc .mailrc .muttrc .fetchmailrc; do [ -f "$h/$f" ] && echo "$h/$f"; done; done > "$C0F_TMP/mailfwd"
  [ -s "$C0F_TMP/mailfwd" ] || return 10
  c0f-copy -M "$ITEM_META" -o "$ITEM_OUT" -e "$C0F_EXCL" -L "$C0F_TMP/mailfwd" 2>>"$C0F_TMP/copy-stderr.log"; return 0
}

# ---- Linux 1.0.4: detection used by the questions, forensic database items --------------------------
proc_has() { cat /proc/[0-9]*/comm 2>/dev/null | grep -qE "^($1)\$"; }
db_present() { # db_present [mysql|postgres|any]
  case "${1:-any}" in
    mysql) [ -d /var/lib/mysql ] || [ -d /var/lib/mariadb ] || [ -d /etc/mysql ] || proc_has 'mysqld|mariadbd|mysqld_safe';;
    postgres) [ -d /var/lib/pgsql ] || [ -d /var/lib/postgresql ] || [ -d /etc/postgresql ] || proc_has 'postgres|postmaster';;
    *) db_present mysql || db_present postgres || [ -d /var/opt/mssql ] || [ -d /var/lib/mongodb ] || [ -d /var/lib/redis ] || oracle_present || [ -n "${C0F_DBDIRS:-}" ] || proc_has 'mongod|redis-server|sqlservr|ora_pmon_.*|cassandra|clickhouse-serv.*';;
  esac
}
dbf_add() { # path: copy a database file/folder when it fits
  [ -e "$1" ] || return 0
  grep -qxF -- "$1" "$C0F_TMP/dbfseen" 2>/dev/null && return 0; echo "$1" >> "$C0F_TMP/dbfseen"
  _k=$(du -sk "$1" 2>/dev/null | awk '{print $1}'); _k=${_k:-0}
  space_left_ok "$_k" || { sub SKIPPED NO_SPACE "$1"; return 0; }
  cpo "$ITEM_OUT/$(safe "$1")" -R "$1"; DBF_N=1; return 0
}
# Candidate host folders of container volumes and bind mounts (used to find databases inside containers).
db_container_dirs() {
  for d in /var/lib/containers/storage/volumes/* /var/lib/docker/volumes/* /home/*/.local/share/containers/storage/volumes/* /var/lib/kubelet/pods/*/volumes/*/* /var/lib/rancher/k3s/storage/*; do
    [ -d "$d" ] && { [ -d "$d/_data" ] && echo "$d/_data" || echo "$d"; }
  done
  if ctr_engine 2>/dev/null; then
    for c in $(ctr ps -a -q 2>/dev/null); do ctr inspect --format '{{range .Mounts}}{{.Source}}{{"\n"}}{{end}}' "$c" 2>/dev/null; done
  fi
}
db_forensic_files() {
  DBF_N=0
  # MySQL / MariaDB: redo, undo, temporary tablespace, system tablespace, then the data folder
  d=$(mysql_datadir)
  if [ -n "$d" ] && [ -d "$d" ]; then
    for f in "$d"/ib_logfile* "$d"/\#innodb_redo "$d"/\#innodb_temp "$d"/undo_* "$d"/ibtmp1 "$d"/ibdata1 "$d"/ib_buffer_pool "$d"/mysql.ibd "$d"/aria_log.* "$d"/*.pem; do dbf_add "$f"; done
    dbf_add "$d"
  fi
  # PostgreSQL: whole data folder (includes pg_wal, pg_xact, base, global)
  for d in $(pg_datadirs); do dbf_add "$d"; done
  # Databases that run inside containers (Docker, Podman, CRI-O/kubelet): their data lives in a volume or bind mount on the host
  db_container_dirs > "$C0F_TMP/ctrdb" 2>/dev/null
  while read -r d; do
    [ -n "$d" ] && [ -d "$d" ] || continue
    if [ -f "$d/ibdata1" ] || [ -f "$d/aria_log_control" ] || { [ -d "$d/mysql" ] && [ -f "$d/auto.cnf" ]; }; then
      for f in "$d"/ib_logfile* "$d"/\#innodb_redo "$d"/\#innodb_temp "$d"/undo_* "$d"/ibtmp1 "$d"/ibdata1 "$d"/aria_log.*; do dbf_add "$f"; done
      dbf_add "$d"
    elif [ -f "$d/PG_VERSION" ]; then dbf_add "$d"
    elif [ -f "$d/pgdata/PG_VERSION" ]; then dbf_add "$d/pgdata"
    elif [ -f "$d/WiredTiger" ] || [ -d "$d/journal" ] && [ -f "$d/WiredTiger.wt" ]; then dbf_add "$d"
    elif ls "$d"/data/*.mdf "$d"/*.mdf >/dev/null 2>&1; then dbf_add "$d"
    fi
  done < "$C0F_TMP/ctrdb"
  # SQL Server for Linux: data, transaction logs (.ldf), tempdb, audit files
  for f in /var/opt/mssql/data/*.mdf /var/opt/mssql/data/*.ndf /var/opt/mssql/data/*.ldf /var/opt/mssql/data/tempdb* /var/opt/mssql/log /var/opt/mssql/data/*.sqlaudit /var/opt/mssql/secrets; do dbf_add "$f"; done
  # Any other MySQL/MariaDB, PostgreSQL, MongoDB or SQL Server folder found by its files
  db_sig_dirs '/ibdata1$|/WiredTiger$' > "$C0F_TMP/dbsigdirs"; db_proc_cwd 'mysqld|mariadbd' >> "$C0F_TMP/dbsigdirs"
  while read -r d; do [ -f "$d/ibdata1" ] || [ -f "$d/WiredTiger" ] || continue; dbf_add "$d"; done < "$C0F_TMP/dbsigdirs"
  db_sig | grep -iE '\.(mdf|ndf|ldf)$' > "$C0F_TMP/mdflist"; while read -r f; do dbf_add "$f"; done < "$C0F_TMP/mdflist"
  # Oracle: redo and archive logs, control and parameter files (alert, listener and audit logs are in db-logs, always collected)
  oracle_files forensic > "$C0F_TMP/oralist"
  [ -s "$C0F_TMP/oralist" ] && { mk "$ITEM_OUT/oracle"; c0f-copy -M "$ITEM_META" -o "$ITEM_OUT/oracle" -e "$C0F_EXCL" -L "$C0F_TMP/oralist" 2>>"$C0F_TMP/copy-stderr.log"; DBF_N=1; }
  # MongoDB journal and diagnostic data
  for f in /var/lib/mongodb/journal /var/lib/mongodb/diagnostic.data /var/lib/mongo/journal /var/lib/mongo/diagnostic.data; do dbf_add "$f"; done
  # database backups and dumps
  find /var/backups /backup /backups /srv /opt /home /root /var/lib/automysqlbackup -xdev -maxdepth 5 -type f \( -name '*.sql' -o -name '*.sql.gz' -o -name '*.sql.bz2' -o -name '*.sql.xz' -o -name '*.dump' -o -name '*.pgdump' -o -name '*.bak' -o -name '*.bacpac' -o -name '*.dmp' -o -name '*.mysqldump' \) -size -4G 2>/dev/null | head -n 300 > "$C0F_TMP/dumplist"
  [ -s "$C0F_TMP/dumplist" ] && { mk "$ITEM_OUT/backups-and-dumps"; c0f-copy -M "$ITEM_META" -o "$ITEM_OUT/backups-and-dumps" -e "$C0F_EXCL" -L "$C0F_TMP/dumplist" 2>>"$C0F_TMP/copy-stderr.log"; DBF_N=1; }
  rm_empty "$ITEM_OUT"; [ "$DBF_N" = 0 ] && return 12; return 0
}
# live read-only queries: sessions, accounts, privileges, settings. No table contents, no password hashes.
# The login is typed at the start (or given as environment variables in an unattended run); it is never written to a file or the log.
# a running database container of the given kind (mysql|pg): its name goes to DBC_NAME. Used when the host lacks a client program.
db_ctr_find() {
  ctr_engine || return 1
  case "$1" in mysql) _re='mysql|mariadb|percona';; *) _re='postgres|postgis|timescale';; esac
  DBC_NAME=$(ctr ps --format '{{.Names}} {{.Image}}' 2>/dev/null | grep -iE "$_re" | head -n 1 | cut -d' ' -f1); [ -n "$DBC_NAME" ]
}
_myq() { # one connection per statement, so a statement that this server version rejects does not stop the others
  _stm=$(cat <<'SQLEOF'
SELECT NOW() AS server_time, @@hostname, VERSION()
SHOW FULL PROCESSLIST
SELECT user,host FROM mysql.user
SELECT user,host,plugin,account_locked,password_expired,password_last_changed FROM mysql.user
SELECT user,host,plugin,is_role,password_expired FROM mysql.user
SELECT * FROM information_schema.user_privileges
SELECT * FROM information_schema.schema_privileges
SHOW GLOBAL VARIABLES
SHOW GLOBAL STATUS
SHOW BINARY LOGS
SELECT * FROM information_schema.triggers WHERE trigger_schema NOT IN ('mysql','sys','information_schema','performance_schema')
SELECT * FROM information_schema.events
SQLEOF
)
  printf '%s\n' "$_stm" | while IFS= read -r _s; do
    [ -n "$_s" ] || continue; printf '\n-- %s\n' "$_s"
    "$@" -u "$C0F_MYSQL_USER" --batch --connect-timeout=15 -e "$_s" </dev/null || printf 'FAILED: %s\n' "$_s" >&2
  done; }
_pgq() { "$@" -X -U "$C0F_PG_USER" -d postgres -A -F ',' -c "SELECT now(), version();" -c "SELECT pid,usename,datname,client_addr,application_name,backend_start,xact_start,query_start,state,left(query,300) AS query FROM pg_stat_activity;" -c "SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,rolreplication,rolbypassrls,rolvaliduntil FROM pg_roles;" -c "SELECT * FROM pg_auth_members;" -c "SELECT name,setting FROM pg_settings;" -c "SELECT * FROM pg_hba_file_rules;" -c "SELECT datname,datacl FROM pg_database;"; }
# the first error line of the database client, shown with the failed item
db_live_err() { echo "$1: $(grep -v '^FAILED:' "$ITEM_OUT/$1-live.err" 2>/dev/null | head -n 1 | cut -c1-120)" >&2; }
db_live_queries() {
  n=0; bad=0
  if [ -n "${C0F_MYSQL_USER:-}" ]; then
    c=$(srv_path mysql) || c=$(srv_path mariadb) || c=""
    if [ -n "$c" ]; then MYSQL_PWD=$C0F_MYSQL_PW _myq "$c" > "$ITEM_OUT/mysql-live.txt" 2>"$ITEM_OUT/mysql-live.err"; _w="mysql"
    elif db_ctr_find mysql; then MYSQL_PWD=$C0F_MYSQL_PW _myq ctr exec -e MYSQL_PWD "$DBC_NAME" sh -c 'exec $(command -v mysql || command -v mariadb) "$@"' sh > "$ITEM_OUT/mysql-live.txt" 2>"$ITEM_OUT/mysql-live.err"; _w="mysql (client run inside the container $DBC_NAME)"
    else _w=""; sub "NOT FOUND" CMD_MISSING "mysql client (not on the host, no running MySQL/MariaDB container)"; fi
    if [ -n "$_w" ]; then _nf=$(grep -c '^FAILED:' "$ITEM_OUT/mysql-live.err" 2>/dev/null); _nf=${_nf:-0}   # 12 statements; some are rejected by some server versions (listed in mysql-live.err)
      if [ -s "$ITEM_OUT/mysql-live.txt" ] && [ "$_nf" -lt 12 ]; then n=1; sub OK - "$_w live queries ($((12 - _nf)) of 12 statements answered)"; else bad=$((bad+1)); db_live_err mysql; sub FAILED LOGIN_OR_QUERY "mysql: $(grep -v '^FAILED:' "$ITEM_OUT/mysql-live.err" | head -n 1 | cut -c1-120)"; fi; fi
  fi
  if [ -n "${C0F_PG_USER:-}" ]; then
    c=$(srv_path psql) || c=""
    if [ -n "$c" ]; then PGPASSWORD=$C0F_PG_PW PGCONNECT_TIMEOUT=15 _pgq "$c" -h 127.0.0.1 > "$ITEM_OUT/postgres-live.txt" 2>"$ITEM_OUT/postgres-live.err"; _w="postgres"
    elif db_ctr_find pg; then PGPASSWORD=$C0F_PG_PW _pgq ctr exec -e PGPASSWORD -e PGCONNECT_TIMEOUT=15 "$DBC_NAME" psql > "$ITEM_OUT/postgres-live.txt" 2>"$ITEM_OUT/postgres-live.err"; _w="postgres (client run inside the container $DBC_NAME)"
    else _w=""; sub "NOT FOUND" CMD_MISSING "psql client (not on the host, no running PostgreSQL container)"; fi
    if [ -n "$_w" ]; then if [ -s "$ITEM_OUT/postgres-live.txt" ]; then n=1; sub OK - "$_w live queries"; else bad=$((bad+1)); db_live_err postgres; sub FAILED LOGIN_OR_QUERY "postgres: $(head -n 1 "$ITEM_OUT/postgres-live.err" | cut -c1-120)"; fi; fi
  fi
  rm_empty "$ITEM_OUT"; [ $bad = 0 ] || { [ $n = 0 ] && return 1; return 13; }   # a login was given and refused: this item failed, it is not "not applicable"
  [ $n = 0 ] && return 12; return 0
}
