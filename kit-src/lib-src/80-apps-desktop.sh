# SPDX-License-Identifier: MIT OR GPL-2.0-or-later
# Copyright (c) 2026 Corpus-0mnia Forensics (C0F) authors

# ======================= D16 / D17 =======================
shell_histories() {
  each_home | while IFS="$TAB" read -r u id h s; do
    for f in .bash_history .zsh_history .zhistory .ash_history .sh_history .history .ksh_history .mksh_history .tcsh_history .local/share/fish/fish_history .python_history .node_repl_history .mysql_history .psql_history .sqlite_history .rediscli_history .lesshst .viminfo .wget-hsts .irb_history .pry_history .Rhistory .julia/logs/repl_history.jl .scala_history .gdb_history .ipython/profile_default/history.sqlite .local/share/nvim/shada/main.shada .bash_sessions; do
      [ -e "$h/$f" ] && echo "$h/$f"; done
  done > "$C0F_TMP/hist"
  { echo "# per account: history file state and HISTFILE settings in start-up files"
    each_home | while IFS="$TAB" read -r u id h s; do
      for f in "$h/.bash_history" "$h/.zsh_history" "$h/.ash_history"; do
        if [ -L "$f" ]; then echo "$u $f SYMLINK -> $(readlink "$f")"; elif [ -f "$f" ]; then echo "$u $f size=$(stat -c %s "$f") mtime=$(stat -c %y "$f")"; fi; done
      case "$s" in */nologin|*/false) ;; *) [ -e "$h/.bash_history" ] || [ -e "$h/.zsh_history" ] || [ -e "$h/.ash_history" ] || echo "$u has a login shell ($s) but NO history file";; esac
      grep -HnE 'HISTFILE|HISTSIZE|HISTFILESIZE|HISTCONTROL|HISTIGNORE|set \+o history|unset HISTFILE' "$h"/.bashrc "$h"/.bash_profile "$h"/.profile "$h"/.zshrc "$h"/.bash_logout 2>/dev/null
    done
    grep -HnE 'HISTFILE|HISTSIZE|HISTFILESIZE|HISTCONTROL|HISTIGNORE|unset HISTFILE|history -c' /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/bashrc /etc/zsh/* /etc/environment 2>/dev/null
    echo "# running processes with HISTFILE set to /dev/null or empty"
    for p in /proc/[0-9]*; do tr '\0' '\n' 2>/dev/null < "$p/environ" | grep -E '^HISTFILE=(/dev/null)?$|^HISTSIZE=0$' | sed "s|^|pid ${p##*/} $(cat "$p/comm" 2>/dev/null) |"; done
  } > "$ITEM_OUT/history-tampering.txt" 2>/dev/null
  [ -s "$C0F_TMP/hist" ] || return 10
  c0f-copy -M "$ITEM_META" -o "$ITEM_OUT" -e "$C0F_EXCL" -R -L "$C0F_TMP/hist" 2>>"$C0F_TMP/copy-stderr.log"; return 0
}
user_app_artifacts() {
  each_home | while IFS="$TAB" read -r u id h s; do
    for f in .aws .azure .config/gcloud .kube .docker/config.json .netrc .git-credentials .gitconfig .config/git .config/rclone .filezilla .config/filezilla .npmrc .pypirc .local/share/recently-used.xbel .local/share/Trash/info .s3cfg .boto .terraform.d .config/doctl .config/hcloud .oci .ssh/config .config/gh .vault-token .pgpass .my.cnf; do
      [ -e "$h/$f" ] && echo "$h/$f"; done
    [ -d "$h/.gnupg" ] && { find "$h/.gnupg" -maxdepth 1 -type f \( -name 'pubring*' -o -name 'trustdb.gpg' -o -name 'gpg.conf' -o -name 'gpg-agent.conf' \) 2>/dev/null; }
  done > "$C0F_TMP/apps"
  [ -s "$C0F_TMP/apps" ] || return 10
  c0f-copy -M "$ITEM_META" -o "$ITEM_OUT" -e "$C0F_EXCL" -R -L "$C0F_TMP/apps" 2>>"$C0F_TMP/copy-stderr.log"; return 0
}
remote_access_tools() {
  : > "$C0F_TMP/rat"; : > "$ITEM_OUT/found.txt"
  for p in /etc/anydesk /var/log/anydesk.trace /var/lib/anydesk /opt/teamviewer /etc/teamviewer /var/log/teamviewer* /opt/rustdesk /usr/lib/rustdesk /usr/NX/etc /usr/NX/var/log /var/log/nxserver.log /opt/google/chrome-remote-desktop /etc/chrome-remote-desktop-session /opt/screenconnect* /opt/connectwisecontrol* /opt/splashtop* /etc/frp /etc/frpc.ini /etc/frps.ini /etc/cloudflared /root/.cloudflared /etc/ngrok* /root/.config/ngrok /root/.ngrok2 /usr/local/bin/ngrok /usr/local/bin/frpc /usr/local/bin/chisel /usr/local/bin/cloudflared /usr/local/bin/rclone /usr/bin/rclone /etc/meshagent* /usr/local/mesh_services /opt/zerotier /var/lib/zerotier-one; do
    [ -e "$p" ] && { echo "$p" >> "$C0F_TMP/rat"; echo "present: $p" >> "$ITEM_OUT/found.txt"; }
  done
  each_home | while IFS="$TAB" read -r u id h s; do for f in .anydesk .config/teamviewer .config/rustdesk .nx .config/ngrok .ngrok2 .cloudflared .config/rclone .megarc .config/chrome-remote-desktop; do [ -e "$h/$f" ] && { echo "$h/$f" >> "$C0F_TMP/rat"; echo "present: $h/$f" >> "$ITEM_OUT/found.txt"; }; done; done
  ps -eo pid,user:32,lstart,args -ww | grep -iE 'anydesk|teamviewer|rustdesk|nxserver|nxnode|chrome-remote|screenconnect|splashtop|ngrok|frpc|frps|chisel|cloudflared|tailscaled|zerotier|rclone|meshagent|gotty|ttyd|socat|ncat|netcat|nc -l' | grep -v ' grep ' | sed 's/^/running: /' >> "$ITEM_OUT/found.txt"
  [ -s "$C0F_TMP/rat" ] && c0f-copy -M "$ITEM_META" -o "$ITEM_OUT/files" -e "$C0F_EXCL" -R -L "$C0F_TMP/rat" 2>>"$C0F_TMP/copy-stderr.log"
  [ -s "$ITEM_OUT/found.txt" ] && return 0; rm -f "${ITEM_OUT:?}/found.txt"; return 10
}
dev_tool_artifacts() {
  each_home | while IFS="$TAB" read -r u id h s; do
    for f in .vscode-server .vscode-oss-server; do [ -d "$h/$f" ] && find "$h/$f" -maxdepth 3 \( -name '*.log' -o -name 'settings.json' -o -name 'extensions.json' -o -name '.cli*' \) -type f 2>/dev/null | head -n 500; done
    [ -d "$h/.local/share/jupyter/runtime" ] && echo "$h/.local/share/jupyter/runtime"
    [ -d "$h/.jupyter" ] && echo "$h/.jupyter"
  done > "$C0F_TMP/devtools"
  [ -s "$C0F_TMP/devtools" ] || return 10
  c0f-copy -M "$ITEM_META" -o "$ITEM_OUT" -e "$C0F_EXCL" -R -L "$C0F_TMP/devtools" 2>>"$C0F_TMP/copy-stderr.log"; return 0
}
tmux_screen_buffers() {
  n=0
  for s in /tmp/tmux-*/* /run/user/*/tmux-*/*; do [ -S "$s" ] || continue; n=1
    o="$ITEM_OUT/tmux_$(safe "$s")"; mk "$o"
    srv tmux -S "$s" list-sessions > "$o/sessions.txt" 2>&1; srv tmux -S "$s" list-windows -a > "$o/windows.txt" 2>&1
    srv tmux -S "$s" list-buffers > "$o/buffers.txt" 2>&1
    i=0; for b in $(srv tmux -S "$s" list-buffers -F '#{buffer_name}' 2>/dev/null); do srv tmux -S "$s" show-buffer -b "$b" > "$o/buffer_$(safe "$b").txt" 2>&1; done
    for pn in $(srv tmux -S "$s" list-panes -a -F '#{session_name}:#{window_index}.#{pane_index}' 2>/dev/null); do srv tmux -S "$s" capture-pane -p -S - -t "$pn" > "$o/pane_$(safe "$pn").txt" 2>&1; done
  done
  for d in /run/screen /var/run/screen /tmp/screens; do [ -d "$d" ] && { ls -laR "$d" > "$ITEM_OUT/screen-sockets.txt" 2>&1; n=1; }; done
  [ -f /tmp/screen-exchange ] && { cpo "$ITEM_OUT" /tmp/screen-exchange; n=1; }
  [ $n = 0 ] && return 12; return 0
}
# x_displays: "num<TAB>socket<TAB>auth_file<TAB>owner" for every X11 display found
x_displays() {
  for s in /tmp/.X11-unix/X*; do [ -S "$s" ] || continue; n=${s##*/X}; a=""
    for p in /proc/[0-9]*; do c=$(tr '\0' ' ' 2>/dev/null < "$p/cmdline"); case "$c" in *X*" :$n "*|*X*" :$n") a=$(printf '%s' "$c" | sed -n 's/.* -auth \([^ ]*\).*/\1/p'); [ -n "$a" ] && break;; esac; done
    if [ -z "$a" ] || [ ! -r "$a" ]; then
      for p in /proc/[0-9]*; do e=$(tr '\0' '\n' 2>/dev/null < "$p/environ"); printf '%s' "$e" | grep -qx "DISPLAY=:$n\(\.0\)\?" || continue
        a=$(printf '%s' "$e" | sed -n 's/^XAUTHORITY=//p'); [ -n "$a" ] && [ -r "$a" ] && break
        u=$(stat -c %U "$p"); hh=$(awk -F: -v u="$u" '$1==u{print $6}' /etc/passwd); [ -r "$hh/.Xauthority" ] && { a="$hh/.Xauthority"; break; }
      done
    fi
    printf '%s\t%s\t%s\t%s\n' "$n" "$s" "${a:--}" "$(stat -c %U "$s" 2>/dev/null)"
  done
}
gui_detect() {
  echo "== X11 displays (num socket auth owner)"; x_displays
  echo "== Wayland sockets"; ls -la /run/user/*/wayland-* 2>/dev/null
  echo "== display managers / remote desktop processes"; ps -eo pid,user:32,args -ww | grep -E 'gdm|lightdm|sddm|xdm|lxdm|Xorg|Xwayland|Xvnc|Xtigervnc|x11vnc|xrdp|nxserver|gnome-shell|kwin|xfce4-session|mate-session|cinnamon' | grep -v ' grep '
  echo "== default target"; srv systemctl get-default 2>/dev/null
  return 0
}
x11_each() { # x11_each SUBCOMMAND : runs c0f-x11 for every display, writes into $ITEM_OUT
  found=0
  x_displays > "$C0F_TMP/xd"
  while IFS="$TAB" read -r n s a o; do found=1
    aopt=""; [ "$a" != - ] && aopt="-a $a"
    case "$1" in
      clipboard) c0f-x11 -d ":$n" $aopt -t 10 clipboard "$ITEM_OUT/display_$n" > "$ITEM_OUT/display_$n.clipboard.tsv" 2>"$ITEM_OUT/display_$n.log";;
      windows) c0f-x11 -d ":$n" $aopt -t 20 windows > "$ITEM_OUT/display_$n.tsv" 2>"$ITEM_OUT/display_$n.log"; c0f-x11 -d ":$n" $aopt info > "$ITEM_OUT/display_$n.info.txt" 2>&1;;
      screenshot) c0f-x11 -d ":$n" $aopt -t 60 screenshot "$ITEM_OUT/display_$n.png" 2>"$ITEM_OUT/display_$n.log";;
    esac
    rc=$?; case $rc in 0) sub OK - "display :$n";; 3) sub DENIED PERMISSION_DENIED "display :$n (auth $a)";; *) sub FAILED EXIT_NONZERO "display :$n rc=$rc";; esac
  done < "$C0F_TMP/xd"
  rm_empty "$ITEM_OUT"; [ $found = 0 ] && return 12; return 0
}
x11_clipboard() {
  x11_each clipboard; r=$?
  for u in /run/user/*; do [ -S "$u/wayland-0" ] || continue; has wl-paste || break
    uid=${u##*/}; WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=$u srv wl-paste --list-types > "$ITEM_OUT/wayland_$uid.types.txt" 2>&1
    WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=$u srv wl-paste --no-newline > "$ITEM_OUT/wayland_$uid.clipboard.bin" 2>/dev/null; r=0; done
  for h in $(each_home | cut -f3); do for f in .local/share/xfce4/clipman/textsrc .config/copyq .local/share/gpaste .local/share/klipper .local/share/diodon; do [ -e "$h/$f" ] && cpo "$ITEM_OUT/clipboard-managers" -R "$h/$f"; done; done
  return $r
}
x11_windows() { x11_each windows; }
x11_screenshots() { x11_each screenshot; }
browser_artifacts() {
  each_home | while IFS="$TAB" read -r u id h s; do
    for prof in "$h"/.mozilla/firefox/*/ "$h"/snap/firefox/common/.mozilla/firefox/*/ "$h"/.var/app/org.mozilla.firefox/.mozilla/firefox/*/; do [ -d "$prof" ] || continue
      for f in places.sqlite places.sqlite-wal cookies.sqlite cookies.sqlite-wal formhistory.sqlite formhistory.sqlite-wal downloads.sqlite logins.json key4.db key3.db extensions.json addons.json sessionstore.jsonlz4 sessionstore-backups prefs.js handlers.json permissions.sqlite favicons.sqlite favicons.sqlite-wal; do [ -e "$prof$f" ] && echo "$prof$f"; done; done
    for base in .config/google-chrome .config/chromium .config/BraveSoftware/Brave-Browser .config/microsoft-edge .config/opera .config/vivaldi snap/chromium/common/chromium; do
      for prof in "$h/$base"/Default/ "$h/$base"/Profile*/; do [ -d "$prof" ] || continue
        for f in History History-journal History-wal Cookies Cookies-journal Cookies-wal Network/Cookies Network/Cookies-journal Network/Cookies-wal "Login Data" "Login Data-journal" "Login Data-wal" "Login Data For Account" "Login Data For Account-journal" "Login Data For Account-wal" "Web Data" "Web Data-journal" "Web Data-wal" Bookmarks Preferences "Secure Preferences" "Top Sites" Shortcuts "Visited Links" "Last Session" "Current Session" Sessions "Extension State" Extensions; do
          [ -e "$prof$f" ] && { [ "$f" = Extensions ] && ls -la "$prof$f" > /dev/null 2>&1; echo "$prof$f"; }; done; done
      [ -f "$h/$base/Local State" ] && echo "$h/$base/Local State"
    done
  done | grep -v '/Extensions$' > "$C0F_TMP/br"
  each_home | while IFS="$TAB" read -r u id h s; do for e in "$h"/.config/*/Default/Extensions "$h"/.config/*/*/Default/Extensions "$h"/.config/*/Profile*/Extensions; do [ -d "$e" ] && find "$e" -maxdepth 3 -name manifest.json 2>/dev/null; done; done >> "$C0F_TMP/br"
  [ -s "$C0F_TMP/br" ] || return 10
  c0f-copy -M "$ITEM_META" -o "$ITEM_OUT" -e "$C0F_EXCL" -R -L "$C0F_TMP/br" 2>>"$C0F_TMP/copy-stderr.log"; return 0
}
desktop_user_artifacts() {
  each_home | while IFS="$TAB" read -r u id h s; do
    for f in .local/share/recently-used.xbel .recently-used .local/share/Trash .cache/thumbnails .thumbnails .config/autostart .local/share/keyrings .local/share/kwalletd .kde/share/apps/kwallet .config/kdeglobals .local/share/RecentDocuments .config/libreoffice/4/user/registrymodifications.xcu .local/share/gvfs-metadata .config/dconf/user .xsession-errors .xsession-errors.old .local/share/xorg .config/Slack/logs .config/Signal/logs .local/share/TelegramDesktop/tdata/settingss .config/discord/Local\ Storage .config/Microsoft/Microsoft\ Teams/logs.txt .thunderbird; do
      [ -e "$h/$f" ] && echo "$h/$f"; done
  done > "$C0F_TMP/desk"
  [ -s "$C0F_TMP/desk" ] || return 10
  c0f-copy -M "$ITEM_META" -o "$ITEM_OUT" -e "$C0F_EXCL" -R -L "$C0F_TMP/desk" 2>>"$C0F_TMP/copy-stderr.log"; return 0
}
# user_files: Desktop, Downloads, Documents of every account and the shared temp folders: hashes, type, owner and the download
# address that browsers store in extended attributes. Files are listed, not copied. Runs after the timeline: hashing can change access times.
user_file_dirs() {
  each_home | while IFS="$TAB" read -r u id h s; do
    for d in Desktop Downloads Documents; do [ -d "$h/$d" ] && [ ! -L "$h/$d" ] && echo "$h/$d"; done
    [ -f "$h/.config/user-dirs.dirs" ] && sed -nE 's/^XDG_(DESKTOP|DOWNLOAD|DOCUMENTS)_DIR="\$HOME\/(.*)"$/\2/p' "$h/.config/user-dirs.dirs" 2>/dev/null | while IFS= read -r d; do [ -n "$d" ] && [ -d "$h/$d" ] && [ ! -L "$h/$d" ] && echo "$h/${d%/}"; done
  done
  for d in /tmp /var/tmp /dev/shm; do [ -d "$d" ] && [ ! -L "$d" ] && echo "$d"; done
}
user_files() {
  printf 'path\tsize\tmodified\tchanged\towner\tmode\ttype\tsha256\tmd5\tdownload_url\treferrer_url\tnote\n'
  user_file_dirs | awk '!seen[$0]++' > "$C0F_TMP/uf-dirs"; n=0; : > "$C0F_TMP/uf-list"
  while IFS= read -r d; do
    case "$(stat -f -c %T "$d" 2>/dev/null)" in nfs*|cifs|smb*|fuse*|9p|afs|ceph) sub SKIPPED NETWORK_FS "$d"; continue;; esac
    find "$d" -xdev \( -path "$C0F_KITDIR" -o -path "$C0F_OUTDIR" -o -path "$C0F_EXCL" -o -path "$C0F_TMP" \) -prune -o -type f -print 2>/dev/null
  done < "$C0F_TMP/uf-dirs" | awk '!seen[$0]++' | head -n 50001 > "$C0F_TMP/uf-list"
  n=$(wc -l < "$C0F_TMP/uf-list"); [ "$n" -gt 50000 ] && { sub SKIPPED LIMIT "more than 50000 files: the rest is not listed"; head -n 50000 "$C0F_TMP/uf-list" > "$C0F_TMP/uf-l2"; mv "$C0F_TMP/uf-l2" "$C0F_TMP/uf-list"; }
  [ "$n" -gt 0 ] || return 10
  # every program gets many files at once: one start per file took half an hour on a server with 50000 files
  uf() { _ul=$1; shift; tr '\n' '\0' < "$C0F_TMP/uf-$_ul" | xargs -0 -n 200 "$@" -- 2>/dev/null; }
  _s1=$(printf '\001')
  uf list stat -c "%s$TAB%y$TAB%z$TAB%U$TAB%A$TAB%n" > "$C0F_TMP/uf-stat"
  awk -F'\t' '$1<=1073741824{n=$0; for(i=0;i<5;i++) sub(/^[^\t]*\t/,"",n); print n}' "$C0F_TMP/uf-stat" | while IFS= read -r f; do [ -r "$f" ] && printf '%s\n' "$f"; done > "$C0F_TMP/uf-read"
  : > "$C0F_TMP/uf-sha"; : > "$C0F_TMP/uf-md5"; : > "$C0F_TMP/uf-type"
  if [ -s "$C0F_TMP/uf-read" ]; then
    uf read sha256sum -z -b | tr '\0' '\n' > "$C0F_TMP/uf-sha"; uf read md5sum -z -b | tr '\0' '\n' > "$C0F_TMP/uf-md5"
    # BusyBox (used when the kit programs cannot start on this host) has no -z and never changes a file name
    [ -s "$C0F_TMP/uf-sha" ] || uf read sha256sum > "$C0F_TMP/uf-sha"; [ -s "$C0F_TMP/uf-md5" ] || uf read md5sum > "$C0F_TMP/uf-md5"
    uf read file -N -F "$_s1" -m "$C0F_MAGIC" > "$C0F_TMP/uf-type"
  fi
  uf list getfattr -h -d "--match=^user\\.xdg\\." --absolute-names > "$C0F_TMP/uf-attr"
  awk -v D="$C0F_TMP" -v S="$_s1" '
    function rest(l,k){ return substr(l,k) }
    BEGIN { while ((getline l < (D "/uf-sha")) > 0) H[rest(l,67)]=substr(l,1,64)
      while ((getline l < (D "/uf-md5")) > 0) M[rest(l,35)]=substr(l,1,32)
      while ((getline l < (D "/uf-type")) > 0) { i=index(l,S); if (i) { t=substr(l,i+1); sub(/^[ \t]+/,"",t); gsub(/\t/," ",t); T[substr(l,1,i-1)]=substr(t,1,80) } }
      while ((getline l < (D "/uf-attr")) > 0) { if (l ~ /^# file: /) { a=substr(l,9); while (match(a,/\\[0-7][0-7][0-7]/)) a=substr(a,1,RSTART-1) sprintf("%c",substr(a,RSTART+1,1)*64+substr(a,RSTART+2,1)*8+substr(a,RSTART+3,1)) "\002" substr(a,RSTART+4); gsub(/\002/,"",a) }
        else if (l ~ /^user\.xdg\.origin\.url="/) { v=l; sub(/^[^"]*"/,"",v); sub(/"$/,"",v); gsub(/\t/," ",v); U[a]=v } else if (l ~ /^user\.xdg\.referrer\.url="/) { v=l; sub(/^[^"]*"/,"",v); sub(/"$/,"",v); gsub(/\t/," ",v); R[a]=v } } }
    { split($0,c,"\t"); n=$0; for(i=0;i<5;i++) sub(/^[^\t]*\t/,"",n); f=n; gsub(/\t/," ",f); note=(c[1]>1073741824)?"larger than 1 GB: not hashed":((n in H)?"":"not readable")
      print f "\t" c[1] "\t" c[2] "\t" c[3] "\t" c[4] "\t" c[5] "\t" T[n] "\t" H[n] "\t" M[n] "\t" U[n] "\t" R[n] "\t" note }' "$C0F_TMP/uf-stat"
  rm -f "$C0F_TMP"/uf-*; return 0
}
# list_app_paths LISTFILE < relative paths, one per line, shell patterns allowed: adds every existing match in every home folder
list_app_paths() {
  while IFS= read -r _pt; do [ -n "$_pt" ] && printf '%s\n' "$_pt"; done > "$C0F_TMP/app-pat"
  each_home | while IFS="$TAB" read -r u id h s; do
    while IFS= read -r _pt; do
      # the home folder is quoted, the pattern is not; names with spaces survive because the field separator is empty
      ( IFS=; for _f in "$h"/$_pt; do [ -e "$_f" ] && printf '%s\n' "$_f"; done )
    done < "$C0F_TMP/app-pat"
  done | awk '!seen[$0]++' >> "$1"
}
copy_app_list() { [ -s "$1" ] || return 10; c0f-copy -M "$ITEM_META" -o "$ITEM_OUT" -e "$C0F_EXCL" -e "$C0F_KITDIR" -s 524288000 -R -L "$1" 2>>"$C0F_TMP/copy-stderr.log"; return 0; }
chat_app_data() {
  : > "$C0F_TMP/chat"
  list_app_paths "$C0F_TMP/chat" <<'PATHS'
.config/Slack/IndexedDB
.config/Slack/Local Storage
.config/Slack/storage
.var/app/com.slack.Slack/config/Slack/IndexedDB
.var/app/com.slack.Slack/config/Slack/Local Storage
.var/app/com.slack.Slack/config/Slack/logs
snap/slack/current/.config/Slack/IndexedDB
snap/slack/current/.config/Slack/Local Storage
snap/slack/current/.config/Slack/logs
.config/Microsoft/Microsoft Teams/IndexedDB
.config/Microsoft/Microsoft Teams/Local Storage
.config/teams-for-linux/Partitions/*/IndexedDB
.config/teams-for-linux/Partitions/*/Local Storage
.config/discord/IndexedDB
.config/discord/logs
.var/app/com.discordapp.Discord/config/discord/Local Storage
snap/discord/current/.config/discord/Local Storage
.config/Signal/config.json
.config/Signal/sql
.config/Signal/attachments.noindex
.var/app/org.signal.Signal/config/Signal/config.json
.var/app/org.signal.Signal/config/Signal/sql
.local/share/TelegramDesktop/log.txt
.local/share/TelegramDesktop/tdata/key_datas
.local/share/TelegramDesktop/tdata/D877F783D5D3EF8C
.var/app/org.telegram.desktop/data/TelegramDesktop/tdata/key_datas
.var/app/org.telegram.desktop/data/TelegramDesktop/tdata/D877F783D5D3EF8C
snap/telegram-desktop/current/.local/share/TelegramDesktop/tdata/key_datas
Downloads/Telegram Desktop
.config/skypeforlinux/IndexedDB
.config/skypeforlinux/Local Storage
.config/skypeforlinux/logs
snap/skype/common/.config/skypeforlinux/IndexedDB
snap/skype/common/.config/skypeforlinux/Local Storage
.Skype/*/main.db
.ViberPC/config.db
.ViberPC/*/viber.db
.zoom/logs
.zoom/data
.config/zoomus.conf
.config/Session/sql
.config/Session/config.json
.config/Session/logs
.config/Element/IndexedDB
.config/Element/logs
.config/whatsapp-for-linux
.config/whatsdesk/IndexedDB
.purple/logs
.purple/accounts.xml
.config/hexchat/logs
.config/hexchat/servlist.conf
.weechat/logs
.local/share/weechat/logs
.irssi/config
irclogs
PATHS
  copy_app_list "$C0F_TMP/chat"
}
cloud_storage_clients() {
  : > "$C0F_TMP/cloud"
  list_app_paths "$C0F_TMP/cloud" <<'PATHS'
.dropbox/info.json
.dropbox/host.db
.dropbox/host.dbx
.dropbox/instance1
.dropbox/instance_db
.dropbox/logs
.config/Nextcloud
.local/share/Nextcloud
.config/ownCloud
.local/share/ownCloud
.local/share/data/Mega Limited/MEGAsync/logs
.local/share/data/Mega Limited/MEGAsync/*.db
.local/share/data/Mega Limited/MEGAsync/*.cfg
.config/Insync/*.db
.config/Insync/logs
.config/Insync/data
.config/onedrive
.local/state/onedrive
.cache/abraunegg/onedrive
.pcloud
.config/syncthing/config.xml
.config/syncthing/index-*
.local/state/syncthing
.config/google-drive-ocamlfuse
.gdfuse/*/config
.gdfuse/*/state
.gdfuse/*/cache/cache.db
.gdfuse/*/gdfuse.log
.config/FreeFileSync
.config/Seafile
.ccnet/seafile.ini
.ccnet/logs
.config/tresorit
.SynologyDrive/log
.SynologyDrive/data/db
.config/megacmd
.megaCmd/*.log
.megaCmd/*.db
PATHS
  for f in /var/log/onedrive /var/lib/syncthing/.config/syncthing/config.xml; do [ -e "$f" ] && echo "$f" >> "$C0F_TMP/cloud"; done
  ps -eo pid,user:32,lstart,args -ww | grep -iE 'dropbox|nextcloud|owncloud|megasync|mega-cmd|insync|onedrive|pcloud|syncthing|google-drive-ocamlfuse|seaf-daemon|seafile|rclone|cloud-drive' | grep -v ' grep ' > "$ITEM_OUT/running.txt"; rm_empty "$ITEM_OUT"
  copy_app_list "$C0F_TMP/cloud"; r=$?; [ -s "$ITEM_OUT/running.txt" ] && return 0; return $r
}
network_scanner_files() {
  : > "$C0F_TMP/scan"
  list_app_paths "$C0F_TMP/scan" <<'PATHS'
.zenmap
.nmap
.ipscan
.java/.userPrefs/ipscan
paused.conf
.masscan
.config/rustscan
.rustscan.toml
.config/naabu
.config/nuclei
.config/subfinder
.config/amass
.cme/logs
.nxc/logs
.nxc/workspaces
.sqlmap
.local/share/sqlmap
.msf4/history
.msf4/logs
.msf4/loot
PATHS
  # scan results left in home and temp folders: recognised by their content, not only by the name
  { each_home | cut -f3; printf '%s\n' /tmp /var/tmp /dev/shm /opt /srv; } | awk '!seen[$0]++' | while IFS= read -r d; do [ -d "$d" ] && [ ! -L "$d" ] || continue
    find "$d" -xdev -maxdepth 4 \( -path "$C0F_KITDIR" -o -path "$C0F_OUTDIR" -o -path "$C0F_EXCL" \) -prune -o -type f -size -51200k \( -name '*.nmap' -o -name '*.gnmap' -o -name '*nmap*' -o -name '*masscan*' -o -name '*scan*.xml' -o -name '*scan*.txt' -o -name 'paused.conf' \) -print 2>/dev/null
  done | awk '!seen[$0]++' | head -n 5000 | while IFS= read -r f; do head -c 4096 "$f" 2>/dev/null | grep -qaiE '^# nmap |<!DOCTYPE nmaprun>|<nmaprun|^#masscan|scanner="masscan"|^Starting Nmap|Nmap scan report for|^resume-index' && echo "$f"; done >> "$C0F_TMP/scan"
  copy_app_list "$C0F_TMP/scan"
}
other_app_data() {
  : > "$C0F_TMP/oapp"
  list_app_paths "$C0F_TMP/oapp" <<'PATHS'
.steam/steam/config/*.vdf
.steam/steam/logs
.local/share/Steam/config/*.vdf
.local/share/Steam/logs
.config/vlc/vlc-qt-interface.conf
.config/vlc/vlcrc
.local/share/vlc/ml.xspf
snap/vlc/common/vlc-qt-interface.conf
.aspera/connect/var/log
.aspera/connect/etc
.config/transmission/torrents
.config/transmission/resume
.config/qBittorrent
.local/share/qBittorrent/BT_backup
.local/share/qBittorrent/logs
.config/deluge
PATHS
  copy_app_list "$C0F_TMP/oapp"
}
# temp_files_copy: /tmp and /var/tmp when they are on disk (RAM-backed ones are copied by tmpfs_copy); at most 500 MB per file
temp_files_copy() {
  n=0
  for d in /tmp /var/tmp; do [ -d "$d" ] && [ ! -L "$d" ] || continue
    case "$(stat -f -c %T "$d" 2>/dev/null)" in tmpfs|ramfs) continue;; esac
    cpo "$ITEM_OUT" -R -x -s 524288000 -e "$C0F_OUTDIR" -e "$C0F_TMP" "$d"; n=1; done
  [ $n = 0 ] && return 12; return 0
}
