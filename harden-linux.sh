#!/usr/bin/env bash
# CyberPatriot hardening for Debian 12 and Linux Mint 21.
#   sudo bash harden-linux.sh [--auto]
# Reads Users.txt next to this script (or USERS_FILE=/path). One per line:  alice | bob;admin | # comment
# Baseline sections default to YES (--auto skips those prompts). Removing/disabling users, services,
# packages is always asked one item at a time and defaults to NO. READ THE README FIRST.
# Backups + log: /root/hardening-<timestamp>/   Keep a root shell open until you have tested logins.
set -u

[[ $EUID -eq 0 ]] || { echo "Run as root: sudo bash $0"; exit 1; }
AUTO=0; [[ ${1:-} == --auto ]] && AUTO=1
DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
USERS_FILE=${USERS_FILE:-$DIR/Users.txt}
BK=/root/hardening-$(date +%Y%m%d-%H%M%S); mkdir -p "$BK"; LOG=$BK/hardening.log
MINLEN=14
ME=${SUDO_USER:-$(logname 2>/dev/null || echo root)}
APT="apt-get -o DPkg::Lock::Timeout=300"; PURGED=0
export DEBIAN_FRONTEND=noninteractive

. /etc/os-release
case ${ID:-} in debian|linuxmint|ubuntu) ;; *) echo "Unsupported OS: ${PRETTY_NAME:-?}"; exit 1;; esac

# ---------- helpers ----------
c() { printf '\033[%sm%s\033[0m\n' "$1" "$2" | tee -a "$LOG"; }
head_() { c 36 $'\n=== '"$1"' ==='; }
ok()   { c 32 "  [+] $1"; }
warn() { c 33 "  [!] $1"; }
bad()  { c 31 "  [x] $1"; }
ask()  { local r; read -rp "$1 [y/N] " r; [[ $r =~ ^[Yy] ]]; }                 # destructive: default no
askY() { local r; read -rp "$1 [Y/n] " r; [[ -z $r || $r =~ ^[Yy] ]]; }        # default yes
base() { if ((AUTO)); then echo "[auto] $1"; return 0; fi; askY "$1"; }
bk()   { [[ -e $1 ]] && mkdir -p "$BK$(dirname "$1")" && cp -a "$1" "$BK$1"; }
apt_i() { $APT install -y "$@" >>"$LOG" 2>&1; }
# setopt FILE KEY VALUE [SEP]: drop active lines for KEY, append "KEY<sep>VALUE"
setopt() { bk "$1"; touch "$1"; sed -i -E "/^[[:space:]]*$2([[:space:]=]|$)/d" "$1"; printf '%s%s%s\n' "$2" "${4:- }" "$3" >>"$1"; }
real_users() { awk -F: '$3>=1000 && $3<60000 && $1!="nobody"{print $1}' /etc/passwd; }

declare -A AUTH ADM
load_users() {
  [[ -f $USERS_FILE ]] || { bad "no $USERS_FILE"; return 1; }
  local l n r
  while IFS= read -r l || [[ -n $l ]]; do
    l=${l%$'\r'}; l=${l%%#*}
    IFS=';:, ' read -r n r <<<"$l"
    [[ -z ${n:-} ]] && continue
    AUTH[$n]=1; [[ ${r:-} == admin ]] && ADM[$n]=1
  done <"$USERS_FILE"
  ((${#AUTH[@]})) || { bad "Users.txt is empty"; return 1; }
}

# ---------- 1. updates ----------
sec_updates() {
  base "Fix APT config, upgrade all packages, enable automatic security updates?" || return
  local f
  for f in $(grep -rlE 'AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories|Verify-(Peer|Host)[^;]*false' /etc/apt/apt.conf /etc/apt/apt.conf.d 2>/dev/null); do
    warn "insecure APT option in $f"
    if askY "  Comment out those lines?"; then bk "$f"; sed -i -E '/AllowUnauthenticated|AllowInsecureRepositories|AllowDowngradeToInsecureRepositories|Verify-(Peer|Host)/ s#^#// #' "$f"; ok "fixed $f"; fi
  done
  warn "APT sources (review for odd repos):"; grep -rhE '^(deb|Types|URIs)' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null
  $APT update >>"$LOG" 2>&1 || warn "apt-get update failed (network?)"
  $APT -y -o Dpkg::Options::=--force-confold full-upgrade >>"$LOG" 2>&1 && ok "system upgraded" || bad "upgrade failed, see $LOG"
  apt_i unattended-upgrades apt-listchanges
  printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\nAPT::Periodic::Download-Upgradeable-Packages "1";\nAPT::Periodic::AutocleanInterval "7";\n' >/etc/apt/apt.conf.d/20auto-upgrades
  ok "automatic updates enabled"
}

# ---------- 2. users ----------
sec_users() {
  load_users || return
  askY "Review accounts against Users.txt?" || return
  local u g m
  # unauthorized human accounts
  for u in $(real_users); do
    [[ -n ${AUTH[$u]:-} ]] && continue
    [[ $u == "$ME" ]] && { warn "'$u' is you and not in Users.txt - skipped"; continue; }
    if ask "'$u' is NOT in Users.txt. DELETE account and home dir?"; then userdel -r -f "$u" 2>>"$LOG"; ok "deleted $u"
    elif askY "  Lock '$u' instead?"; then usermod -L -e 1 -s /usr/sbin/nologin "$u"; ok "locked $u"; fi
  done
  # missing authorized users
  for u in "${!AUTH[@]}"; do
    id "$u" &>/dev/null || { ask "Authorized user '$u' missing. Create?" && adduser --disabled-password --gecos "" "$u" >>"$LOG" 2>&1 && ok "created $u"; }
  done
  # sudo group membership
  local cur; cur=$(getent group sudo | cut -d: -f4 | tr ',' ' ')
  for u in $cur; do
    [[ $u == "$ME" || -n ${ADM[$u]:-} ]] && continue
    ask "'$u' is in sudo but not marked admin. Remove?" && { gpasswd -d "$u" sudo >>"$LOG"; ok "removed $u from sudo"; }
  done
  for u in "${!ADM[@]}"; do
    id "$u" &>/dev/null && ! id -nG "$u" | grep -qw sudo && ask "'$u' should be admin. Add to sudo?" && { usermod -aG sudo "$u"; ok "added $u to sudo"; }
  done
  # other powerful groups
  for g in adm shadow disk docker lxd root; do
    for m in $(getent group "$g" | cut -d: -f4 | tr ',' ' '); do
      [[ $m == "$ME" || -n ${ADM[$m]:-} ]] && continue
      ask "'$m' is in powerful group '$g'. Remove?" && { gpasswd -d "$m" "$g" >>"$LOG"; ok "removed $m from $g"; }
    done
  done
  # extra UID 0, empty passwords, system accounts with shells
  for u in $(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd); do bad "UID 0 account: $u"; ask "  Delete '$u'?" && userdel -f "$u"; done
  for u in $(awk -F: '$2==""{print $1}' /etc/shadow); do bad "EMPTY password: $u"; askY "  Lock it?" && passwd -l "$u" >/dev/null; done
  for u in $(awk -F: '$3<1000 && $1!="root" && $7!~/(nologin|false|sync|shutdown|halt)$/{print $1}' /etc/passwd); do
    warn "system account '$u' has a login shell"; ask "  Set shell to nologin?" && usermod -s /usr/sbin/nologin "$u"
  done
  # aging + optional mass password change
  for u in "${!AUTH[@]}"; do [[ $u == "$ME" ]] || ! id "$u" &>/dev/null || chage -m 7 -M 90 -W 14 "$u"; done
  ok "password aging set (min 7 / max 90 / warn 14) for authorized users except $ME (avoids instant expiry)"
  if ask "Set one new password for ALL authorized users except '$ME'? (>= $MINLEN chars)"; then
    local p1 p2; read -rsp "New password: " p1; echo; read -rsp "Again: " p2; echo
    if [[ -n $p1 && $p1 == "$p2" ]]; then
      for u in "${!AUTH[@]}"; do [[ $u == "$ME" ]] || ! id "$u" &>/dev/null || { echo "$u:$p1" | chpasswd && ok "password set for $u"; }; done
    else bad "mismatch/empty, skipped"; fi
  fi
  if [[ $(passwd -S root | awk '{print $2}') != L ]]; then
    local okadm=0; for u in $(getent group sudo | cut -d: -f4 | tr ',' ' '); do [[ $u != root && $(passwd -S "$u" 2>/dev/null | awk '{print $2}') == P ]] && okadm=1; done
    if ((okadm)); then ask "Lock root's password (a sudo user with a password exists)?" && { passwd -l root >/dev/null; ok "root locked"; }
    else warn "no sudo user with a usable password: NOT offering to lock root"; fi
  fi
  # sudoers: NOPASSWD / !authenticate
  if grep -rqE 'NOPASSWD|!authenticate' /etc/sudoers /etc/sudoers.d 2>/dev/null; then
    warn "sudoers weak entries:"; grep -rnE 'NOPASSWD|!authenticate' /etc/sudoers /etc/sudoers.d
    if ask "Strip NOPASSWD / delete !authenticate lines (validated with visudo)?"; then
      local f; for f in /etc/sudoers /etc/sudoers.d/*; do
        [[ -f $f ]] || continue; grep -qE 'NOPASSWD|!authenticate' "$f" || continue
        bk "$f"; cp -a "$f" "$f.pre"
        sed -i -E '/!authenticate/d; s/NOPASSWD:[[:space:]]*//g' "$f"
        if visudo -cf "$f" >/dev/null; then rm -f "$f.pre"; ok "cleaned $f"; else mv "$f.pre" "$f"; bad "visudo rejected edit of $f, reverted"; fi
      done
    fi
  fi
  warn "sudoers.d files (review): $(ls /etc/sudoers.d 2>/dev/null | tr '\n' ' ')"
}

# ---------- 3. password policy / PAM ----------
sec_pam() {
  base "Apply password quality, lockout and aging policy (PAM)? Keep a root shell open." || return
  apt_i libpam-pwquality
  mkdir -p /etc/security/pwquality.conf.d
  printf 'minlen = %s\ndcredit = -1\nucredit = -1\nlcredit = -1\nocredit = -1\nmaxrepeat = 3\ndifok = 4\nusercheck = 1\nenforcing = 1\n' "$MINLEN" >/etc/security/pwquality.conf.d/99-hardening.conf
  local f k v; for k in minlen:$MINLEN dcredit:-1 ucredit:-1 lcredit:-1 ocredit:-1; do setopt /etc/security/pwquality.conf "${k%%:*}" "${k#*:}" " = "; done
  f=/etc/login.defs
  setopt $f PASS_MAX_DAYS 90; setopt $f PASS_MIN_DAYS 7; setopt $f PASS_WARN_AGE 14
  setopt $f UMASK 027; setopt $f LOGIN_RETRIES 5; setopt $f LOGIN_TIMEOUT 60
  # lockout: faillock.conf + pam-auth-update profiles (must run BEFORE sed on common-*)
  if find /lib /usr/lib -name pam_faillock.so 2>/dev/null | grep -q .; then
    bk /etc/security/faillock.conf
    setopt /etc/security/faillock.conf deny 5 " = "; setopt /etc/security/faillock.conf fail_interval 900 " = "; setopt /etc/security/faillock.conf unlock_time 900 " = "
    printf 'Name: Enforce failed login attempt counter\nDefault: no\nPriority: 0\nAuth-Type: Primary\nAuth:\n\t[default=die]\tpam_faillock.so authfail\nAccount-Type: Primary\nAccount:\n\trequired\tpam_faillock.so\n' >/usr/share/pam-configs/faillock
    printf 'Name: Notify on failed login attempts\nDefault: no\nPriority: 1024\nAuth-Type: Primary\nAuth:\n\trequisite\tpam_faillock.so preauth\n' >/usr/share/pam-configs/faillock_notify
    bk /etc/pam.d/common-auth; bk /etc/pam.d/common-account
    pam-auth-update --package --enable faillock faillock_notify >>"$LOG" 2>&1 || bad "pam-auth-update failed"
  else warn "pam_faillock.so not found, lockout skipped"; fi
  # no empty passwords, password history
  bk /etc/pam.d/common-auth; bk /etc/pam.d/common-password
  sed -i -E '/pam_unix\.so/ s/[[:space:]]+nullok(_secure)?//' /etc/pam.d/common-auth /etc/pam.d/common-password
  grep -q 'pam_unix.so.*remember=' /etc/pam.d/common-password || sed -i -E '/^password.*pam_unix\.so/ s/$/ remember=5/' /etc/pam.d/common-password
  grep -q pam_pwquality /etc/pam.d/common-password && ok "pam_pwquality active" || bad "pam_pwquality not in common-password - add manually"
  grep -q pam_faillock /etc/pam.d/common-auth || warn "faillock NOT in common-auth (pam-auth-update skips locally-modified files)"
  grep -q remember= /etc/pam.d/common-password || warn "password history not applied"
  grep -qE 'pam_unix.*nullok' /etc/pam.d/common-auth /etc/pam.d/common-password && warn "nullok still present"
  ok "PAM done. TEST: open a second terminal and log in/sudo BEFORE closing this shell."
}

# ---------- 4. ssh ----------
sec_ssh() {
  if ! dpkg -s openssh-server &>/dev/null; then
    warn "openssh-server not installed, skipping SSH"; return
  fi
  base "Harden sshd (drop-in 00-hardening.conf)? Skip if README says SSH is not allowed to change." || return
  local d=/etc/ssh/sshd_config.d f=/etc/ssh/sshd_config.d/00-hardening.conf
  mkdir -p $d; bk $f
  printf '%s\n' 'PermitRootLogin no' 'PermitEmptyPasswords no' 'MaxAuthTries 3' 'LoginGraceTime 30' 'MaxSessions 4' \
    'X11Forwarding no' 'AllowTcpForwarding no' 'AllowAgentForwarding no' 'PermitTunnel no' 'GatewayPorts no' \
    'PermitUserEnvironment no' 'HostbasedAuthentication no' 'IgnoreRhosts yes' 'ClientAliveInterval 300' \
    'ClientAliveCountMax 2' 'LogLevel VERBOSE' 'UsePAM yes' 'Banner /etc/issue.net' >$f
  ask "Disable SSH password login (key-only)? Only if keys are already installed." && echo 'PasswordAuthentication no' >>$f
  ((${#AUTH[@]})) && ask "Restrict SSH to Users.txt accounts (AllowUsers)?" && echo "AllowUsers $ME ${!AUTH[*]}" >>$f
  printf 'Authorized use only. Activity is monitored.\n' | tee /etc/issue /etc/issue.net >/dev/null
  if sshd -t 2>>"$LOG"; then systemctl reload ssh 2>/dev/null || systemctl restart ssh; ok "sshd hardened and reloaded"
    sshd -T 2>/dev/null | grep -Ei '^(permitrootlogin|permitemptypasswords|x11forwarding) ' | tee -a "$LOG"; sshd -T 2>/dev/null | grep -qi '^permitrootlogin no' || warn "effective sshd config still allows root: check /etc/ssh/sshd_config.d/ and sshd_config (Match blocks)"
  else rm -f $f; bad "sshd -t failed, drop-in removed (see $LOG)"; fi
}

# ---------- 5. firewall ----------
sec_firewall() {
  base "Enable ufw (deny incoming, allow outgoing)?" || return
  apt_i ufw; command -v ufw >/dev/null || { bad "ufw not installed (see $LOG)"; return; }
  ufw default deny incoming >/dev/null; ufw default allow outgoing >/dev/null
  if systemctl is-active --quiet ssh; then
    local p; p=$(sshd -T 2>/dev/null | awk '/^port /{print $2; exit}'); ufw limit "${p:-22}/tcp" >/dev/null; ok "ssh allowed (rate-limited) on ${p:-22}"
  fi
  local ports; read -rp "Extra TCP/UDP ports the README requires (e.g. 80/tcp 443/tcp, blank for none): " ports
  for p in $ports; do ufw allow "$p" >/dev/null && ok "allowed $p"; done
  ufw logging medium >/dev/null; ufw --force enable >/dev/null && systemctl enable ufw >/dev/null 2>&1 && ok "ufw enabled" || bad "ufw failed"
}

# ---------- 6. services ----------
sec_services() {
  askY "Review risky services? (README may require some)" || return
  local s def
  # unit:default-answer(y/n)
  for e in xinetd:y openbsd-inetd:y inetutils-inetd:y ypserv:y ypbind:y tftpd-hpa:y atftpd:y snmpd:y avahi-daemon:y avahi-daemon.socket:y cups-browsed:y \
           rpcbind:y rpcbind.socket:y nfs-server:y isc-dhcp-server:y slapd:y telnet.socket:y rsh.socket:y \
           apache2:n nginx:n lighttpd:n smbd:n nmbd:n vsftpd:n proftpd:n pure-ftpd:n mysql:n mariadb:n postgresql:n bind9:n named:n \
           dovecot:n postfix:n exim4:n squid:n cups:n cups.socket:n bluetooth:n docker:n ModemManager:n; do
    s=${e%:*}; def=${e##*:}; [[ $s == *.socket || $s == *.path ]] || s=$s.service
    systemctl is-active --quiet "$s" || systemctl is-enabled --quiet "$s" 2>/dev/null || continue
    warn "$s: active=$(systemctl is-active "$s") enabled=$(systemctl is-enabled "$s" 2>/dev/null)"
    local yn=ask; [[ $def == y ]] && yn=askY
    $yn "  Stop, disable and mask $s?" && { systemctl disable --now "$s" >>"$LOG" 2>&1; systemctl mask "$s" >>"$LOG" 2>&1; ok "masked $s"; }
  done
  warn "Listening sockets (anything unexpected?):"; ss -tulpn | awk 'NR==1 || /LISTEN|UNCONN/'
}

# ---------- 7. packages ----------
sec_packages() {
  askY "Review prohibited/risky packages?" || return
  local pat m sim
  for pat in nmap zenmap 'wireshark*' tshark john john-data 'hydra*' 'ophcrack*' nikto 'aircrack-ng' kismet 'ettercap*' dsniff hashcat medusa sqlmap \
             netcat netcat-traditional netcat-openbsd ncat telnet telnetd rsh-client rsh-server talk talkd nis yp-tools tftp tftpd crack \
             'freeciv*' 'minetest*' 'wesnoth*' 'transmission*' deluge 'qbittorrent*' vsftpd proftpd-basic snmpd nfs-kernel-server xinetd openbsd-inetd; do
    for m in $(dpkg-query -W -f='${db:Status-Abbrev}\t${binary:Package}\n' "$pat" 2>/dev/null | awk '$1=="ii"{print $2}'); do
      sim=$(apt-get -s purge "$m" 2>/dev/null | awk '/^Remv/{print $2}' | tr '\n' ' ')
      warn "$m installed. Purging would remove: $sim"
      ask "  Purge $m? (check README; review the removal list above)" && { $APT purge -y "$m" >>"$LOG" 2>&1; PURGED=1; ok "purged $m"; }
    done
  done
  if ((PURGED)); then warn "autoremove would remove: $(apt-get -s autoremove | awk '/^Remv/{print $2}' | tr '\n' ' ')"; ask "Run autoremove?" && $APT autoremove -y >>"$LOG" 2>&1; fi
}

# ---------- 8. kernel / sysctl ----------
sec_kernel() {
  base "Apply sysctl network/kernel hardening, disable rare filesystems/protocols, no core dumps?" || return
  cat >/etc/sysctl.d/99-hardening.conf <<'EOF'
net.ipv4.ip_forward = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
kernel.randomize_va_space = 2
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.sysrq = 0
kernel.yama.ptrace_scope = 1
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF
  local k v; while read -r k _ v; do [[ -n $k ]] && setopt /etc/sysctl.conf "$k" "$v" " = "; done </etc/sysctl.d/99-hardening.conf   # main file wins if tampered
  sysctl --system >>"$LOG" 2>&1 && ok "sysctl applied"
  printf 'install %s /bin/false\n' cramfs freevxfs jffs2 hfs hfsplus dccp sctp rds tipc >/etc/modprobe.d/99-hardening.conf
  echo '* hard core 0' >/etc/security/limits.d/99-nocore.conf
  ok "module blacklist + core dumps off"
}

# ---------- 9. permissions, display manager, persistence ----------
sec_system() {
  base "Fix critical file permissions, disable guest/autologin?" || return
  chown root:root /etc/passwd /etc/group; chmod 644 /etc/passwd /etc/group
  chown root:shadow /etc/shadow /etc/gshadow; chmod 640 /etc/shadow /etc/gshadow
  chmod 440 /etc/sudoers; chmod 750 /etc/sudoers.d 2>/dev/null; chmod 600 /etc/ssh/sshd_config 2>/dev/null
  chmod 600 /etc/crontab; chmod 700 /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly 2>/dev/null
  local u; for u in $(real_users); do chmod 750 "/home/$u" 2>/dev/null; done
  find /home /root /etc -maxdepth 3 \( -name .rhosts -o -name .netrc -o -name hosts.equiv \) -print 2>/dev/null | while read -r f; do mkdir -p "$BK/quarantine"; mv "$f" "$BK/quarantine/$(echo "$f" | tr / _)" && warn "moved $f to quarantine"; done
  ok "permissions fixed"
  if [[ -d /etc/lightdm ]]; then   # Mint
    mkdir -p /etc/lightdm/lightdm.conf.d
    printf '[Seat:*]\nallow-guest=false\nautologin-user=\n' >/etc/lightdm/lightdm.conf.d/50-hardening.conf
    grep -rlE '^autologin-user=.+' /etc/lightdm 2>/dev/null | while read -r f; do bk "$f"; sed -i -E 's/^(autologin-user=.+)/#\1/' "$f"; done
    find /etc/lightdm -type f -exec sed -i -E 's/^(allow-guest)[[:space:]]*=[[:space:]]*true/\1=false/' {} +
    ok "lightdm: guest + autologin off"
  fi
  if [[ -f /etc/gdm3/daemon.conf ]]; then   # Debian GNOME
    bk /etc/gdm3/daemon.conf; sed -i -E 's/^[#[:space:]]*(AutomaticLoginEnable|TimedLoginEnable)[[:space:]]*=.*/\1=false/' /etc/gdm3/daemon.conf; ok "gdm3: autologin off"
  fi
}

# ---------- 10. logging, MAC, scanners ----------
sec_logging() {
  base "Install/enable auditd, rsyslog, AppArmor?" || return
  apt_i auditd rsyslog apparmor apparmor-utils apparmor-profiles
  systemctl enable --now auditd rsyslog apparmor >>"$LOG" 2>&1
  [[ -f /etc/default/grub.d/apparmor.cfg ]] && { update-grub >>"$LOG" 2>&1; warn "AppArmor kernel params set: reboot to activate"; }
  ok "auditd/rsyslog/apparmor enabled"
  if ask "Install and run rkhunter + chkrootkit (report only)?"; then
    $APT install -y --no-install-recommends rkhunter chkrootkit >>"$LOG" 2>&1; rkhunter --update >>"$LOG" 2>&1; rkhunter --check --sk --rwo | tee -a "$BK/rkhunter.txt"; chkrootkit 2>&1 | grep -i infected | tee -a "$BK/chkrootkit.txt"
  fi
}

# ---------- 11. review / report ----------
sec_review() {
  askY "Generate review reports (cron, ssh keys, media, SUID, world-writable)?" || return
  local u f
  { echo "## crontabs"; for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u "$u" 2>/dev/null | grep -v '^#' | sed "s/^/$u: /"; done
    echo "## /etc/cron.*"; ls -la /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly 2>/dev/null
    echo "## rc.local / hosts"; cat /etc/rc.local 2>/dev/null; grep -vE '^\s*(#|$)' /etc/hosts
    echo "## authorized_keys"; for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do [[ -f $f ]] && { echo "-- $f"; cut -c1-120 "$f"; }; done
  } >"$BK/review.txt" 2>&1
  find / -xdev -type f \( -iname '*.mp3' -o -iname '*.mp4' -o -iname '*.m4a' -o -iname '*.avi' -o -iname '*.mkv' -o -iname '*.mov' -o -iname '*.flac' -o -iname '*.ogg' -o -iname '*.wav' -o -iname '*.torrent' \) \
    -not -path '/usr/*' -not -path '/snap/*' 2>/dev/null >"$BK/media.txt"
  find / -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null >"$BK/suid-sgid.txt"
  find / -xdev -type f -perm -0002 -not -path '/proc/*' 2>/dev/null >"$BK/world-writable.txt"
  find / -xdev \( -nouser -o -nogroup \) 2>/dev/null >"$BK/unowned.txt"
  find / -xdev -type f \( -iname '*password*' -o -iname '*passwd*.txt' -o -iname '*creds*' \) -not -path '/usr/*' -not -path '/etc/*' -not -path '/var/lib/*' 2>/dev/null >"$BK/password-files.txt"
  ok "reports in $BK: review.txt media.txt suid-sgid.txt world-writable.txt unowned.txt password-files.txt"
  for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    [[ -s $f ]] && { warn "authorized_keys: $f ($(wc -l <"$f") keys)"; ask "  Move it aside (to $BK)?" && { mkdir -p "$BK/keys"; mv "$f" "$BK/keys/$(echo "$f" | tr / _)"; ok "moved"; }; }
  done
}

# ---------- run ----------
c 36 "Hardening ${PRETTY_NAME} (user=$ME, auto=$AUTO). Backups/log: $BK"
c 35 "Read the README and forensic questions BEFORE removing anything. Keep a root shell open."
load_users || warn "continuing without Users.txt (user/AllowUsers steps limited)"
sec_users
sec_pam
sec_ssh
sec_firewall
sec_services
sec_packages
sec_kernel
sec_system
sec_logging
sec_review
sec_updates   # last: can take a long time
head_ "Done. Manual checklist"
cat <<EOF | tee -a "$LOG"
 - README: confirm required users/services/packages were not touched
 - Forensic questions: answer BEFORE deleting evidence files (see $BK/media.txt etc.)
 - Test login + sudo in a second terminal (PAM/SSH changes), then reboot
 - Browser (Firefox) settings, screen lock, and app configs (Apache/MySQL/Samba/FTP) are not handled here
 - Re-run: apt list --upgradable ; ss -tulpn ; ufw status verbose
EOF
