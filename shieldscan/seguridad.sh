#!/usr/bin/env bash
# =============================================================================
#  SECURITY AUDITOR v2.0 — Auditoría de Seguridad Linux con Auto-Instalación
#  Uso: sudo bash security_audit.sh [opciones]
#       -f  Escaneo completo (incluye nmap)
#       -o  Guardar reporte en archivo
#       -q  Modo silencioso (solo alertas)
#       -s  Omitir instalación automática de dependencias
# =============================================================================
set -o pipefail

# ── Colores ───────────────────────────────────────────────────────────────────
RED='\033[0;31m';    YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m';   BLUE='\033[0;34m';   BOLD='\033[1m'; RESET='\033[0m'

# ── Variables globales ────────────────────────────────────────────────────────
FULL_SCAN=false; SAVE_REPORT=false; QUIET=false; SKIP_INSTALL=false
REPORT_FILE="security_report_$(date +%Y%m%d_%H%M%S).txt"
ALERTS=0; WARNINGS=0; REPORT_BUFFER=""
INSTALL_LOG=()
MODULE_ERRORS=()
PKG_MANAGER=""

# ── Argumentos ────────────────────────────────────────────────────────────────
while getopts "foqs" opt; do
  case $opt in
    f) FULL_SCAN=true  ;;
    o) SAVE_REPORT=true ;;
    q) QUIET=true      ;;
    s) SKIP_INSTALL=true ;;
  esac
done

# ══════════════════════════════════════════════════════════════════════════════
# FUNCIONES BASE
# ══════════════════════════════════════════════════════════════════════════════
log()      { local m="$1"; [[ "$QUIET" == false ]] && echo -e "$m"
             [[ "$SAVE_REPORT" == true ]] && REPORT_BUFFER+="$(echo -e "$m" | sed 's/\x1b\[[0-9;]*m//g')\n"; }
alert()    { ALERTS=$((ALERTS+1));   log "${RED}${BOLD}[!] ALERTA:${RESET}  $1"; }
warn()     { WARNINGS=$((WARNINGS+1)); log "${YELLOW}[~] AVISO:${RESET}   $1"; }
info()     { log "${GREEN}[*]${RESET} $1"; }
detail()   { log "${BLUE}    |${RESET} $1"; }
title()    { log "\n${CYAN}${BOLD}╔══════════════════════════════════════════════╗${RESET}"
             log "${CYAN}${BOLD}  $1${RESET}"
             log "${CYAN}${BOLD}╚══════════════════════════════════════════════╝${RESET}"; }
check_ok() { log "${GREEN}[v]${RESET} $1"; }
step()     { log "${BLUE}[>]${RESET} $1"; }
err_skip() { MODULE_ERRORS+=("$1"); log "${YELLOW}[!] MODULO CON ERROR:${RESET} $1"; }

# ══════════════════════════════════════════════════════════════════════════════
# DETECCION DE GESTOR DE PAQUETES
# ══════════════════════════════════════════════════════════════════════════════
detect_pkg_manager() {
  if   command -v apt-get &>/dev/null; then PKG_MANAGER="apt"
  elif command -v dnf     &>/dev/null; then PKG_MANAGER="dnf"
  elif command -v yum     &>/dev/null; then PKG_MANAGER="yum"
  elif command -v pacman  &>/dev/null; then PKG_MANAGER="pacman"
  elif command -v zypper  &>/dev/null; then PKG_MANAGER="zypper"
  else PKG_MANAGER="none"
  fi
}

# auto_install <cmd> <pkg_apt> [pkg_rpm] [pkg_arch]
# Instala si el comando no existe. Retorna 0 si queda disponible.
auto_install() {
  local cmd="$1" pkg_apt="${2:-$1}" pkg_rpm="${3:-$2}" pkg_arch="${4:-$2}"
  command -v "$cmd" &>/dev/null && return 0
  [[ "$SKIP_INSTALL" == true ]] && return 1
  [[ $EUID -ne 0 ]] && { warn "Sin root para instalar '$cmd'."; return 1; }

  step "Instalando '$cmd' automaticamente..."
  case "$PKG_MANAGER" in
    apt)    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$pkg_apt" &>/dev/null ;;
    dnf)    dnf install -y -q "$pkg_rpm"   &>/dev/null ;;
    yum)    yum install -y -q "$pkg_rpm"   &>/dev/null ;;
    pacman) pacman -S --noconfirm --quiet "$pkg_arch" &>/dev/null ;;
    zypper) zypper install -y "$pkg_rpm"   &>/dev/null ;;
  esac

  if command -v "$cmd" &>/dev/null; then
    INSTALL_LOG+=("$cmd")
    check_ok "'$cmd' instalado."
    return 0
  else
    warn "No se pudo instalar '$cmd'."
    return 1
  fi
}

# ══════════════════════════════════════════════════════════════════════════════
# ROOT Y BANNER
# ══════════════════════════════════════════════════════════════════════════════
check_root() {
  if [[ $EUID -ne 0 ]]; then
    echo -e "${YELLOW}${BOLD}[!] Sin privilegios root. Algunos modulos seran limitados.${RESET}"
    echo -e "    Para analisis completo: ${BOLD}sudo bash $0${RESET}\n"
    sleep 1
  fi
}

banner() {
  clear
  echo -e "${CYAN}${BOLD}"
  echo "  +==================================================+"
  echo "  |   SECURITY AUDITOR v2.0   [Shield Linux]  🛡️    |"
  echo "  |   Auto-Install + 10 Modulos + Error Handling    |"
  echo "  +==================================================+"
  echo -e "${RESET}"
  printf "  ${BOLD}%-14s${RESET} %s\n" "Host:"    "$(hostname -f 2>/dev/null || hostname)"
  printf "  ${BOLD}%-14s${RESET} %s\n" "OS:"      "$(grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"' || uname -s)"
  printf "  ${BOLD}%-14s${RESET} %s\n" "Kernel:"  "$(uname -r)"
  printf "  ${BOLD}%-14s${RESET} %s\n" "Usuario:" "$(whoami) (EUID=$EUID)"
  printf "  ${BOLD}%-14s${RESET} %s\n" "Fecha:"   "$(date '+%Y-%m-%d %H:%M:%S')"
  printf "  ${BOLD}%-14s${RESET} %s\n" "Pkg Mgr:" "$PKG_MANAGER"
  echo ""
}

# ══════════════════════════════════════════════════════════════════════════════
# FASE 0: PRE-VUELO — AUTO-INSTALAR DEPENDENCIAS
# ══════════════════════════════════════════════════════════════════════════════
preflight() {
  title "FASE 0: DEPENDENCIAS Y AUTO-INSTALACION"

  if [[ "$SKIP_INSTALL" == true ]]; then
    info "Instalacion automatica deshabilitada (-s)."; return
  fi
  if [[ $EUID -ne 0 ]]; then
    warn "Sin root — no se instalaran herramientas faltantes."; return
  fi

  step "Actualizando indice de paquetes..."
  case "$PKG_MANAGER" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get update -qq 2>/dev/null \
           && check_ok "apt: indice actualizado." || warn "Error actualizando apt." ;;
    dnf|yum) "$PKG_MANAGER" makecache -q 2>/dev/null ;;
  esac

  # cmd | pkg_apt | pkg_rpm | pkg_arch
  local tools=(
    "ss|iproute2|iproute|iproute2"
    "netstat|net-tools|net-tools|net-tools"
    "nmap|nmap|nmap|nmap"
    "lsof|lsof|lsof|lsof"
    "strings|binutils|binutils|binutils"
    "lastb|util-linux|util-linux|util-linux"
    "w|procps|procps-ng|procps"
    "awk|gawk|gawk|gawk"
    "debsums|debsums|debsums|debsums"
    "chkrootkit|chkrootkit|chkrootkit|chkrootkit"
    "rkhunter|rkhunter|rkhunter|rkhunter"
    "clamscan|clamav|clamav|clamav"
    "freshclam|clamav-freshclam|clamav-update|clamav"
    "lynis|lynis|lynis|lynis"
    "fail2ban-client|fail2ban|fail2ban|fail2ban"
    "auditctl|auditd|audit|audit"
    "sestatus|policycoreutils|policycoreutils|selinux-utils"
    "apparmor_status|apparmor-utils|apparmor-utils|apparmor"
    "unhide|unhide|unhide|unhide"
    "arp|net-tools|net-tools|net-tools"
    "lsattr|e2fsprogs|e2fsprogs|e2fsprogs"
    "chage|passwd|shadow-utils|shadow"
  )

  for entry in "${tools[@]}"; do
    IFS='|' read -r cmd pkg_apt pkg_rpm pkg_arch <<< "$entry"
    auto_install "$cmd" "$pkg_apt" "$pkg_rpm" "$pkg_arch"
  done

  # Actualizar firmas de ClamAV
  if command -v freshclam &>/dev/null; then
    step "Actualizando firmas de ClamAV..."
    freshclam --quiet 2>/dev/null \
      && check_ok "ClamAV: firmas actualizadas." \
      || warn "freshclam: error de actualizacion (continua de todas formas)."
  fi
}

# ══════════════════════════════════════════════════════════════════════════════
# MODULO 1: PUERTOS Y CONEXIONES DE RED
# ══════════════════════════════════════════════════════════════════════════════
scan_ports() {
  title "MODULO 1: PUERTOS ABIERTOS Y CONEXIONES"

  local DANGEROUS_PORTS=(21 22 23 25 53 80 110 135 137 138 139 143 443 445 512 513 514
    1433 1521 2375 2376 3306 3389 4444 4445 5432 5900 5901 6379
    8080 8443 8888 9200 9300 27017 27018 50000 50070)

  local OPEN_PORTS=""
  if command -v ss &>/dev/null; then
    OPEN_PORTS=$(ss -tulnp 2>/dev/null)
    info "Herramienta: ss"
  elif command -v netstat &>/dev/null; then
    OPEN_PORTS=$(netstat -tulnp 2>/dev/null)
    info "Herramienta: netstat"
  else
    warn "ss/netstat no disponibles. Usando /proc/net como fallback."
    OPEN_PORTS=$(awk 'NR>1 {
      split($2,a,":"); port=strtonum("0x"a[2])
      if($4=="0A") printf "tcp  *:%d  LISTEN\n", port
    }' /proc/net/tcp /proc/net/tcp6 2>/dev/null)
  fi

  info "Servicios en escucha:"
  echo "$OPEN_PORTS" | grep -E "LISTEN|udp" | while IFS= read -r line; do detail "$line"; done

  # nmap en modo completo
  if [[ "$FULL_SCAN" == true ]] && command -v nmap &>/dev/null; then
    info "Escaneo nmap (modo -f activado)..."
    nmap -sV -O --open -T4 127.0.0.1 2>/dev/null | grep -E "open|OS:" | while IFS= read -r l; do detail "$l"; done
  fi

  # Alertas por puertos peligrosos
  info "Verificando puertos de alto riesgo..."
  local found_danger=false
  for port in "${DANGEROUS_PORTS[@]}"; do
    if echo "$OPEN_PORTS" | grep -qE ":${port}[^0-9]"; then
      found_danger=true
      local svc; svc=$(echo "$OPEN_PORTS" | grep -E ":${port}[^0-9]" | awk '{print $NF}' | head -1)
      case $port in
        23)    alert "Telnet (23) ABIERTO — sin cifrado, reemplaza con SSH." ;;
        2375)  alert "Docker API sin TLS (2375) — acceso total al host." ;;
        445)   alert "SMB (445) — vulnerable a EternalBlue/WannaCry." ;;
        3389)  warn  "RDP (3389) — activa NLA + 2FA." ;;
        4444)  alert "Puerto 4444 — backdoor/Metasploit. Investiga URGENTE." ;;
        5900)  warn  "VNC (5900) — asegura con contrasena y VPN." ;;
        6379)  warn  "Redis (6379) — has configurado requirepass?" ;;
        27017) warn  "MongoDB (27017) — auth habilitada?" ;;
        9200)  warn  "Elasticsearch (9200) — protegido con X-Pack?" ;;
        8888)  warn  "Puerto 8888 — posible Jupyter Notebook sin auth." ;;
        *)     warn  "Puerto sensible ${port} abierto. Proceso: ${svc:-desconocido}" ;;
      esac
    fi
  done
  [[ "$found_danger" == false ]] && check_ok "Sin puertos de alto riesgo abiertos."

  # Conexiones ESTABLISHED
  info "Conexiones ESTABLISHED actuales:"
  local CONN=""
  if command -v ss &>/dev/null; then
    CONN=$(ss -tnp state established 2>/dev/null | tail -n +2)
  elif command -v netstat &>/dev/null; then
    CONN=$(netstat -tnp 2>/dev/null | grep ESTABLISHED)
  fi
  if [[ -z "$CONN" ]]; then
    check_ok "Sin conexiones externas establecidas."
  else
    local count; count=$(echo "$CONN" | wc -l)
    echo "$CONN" | while IFS= read -r line; do detail "$line"; done
    [[ $count -gt 50 ]] && alert "Alto numero de conexiones ($count). Posible flood/DDoS."
  fi

  # lsof
  if command -v lsof &>/dev/null; then
    info "Procesos con conexiones activas (lsof):"
    lsof -i -n -P 2>/dev/null | grep -E "ESTABLISHED|LISTEN" | while IFS= read -r line; do detail "$line"; done
  fi

  # Tabla ARP
  if command -v arp &>/dev/null; then
    info "Hosts en red local (tabla ARP):"
    arp -n 2>/dev/null | while IFS= read -r line; do detail "$line"; done
  fi
}

# ══════════════════════════════════════════════════════════════════════════════
# MODULO 2: PROCESOS SOSPECHOSOS
# ══════════════════════════════════════════════════════════════════════════════
scan_processes() {
  title "MODULO 2: PROCESOS SOSPECHOSOS"

  local SUSPICIOUS_NAMES=(
    "xmrig" "minerd" "cryptominer" "kdevtmpfsi" "kinsing" "kworkerds"
    "sshd.bak" "bash.bak" "python3.bak" "sh.bak"
    "socat" "ngrok" "frpc" "frps" "chisel" "pwncat" "ligolo"
    "msfconsole" "msfvenom" "bind_shell" "reverse_shell"
  )
  local SUSPICIOUS_PATHS=("/tmp/" "/dev/shm/" "/var/tmp/" "/run/shm/")

  local PS_OUT; PS_OUT=$(ps auxww 2>/dev/null)

  info "Escaneando nombres de procesos maliciosos conocidos..."
  local found_sus=false
  for name in "${SUSPICIOUS_NAMES[@]}"; do
    local matches; matches=$(echo "$PS_OUT" | grep -v grep | grep -i "$name" 2>/dev/null)
    if [[ -n "$matches" ]]; then
      found_sus=true
      alert "Proceso sospechoso: '$name'"
      echo "$matches" | while IFS= read -r line; do detail "$line"; done
    fi
  done
  [[ "$found_sus" == false ]] && check_ok "Sin procesos maliciosos conocidos."

  # Procesos desde rutas temporales
  info "Procesos desde rutas temporales:"
  local found_tmp=false
  for path in "${SUSPICIOUS_PATHS[@]}"; do
    local procs; procs=$(ls -la /proc/*/exe 2>/dev/null | grep "$path")
    if [[ -n "$procs" ]]; then
      found_tmp=true
      alert "Proceso ejecutado desde '${path}':"
      echo "$procs" | while IFS= read -r line; do detail "$line"; done
    fi
  done
  [[ "$found_tmp" == false ]] && check_ok "Ningun proceso desde rutas temporales."

  # Alto uso de CPU
  info "Procesos con CPU > 80%:"
  local high_cpu; high_cpu=$(ps aux --sort=-%cpu 2>/dev/null | awk 'NR>1 && $3+0 > 80')
  if [[ -n "$high_cpu" ]]; then
    alert "Proceso con alto consumo de CPU:"
    echo "$high_cpu" | while IFS= read -r line; do detail "$line"; done
  else
    check_ok "Uso de CPU normal."
  fi

  # Procesos ocultos
  if command -v unhide &>/dev/null; then
    info "Buscando procesos ocultos (unhide)..."
    local hidden; hidden=$(unhide proc 2>/dev/null | grep -iE "found|hidden")
    if [[ -n "$hidden" ]]; then
      alert "unhide encontro procesos ocultos:"
      echo "$hidden" | while IFS= read -r line; do detail "$line"; done
    else
      check_ok "unhide: sin procesos ocultos."
    fi
  else
    info "Comprobacion manual de procesos ocultos..."
    local hidden_count=0
    for pid_dir in /proc/[0-9]*/; do
      local pid; pid=$(basename "$pid_dir")
      if [[ -f "$pid_dir/exe" ]] && ! ps -p "$pid" &>/dev/null 2>&1; then
        hidden_count=$((hidden_count+1))
        alert "PID $pid en /proc sin aparecer en ps — posible rootkit."
      fi
    done
    [[ $hidden_count -eq 0 ]] && check_ok "Sin procesos ocultos (comprobacion manual)."
  fi

  # Sesiones activas
  if command -v w &>/dev/null; then
    info "Sesiones de usuario activas:"
    w 2>/dev/null | tail -n +2 | while IFS= read -r line; do detail "$line"; done
  fi
}

# ══════════════════════════════════════════════════════════════════════════════
# MODULO 3: USUARIOS Y PRIVILEGIOS
# ══════════════════════════════════════════════════════════════════════════════
scan_users() {
  title "MODULO 3: USUARIOS Y PRIVILEGIOS"

  # UIDs 0
  info "Cuentas con UID 0 (root):"
  local root_users; root_users=$(awk -F: '$3==0 {print $1}' /etc/passwd)
  for u in $root_users; do
    if [[ "$u" != "root" ]]; then
      alert "Usuario '$u' tiene UID 0 — acceso root no estandar."
    else
      check_ok "Solo 'root' tiene UID 0."
    fi
  done

  # Shells interactivas
  info "Cuentas con shell valida:"
  awk -F: '$7 !~ /nologin|false|sync|shutdown|halt/ && $7 != "" {
    printf "   %-20s uid=%-6s %s\n", $1, $3, $7
  }' /etc/passwd | while IFS= read -r line; do log "$line"; done

  # Grupos privilegiados
  info "Miembros de grupos privilegiados:"
  for grp in sudo wheel admin docker lxd; do
    local members; members=$(getent group "$grp" 2>/dev/null | cut -d: -f4)
    if [[ -n "$members" ]]; then
      [[ "$grp" =~ ^(docker|lxd)$ ]] && \
        warn "Grupo '$grp' permite escalada de privilegios! Miembros: $members" || \
        detail "Grupo '$grp': $members"
    fi
  done

  # Cuentas sin contrasena
  info "Cuentas sin contrasena:"
  if [[ -r /etc/shadow ]]; then
    local nopass; nopass=$(awk -F: '($2=="" || $2=="!") {print $1}' /etc/shadow 2>/dev/null)
    if [[ -n "$nopass" ]]; then
      alert "Cuentas SIN contrasena: $nopass"
    else
      check_ok "Todas las cuentas tienen contrasena."
    fi
  else
    warn "/etc/shadow no legible (necesita root)."
  fi

  # Contraseñas que nunca expiran
  if command -v chage &>/dev/null && [[ $EUID -eq 0 ]]; then
    info "Cuentas con contrasena que nunca expira:"
    local found_noexp=false
    while IFS=: read -r user _ uid _ _ _ shell; do
      [[ $uid -lt 1000 ]] && continue
      [[ "$shell" =~ nologin|false ]] && continue
      local expiry; expiry=$(chage -l "$user" 2>/dev/null | grep "Password expires" | cut -d: -f2 | xargs)
      if [[ "$expiry" == "never" ]]; then
        found_noexp=true
        warn "Usuario '$user': contrasena nunca expira."
      fi
    done < /etc/passwd
    [[ "$found_noexp" == false ]] && check_ok "Todas las contrasenas tienen fecha de expiracion."
  fi

  # Intentos fallidos
  info "Ultimos intentos de login fallidos:"
  if command -v lastb &>/dev/null && [[ $EUID -eq 0 ]]; then
    local failed_count; failed_count=$(lastb 2>/dev/null | grep -v "^btmp\|^$" | wc -l)
    lastb -n 15 2>/dev/null | grep -v "^btmp\|^$" | while IFS= read -r line; do detail "$line"; done
    [[ $failed_count -gt 100 ]] && alert "$failed_count intentos fallidos — posible fuerza bruta."
    [[ $failed_count -le 100 && $failed_count -gt 0 ]] && warn "$failed_count intentos fallidos registrados."
    [[ $failed_count -eq 0 ]] && check_ok "Sin intentos fallidos registrados."
  elif [[ -f /var/log/auth.log ]]; then
    local fail_lines; fail_lines=$(grep "Failed password" /var/log/auth.log 2>/dev/null | wc -l)
    grep "Failed password" /var/log/auth.log 2>/dev/null | tail -10 | while IFS= read -r line; do detail "$line"; done
    [[ $fail_lines -gt 100 ]] && alert "$fail_lines intentos fallidos en auth.log."
  else
    warn "No se puede acceder a logs de autenticacion."
  fi

  # NOPASSWD en sudoers
  info "Reglas sudo sin contrasena (NOPASSWD):"
  if [[ -r /etc/sudoers ]]; then
    local nopasswd; nopasswd=$(grep -hE "NOPASSWD" /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -v "^#")
    if [[ -n "$nopasswd" ]]; then
      alert "Reglas NOPASSWD encontradas:"
      echo "$nopasswd" | while IFS= read -r line; do detail "$line"; done
    else
      check_ok "Sin reglas NOPASSWD en sudoers."
    fi
  fi
}

# ══════════════════════════════════════════════════════════════════════════════
# MODULO 4: ARCHIVOS, PERMISOS Y CRON
# ══════════════════════════════════════════════════════════════════════════════
scan_files() {
  title "MODULO 4: ARCHIVOS SOSPECHOSOS, SUID Y CRON"

  # SUID/SGID
  info "Archivos SUID/SGID no estandar:"
  local STANDARD_SUID=("ping" "ping6" "sudo" "su" "mount" "umount" "newgrp" "passwd"
    "chsh" "chfn" "gpasswd" "pkexec" "ssh-agent" "Xorg" "crontab" "at"
    "wall" "write" "traceroute6" "traceroute" "fusermount" "ntfs-3g")
  local found_suid=false
  while IFS= read -r suid_file; do
    local bname; bname=$(basename "$suid_file")
    local standard=false
    for s in "${STANDARD_SUID[@]}"; do [[ "$bname" == "$s" ]] && standard=true && break; done
    if [[ "$standard" == false ]]; then
      found_suid=true
      warn "SUID/SGID no estandar: $suid_file"
    fi
  done < <(find / -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null)
  [[ "$found_suid" == false ]] && check_ok "Sin binarios SUID/SGID no estandar."

  # Ejecutables en /tmp
  info "Ejecutables en /tmp, /var/tmp, /dev/shm:"
  local found_tmpexe=false
  while IFS= read -r f; do
    found_tmpexe=true; alert "Ejecutable en directorio temporal: $f"
  done < <(find /tmp /var/tmp /dev/shm 2>/dev/null -type f -executable)
  [[ "$found_tmpexe" == false ]] && check_ok "Sin ejecutables en directorios temporales."

  # Archivos 777
  info "Archivos con permisos 777 en rutas criticas:"
  local found_777=false
  while IFS= read -r f; do
    found_777=true; warn "Archivo 777: $f"
  done < <(find /etc /usr /bin /sbin -type f -perm 0777 2>/dev/null)
  [[ "$found_777" == false ]] && check_ok "Sin archivos con permisos 777 en rutas criticas."

  # Modificados recientemente
  info "Archivos en rutas criticas modificados en las ultimas 24h:"
  local found_recent=false
  while IFS= read -r f; do
    found_recent=true
    warn "Modificado recientemente: $f ($(stat -c '%y' "$f" 2>/dev/null | cut -d. -f1))"
  done < <(find /etc /usr/bin /usr/sbin /bin /sbin -type f -mtime -1 2>/dev/null)
  [[ "$found_recent" == false ]] && check_ok "Sin modificaciones recientes en rutas criticas."

  # Extensiones dobles (troyanos)
  info "Archivos con extensiones dobles (troyanos):"
  local found_double=false
  while IFS= read -r f; do
    found_double=true; alert "Extension doble sospechosa: $f"
  done < <(find /home /tmp /var/tmp /root 2>/dev/null -type f \
    -regex ".*\.\(jpg\|png\|pdf\|doc\|xls\|txt\)\.\(sh\|exe\|elf\|py\|pl\|rb\|php\)$")
  [[ "$found_double" == false ]] && check_ok "Sin archivos con extensiones dobles."

  # Cron del sistema
  info "Cron jobs del sistema:"
  for cron_file in /etc/crontab /etc/cron.d/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
    [[ ! -f "$cron_file" ]] && continue
    detail "$cron_file"
    if grep -qE "curl|wget|nc |bash\s+-i|/dev/tcp|python.*-c|perl.*-e|base64" "$cron_file" 2>/dev/null; then
      alert "Cron sospechoso en $cron_file:"
      grep -E "curl|wget|nc |bash\s+-i|/dev/tcp|python.*-c|perl.*-e|base64" "$cron_file" \
        | grep -v "^#" | while IFS= read -r line; do detail "  $line"; done
    fi
  done

  # Cron de usuarios
  info "Cron jobs de usuarios:"
  for u_cron in /var/spool/cron/crontabs/*; do
    [[ -f "$u_cron" ]] && detail "$(basename $u_cron): $(grep -v '^#' $u_cron 2>/dev/null | grep -v '^$' | tr '\n' ' ')"
  done

  # systemd timers
  if command -v systemctl &>/dev/null; then
    info "Systemd timers activos:"
    systemctl list-timers --all 2>/dev/null | head -20 | while IFS= read -r line; do detail "$line"; done
  fi
}

# ══════════════════════════════════════════════════════════════════════════════
# MODULO 5: SSH
# ══════════════════════════════════════════════════════════════════════════════
scan_ssh() {
  title "MODULO 5: CONFIGURACION SSH"

  local SSH_CONFIG="/etc/ssh/sshd_config"
  if [[ ! -f "$SSH_CONFIG" ]]; then
    warn "SSH no encontrado en $SSH_CONFIG."; return
  fi

  ssh_val() { grep -iE "^$1\s" "$SSH_CONFIG" 2>/dev/null | awk '{print $2}' | tail -1; }

  local root_login; root_login=$(ssh_val "PermitRootLogin"); root_login=${root_login:-"yes"}
  if [[ "$root_login" =~ ^(yes|without-password)$ ]]; then
    alert "PermitRootLogin='$root_login' — desactivar: PermitRootLogin no"
  else
    check_ok "PermitRootLogin='$root_login' — correcto."
  fi

  local pass_auth; pass_auth=$(ssh_val "PasswordAuthentication"); pass_auth=${pass_auth:-"yes"}
  if [[ "$pass_auth" == "yes" ]]; then
    warn "PasswordAuthentication habilitado — usa solo claves SSH."
  else
    check_ok "PasswordAuthentication deshabilitado."
  fi

  local ssh_port; ssh_port=$(ssh_val "Port"); ssh_port=${ssh_port:-22}
  [[ "$ssh_port" == "22" ]] && warn "SSH en puerto por defecto (22)." \
    || check_ok "SSH en puerto no estandar: $ssh_port"

  local max_tries; max_tries=$(ssh_val "MaxAuthTries"); max_tries=${max_tries:-6}
  [[ $max_tries -gt 4 ]] && warn "MaxAuthTries=$max_tries — recomendado <=3."

  local x11; x11=$(ssh_val "X11Forwarding")
  [[ "$x11" == "yes" ]] && warn "X11Forwarding habilitado — innecesario en servidores."

  # authorized_keys
  info "Revisando authorized_keys:"
  while IFS=: read -r user _ uid _ _ home _; do
    [[ -z "$home" || "$home" == "/" ]] && continue
    local akeys="$home/.ssh/authorized_keys"
    if [[ -f "$akeys" ]]; then
      local kcount; kcount=$(grep -c "^ssh" "$akeys" 2>/dev/null || echo 0)
      detail "$user: $kcount clave(s) en $akeys"
      local perm_dir; perm_dir=$(stat -c '%a' "$home/.ssh" 2>/dev/null)
      local perm_keys; perm_keys=$(stat -c '%a' "$akeys" 2>/dev/null)
      [[ "$perm_dir" != "700" ]] && warn "$home/.ssh tiene permisos $perm_dir (debe ser 700)"
      [[ "$perm_keys" != "600" ]] && warn "$akeys tiene permisos $perm_keys (debe ser 600)"
    fi
  done < /etc/passwd

  # fail2ban
  info "Estado de fail2ban:"
  if command -v fail2ban-client &>/dev/null; then
    if fail2ban-client status &>/dev/null; then
      check_ok "fail2ban activo."
      fail2ban-client status sshd 2>/dev/null | grep -E "Currently banned|Total banned" \
        | while IFS= read -r line; do detail "$line"; done
    else
      alert "fail2ban instalado pero INACTIVO. Ejecuta: systemctl start fail2ban"
    fi
  else
    warn "fail2ban no instalado — recomendado para SSH."
  fi
}

# ══════════════════════════════════════════════════════════════════════════════
# MODULO 6: FIREWALL
# ══════════════════════════════════════════════════════════════════════════════
scan_firewall() {
  title "MODULO 6: FIREWALL Y REGLAS DE RED"

  local fw_found=false

  if command -v iptables &>/dev/null; then
    fw_found=true
    info "Reglas iptables:"
    local rules; rules=$(iptables -L -n --line-numbers 2>/dev/null)
    if echo "$rules" | grep -qE "DROP|REJECT"; then
      check_ok "iptables: reglas de bloqueo activas."
    else
      alert "iptables: sin reglas DROP/REJECT — firewall vacio."
    fi
    echo "$rules" | head -30 | while IFS= read -r line; do detail "$line"; done
    if command -v ip6tables &>/dev/null; then
      local rules6; rules6=$(ip6tables -L -n 2>/dev/null)
      if echo "$rules6" | grep -qE "DROP|REJECT"; then
        check_ok "ip6tables: reglas IPv6 activas."
      else
        warn "ip6tables: sin reglas para IPv6."
      fi
    fi
  fi

  if command -v ufw &>/dev/null; then
    fw_found=true
    local ufw_status; ufw_status=$(ufw status verbose 2>/dev/null)
    if echo "$ufw_status" | grep -q "Status: active"; then
      check_ok "UFW activo."
      echo "$ufw_status" | head -25 | while IFS= read -r line; do detail "$line"; done
    else
      alert "UFW instalado pero INACTIVO. Ejecuta: ufw enable"
    fi
  fi

  if command -v firewall-cmd &>/dev/null; then
    fw_found=true
    if firewall-cmd --state 2>/dev/null | grep -q "running"; then
      check_ok "firewalld activo."
      detail "Zona: $(firewall-cmd --get-default-zone 2>/dev/null)"
      detail "Servicios: $(firewall-cmd --list-services 2>/dev/null)"
    else
      alert "firewalld INACTIVO."
    fi
  fi

  [[ "$fw_found" == false ]] && alert "No se detecto ningun firewall. Instala y activa ufw."

  info "IP Forwarding:"
  local ipfwd; ipfwd=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)
  if [[ "$ipfwd" == "1" ]]; then
    warn "IP Forwarding habilitado — es este un router/VPN intencionalmente?"
  else
    check_ok "IP Forwarding deshabilitado."
  fi
}

# ══════════════════════════════════════════════════════════════════════════════
# MODULO 7: ACTUALIZACIONES
# ══════════════════════════════════════════════════════════════════════════════
scan_updates() {
  title "MODULO 7: ACTUALIZACIONES DEL SISTEMA"

  case "$PKG_MANAGER" in
    apt)
      step "Actualizando indice apt..."
      apt-get update -qq 2>/dev/null
      local pending; pending=$(apt list --upgradable 2>/dev/null | grep -v "^Listing" | wc -l)
      local security; security=$(apt list --upgradable 2>/dev/null | grep -i "security" | wc -l)
      if [[ $pending -eq 0 ]]; then
        check_ok "Sistema completamente actualizado."
      else
        warn "$pending paquetes con actualizacion disponible."
        [[ $security -gt 0 ]] && alert "$security parches de SEGURIDAD pendientes. Ejecuta: apt upgrade"
      fi
      info "Ultimas 10 actualizaciones instaladas:"
      grep "install\|upgrade" /var/log/dpkg.log 2>/dev/null | tail -10 | while IFS= read -r line; do detail "$line"; done
      ;;
    dnf|yum)
      local pending; pending=$("$PKG_MANAGER" check-update --quiet 2>/dev/null | grep -v "^$\|^Last\|^Obsoleting" | wc -l)
      if [[ $pending -eq 0 ]]; then check_ok "Sistema actualizado ($PKG_MANAGER)."
      else warn "$pending paquetes pendientes ($PKG_MANAGER)."; fi
      ;;
    *)
      warn "Gestor '$PKG_MANAGER' sin soporte automatico de verificacion."
      ;;
  esac

  info "Kernel instalado: $(uname -r)"
  if [[ "$PKG_MANAGER" == "apt" ]]; then
    local latest_kernel; latest_kernel=$(dpkg -l 'linux-image-*' 2>/dev/null | grep "^ii" | awk '{print $2}' | sort -V | tail -1)
    [[ -n "$latest_kernel" ]] && detail "Ultimo kernel disponible: $latest_kernel"
  fi
}

# ══════════════════════════════════════════════════════════════════════════════
# MODULO 8: INTEGRIDAD DE BINARIOS
# ══════════════════════════════════════════════════════════════════════════════
scan_integrity() {
  title "MODULO 8: INTEGRIDAD DE BINARIOS CRITICOS"

  local CRITICAL_BINS=("/bin/ls" "/bin/ps" "/usr/bin/ps" "/bin/netstat" "/sbin/ifconfig"
    "/usr/bin/sudo" "/bin/bash" "/usr/bin/ssh" "/usr/sbin/sshd"
    "/bin/login" "/usr/bin/passwd" "/usr/bin/top" "/bin/grep" "/bin/find")

  if command -v debsums &>/dev/null; then
    info "Verificando integridad con debsums..."
    local modified; modified=$(debsums -s 2>/dev/null | grep -v "OK$")
    if [[ -n "$modified" ]]; then
      alert "debsums: binarios modificados:"
      echo "$modified" | while IFS= read -r line; do detail "$line"; done
    else
      check_ok "debsums: todos los binarios integros."
    fi
  fi

  if command -v rpm &>/dev/null && [[ "$PKG_MANAGER" != "apt" ]]; then
    info "Verificando con rpm -Va..."
    local modified; modified=$(rpm -Va 2>/dev/null | grep "^..5" | head -20)
    if [[ -n "$modified" ]]; then
      warn "rpm: checksum alterado:"
      echo "$modified" | while IFS= read -r line; do detail "$line"; done
    else
      check_ok "rpm -Va: sin modificaciones."
    fi
  fi

  info "Verificando symlinks de binarios criticos:"
  for bin in "${CRITICAL_BINS[@]}"; do
    if [[ -f "$bin" || -L "$bin" ]]; then
      local real; real=$(readlink -f "$bin" 2>/dev/null)
      if [[ "$real" != "$bin" ]]; then
        warn "$bin -> $real (symlink inesperado)"
      else
        check_ok "$bin -> OK"
      fi
    fi
  done

  # /etc/ld.so.preload
  info "Verificando /etc/ld.so.preload (rootkit indicator):"
  if [[ -f /etc/ld.so.preload ]]; then
    local preload; preload=$(grep -v "^#\|^$" /etc/ld.so.preload 2>/dev/null)
    if [[ -n "$preload" ]]; then
      alert "/etc/ld.so.preload tiene entradas — POSIBLE ROOTKIT:"
      echo "$preload" | while IFS= read -r line; do detail "$line"; done
    else
      check_ok "/etc/ld.so.preload vacio."
    fi
  else
    check_ok "/etc/ld.so.preload no existe — OK."
  fi

  # Modulos del kernel sospechosos
  info "Modulos del kernel cargados (nombres sospechosos):"
  local suspicious_mods=("hide" "rootkit" "reptile" "diamorphine" "suterusu" "adore" "kbeast")
  local loaded_mods; loaded_mods=$(lsmod 2>/dev/null | awk 'NR>1 {print $1}')
  local found_mod=false
  for mod in "${suspicious_mods[@]}"; do
    if echo "$loaded_mods" | grep -qi "$mod"; then
      found_mod=true; alert "Modulo de kernel sospechoso: '$mod'"
    fi
  done
  [[ "$found_mod" == false ]] && check_ok "Sin modulos del kernel sospechosos."
}

# ══════════════════════════════════════════════════════════════════════════════
# MODULO 9: MALWARE Y ROOTKITS
# ══════════════════════════════════════════════════════════════════════════════
scan_malware() {
  title "MODULO 9: DETECCION DE MALWARE Y ROOTKITS"

  # Shells inversas en memoria (excluir el propio proceso del script)
  info "Buscando shells inversas en memoria de procesos..."
  local REVERSE_PATTERNS=("bash -i" "/dev/tcp" "/dev/udp" "nc -e" "ncat -e"
    "python.*socket.*connect" "perl.*socket" "socat.*exec" "ruby.*TCPSocket")
  local SELF_PID=$$
  local found_reverse=false
  for pattern in "${REVERSE_PATTERNS[@]}"; do
    while IFS= read -r pid_dir; do
      local pid; pid=$(basename "$pid_dir")
      [[ "$pid" == "$SELF_PID" || "$pid" == "self" || "$pid" == "thread-self" ]] && continue
      local cmdline; cmdline=$(tr '\0' ' ' 2>/dev/null < "$pid_dir/cmdline") || continue
      [[ -z "$cmdline" ]] && continue
      if echo "$cmdline" | grep -qiE -- "$pattern" 2>/dev/null; then
        # Verificar que no sea el propio script o un grep hijo
        if ! echo "$cmdline" | grep -q "security_audit\|grep -ra"; then
          found_reverse=true
          alert "Shell inversa activa en PID $pid: '$pattern'"
          detail "$cmdline"
        fi
      fi
    done < <(ls -d /proc/[0-9]* 2>/dev/null)
  done
  [[ "$found_reverse" == false ]] && check_ok "Sin shells inversas activas."

  # ClamAV
  if command -v clamscan &>/dev/null; then
    info "ClamAV: escaneando /tmp, /var/tmp, /dev/shm, /home, /root..."
    local scan_dirs=("/tmp" "/var/tmp" "/dev/shm")
    [[ -d "/home" ]] && scan_dirs+=("/home")
    [[ -d "/root" ]] && scan_dirs+=("/root")
    local clam_result; clam_result=$(clamscan -r --quiet --suppress-ok-results "${scan_dirs[@]}" 2>/dev/null)
    if [[ -n "$clam_result" ]]; then
      alert "ClamAV encontro amenazas:"
      echo "$clam_result" | while IFS= read -r line; do detail "$line"; done
    else
      check_ok "ClamAV: sin amenazas."
    fi
  else
    warn "ClamAV no disponible."
  fi

  # chkrootkit
  if command -v chkrootkit &>/dev/null; then
    info "Ejecutando chkrootkit..."
    local ck_result; ck_result=$(chkrootkit 2>/dev/null | grep -iE "INFECTED|Trojan|Warning|suspicious" | grep -v "not found")
    if [[ -n "$ck_result" ]]; then
      alert "chkrootkit encontro indicadores:"
      echo "$ck_result" | while IFS= read -r line; do detail "$line"; done
    else
      check_ok "chkrootkit: sin rootkits detectados."
    fi
  else
    warn "chkrootkit no disponible."
  fi

  # rkhunter
  if command -v rkhunter &>/dev/null; then
    info "Ejecutando rkhunter..."
    rkhunter --update --quiet 2>/dev/null
    local rk_result; rk_result=$(rkhunter --check --skip-keypress --quiet 2>/dev/null | grep -E "Warning|Found" | grep -v "^$")
    if [[ -n "$rk_result" ]]; then
      alert "rkhunter encontro advertencias:"
      echo "$rk_result" | while IFS= read -r line; do detail "$line"; done
    else
      check_ok "rkhunter: sistema limpio."
    fi
  else
    warn "rkhunter no disponible."
  fi

  # .so en directorios temporales
  info "Librerias .so en directorios temporales:"
  local found_so=false
  while IFS= read -r f; do
    found_so=true; alert "Libreria .so en directorio temporal: $f"
  done < <(find /tmp /var/tmp /dev/shm 2>/dev/null -name "*.so" -o -name "*.so.*" 2>/dev/null)
  [[ "$found_so" == false ]] && check_ok "Sin librerias .so en directorios temporales."

  # Archivos inmutables
  if command -v lsattr &>/dev/null; then
    info "Archivos con atributo inmutable (+i):"
    local immutable; immutable=$(lsattr -R /etc /tmp /home 2>/dev/null | grep "^....i" | grep -v "^lsattr:")
    if [[ -n "$immutable" ]]; then
      warn "Archivos inmutables detectados:"
      echo "$immutable" | while IFS= read -r line; do detail "$line"; done
    else
      check_ok "Sin archivos inmutables sospechosos."
    fi
  fi
}

# ══════════════════════════════════════════════════════════════════════════════
# MODULO 10: HARDENING DEL SISTEMA
# ══════════════════════════════════════════════════════════════════════════════
scan_hardening() {
  title "MODULO 10: HARDENING DEL SISTEMA"

  # SELinux
  info "Estado de SELinux:"
  if command -v sestatus &>/dev/null; then
    local se_status; se_status=$(sestatus 2>/dev/null | grep "SELinux status" | awk '{print $3}')
    local se_mode;   se_mode=$(sestatus 2>/dev/null | grep "Current mode" | awk '{print $3}')
    if [[ "$se_status" == "enabled" ]]; then
      if [[ "$se_mode" == "enforcing" ]]; then
        check_ok "SELinux: habilitado en modo enforcing."
      else
        warn "SELinux habilitado pero en modo '$se_mode' — cambia a enforcing."
      fi
    else
      warn "SELinux deshabilitado."
    fi
  else
    detail "SELinux no instalado en este sistema."
  fi

  # AppArmor
  info "Estado de AppArmor:"
  if command -v apparmor_status &>/dev/null; then
    local aa_out; aa_out=$(apparmor_status 2>/dev/null)
    if echo "$aa_out" | grep -q "apparmor module is loaded"; then
      check_ok "AppArmor cargado."
      local enforced; enforced=$(echo "$aa_out" | grep "profiles are in enforce mode" | awk '{print $1}')
      detail "$enforced perfiles en modo enforce."
    else
      warn "AppArmor no cargado."
    fi
  else
    detail "AppArmor no instalado."
  fi

  # auditd
  info "Estado de auditd:"
  if command -v auditctl &>/dev/null; then
    if systemctl is-active auditd &>/dev/null 2>&1; then
      check_ok "auditd activo."
      local n_rules; n_rules=$(auditctl -l 2>/dev/null | wc -l)
      detail "$n_rules reglas de auditoria configuradas."
    else
      warn "auditd instalado pero inactivo. Ejecuta: systemctl start auditd"
    fi
  else
    warn "auditd no instalado — considera instalarlo para trazabilidad."
  fi

  # Parametros sysctl de seguridad
  info "Parametros sysctl de seguridad:"
  declare -A SYSCTL_CHECKS=(
    ["kernel.randomize_va_space"]="2"
    ["net.ipv4.conf.all.rp_filter"]="1"
    ["net.ipv4.conf.all.accept_redirects"]="0"
    ["net.ipv4.conf.all.accept_source_route"]="0"
    ["net.ipv4.tcp_syncookies"]="1"
    ["kernel.dmesg_restrict"]="1"
    ["kernel.kptr_restrict"]="2"
    ["fs.suid_dumpable"]="0"
  )
  for key in "${!SYSCTL_CHECKS[@]}"; do
    local expected="${SYSCTL_CHECKS[$key]}"
    local current; current=$(sysctl -n "$key" 2>/dev/null)
    if [[ "$current" == "$expected" ]]; then
      check_ok "$key = $current"
    else
      warn "$key = ${current:-'no encontrado'} (recomendado: $expected)"
    fi
  done

  # lynis
  if command -v lynis &>/dev/null; then
    info "Ejecutando lynis (auditoria completa)..."
    local lynis_score; lynis_score=$(lynis audit system --quick --quiet --no-colors 2>/dev/null | grep "Hardening index" | awk '{print $NF}')
    if [[ -n "$lynis_score" ]]; then
      detail "Lynis Hardening Index: $lynis_score / 100"
      [[ "${lynis_score//[!0-9]/}" -lt 50 ]] && alert "Hardening Score muy bajo ($lynis_score). Revisar recomendaciones de lynis."
    fi
  else
    warn "lynis no instalado — herramienta recomendada para auditoria completa."
  fi
}

# ══════════════════════════════════════════════════════════════════════════════
# RESUMEN FINAL
# ══════════════════════════════════════════════════════════════════════════════
print_summary() {
  title "RESUMEN FINAL DE AUDITORIA"

  log ""
  log "${BOLD}  +------------------------------------------+"
  log "  |        RESULTADOS DE LA AUDITORIA       |"
  log "  +------------------------------------------+"
  printf "${BOLD}  | %-34s %4s |\n${RESET}" "Modulos ejecutados:"  "10"
  printf "  | ${RED}%-34s %4s${RESET}${BOLD} |\n" "Alertas criticas:"    "$ALERTS"
  printf "  | ${YELLOW}%-34s %4s${RESET}${BOLD} |\n" "Avisos:"              "$WARNINGS"
  if [[ ${#INSTALL_LOG[@]} -gt 0 ]]; then
    printf "  | ${CYAN}%-34s %4s${RESET}${BOLD} |\n" "Herramientas instaladas:" "${#INSTALL_LOG[@]}"
  fi
  log "${BOLD}  +------------------------------------------+${RESET}"
  log ""

  if [[ $ALERTS -eq 0 && $WARNINGS -eq 0 ]]; then
    log "${GREEN}${BOLD}  [OK] SISTEMA SEGURO — Sin problemas detectados.${RESET}"
  elif [[ $ALERTS -eq 0 ]]; then
    log "${YELLOW}${BOLD}  [!]  ATENCION RECOMENDADA — $WARNINGS aviso(s) menores.${RESET}"
  elif [[ $ALERTS -le 3 ]]; then
    log "${YELLOW}${BOLD}  [!!] RIESGO MODERADO — $ALERTS alerta(s) criticas.${RESET}"
  else
    log "${RED}${BOLD}  [!!] SISTEMA EN RIESGO ALTO — $ALERTS alertas criticas.${RESET}"
    log "${RED}${BOLD}       Investiga y actua INMEDIATAMENTE.${RESET}"
  fi

  if [[ ${#INSTALL_LOG[@]} -gt 0 ]]; then
    log "\n${CYAN}  Herramientas instaladas en esta sesion:${RESET}"
    for tool in "${INSTALL_LOG[@]}"; do detail "$tool"; done
  fi

  if [[ ${#MODULE_ERRORS[@]} -gt 0 ]]; then
    log "\n${YELLOW}  Modulos con errores:${RESET}"
    for e in "${MODULE_ERRORS[@]}"; do detail "$e"; done
  fi

  log ""
  log "${CYAN}${BOLD}  RECOMENDACIONES:${RESET}"
  log "   1. Mantener actualizado:    apt upgrade -y"
  log "   2. Activar fail2ban:        systemctl enable --now fail2ban"
  log "   3. Activar firewall:        ufw enable && ufw default deny incoming"
  log "   4. Solo claves SSH:         PasswordAuthentication no (en sshd_config)"
  log "   5. Actualizar ClamAV:       freshclam"
  log "   6. Auditoria con lynis:     lynis audit system"
  log "   7. Revision de logs:        journalctl -xe | less"
  log "   8. Deteccion de cambios:    apt install aide && aideinit"
  log ""

  if [[ "$SAVE_REPORT" == true ]]; then
    printf "%b" "$REPORT_BUFFER" > "$REPORT_FILE"
    log "${GREEN}${BOLD}  [*] Reporte guardado: $REPORT_FILE${RESET}"
  fi

  log "${CYAN}  Auditoria completada: $(date '+%Y-%m-%d %H:%M:%S')${RESET}\n"
}

# ══════════════════════════════════════════════════════════════════════════════
# MAIN — ejecutar todos los modulos con captura de errores
# ══════════════════════════════════════════════════════════════════════════════
main() {
  check_root
  detect_pkg_manager
  banner
  preflight

  local modules=(scan_ports scan_processes scan_users scan_files scan_ssh
                 scan_firewall scan_updates scan_integrity scan_malware scan_hardening)

  for module in "${modules[@]}"; do
    # Usamos subshell con pipefail desactivado para capturar errores reales
    # sin que falsos pipe-failures marquen el modulo como fallido
    (set +o pipefail; $module) 2>/tmp/_sec_err_$$
    local exit_code=$?
    if [[ $exit_code -ne 0 ]]; then
      local emsg; emsg=$(grep -v "^$" /tmp/_sec_err_$$ 2>/dev/null | grep -iv "warning\|find:" | head -2)
      [[ -n "$emsg" ]] && err_skip "$module: $emsg"
    fi
    rm -f /tmp/_sec_err_$$
  done

  print_summary
}

main "$@"
