<div align="center">

```
███████╗██╗  ██╗██╗███████╗██╗     ██████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗
██╔════╝██║  ██║██║██╔════╝██║     ██╔══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║
███████╗███████║██║█████╗  ██║     ██║  ██║███████╗██║     ███████║██╔██╗ ██║
╚════██║██╔══██║██║██╔══╝  ██║     ██║  ██║╚════██║██║     ██╔══██║██║╚██╗██║
███████║██║  ██║██║███████╗███████╗██████╔╝███████║╚██████╗██║  ██║██║ ╚████║
╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝╚═════╝ ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
```

**Linux Security Auditor — Auto-Install · 10 Módulos · Zero Dependencies**

[![Shell](https://img.shields.io/badge/shell-bash-1f425f?logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![Platform](https://img.shields.io/badge/platform-Linux-orange?logo=linux&logoColor=white)](https://kernel.org/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Version](https://img.shields.io/badge/version-2.0-blue)](https://github.com/tuusuario/ShieldScan/releases)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)](https://github.com/tuusuario/ShieldScan/pulls)
[![ShellCheck](https://img.shields.io/badge/shellcheck-passing-success)](https://www.shellcheck.net/)

*Una sola línea. Auditoría completa. Sin excusas.*

</div>

---

## ¿Qué es ShieldScan?

**ShieldScan** es una herramienta de auditoría de seguridad para sistemas Linux escrita en Bash puro. Detecta vulnerabilidades, procesos maliciosos, configuraciones inseguras, rootkits, puertos peligrosos y más — **sin necesidad de instalar nada manualmente**: el propio script instala las dependencias que faltan.

Diseñado para administradores de sistemas, pentesters, estudiantes de ciberseguridad y cualquiera que quiera saber qué tan seguro está su Linux.

---

## 📸 Screenshots

> Capturas reales de ShieldScan v2.0 corriendo en Ubuntu 24.04 LTS · Kernel 6.8.0-101-generic

<div align="center">

<table>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/captura1.png" width="100%"/><br/>
      <sub><b>Módulos 2–3:</b> Detección de procesos ocultos, sesiones activas,<br/>usuarios con UID 0 y grupos con escalada de privilegios (docker)</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/captura3.png" width="100%"/><br/>
      <sub><b>Módulo 4:</b> Escaneo completo de archivos SUID/SGID no estándar,<br/>ejecutables en /tmp y análisis de permisos críticos</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="screenshots/captura4.png" width="100%"/><br/>
      <sub><b>Módulos 7–8:</b> ClamAV instalado automáticamente, verificación<br/>de integridad de binarios críticos y symlinks inesperados</sub>
    </td>
    <td align="center" width="50%">
      <img src="screenshots/captura2.png" width="100%"/><br/>
      <sub><b>Módulos 8–9:</b> Verificación de ld.so.preload, módulos del kernel,<br/>búsqueda de shells inversas y escaneo de malware con ClamAV</sub>
    </td>
  </tr>
</table>

</div>

---

## ✨ Características

- 🔧 **Auto-instalación** de todas las dependencias (`clamav`, `rkhunter`, `chkrootkit`, `fail2ban`, `lynis`, `nmap`, `lsof`, `unhide`, `auditd`, y más)
- 🛡️ **10 módulos independientes** — si uno falla, los demás continúan
- 🎯 **Captura de errores por módulo** — nunca un crash total
- 📄 **Reporte exportable** en `.txt` con timestamp
- 🎨 **Salida con colores** y niveles de alerta: `[!] ALERTA`, `[~] AVISO`, `[✓] OK`
- 🐧 Compatible con **Debian, Ubuntu, RHEL, CentOS, Fedora, Arch, openSUSE**

---

## 📦 Módulos

| # | Módulo | Qué detecta |
|---|--------|-------------|
| 0 | **Pre-vuelo** | Instala automáticamente las herramientas faltantes |
| 1 | **Puertos abiertos** | Puertos peligrosos, conexiones activas, tabla ARP |
| 2 | **Procesos sospechosos** | Malware conocido, mineros, backdoors, procesos ocultos |
| 3 | **Usuarios y privilegios** | UIDs 0 duplicados, cuentas sin contraseña, fuerza bruta SSH |
| 4 | **Archivos y CRON** | SUID/SGID, ejecutables en /tmp, cron maliciosos, troyanos |
| 5 | **Configuración SSH** | PermitRootLogin, claves, fail2ban, permisos de .ssh |
| 6 | **Firewall** | iptables, UFW, firewalld, IP Forwarding |
| 7 | **Actualizaciones** | Paquetes pendientes, parches de seguridad, versión del kernel |
| 8 | **Integridad de binarios** | debsums, rpm -Va, symlinks, ld.so.preload, módulos del kernel |
| 9 | **Malware y Rootkits** | ClamAV, chkrootkit, rkhunter, shells inversas, .so inyectados |
| 10 | **Hardening** | SELinux, AppArmor, auditd, 8 parámetros sysctl, lynis score |

---

## 🚀 Uso rápido

```bash
# Clonar el repositorio
git clone https://github.com/tuusuario/ShieldScan.git
cd ShieldScan

# Dar permisos y ejecutar
chmod +x shieldscan.sh
sudo bash shieldscan.sh
```

> ⚠️ Se recomienda ejecutar con `sudo` para acceso completo a todos los módulos.

---

## ⚙️ Opciones

```
sudo bash shieldscan.sh [opciones]

  -f    Escaneo completo (activa nmap, análisis más profundo)
  -o    Guardar reporte en archivo  →  security_report_YYYYMMDD_HHMMSS.txt
  -q    Modo silencioso (solo muestra alertas críticas)
  -s    Omitir instalación automática de dependencias
```

### Ejemplos

```bash
# Auditoría básica
sudo bash shieldscan.sh

# Escaneo completo con reporte guardado
sudo bash shieldscan.sh -f -o

# Solo alertas críticas + reporte
sudo bash shieldscan.sh -q -o

# Sin instalar nada nuevo
sudo bash shieldscan.sh -s
```

---

## 📋 Ejemplo de salida

```
  +==================================================+
  |   SECURITY AUDITOR v2.0   [Shield Linux]  🛡️    |
  |   Auto-Install + 10 Modulos + Error Handling    |
  +==================================================+

  Host:          mi-servidor
  OS:            Ubuntu 24.04 LTS
  Kernel:        6.8.0-101-generic
  Usuario:       root (EUID=0)
  Fecha:         2026-02-27 17:28:03
  Pkg Mgr:       apt

╔══════════════════════════════════════════════╗
  MODULO 3: USUARIOS Y PRIVILEGIOS
╚══════════════════════════════════════════════╝
[*] Cuentas con UID 0 (root):
[v] Solo 'root' tiene UID 0.
[*] Miembros de grupos privilegiados:
    | Grupo 'sudo': spkide
[~] AVISO:  Grupo 'docker' permite escalada de privilegios! Miembros: spkide

╔══════════════════════════════════════════════╗
  MODULO 9: DETECCION DE MALWARE Y ROOTKITS
╚══════════════════════════════════════════════╝
[*] Buscando shells inversas en memoria...
[v] Sin shells inversas activas.
[*] ClamAV: escaneando /tmp, /var/tmp, /dev/shm, /home, /root...
[v] ClamAV: sin amenazas.
[v] /etc/ld.so.preload no existe — OK.
[v] Sin modulos del kernel sospechosos.

  +------------------------------------------+
  |        RESULTADOS DE LA AUDITORIA        |
  +------------------------------------------+
  | Modulos ejecutados:                  10  |
  | Alertas criticas:                     0  |
  | Avisos:                              12  |
  +------------------------------------------+

  [~] ATENCION RECOMENDADA — 12 aviso(s) menores.
```

---

## 🔧 Dependencias

ShieldScan instala automáticamente lo que falta. Estas son las herramientas que usa:

| Herramienta | Para qué | Auto-instala |
|-------------|----------|:---:|
| `ss` / `netstat` | Escaneo de puertos | ✅ |
| `nmap` | Escaneo profundo (modo -f) | ✅ |
| `lsof` | Conexiones por proceso | ✅ |
| `clamav` + `freshclam` | Antivirus + firmas actualizadas | ✅ |
| `chkrootkit` | Detección de rootkits | ✅ |
| `rkhunter` | Detección de rootkits | ✅ |
| `fail2ban` | Protección SSH brute-force | ✅ |
| `lynis` | Auditoría de hardening | ✅ |
| `unhide` | Procesos ocultos | ✅ |
| `auditd` | Sistema de auditoría del kernel | ✅ |
| `debsums` / `rpm` | Integridad de paquetes | ✅ |

---

## 🐧 Compatibilidad

| Distro | Gestor | Soporte |
|--------|--------|:-------:|
| Ubuntu / Debian | `apt` | ✅ Completo |
| RHEL / CentOS / Rocky | `yum` | ✅ Completo |
| Fedora | `dnf` | ✅ Completo |
| Arch Linux / Manjaro | `pacman` | ✅ Completo |
| openSUSE | `zypper` | ✅ Completo |
| Alpine Linux | `apk` | ⚠️ Parcial |

---

## 🔒 Buenas prácticas post-auditoría

Si ShieldScan detecta problemas, estas son las acciones más comunes:

```bash
# 1. Actualizar el sistema
sudo apt upgrade -y

# 2. Activar y configurar firewall
sudo ufw enable
sudo ufw default deny incoming
sudo ufw allow ssh

# 3. Instalar y activar fail2ban
sudo apt install fail2ban
sudo systemctl enable --now fail2ban

# 4. Deshabilitar login SSH por contraseña
sudo sed -i 's/^PasswordAuthentication yes/PasswordAuthentication no/' /etc/ssh/sshd_config
sudo systemctl restart sshd

# 5. Actualizar firmas de ClamAV
sudo freshclam

# 6. Ejecutar lynis para recomendaciones detalladas
sudo lynis audit system
```

---

## 📁 Estructura del proyecto

```
ShieldScan/
├── shieldscan.sh          # Script principal
├── README.md              # Este archivo
├── LICENSE                # Licencia MIT
├── screenshots/           # Capturas de pantalla reales
│   ├── captura1.png       # Módulos 2-3: Procesos y usuarios
│   ├── captura2.png       # Módulos 8-9: Integridad y malware
│   ├── captura3.png       # Módulo 4: SUID/SGID y archivos
│   └── captura4.png       # Módulos 7-8: Updates e integridad
└── .github/
    └── workflows/
        └── shellcheck.yml # CI — validación de sintaxis Bash
```

---

## 🤝 Contribuir

Las contribuciones son bienvenidas. Para contribuir:

1. Haz un fork del repositorio
2. Crea tu rama: `git checkout -b feature/nuevo-modulo`
3. Commit tus cambios: `git commit -m 'Add: módulo de auditoría de Docker'`
4. Push a la rama: `git push origin feature/nuevo-modulo`
5. Abre un Pull Request

### Ideas para nuevos módulos
- [ ] Módulo 11: Auditoría de contenedores Docker/Podman
- [ ] Módulo 12: Análisis de logs en tiempo real
- [ ] Módulo 13: Detección de CVEs en paquetes instalados
- [ ] Soporte completo para Alpine Linux (`apk`)
- [ ] Modo de monitoreo continuo con alertas
- [ ] Output en formato JSON para integración con SIEM

---

## ⚖️ Aviso legal

> ShieldScan es una herramienta de **auditoría defensiva** para uso en sistemas propios o con autorización explícita del propietario. El uso de esta herramienta en sistemas sin autorización puede ser ilegal. Los autores no se responsabilizan del uso indebido.

---

## 📄 Licencia

Distribuido bajo la licencia **MIT**. Ver [`LICENSE`](LICENSE) para más detalles.

---

<div align="center">

Hecho con 🛡️ para la comunidad de seguridad Linux

**[⬆ Volver arriba](#)**

</div>
