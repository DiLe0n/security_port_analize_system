#!/usr/bin/env python3
"""
Port Scanner con detección de vulnerabilidades y acceso
Escanea puertos, detecta versiones, prueba credenciales por defecto
y verifica servicios sin autenticación.

Requiere: pip install python-nmap
          Nmap instalado: choco install nmap -y
Opcional: pip install paramiko  (para pruebas SSH)
"""

import sys
import socket
import argparse
import ftplib
import http.client
import base64
import threading
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import nmap
    NMAP_AVAILABLE = True
except ImportError:
    NMAP_AVAILABLE = False

try:
    import paramiko
    PARAMIKO_AVAILABLE = True
except ImportError:
    PARAMIKO_AVAILABLE = False


# ──────────────────────────────────────────────────────────────
# Puertos objetivo
# ──────────────────────────────────────────────────────────────
COMMON_PORTS = {
    21: "FTP",        22: "SSH",        23: "Telnet",
    25: "SMTP",       53: "DNS",        67: "DHCP",
    80: "HTTP",       110: "POP3",      111: "RPC",
    135: "MSRPC",     137: "NetBIOS",   138: "NetBIOS",
    139: "NetBIOS-SSN", 143: "IMAP",   161: "SNMP",
    389: "LDAP",      443: "HTTPS",     445: "SMB",
    465: "SMTPS",     636: "LDAPS",     993: "IMAPS",
    995: "POP3S",     1433: "MSSQL",    1521: "Oracle",
    2049: "NFS",      3000: "Dev",      3306: "MySQL",
    3389: "RDP",      4443: "HTTPS-Alt",5432: "PostgreSQL",
    5900: "VNC",      5985: "WinRM",    5986: "WinRM-S",
    6379: "Redis",    6443: "K8s",      8060: "Roku-ECP",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt",8888: "HTTP-Dev",
    9090: "Prometheus",9200: "Elasticsearch",
    9443: "HTTPS-Alt",10000: "Webmin",  27017: "MongoDB",
}

# ──────────────────────────────────────────────────────────────
# Credenciales por defecto por servicio
# ──────────────────────────────────────────────────────────────
DEFAULT_CREDS = {
    "ftp": [
        ("anonymous", "anonymous"), ("anonymous", ""),
        ("admin", "admin"), ("admin", ""), ("ftp", "ftp"),
        ("root", "root"), ("user", "user"),
    ],
    "ssh": [
        ("admin", "admin"), ("root", "root"), ("root", ""),
        ("admin", ""), ("user", "user"), ("pi", "raspberry"),
        ("admin", "1234"), ("admin", "12345"), ("root", "toor"),
        ("ubnt", "ubnt"), ("cisco", "cisco"), ("admin", "password"),
    ],
    "telnet": [
        ("admin", "admin"), ("root", "root"), ("admin", ""),
        ("root", ""), ("user", "user"), ("admin", "1234"),
        ("guest", "guest"), ("support", "support"),
    ],
    "http": [
        ("admin", "admin"), ("admin", ""), ("admin", "password"),
        ("admin", "1234"), ("root", "root"), ("user", "user"),
        ("admin", "admin123"), ("administrator", "administrator"),
    ],
}

# ──────────────────────────────────────────────────────────────
# Base de CVEs conocidos por servicio/versión (estática)
# ──────────────────────────────────────────────────────────────
CVE_DB = {
    "vsftpd 2.3.4":   [("CVE-2011-2523", "CRITICO", "Backdoor en vsftpd 2.3.4 — shell en puerto 6200")],
    "openssh 7.2":    [("CVE-2016-6515", "ALTO",    "DoS por contraseñas largas en autenticación")],
    "openssh 7.7":    [("CVE-2018-15473","MEDIO",   "Enumeración de usuarios válidos")],
    "smb":            [("CVE-2017-0144", "CRITICO", "EternalBlue — ejecución remota sin auth (MS17-010)"),
                       ("CVE-2020-0796", "CRITICO", "SMBGhost — RCE en SMBv3 (Windows 10)")],
    "rdp":            [("CVE-2019-0708", "CRITICO", "BlueKeep — RCE sin autenticación en RDP"),
                       ("CVE-2019-1182", "CRITICO", "DejaBlue — RCE en RDP Windows 10")],
    "http":           [("CVE-2021-41773","CRITICO", "Path traversal en Apache 2.4.49"),
                       ("CVE-2021-42013","CRITICO", "RCE en Apache 2.4.49-2.4.50")],
    "telnet":         [("CVE-GENERIC",   "CRITICO", "Protocolo sin cifrado — credenciales expuestas en texto plano")],
    "vnc":            [("CVE-2006-2369", "CRITICO", "VNC sin autenticación — acceso directo al escritorio")],
    "redis":          [("CVE-2022-0543", "CRITICO", "Escape de sandbox Lua en Redis — RCE"),
                       ("CVE-GENERIC",   "ALTO",    "Redis sin contraseña — acceso total a la base de datos")],
    "mongodb":        [("CVE-GENERIC",   "ALTO",    "MongoDB sin auth — lectura/escritura de todas las colecciones")],
    "elasticsearch":  [("CVE-2015-1427", "CRITICO", "Groovy sandbox escape — RCE"),
                       ("CVE-GENERIC",   "ALTO",    "Elasticsearch sin auth — acceso total a índices")],
    "webmin":         [("CVE-2019-15107","CRITICO", "RCE sin autenticación en Webmin <= 1.920")],
}

RISK_COLORS = {
    "CRITICO": "\033[91m",
    "ALTO":    "\033[31m",
    "MEDIO":   "\033[33m",
    "BAJO":    "\033[32m",
    "INFO":    "\033[36m",
    "RESET":   "\033[0m",
}

def color(text, level):
    try:
        return f"{RISK_COLORS.get(level, '')}{text}{RISK_COLORS['RESET']}"
    except Exception:
        return text


# ──────────────────────────────────────────────────────────────
# Banner grabbing
# ──────────────────────────────────────────────────────────────
def grab_banner(ip, port, timeout=3):
    """Intenta obtener el banner del servicio para identificar versión."""
    try:
        s = socket.socket()
        s.settimeout(timeout)
        s.connect((ip, port))
        # Algunos servicios envían banner al conectar
        try:
            banner = s.recv(1024).decode(errors="ignore").strip()
        except Exception:
            banner = ""
        # HTTP necesita una petición
        if not banner and port in (80, 8080, 8443, 8888, 443):
            s.send(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
            try:
                banner = s.recv(1024).decode(errors="ignore").strip()
            except Exception:
                pass
        s.close()
        return banner[:300] if banner else None
    except Exception:
        return None


# ──────────────────────────────────────────────────────────────
# Checks de acceso sin autenticación
# ──────────────────────────────────────────────────────────────
def check_ftp_anonymous(ip, port=21):
    """Verifica si FTP acepta login anónimo."""
    try:
        ftp = ftplib.FTP()
        ftp.connect(ip, port, timeout=5)
        ftp.login("anonymous", "anonymous@test.com")
        files = ftp.nlst()[:5]
        ftp.quit()
        return True, f"Login anónimo exitoso. Archivos: {files}"
    except ftplib.error_perm:
        return False, "Login anónimo rechazado"
    except Exception as e:
        return False, str(e)


def check_redis_noauth(ip, port=6379):
    """Verifica si Redis acepta conexiones sin contraseña."""
    try:
        s = socket.socket()
        s.settimeout(5)
        s.connect((ip, port))
        s.send(b"PING\r\n")
        resp = s.recv(128).decode(errors="ignore")
        s.close()
        if "+PONG" in resp:
            return True, "Redis acepta conexiones SIN contraseña — acceso total"
        if "NOAUTH" in resp or "AUTH" in resp:
            return False, "Redis requiere autenticación"
        return False, f"Respuesta inesperada: {resp[:50]}"
    except Exception as e:
        return False, str(e)


def check_mongodb_noauth(ip, port=27017):
    """Verifica si MongoDB acepta conexiones sin autenticación."""
    try:
        s = socket.socket()
        s.settimeout(5)
        s.connect((ip, port))
        # isMaster command en wire protocol
        msg = bytes.fromhex(
            "3a0000000000000000000000d40700000000000061646d696e2e"
            "24636d640000000000ffffffff130000001069734d617374657200010000000000"
        )
        s.send(msg)
        resp = s.recv(128)
        s.close()
        if resp and len(resp) > 10:
            return True, "MongoDB acepta conexiones SIN autenticación"
        return False, "No se pudo confirmar"
    except Exception as e:
        return False, str(e)


def check_elasticsearch_noauth(ip, port=9200):
    """Verifica si Elasticsearch responde sin autenticación."""
    try:
        conn = http.client.HTTPConnection(ip, port, timeout=5)
        conn.request("GET", "/")
        resp = conn.getresponse()
        body = resp.read(200).decode(errors="ignore")
        conn.close()
        if resp.status == 200 and "cluster_name" in body:
            return True, f"Elasticsearch sin auth — status {resp.status}"
        if resp.status == 401:
            return False, "Elasticsearch requiere autenticación (401)"
        return False, f"Status: {resp.status}"
    except Exception as e:
        return False, str(e)


def check_http_admin_panels(ip, port=80):
    """Busca paneles de administración en rutas conocidas."""
    paths = [
        "/admin", "/admin/", "/manager/html", "/phpmyadmin",
        "/wp-admin", "/login", "/console", "/setup",
        "/dashboard", "/webadmin", "/system", "/config",
    ]
    found = []
    proto = "https" if port in (443, 8443) else "http"
    for path in paths:
        try:
            if port in (443, 8443):
                import ssl
                conn = http.client.HTTPSConnection(
                    ip, port, timeout=3,
                    context=ssl._create_unverified_context()
                )
            else:
                conn = http.client.HTTPConnection(ip, port, timeout=3)
            conn.request("GET", path)
            resp = conn.getresponse()
            conn.close()
            if resp.status in (200, 301, 302, 403):
                found.append(f"{path} [{resp.status}]")
        except Exception:
            pass
    return found


# ──────────────────────────────────────────────────────────────
# Prueba de credenciales por defecto
# ──────────────────────────────────────────────────────────────
def test_ftp_creds(ip, port, creds):
    """Prueba lista de credenciales en FTP."""
    hits = []
    for user, passwd in creds:
        try:
            ftp = ftplib.FTP()
            ftp.connect(ip, port, timeout=4)
            ftp.login(user, passwd)
            ftp.quit()
            hits.append((user, passwd))
        except ftplib.error_perm:
            pass
        except Exception:
            break  # Servidor no disponible
    return hits


def test_ssh_creds(ip, port, creds):
    """Prueba credenciales en SSH (requiere paramiko)."""
    if not PARAMIKO_AVAILABLE:
        return [], "Instala paramiko: pip install paramiko"
    hits = []
    for user, passwd in creds:
        try:
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            client.connect(ip, port=port, username=user, password=passwd,
                           timeout=4, banner_timeout=4, auth_timeout=4,
                           allow_agent=False, look_for_keys=False)
            client.close()
            hits.append((user, passwd))
            break  # Con uno basta
        except paramiko.AuthenticationException:
            pass
        except Exception:
            break
    return hits, None


def test_telnet_creds(ip, port, creds):
    """Prueba credenciales en Telnet manualmente."""
    hits = []
    for user, passwd in creds:
        try:
            s = socket.socket()
            s.settimeout(5)
            s.connect((ip, port))
            data = b""
            deadline = __import__("time").time() + 4
            while __import__("time").time() < deadline:
                try:
                    chunk = s.recv(256)
                    if not chunk:
                        break
                    data += chunk
                    low = data.lower()
                    if b"login" in low or b"user" in low or b"name" in low:
                        s.send((user + "\r\n").encode())
                        __import__("time").sleep(0.8)
                    elif b"password" in low or b"passwd" in low:
                        s.send((passwd + "\r\n").encode())
                        __import__("time").sleep(0.8)
                    elif b"$" in data or b"#" in data or b">" in data:
                        hits.append((user, passwd))
                        break
                except socket.timeout:
                    break
            s.close()
            if hits:
                break
        except Exception:
            break
    return hits


def test_http_basic_auth(ip, port, creds, path="/"):
    """Prueba credenciales en HTTP Basic Auth."""
    hits = []
    for user, passwd in creds:
        try:
            token = base64.b64encode(f"{user}:{passwd}".encode()).decode()
            if port in (443, 8443):
                import ssl
                conn = http.client.HTTPSConnection(
                    ip, port, timeout=4,
                    context=ssl._create_unverified_context()
                )
            else:
                conn = http.client.HTTPConnection(ip, port, timeout=4)
            conn.request("GET", path, headers={"Authorization": f"Basic {token}"})
            resp = conn.getresponse()
            conn.close()
            if resp.status not in (401, 403):
                hits.append((user, passwd))
                break
        except Exception:
            break
    return hits


# ──────────────────────────────────────────────────────────────
# Análisis de CVEs por banner/servicio
# ──────────────────────────────────────────────────────────────
def match_cves(service_name, banner, port):
    """Busca CVEs conocidos basándose en el nombre del servicio y banner."""
    cves = []
    check_keys = [service_name.lower()] if service_name else []
    if banner:
        banner_low = banner.lower()
        for key in CVE_DB:
            if key in banner_low:
                cves.extend(CVE_DB[key])
    for key in check_keys:
        for db_key in CVE_DB:
            if db_key in key or key in db_key:
                for cve in CVE_DB[db_key]:
                    if cve not in cves:
                        cves.append(cve)
    # Por número de puerto
    port_service_map = {445: "smb", 3389: "rdp", 23: "telnet",
                        5900: "vnc", 6379: "redis", 27017: "mongodb",
                        9200: "elasticsearch", 10000: "webmin"}
    if port in port_service_map:
        key = port_service_map[port]
        for cve in CVE_DB.get(key, []):
            if cve not in cves:
                cves.append(cve)
    return cves


# ──────────────────────────────────────────────────────────────
# Motor principal de análisis por puerto
# ──────────────────────────────────────────────────────────────
def analyze_port(ip, port, service_name):
    """Ejecuta todos los checks relevantes para un puerto abierto."""
    results = []

    # 1. Banner
    banner = grab_banner(ip, port)
    if banner:
        results.append(("INFO", f"Banner: {banner[:120]}"))

    # 2. CVEs por versión/servicio
    cves = match_cves(service_name, banner, port)
    for cve_id, severity, desc in cves:
        results.append((severity, f"{cve_id}: {desc}"))

    # 3. Checks sin autenticación
    if port == 21 or service_name == "ftp":
        ok, msg = check_ftp_anonymous(ip, port)
        if ok:
            results.append(("CRITICO", f"FTP ANÓNIMO HABILITADO: {msg}"))
        # Probar credenciales por defecto
        hits = test_ftp_creds(ip, port, DEFAULT_CREDS["ftp"])
        for u, p in hits:
            results.append(("CRITICO", f"Credencial FTP válida: {u}:{p}"))

    elif port == 22 or service_name == "ssh":
        hits, err = test_ssh_creds(ip, port, DEFAULT_CREDS["ssh"])
        if hits:
            for u, p in hits:
                results.append(("CRITICO", f"Credencial SSH válida: {u}:{p}"))
        elif err:
            results.append(("INFO", err))

    elif port == 23 or service_name == "telnet":
        results.append(("CRITICO", "Telnet está ABIERTO — protocolo sin cifrado"))
        hits = test_telnet_creds(ip, port, DEFAULT_CREDS["telnet"])
        for u, p in hits:
            results.append(("CRITICO", f"Credencial Telnet válida: {u}:{p}"))

    elif port in (80, 8080, 8443, 8888, 443) or service_name in ("http", "https"):
        panels = check_http_admin_panels(ip, port)
        if panels:
            results.append(("MEDIO", f"Paneles admin encontrados: {', '.join(panels)}"))
        hits = test_http_basic_auth(ip, port, DEFAULT_CREDS["http"])
        for u, p in hits:
            results.append(("ALTO", f"HTTP Basic Auth con credencial por defecto: {u}:{p}"))

    elif port == 6379 or service_name == "redis":
        ok, msg = check_redis_noauth(ip, port)
        if ok:
            results.append(("CRITICO", f"REDIS SIN CONTRASEÑA: {msg}"))

    elif port == 27017 or service_name == "mongodb":
        ok, msg = check_mongodb_noauth(ip, port)
        if ok:
            results.append(("CRITICO", f"MONGODB SIN AUTH: {msg}"))

    elif port == 9200 or service_name == "elasticsearch":
        ok, msg = check_elasticsearch_noauth(ip, port)
        if ok:
            results.append(("CRITICO", f"ELASTICSEARCH SIN AUTH: {msg}"))

    elif port in (139, 445) or service_name == "smb":
        results.append(("ALTO", "SMB expuesto — verificar MS17-010 (EternalBlue) con: nmap --script smb-vuln-ms17-010"))

    elif port == 3389 or service_name == "rdp":
        results.append(("ALTO", "RDP expuesto — verificar BlueKeep con: nmap --script rdp-vuln-ms12-020"))

    elif port == 5900 or service_name == "vnc":
        # VNC sin contraseña
        try:
            s = socket.socket()
            s.settimeout(4)
            s.connect((ip, port))
            banner_vnc = s.recv(64).decode(errors="ignore")
            s.close()
            results.append(("INFO", f"VNC banner: {banner_vnc.strip()}"))
            if "RFB" in banner_vnc:
                results.append(("MEDIO", "VNC accesible — verificar si tiene contraseña con un cliente VNC"))
        except Exception:
            pass

    return results


# ──────────────────────────────────────────────────────────────
# Escaneo TCP con análisis de vulnerabilidades
# ──────────────────────────────────────────────────────────────
def socket_scan_with_analysis(target, ports_list, timeout=1.0):
    """Escaneo TCP paralelo con análisis de vulnerabilidades por puerto."""
    print(f"[*] Escaneando {len(ports_list)} puertos...\n")

    open_ports = []

    def _check(port):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            if s.connect_ex((target, port)) == 0:
                s.close()
                return port
            s.close()
        except Exception:
            pass
        return None

    with ThreadPoolExecutor(max_workers=200) as ex:
        futures = {ex.submit(_check, p): p for p in ports_list}
        for f in as_completed(futures):
            port = f.result()
            if port is not None:
                service = COMMON_PORTS.get(port, "desconocido")
                open_ports.append((port, service))
                print(f"  [+] {port:<6} ABIERTO   {service}")

    return sorted(open_ports)


# ──────────────────────────────────────────────────────────────
# Nmap scan
# ──────────────────────────────────────────────────────────────
def nmap_scan(target, ports, aggressive=False):
    try:
        nm = nmap.PortScanner()
    except nmap.PortScannerError:
        print("[!] Nmap no instalado — usa: choco install nmap -y")
        return None

    port_range = ports if ports else "1-10000"
    base_args = "-sV --script=vuln,banner"
    if aggressive:
        base_args += " -O -A"

    print(f"[*] Nmap args  : {base_args}")
    print(f"[*] Puertos    : {port_range}")
    print("[*] Esto puede tardar varios minutos...\n")

    try:
        nm.scan(hosts=target, ports=port_range, arguments=base_args)
    except nmap.PortScannerError as e:
        print(f"[!] Error Nmap: {e}")
        return None
    return nm


def parse_nmap_results(nm, target):
    if target not in nm.all_hosts():
        print(f"[-] Host no respondió.")
        return [], []

    host_info = nm[target]
    print(f"[*] Estado     : {host_info.state().upper()}")

    if host_info.get("osmatch"):
        os = host_info["osmatch"][0]
        print(f"[*] OS         : {os['name']} ({os['accuracy']}%)")

    hostnames = host_info.hostnames()
    if hostnames and hostnames[0]["name"]:
        print(f"[*] Hostname   : {hostnames[0]['name']}")

    print()
    print("=" * 72)
    print(f"  {'PUERTO':<10} {'ESTADO':<8} {'SERVICIO':<16} {'VERSION'}")
    print("=" * 72)

    open_ports = []
    nmap_findings = []

    for proto in host_info.all_protocols():
        for port in sorted(host_info[proto].keys()):
            pi = host_info[proto][port]
            state = pi["state"]
            service = pi.get("name", "?")
            version = f"{pi.get('product','')} {pi.get('version','')}".strip()
            c = "INFO" if state == "open" else "RESET"
            print(f"  {proto}/{port:<7} {color(state, c):<8} {service:<16} {version}")

            if state == "open":
                open_ports.append((port, service))
                for script_name, output in pi.get("script", {}).items():
                    if output.strip():
                        nmap_findings.append((port, service, "ALTO", f"[{script_name}] {output.strip()[:200]}"))

    print("=" * 72)
    return open_ports, nmap_findings


# ──────────────────────────────────────────────────────────────
# Reporte final
# ──────────────────────────────────────────────────────────────
def run_vuln_analysis(target, open_ports):
    """Corre el análisis de vulnerabilidades en todos los puertos abiertos."""
    print("\n[*] Analizando servicios: credenciales, banners, CVEs...\n")
    all_findings = []

    for port, service in open_ports:
        print(f"  [~] Analizando puerto {port} ({service})...")
        results = analyze_port(target, port, service)
        for severity, desc in results:
            all_findings.append((port, service, severity, desc))

    return all_findings


def print_report(findings, nmap_extra=None):
    """Imprime el reporte final ordenado por severidad."""
    combined = list(findings)
    if nmap_extra:
        combined.extend(nmap_extra)

    if not combined:
        print(color("\n[+] No se detectaron vulnerabilidades.", "BAJO"))
        return

    priority = {"CRITICO": 0, "ALTO": 1, "MEDIO": 2, "BAJO": 3, "INFO": 4}
    combined.sort(key=lambda x: priority.get(x[2], 5))

    # Separar críticos/altos del resto
    critical = [(p, s, r, d) for p, s, r, d in combined if r in ("CRITICO", "ALTO")]
    others   = [(p, s, r, d) for p, s, r, d in combined if r not in ("CRITICO", "ALTO")]

    print("\n" + "=" * 72)
    print("                  REPORTE DE VULNERABILIDADES")
    print("=" * 72)

    if critical:
        print(color(f"\n  [{len(critical)} VULNERABILIDAD(ES) CRITICA/ALTA ENCONTRADA(S)]\n", "CRITICO"))

    for port, service, risk, desc in combined:
        label = color(f"  [{risk}]", risk)
        print(f"{label} Puerto {port} ({service})")
        for line in desc.split("\n"):
            if line.strip():
                print(f"         {line.strip()}")
        print()

    print("=" * 72)
    print("\n[!] Usa estas herramientas para explotar los hallazgos:")
    print("    Metasploit : msfconsole  -> search <servicio>")
    print("    Nmap NSE   : nmap --script vuln,exploit <ip>")
    print("    Hydra      : hydra -l admin -P wordlist.txt <ip> ftp/ssh/http")
    print("    CrackMapExec: cme smb <ip> -u admin -p password")
    print("\n[!] Solo usar en redes y dispositivos propios o con autorización.")


# ──────────────────────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────────────────────
def parse_args():
    parser = argparse.ArgumentParser(
        description="Port Scanner con análisis de vulnerabilidades",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""Ejemplos:
  python port_scanner.py 192.168.1.1
  python port_scanner.py 192.168.1.1 -p 80,443,8080,6379
  python port_scanner.py 192.168.1.1 -p 1-65535 --aggressive
  python port_scanner.py 192.168.1.1 --no-nmap
        """
    )
    parser.add_argument("target")
    parser.add_argument("-p", "--ports", default=None,
                        help="Puertos: 80,443 o 1-10000 (default: 1-10000)")
    parser.add_argument("--aggressive", action="store_true",
                        help="OS detection + scripts adicionales de Nmap")
    parser.add_argument("--no-nmap", action="store_true",
                        help="Usar solo sockets (más rápido, menos info)")
    parser.add_argument("--timeout", type=float, default=0.8)
    return parser.parse_args()


def build_port_list(ports_arg):
    ports_list = []
    for part in ports_arg.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-", 1)
            ports_list.extend(range(int(a), int(b) + 1))
        else:
            ports_list.append(int(part))
    return ports_list


def resolve_target(target):
    try:
        ip = socket.gethostbyname(target)
        if ip != target:
            print(f"[*] Hostname resuelto: {target} -> {ip}")
        return ip
    except socket.gaierror:
        print(f"[!] No se pudo resolver: {target}")
        sys.exit(1)


def main():
    args = parse_args()
    print("=" * 72)
    print("       ESCANER DE PUERTOS Y VULNERABILIDADES")
    print("=" * 72)

    target_ip = resolve_target(args.target)
    print(f"[*] Objetivo   : {target_ip}")
    print(f"[*] Hora       : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")

    start = datetime.now()
    use_nmap = NMAP_AVAILABLE and not args.no_nmap

    open_ports = []
    nmap_extra = []

    if use_nmap:
        print(f"[*] Motor      : Nmap\n")
        nm = nmap_scan(target_ip, args.ports, args.aggressive)
        if nm:
            open_ports, nmap_extra = parse_nmap_results(nm, target_ip)
        else:
            use_nmap = False

    if not use_nmap:
        print(f"[*] Motor      : Socket TCP\n")
        port_list = build_port_list(args.ports) if args.ports else list(range(1, 10001))
        open_ports = socket_scan_with_analysis(target_ip, port_list, args.timeout)

    if not open_ports:
        print("\n[-] No se encontraron puertos abiertos.")
    else:
        findings = run_vuln_analysis(target_ip, open_ports)
        print_report(findings, nmap_extra)

    print(f"\n[*] Completado en {(datetime.now()-start).total_seconds():.1f}s")


if __name__ == "__main__":
    main()
