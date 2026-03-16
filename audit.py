#!/usr/bin/env python3
"""
audit.py — Auditoría completa de red local en un solo barrido.

Un solo comando escanea toda la red:
  1. Descubre todos los dispositivos activos
  2. Escanea todos sus puertos en paralelo
  3. Detecta servicios y versiones
  4. Prueba vulnerabilidades y accesos
  5. Genera reporte unificado

Uso:
  python audit.py                        # auto-detecta la red
  python audit.py --network 192.168.1.0/24
  python audit.py --ports full           # todos los puertos
  python audit.py --output reporte.txt

Instalar:
  pip install python-nmap paramiko
  choco install nmap -y
"""

import sys, os, socket, asyncio, argparse, ftplib, http.client
import base64, ssl, subprocess, threading, time, re, json, struct
from datetime import datetime
from ipaddress import IPv4Network, IPv4Address
from concurrent.futures import ThreadPoolExecutor, as_completed

if sys.platform == "win32":
    asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

try:    import nmap;     NMAP = True
except: NMAP = False
try:    import paramiko; SSH  = True
except: SSH  = False

# ── Colores ───────────────────────────────────────────────────
def R(t): return f"\033[91m{t}\033[0m"
def Y(t): return f"\033[93m{t}\033[0m"
def G(t): return f"\033[92m{t}\033[0m"
def C(t): return f"\033[96m{t}\033[0m"
def M(t): return f"\033[95m{t}\033[0m"
def B(t): return f"\033[94m{t}\033[0m"
STRIP = lambda t: re.sub(r'\033\[[0-9;]*m', '', t)

def sec(title):
    print(f"\n{M('─'*64)}\n  {M(title)}\n{M('─'*64)}")

# ── Servicios conocidos ───────────────────────────────────────
SERVICES = {
    21:"ftp", 22:"ssh", 23:"telnet", 25:"smtp", 53:"dns",
    80:"http", 110:"pop3", 111:"rpc", 135:"msrpc", 139:"netbios",
    143:"imap", 161:"snmp", 389:"ldap", 443:"https", 445:"smb",
    1433:"mssql", 1521:"oracle", 2049:"nfs", 3306:"mysql",
    3389:"rdp", 3000:"http", 4848:"glassfish", 5432:"postgresql",
    5900:"vnc", 5985:"winrm", 6379:"redis", 7547:"cwmp",
    8008:"http", 8009:"ajp", 8080:"http", 8443:"https",
    8888:"http", 9200:"elasticsearch", 9090:"http",
    10000:"webmin", 27017:"mongodb", 50000:"db2",
}

# Puerto → (nivel, descripción del riesgo)
RISK = {
    21:    ("ALTO",    "FTP sin cifrado"),
    22:    ("MEDIO",   "SSH — probar credenciales"),
    23:    ("CRITICO", "Telnet — texto plano"),
    445:   ("CRITICO", "SMB — EternalBlue MS17-010"),
    3389:  ("ALTO",    "RDP — BlueKeep CVE-2019-0708"),
    5900:  ("ALTO",    "VNC — posible sin contraseña"),
    6379:  ("CRITICO", "Redis — sin auth por defecto"),
    8009:  ("ALTO",    "Tomcat AJP — Ghostcat CVE-2020-1938"),
    9200:  ("CRITICO", "Elasticsearch — sin auth por defecto"),
    10000: ("ALTO",    "Webmin — CVE-2019-15107 RCE"),
    27017: ("CRITICO", "MongoDB — sin auth por defecto"),
}

CREDS = {
    "ftp":  [("anonymous",""),("anonymous","anonymous"),("admin","admin"),
             ("admin",""),("ftp","ftp"),("root","root")],
    "ssh":  [("root",""),("root","root"),("admin","admin"),("admin",""),
             ("root","toor"),("pi","raspberry"),("ubuntu","ubuntu"),
             ("vagrant","vagrant"),("admin","1234"),("user","user"),
             ("kali","kali"),("ubnt","ubnt"),("admin","password")],
    "http": [("admin","admin"),("admin",""),("admin","password"),
             ("root","root"),("admin","1234"),("administrator","administrator"),
             ("tomcat","tomcat"),("manager","manager"),("guest","guest")],
    "mysql":[("root",""),("root","root"),("root","mysql"),("admin","admin")],
}

HTTP_PATHS = [
    "/","/admin","/manager/html","/phpmyadmin","/wp-admin","/.env",
    "/api","/api/v1","/actuator/env","/actuator/heapdump","/console",
    "/dashboard","/login","/phpinfo.php","/robots.txt","/.git/config",
    "/server-status","/config","/backup","/swagger-ui.html",
]


# ═══════════════════════════════════════════════════════════════
# ESTRUCTURA DE DATOS
# ═══════════════════════════════════════════════════════════════

class Host:
    def __init__(self, ip):
        self.ip        = ip
        self.mac       = "N/A"
        self.hostname  = ""
        self.os        = ""
        self.device    = ""
        self.ports     = {}   # port → {"service","version","banner","findings":[]}
        self.lock      = threading.Lock()

    def add_port(self, port, service="", version="", banner=""):
        with self.lock:
            if port not in self.ports:
                self.ports[port] = {"service": service or SERVICES.get(port,"unknown"),
                                    "version": version, "banner": banner,
                                    "findings": []}

    def add_finding(self, port, level, desc, cmd=""):
        with self.lock:
            if port in self.ports:
                self.ports[port]["findings"].append((level, desc, cmd))

    def critical_count(self):
        return sum(1 for p in self.ports.values()
                   for lvl,_,_ in p["findings"] if lvl == "CRITICO")

    def has_access(self):
        return any(cmd for p in self.ports.values()
                   for _,_,cmd in p["findings"] if cmd)


# ═══════════════════════════════════════════════════════════════
# FASE 1 — DESCUBRIMIENTO DE HOSTS
# ═══════════════════════════════════════════════════════════════

def get_local_network():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        parts = ip.split(".")
        return ip, f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except:
        return None, None

def arp_scan(network):
    """Lee la tabla ARP del OS — rápido y sin librerías."""
    found = {}
    try:
        # Primero hacer ping broadcast para poblar la tabla ARP
        subprocess.run(["ping","-n","1","-w","500",
                        network.replace("0/24","255")],
                       capture_output=True)
        out = subprocess.check_output(["arp","-a"], text=True, errors="ignore")
        pat = re.compile(
            r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+"
            r"([\da-fA-F]{2}[-:][\da-fA-F]{2}[-:][\da-fA-F]{2}"
            r"[-:][\da-fA-F]{2}[-:][\da-fA-F]{2}[-:][\da-fA-F]{2})"
        )
        net = IPv4Network(network, strict=False)
        for m in pat.finditer(out):
            ip, mac = m.group(1), m.group(2).replace("-",":")
            if not ip.endswith((".0",".255")):
                try:
                    if IPv4Address(ip) in net:
                        found[ip] = mac
                except: pass
    except: pass
    return found

def ping_sweep(network, timeout_ms=800):
    """Ping paralelo a toda la subred."""
    found = set()
    ips = [str(ip) for ip in IPv4Network(network, strict=False).hosts()]

    def ping(ip):
        r = subprocess.run(["ping","-n","1","-w",str(timeout_ms),ip],
                           capture_output=True)
        return ip if r.returncode == 0 else None

    with ThreadPoolExecutor(max_workers=150) as ex:
        for r in as_completed({ex.submit(ping,ip):ip for ip in ips}):
            result = r.result()
            if result:
                found.add(result)
    return found

def resolve_hostname(ip):
    try: return socket.gethostbyaddr(ip)[0]
    except: return ""

def identify_device(mac, hostname, banners=""):
    """Identifica tipo de dispositivo por MAC OUI y hostname."""
    mac_upper = mac.upper().replace(":","").replace("-","")[:6]
    combined  = (hostname + " " + banners).lower()

    oui_map = {
        "1CFE2B": "Amazon Fire TV",  "0017F2": "Amazon",
        "74C246": "Amazon Echo",     "F0272D": "Apple",
        "ACDE48": "Apple",           "3C15C2": "Apple",
        "00155D": "Microsoft Hyper-V","000C29": "VMware VM",
        "080027": "VirtualBox VM",   "00163E": "Xen VM",
        "B827EB": "Raspberry Pi",    "DC4F22": "Raspberry Pi",
        "E45F01": "Raspberry Pi",
    }
    if mac_upper in oui_map:
        return oui_map[mac_upper]

    checks = [
        ("router",   ["router","gateway","fritz","tp-link","asus","netgear","linksys","cisco","dlink"]),
        ("cámara IP",["cam","ipcam","hikvision","dahua","axis","reolink"]),
        ("Smart TV", ["samsung","lg","sony","vizio","tcl","hisense","smart-tv","bravia"]),
        ("NAS",      ["synology","qnap","nas","diskstation","readynas"]),
        ("impresora",["printer","epson","canon","hp","brother","lexmark","xerox"]),
        ("Android",  ["android","firetv","chromecast"]),
        ("Windows",  ["windows","microsoft","win10","win11"]),
        ("Linux",    ["ubuntu","debian","centos","fedora","linux"]),
    ]
    for device_type, keywords in checks:
        if any(k in combined for k in keywords):
            return device_type
    return "Desconocido"

def discover_hosts(network, local_ip):
    """Combina ARP + ping para encontrar todos los hosts."""
    print(f"  Red: {C(network)}")
    print(f"  Método: ARP cache + Ping sweep paralelo\n")

    # ARP (instantáneo)
    arp_found = arp_scan(network)
    print(f"  {G(f'ARP: {len(arp_found)} hosts en caché')}")

    # Ping para encontrar los que no están en ARP
    print(f"  Ping sweep en curso...")
    ping_found = ping_sweep(network)

    # Combinar
    all_ips = set(arp_found.keys()) | ping_found
    all_ips.discard(local_ip)  # excluir nuestra IP

    hosts = {}
    for ip in sorted(all_ips, key=lambda x: IPv4Address(x)):
        h = Host(ip)
        h.mac      = arp_found.get(ip, "N/A")
        h.hostname = resolve_hostname(ip)
        h.device   = identify_device(h.mac, h.hostname)
        hosts[ip]  = h
        icon = "🔷" if h.device != "Desconocido" else "•"
        print(f"  {G('[+]')} {ip:<16} {h.mac:<20} {C(h.device):<20} {h.hostname}")

    return hosts


# ═══════════════════════════════════════════════════════════════
# FASE 2 — ESCANEO DE PUERTOS (asyncio por host, hosts en paralelo)
# ═══════════════════════════════════════════════════════════════

async def scan_host_ports(host, port_list, timeout=0.15, concurrency=800):
    """Escanea todos los puertos de un host con asyncio."""
    sem = asyncio.Semaphore(concurrency)

    async def probe(port):
        async with sem:
            try:
                conn = asyncio.open_connection(host.ip, port)
                r, w = await asyncio.wait_for(conn, timeout=timeout)
                w.close()
                try: await w.wait_closed()
                except: pass
                return port
            except: return None

    # Procesar en batches para no saturar Windows
    found = []
    for i in range(0, len(port_list), concurrency):
        batch = port_list[i:i+concurrency]
        results = await asyncio.gather(*[probe(p) for p in batch])
        found.extend(p for p in results if p)

    for port in found:
        host.add_port(port)

    return found

def scan_all_hosts_ports(hosts, port_range="1-10000"):
    """Lanza escaneo de puertos en todos los hosts en paralelo (threads)."""
    parts = port_range.split("-")
    if len(parts) == 2:
        port_list = list(range(int(parts[0]), int(parts[1])+1))
    else:
        port_list = [int(p) for p in port_range.split(",")]

    total_hosts = len(hosts)
    done        = [0]
    lock        = threading.Lock()

    def scan_one(host):
        asyncio.run(scan_host_ports(host, port_list))
        with lock:
            done[0] += 1
            open_count = len(host.ports)
            status = G(f"{open_count} puertos") if open_count else "sin puertos"
            print(f"  {C(host.ip):<18} {status:<20} ({done[0]}/{total_hosts})")

    print(f"  Rango: {port_range} ({len(port_list)} puertos por host)")
    print(f"  Hosts: {total_hosts} en paralelo\n")

    with ThreadPoolExecutor(max_workers=min(total_hosts, 10)) as ex:
        list(ex.map(scan_one, hosts.values()))


# ═══════════════════════════════════════════════════════════════
# FASE 3 — DETECCIÓN DE SERVICIOS CON NMAP
# ═══════════════════════════════════════════════════════════════

def nmap_service_detect(host):
    """Nmap detección de versiones + scripts vuln en puertos abiertos."""
    if not NMAP or not host.ports:
        return
    port_str = ",".join(str(p) for p in sorted(host.ports.keys()))
    try:
        nm = nmap.PortScanner()
        nm.scan(host.ip, ports=port_str,
                arguments="-sV -T4 --script=vuln,auth,banner --version-intensity 5")
        if host.ip not in nm.all_hosts():
            return
        h = nm[host.ip]
        if h.get("osmatch"):
            host.os = h["osmatch"][0]["name"]
        for proto in h.all_protocols():
            for port in h[proto]:
                if port in host.ports:
                    pi = h[proto][port]
                    host.ports[port]["service"] = pi.get("name","") or host.ports[port]["service"]
                    host.ports[port]["version"] = f"{pi.get('product','')} {pi.get('version','')}".strip()
                    for script, output in pi.get("script",{}).items():
                        if output.strip() and script != "banner":
                            host.add_finding(port, "ALTO",
                                f"[NSE:{script}] {output.strip()[:200]}")
    except Exception as e:
        pass  # Nmap fallo en este host, continuar


# ═══════════════════════════════════════════════════════════════
# FASE 4 — ANÁLISIS DE VULNERABILIDADES
# ═══════════════════════════════════════════════════════════════

def grab_banner(ip, port, timeout=3):
    try:
        s = socket.socket(); s.settimeout(timeout); s.connect((ip, port))
        if port in (80,8080,8008,8888,3000,9090):
            s.send(b"HEAD / HTTP/1.0\r\n\r\n")
        data = s.recv(512).decode(errors="ignore").strip()
        s.close()
        return data[:200]
    except: return ""

# ── FTP ───────────────────────────────────────────────────────
def check_ftp(ip, port, host):
    for u, p in [("anonymous",""),("anonymous","anonymous")]:
        try:
            f = ftplib.FTP(); f.connect(ip, port, timeout=5); f.login(u, p)
            files = []
            try: files = f.nlst()[:5]
            except: pass
            f.quit()
            host.add_finding(port,"CRITICO",
                f"FTP anónimo — archivos: {files}",
                f"ftp {ip}  (user: anonymous)")
            return
        except ftplib.error_perm: pass
        except: return
    for u, p in CREDS["ftp"][2:]:
        try:
            f = ftplib.FTP(); f.connect(ip, port, timeout=4); f.login(u, p); f.quit()
            host.add_finding(port,"CRITICO",
                f"FTP credencial válida: {u}:{p}",
                f"ftp {ip}  user:{u}  pass:{p}")
            return
        except ftplib.error_perm: continue
        except: return

# ── SSH ───────────────────────────────────────────────────────
def check_ssh(ip, port, host):
    if not SSH:
        host.add_finding(port,"INFO","pip install paramiko para probar SSH","")
        return
    for u, p in CREDS["ssh"]:
        try:
            cl = paramiko.SSHClient()
            cl.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            cl.connect(ip,port=port,username=u,password=p,
                       timeout=4,auth_timeout=4,allow_agent=False,look_for_keys=False)
            _, out, _ = cl.exec_command("id; uname -a; whoami")
            result = out.read().decode(errors="ignore").strip()[:120]
            cl.close()
            host.add_finding(port,"CRITICO",
                f"SSH credencial válida: {u}:{p}\n  {result}",
                f"ssh {u}@{ip}  # pass: {p}")
            return
        except paramiko.AuthenticationException: continue
        except: return

# ── HTTP ─────────────────────────────────────────────────────
def check_http(ip, port, host):
    use_ssl = port in (443,8443)
    ctx     = ssl._create_unverified_context() if use_ssl else None

    def req(path, user=None, passwd=None):
        try:
            h = {"User-Agent":"Mozilla/5.0"}
            if user:
                h["Authorization"] = "Basic " + base64.b64encode(
                    f"{user}:{passwd}".encode()).decode()
            C_ = http.client.HTTPSConnection if use_ssl else http.client.HTTPConnection
            kwargs = {"timeout":4}
            if use_ssl: kwargs["context"] = ctx
            conn = C_(ip, port, **kwargs)
            conn._http_vsn = 10; conn._http_vsn_str = "HTTP/1.0"
            conn.request("GET", path, headers=h)
            r = conn.getresponse()
            body = r.read(4096).decode(errors="ignore")
            conn.close()
            return r.status, dict(r.getheaders()), body
        except: return 0,"",""

    # Server header
    status, hdrs, body = req("/")
    server = hdrs.get("Server","") or hdrs.get("server","")
    if server: host.add_finding(port,"INFO",f"Server: {server}","")

    # Rutas sensibles
    found_paths = []
    with ThreadPoolExecutor(max_workers=10) as ex:
        futures = {ex.submit(req, path): path for path in HTTP_PATHS}
        for f in as_completed(futures):
            path = futures[f]
            s, _, b = f.result()
            if s == 200:
                found_paths.append(path)
                b_low = b.lower()
                if any(k in b_low for k in ["password=","passwd=","secret=","api_key="]):
                    host.add_finding(port,"CRITICO",
                        f"Credenciales expuestas en {path}",
                        f'curl http://{ip}:{port}{path}')
                if "root:" in b and "/bin/bash" in b:
                    host.add_finding(port,"CRITICO",
                        f"/etc/passwd expuesto en {path}",
                        f'curl http://{ip}:{port}{path}')
                if "/actuator/" in path:
                    host.add_finding(port,"CRITICO",
                        f"Spring Actuator sin auth: {path}",
                        f'curl http://{ip}:{port}{path}')
            elif s in (401,403):
                found_paths.append(f"{path}[{s}]")

    if found_paths:
        host.add_finding(port,"MEDIO",
            f"Rutas accesibles: {', '.join(found_paths[:8])}","")

    # Credenciales básicas
    for u, p in CREDS["http"]:
        s, _, b = req("/admin", u, p)
        if s == 200:
            host.add_finding(port,"CRITICO",
                f"HTTP Basic Auth válida: {u}:{p}",
                f"curl -u {u}:{p} http://{ip}:{port}/admin")
            break

# ── SMB ───────────────────────────────────────────────────────
def check_smb(ip, port, host):
    host.add_finding(port,"ALTO",
        "SMB expuesto — verificar EternalBlue (MS17-010)",
        f"nmap --script smb-vuln-ms17-010 {ip}")
    # Null session
    try:
        s = socket.socket(); s.settimeout(5); s.connect((ip, port))
        neg = bytes.fromhex("00000085ff534d4272000000001843c8000000000000000000000000000000000000ff")
        s.send(neg); resp = s.recv(256); s.close()
        if resp and len(resp) > 4:
            host.add_finding(port,"ALTO","SMB null session — responde a negotiate","")
    except: pass

# ── Redis ────────────────────────────────────────────────────
def check_redis(ip, port, host):
    try:
        s = socket.socket(); s.settimeout(5); s.connect((ip, port))
        s.send(b"PING\r\n"); resp = s.recv(64).decode(errors="ignore")
        if "+PONG" in resp:
            s.send(b"INFO server\r\n")
            info = s.recv(1024).decode(errors="ignore")
            s.close()
            ver = next((l.strip() for l in info.split("\n") if "redis_version" in l), "")
            host.add_finding(port,"CRITICO",
                f"Redis SIN contraseña. {ver}",
                f"redis-cli -h {ip} -p {port}")
        elif "NOAUTH" in resp or "AUTH" in resp:
            s.close()
            for pwd in ["","redis","password","123456","admin"]:
                try:
                    s2 = socket.socket(); s2.settimeout(3); s2.connect((ip,port))
                    s2.send(f"AUTH {pwd}\r\n".encode()); r2 = s2.recv(32).decode(errors="ignore"); s2.close()
                    if "+OK" in r2:
                        host.add_finding(port,"CRITICO",
                            f"Redis contraseña débil: '{pwd}'",
                            f"redis-cli -h {ip} -p {port} -a '{pwd}'")
                        break
                except: break
        else:
            s.close()
    except: pass

# ── MongoDB ───────────────────────────────────────────────────
def check_mongodb(ip, port, host):
    try:
        s = socket.socket(); s.settimeout(5); s.connect((ip, port))
        wire = bytes.fromhex(
            "3a0000000200000000000000d40700000000000061646d696e2e24636d64"
            "0000000000ffffffff130000001069734d617374657200010000000000")
        s.send(wire); resp = s.recv(128); s.close()
        if resp and len(resp) > 10:
            host.add_finding(port,"CRITICO",
                "MongoDB sin autenticación",
                f"mongosh {ip}:{port}")
    except: pass

# ── Elasticsearch ─────────────────────────────────────────────
def check_elastic(ip, port, host):
    try:
        conn = http.client.HTTPConnection(ip, port, timeout=5)
        conn.request("GET","/_cat/indices?v",headers={"User-Agent":"Mozilla/5.0"})
        r = conn.getresponse(); body = r.read(500).decode(errors="ignore"); conn.close()
        if r.status == 200 and "green" in body or "yellow" in body or "red" in body:
            host.add_finding(port,"CRITICO",
                f"Elasticsearch sin auth — índices:\n  {body[:200]}",
                f"curl http://{ip}:{port}/_cat/indices")
    except: pass

# ── MySQL ─────────────────────────────────────────────────────
def check_mysql(ip, port, host):
    try:
        s = socket.socket(); s.settimeout(5); s.connect((ip, port))
        data = s.recv(128); s.close()
        if data and len(data) > 4:
            try:
                vi = data.index(b"\x00",4)+1
                ver = data[vi:vi+20].split(b"\x00")[0].decode(errors="ignore")
                host.add_finding(port,"ALTO",
                    f"MySQL expuesto — versión: {ver}",
                    f"mysql -h {ip} -u root -p")
            except:
                host.add_finding(port,"ALTO","MySQL accesible",
                    f"mysql -h {ip} -u root -p")
    except: pass

# ── Tomcat AJP ───────────────────────────────────────────────
def check_ajp(ip, port, host):
    def enc_str(s):
        b = s.encode(); return len(b).to_bytes(2,"big") + b + b"\x00"
    def enc_int(n):
        return n.to_bytes(2,"big")
    try:
        attrs  = b"\x0a" + enc_str("javax.servlet.include.request_uri") + enc_str("/")
        attrs += b"\x0a" + enc_str("javax.servlet.include.path_info") + enc_str("/WEB-INF/web.xml")
        attrs += b"\x0a" + enc_str("javax.servlet.include.servlet_path") + enc_str("/")
        attrs += b"\xff"
        body   = b"\x02" + enc_str("HTTP/1.1") + enc_str("/index.jsp")
        body  += enc_str("127.0.0.1") + enc_str("localhost") + enc_str("localhost")
        body  += enc_int(8080) + b"\x00" + enc_int(0) + attrs
        packet = b"\x12\x34" + len(body).to_bytes(2,"big") + body

        s = socket.socket(); s.settimeout(8); s.connect((ip, port)); s.send(packet)
        resp = b""
        deadline = time.time()+5
        while time.time() < deadline:
            try:
                chunk = s.recv(4096)
                if not chunk: break
                resp += chunk
                if len(resp) > 4000: break
            except socket.timeout: break
        s.close()
        text = resp.decode(errors="ignore")
        if len(resp) > 20:
            host.add_finding(port,"CRITICO",
                "CVE-2020-1938 GHOSTCAT — AJP sin auth, lectura de archivos internos",
                f"nmap --script ajp-request -p {port} {ip}")
            if "web-app" in text or "servlet" in text:
                host.add_finding(port,"CRITICO",
                    "web.xml leído via Ghostcat",
                    f"nmap --script ajp-request --script-args ajp-request.path=/WEB-INF/web.xml -p {port} {ip}")
        else:
            host.add_finding(port,"MEDIO","AJP expuesto (Ghostcat bloqueado — con secret)","")
    except: pass

# ── VNC ───────────────────────────────────────────────────────
def check_vnc(ip, port, host):
    try:
        s = socket.socket(); s.settimeout(4); s.connect((ip, port))
        b = s.recv(32).decode(errors="ignore"); s.close()
        if "RFB" in b:
            host.add_finding(port,"ALTO",
                f"VNC accesible — {b.strip()}",
                f"vncviewer {ip}:{port}")
    except: pass

# ── Telnet ────────────────────────────────────────────────────
def check_telnet(ip, port, host):
    host.add_finding(port,"CRITICO",
        "Telnet ABIERTO — protocolo sin cifrado",
        f"telnet {ip} {port}")

# ── SNMP ─────────────────────────────────────────────────────
def check_snmp(ip, port, host):
    for community in ["public","private","community","admin",""]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(3)
            pkt = (b"\x30\x26\x02\x01\x00\x04" +
                   bytes([len(community)]) + community.encode() +
                   b"\xa0\x19\x02\x04\x71\xb4\xb5\xc1\x02\x01\x00"
                   b"\x02\x01\x00\x30\x0b\x30\x09\x06\x05\x2b\x06"
                   b"\x01\x02\x01\x05\x00")
            s.sendto(pkt,(ip, port)); resp,_ = s.recvfrom(1024); s.close()
            if resp:
                host.add_finding(port,"ALTO",
                    f"SNMP community '{community}' válida",
                    f"snmpwalk -v2c -c {community} {ip}")
                break
        except: pass

# ── RDP ───────────────────────────────────────────────────────
def check_rdp(ip, port, host):
    host.add_finding(port,"ALTO",
        "RDP expuesto — verificar BlueKeep CVE-2019-0708",
        f"nmap --script rdp-vuln-ms12-020 -p {port} {ip}")

# ── SSL genérico ──────────────────────────────────────────────
def check_ssl_cert(ip, port, host):
    try:
        ctx = ssl._create_unverified_context()
        conn = ctx.wrap_socket(socket.socket(), server_hostname=ip)
        conn.settimeout(6); conn.connect((ip, port))
        cert = conn.getpeercert(); conn.close()
        if cert:
            subject = dict(x[0] for x in cert.get("subject",[]))
            cn = subject.get("commonName","")
            org = subject.get("organizationName","")
            san = [v for _,v in cert.get("subjectAltName",[])]
            host.add_finding(port,"INFO",
                f"SSL cert: CN={cn} Org={org} SANs={san[:3]}", "")
    except: pass

# ── Puerto genérico desconocido ───────────────────────────────
def check_generic(ip, port, host):
    banner = grab_banner(ip, port)
    if banner:
        host.ports[port]["banner"] = banner[:150]
        # Detectar versiones vulnerables en el banner
        checks = [
            ("vsftpd 2.3.4",  "CRITICO","CVE-2011-2523 vsftpd backdoor — shell en :6200"),
            ("apache/2.4.49", "CRITICO","CVE-2021-41773 Path traversal/RCE"),
            ("openssh 7.7",   "MEDIO",  "CVE-2018-15473 Enumeración de usuarios"),
            ("php/5",         "ALTO",   "PHP 5.x EOL — múltiples CVEs sin parchear"),
            ("tomcat/7",      "ALTO",   "Tomcat 7 — CVE-2019-0232 posible"),
        ]
        for keyword, level, desc in checks:
            if keyword in banner.lower():
                host.add_finding(port, level, f"{desc}\n  Banner: {banner[:80]}", "")


# ── Dispatcher ───────────────────────────────────────────────
def analyze_port(ip, port, host):
    """Decide qué checks correr según el puerto/servicio."""
    svc = host.ports[port]["service"].lower()

    if not host.ports[port]["banner"]:
        host.ports[port]["banner"] = grab_banner(ip, port)

    if port == 21  or "ftp"  in svc:   check_ftp(ip, port, host)
    if port == 22  or "ssh"  in svc:   check_ssh(ip, port, host)
    if port == 23  or "telnet" in svc: check_telnet(ip, port, host)
    if port in (80,443,8080,8443,8008,8888,3000,9090) or "http" in svc:
                                       check_http(ip, port, host)
    if port in (139,445) or "smb" in svc:  check_smb(ip, port, host)
    if port == 161 or "snmp" in svc:   check_snmp(ip, port, host)
    if port == 3306 or "mysql" in svc: check_mysql(ip, port, host)
    if port == 3389 or "rdp" in svc:   check_rdp(ip, port, host)
    if port == 5900 or "vnc" in svc:   check_vnc(ip, port, host)
    if port == 6379 or "redis" in svc: check_redis(ip, port, host)
    if port == 8009 or "ajp" in svc:   check_ajp(ip, port, host)
    if port == 9200 or "elastic" in svc: check_elastic(ip, port, host)
    if port == 27017 or "mongo" in svc:  check_mongodb(ip, port, host)
    if port in (443,8443) or "ssl" in svc: check_ssl_cert(ip, port, host)

    check_generic(ip, port, host)

    # Riesgo genérico si no se encontró nada específico
    if not host.ports[port]["findings"] and port in RISK:
        lvl, desc = RISK[port]
        host.add_finding(port, lvl, desc, "")


def analyze_all(hosts, max_workers=30):
    """Analiza puertos de todos los hosts en paralelo."""
    tasks = [(ip, port, host)
             for ip, host in hosts.items()
             for port in host.ports]

    print(f"  Total de puertos a analizar: {C(str(len(tasks)))}")

    completed = [0]
    lock = threading.Lock()

    def run(task):
        ip, port, host = task
        analyze_port(ip, port, host)
        with lock:
            completed[0] += 1
            n = len(host.ports[port]["findings"])
            if n:
                svc = host.ports[port]["service"]
                lvl = host.ports[port]["findings"][0][0]
                col = R if lvl == "CRITICO" else Y
                print(f"  {col(lvl):<10} {C(ip):<18} :{port:<6} {svc} — {n} hallazgo(s)")

    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        list(ex.map(run, tasks))


# ═══════════════════════════════════════════════════════════════
# FASE 5 — REPORTE
# ═══════════════════════════════════════════════════════════════

def print_report(hosts, elapsed, output_file=None):
    lines = []
    def w(t=""):
        lines.append(STRIP(t))
        print(t)

    w(M("═"*68))
    w(M("  REPORTE DE AUDITORÍA DE RED LOCAL"))
    w(f"  Fecha   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    w(f"  Tiempo  : {elapsed:.0f}s")
    w(f"  Hosts   : {len(hosts)}")
    total_ports    = sum(len(h.ports) for h in hosts.values())
    total_findings = sum(h.critical_count() for h in hosts.values())
    w(f"  Puertos : {total_ports}")
    w(M(f"  CRÍTICOS: {total_findings}"))
    w(M("═"*68))

    # Ordenar hosts por criticidad
    sorted_hosts = sorted(hosts.values(),
                          key=lambda h: (-h.critical_count(), -len(h.ports)))

    for host in sorted_hosts:
        if not host.ports:
            continue

        w(f"\n{B('─'*64)}")
        crit = host.critical_count()
        crit_str = R(f"  ⚠ {crit} CRÍTICO(S)") if crit else G("  ✓ Sin críticos")
        w(f"  {C(host.ip):<18} {host.mac:<20} {M(host.device)}")
        if host.hostname: w(f"  Hostname: {host.hostname}")
        if host.os:       w(f"  OS      : {host.os}")
        w(crit_str)

        for port in sorted(host.ports.keys()):
            info = host.ports[port]
            svc  = info["service"].upper()
            ver  = f" [{info['version']}]" if info["version"] else ""
            ban  = f" — {info['banner'][:60]}" if info["banner"] and not info["version"] else ""
            w(f"\n    {G(str(port)):<8} {svc}{ver}{ban}")

            if not info["findings"]:
                w(f"    {G('[OK]')} Sin hallazgos")
                continue

            for lvl, desc, cmd in info["findings"]:
                col = R if lvl == "CRITICO" else (Y if lvl == "ALTO" else C)
                w(f"    {col(f'[{lvl}]')} {desc.split(chr(10))[0]}")
                for extra in desc.split("\n")[1:]:
                    if extra.strip(): w(f"           {extra.strip()}")
                if cmd: w(f"           {C('→')} {cmd}")

    # Resumen de accesos
    accessible = [(h.ip, p, info["findings"])
                  for h in sorted_hosts
                  for p, info in h.ports.items()
                  if any(cmd for _,_,cmd in info["findings"])]

    if accessible:
        w(M(f"\n{'═'*68}"))
        w(M("  ACCESOS DIRECTOS DISPONIBLES"))
        w(M("═"*68))
        for ip, port, findings in accessible:
            for lvl, desc, cmd in findings:
                if cmd:
                    w(f"  {R(ip):<18} :{port:<6} {cmd}")

    w(M(f"\n{'═'*68}"))

    if output_file:
        with open(output_file, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        print(f"\n  {G(f'Reporte guardado: {output_file}')}")


# ═══════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════

def parse_args():
    p = argparse.ArgumentParser(
        description="audit.py — Auditoría completa de red local",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""Ejemplos:
  python audit.py                              # escaneo estándar auto
  python audit.py --ports fast                 # solo puertos conocidos (~30s)
  python audit.py --ports full                 # todos 1-65535 (~5min)
  python audit.py --network 10.0.0.0/24        # red específica
  python audit.py --output reporte.txt         # guardar reporte
  python audit.py --no-nmap                    # sin Nmap, solo sockets
""")
    p.add_argument("--network", default=None,
                   help="Red a escanear (default: auto-detecta)")
    p.add_argument("--ports", default="standard",
                   choices=["fast","standard","full"],
                   help="fast=conocidos | standard=1-10000 | full=1-65535")
    p.add_argument("--no-nmap", action="store_true",
                   help="No usar Nmap para detección de versiones")
    p.add_argument("--output", default="auditoria.txt",
                   help="Archivo de salida (default: auditoria.txt)")
    return p.parse_args()


def main():
    args  = parse_args()
    t_start = time.time()

    print(M("═"*68))
    print(M("  AUDITORÍA COMPLETA DE RED LOCAL"))
    print(M("═"*68))
    print(f"  Nmap    : {G('disponible') if NMAP else R('no instalado')}")
    print(f"  Paramiko: {G('disponible') if SSH  else Y('no instalado (SSH limitado)')}")
    print(f"  Modo    : {args.ports}")
    print()

    # Auto-detectar red
    local_ip, auto_net = get_local_network()
    network = args.network or auto_net
    if not network:
        print(R("  No se pudo detectar la red. Usa --network 192.168.1.0/24"))
        sys.exit(1)
    print(f"  IP local: {C(local_ip)}")

    # ── FASE 1: Descubrimiento ────────────────────────────────
    sec("FASE 1 — DESCUBRIMIENTO DE HOSTS")
    hosts = discover_hosts(network, local_ip)
    if not hosts:
        print(R("  No se encontraron hosts. Verifica la conexión de red."))
        sys.exit(0)
    print(f"\n  {G(f'{len(hosts)} dispositivos encontrados')}")

    # ── FASE 2: Escaneo de puertos ────────────────────────────
    sec("FASE 2 — ESCANEO DE PUERTOS")
    port_ranges = {
        "fast":     "21,22,23,25,53,80,110,135,139,143,161,389,443,445,"
                    "1433,1521,2049,3306,3389,5432,5900,5985,6379,7547,"
                    "8008,8009,8080,8443,8888,9200,9090,10000,27017",
        "standard": "1-10000",
        "full":     "1-65535",
    }
    scan_all_hosts_ports(hosts, port_ranges[args.ports])

    total_open = sum(len(h.ports) for h in hosts.values())
    print(f"\n  {G(f'Total puertos abiertos: {total_open}')}")

    # ── FASE 3: Detección de servicios con Nmap ───────────────
    if NMAP and not args.no_nmap and total_open > 0:
        sec("FASE 3 — DETECCIÓN DE SERVICIOS (Nmap)")
        with ThreadPoolExecutor(max_workers=5) as ex:
            list(ex.map(nmap_service_detect,
                        [h for h in hosts.values() if h.ports]))

    # ── FASE 4: Análisis de vulnerabilidades ──────────────────
    sec("FASE 4 — ANÁLISIS DE VULNERABILIDADES")
    analyze_all(hosts)

    # ── FASE 5: Reporte ───────────────────────────────────────
    sec("FASE 5 — REPORTE FINAL")
    elapsed = time.time() - t_start
    print_report(hosts, elapsed, args.output)

    print(f"\n  {G('Auditoría completada en')} {elapsed:.0f}s")


if __name__ == "__main__":
    main()
