#!/usr/bin/env python3
"""
Network Scanner - Descubrimiento multi-protocolo
Detecta TODOS los dispositivos: PCs, móviles, Smart TVs, IoT, routers...

Métodos usados (en paralelo):
  1. ARP scan      - capa 2, el más confiable (requiere Scapy + Npcap)
  2. Ping sweep    - ICMP paralelo con threads
  3. TCP probe     - conecta a puertos comunes (para dispositivos que bloquean ping)
  4. SSDP/UPnP     - descubre Smart TVs, Chromecast, routers, IoT
  5. mDNS/Bonjour  - descubre Apple, Google, impresoras, NAS
  6. NetBIOS       - descubre PCs Windows/Samba
  7. ARP cache     - lee la tabla ARP del OS (arp -a)

Requiere: pip install scapy  (opcional, mejora el ARP scan)
"""

import sys
import socket
import struct
import subprocess
import ipaddress
import re
import threading
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from scapy.all import ARP, Ether, srp, conf, get_if_list, get_if_addr
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


# ── Almacén global de hosts descubiertos ──────────────────────
discovered = {}   # { ip: {"mac": str, "hostnames": set, "methods": set} }
disc_lock = threading.Lock()


def add_host(ip, mac="N/A", hostname=None, method="?"):
    """Registra o actualiza un host descubierto."""
    with disc_lock:
        if ip not in discovered:
            discovered[ip] = {"mac": "N/A", "hostnames": set(), "methods": set()}
        if mac and mac != "N/A":
            discovered[ip]["mac"] = mac
        if hostname:
            discovered[ip]["hostnames"].add(hostname)
        discovered[ip]["methods"].add(method)


# ── Utilidades ────────────────────────────────────────────────
def get_local_info():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        parts = local_ip.split(".")
        return local_ip, f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except Exception:
        return None, None


def resolve_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def find_scapy_iface(local_ip):
    try:
        for iface in get_if_list():
            try:
                if get_if_addr(iface) == local_ip:
                    return iface
            except Exception:
                continue
    except Exception:
        pass
    return None


# ── Método 1: ARP scan con Scapy ─────────────────────────────
def method_arp_scapy(network, local_ip):
    if not SCAPY_AVAILABLE:
        return
    print("[ARP]    Enviando ARP broadcast con Scapy...")
    iface = find_scapy_iface(local_ip)
    if iface:
        conf.iface = iface

    pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network)
    try:
        answered, _ = srp(pkt, iface=iface, timeout=5, verbose=False, retry=2)
        for _, rcv in answered:
            add_host(rcv.psrc, mac=rcv.hwsrc, method="ARP")
        print(f"[ARP]    {len(answered)} respuesta(s)")
    except Exception as e:
        print(f"[ARP]    Error: {e}")


# ── Método 2: Ping sweep paralelo ────────────────────────────
def _ping(ip_str):
    r = subprocess.run(
        ["ping", "-n", "1", "-w", "800", ip_str],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    return ip_str if r.returncode == 0 else None


def method_ping_sweep(network):
    print("[PING]   Ping sweep paralelo...")
    ips = [str(ip) for ip in ipaddress.IPv4Network(network, strict=False).hosts()]
    count = 0
    with ThreadPoolExecutor(max_workers=150) as ex:
        futures = {ex.submit(_ping, ip): ip for ip in ips}
        for f in as_completed(futures):
            result = f.result()
            if result:
                add_host(result, method="PING")
                count += 1
    print(f"[PING]   {count} host(s) respondieron a ICMP")


# ── Método 3: TCP probe (para dispositivos que bloquean ping) ─
PROBE_PORTS = [80, 443, 8080, 22, 23, 21, 7, 8443, 1883, 5000, 9100]


def _tcp_probe(ip_str):
    for port in PROBE_PORTS:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            if s.connect_ex((ip_str, port)) == 0:
                s.close()
                return ip_str
            s.close()
        except Exception:
            pass
    return None


def method_tcp_probe(network):
    print("[TCP]    Sondeo TCP a puertos comunes (detecta dispositivos sin ping)...")
    ips = [str(ip) for ip in ipaddress.IPv4Network(network, strict=False).hosts()]
    count = 0
    with ThreadPoolExecutor(max_workers=200) as ex:
        futures = {ex.submit(_tcp_probe, ip): ip for ip in ips}
        for f in as_completed(futures):
            result = f.result()
            if result and result not in discovered:
                add_host(result, method="TCP")
                count += 1
    print(f"[TCP]    {count} nuevo(s) host(s) detectados por TCP")


# ── Método 4: SSDP/UPnP (Smart TVs, Chromecast, routers, IoT) ─
SSDP_ADDR = "239.255.255.250"
SSDP_PORT = 1900
SSDP_MSG = (
    "M-SEARCH * HTTP/1.1\r\n"
    f"HOST: {SSDP_ADDR}:{SSDP_PORT}\r\n"
    "MAN: \"ssdp:discover\"\r\n"
    "MX: 3\r\n"
    "ST: ssdp:all\r\n"
    "\r\n"
).encode()


def method_ssdp():
    print("[SSDP]   Buscando dispositivos UPnP/SSDP (Smart TVs, IoT, routers)...")
    count = 0
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(4)
        sock.sendto(SSDP_MSG, (SSDP_ADDR, SSDP_PORT))
        seen = set()
        deadline = time.time() + 4
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
                ip = addr[0]
                if ip not in seen:
                    seen.add(ip)
                    # Intentar extraer nombre del dispositivo de la respuesta SSDP
                    name = None
                    for line in data.decode(errors="ignore").split("\r\n"):
                        if line.lower().startswith("server:") or line.lower().startswith("usn:"):
                            name = line.split(":", 1)[1].strip()[:60]
                            break
                    add_host(ip, hostname=name, method="SSDP")
                    count += 1
            except socket.timeout:
                break
            except Exception:
                pass
        sock.close()
    except Exception as e:
        print(f"[SSDP]   Error: {e}")
    print(f"[SSDP]   {count} dispositivo(s) UPnP encontrado(s)")


# ── Método 5: mDNS/Bonjour (Apple, Google, impresoras, NAS) ──
MDNS_ADDR = "224.0.0.251"
MDNS_PORT = 5353


def _build_mdns_query():
    """Construye un paquete mDNS query para _services._dns-sd._udp.local"""
    name = b"\x09_services\x07_dns-sd\x04_udp\x05local\x00"
    query = (
        b"\x00\x00"       # Transaction ID
        b"\x00\x00"       # Flags: standard query
        b"\x00\x01"       # Questions: 1
        b"\x00\x00"       # Answer RRs
        b"\x00\x00"       # Authority RRs
        b"\x00\x00"       # Additional RRs
        + name
        + b"\x00\x0c"     # Type: PTR
        + b"\x00\x01"     # Class: IN
    )
    return query


def method_mdns():
    print("[mDNS]   Buscando dispositivos mDNS/Bonjour (Apple, Google, impresoras)...")
    count = 0
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(4)
        sock.sendto(_build_mdns_query(), (MDNS_ADDR, MDNS_PORT))
        seen = set()
        deadline = time.time() + 4
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
                ip = addr[0]
                if ip not in seen and not ip.startswith("224."):
                    seen.add(ip)
                    add_host(ip, method="mDNS")
                    count += 1
            except socket.timeout:
                break
            except Exception:
                pass
        sock.close()
    except Exception as e:
        print(f"[mDNS]   Error: {e}")
    print(f"[mDNS]   {count} dispositivo(s) mDNS encontrado(s)")


# ── Método 6: NetBIOS (Windows, Samba, NAS) ───────────────────
NETBIOS_PORT = 137
NETBIOS_QUERY = (
    b"\x82\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    b"\x20\x43\x4b\x41\x41\x41\x41\x41\x41\x41\x41\x41"
    b"\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41"
    b"\x41\x41\x41\x41\x41\x41\x41\x41\x41\x00"
    b"\x00\x21\x00\x01"
)


def _netbios_probe(ip_str):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        s.sendto(NETBIOS_QUERY, (ip_str, NETBIOS_PORT))
        data, _ = s.recvfrom(1024)
        s.close()
        if data:
            # Intentar extraer nombre NetBIOS
            try:
                name_raw = data[57:72].decode("ascii", errors="ignore").strip()
                name = re.sub(r"[^\x20-\x7E]", "", name_raw).strip()
                return ip_str, name if name else None
            except Exception:
                return ip_str, None
    except Exception:
        pass
    return None, None


def method_netbios(network):
    print("[NetBIOS] Buscando equipos Windows/Samba...")
    ips = [str(ip) for ip in ipaddress.IPv4Network(network, strict=False).hosts()]
    count = 0
    with ThreadPoolExecutor(max_workers=100) as ex:
        futures = {ex.submit(_netbios_probe, ip): ip for ip in ips}
        for f in as_completed(futures):
            ip, name = f.result()
            if ip:
                add_host(ip, hostname=name, method="NetBIOS")
                count += 1
    print(f"[NetBIOS] {count} equipo(s) Windows/Samba encontrado(s)")


# ── Método 7: Leer caché ARP del sistema ─────────────────────
def method_arp_cache(network):
    print("[ARP-OS] Leyendo caché ARP del sistema operativo...")
    net = ipaddress.IPv4Network(network, strict=False)
    count = 0
    try:
        out = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL)
        pat = re.compile(
            r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\s+([\da-fA-F]{2}[-:][\da-fA-F]{2}[-:][\da-fA-F]{2}[-:][\da-fA-F]{2}[-:][\da-fA-F]{2}[-:][\da-fA-F]{2})"
        )
        for m in pat.finditer(out):
            ip, mac = m.group(1), m.group(2).replace("-", ":")
            if ip.endswith(".255") or ip.endswith(".0"):
                continue
            try:
                if ipaddress.IPv4Address(ip) in net:
                    add_host(ip, mac=mac, method="ARP-OS")
                    count += 1
            except ValueError:
                pass
    except Exception as e:
        print(f"[ARP-OS] Error: {e}")
    print(f"[ARP-OS] {count} entrada(s) en el caché ARP")


# ── Resolver hostnames faltantes ─────────────────────────────
def enrich_hostnames():
    print("[DNS]    Resolviendo hostnames...")
    def _resolve(ip):
        h = resolve_hostname(ip)
        if h:
            add_host(ip, hostname=h, method="DNS")
    with ThreadPoolExecutor(max_workers=50) as ex:
        list(ex.map(_resolve, list(discovered.keys())))


# ── Mostrar resultados ────────────────────────────────────────
def print_results(local_ip, elapsed):
    hosts = sorted(discovered.items(), key=lambda x: ipaddress.IPv4Address(x[0]))

    print("\n" + "=" * 80)
    print(f"  {'IP':<18} {'MAC':<20} {'HOSTNAME':<25} {'VIA'}")
    print("=" * 80)
    for ip, info in hosts:
        mac = info["mac"]
        hostname = ", ".join(info["hostnames"]) if info["hostnames"] else "—"
        methods = "+".join(sorted(info["methods"]))
        marker = "  <-- (tú)" if ip == local_ip else ""
        print(f"  {ip:<18} {mac:<20} {hostname[:24]:<25} {methods}{marker}")
    print("=" * 80)
    print(f"\n[+] {len(hosts)} dispositivo(s) encontrado(s) en {elapsed:.1f}s")
    print("\nLeyenda de métodos:")
    print("  ARP=Scapy ARP  ARP-OS=Caché ARP  PING=ICMP  TCP=Puerto TCP")
    print("  SSDP=Smart TV/IoT/UPnP  mDNS=Apple/Google  NetBIOS=Windows")


# ── Main ──────────────────────────────────────────────────────
def main():
    print("=" * 80)
    print("        ESCANER DE RED LOCAL - DESCUBRIMIENTO MULTI-PROTOCOLO")
    print("=" * 80)

    local_ip, auto_network = get_local_info()

    if len(sys.argv) > 1:
        target_network = sys.argv[1]
    elif auto_network:
        target_network = auto_network
    else:
        print("[!] Uso: python network_scanner.py 192.168.1.0/24")
        sys.exit(1)

    try:
        ipaddress.IPv4Network(target_network, strict=False)
    except ValueError:
        print(f"[!] Red inválida: {target_network}")
        sys.exit(1)

    print(f"[*] IP local   : {local_ip}")
    print(f"[*] Red target : {target_network}")
    print(f"[*] Iniciando descubrimiento con 7 métodos en paralelo...\n")

    start = datetime.now()

    # Lanzar métodos independientes en threads paralelos
    threads = [
        threading.Thread(target=method_arp_scapy,  args=(target_network, local_ip), daemon=True),
        threading.Thread(target=method_ping_sweep,  args=(target_network,), daemon=True),
        threading.Thread(target=method_ssdp,        daemon=True),
        threading.Thread(target=method_mdns,        daemon=True),
        threading.Thread(target=method_netbios,     args=(target_network,), daemon=True),
        threading.Thread(target=method_arp_cache,   args=(target_network,), daemon=True),
    ]

    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # TCP probe solo a IPs que aún no han sido encontradas
    method_tcp_probe(target_network)

    # Resolver hostnames de lo encontrado
    enrich_hostnames()

    elapsed = (datetime.now() - start).total_seconds()

    if discovered:
        print_results(local_ip, elapsed)
    else:
        print("\n[-] No se encontraron hosts.")


if __name__ == "__main__":
    main()
