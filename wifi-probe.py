import ipaddress
import platform
import shutil
import socket
import subprocess
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

try:
    import speedtest
except ImportError:
    speedtest = None


def get_wifi_name():
    system = platform.system()

    try:
        if system == "Windows":
            out = subprocess.check_output(
                ["netsh", "wlan", "show", "interfaces"],
                text=True,
                errors="replace",
                timeout=3,
            )
            for line in out.splitlines():
                if "SSID" in line and "BSSID" not in line:
                    return line.split(":", 1)[1].strip()

        elif system == "Darwin":
            out = subprocess.check_output(
                ["networksetup", "-getairportnetwork", "en0"],
                text=True,
                errors="replace",
                timeout=3,
            )
            if ":" in out:
                return out.split(":", 1)[1].strip()

        elif system == "Linux":
            if shutil.which("iwgetid"):
                ssid = subprocess.check_output(
                    ["iwgetid", "-r"], text=True, errors="replace", timeout=3
                ).strip()
                if ssid:
                    return ssid
            if shutil.which("nmcli"):
                out = subprocess.check_output(
                    ["nmcli", "-t", "-f", "ACTIVE,SSID", "dev", "wifi"],
                    text=True,
                    errors="replace",
                    timeout=3,
                )
                for line in out.splitlines():
                    if line.startswith("yes:"):
                        return line.split(":", 1)[1].strip()
    except Exception:
        pass

    return "Unavailable"


def get_local_ip_and_subnet():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
    return local_ip, network


def probe_host(ip_str):
    common_ports = (80, 443, 22, 445, 53, 8080, 62078)
    is_alive = False

    for port in common_ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.25)
            if s.connect_ex((ip_str, port)) == 0:
                is_alive = True
                break

    try:
        hostname = socket.gethostbyaddr(ip_str)[0]
        is_alive = True
    except (socket.herror, socket.gaierror, OSError):
        hostname = "Unknown Device"

    return ip_str, hostname, is_alive


def scan_network(network):
    hosts = [str(ip) for ip in network.hosts()]
    active_devices = []

    with ThreadPoolExecutor(max_workers=60) as executor:
        for ip_str, hostname, is_alive in executor.map(probe_host, hosts):
            if is_alive:
                active_devices.append((ip_str, hostname))

    return active_devices


def run_speedtest():
    if speedtest is not None:
        try:
            st = speedtest.Speedtest(secure=True)
            st.get_best_server()
            dl = st.download() / 1_000_000
            ul = st.upload() / 1_000_000
            ping = st.results.ping
            return f"Download: {dl:.2f} Mbps | Upload: {ul:.2f} Mbps | Ping: {ping:.1f} ms"
        except Exception:
            pass

    url = "https://cloudflare.com"
    start = time.perf_counter()
    with urllib.request.urlopen(url, timeout=15) as resp:
        data = resp.read()
    elapsed = time.perf_counter() - start
    mbps = (len(data) * 8) / (elapsed * 1_000_000)
    return f"Download: {mbps:.2f} Mbps"


if __name__ == "__main__":
    print(f"OS: {platform.system()} ({platform.machine()})")
    print(f"Wi-Fi: {get_wifi_name()}")

    local_ip, subnet = get_local_ip_and_subnet()
    print(f"IP: {local_ip} | Subnet: {subnet}\n")

    t0 = time.time()
    devices = scan_network(subnet)
    print(f"Devices ({len(devices)} found in {time.time() - t0:.1f}s):")
    for ip, name in devices:
        tag = " (This Device)" if ip == local_ip else ""
        print(f"  - {ip:<15} | {name}{tag}")

    print("\nSpeedtest:")
    print(run_speedtest())
