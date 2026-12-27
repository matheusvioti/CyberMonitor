# =============================================================
# CyberMonitor - dns_monitor2.py (Windows + Linux/WSL)
# =============================================================

import os
import sys
import json
import re
import time
import platform
import subprocess
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

from modules._common import pasta_logs

def _dns_atual():
    if platform.system() == "Windows":
        cmd = (
            "powershell -NoProfile -Command "
            "\"Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
            "Where-Object { $_.ServerAddresses } | "
            "Select-Object -ExpandProperty ServerAddresses\""
        )
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=10)
            if r.returncode != 0:
                return []
            ips = []
            for linha in r.stdout.splitlines():
                linha = linha.strip()
                if not linha:
                    continue
                encontrados = re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", linha)
                ips.extend(encontrados)
            return list(dict.fromkeys(ips))
        except Exception:
            return []
    else:
        try:
            with open("/etc/resolv.conf", "r") as f:
                ips = []
                for linha in f:
                    linha = linha.strip()
                    if linha.startswith("nameserver"):
                        partes = linha.split()
                        if len(partes) >= 2:
                            ip = partes[1]
                            if re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", ip):
                                ips.append(ip)
                return list(dict.fromkeys(ips))
        except Exception:
            return []

def monitorar(intervalo=30, callback=None):
    print(f"[DNS] Monitorando DNS a cada {intervalo}s...")
    dns_esperado = _dns_atual()
    print(f"[DNS] DNS esperado: {dns_esperado}")
    if not dns_esperado:
        print("[DNS] AVISO: nenhum DNS detectado. Verifique a rede.")
    while True:
        try:
            time.sleep(intervalo)
            dns_atual = _dns_atual()
            if not dns_atual:
                continue
            if dns_esperado and dns_atual != dns_esperado:
                print(f"\n[DNS] ALERTA: DNS mudou")
                print(f"      Antes : {dns_esperado}")
                print(f"      Agora : {dns_atual}")
                _registrar_alerta(dns_esperado, dns_atual)
                if callback:
                    callback(dns_esperado, dns_atual)
                dns_esperado = dns_atual
        except KeyboardInterrupt:
            print("\n[DNS] Encerrando.")
            break
        except Exception as e:
            print(f"[DNS] Erro: {e}")
            time.sleep(intervalo)

def _registrar_alerta(antes, depois):
    try:
        caminho = os.path.join(pasta_logs(), "dns_alerts.jsonl")
        entrada = {
            "ts": datetime.now().isoformat(timespec="seconds"),
            "dns_antes": antes,
            "dns_depois": depois,
            "tipo": "dns_spoofing",
        }
        with open(caminho, "a", encoding="utf-8") as f:
            f.write(json.dumps(entrada, ensure_ascii=False) + "\n")
    except Exception:
        pass

if __name__ == "__main__":
    monitorar()

