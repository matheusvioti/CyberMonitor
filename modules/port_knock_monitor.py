# =============================================================
# CyberMonitor - port_knock_monitor2.py (Windows + Linux/WSL)
# =============================================================

import os
import sys
import json
import time
import re
import platform
import subprocess
from collections import defaultdict
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

from modules._common import pasta_logs

def _conexoes_atuais():
    if platform.system() == "Windows":
        cmd = (
            "powershell -NoProfile -Command "
            "\"Get-NetTCPConnection -ErrorAction SilentlyContinue | "
            "Where-Object { $_.RemoteAddress -ne '127.0.0.1' -and $_.RemoteAddress -ne '::1' } | "
            "Select-Object RemoteAddress, RemotePort | ConvertTo-Json -Compress\""
        )
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                timeout=10, encoding="utf-8", errors="replace")
            if not r.stdout or not r.stdout.strip().startswith("["):
                if r.stdout and r.stdout.strip().startswith("{"):
                    d = json.loads(r.stdout)
                    return [(d.get("RemoteAddress"), d.get("RemotePort"))]
                return []
            lista = json.loads(r.stdout)
            return [(d.get("RemoteAddress"), d.get("RemotePort")) for d in lista]
        except Exception:
            return []
    else:
        # Linux: ss -tn
        saida = ""
        try:
            r = subprocess.run(["ss", "-tn"], capture_output=True, text=True, timeout=10)
            saida = r.stdout
        except Exception:
            return []
        resultado = []
        for linha in saida.splitlines():
            # Formato: State  Recv-Q  Send-Q  Local Address:Port  Peer Address:Port
            partes = linha.split()
            if len(partes) < 5:
                continue
            peer = partes[4]
            if ":" not in peer:
                continue
            ip, porta = peer.rsplit(":", 1)
            if ip.startswith("127.") or ip == "::1" or ip == "[::1]":
                continue
            try:
                resultado.append((ip, int(porta)))
            except ValueError:
                continue
        return resultado

def monitorar(intervalo=10, limite_portas=10, callback=None):
    print(f"[PORT] Monitorando scans a cada {intervalo}s (limite: {limite_portas} portas)...")
    historico = defaultdict(set)
    while True:
        try:
            time.sleep(intervalo)
            conexoes = _conexoes_atuais()
            por_ip = defaultdict(set)
            for ip, porta in conexoes:
                if ip and porta:
                    por_ip[ip].add(porta)
            for ip, portas in por_ip.items():
                if ip.startswith("127.") or ip == "::1":
                    continue
                historico[ip].update(portas)
                if len(historico[ip]) >= limite_portas:
                    print(f"\n[PORT] ALERTA: scan detectado de {ip}")
                    print(f"       Portas tentadas: {len(historico[ip])}")
                    _registrar_alerta(ip, list(historico[ip]))
                    if callback:
                        callback(ip, list(historico[ip]))
                    historico[ip].clear()
        except KeyboardInterrupt:
            print("\n[PORT] Encerrando.")
            break
        except Exception as e:
            print(f"[PORT] Erro: {e}")
            time.sleep(intervalo)

def _registrar_alerta(ip, portas):
    try:
        caminho = os.path.join(pasta_logs(), "port_scan_alerts.jsonl")
        entrada = {
            "ts": datetime.now().isoformat(timespec="seconds"),
            "ip": ip,
            "portas": portas,
            "total": len(portas),
            "tipo": "port_scan",
        }
        with open(caminho, "a", encoding="utf-8") as f:
            f.write(json.dumps(entrada, ensure_ascii=False) + "\n")
    except Exception:
        pass

if __name__ == "__main__":
    monitorar()

