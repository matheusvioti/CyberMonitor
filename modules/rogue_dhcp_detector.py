# =============================================================
# CyberMonitor - rogue_dhcp_detector2.py (Windows + Linux/WSL)
# =============================================================

import os
import sys
import json
import socket
import time
import struct
import platform
import subprocess
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

from modules._common import pasta_logs

def _gateway_esperado():
    if platform.system() == "Windows":
        try:
            r = subprocess.run("ipconfig", capture_output=True, text=True,
                encoding="cp850", errors="replace", timeout=5, shell=True)
            for linha in r.stdout.splitlines():
                if "gateway" in linha.lower() and ":" in linha:
                    valor = linha.split(":", 1)[1].strip()
                    if valor.count(".") == 3:
                        return valor
        except Exception:
            pass
        return None
    else:
        try:
            r = subprocess.run("ip route | awk '/default/ {print $3}'",
                capture_output=True, text=True, timeout=5, shell=True)
            saida = r.stdout.strip()
            if saida and saida.count(".") == 3:
                return saida
        except Exception:
            pass
        return None

def monitorar(duracao=60, callback=None):
    gateway = _gateway_esperado()
    if not gateway:
        print("[DHCP] Gateway nao encontrado. Abortando.")
        return
    print(f"[DHCP] Gateway esperado: {gateway}")
    print(f"[DHCP] Monitorando por {duracao}s...")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        s.settimeout(5)
    except PermissionError:
        print("[DHCP] Precisa de Admin/root para capturar pacotes raw.")
        return
    except Exception as e:
        print(f"[DHCP] Erro ao abrir socket: {e}")
        return
    inicio = time.time()
    servidores_detectados = set()
    while time.time() - inicio < duracao:
        try:
            pacote, addr = s.recvfrom(65535)
            ip_origem = addr[0]
            if ip_origem == gateway:
                continue
            if ip_origem not in servidores_detectados:
                servidores_detectados.add(ip_origem)
                print(f"\n[DHCP] ALERTA: DHCP falso detectado")
                print(f"       IP do servidor: {ip_origem}")
                print(f"       Esperado      : {gateway}")
                _registrar_alerta(ip_origem, gateway)
                if callback:
                    callback(ip_origem, gateway)
        except socket.timeout:
            continue
        except KeyboardInterrupt:
            break
        except Exception as e:
            print(f"[DHCP] Erro: {e}")
            time.sleep(1)
    s.close()
    print(f"\n[DHCP] Monitoramento concluido. Servidores detectados: {servidores_detectados or 'nenhum'}")

def _registrar_alerta(ip_falso, ip_esperado):
    try:
        caminho = os.path.join(pasta_logs(), "dhcp_alerts.jsonl")
        entrada = {
            "ts": datetime.now().isoformat(timespec="seconds"),
            "ip_falso": ip_falso,
            "ip_esperado": ip_esperado,
            "tipo": "rogue_dhcp",
        }
        with open(caminho, "a", encoding="utf-8") as f:
            f.write(json.dumps(entrada, ensure_ascii=False) + "\n")
    except Exception:
        pass

if __name__ == "__main__":
    monitorar(duracao=60)

