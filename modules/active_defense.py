# =============================================================
# CyberMonitor - Modulo: active_defense.py
# v8 - honeypot + ARP + DNS + port knock + rogue DHCP
# + janela Tkinter + notificacao via PowerShell + bloqueio
# + banco de atacantes.
# =============================================================

import os
import sys
import json
import socket
import subprocess
import threading
import time
import re
import argparse
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

from modules._common import (
    CONFIG, timestamp_arquivo, metadados_host,
    pasta_reports, pasta_logs, registrar_auditoria,
    validar_autorizacao,
)
from wifi_audit import executar_comando

try:
    from modules.arp_monitor import monitorar as arp_monitorar
except Exception:
    arp_monitorar = None
try:
    from modules.dns_monitor import monitorar as dns_monitorar
except Exception:
    dns_monitorar = None
try:
    from modules.port_knock_monitor import monitorar as port_monitorar
except Exception:
    port_monitorar = None
try:
    from modules.rogue_dhcp_detector import monitorar as dhcp_monitorar
except Exception:
    dhcp_monitorar = None


PORTAS_HONEYPOT = [2222, 8081, 2323]
WHITELIST_PADRAO = ["192.168.1.1", "192.168.1.100", "127.0.0.1"]
INTERVALO_BLOQUEIO = 60
ARQUIVO_ATACANTES = "atacantes.json"


# -------------------------------------------------------------
# 1) Identificacao
# -------------------------------------------------------------

def obter_mac_por_ip(ip):
    try:
        saida = executar_comando("arp -a")
        for linha in saida.splitlines():
            if ip in linha:
                match = re.search(r"([0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2}", linha)
                if match:
                    return match.group(0).lower().replace("-", ":")
    except Exception:
        pass
    return None


def obter_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def obter_ttl(ip):
    try:
        saida = executar_comando(f"ping -n 1 -w 500 {ip}")
        match = re.search(r"TTL[=\s]+(\d+)", saida, re.IGNORECASE)
        if match:
            return int(match.group(1))
    except Exception:
        pass
    return None


def inferir_so_por_ttl(ttl):
    if ttl is None:
        return "desconhecido"
    if ttl >= 250:
        return "rede"
    if ttl >= 120:
        return "windows"
    if ttl >= 60:
        return "linux_mac_android"
    if ttl >= 30:
        return "windows_antigo"
    return "desconhecido"


def identificar_atacante(ip, user_agent=""):
    mac = obter_mac_por_ip(ip)
    hostname = obter_hostname(ip)
    ttl = obter_ttl(ip)
    so = inferir_so_por_ttl(ttl)
    return {
        "ip": ip,
        "mac": mac,
        "hostname": hostname,
        "ttl": ttl,
        "so_provavel": so,
        "user_agent": user_agent,
    }


# -------------------------------------------------------------
# 2) Banco de atacantes
# -------------------------------------------------------------

def carregar_atacantes():
    pasta_logs()
    caminho = os.path.join(pasta_logs(), ARQUIVO_ATACANTES)
    if not os.path.isfile(caminho):
        return {}
    try:
        with open(caminho, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def salvar_atacantes(dados):
    pasta_logs()
    caminho = os.path.join(pasta_logs(), ARQUIVO_ATACANTES)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(dados, f, ensure_ascii=False, indent=2)


def _garantir_lista(v):
    if isinstance(v, list):
        return v
    if v is None:
        return []
    return [v]


def registrar_atacante(ip, porta, user_agent="", tipo="honeypot"):
    banco = carregar_atacantes()
    agora = datetime.now().isoformat(timespec="seconds")

    if ip not in banco:
        banco[ip] = {
            "primeira_deteccao": agora,
            "ultima_deteccao": agora,
            "total_tentativas": 0,
            "portas": [],
            "user_agents": [],
            "tipos": [],
            "identificacao": identificar_atacante(ip, user_agent),
        }

    atac = banco[ip]
    atac["portas"] = _garantir_lista(atac.get("portas"))
    atac["user_agents"] = _garantir_lista(atac.get("user_agents"))
    atac["tipos"] = _garantir_lista(atac.get("tipos"))

    atac["ultima_deteccao"] = agora
    atac["total_tentativas"] = int(atac.get("total_tentativas", 0)) + 1

    if porta and porta not in atac["portas"]:
        atac["portas"].append(porta)
    if user_agent and user_agent not in atac["user_agents"]:
        atac["user_agents"].append(user_agent)
    if tipo and tipo not in atac["tipos"]:
        atac["tipos"].append(tipo)

    atac["identificacao"] = identificar_atacante(ip, user_agent)

    salvar_atacantes(banco)
    return atac


# -------------------------------------------------------------
# 3) Bloqueio
# -------------------------------------------------------------

def bloquear_ip(ip, motivo="CyberMonitor"):
    nome_regra = f"CyberMonitor-Block-{ip}"
    cmd = [
        "powershell", "-Command",
        f"New-NetFirewallRule -DisplayName '{nome_regra}' -Direction Inbound -RemoteAddress {ip} -Action Block -Enabled True -Profile Any"
    ]
    try:
        resultado = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        if resultado.returncode == 0:
            return True, f"IP {ip} bloqueado no firewall."
        return False, f"Erro: {resultado.stderr[:200]}"
    except Exception as e:
        return False, f"Erro: {e}"


# -------------------------------------------------------------
# 4) NOTIFICACAO NATIVA via PowerShell (funciona via Task Scheduler)
# -------------------------------------------------------------

def notificar_nativo(titulo, mensagem):
    """
    Mostra notificacao nativa do Windows usando PowerShell.
    Funciona mesmo via Task Scheduler (usa Windows.UI.Notifications).
    """
    try:
        # Escapa aspas e caracteres especiais
        titulo_esc = titulo.replace('"', '`"').replace("'", "''")[:64]
        mensagem_esc = mensagem.replace('"', '`"').replace("'", "''").replace("\n", " ")[:200]

        ps_script = (
            "try { "
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; "
            "[Windows.UI.Notifications.ToastNotification, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; "
            "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; "
            "$template = '<toast><visual><binding template=\"ToastGeneric\">"
            "<text>" + titulo_esc + "</text>"
            "<text>" + mensagem_esc + "</text>"
            "</binding></visual></toast>'; "
            "$xml = New-Object Windows.Data.Xml.Dom.XmlDocument; "
            "$xml.LoadXml($template); "
            "$toast = New-Object Windows.UI.Notifications.ToastNotification $xml; "
            "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('CyberMonitor').Show($toast) "
            "} catch { }"
        )

        subprocess.run(
            ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", ps_script],
            capture_output=True,
            timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    except Exception:
        pass


# -------------------------------------------------------------
# 5) Janela Tkinter (so funciona em terminal interativo)
# -------------------------------------------------------------

def mostrar_relatorio_ataque(info, titulo="ATAQUE DETECTADO"):
    def _mostrar():
        try:
            import tkinter as tk

            ident = info.get("identificacao", {}) or {}
            ip = info.get("ip", "?")
            porta = info.get("porta", "-")
            tentativas = info.get("total_tentativas", 1)
            primeira = info.get("primeira_deteccao", "?")
            ultima = info.get("ultima_deteccao", "?")
            portas = _garantir_lista(info.get("portas"))
            user_agents = _garantir_lista(info.get("user_agents"))
            tipos = _garantir_lista(info.get("tipos"))

            portas_str = ", ".join(str(p) for p in portas) if portas else "-"
            tipos_str = ", ".join(str(t) for t in tipos) if tipos else "-"
            user_agent_str = str(user_agents[0]) if user_agents else "(vazio)"

            root = tk.Tk()
            root.title("CyberMonitor - " + titulo)
            root.geometry("640x560")
            root.configure(bg="#1a1a1a")
            root.attributes("-topmost", True)

            tk.Label(root, text="[!] " + titulo,
                     font=("Segoe UI", 18, "bold"),
                     fg="#ff4444", bg="#1a1a1a").pack(pady=15)

            frame = tk.Frame(root, bg="#2a2a2a", padx=20, pady=15)
            frame.pack(fill="both", expand=True, padx=20, pady=10)

            detalhes = [
                ("IP de origem", str(ip)),
                ("Porta", str(porta)),
                ("MAC", ident.get("mac") or "desconhecido"),
                ("Hostname", ident.get("hostname") or "desconhecido"),
                ("SO provavel", ident.get("so_provavel") or "desconhecido"),
                ("TTL", str(ident.get("ttl") or "?")),
                ("Tentativas", str(tentativas)),
                ("Tipos de ataque", tipos_str),
                ("Primeira deteccao", str(primeira)),
                ("Ultima deteccao", str(ultima)),
                ("Portas", portas_str),
                ("User-Agent", user_agent_str[:70]),
            ]

            for i, (chave, valor) in enumerate(detalhes):
                tk.Label(frame, text=chave + ":",
                         font=("Segoe UI", 10, "bold"),
                         fg="#00ff88", bg="#2a2a2a", anchor="w").grid(
                    row=i, column=0, sticky="w", pady=3)
                tk.Label(frame, text=str(valor),
                         font=("Consolas", 10),
                         fg="#ffffff", bg="#2a2a2a", anchor="w").grid(
                    row=i, column=1, sticky="w", padx=10, pady=3)

            tk.Button(root, text="Fechar", command=root.destroy,
                      font=("Segoe UI", 11, "bold"),
                      bg="#ff4444", fg="white",
                      padx=30, pady=5).pack(pady=15)
            root.mainloop()
        except Exception:
            pass

    threading.Thread(target=_mostrar, daemon=True).start()


# -------------------------------------------------------------
# 6) Callback comum
# -------------------------------------------------------------

def _callback_ataque(ip, motivo, porta=None, user_agent=""):
    print(f"\n[!] DETECCAO ({motivo}): {ip}")
    try:
        info = registrar_atacante(ip, porta, user_agent, tipo=motivo)
    except Exception as e:
        print(f"    Erro ao registrar: {e}")
        return

    info["porta"] = porta if porta else "-"
    ident = info.get("identificacao", {}) or {}
    print(f"    MAC        : {ident.get('mac') or 'desconhecido'}")
    print(f"    Hostname   : {ident.get('hostname') or 'desconhecido'}")
    print(f"    SO provavel: {ident.get('so_provavel')}")
    print(f"    Tentativas : {info.get('total_tentativas', 1)}")

    # NOTIFICACAO NATIVA (PowerShell - funciona via Task Scheduler)
    msg = (
        f"IP: {ip} | "
        f"Host: {ident.get('hostname') or '?'} | "
        f"SO: {ident.get('so_provavel')} | "
        f"Tentativas: {info.get('total_tentativas', 1)}"
    )
    notificar_nativo(f"CyberMonitor - ATAQUE ({motivo})", msg)

    # JANELA TKINTER (so terminal interativo)
    mostrar_relatorio_ataque(info, titulo=f"ATAQUE ({motivo})")

    if ip in WHITELIST_PADRAO or ip.startswith("127."):
        print(f"    IP na whitelist. Nao sera bloqueado.")
    else:
        ok, msg = bloquear_ip(ip)
        print(f"    {msg}")


# -------------------------------------------------------------
# 7) Honeypot worker
# -------------------------------------------------------------

def honeypot_worker(porta, bloquear_auto, whitelist, ip_bloqueados):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", porta))
        s.listen(5)
        print(f"[+] Honeypot escutando na porta {porta}")
    except Exception as e:
        print(f"[!] Erro ao abrir porta {porta}: {e}")
        return

    while True:
        try:
            conn, addr = s.accept()
            ip_origem = addr[0]
            user_agent = ""
            try:
                conn.settimeout(2)
                dados = conn.recv(1024).decode("utf-8", errors="ignore")
                for linha in dados.splitlines():
                    if linha.lower().startswith("user-agent:"):
                        user_agent = linha.split(":", 1)[1].strip()
                        break
            except Exception:
                pass

            try:
                _callback_ataque(ip_origem, "honeypot", porta, user_agent)
            except Exception as e:
                print(f"[!] Erro no callback honeypot: {e}")

            try:
                if porta == 8081:
                    resposta = (
                        "HTTP/1.1 403 Forbidden\r\n"
                        "Content-Type: text/plain\r\n"
                        "Content-Length: 36\r\n"
                        "\r\n"
                        "Acesso restrito. Tentativa registrada."
                    )
                    conn.sendall(resposta.encode())
                conn.close()
            except Exception:
                pass

        except Exception as e:
            print(f"[!] Erro no honeypot porta {porta}: {e}")


# -------------------------------------------------------------
# 8) Threads dos monitores
# -------------------------------------------------------------

def _rodar_arp():
    if arp_monitorar:
        try:
            arp_monitorar(intervalo=5,
                          callback=lambda ip, a, b: _callback_ataque(ip, "arp_spoofing"))
        except Exception as e:
            print(f"[ARP] Erro: {e}")


def _rodar_dns():
    if dns_monitorar:
        try:
            dns_monitorar(intervalo=30,
                          callback=lambda a, b: _callback_ataque(
                              "gateway_dns", "dns_spoofing"))
        except Exception as e:
            print(f"[DNS] Erro: {e}")


def _rodar_port():
    if port_monitorar:
        try:
            port_monitorar(intervalo=10, limite_portas=10,
                           callback=lambda ip, portas: _callback_ataque(
                               ip, "port_scan"))
        except Exception as e:
            print(f"[PORT] Erro: {e}")


def _rodar_dhcp():
    if dhcp_monitorar:
        try:
            while True:
                dhcp_monitorar(duracao=60,
                               callback=lambda ip, g: _callback_ataque(
                                   ip, "rogue_dhcp"))
        except Exception as e:
            print(f"[DHCP] Erro: {e} (pode precisar de Admin)")


# -------------------------------------------------------------
# 9) Execucao principal
# -------------------------------------------------------------

def executar(autorizacao=None, bloquear=False, portas=None):
    ok, texto_aut = validar_autorizacao(autorizacao)
    if not ok:
        return {"erro": texto_aut}

    portas = portas or PORTAS_HONEYPOT
    whitelist = WHITELIST_PADRAO.copy()
    ip_bloqueados = {}

    print("=" * 60)
    print("CYBERMONITOR - active_defense v8 (multi-camada)")
    print("=" * 60)
    print(f"Autorizacao : {texto_aut}")
    print(f"Honeypot    : {portas}")
    print(f"Bloqueio    : {'ATIVADO' if bloquear else 'DESATIVADO'}")
    print(f"Whitelist   : {whitelist}")
    print(f"ARP monitor : {'ATIVO' if arp_monitorar else 'indisponivel'}")
    print(f"DNS monitor : {'ATIVO' if dns_monitorar else 'indisponivel'}")
    print(f"Port scan   : {'ATIVO' if port_monitorar else 'indisponivel'}")
    print(f"Rogue DHCP  : {'ATIVO' if dhcp_monitorar else 'indisponivel'}")
    print(f"Notificacao : ATIVA (PowerShell)")
    print("\nPressione Ctrl+C para parar.\n")

    for p in portas:
        t = threading.Thread(target=honeypot_worker,
                             args=(p, bloquear, whitelist, ip_bloqueados),
                             daemon=True)
        t.start()
        time.sleep(0.2)

    threading.Thread(target=_rodar_arp, daemon=True).start()
    threading.Thread(target=_rodar_dns, daemon=True).start()
    threading.Thread(target=_rodar_port, daemon=True).start()
    threading.Thread(target=_rodar_dhcp, daemon=True).start()

    try:
        while True:
            time.sleep(60)
    except KeyboardInterrupt:
        print("\n[+] Encerrando active_defense.")
        return {"ok": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberMonitor - active_defense")
    parser.add_argument("--autorizado", dest="autorizacao", default=None)
    parser.add_argument("--bloquear", action="store_true",
                        help="Bloqueia IPs no firewall automaticamente")
    parser.add_argument("--portas", dest="portas", default=None,
                        help="Portas separadas por virgula")
    args = parser.parse_args()

    portas = None
    if args.portas:
        portas = [int(p.strip()) for p in args.portas.split(",")]

    resultado = executar(autorizacao=args.autorizacao,
                         bloquear=args.bloquear,
                         portas=portas)
    if resultado.get("erro"):
        print(f"\nERRO: {resultado['erro']}")
        sys.exit(1)