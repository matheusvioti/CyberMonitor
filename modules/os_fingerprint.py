# =============================================================
# CyberMonitor - os_fingerprint2.py (Windows + Linux/WSL)
# =============================================================

import os
import sys
import json
import re
import glob
import platform
import subprocess
import argparse
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

from modules._common import (
    CONFIG, timestamp_arquivo, calcular_sha256,
    metadados_host, pasta_reports, registrar_auditoria,
    validar_autorizacao, imprimir_resumo,
)

def executar_comando(cmd, timeout=15):
    enc = "cp850" if platform.system() == "Windows" else "utf-8"
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
            encoding=enc, errors="replace", timeout=timeout,
            shell=True, check=False)
        return r.stdout + (("\n" + r.stderr) if r.stderr else "")
    except Exception:
        return ""

def achar_devices_mais_recente(pasta):
    padrao = os.path.join(pasta, "DEVICES-*.json")
    arquivos = sorted(glob.glob(padrao))
    return arquivos[-1] if arquivos else None

def carregar_devices(caminho):
    with open(caminho, "r", encoding="utf-8") as f:
        return json.load(f)

_RE_TTL = re.compile(r"TTL[=\s]+(\d+)", re.IGNORECASE)

def pingar(ip, timeout_ms=500):
    if platform.system() == "Windows":
        cmd = f"ping -n 1 -w {timeout_ms} {ip}"
    else:
        cmd = f"ping -c 1 -W 1 {ip}"
    saida = executar_comando(cmd)
    ttl = None
    m = _RE_TTL.search(saida)
    if m:
        try:
            ttl = int(m.group(1))
        except ValueError:
            ttl = None
    respondeu = ttl is not None
    return respondeu, ttl, saida

def inferir_so(ttl):
    if ttl is None:
        return "desconhecido", "Sem resposta a ICMP (host pode ter ICMP bloqueado)."
    if ttl >= 250:
        return "rede", "Provavel equipamento de rede (roteador, switch gerenciado)."
    if ttl >= 120:
        return "windows", "Provavel Windows (TTL inicial 128)."
    if ttl >= 60:
        return "linux_mac_android", "Provavel Linux/macOS/Android (TTL inicial 64)."
    if ttl >= 30:
        return "windows_antigo", "Provavel Windows 95/98 (raro hoje)."
    return "desconhecido", f"TTL atipico ({ttl})."

def gerar_relatorio_json(resultado, pasta):
    nome = f"OSFINGERPRINT-{timestamp_arquivo()}.json"
    caminho = os.path.join(pasta, nome)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False, indent=2)
    return caminho, calcular_sha256(caminho)

def gerar_relatorio_txt(resultado, pasta, hash_json):
    nome = f"OSFINGERPRINT-{timestamp_arquivo()}.txt"
    caminho = os.path.join(pasta, nome)
    L = []
    L.append("=" * 60)
    L.append("CYBERMONITOR - IMPRESSAO DIGITAL DE SO (TTL)")
    L.append("=" * 60)
    for k, v in resultado["metadados"].items():
        L.append(f"{k.capitalize():<18}: {v}")
    L.append(f"{'Autorizacao':<18}: {resultado['autorizacao']}")
    L.append(f"{'Fonte (DEVICES)':<18}: {resultado['fonte_devices']}")
    L.append("")
    L.append("-" * 60)
    L.append("RESUMO")
    L.append("-" * 60)
    for so, qtd in resultado["contagem_por_so"].items():
        L.append(f"  {so:<22}: {qtd}")
    L.append(f"  {'TOTAL':<22}: {len(resultado['dispositivos'])}")
    L.append("")
    L.append("-" * 60)
    L.append("DISPOSITIVOS")
    L.append("-" * 60)
    L.append(f"  {'IP':<16} {'PAPEL':<14} {'TTL':<6} {'SO PROVAVEL'}")
    for d in resultado["dispositivos"]:
        L.append(
            f"  {d['ip']:<16} {d['papel']:<14} "
            f"{str(d.get('ttl', '?')):<6} {d.get('so_provavel', 'desconhecido')}"
        )
        L.append(f"      {d.get('observacao', '')}")
    L.append("")
    L.append("-" * 60)
    L.append("NOTAS DE HONESTIDADE")
    L.append("-" * 60)
    L.append("  A inferencia de SO por TTL e PROBABILISTICA, nao certeira.")
    L.append("  Um host pode ser configurado com TTL inicial diferente do padrao.")
    L.append("  'Sem resposta' significa que o host bloqueia ICMP, nao que")
    L.append("  esteja offline ou inseguro.")
    L.append("")
    L.append("-" * 60)
    L.append("INTEGRIDADE")
    L.append("-" * 60)
    L.append(f"  SHA-256 do JSON: {hash_json}")
    L.append("")
    L.append("Fim do relatorio.")
    with open(caminho, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    return caminho

def executar_fingerprint(autorizacao=None, devices_path=None):
    ok, texto_aut = validar_autorizacao(autorizacao)
    if not ok:
        return {"erro": texto_aut}
    pasta = pasta_reports()
    if not devices_path:
        devices_path = achar_devices_mais_recente(pasta)
    if not devices_path or not os.path.isfile(devices_path):
        return {
            "erro": (
                "Nenhum DEVICES-*.json encontrado em reports/. "
                "Rode primeiro: python -m modules.device_scanner --autorizado ..."
            )
        }
    try:
        devices_json = carregar_devices(devices_path)
    except Exception as e:
        return {"erro": f"Falha ao ler {devices_path}: {e}"}
    dispositivos_base = devices_json.get("dispositivos", [])
    if not dispositivos_base:
        return {"erro": "O DEVICES mais recente nao tem dispositivos."}
    resultado_dispositivos = []
    for d in dispositivos_base:
        ip = d.get("ip")
        if not ip:
            continue
        respondeu, ttl, _ = pingar(ip, timeout_ms=500)
        so, obs = inferir_so(ttl)
        resultado_dispositivos.append({
            "ip": ip,
            "papel": d.get("papel", "desconhecido"),
            "mac": d.get("mac", ""),
            "respondeu_ping": respondeu,
            "ttl": ttl,
            "so_provavel": so,
            "observacao": obs,
        })
    contagem = {}
    for d in resultado_dispositivos:
        so = d["so_provavel"]
        contagem[so] = contagem.get(so, 0) + 1
    resultado = {
        "data_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "metadados": metadados_host(),
        "autorizacao": texto_aut,
        "fonte_devices": os.path.basename(devices_path),
        "contagem_por_so": contagem,
        "dispositivos": resultado_dispositivos,
    }
    registrar_auditoria(
        "os_fingerprint", "execucao",
        detalhes={
            "fonte": os.path.basename(devices_path),
            "total": len(resultado_dispositivos),
            "metodo": "ping + inferencia TTL",
        },
        autorizacao=texto_aut,
    )
    caminho_json, hash_json = gerar_relatorio_json(resultado, pasta)
    caminho_txt = gerar_relatorio_txt(resultado, pasta, hash_json)
    return {
        "resultado": resultado,
        "arquivo_json": caminho_json,
        "arquivo_txt": caminho_txt,
        "sha256_json": hash_json,
    }

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberMonitor - os_fingerprint")
    parser.add_argument("--autorizado", dest="autorizacao", default=None)
    parser.add_argument("--devices", dest="devices", default=None,
                        help="Caminho do DEVICES-*.json (opcional).")
    args = parser.parse_args()
    print("=" * 60)
    print("CYBERMONITOR - os_fingerprint")
    print("=" * 60)
    saida = executar_fingerprint(autorizacao=args.autorizacao, devices_path=args.devices)
    if saida.get("erro"):
        print(f"\nERRO: {saida['erro']}")
        sys.exit(1)
    r = saida["resultado"]
    print(f"\nFonte: {r['fonte_devices']}")
    print(f"Autoriz.: {r['autorizacao']}")
    print("\nDispositivos:")
    print(f"  {'IP':<16} {'PAPEL':<14} {'TTL':<6} {'SO PROVAVEL'}")
    for d in r["dispositivos"]:
        print(f"  {d['ip']:<16} {d['papel']:<14} {str(d.get('ttl', '?')):<6} {d.get('so_provavel', 'desconhecido')}")
    imprimir_resumo("SO", r["contagem_por_so"], {
        "JSON": saida["arquivo_json"],
        "TXT": saida["arquivo_txt"],
        "SHA-256": saida["sha256_json"],
    })

