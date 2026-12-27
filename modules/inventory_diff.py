# =============================================================
# CyberMonitor - Modulo: inventory_diff.py
# Compara dois relatorios DEVICES-*.json (o anterior mais recente
# e o atual) e lista o que mudou.
#
# Uso:
#   python -m modules.inventory_diff
#   python -m modules.inventory_diff --autorizado "Rede propria, casa"
#   python -m modules.inventory_diff --antes reports/DEVICES-A.json --depois reports/DEVICES-B.json
# =============================================================

import os
import sys
import json
import glob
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


# -------------------------------------------------------------
# 1) Localizar arquivos DEVICES-*.json
# -------------------------------------------------------------

def listar_devices(pasta):
    """
    Retorna lista de caminhos DEVICES-*.json, ordenada do mais
    antigo para o mais novo (pelo nome, que tem timestamp).
    """
    padrao = os.path.join(pasta, "DEVICES-*.json")
    arquivos = sorted(glob.glob(padrao))
    return arquivos


def carregar_devices(caminho):
    """Le um DEVICES-*.json e devolve o dicionario interno."""
    with open(caminho, "r", encoding="utf-8") as f:
        return json.load(f)


# -------------------------------------------------------------
# 2) Diff
# -------------------------------------------------------------

def indexar_por_ip(devices_json):
    """
    Recebe o dict de um DEVICES-*.json e devolve
    {ip: {mac, papel}} para facilitar a comparacao.
    """
    out = {}
    for d in devices_json.get("dispositivos", []):
        ip = d.get("ip", "")
        if not ip:
            continue
        out[ip] = {
            "mac": (d.get("mac") or "").lower(),
            "papel": d.get("papel", "desconhecido"),
        }
    return out


def calcular_mudancas(antes, depois, gateway):
    """
    antes/depois: dicts {ip: {mac, papel}}
    gateway: string ou None
    Retorna lista de mudancas: {tipo, ip, nivel, detalhe, mac_antigo, mac_novo}
    """
    mudancas = []

    ips_antes = set(antes.keys())
    ips_depois = set(depois.keys())

    # Sumiram
    for ip in sorted(ips_antes - ips_depois):
        info = antes[ip]
        nivel = "CRITICO" if ip == gateway else "INFO"
        detalhe = (
            "Gateway desapareceu do ARP — sinal de queda ou ataque."
            if ip == gateway
            else "Dispositivo nao aparece mais no ARP (pode ter saido da rede)."
        )
        mudancas.append({
            "tipo": "saiu",
            "ip": ip,
            "nivel": nivel,
            "mac_antigo": info["mac"],
            "mac_novo": None,
            "papel": info["papel"],
            "detalhe": detalhe,
        })

    # Apareceram
    for ip in sorted(ips_depois - ips_antes):
        info = depois[ip]
        if ip == gateway:
            nivel = "ATENCAO"
            detalhe = "Gateway apareceu agora no ARP — confirme se e o seu roteador."
        else:
            nivel = "ATENCAO"
            detalhe = "Dispositivo novo na rede. Verifique se voce reconhece."
        mudancas.append({
            "tipo": "novo",
            "ip": ip,
            "nivel": nivel,
            "mac_antigo": None,
            "mac_novo": info["mac"],
            "papel": info["papel"],
            "detalhe": detalhe,
        })

    # Persistiram — comparar MAC
    for ip in sorted(ips_antes & ips_depois):
        mac_a = antes[ip]["mac"]
        mac_d = depois[ip]["mac"]
        if mac_a and mac_d and mac_a != mac_d:
            nivel = "CRITICO"
            detalhe = (
                "MAC mudou para o mesmo IP. Possivel ARP spoofing ou "
                "troca de equipamento. Investigar."
            )
            mudancas.append({
                "tipo": "mac_mudou",
                "ip": ip,
                "nivel": nivel,
                "mac_antigo": mac_a,
                "mac_novo": mac_d,
                "papel": depois[ip]["papel"],
                "detalhe": detalhe,
            })
        else:
            mudancas.append({
                "tipo": "sem_mudanca",
                "ip": ip,
                "nivel": "INFO",
                "mac_antigo": mac_a,
                "mac_novo": mac_d,
                "papel": depois[ip]["papel"],
                "detalhe": "Sem mudanca.",
            })

    return mudancas


def resumo_por_nivel(mudancas):
    contagem = {"CRITICO": 0, "ATENCAO": 0, "BOM": 0,
                "INFO": 0, "DESCONHECIDO": 0}
    for m in mudancas:
        n = m.get("nivel", "DESCONHECIDO")
        contagem[n] = contagem.get(n, 0) + 1
    return contagem


# -------------------------------------------------------------
# 3) Relatorios
# -------------------------------------------------------------

def _nome_arquivo_base(caminho_json):
    return os.path.basename(caminho_json)


def gerar_relatorio_json(resultado, pasta):
    nome = f"DIFF-{timestamp_arquivo()}.json"
    caminho = os.path.join(pasta, nome)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False, indent=2)
    return caminho, calcular_sha256(caminho)


def gerar_relatorio_txt(resultado, pasta, hash_json):
    nome = f"DIFF-{timestamp_arquivo()}.txt"
    caminho = os.path.join(pasta, nome)

    L = []
    L.append("=" * 60)
    L.append("CYBERMONITOR - DIFF DE DISPOSITIVOS")
    L.append("=" * 60)
    for k, v in resultado["metadados"].items():
        L.append(f"{k.capitalize():<18}: {v}")
    L.append(f"{'Autorizacao':<18}: {resultado['autorizacao']}")
    L.append("")
    L.append(f"Antes : {resultado['arquivo_antes']}")
    L.append(f"Depois: {resultado['arquivo_depois']}")
    L.append("")
    L.append("-" * 60)
    L.append("RESUMO")
    L.append("-" * 60)
    for nivel, qtd in resultado["resumo"].items():
        L.append(f"  {nivel:<12}: {qtd}")
    L.append("")
    L.append("-" * 60)
    L.append("MUDANCAS")
    L.append("-" * 60)
    # Ordena por nivel (CRITICO primeiro)
    ordem = {"CRITICO": 0, "ATENCAO": 1, "INFO": 2, "BOM": 3, "DESCONHECIDO": 4}
    for m in sorted(resultado["mudancas"], key=lambda x: ordem.get(x["nivel"], 9)):
        L.append(f"[{m['nivel']}] {m['tipo']} - {m['ip']} ({m['papel']})")
        if m["mac_antigo"] and m["mac_novo"]:
            L.append(f"    MAC: {m['mac_antigo']} -> {m['mac_novo']}")
        elif m["mac_antigo"]:
            L.append(f"    MAC: {m['mac_antigo']} (sumiu)")
        elif m["mac_novo"]:
            L.append(f"    MAC: {m['mac_novo']} (novo)")
        L.append(f"    {m['detalhe']}")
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


# -------------------------------------------------------------
# 4) Funcao principal
# -------------------------------------------------------------

def executar_diff(autorizacao=None, antes=None, depois=None):
    ok, texto_aut = validar_autorizacao(autorizacao)
    if not ok:
        return {"erro": texto_aut}

    pasta = pasta_reports()

    # Se o usuario passou caminhos, usa. Senao, detecta.
    if antes and depois:
        caminho_antes, caminho_depois = antes, depois
    else:
        arquivos = listar_devices(pasta)
        if len(arquivos) < 2:
            return {
                "erro": (
                    f"Preciso de pelo menos 2 relatorios DEVICES-*.json em reports/. "
                    f"Encontrei {len(arquivos)}. Rode o device_scanner novamente "
                    f"daqui a pouco e tente de novo."
                )
            }
        caminho_antes = arquivos[-2]
        caminho_depois = arquivos[-1]

    try:
        antes_json = carregar_devices(caminho_antes)
        depois_json = carregar_devices(caminho_depois)
    except Exception as e:
        return {"erro": f"Falha ao ler arquivos: {e}"}

    idx_antes = indexar_por_ip(antes_json)
    idx_depois = indexar_por_ip(depois_json)

    # Preferir o gateway do "depois"; fallback ao do "antes"
    gateway = depois_json.get("gateway") or antes_json.get("gateway")

    mudancas = calcular_mudancas(idx_antes, idx_depois, gateway)
    resumo = resumo_por_nivel(mudancas)

    resultado = {
        "data_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "metadados": metadados_host(),
        "autorizacao": texto_aut,
        "arquivo_antes": _nome_arquivo_base(caminho_antes),
        "arquivo_depois": _nome_arquivo_base(caminho_depois),
        "gateway": gateway,
        "resumo": resumo,
        "mudancas": mudancas,
    }

    registrar_auditoria(
        "inventory_diff", "execucao",
        detalhes={
            "antes": os.path.basename(caminho_antes),
            "depois": os.path.basename(caminho_depois),
            "total_mudancas": len(mudancas),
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


# -------------------------------------------------------------
# 5) CLI
# -------------------------------------------------------------

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberMonitor - inventory_diff")
    parser.add_argument("--autorizado", dest="autorizacao", default=None,
                        help="Texto de autorizacao (obrigatorio se config exigir).")
    parser.add_argument("--antes", dest="antes", default=None,
                        help="Caminho do DEVICES antigo (opcional).")
    parser.add_argument("--depois", dest="depois", default=None,
                        help="Caminho do DEVICES novo (opcional).")
    args = parser.parse_args()

    print("=" * 60)
    print("CYBERMONITOR - inventory_diff")
    print("=" * 60)

    saida = executar_diff(
        autorizacao=args.autorizacao,
        antes=args.antes,
        depois=args.depois,
    )
    if saida.get("erro"):
        print(f"\nERRO: {saida['erro']}")
        sys.exit(1)

    r = saida["resultado"]
    print(f"\nAntes : {r['arquivo_antes']}")
    print(f"Depois: {r['arquivo_depois']}")
    print(f"Gateway: {r['gateway']}")
    print("\nMudancas:")
    if not r["mudancas"]:
        print("  (nenhuma)")
    else:
        ordem = {"CRITICO": 0, "ATENCAO": 1, "INFO": 2, "BOM": 3, "DESCONHECIDO": 4}
        for m in sorted(r["mudancas"], key=lambda x: ordem.get(x["nivel"], 9)):
            print(f"  [{m['nivel']}] {m['tipo']} - {m['ip']} ({m['papel']})")

    imprimir_resumo("mudancas", r["resumo"], {
        "JSON": saida["arquivo_json"],
        "TXT": saida["arquivo_txt"],
        "SHA-256": saida["sha256_json"],
    })