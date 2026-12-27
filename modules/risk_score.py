# =============================================================
# CyberMonitor - Modulo: risk_score.py
# Calcula pontuacao de risco (0-100) baseada nos achados.
# v2 - inclui checklist manual (WPS, firmware, senha, convidados)
#      e redistribui os maximos: 20+20+20+15+10+15 = 100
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
    timestamp_arquivo, calcular_sha256, metadados_host,
    pasta_reports, registrar_auditoria, validar_autorizacao,
)


def _ultimo(pasta, prefixo):
    arquivos = sorted(glob.glob(os.path.join(pasta, f"{prefixo}*.json")))
    if not arquivos:
        return None, None
    caminho = arquivos[-1]
    try:
        with open(caminho, "r", encoding="utf-8") as f:
            return caminho, json.load(f)
    except Exception:
        return caminho, None


# -------------------------------------------------------------
# Wi-Fi (max 20)
# -------------------------------------------------------------

def _pontuar_wifi(sec):
    if not sec:
        return 0, "sem dados"
    w = sec.get("wifi") or {}
    aut = (w.get("autenticacao") or "").lower()
    enc = (w.get("criptografia") or "").lower()

    pts = 0
    if "wpa3" in aut:
        pts += 12
    elif "wpa2" in aut:
        pts += 10
    elif "wpa" in aut:
        pts += 4

    if "ccmp" in enc or "aes" in enc or "gcmp" in enc:
        pts += 8
    elif "tkip" in enc:
        pts += 3

    return min(pts, 20), f"auth={w.get('autenticacao')}, enc={w.get('criptografia')}"


# -------------------------------------------------------------
# Firewall (max 20)
# -------------------------------------------------------------

def _pontuar_firewall(sec):
    if not sec:
        return 0, "sem dados"
    perfis = (sec.get("firewall") or {}).get("perfis") or {}
    if not perfis:
        return 0, "sem dados"
    total = len(perfis)
    ativos = 0
    for d in perfis.values():
        est = (d.get("estado") or "").lower()
        if "ativ" in est or "ligad" in est or "on" in est:
            ativos += 1
    pts = int(round(20 * ativos / total)) if total else 0
    return pts, f"{ativos}/{total} perfis ativos"


# -------------------------------------------------------------
# Roteador (max 20)
# -------------------------------------------------------------

def _pontuar_router(rt):
    if not rt:
        return 0, "sem dados"
    portas = rt.get("portas") or {}
    pts = 20
    if portas.get("23") or portas.get(23):
        pts -= 12   # Telnet: muito grave
    if portas.get("21") or portas.get(21):
        pts -= 12   # FTP: muito grave
    if portas.get("22") or portas.get(22):
        pts -= 4    # SSH: pode ser intencional
    tem_https = bool(portas.get("443") or portas.get(443))
    if not tem_https:
        pts -= 2    # Painel HTTP: limitacao do modelo
    return max(pts, 0), f"portas={portas}"


# -------------------------------------------------------------
# Dispositivos (max 15)
# -------------------------------------------------------------

def _pontuar_dispositivos(dev):
    if not dev:
        return 0, "sem dados"
    desconhecidos = (dev.get("contagem_por_papel") or {}).get("desconhecido", 0)
    if desconhecidos == 0:
        return 15, "nenhum dispositivo desconhecido"
    if desconhecidos <= 2:
        return 10, f"{desconhecidos} desconhecido(s)"
    return max(15 - desconhecidos * 2, 0), f"{desconhecidos} desconhecidos"


# -------------------------------------------------------------
# Alertas (max 10)
# -------------------------------------------------------------

def _pontuar_alertas(al):
    if not al:
        return 5, "sem relatorio de alertas"
    resumo = al.get("resumo") or {}
    if resumo.get("CRITICO", 0) == 0 and resumo.get("ATENCAO", 0) == 0:
        return 10, "nenhum alerta"
    return max(10 - resumo.get("CRITICO", 0) * 5 - resumo.get("ATENCAO", 0) * 2, 0), \
           f"{resumo.get('CRITICO',0)} critico(s), {resumo.get('ATENCAO',0)} atencao"


# -------------------------------------------------------------
# Checklist manual (max 15) -- NOVO
# -------------------------------------------------------------

def _pontuar_checklist(cl):
    """
    Pontua os 4 itens do checklist:
      - WPS:          ate 4 pts
      - Firmware:     ate 4 pts
      - Senha admin:  ate 4 pts
      - Convidados:   ate 3 pts
    Total: 15 pts.
    """
    if not cl:
        return 0, "sem checklist (rode: python -m modules.checklist)"

    achados = cl.get("achados") or []
    if not achados:
        return 0, "checklist vazio"

    pts_wps = 0
    pts_fw = 0
    pts_senha = 0
    pts_conv = 0

    for a in achados:
        item = (a.get("item") or "").lower()
        nivel = a.get("nivel") or ""
        if "wps" in item:
            if nivel == "BOM":
                pts_wps = 4
            elif nivel == "ATENCAO":
                pts_wps = 2
            elif nivel == "CRITICO":
                pts_wps = 0
            else:
                pts_wps = 1
        elif "firmware" in item:
            if nivel == "BOM":
                pts_fw = 4
            elif nivel == "ATENCAO":
                pts_fw = 3
            elif nivel == "CRITICO":
                pts_fw = 0
            else:
                pts_fw = 1
        elif "senha" in item:
            if nivel == "BOM":
                pts_senha = 4
            elif nivel == "ATENCAO":
                pts_senha = 2
            elif nivel == "CRITICO":
                pts_senha = 0
            else:
                pts_senha = 1
        elif "convidados" in item:
            if nivel == "BOM":
                pts_conv = 3
            elif nivel == "ATENCAO":
                pts_conv = 1
            elif nivel == "CRITICO":
                pts_conv = 0
            else:
                pts_conv = 1

    total = pts_wps + pts_fw + pts_senha + pts_conv
    detalhe = f"wps={pts_wps}/4 fw={pts_fw}/4 senha={pts_senha}/4 conv={pts_conv}/3"
    return total, detalhe


# -------------------------------------------------------------
# Classificacao
# -------------------------------------------------------------

def _classificar(score):
    if score >= 95:
        return "A+", "EXCELENTE"
    if score >= 85:
        return "A", "SOLIDA"
    if score >= 75:
        return "B", "BOA"
    if score >= 65:
        return "C", "REGULAR"
    if score >= 50:
        return "D", "FRACA"
    return "F", "CRITICA"


# -------------------------------------------------------------
# Principal
# -------------------------------------------------------------

def calcular_score():
    pasta = pasta_reports()
    _, sec = _ultimo(pasta, "SECURITY-")
    _, rt = _ultimo(pasta, "ROUTER-")
    _, dev = _ultimo(pasta, "DEVICES-")
    _, al = _ultimo(pasta, "ALERTAS-")
    _, cl = _ultimo(pasta, "CHECKLIST-")  # NOVO

    areas = {}
    areas["wifi"] = _pontuar_wifi(sec)
    areas["firewall"] = _pontuar_firewall(sec)
    areas["router"] = _pontuar_router(rt)
    areas["dispositivos"] = _pontuar_dispositivos(dev)
    areas["alertas"] = _pontuar_alertas(al)
    areas["checklist"] = _pontuar_checklist(cl)  # NOVO

    total = sum(p for p, _ in areas.values())
    classe, rotulo = _classificar(total)

    maximos = {"wifi": 20, "firewall": 20, "router": 20,
               "dispositivos": 15, "alertas": 10, "checklist": 15}
    return {
        "score_total": total,
        "max_total": 100,
        "classificacao": classe,
        "rotulo": rotulo,
        "areas": {nome: {"pontos": p, "detalhe": d, "max": maximos[nome]}
                  for nome, (p, d) in areas.items()},
    }


def gerar_relatorio_json(resultado, pasta):
    nome = f"RISKSCORE-{timestamp_arquivo()}.json"
    caminho = os.path.join(pasta, nome)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False, indent=2)
    return caminho, calcular_sha256(caminho)


def gerar_relatorio_txt(resultado, pasta, hash_json):
    nome = f"RISKSCORE-{timestamp_arquivo()}.txt"
    caminho = os.path.join(pasta, nome)
    L = []
    L.append("=" * 60)
    L.append("CYBERMONITOR - PONTUACAO DE RISCO")
    L.append("=" * 60)
    for k, v in resultado["metadados"].items():
        L.append(f"{k.capitalize():<18}: {v}")
    L.append(f"{'Autorizacao':<18}: {resultado['autorizacao']}")
    L.append("")
    L.append("-" * 60)
    L.append("PONTUACAO POR AREA")
    L.append("-" * 60)
    for nome, info in resultado["areas"].items():
        L.append(f"  {nome.capitalize():<15}: {info['pontos']}/{info['max']}  ({info['detalhe']})")
    L.append("")
    L.append("-" * 60)
    L.append("RESULTADO FINAL")
    L.append("-" * 60)
    L.append(f"  Score  : {resultado['score_total']}/{resultado['max_total']}")
    L.append(f"  Classe : {resultado['classificacao']} ({resultado['rotulo']})")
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


def executar_score(autorizacao=None):
    ok, texto_aut = validar_autorizacao(autorizacao)
    if not ok:
        return {"erro": texto_aut}

    score = calcular_score()
    resultado = {
        "data_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "metadados": metadados_host(),
        "autorizacao": texto_aut,
    }
    resultado.update(score)

    registrar_auditoria(
        "risk_score", "execucao",
        detalhes={"score": score["score_total"], "classe": score["classificacao"]},
        autorizacao=texto_aut,
    )

    pasta = pasta_reports()
    caminho_json, hash_json = gerar_relatorio_json(resultado, pasta)
    caminho_txt = gerar_relatorio_txt(resultado, pasta, hash_json)

    return {
        "resultado": resultado,
        "arquivo_json": caminho_json,
        "arquivo_txt": caminho_txt,
        "sha256_json": hash_json,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberMonitor - risk_score")
    parser.add_argument("--autorizado", dest="autorizacao", default=None)
    args = parser.parse_args()

    print("=" * 60)
    print("CYBERMONITOR - risk_score")
    print("=" * 60)

    saida = executar_score(autorizacao=args.autorizacao)
    if saida.get("erro"):
        print(f"\nERRO: {saida['erro']}")
        sys.exit(1)

    r = saida["resultado"]
    print(f"\nScore  : {r['score_total']}/{r['max_total']}")
    print(f"Classe : {r['classificacao']} ({r['rotulo']})")
    print("\nPor area:")
    for nome, info in r["areas"].items():
        print(f"  {nome:<15}: {info['pontos']}/{info['max']}")

    print("\nRelatorios gerados:")
    print(f"  JSON    : {saida['arquivo_json']}")
    print(f"  TXT     : {saida['arquivo_txt']}")
    print(f"  SHA-256 : {saida['sha256_json']}")