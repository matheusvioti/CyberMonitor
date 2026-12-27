# =============================================================
# CyberMonitor - Modulo: reporter.py
# Gera relatorio unico consolidado (AUDITORIA-COMPLETA-*)
# v3 - inclui secao do checklist manual (WPS, firmware, senha,
#      convidados) no relatorio final.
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
from modules.risk_score import calcular_score


def _ultimo_json(pasta, prefixo):
    arquivos = sorted(glob.glob(os.path.join(pasta, f"{prefixo}*.json")))
    if not arquivos:
        return None
    try:
        with open(arquivos[-1], "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _secao_resumo_executivo(resultado, score):
    L = []
    L.append("1. RESUMO EXECUTIVO")
    L.append("-" * 64)
    L.append(f"  Pontuacao geral : {score['score_total']}/{score['max_total']}  ({score['classificacao']} - {score['rotulo']})")
    L.append("")
    L.append("  Por area:")
    for nome, info in score["areas"].items():
        L.append(f"    {nome.capitalize():<15}: {info['pontos']}/{info['max']}")
    L.append("")

    tot = {"CRITICO": 0, "ATENCAO": 0, "BOM": 0, "INFO": 0, "DESCONHECIDO": 0}
    for chave in ("security", "router"):
        achados = (resultado.get(chave) or {}).get("achados") or []
        for a in achados:
            n = a.get("nivel", "DESCONHECIDO")
            tot[n] = tot.get(n, 0) + 1
    # NOVO: incluir achados do checklist no resumo
    checklist = resultado.get("checklist") or {}
    for a in checklist.get("achados", []):
        n = a.get("nivel", "DESCONHECIDO")
        tot[n] = tot.get(n, 0) + 1
    L.append("  Achados consolidados:")
    for n, q in tot.items():
        L.append(f"    {n:<12}: {q}")
    L.append("")
    return L


def _secao_inventario(inv):
    L = []
    L.append("2. INVENTARIO DE REDE")
    L.append("-" * 64)
    if not inv:
        L.append("  (sem dados de inventario)")
        L.append("")
        return L

    if isinstance(inv, dict):
        adaptadores = inv.get("adaptadores", [])
    else:
        adaptadores = inv

    for a in adaptadores:
        nome = a.get("adaptador") or a.get("nome") or "?"
        if isinstance(nome, str) and nome.endswith(":"):
            nome = nome[:-1]
        ipv4 = a.get("ipv4", "?")
        gateway = a.get("gateway", "?")
        dhcp = a.get("dhcp", "?")
        dns = a.get("dns", [])

        L.append(f"  {nome}")
        L.append(f"    IPv4    : {ipv4}")
        L.append(f"    Gateway : {gateway}")
        L.append(f"    DHCP    : {dhcp}")
        if isinstance(dns, list):
            L.append(f"    DNS     : {', '.join(dns) if dns else '(nenhum)'}")
        else:
            L.append(f"    DNS     : {dns}")
        L.append("")
    return L


def _secao_dispositivos(dev, fp):
    L = []
    L.append("3. DISPOSITIVOS OBSERVADOS")
    L.append("-" * 64)
    if not dev:
        L.append("  (sem dados)")
        L.append("")
        return L
    L.append(f"  Gateway : {dev.get('gateway','?')}")
    L.append(f"  Este PC : {dev.get('proprio_ip','?')}")
    L.append("")
    L.append(f"  {'IP':<16} {'PAPEL':<14} {'MAC':<20} {'SO PROVAVEL'}")
    for d in dev.get("dispositivos", []):
        ip = d.get("ip", "")
        papel = d.get("papel", "")
        mac = d.get("mac", "")
        so = ""
        if fp:
            for f in fp.get("dispositivos", []):
                if f.get("ip") == ip:
                    so = f.get("so_provavel", "")
                    break
        L.append(f"  {ip:<16} {papel:<14} {mac:<20} {so}")
    L.append("")
    return L


def _secao_wifi(sec):
    L = []
    L.append("4. AUDITORIA WI-FI")
    L.append("-" * 64)
    if not sec:
        L.append("  (sem dados)")
        L.append("")
        return L
    w = sec.get("wifi") or {}
    L.append(f"  SSID         : {w.get('ssid','?')}")
    L.append(f"  Autenticacao : {w.get('autenticacao','?')}")
    L.append(f"  Criptografia : {w.get('criptografia','?')}")
    L.append(f"  Sinal        : {w.get('sinal','?')}")
    L.append("")
    L.append("  WPS: nao verificavel via Windows.")
    L.append("       Verificar no painel do roteador e manter DESABILITADO.")
    L.append("")
    return L


def _secao_firewall(sec):
    L = []
    L.append("5. FIREWALL DO WINDOWS")
    L.append("-" * 64)
    if not sec:
        L.append("  (sem dados)")
        L.append("")
        return L
    perfis = (sec.get("firewall") or {}).get("perfis") or {}
    if not perfis:
        L.append("  (sem dados)")
    for nome, d in perfis.items():
        est = d.get("estado", "?")
        L.append(f"  Perfil {nome:<12}: {est}")
    L.append("")
    return L


def _secao_router(rt):
    L = []
    L.append("6. AUDITORIA DO ROTEADOR")
    L.append("-" * 64)
    if not rt:
        L.append("  (sem dados)")
        L.append("")
        return L
    L.append(f"  Gateway : {rt.get('gateway','?')}")
    portas = rt.get("portas") or {}
    mapa = {80: "HTTP (painel)", 443: "HTTPS (painel seguro)",
            22: "SSH", 23: "Telnet", 21: "FTP"}
    for porta, aberta in sorted(portas.items(),
                                key=lambda x: int(x[0]) if str(x[0]).isdigit() else 0):
        try:
            p_int = int(porta)
        except ValueError:
            continue
        estado = "ABERTA" if aberta else "fechada"
        servico = mapa.get(p_int, "")
        nivel = ""
        if aberta and p_int in (21, 23):
            nivel = "  [CRITICO]"
        elif aberta and p_int == 22:
            nivel = "  [ATENCAO]"
        elif aberta and p_int == 80:
            nivel = "  [ATENCAO]"
        L.append(f"  Porta {p_int:<5} ({servico:<20}) : {estado}{nivel}")
    L.append("")
    return L


def _secao_alertas(al):
    L = []
    L.append("7. ALERTAS E MUDANCAS")
    L.append("-" * 64)
    if not al:
        L.append("  (sem dados de alertas)")
        L.append("")
        return L
    resumo = al.get("resumo") or {}
    L.append(f"  Criticos: {resumo.get('CRITICO',0)}")
    L.append(f"  Atencao : {resumo.get('ATENCAO',0)}")
    L.append("")
    for a in al.get("alertas", []):
        L.append(f"  [{a.get('nivel','?')}] {a.get('item','?')}")
        L.append(f"      {a.get('detalhe','')}")
    L.append("")
    return L


# NOVO: secao do checklist manual
def _secao_checklist(cl):
    L = []
    L.append("8. CHECKLIST MANUAL (WPS, firmware, senha, convidados)")
    L.append("-" * 64)
    if not cl:
        L.append("  (sem dados de checklist)")
        L.append("  Rode: python -m modules.checklist --autorizado \"...\"")
        L.append("")
        return L
    achados = cl.get("achados") or []
    if not achados:
        L.append("  (checklist vazio)")
        L.append("")
        return L
    for a in achados:
        nivel = a.get("nivel", "?")
        L.append(f"  [{nivel}] {a.get('item','?')}")
        L.append(f"      Valor      : {a.get('valor','')}")
        L.append(f"      Observacao : {a.get('observacao','')}")
        L.append("")
    return L


def _secao_recomendacoes(sec, rt, cl, score):
    L = []
    L.append("9. RECOMENDACOES PRIORIZADAS")
    L.append("-" * 64)

    criticas = []
    atencao = []
    manter = []

    if sec:
        w = sec.get("wifi") or {}
        if (w.get("autenticacao") or "").lower().startswith("wpa2"):
            manter.append("Wi-Fi com WPA2-Personal (aceitavel).")
        if "ccmp" in (w.get("criptografia") or "").lower():
            manter.append("Criptografia AES/CCMP ativa.")

    if sec:
        perfis = (sec.get("firewall") or {}).get("perfis") or {}
        for nome, d in perfis.items():
            est = (d.get("estado") or "").lower()
            if "desativ" in est or "deslig" in est:
                criticas.append(f"Reativar Firewall do Windows no perfil {nome}.")
        if perfis and all(("ativ" in (d.get("estado") or "").lower()
                           or "ligad" in (d.get("estado") or "").lower())
                          for d in perfis.values()):
            manter.append("Firewall do Windows ativo nos 3 perfis.")

    if rt:
        portas = rt.get("portas") or {}
        if portas.get(80) or portas.get("80"):
            atencao.append("Painel do roteador so em HTTP (sem HTTPS).")
            atencao.append("Evite logar no painel em Wi-Fi publico - senha viaja em texto puro.")
        for p, nome in ((23, "Telnet"), (21, "FTP")):
            if portas.get(p) or portas.get(str(p)):
                criticas.append(f"Desabilitar {nome} (porta {p}) imediatamente no painel.")
        for p, nome in ((23, "Telnet"), (21, "FTP"), (22, "SSH")):
            if not (portas.get(p) or portas.get(str(p))):
                manter.append(f"Porta {p} ({nome}) fechada.")

    # NOVO: incluir achados do checklist nas recomendacoes
    if cl:
        for a in cl.get("achados", []):
            nivel = a.get("nivel", "")
            obs = a.get("observacao", "")
            item = a.get("item", "?")
            if nivel == "CRITICO":
                criticas.append(f"{item}: {obs}")
            elif nivel == "ATENCAO":
                atencao.append(f"{item}: {obs}")
            elif nivel == "BOM":
                manter.append(f"{item}: {obs}")

    if not criticas:
        L.append("  [CRITICO]  (nenhum)")
    else:
        for c in criticas:
            L.append(f"  [CRITICO]  {c}")
    L.append("")

    if not atencao:
        L.append("  [ATENCAO]  (nenhum)")
    else:
        for a in atencao:
            L.append(f"  [ATENCAO]  {a}")
    L.append("")

    if not manter:
        L.append("  [MANTER]   (nenhum)")
    else:
        for m in manter:
            L.append(f"  [MANTER]   {m}")
    L.append("")
    return L


def gerar_relatorio_json(resultado, pasta):
    nome = f"AUDITORIA-COMPLETA-{timestamp_arquivo()}.json"
    caminho = os.path.join(pasta, nome)
    with open(caminho, "w", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False, indent=2)
    return caminho, calcular_sha256(caminho)


def gerar_relatorio_txt(resultado, pasta, hash_json):
    nome = f"AUDITORIA-COMPLETA-{timestamp_arquivo()}.txt"
    caminho = os.path.join(pasta, nome)

    L = []
    L.append("=" * 64)
    L.append("CYBERMONITOR - RELATORIO DE AUDITORIA DE SEGURANCA")
    L.append("=" * 64)
    L.append(f"Host        : {resultado['metadados'].get('host','?')}")
    L.append(f"Operador    : {resultado['metadados'].get('operador','?')}")
    L.append(f"Data        : {resultado['data_hora']}")
    L.append(f"Autorizacao : {resultado['autorizacao']}")
    L.append(f"Versao      : {resultado['metadados'].get('versao_ferramenta','?')}")
    L.append("=" * 64)
    L.append("")

    L.extend(_secao_resumo_executivo(resultado, resultado["score"]))
    L.extend(_secao_inventario(resultado.get("inventario")))
    L.extend(_secao_dispositivos(resultado.get("devices"), resultado.get("fingerprint")))
    L.extend(_secao_wifi(resultado.get("security")))
    L.extend(_secao_firewall(resultado.get("security")))
    L.extend(_secao_router(resultado.get("router")))
    L.extend(_secao_alertas(resultado.get("alertas")))
    # NOVO: secao 8 e recomendacoes viram 9
    L.extend(_secao_checklist(resultado.get("checklist")))
    L.extend(_secao_recomendacoes(resultado.get("security"),
                                   resultado.get("router"),
                                   resultado.get("checklist"),
                                   resultado["score"]))

    L.append("10. INTEGRIDADE")
    L.append("-" * 64)
    L.append(f"  SHA-256 do JSON: {hash_json}")
    L.append("")
    L.append("=" * 64)
    L.append("FIM DO RELATORIO")
    L.append("=" * 64)

    with open(caminho, "w", encoding="utf-8") as f:
        f.write("\n".join(L))
    return caminho


def executar_reporter(autorizacao=None):
    ok, texto_aut = validar_autorizacao(autorizacao)
    if not ok:
        return {"erro": texto_aut}

    pasta = pasta_reports()

    sec = _ultimo_json(pasta, "SECURITY-")
    rt = _ultimo_json(pasta, "ROUTER-")
    dev = _ultimo_json(pasta, "DEVICES-")
    fp = _ultimo_json(pasta, "OSFINGERPRINT-")
    al = _ultimo_json(pasta, "ALERTAS-")
    inv = _ultimo_json(pasta, "INVENTARIO-")
    # NOVO: ler checklist
    cl = _ultimo_json(pasta, "CHECKLIST-")

    score = calcular_score()

    resultado = {
        "data_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "metadados": metadados_host(),
        "autorizacao": texto_aut,
        "score": score,
        "inventario": inv,
        "devices": dev,
        "fingerprint": fp,
        "security": sec,
        "router": rt,
        "alertas": al,
        # NOVO
        "checklist": cl,
    }

    registrar_auditoria(
        "reporter", "execucao",
        detalhes={"score": score["score_total"],
                  "classe": score["classificacao"],
                  "tem_checklist": cl is not None},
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
    parser = argparse.ArgumentParser(description="CyberMonitor - reporter")
    parser.add_argument("--autorizado", dest="autorizacao", default=None)
    args = parser.parse_args()

    print("=" * 60)
    print("CYBERMONITOR - reporter")
    print("=" * 60)

    saida = executar_reporter(autorizacao=args.autorizacao)
    if saida.get("erro"):
        print(f"\nERRO: {saida['erro']}")
        sys.exit(1)

    r = saida["resultado"]
    s = r["score"]
    print(f"\nPontuacao : {s['score_total']}/100  ({s['classificacao']} - {s['rotulo']})")
    print("\nRelatorio unico gerado:")
    print(f"  TXT     : {saida['arquivo_txt']}")
    print(f"  JSON    : {saida['arquivo_json']}")
    print(f"  SHA-256 : {saida['sha256_json']}")