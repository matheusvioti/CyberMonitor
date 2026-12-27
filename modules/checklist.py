# =============================================================
# CyberMonitor - Modulo: checklist.py
# Checklist manual para itens que o Windows nao ve:
# WPS, firmware, senha admin, rede de convidados.
# =============================================================

import os
import sys
import json
import argparse
from datetime import datetime

_RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _RAIZ not in sys.path:
    sys.path.insert(0, _RAIZ)

from modules._common import (
    timestamp_arquivo, calcular_sha256, metadados_host,
    pasta_reports, registrar_auditoria, validar_autorizacao,
)


def _perguntar(prompt, opcoes, padrao=None):
    print()
    print(prompt)
    for i, op in enumerate(opcoes, 1):
        print(f"  {i}. {op}")
    while True:
        try:
            resp = input("Escolha (numero): ").strip()
            if not resp and padrao is not None:
                return opcoes[padrao]
            idx = int(resp) - 1
            if 0 <= idx < len(opcoes):
                return opcoes[idx]
        except (ValueError, EOFError):
            pass
        print("Opcao invalida. Tente de novo.")


def _classificar_wps(resp):
    if resp == "Desligado":
        return "BOM", "WPS desligado. Recomendacao mantida."
    if resp == "Ligado (apenas PBC)":
        return "ATENCAO", "WPS com PBC e menos grave, mas nao e necessario. Desligue."
    if resp == "Ligado (com PIN)":
        return "CRITICO", "WPS com PIN e atacavel offline. Desligue HOJE."
    return "DESCONHECIDO", "Nao foi possivel classificar."
def _classificar_firmware(versao, tem_check):
    if not versao or versao.lower() in ("nao sei", "desconhecido"):
        return "DESCONHECIDO", "Versao nao informada. Verifique no painel."
    if "atualizad" in versao.lower():
        return "BOM", "Firmware atualizado."
    if tem_check:
        return "ATENCAO", "Versao informada. Clique em 'Check' no painel para confirmar."
    return "DESCONHECIDO", "Versao informada, mas sem check automatico. Compare com mercusys.com."


def _classificar_senha(tamanho, tipos, diferente_wifi, diferente_outros):
    if tamanho >= 12 and tipos >= 3 and diferente_wifi and diferente_outros:
        return "BOM", "Senha forte e unica."
    if tamanho >= 8 and tipos >= 2 and (diferente_wifi or diferente_outros):
        return "ATENCAO", "Senha aceitavel, mas pode melhorar."
    return "CRITICO", "Senha fraca, reutilizada ou padrao. Troque."


def _classificar_convidados(estado, isolamento):
    if estado == "Desligada":
        return "BOM", "Rede de convidados desligada. Sem exposicao."
    if estado == "Ligada" and isolamento:
        return "BOM", "Rede de convidados com isolamento. Bom."
    if estado == "Ligada" and not isolamento:
        return "CRITICO", "Rede de convidados sem isolamento. Convidados acessam sua LAN."
    return "DESCONHECIDO", "Estado nao reconhecido."
def executar_checklist():
    achados = []

    print()
    print("=" * 60)
    print("CYBERMONITOR - CHECKLIST MANUAL")
    print("=" * 60)
    print("Este checklist cobre o que o Windows nao ve.")
    print("Voce vai olhar o painel do roteador e responder.")

    # 1. WPS
    wps = _perguntar(
        "1. WPS (Wireless > WPS no painel do roteador)",
        ["Desligado", "Ligado (apenas PBC)", "Ligado (com PIN)", "Nao encontrei"],
    )
    nivel, obs = _classificar_wps(wps)
    achados.append({"item": "WPS", "valor": wps, "nivel": nivel, "observacao": obs})

    # 2. Firmware
    print()
    versao = input("2. Versao do firmware (ou 'nao sei'): ").strip()
    tem_check = _perguntar(
        "O painel tem botao 'Check for Upgrade'?",
        ["Sim", "Nao"],
    ) == "Sim"
    nivel, obs = _classificar_firmware(versao, tem_check)
    achados.append({"item": "Firmware", "valor": versao, "nivel": nivel, "observacao": obs})

    # 3. Senha admin
    print()
    try:
        tamanho = int(input("3. Tamanho da senha admin (numero de caracteres): ").strip())
    except ValueError:
        tamanho = 0
    tipos = _perguntar(
        "Quantos tipos de caractere a senha tem?",
        ["1 tipo", "2 tipos", "3 tipos", "4 tipos"],
    )
    tipos_n = {"1 tipo": 1, "2 tipos": 2, "3 tipos": 3, "4 tipos": 4}[tipos]
    dif_wifi = _perguntar(
        "A senha admin e diferente da senha do Wi-Fi?",
        ["Sim", "Nao"],
    ) == "Sim"
    dif_outros = _perguntar(
        "A senha admin e diferente de senhas de outros sites?",
        ["Sim", "Nao"],
    ) == "Sim"
    nivel, obs = _classificar_senha(tamanho, tipos_n, dif_wifi, dif_outros)
    achados.append({"item": "Senha admin", "valor": f"{tamanho} chars, {tipos_n} tipos",
                    "nivel": nivel, "observacao": obs})

    # 4. Convidados
    estado = _perguntar(
        "4. Rede de convidados (Guest Network)",
        ["Desligada", "Ligada", "Nao encontrei"],
    )
    isolamento = False
    if estado == "Ligada":
        isolamento = _perguntar(
            "A rede de convidados tem isolamento (Guest Isolation)?",
            ["Sim", "Nao"],
        ) == "Sim"
    nivel, obs = _classificar_convidados(estado, isolamento)
    achados.append({"item": "Rede de convidados", "valor": f"{estado}, isolamento={isolamento}",
                    "nivel": nivel, "observacao": obs})

    contagem = {"CRITICO": 0, "ATENCAO": 0, "BOM": 0, "DESCONHECIDO": 0}
    for a in achados:
        contagem[a["nivel"]] = contagem.get(a["nivel"], 0) + 1

    resultado = {
        "data_hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "metadados": metadados_host(),
        "autorizacao": "Checklist manual",
        "achados": achados,
        "resumo": contagem,
    }

    pasta = pasta_reports()
    nome_json = f"CHECKLIST-{timestamp_arquivo()}.json"
    nome_txt = f"CHECKLIST-{timestamp_arquivo()}.txt"
    caminho_json = os.path.join(pasta, nome_json)
    caminho_txt = os.path.join(pasta, nome_txt)

    with open(caminho_json, "w", encoding="utf-8") as f:
        json.dump(resultado, f, ensure_ascii=False, indent=2)
    hash_json = calcular_sha256(caminho_json)

    L = []
    L.append("=" * 60)
    L.append("CYBERMONITOR - CHECKLIST MANUAL")
    L.append("=" * 60)
    L.append(f"Data: {resultado['data_hora']}")
    L.append("")
    L.append("RESUMO")
    L.append("-" * 60)
    for n, q in contagem.items():
        L.append(f"  {n:<12}: {q}")
    L.append("")
    L.append("ACHADOS")
    L.append("-" * 60)
    for a in achados:
        L.append(f"[{a['nivel']}] {a['item']}")
        L.append(f"    Valor: {a['valor']}")
        L.append(f"    {a['observacao']}")
        L.append("")
    L.append(f"SHA-256 do JSON: {hash_json}")
    with open(caminho_txt, "w", encoding="utf-8") as f:
        f.write("\n".join(L))

    registrar_auditoria("checklist", "execucao",
                        detalhes={"total": len(achados)},
                        autorizacao="Checklist manual")

    return {
        "resultado": resultado,
        "arquivo_json": caminho_json,
        "arquivo_txt": caminho_txt,
        "sha256_json": hash_json,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CyberMonitor - checklist")
    parser.add_argument("--autorizado", dest="autorizacao", default=None)
    args = parser.parse_args()

    ok, texto_aut = validar_autorizacao(args.autorizacao or "Checklist manual")
    if not ok:
        print(f"\nERRO: {texto_aut}")
        sys.exit(1)

    saida = executar_checklist()
    r = saida["resultado"]
    print()
    print("=" * 60)
    print("RESUMO")
    print("=" * 60)
    for n, q in r["resumo"].items():
        print(f"  {n:<12}: {q}")
    print()
    print("Relatorios gerados:")
    print(f"  JSON: {saida['arquivo_json']}")
    print(f"  TXT : {saida['arquivo_txt']}")