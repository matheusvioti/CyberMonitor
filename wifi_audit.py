
import subprocess
import datetime
import os
import unicodedata
import re
import hashlib

VERSAO = "2.0"

PASTA = "reports"
os.makedirs(PASTA, exist_ok=True)


def normalizar(texto):
    texto = unicodedata.normalize("NFD", str(texto))
    return "".join(
        c for c in texto
        if unicodedata.category(c) != "Mn"
    ).lower()


def executar_comando(comando):
    try:
        resultado = subprocess.run(
            comando,
            capture_output=True,
            text=True,
            encoding="cp850",
            errors="replace",
            timeout=15,
            check=False
        )

        return resultado.stdout + (
            "\n" + resultado.stderr
            if resultado.stderr else ""
        )

    except subprocess.TimeoutExpired:
        return "ERRO: tempo limite excedido."

    except FileNotFoundError:
        return "ERRO: comando nao encontrado."

    except Exception as erro:
        return f"ERRO: {erro}"


def extrair(dados, campo):
    campo = normalizar(campo)

    for linha in dados.splitlines():
        if ":" not in linha:
            continue

        chave, valor = linha.split(":", 1)

        if normalizar(chave.strip()) == campo:
            return valor.strip()

    return "NAO IDENTIFICADO"


def coletar_dados():
    wifi = executar_comando([
        "netsh", "wlan", "show", "interfaces"
    ])

    ip = executar_comando([
        "ipconfig", "/all"
    ])

    return wifi, ip


def extrair_gateway(ip):
    linhas = ip.splitlines()

    for indice, linha in enumerate(linhas):
        if "gateway padrao" in normalizar(linha):

            ips = re.findall(
                r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                linha
            )

            if ips:
                return ips[0]

            if indice + 1 < len(linhas):
                ips = re.findall(
                    r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
                    linhas[indice + 1]
                )

                if ips:
                    return ips[0]

    return "NAO IDENTIFICADO"


def analisar(wifi, ip):
    resultado = {
        "REDE": extrair(wifi, "SSID"),
        "AUTENTICACAO": extrair(wifi, "Autenticacao"),
        "CRIPTOGRAFIA": extrair(wifi, "Codificacao"),
        "SINAL": extrair(wifi, "Sinal"),
        "GATEWAY": extrair_gateway(ip),
        "RISCOS": [],
        "PENDENCIAS": []
    }

    autenticacao = normalizar(
        resultado["AUTENTICACAO"]
    )

    criptografia = normalizar(
        resultado["CRIPTOGRAFIA"]
    )

    if "erro:" in normalizar(wifi):
        resultado["PENDENCIAS"].append(
            "Falha na coleta das informacoes Wi-Fi."
        )

    elif autenticacao == "abrir":
        resultado["RISCOS"].append(
            "ALTO: conexao reportada como aberta."
        )

    elif "wpa2" in autenticacao or "wpa3" in autenticacao:

        if "ccmp" in criptografia or "gcmp" in criptografia:
            resultado["RISCOS"].append(
                "CONFIGURACAO PROMISSORA: autenticacao WPA "
                "e criptografia identificadas."
            )
        else:
            resultado["RISCOS"].append(
                "ATENCAO: criptografia precisa ser verificada."
            )

    else:
        resultado["PENDENCIAS"].append(
            "Autenticacao nao identificada."
        )

    if resultado["GATEWAY"] == "NAO IDENTIFICADO":
        resultado["PENDENCIAS"].append(
            "Gateway nao identificado."
        )

    resultado["PENDENCIAS"].extend([
        "WPS nao verificado.",
        "Firmware nao verificado.",
        "Senha administrativa nao verificada.",
        "Isolamento da rede de convidados nao verificado."
    ])

    return resultado


def gerar_relatorio(resultado):
    agora = datetime.datetime.now()

    nome = agora.strftime(
        "WIFI-%Y%m%d-%H%M%S-%f.txt"
    )

    caminho = os.path.join(PASTA, nome)

    linhas = [
        "=" * 50,
        "CYBERWIFI AUDIT",
        f"VERSAO: {VERSAO}",
        f"DATA: {agora}",
        "=" * 50,
        "",
        "INFORMACOES COLETADAS"
    ]

    for campo in [
        "REDE",
        "AUTENTICACAO",
        "CRIPTOGRAFIA",
        "SINAL",
        "GATEWAY"
    ]:
        linhas.append(
            f"{campo}: {resultado[campo]}"
        )

    linhas.extend(["", "ANALISE DE RISCO"])

    if resultado["RISCOS"]:
        for risco in resultado["RISCOS"]:
            linhas.append("- " + risco)
    else:
        linhas.append("Nenhum risco identificado pela coleta.")

    linhas.extend(["", "PENDENCIAS DE VERIFICACAO"])

    if resultado["PENDENCIAS"]:
        for pendencia in resultado["PENDENCIAS"]:
            linhas.append("- " + pendencia)
    else:
        linhas.append("Nenhuma pendencia registrada.")

    linhas.extend([
        "",
        "LIMITACOES",
        "Diagnostico baseado em informacoes locais do Windows.",
        "Nao confirma a seguranca interna do roteador.",
        "Resultados desconhecidos permanecem pendentes.",
        ""
    ])

    conteudo = "\n".join(linhas).encode("utf-8")

    # Gravar exatamente os bytes utilizados no hash.
    with open(caminho, "wb") as arquivo:
        arquivo.write(conteudo)

    assinatura = hashlib.sha256(conteudo).hexdigest()

    caminho_hash = caminho + ".sha256"

    with open(caminho_hash, "w", encoding="ascii") as arquivo:
        arquivo.write(assinatura)

    print("\nRelatorio criado:", caminho)
    print("SHA-256:", assinatura)

    return caminho


def verificar_integridade():
    arquivos = [
        nome for nome in os.listdir(PASTA)
        if nome.startswith("WIFI-")
        and nome.endswith(".txt")
    ]

    if not arquivos:
        print("\nNenhum relatorio encontrado.")
        return

    print("\n===== VERIFICACAO SHA-256 =====")

    for nome in sorted(arquivos):
        caminho = os.path.join(PASTA, nome)
        caminho_hash = caminho + ".sha256"

        if not os.path.exists(caminho_hash):
            print(nome, "- HASH AUSENTE")
            continue

        with open(caminho, "rb") as arquivo:
            conteudo = arquivo.read()

        calculado = hashlib.sha256(
            conteudo
        ).hexdigest()

        with open(caminho_hash, "r", encoding="ascii") as arquivo:
            original = arquivo.read().strip()

        if calculado == original:
            print(nome, "- INTEGRO")
        else:
            print(nome, "- ALTERACAO DETECTADA")


def executar_auditoria():
    print("\nColetando informacoes...")

    wifi, ip = coletar_dados()

    resultado = analisar(wifi, ip)

    print("\n===== DIAGNOSTICO =====")

    for campo in [
        "REDE",
        "AUTENTICACAO",
        "CRIPTOGRAFIA",
        "SINAL",
        "GATEWAY"
    ]:
        print(f"{campo}: {resultado[campo]}")

    print("\n===== RISCOS =====")

    for risco in resultado["RISCOS"]:
        print("-", risco)

    print("\n===== PENDENCIAS =====")

    for pendencia in resultado["PENDENCIAS"]:
        print("-", pendencia)

    gerar_relatorio(resultado)


def menu():
    while True:
        print("\n================================")
        print("       CYBERWIFI AUDIT")
        print("          VERSAO", VERSAO)
        print("================================")
        print("1 - Realizar auditoria")
        print("2 - Verificar integridade")
        print("3 - Sair")

        opcao = input("\nEscolha: ").strip()

        if opcao == "1":
            executar_auditoria()

        elif opcao == "2":
            verificar_integridade()

        elif opcao == "3":
            print("\nEncerrando CyberWiFi Audit.")
            break

        else:
            print("\nOpcao invalida.")


if __name__ == "__main__":
    menu()
