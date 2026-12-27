
import os
import datetime

# =====================================
# CONFIGURACOES DO SISTEMA
# =====================================

NOME = "CyberMonitor"
VERSAO = "1.1"

PASTA_LOGS = "logs"
PASTA_REPORTS = "reports"

ARQUIVO_LOG = os.path.join(PASTA_LOGS, "eventos.txt")


# =====================================
# PREPARAR PASTAS
# =====================================

os.makedirs(PASTA_LOGS, exist_ok=True)
os.makedirs(PASTA_REPORTS, exist_ok=True)


# =====================================
# CABECALHO
# =====================================

def cabecalho():

    print("=" * 40)
    print(NOME)
    print("Versao:", VERSAO)
    print("Monitoramento defensivo")
    print("=" * 40)


# =====================================
# ANALISAR LOGS
# =====================================

def analisar_logs():

    if not os.path.isfile(ARQUIVO_LOG):

        print("Arquivo de log nao encontrado.")
        return

    alto = 0
    medio = 0
    informativo = 0

    with open(ARQUIVO_LOG, "r", encoding="utf-8") as arquivo:

        linhas = arquivo.readlines()

    agora = datetime.datetime.now()
    data_hora = agora.strftime("%d-%m-%Y_%H-%M-%S")

    nome_relatorio = f"analise_{data_hora}.txt"

    caminho_relatorio = os.path.join(
        PASTA_REPORTS,
        nome_relatorio
    )

    with open(caminho_relatorio, "w", encoding="utf-8") as relatorio:

        relatorio.write("===== CYBERMONITOR =====\n")
        relatorio.write("Data: " + data_hora + "\n\n")

        for linha in linhas:

            evento = linha.upper()

            if "ERROR" in evento or "FAILED" in evento:

                print("[RISCO ALTO]", linha.strip())
                relatorio.write("[RISCO ALTO] " + linha)
                alto += 1

            elif "WARNING" in evento:

                print("[RISCO MEDIO]", linha.strip())
                relatorio.write("[RISCO MEDIO] " + linha)
                medio += 1

            elif "INFO" in evento:

                print("[INFORMATIVO]", linha.strip())
                relatorio.write("[INFORMATIVO] " + linha)
                informativo += 1

        total = alto + medio + informativo

        relatorio.write("\n===== RESUMO =====\n")
        relatorio.write(f"Risco alto: {alto}\n")
        relatorio.write(f"Risco medio: {medio}\n")
        relatorio.write(f"Informativos: {informativo}\n")
        relatorio.write(f"Total: {total}\n")

    print("\n===== RESUMO =====")
    print("Risco alto:", alto)
    print("Risco medio:", medio)
    print("Informativos:", informativo)
    print("Total:", total)

    print("\nRelatorio salvo em:", caminho_relatorio)


# =====================================
# CONSULTAR HISTORICO
# =====================================

def consultar_historico():

    print("\n===== HISTORICO DE ANALISES =====")

    arquivos = sorted(os.listdir(PASTA_REPORTS))

    relatorios = [
        arquivo for arquivo in arquivos
        if arquivo.endswith(".txt")
    ]

    if not relatorios:

        print("Nenhum relatorio encontrado.")
        return

    for numero, arquivo in enumerate(relatorios, start=1):

        print(f"{numero} - {arquivo}")


# =====================================
# MENU PRINCIPAL
# =====================================

def menu():

    while True:

        cabecalho()

        print("1 - Analisar logs")
        print("2 - Consultar historico")
        print("3 - Sair")

        opcao = input("\nEscolha uma opcao: ")

        if opcao == "1":

            analisar_logs()

        elif opcao == "2":

            consultar_historico()

        elif opcao == "3":

            print("Encerrando CyberMonitor.")
            break

        else:

            print("Opcao invalida. Tente novamente.")


# =====================================
# INICIAR SISTEMA
# =====================================

if __name__ == "__main__":

    menu()
