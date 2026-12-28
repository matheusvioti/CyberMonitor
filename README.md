# CyberMonitor

![CI](https://github.com/matheusvioti/CyberMonitor/actions/workflows/ci.yml/badge.svg)

![CI](https://github.com/matheusvioti/CyberMonitor/actions/workflows/ci.yml/badge.svg)

Ferramenta de auditoria e monitoramento defensivo de redes, em Python.
20 módulos cobrindo descoberta de dispositivos, fingerprint de SO,
auditoria de roteador, detecção de anomalias (ARP, DNS, DHCP rogue),
score de risco 0-100 e relatórios profissionais com hash SHA-256.

> ⚠️ **Aviso legal:** todo módulo exige --autorizado "motivo", registrado
> em logs/audit.log. Use apenas em redes próprias ou com autorização escrita.

## Por que este projeto existe

Construído para aprender **Blue Team na prática**: não só rodar nmap,
mas entender como ferramentas reais se organizam por dentro — camadas,
logging estruturado, autorização, score de risco, relatório entregável.

## Destaques técnicos

- **20 módulos** em 5 categorias (reconhecimento, monitoramento, auditoria, análise, infraestrutura)
- **Logging estruturado** em JSON lines (logs/audit.log) — cada execução rastreável
- **Configuração externalizada** (config/cybermonitor.json) com merge de defaults
- **Score de risco** 0-100 com classe A+ a F
- **Relatórios** em JSON + TXT com hash SHA-256 para integridade
- **CLI uniforme:** python -m modules.<nome> --autorizado "..."
- **Pipeline orquestrado** via modules.monitor
- **Portável:** Windows (20/20 módulos) e WSL2/Ubuntu (18/20 módulos)

## Evidências de execução real

### Windows (20/20 módulos)

  CYBERMONITOR - monitor (Nivel 2) v4
  Duracao total : 14.11s
  Modulos: device_scanner OK, os_fingerprint OK, inventory_diff OK,
           security_analyzer OK, router_auditor OK
  Pontuacao : 66/100  (C - REGULAR)

### WSL2/Ubuntu (18/20 módulos)

  CYBERMONITOR - monitor (Nivel 2) v4
  Duracao total : 14.38s
  Modulos: device_scanner OK, os_fingerprint OK, inventory_diff OK,
           security_analyzer OK, router_auditor OK
  Pontuacao : 51/100  (D - FRACA)

## Como rodar em 5 comandos

  # 1. Clonar
  git clone <repo> && cd CyberMonitor

  # 2. Instalar dependências (Ubuntu/WSL2)
  sudo apt install -y nmap net-tools tcpdump dnsutils curl whois python3-pip
  sudo apt install -y python3-requests

  # 3. Ver configuração
  cat config/cybermonitor.json

  # 4. Auditoria completa + relatório
  python3 -m modules.monitor --autorizado "Rede propria, casa" --relatorio

  # 5. Ver relatórios
  ls reports/

## Estrutura do projeto

  CyberMonitor/
    main.py                  # modo simples (analisa logs)
    modules/                 # 20 modulos
      _common.py            # infraestrutura compartilhada
      monitor.py            # orquestrador
      reporter.py           # relatorio consolidado
      ... (17 outros)
    config/cybermonitor.json # parametros globais
    logs/audit.log           # auditoria JSON lines
    reports/                 # relatorios gerados
    docs/ARQUITETURA.md      # diagrama e decisoes
    docs/ADAPTACAO_WSL.md    # adaptacao para WSL
    README.md                # este arquivo
    README-old.md            # README tecnico original

## Modulos -- 1 linha cada

Reconhecimento: device_scanner, network_scanner, os_fingerprint, network_inventory
Monitoramento: monitor, arp_monitor, dns_monitor, port_knock_monitor, rogue_dhcp_detector
Defesa ativa: active_defense
Auditoria: router_auditor, router_explore, security_analyzer, web_scanner, checklist
Analise: alertas, risk_score, reporter, inventory_diff
Infraestrutura: _common, __init__

Detalhes em docs/ARQUITETURA.md.

## O que eu aprendi construindo isso

- Como estruturar um projeto Python em camadas (entrada -> logica -> persistencia)
- Logging estruturado com JSON lines para auditoria
- Compartilhar infraestrutura entre modulos sem duplicacao (_common.py)
- Design de CLI com argparse e autorizacao obrigatoria
- Nooes reais de Blue Team: ARP, DNS, DHCP rogue, TTL, port knocking
- Score de risco como forma de transformar dados brutos em decisao
- **Portabilidade Windows <-> Linux** (deteccao de SO em 9 modulos)

## Limitacoes conhecidas

- **active_defense:** usa Tkinter (GUI), PowerShell, netsh advfirewall — Windows-only
- **wifi_audit:** usa netsh wlan — Windows-only (WSL2 nao acessa a placa Wi-Fi)
- **network_inventory no WSL:** gera INVENTARIO-*.json com dados do WSL —
  pode sobrescrever o inventario do Windows (rodar no Windows antes do reporter)
- **os_fingerprint:** usa ping -n (Windows) ou ping -c (Linux) — detectado automaticamente
- **WSL2 NAT:** nmap no WSL ve a rede do Windows, mas alguns scans precisam de sudo

## Aviso legal

Projeto educacional. Todo modulo exige --autorizado "texto" registrado em
logs/audit.log. Uso em redes de terceiros sem autorizacao escrita e crime
(Brasil: Lei 12.737/2012). O autor nao se responsabiliza por uso indevido.

## Documentacao detalhada

- docs/ARQUITETURA.md -- diagrama, fluxo, decisoes de design
- docs/ADAPTACAO_WSL.md -- adaptacao para WSL (9 modulos)
- README-old.md -- README tecnico original (comandos individuais)

