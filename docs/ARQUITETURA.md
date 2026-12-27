# Arquitetura do CyberMonitor

Documento técnico da arquitetura do CyberMonitor — projeto de auditoria e
monitoramento defensivo de redes, desenvolvido em Python e executado em
ambiente Ubuntu (WSL2) no Windows 11.

## Visão geral

O CyberMonitor é composto por três camadas:


## Fluxo de uma execução completa

Exemplo: `python3 -m modules.monitor --autorizado "Rede propria, casa" --relatorio`

1. **`_common.py`** carrega `config/cybermonitor.json` e valida a autorização
2. **`monitor.py`** chama em sequência:
   - `device_scanner` → descobre dispositivos na LAN
   - `os_fingerprint` → infere SO por TTL (ping)
   - `inventory_diff` → compara snapshot anterior com o atual
   - `security_analyzer` → analisa achados
   - `router_auditor` → testa portas TCP no gateway
3. **`reporter.py`** consolida tudo em JSON + TXT em `reports/`
4. **`risk_score.py`** calcula pontuação 0-100 (classe A+ a F)
5. **`audit.log`** registra cada etapa em JSON lines

### Evidência real de execução (audit.log)


Resultado: score **73/100**, classe **C**, 0 falhas, 11,1 s de execução.

## Catálogo de módulos

| Módulo | Categoria | Função em 1 linha |
|---|---|---|
| `_common.py` | Infraestrutura | Config, logging JSON, autorização, SHA-256, paths |
| `device_scanner.py` | Reconhecimento | Descobre hosts na LAN (tabela ARP) |
| `network_scanner.py` | Reconhecimento | Varredura de rede mais ampla |
| `os_fingerprint.py` | Reconhecimento | Infere SO por TTL de ping |
| `network_inventory.py` | Reconhecimento | Inventário de adaptadores, IPs, gateways |
| `monitor.py` | Orquestrador | Executa vários módulos em sequência |
| `arp_monitor.py` | Monitoramento | Detecta mudanças na tabela ARP |
| `dns_monitor.py` | Monitoramento | Monitora resolvedores DNS |
| `port_knock_monitor.py` | Monitoramento | Detecta tentativas de port knocking |
| `rogue_dhcp_detector.py` | Monitoramento | Detecta DHCP rogue na rede |
| `active_defense.py` | Defesa ativa | Ações defensivas (bloqueio/isolamento) |
| `router_auditor.py` | Auditoria | Testa portas TCP comuns no gateway |
| `router_explore.py` | Auditoria | Explora serviços do roteador |
| `security_analyzer.py` | Auditoria | Analisa achados e classifica risco |
| `web_scanner.py` | Auditoria | Checa headers e exposição HTTP |
| `checklist.py` | Auditoria | Checklist manual (WPS, senha admin, etc.) |
| `alertas.py` | Análise | Regras sobre mudanças detectadas |
| `risk_score.py` | Análise | Score 0-100, classe A+ a F |
| `reporter.py` | Análise | Gera relatório consolidado |
| `inventory_diff.py` | Análise | Compara dois snapshots |

## Decisões de design

### Por que `--autorizado "texto"` em todo módulo?
Força o operador a declarar autorização para cada execução. Fica registrado
em `logs/audit.log` e no relatório. É uma prática de responsabilidade em
segurança ofensiva/defensiva — sem autorização, o uso é ilegal.

### Por que `_common.py` centraliza tudo?
- Um único ponto de leitura de configuração (`config/cybermonitor.json`)
- Um único formato de log (`logs/audit.log`, JSON lines)
- Um único caminho de saída (`reports/`)
- Todos os módulos importam `_common` — zero duplicação

### Por que separar `main.py` de `modules/`?
- `main.py` é o **modo didático**: só analisa logs, sem rede, sem dependências
- `modules/` é o **modo profissional**: 20 módulos, CLI com argumentos, autorização
- O usuário escolhe o nível de complexidade

### Por que JSON + TXT nos relatórios?
- JSON → parseável por scripts, CI, dashboards
- TXT → legível por humano, entregável a cliente
- SHA-256 → integridade do relatório (evita adulteração)

## Ambiente de execução

- **Sistema:** Ubuntu (WSL2) sobre Windows 11
- **Kernel:** Linux 6.18.40.1-microsoft-standard-WSL2
- **Python:** 3.14.4
- **Ferramentas:** nmap 7.98, tcpdump, whois, curl, net-tools, dnsutils

### Limitação conhecida: Wi-Fi no WSL2
`wifi_audit.py` usa `netsh wlan` (Windows) e encoding `cp850`, então **não
roda no WSL**. Para auditar Wi-Fi, execute no PowerShell do Windows, ou
adapte o módulo para chamar `wsl` a partir do Windows.

## O que este projeto demonstra

- Compreensão de **separação de camadas** (entrada / lógica / persistência)
- **Logging estruturado** (JSON lines) para auditoria
- **Configuração externalizada** (JSON + merge com defaults)
- **Score de risco** com classificação qualitativa (A+ a F)
- **Prática de autorização** registrada
- **Pipeline orquestrado** (monitor → reporter → risk_score)
- **Portabilidade** Linux/Windows (com limitações documentadas)help
cut
clear


