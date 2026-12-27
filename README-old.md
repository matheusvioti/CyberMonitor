# CyberMonitor

Ferramenta de auditoria e monitoramento defensivo de redes, desenvolvida em Python para Windows.

## O que faz

- **Inventario de rede** - adaptadores, IPs, gateways, DHCP, DNS
- **Auditoria Wi-Fi** - autenticacao, criptografia, sinal, WPS (via checklist)
- **Auditoria de firewall** - perfis Domain/Private/Public do Windows
- **Auditoria de roteador** - portas TCP comuns (80, 443, 22, 23, 21)
- **Descoberta de dispositivos** - tabela ARP da LAN
- **Identificacao de SO** - inferencia por TTL (ping)
- **Deteccao de mudancas** - compara dois snapshots
- **Monitoramento continuo** - agendado via Task Scheduler
- **Alertas** - regras sobre mudancas (MAC trocado, firewall desligado, porta abrindo)
- **Score de risco** - pontuacao 0-100 com classificacao A+ a F
- **Relatorio profissional** - documento unico, entregavel a cliente
- **Checklist manual** - WPS, firmware, senha admin, rede de convidados

## Estrutura

CyberMonitor/
  config/cybermonitor.json
  logs/audit.log, task.log, alertas.log
  modules/ (todos os modulos .py)
  reports/ (relatorios gerados)
  run_monitor.bat
  README.md

## Como usar

### Requisitos

- Windows 10/11
- Python 3.10+
- Terminal PowerShell
- Estar em C:\LaboratorioCyber\CyberMonitor

### Comandos principais

Auditoria completa + relatorio:
  python -m modules.monitor --autorizado "Rede propria, casa" --relatorio

So o relatorio consolidado:
  python -m modules.reporter --autorizado "Rede propria, casa"

So o score:
  python -m modules.risk_score --autorizado "Rede propria, casa"

So os alertas:
  python -m modules.alertas --autorizado "Rede propria, casa"

Checklist manual:
  python -m modules.checklist --autorizado "Rede propria, casa"

Modulos individuais:
  python -m modules.device_scanner --autorizado "..."
  python -m modules.os_fingerprint --autorizado "..."
  python -m modules.security_analyzer --autorizado "..."
  python -m modules.router_auditor --autorizado "..."
  python -m modules.inventory_diff --autorizado "..."

## Autorizacao

Todos os modulos exigem --autorizado "texto" (minimo 3 caracteres).
Isso fica registrado em logs/audit.log e no relatorio.

Exemplos legitimos:
- --autorizado "Rede propria, casa"
- --autorizado "Cliente ACME, contrato 2026-001"
- --autorizado "Laboratorio isolado, VM"

Nunca use em rede de terceiros sem autorizacao por escrito.

## Agendamento automatico

O CyberMonitor roda de hora em hora via Task Scheduler do Windows.

Verificar:
  Get-ScheduledTask -TaskName "CyberMonitor-Hourly"
  Get-ScheduledTaskInfo -TaskName "CyberMonitor-Hourly"

Ver log:
  Get-Content logs\task.log -Tail 50

Rodar manualmente:
  Start-ScheduledTask -TaskName "CyberMonitor-Hourly"

Desativar:
  Disable-ScheduledTask -TaskName "CyberMonitor-Hourly"

Reativar:
  Enable-ScheduledTask -TaskName "CyberMonitor-Hourly"

Remover:
  Unregister-ScheduledTask -TaskName "CyberMonitor-Hourly" -Confirm:$false

## Como interpretar os resultados

Niveis de achado:
- CRITICO - Exposicao real - Corrigir hoje
- ATENCAO - Risco potencial - Corrigir esta semana
- BOM - Configuracao segura - Manter
- INFO - Informativo - Nenhuma
- DESCONHECIDO - Nao verificavel via Windows - Verificar manualmente

Score de risco:
- 95-100 A+ Excelente
- 85-94  A  Solida
- 75-84  B  Boa
- 65-74  C  Regular
- 50-64  D  Fraca
- 0-49   F  Critica

Relatorios ficam em reports/:
- INVENTARIO-*.json - Adaptadores
- SECURITY-*.json/.txt - Wi-Fi + firewall
- ROUTER-*.json/.txt - Portas do roteador
- DEVICES-*.json/.txt - Dispositivos na LAN
- OSFINGERPRINT-*.json/.txt - SO por TTL
- DIFF-*.json/.txt - Mudancas
- MONITOR-*.json/.txt - Resumo
- ALERTAS-*.json/.txt - Alertas
- RISKSCORE-*.json/.txt - Score
- CHECKLIST-*.json/.txt - Checklist
- AUDITORIA-COMPLETA-*.txt/.json - Relatorio final

## Integridade

Todo relatorio JSON tem hash SHA-256 registrado no TXT.
Para verificar:
  Get-FileHash reports\AUDITORIA-COMPLETA-*.json -Algorithm SHA256

Compare com o hash no final do .txt.

## NOVO - Como corrigir os problemas encontrados

O relatorio aponta os problemas, mas nao corrige automaticamente
(ferramenta defensiva nao altera configuracao sem autorizacao).
Abaixo, o passo a passo para cada tipo de achado.

### 1. Firewall do Windows desligado (CRITICO)

Sintoma: SECURITY-*.json mostra "Desligado" em algum perfil.

Correcao:
  1. Abra Painel de Controle > Firewall do Windows Defender
  2. Clique em "Ativar ou desativar o Firewall do Windows Defender"
  3. Marque "Ativar" nos 3 perfis (Dominio, Particular, Publico)
  4. OK

### 2. Porta 23 (Telnet) ou 21 (FTP) aberta no roteador (CRITICO)

Sintoma: ROUTER-*.json mostra "ABERTA" na porta 23 ou 21.

Correcao:
  1. Abra http://192.168.1.1 no navegador
  2. Faca login
  3. Va em Administration > Management (ou System Tools)
  4. Desabilite Telnet e FTP
  5. Salve

### 3. Rede de convidados sem isolamento (CRITICO)

Sintoma: CHECKLIST-*.json mostra "Ligada, isolamento=False".

Correcao:
  1. Abra http://192.168.1.1 no navegador
  2. Faca login
  3. Va em Guest Network (ou Wireless > Guest Network)
  4. Se nao usa a rede de convidados: DESLIGUE
  5. Se usa: marque "Allow guests to access Local Network" = OFF
  6. Salve

### 4. Senha admin igual a do Wi-Fi (ATENCAO)

Sintoma: CHECKLIST-*.json mostra "senha admin igual ao Wi-Fi".

Correcao:
  1. Abra http://192.168.1.1 no navegador
  2. Faca login
  3. Va em System Tools > Password (ou Administration > Password)
  4. Troque a senha para uma DIFERENTE do Wi-Fi
  5. Use 12+ caracteres, 3+ tipos (maiuscula, minuscula, numero, simbolo)
  6. Salve

### 5. WPS ligado (ATENCAO ou CRITICO)

Sintoma: CHECKLIST-*.json mostra "WPS ligado".

Correcao:
  1. Abra http://192.168.1.1 no navegador
  2. Faca login
  3. Va em Wireless > WPS
  4. Desabilite o WPS
  5. Salve

### 6. Porta 80 (HTTP) aberta e 443 (HTTPS) fechada (ATENCAO)

Sintoma: ROUTER-*.json mostra "ABERTA" na 80 e "fechada" na 443.

Correcao:
  1. Verifique no painel do roteador se ha opcao "Enable HTTPS"
  2. Se houver, habilite
  3. Se nao houver, e limitacao do modelo MW301R
  4. Alternativa: evite logar no painel em Wi-Fi publico

## NOVO - Por que alguns itens sao manuais

O CyberMonitor automatiza 80% da auditoria. Os 20% restantes
(WPS, firmware, senha admin, rede de convidados) exigem acesso
ao painel do roteador.

Tentamos automatizar via HTTP (modulo router_explore.py).
O painel do Mercusys MW301R:
- Usa HTTP/0.9 (nao HTTP/1.1) - a biblioteca requests nao fala
- Usa SPA (Single Page Application) em JavaScript - o HTML inicial
  tem so 853 bytes, o painel real e montado via JS
- Login nao e POST padrao - o JS monta a requisicao

Automatizar exigiria Selenium (headless browser) + engenharia
reversa do JavaScript. Mas:
- E fragil (quebra quando firmware atualiza)
- E caro (500+ linhas para 3 itens)
- E desnecessario (checklist manual leva 2 minutos)
- Pode violar Termos de Uso do fabricante

Por isso o checklist manual e a escolha profissional correta.
Um consultor senior faz o mesmo: auditoria automatica + checklist
manual + entrevista com o cliente.

## Limitacoes honestas

- WPS: nao verificavel via Windows. Use checklist manual.
- Firmware: verificar no painel do roteador.
- Senha admin: usar checklist manual.
- Rede de convidados: usar checklist manual.
- Dispositivos nao-ARP: ARP so mostra quem ja conversou com seu PC.
- Port scan: so 5 portas no roteador. Nao e nmap.
- HTTP/0.9: o painel do MW301R usa protocolo antigo. Login
  automatico falha por isso.
- SPA JavaScript: o painel do MW301R e montado via JS. Scraping
  exige Selenium.

## Autorizacao e etica

Ferramenta defensiva. Todos os modulos exigem autorizacao explicita.
Testes feitos na propria rede ou em laboratorio isolado.

NAO use em:
- Rede de terceiros sem autorizacao por escrito
- Wi-Fi publico (cafe, aeroporto)
- Rede de vizinho
- Qualquer rede que voce nao possui

## Versao

v0.1 - auditoria basica + monitoramento agendado

## Licenca

Uso pessoal e educacional. Para uso comercial, adapte.