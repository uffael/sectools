# sectools — kit defensivo / teste autorizado

[![CI](https://github.com/uffael/sectools/actions/workflows/ci.yml/badge.svg)](https://github.com/uffael/sectools/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-050505?style=flat-square&logo=python&logoColor=white&labelColor=050505)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-050505?style=flat-square&labelColor=050505)

Três ferramentas, todas para **sistemas que você possui ou tem autorização por
escrito para testar**. Testar/invadir máquina de terceiro sem permissão é crime
(Brasil: Lei 12.737/2012, art. 154-A do Código Penal).

| Script | Para quê | É |
|---|---|---|
| `web_scanner.py` | Check-up de higiene de segurança do **seu** site | Passivo, não-destrutivo |
| `rat_hunt.py` | Triagem: procurar sinais de backdoor na **sua** máquina | Somente leitura |
| `honeypot.py` | Isca que detecta varreduras na **sua** rede | Só observa e registra |

## Exemplo de saída (laboratório local)

`web_scanner.py` contra um servidor de teste local, sem headers de segurança
e com formulário de login em HTTP:

```text
[*] Alvo: http://127.0.0.1:18080  (escopo travado em host: 127.0.0.1:18080)
[ ALTO] Alvo não usa HTTPS
[ ALTO] Form #1 envia dados por HTTP (sem TLS)
[MEDIO] Header ausente: content-security-policy
[MEDIO] Form #1 (POST) sem campo anti-CSRF aparente
[BAIXO] Meta tag 'generator' expõe versão do CMS
         ↳ WordPress 6.4
Resumo: ALTO=12, MEDIO=7, BAIXO=2, INFO=1
```

`honeypot.py` registrando uma conexão na porta-isca 2222 (`honeypot.jsonl`):

```json
{"event": "connection", "src_ip": "127.0.0.1", "src_port": 52012, "dst_port": 2222, "bytes": 14, "payload_preview": "'SSH-2.0-scan\\r\\n'"}
```

## Testes

```bash
python3 -m unittest discover -s tests -v
```

12 testes cobrem o parser de formulários e a trava de escopo do scanner, as
heurísticas de IP/porta do `rat_hunt` e o registro de eventos do honeypot —
sem rede externa. O CI roda a suíte em Python 3.11 e 3.12 a cada push.

## Dependências
```bash
pip install -r requirements.txt
```
`requests` é obrigatório para o scanner. `psutil` é recomendado para o
`rat_hunt.py` (sem ele, a coleta fica parcial via `ss`/`/proc`, e o modo
`--watch` não funciona).

## 1. web_scanner.py
```bash
python3 web_scanner.py https://seusite.com --i-am-authorized
python3 web_scanner.py https://seusite.com --i-am-authorized --json relatorio.json
```
Checa: **TLS/certificado** (protocolo obsoleto, cert expirado/inválido/perto de
vencer), **CMS** (WordPress/Joomla/Drupal/Magento + versão exposta no meta
generator), headers de segurança, flags de cookie, redirect HTTP→HTTPS,
vazamento de versão no banner, arquivos sensíveis expostos (`.env`,
`.git/config`...) e forms (POST sem CSRF / envio por HTTP). A flag
`--i-am-authorized` é obrigatória e o escopo fica travado no host informado
(não segue para outros domínios).

## 2. rat_hunt.py
```bash
sudo python3 rat_hunt.py                    # root = visão completa
python3 rat_hunt.py --json triagem.json
python3 rat_hunt.py --watch 60 --interval 5 # observa beacons por 60s
```
Lista conexões e o processo dono, processos rodando de `/tmp`,`/dev/shm` ou com
cmdline de reverse shell, portas em LISTEN e locais de persistência (cron,
systemd, autostart, rc.local, perfis de shell). Com `--watch N` amostra as
conexões de saída por N segundos e sinaliza endpoints externos **recorrentes**
(padrão de beacon C2). **Gera pistas, não veredito** — cada item `[SUSPEITO]`
precisa de análise humana.

## 3. honeypot.py
```bash
python3 honeypot.py                         # portas 2222 2323 8080
python3 honeypot.py --ports 2222 8080 --log honeypot.jsonl
```
Abre portas-isca com banners falsos, registra IP/porta/horário e os bytes que o
cliente enviar, e encerra. **Não dá acesso a nada** e **não contra-ataca**.
Rode em VM/segmento isolado; não exponha na internet pública sem entender o risco.

---

## Como RATs funcionam (lado defensivo)

Um RAT (Remote Access Trojan) é malware que dá controle remoto da máquina ao
atacante. Entender o ciclo ajuda a detectar e responder:

**1. Entrega e execução.** Chega por phishing (anexo/macro), download trojanizado,
exploit de serviço exposto ou credencial roubada. Costuma executar de local
gravável (`/tmp`, `%TEMP%`, `/dev/shm`) — por isso `rat_hunt.py` olha ali.

**2. Callback / C2 (command & control).** A maioria dos RATs modernos faz
*reverse connection*: a vítima **liga para fora**, para o servidor do atacante
(assim fura firewall de entrada). Sinais: processo incomum com conexão de saída
persistente, beacons regulares (tráfego periódico a cada N segundos), DNS para
domínios estranhos, conexão em portas atípicas (4444, 1337, etc.).

**3. Persistência.** Para sobreviver a reboot: cron/systemd/autostart no Linux;
chaves Run, Tarefas Agendadas e serviços no Windows. `rat_hunt.py` enumera os
pontos clássicos no Linux — olhe entradas recém-modificadas que chamam
`curl`/`wget`/`base64`/`nc`.

**4. Ações.** Keylogging, roubo de arquivos/credenciais, webcam, pivô para a rede.

### Como detectar
- **Rede:** linha de base do que é normal; alerte sobre saídas novas/periódicas,
  destinos raros, portas estranhas. (`ss -tunap`, Zeek, Suricata, NetFlow.)
- **Host/EDR:** processo rodando de dir temporário, pai estranho (ex.: Word →
  `powershell`/`cmd`), binário sem assinatura, DLL side-loading.
- **Persistência:** monitore cron/systemd/autostart/registro com baseline.
- **Honeypot:** qualquer toque na isca é suspeito por definição → sinal limpo.

### Resposta a incidente (ordem geral)
1. **Isolar** a máquina da rede (não desligar ainda — perde memória volátil).
2. **Preservar evidência:** dump de memória, cópia de logs, lista de conexões e
   processos (é o que `rat_hunt.py --json` ajuda a capturar).
3. **Identificar** o mecanismo de persistência e o canal de C2.
4. **Erradicar:** remover persistência, matar processo, bloquear o C2 no firewall,
   **trocar todas as credenciais** que passaram por aquela máquina.
5. **Recuperar** de backup limpo (reinstalar é o mais seguro) e monitorar reinfecção.
6. **Lições:** como entrou? Fechar essa porta (patch, MFA, treino antiphishing).

> Ferramenta defensiva observa, registra e corta acesso — nunca invade de volta.
> "Hack back" é ilegal e costuma atingir vítima intermediária, não o atacante.
