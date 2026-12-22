# Guardião

Firewall de laboratório para Linux. Você descreve regras em YAML, usa a CLI em Python para prever as decisões e aplica a política com nftables. Os testes enviam tráfego entre máquinas virtuais ou namespaces de rede e conferem os contadores no kernel.

**Guardião 0.7.0** traz um [painel local](docs/painel.md) para acompanhar regras, pacotes e eventos do host, do roteador e da ponte. Compare cada cadeia com seu plano YAML e investigue um bloqueio pelo IP de origem. O painel é somente leitura.

[Guia do painel](docs/painel.md) · [Conntrack](docs/conntrack.md) · [Bridge e roteamento](docs/encaminhamento.md) · [Aplicação por SSH](docs/aplicacao.md) · [Inicialização e backups](docs/inicializacao.md) · [Resultados](docs/evolucao.md#painel-local-de-monitoramento)

Depois da [instalação](#6-instalação-e-testes), execute `guardiao dashboard` sem `sudo` e abra o link completo que aparece no terminal. A demonstração usa dados sintéticos. Selecione **Roteador → Divergências** para ver uma mudança no IP administrativo. Use **Ctrl+C** para encerrar.

![Demonstração do Guardião com tráfego por intervalo, origens mais bloqueadas e eventos recentes](docs/painel.png)

Para começar sem privilégios de administrador, experimente uma previsão e uma comparação após a [instalação](#6-instalação-e-testes). O exemplo libera TCP 8080 para `192.0.2.20` e bloqueia o restante da sub-rede.

```bash
guardiao explain examples/lab.yaml --src 192.0.2.10 --dst 192.0.2.1 --proto tcp --dport 8080
guardiao compare examples/lab.yaml examples/lab-chain.json
```

```text
libera-admin — src 192.0.2.10 fora de 192.0.2.20/32
Decisão prevista — drop (regra bloqueia-web)
A cadeia inet guardiao input corresponde ao plano.
```

Troque a origem por `192.0.2.20`. A regra `libera-admin` passa a decidir antes do bloqueio da sub-rede. O segundo comando usa uma captura do laboratório incluída no repositório. [Veja como consultar o Linux em execução](#comparar-com-o-linux).

## 1. Recursos da versão 0.7.0

| Destino do tráfego | `scope` no YAML | Família, tabela e cadeia | Exemplo |
| --- | --- | --- | --- |
| O próprio equipamento | `input` (padrão) | `inet guardiao input` | [Host](examples/lab.yaml) |
| Outro host, via roteador | `routed` | `inet guardiao_route forward` | [Roteador](examples/routed.yaml) |
| Outro dispositivo na mesma LAN, via ponte | `bridge` | `bridge guardiao_bridge forward` | [Ponte](examples/bridge.yaml) |

| Disponível agora | Como experimentar |
| --- | --- |
| Cadastrar, listar, habilitar, desabilitar e remover regras | `add`, `list`, `enable`, `disable` e `remove` editam ou consultam o arquivo |
| Definir o que acontece quando nenhuma regra corresponde | `set-policy ARQUIVO accept` ou `set-policy ARQUIVO drop` |
| Testar a mesma porta em momentos diferentes da conexão | `explain` com `--state new` ou `--state established` |
| Verificar IPv4, IPv6, CIDR, protocolos, porta de destino, MAC, interface e conflitos de ordem | `validate` |
| Simular a carga e comparar duas políticas | `plan` e `plan --against` |
| Explicar qual regra decide e por que as anteriores foram descartadas | `explain` |
| Confrontar o plano com o JSON de uma cadeia salva ou em execução | `compare` e `compare --live` |
| Ler decisões ativas e seus contadores | `status` consome o JSON do nftables |
| Ler eventos de descarte | `events` consome o JSON do journal |
| Explorar capturas ou acompanhar o Linux pelo navegador | `dashboard` usa demonstração, `--capture` ou um fluxo de `collect` com `--live` |
| Aplicar e reverter no servidor descartável | `tests/lab.sh` verifica a política, tira uma cópia da anterior e testa a recuperação após 15 s |
| Trocar a política com recuperação independente da CLI | `apply` valida a sessão, salva a tabela e arma um temporizador antes da carga |
| Consultar, confirmar ou desfazer uma mudança pendente | `pending`, `confirm` e `rollback` |
| Ensaiar a restauração do plano aprovado | `restore-boot --check` |
| Consultar o histórico por data UTC, identificador e estado | `history` |
| Manter versões adicionais à aprovada e à pendente | `prune --keep 10` simula a limpeza. `--execute` efetiva a exclusão |

Um arquivo descreve um único escopo. Sem `scope`, o Guardião usa `input`. Sem `policy`, a ação padrão continua sendo `accept`. `apply` altera o firewall do Linux no namespace em que for executado. A aprovação exige outra conexão SSH. A instalação com `pip` deixa a ativação dos serviços de inicialização a cargo do administrador.

O [roteiro de evolução](docs/evolucao.md) propõe alertas de atividade incomum para a v0.8.

## 2. Arquitetura e fluxo de um pacote

```mermaid
flowchart TD
    YAML[Política YAML] --> V[Validador Python]
    V --> E[explain]
    Q[Pacote hipotético] --> E
    V --> P[Plano nftables]
    P --> B[compare]
    T -->|JSON da cadeia| B
    P --> C[Verificação no servidor de teste]
    C --> T[Tabela do escopo]
    A[Tráfego destinado ao Linux] --> H[inet input]
    R[Pacote roteado] --> F[inet forward]
    Q2[Quadro atravessando a ponte] --> B2[bridge forward]
    H --> I{Primeira regra aplicável}
    F --> I
    B2 --> I
    T --> I
    CT[Estado da conexão no kernel] --> I
    I -->|accept| OK[Contar e aceitar nesta cadeia]
    I -->|drop| L[Registrar até o limite do log]
    L --> D[Contar e descartar sempre]
    I -->|Nenhuma| PAD{Política padrão}
    PAD -->|drop| L
    PAD -->|accept| PASS[Continuar]
    OK --> S[Contadores via nft em JSON]
    D --> S
    L --> J[Eventos via journal, quando disponíveis]
    J --> WEB[Painel de leitura]
    S --> WEB
    B --> WEB
```

A CLI prepara a política uma vez. O kernel avalia cada pacote mesmo que a CLI já tenha terminado. Isso separa o custo de ler YAML do custo de filtrar tráfego.

- **Ao receber TCP 8080 de `192.0.2.20`**, a primeira regra aceita o pacote nesta cadeia. A segunda, que cobre toda a sub-rede, fica fora desse caminho.
- **Ao receber TCP 8080 de `192.0.2.10`**, a exceção falha. O pacote corresponde à segunda regra e é descartado.
- **Na ausência de correspondência**, `policy accept` deixa o pacote seguir. Outra cadeia ainda pode descartá-lo. Em `policy drop`, a regra final `policy-drop` contabiliza os descartes e limita a frequência de log.

Cada bloqueio produz duas instruções consecutivas com o mesmo filtro. A primeira limita o log a uma média de cinco registros por segundo, com rajada de dez. A segunda sempre contabiliza e descarta. Assim o limite de log não vira uma permissão acidental. Veja o [manual do nftables](https://netfilter.org/projects/nftables/manpage.html).

## 3. Estrutura de diretórios

```text
guardiao/
├── .github/workflows/tests.yml    # testes da CLI no GitHub
├── docs/
│   ├── aplicacao.md               # operação por SSH e recuperação
│   ├── conntrack.md               # política padrão e estados de conexão
│   ├── encaminhamento.md          # bridge, roteamento e testes entre clientes
│   ├── inicializacao.md           # instalação do serviço, diagnóstico e retenção
│   ├── painel.md                  # demonstração, capturas e dados ao vivo
│   └── evolucao.md                # critérios para versões futuras
├── examples/
│   ├── base.yaml                  # política vazia para iniciar
│   ├── bridge.yaml                # ponte Ethernet
│   ├── bridge-chain.json          # cadeia capturada na ponte
│   ├── routed.yaml                # roteamento entre duas redes
│   ├── routed-chain.json          # cadeia capturada no roteador
│   ├── lab.yaml                   # cenário com seis regras
│   ├── ssh.yaml                   # exceção administrativa de exemplo
│   ├── stateful-*.yaml            # perfis restritivos por escopo
│   ├── stateful-*-chain.json      # capturas dos três perfis
│   ├── chain.json                 # amostra de regra com contador
│   ├── lab-chain.json             # cadeia completa observada no laboratório
│   └── events.jsonl               # três eventos sintéticos
├── src/guardiao/
│   ├── __init__.py
│   ├── policy.py                  # tipos, filtros e precedência
│   ├── storage.py                 # leitura e gravação de YAML
│   ├── nft.py                     # geração e comparação dos planos
│   ├── explain.py                 # avaliação de pacotes hipotéticos
│   ├── comparison.py              # leitura da cadeia e diferenças em relação ao plano
│   ├── management.py              # verificação do caminho administrativo
│   ├── session.py                 # verificação do transporte OpenSSH
│   ├── deploy.py                  # aplicação e confirmação
│   ├── recovery.py                # cópia privada para recuperação pelo systemd
│   ├── boot.py                    # ensaio e restauração da política aprovada
│   ├── history.py                 # histórico e retenção manual
│   ├── readings.py                # leitura dos dois formatos JSON
│   ├── monitor.py                 # regras, eventos e comparação por escopo
│   ├── dashboard.py               # coleta, histórico e atualização do painel
│   ├── demo.py                    # amostra sintética
│   ├── webserver.py               # HTTP local com token de sessão
│   ├── web/                       # HTML, CSS, JavaScript e ícone
│   └── cli.py                     # comandos de terminal
├── systemd/guardiao-restore.service
├── systemd/guardiao-restore@.service
├── tests/
│   ├── test_policy.py
│   ├── test_cli.py
│   ├── test_monitor.py
│   ├── test_dashboard.py
│   ├── test_webserver.py
│   ├── dashboard_lab.py           # painel, tráfego real e comparação em rede isolada
│   ├── test_explain.py
│   ├── test_session.py
│   ├── test_management.py
│   ├── test_deploy.py
│   ├── test_boot.py
│   ├── test_history.py
│   ├── test_forward.py
│   ├── test_forward_readings.py
│   ├── test_stateful.py
│   ├── test_stateful_readings.py
│   ├── net-lab.sh                 # topologias isoladas compartilhadas
│   ├── stateful.sh                # ensaio do conntrack
│   ├── stateful_traffic.py        # clientes e servidores TCP e UDP
│   ├── forward.sh                 # dois clientes e um roteador ou uma ponte
│   ├── boot_fixture.py            # estado de teste para uma VM descartável
│   ├── ssh-lab.sh                 # cliente e servidor SSH efêmeros
│   ├── remote.sh                  # ensaio de confirmação e interrupção da CLI
│   ├── test_compare.py
│   ├── lab.sh                     # tráfego real em rede isolada
│   └── run.sh                     # executa as duas suítes
├── LICENSE
├── pyproject.toml
└── README.md
```

## 4. Modelo de dados e exemplos YAML

```yaml
version: 1
rules:
  - id: libera-admin
    action: accept
    src: 192.0.2.20
    proto: tcp
    dport: 8080
  - id: bloqueia-web
    action: drop
    src: 192.0.2.0/24
    proto: tcp
    dport: 8080
  - id: bloqueia-lan
    action: drop
    iif: lan0
    mac: "02:00:00:00:00:10"
    proto: udp
    dport: 5353
  - id: bloqueia-v6
    action: drop
    src: "2001:db8:1::/64"
    dst: "2001:db8:2::1"
    proto: tcp
    dport: 8443
```

Use [lab.yaml](examples/lab.yaml) para os testes. O arquivo completo acrescenta o bloqueio de ICMPv4 do cliente e uma regra DNS desabilitada. A regra `bloqueia-ping` cobre todo ICMPv4 dessa origem, inclusive mensagens além do ping.

| Campo | Regra de validação |
| --- | --- |
| `version` e `rules` | Versão inteira 1 e lista ordenada. A ordem define a precedência. |
| `scope` | Opcional, um de `input`, `routed` ou `bridge` por arquivo. |
| `policy` | Ação padrão da cadeia, `accept` ou `drop`. Quando `drop`, o ID `policy-drop` é reservado. |
| `state` | Um estado por regra, `new`, `established`, `related`, `invalid` ou `untracked`. |
| `icmpv6_type` | Tipo numérico de mensagem com `proto: icmpv6`. Veja os [tipos aceitos](docs/conntrack.md). |
| `ether_type` | Aceita `arp` em `bridge`, sem filtros de IP, transporte ou estado. |
| `id` | Único, até 32 caracteres. Começa por letra minúscula ASCII e admite também dígitos, `_` e `-`. |
| `action` e `enabled` | Ação obrigatória `accept` ou `drop`. Use `enabled: false` para desligar. O padrão é `true`. |
| `src` e `dst` | Endereço ou CIDR. Origem e destino precisam ser da mesma família. Use `192.0.2.0/24` para a rede e `192.0.2.10` para o host. |
| `proto` e `dport` | `tcp`, `udp`, `icmp` ou `icmpv6`. Porta inteira decimal de 1 a 65535 só com TCP ou UDP. |
| `iif` e `mac` | Interface de entrada e MAC unicast de origem no enlace local. Informe a interface ao filtrar por MAC. |
| `oif` | Interface de saída, opcional nos escopos `routed` e `bridge`. |

Os campos presentes devem coincidir juntos. Cada regra precisa de ao menos um filtro. O validador rejeita chaves repetidas, campos desconhecidos e regras habilitadas inteiramente cobertas por uma regra anterior. Inverter as duas primeiras regras do exemplo torna a exceção inalcançável. Sobreposições parciais e a cobertura pela soma de várias regras exigem revisão humana.

## 5. Plano de implementação por etapas

Os exemplos usam a instalação da seção 6. As etapas 1 a 4 formam o laboratório inicial. A etapa 5 usa os resultados dele para explicar e comparar decisões.

| Etapa | Código e decisão | Critério de conclusão |
| --- | --- | --- |
| 1. Política local | [policy.py](src/guardiao/policy.py), [storage.py](src/guardiao/storage.py) e [cli.py](src/guardiao/cli.py) usam regras tipadas e validam antes de trocar o arquivo. | Uma edição inválida preserva o YAML. Habilitar ou remover uma regra altera a lista esperada. |
| 2. Plano | [nft.py](src/guardiao/nft.py) traduz apenas campos validados e mantém a ordem. | O mesmo YAML gera o mesmo texto. Desativar uma regra retira suas instruções do plano. |
| 3. Leituras | [readings.py](src/guardiao/readings.py) associa o comentário da regra ao contador e o prefixo do log ao evento. | A CLI filtra outras tabelas e mostra `-` para uma porta que não existe. |
| 4. Rede e recuperação | [lab.sh](tests/lab.sh) exercita os filtros em dois namespaces, com cópia da política em memória. | Os cinco contadores registram tráfego e, após o prazo de reversão, a política e o ping voltam ao estado inicial. |
| 5. Explicação e comparação | [explain.py](src/guardiao/explain.py) avalia o pacote e [comparison.py](src/guardiao/comparison.py) interpreta a cadeia exportada. | As cinco previsões coincidem com o teste de rede. Pacotes adicionais podem mudar os contadores sem gerar diferenças de política. |
| 6. Aplicação remota | [deploy.py](src/guardiao/deploy.py) coordena as operações e [recovery.py](src/guardiao/recovery.py) recupera a versão anterior. | Outra conexão confirma. Perder a sessão ou encerrar a CLI ainda permite a reversão. |
| 7. Reinicialização e retenção | [boot.py](src/guardiao/boot.py) confere o plano aprovado em uma rede isolada. [history.py](src/guardiao/history.py) identifica os backups elegíveis. | Uma pendência antiga nunca vira aprovação. O histórico distingue as versões protegidas e a prévia mostra os IDs a remover. |
| 8. Encaminhamento | [forward.sh](tests/forward.sh) verifica o mesmo fluxo em duas topologias. | O bloqueio entre clientes preserva o acesso ao próprio equipamento. A reversão recupera a comunicação anterior. |
| 9. Rastreamento de conexões | [stateful.sh](tests/stateful.sh) mantém uma conexão aberta durante a troca da política e tenta iniciar outra. | A sessão existente continua, a nova é bloqueada e os serviços autorizados respondem em IPv4 e IPv6. |
| 10. Painel local | [dashboard.py](src/guardiao/dashboard.py) separa a coleta da interface web. | Explorar uma captura sem privilégios, medir tráfego real e detectar uma divergência sem editar o firewall pelo painel. |

### Etapa 1 — editar uma cópia

```bash
mkdir -p local
cp examples/base.yaml local/minha.yaml
guardiao add local/minha.yaml admin accept --src 192.0.2.20 --proto tcp --dport 8080
guardiao add local/minha.yaml rede drop --src 192.0.2.0/24 --proto tcp --dport 8080
guardiao validate local/minha.yaml
guardiao list local/minha.yaml
```

### Etapa 2 — simular a remoção de um bloqueio

```bash
cp local/minha.yaml local/anterior.yaml
guardiao disable local/minha.yaml rede
guardiao plan local/minha.yaml --against local/anterior.yaml
guardiao enable local/minha.yaml rede
guardiao plan local/minha.yaml
guardiao remove local/minha.yaml rede
```

Na comparação, duas linhas com `-` indicam que o log e o descarte sairiam juntos. O comparativo usa dois YAMLs, sem consultar o estado ativo do Linux. O plano completo usa `create table` para recusar uma tabela preexistente. O teste controla a troca da versão anterior dentro da rede descartável.

### Etapa 3 — interpretar dados

```bash
guardiao status examples/chain.json
guardiao events examples/events.jsonl
```

```text
DATA UTC                   ORIGEM       DESTINO    PROTO  PORTA  AÇÃO  REGRA
2026-01-01T00:00:00+00:00  192.0.2.10   192.0.2.1  UDP    5353   drop  bloqueia-lan
2026-01-01T00:00:01+00:00  192.0.2.10   192.0.2.1  ICMP   -      drop  bloqueia-ping
```

A CLI também aceita dados pela entrada padrão. Estes exemplos de leitura pressupõem que a tabela esteja ativa no mesmo namespace do comando e que o sistema use o journal.

```bash
sudo nft -j list chain inet guardiao input | guardiao status
sudo journalctl -k -b -o json --no-pager | guardiao events
```

Em `status`, é o comentário da regra de decisão que identifica o contador de pacotes e bytes. Em `events`, o leitor extrai o horário UTC de `__REALTIME_TIMESTAMP` e os campos de `MESSAGE` iniciados por `guardiao:<id> `. Os eventos são amostras. O kernel [restringe por padrão os logs de outros namespaces](https://docs.kernel.org/networking/netfilter-sysctl.html). Por isso a etapa 4 comprova o descarte pelos contadores e exporta os dados antes da limpeza. [Formato JSON do journalctl](https://man7.org/linux/man-pages/man1/journalctl.1.html).

### Etapa 5 — explicar uma decisão

`explain` percorre as regras habilitadas na ordem do YAML até a primeira correspondência. Sem correspondência, mostra a política padrão do arquivo. A previsão vale para esta cadeia. Ela não envia pacotes nem garante que o serviço esteja acessível.

```bash
guardiao explain examples/lab.yaml --src 192.0.2.10 --dst 192.0.2.1 --proto icmp
guardiao explain examples/lab.yaml --src 192.0.2.10 --dst 192.0.2.1 --proto udp --dport 5353 --iif lan0 --mac 02:00:00:00:00:10
guardiao explain examples/lab.yaml --src 2001:db8:1::10 --dst 2001:db8:2::1 --proto tcp --dport 8443
```

Use dois IPs individuais da mesma família. Informe `--dport` para TCP e UDP. Para ICMP, escolha `icmp` no IPv4 ou `icmpv6` no IPv6. Se um filtro de enlace ainda puder mudar a decisão, a CLI indica a regra e os dados ausentes. Por exemplo, remova `--mac` do comando UDP para ver o diagnóstico.

### Comparar com o Linux

O comando `compare` lê a cadeia do escopo do YAML. Para observar uma divergência sem alterar o firewall, compare a captura com uma cópia do YAML sem a exceção do administrador.

```bash
mkdir -p local
cp examples/lab.yaml local/proposta.yaml
guardiao disable local/proposta.yaml libera-admin
guardiao compare local/proposta.yaml examples/lab-chain.json
```

A linha `-ip saddr 192.0.2.20 tcp dport 8080 counter accept comment "libera-admin"` está na captura e sairia na proposta. Linhas com `+` entrariam no plano. A comparação considera a ordem das instruções, filtros, comentários, vereditos, presença de contadores, logs, limites e configuração da cadeia. Ignora os valores de pacotes e bytes e os identificadores internos (`handle`).

Se a cadeia estiver ativa no namespace atual, use uma das formas abaixo. A primeira executa somente o `nft` com `sudo`. A segunda usa as permissões do usuário atual. O laboratório remove os namespaces ao terminar, então use sua captura para consultar uma execução encerrada.

```bash
sudo nft -j list chain inet guardiao input | guardiao compare examples/lab.yaml
guardiao compare examples/lab.yaml --live
```

| Código de saída de `compare` | Interpretação |
| --- | --- |
| `0` | A cadeia corresponde ao plano. |
| `1` | Há diferenças entre o estado ativo (`-`) e a proposta (`+`). |
| `2` | A comparação é inconclusiva. Verifique a entrada, a permissão de leitura ou a expressão indicada. |

O leitor reconhece o subconjunto de expressões gerado pelo Guardião, inclusive um estado de conexão por regra. Uma expressão desconhecida é mostrada com sua posição na cadeia. A comparação verifica a estrutura e a ordem das regras. Duas políticas escritas de formas diferentes podem produzir o mesmo efeito e ainda gerar diferenças.

## 6. Instalação e testes

### Ubuntu 24.04 em VM ou WSL 2

Abra um terminal na raiz do repositório. O projeto requer Python 3.10 ou superior. Os testes de rede precisam de IPv6, namespaces, veth e nftables habilitados no kernel.

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv nftables iproute2 iputils-ping util-linux openssh-client
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
guardiao validate examples/lab.yaml
guardiao list examples/lab.yaml
guardiao plan examples/lab.yaml
```

O primeiro comando da CLI deve informar **5 de 6 regras habilitadas**. Nos próximos terminais basta entrar na pasta e ativar o ambiente com `source .venv/bin/activate`.

### Etapa 4 — executar os testes

Para testar somente a CLI, execute `.venv/bin/python -m unittest discover -s tests -v`. Para executar os testes da CLI e a rede real isolada, use o comando abaixo. Só o script de rede pede `sudo`.

```bash
bash tests/run.sh
```

Para salvar uma leitura e inspecionar o plano antes do teste, use estes comandos no mesmo ambiente virtual.

```bash
mkdir -p local
guardiao plan examples/lab.yaml > local/lab.nft
cat local/lab.nft
sudo bash tests/lab.sh local/lab.nft > local/contadores.json
guardiao status local/contadores.json
guardiao compare examples/lab.yaml local/contadores.json
```

O script conecta dois [namespaces de rede](https://man7.org/linux/man-pages/man8/ip-netns.8.html) por um par de interfaces virtuais. Cada um tem rotas, endereços e firewall próprios. Ambos ficam sem conexão externa.

```text
cliente (eth0)                      servidor (lan0)
192.0.2.10 e 192.0.2.20  ── veth ── 192.0.2.1
2001:db8:1::10                      2001:db8:2::1
02:00:00:00:00:10                   inet guardiao / input
```

| Ensaio | Resultado esperado |
| --- | --- |
| Ping antes e depois de `nft --check` | Resposta nos dois casos. A verificação não aplica regras. |
| ICMPv4 de `.10` após a carga | Falta de resposta e incremento de `bloqueia-ping`. |
| UDP 5353 com o MAC de teste em `lan0` | Incremento de `bloqueia-lan`. |
| TCP 8080 de `.20` | `libera-admin` aceita. A porta fechada responde com recusa TCP, prova de que o pacote chegou ao servidor. |
| TCP 8080 de `.10` e TCP 8443 por IPv6 | As duas conexões expiram e seus contadores de descarte sobem. |
| Prazo de 15 segundos sem confirmação | O backup é restaurado, o conteúdo é conferido e o ping volta. Os namespaces são removidos ao sair. |

Não fixe o número exato de pacotes TCP no teste. Uma retransmissão também conta. O [roteiro](docs/evolucao.md) registra uma execução de referência.

### Etapa 6 — testar a recuperação por SSH

No Ubuntu 24.04 com systemd em execução, use o segundo laboratório. Ele cria outra rede isolada. Se faltar o OpenSSH Server, o teste baixa os pacotes pelo APT e os extrai em um diretório temporário.

```bash
sudo bash tests/remote.sh
```

O teste recusa uma regra que bloquearia a administração, exige uma segunda conexão para confirmar e interrompe a CLI com `SIGKILL` após a carga. O prazo do laboratório é de 12 segundos. O [guia de aplicação](docs/aplicacao.md) detalha os comandos para uma VM com console alternativo, o backup e as verificações após a recuperação.

### Etapa 7 — conferir a inicialização e os backups

O ensaio SSH também remove a tabela apenas no servidor descartável, testa a prévia, recupera a política aprovada e verifica a retenção. Para testar uma reinicialização real, use uma VM com console e siga o [guia do serviço](docs/inicializacao.md). Depois de instalar a CLI administrativa em `/opt/guardiao`, estes comandos fazem consultas e simulações.

```bash
sudo /opt/guardiao/bin/guardiao restore-boot --check
sudo /opt/guardiao/bin/guardiao history
sudo /opt/guardiao/bin/guardiao prune --keep 10
```

### Etapa 8 — testar roteamento e bridge

Use as duas capturas mesmo sem privilégios de administrador. Elas foram exportadas antes do tráfego de teste.

```bash
guardiao compare examples/routed.yaml examples/routed-chain.json
guardiao compare examples/bridge.yaml examples/bridge-chain.json
guardiao explain examples/bridge.yaml --src 192.0.2.10 --dst 192.0.2.20 --proto tcp --dport 8080 --iif lan0 --oif lan1 --mac 02:00:00:00:00:10
```

Para testar tráfego real, execute `sudo bash tests/forward.sh routed` e, em um kernel com `CONFIG_NF_TABLES_BRIDGE`, `sudo bash tests/forward.sh bridge`. O [guia do laboratório](docs/encaminhamento.md) explica as duas topologias, os resultados esperados e a limitação encontrada no WSL 2.

### Etapa 9 — testar o estado da conexão

Experimente duas previsões para TCP 8081 sem alterar a rede.

```bash
guardiao explain examples/stateful-input.yaml --src 192.0.2.10 --dst 192.0.2.1 --proto tcp --dport 8081 --iif lan0 --state new
guardiao explain examples/stateful-input.yaml --src 192.0.2.10 --dst 192.0.2.1 --proto tcp --dport 8081 --iif lan0 --state established
guardiao compare examples/stateful-input.yaml examples/stateful-input-chain.json
```

A primeira tentativa cai em `policy-drop`. A segunda passa por `established`. Para repetir com conexões reais, execute `sudo bash tests/stateful.sh input`, `sudo bash tests/stateful.sh routed` ou `sudo bash tests/stateful.sh bridge` em um kernel compatível. Consulte o [guia dos perfis](docs/conntrack.md) antes de aplicar uma política restritiva.

### Etapa 10 — explorar o painel

```bash
guardiao dashboard --capture examples/lab-chain.json \
  --events examples/events.jsonl --policy examples/lab.yaml
```

Confira os cinco contadores, os sete pacotes e os três eventos sintéticos. Clique em `192.0.2.10` para ver os dois registros dessa origem. Consulte o [guia do painel](docs/painel.md) para carregar os três escopos ou conectar o coletor ao vivo.

Para repetir o teste de integração no Linux, encerre o painel e execute `sudo .venv/bin/python tests/dashboard_lab.py`. O ensaio cria uma rede isolada, mede um ping pelo painel e verifica uma alteração do plano.

## 7. Riscos técnicos e limites

- **Painel local.** Mantenha o link da sessão privado. O painel expõe dados de rede a quem tiver acesso ao token e ao endereço local. Os eventos são uma amostra sujeita ao limite de log. Os contadores de regras não incluem pacotes aceitos apenas pela política padrão.

- **Política restritiva.** Os perfis de exemplo pressupõem IPs estáticos e serviços de laboratório. Confira o IP, a porta e a interface de administração, o DHCP e a configuração IPv6 da sua rede. Uma regra para `established` pode preservar conexões que você deseja encerrar.

- **Inicialização.** Se o serviço falhar, a rede pode iniciar sem a política do Guardião. Verifique o journal após cada teste. Mantenha o console disponível, especialmente após alterar interfaces ou endereços administrativos.

- **MAC e topologia.** `inet input` filtra IPv4 e IPv6 destinados ao próprio Linux. `ether saddr` vê o emissor do quadro no enlace de entrada. Após roteamento, esse endereço pode ser do roteador. Bloqueá-lo pode afetar vários clientes. Um MAC pode mudar ou ser falsificado. Confira a interface e o segmento local antes de usá-lo. A CLI confere o formato, sem inspecionar a topologia.
- **Bridge e roteador.** A CLI opera sobre uma topologia já configurada. Uma regra de ponte baseada apenas em interface ou MAC pode atingir ARP. Selecione também protocolo ou endereço IP quando quiser limitar o alcance. [Famílias e pontos de filtragem](https://netfilter.org/projects/nftables/manpage.html).
- **SSH.** A aplicação requer console alternativo, rota de retorno compatível e OpenSSH. A reversão depende do kernel e do systemd em execução. O teste de tráfego usa um temporizador simples de 15 s. O ensaio SSH usa o serviço de recuperação real. [Diagnóstico e limites](docs/aplicacao.md#5-arquivos-e-diagnóstico).
- **Outros firewalls.** Inspecione UFW, firewalld e regras de contêineres antes de combinar políticas. Evite a limpeza global do conjunto de regras. A ordem entre cadeias de mesma prioridade não é garantida.
- **IPv6 e disponibilidade.** Restringir todo ICMPv6 pode impedir descoberta de vizinhos e sinalização de MTU. Mantenha o teste de IPv6 restrito a TCP 8443.
- **Arquivos e privacidade.** A CLI reformata o YAML e perde comentários ao salvar. Use uma cópia e um editor de cada vez. Guarde dados reais em `local/`, ignorado pelo Git. Os exemplos usam endereços reservados para documentação.

Licença [MIT](LICENSE).
