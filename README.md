# Guardião

Firewall de laboratório para Linux. Você descreve regras em YAML e usa a CLI em Python para validar e gerar um plano. O nftables faz a filtragem no kernel. O laboratório cria um cliente e um servidor virtuais, envia tráfego e verifica os contadores de cada decisão.

**Experimento da versão 0.1** — Como liberar TCP 8080 para um único IP, bloquear o restante da rede e demonstrar que a exceção funcionou? O exemplo usa `192.0.2.20` como administrador e `192.0.2.10` como cliente comum. [Ir para os testes](#6-instalação-e-testes).

## 1. Escopo do MVP

| Disponível agora | Como experimentar |
| --- | --- |
| Cadastrar, listar, habilitar, desabilitar e remover regras | `add`, `list`, `enable`, `disable` e `remove` editam ou consultam o arquivo |
| Verificar IPv4, IPv6, CIDR, protocolos, porta de destino, MAC, interface e conflitos de ordem | `validate` |
| Simular a carga e comparar duas políticas | `plan` e `plan --against` |
| Ler decisões ativas e seus contadores | `status` consome o JSON do nftables |
| Ler eventos de descarte | `events` consome o JSON do journal |
| Aplicar e reverter no servidor descartável | `tests/lab.sh` verifica a política, tira uma cópia da anterior e testa a recuperação após 15 s |

O MVP protege a entrada IP do próprio host com bloqueios seletivos. Uma regra habilitada no YAML entra no plano. Para observar uma decisão real, execute o laboratório. A CLI não instala regras permanentes na máquina.

**Próximas versões** — A v0.2 deve comparar a proposta ao estado do kernel e mostrar qual regra decidiria um pacote hipotético. A v0.3 pode aplicar no host com confirmação e recuperação independentes da sessão SSH. Depois vêm filtragem em bridge e políticas com estado de conexão. O [roteiro de evolução](docs/evolucao.md) separa esses passos e seus critérios de teste.

## 2. Arquitetura e fluxo de um pacote

```mermaid
flowchart TD
    YAML[Política YAML] --> V[Validador Python]
    V --> P[Plano nftables]
    P --> C[Verificação no servidor de teste]
    C --> T[Tabela inet guardiao]
    A[Pacote destinado ao servidor] --> T
    T --> I{Primeira regra aplicável em input}
    I -->|accept| OK[Contar e aceitar nesta cadeia]
    I -->|drop| L[Registrar até o limite do log]
    L --> D[Contar e descartar sempre]
    I -->|Nenhuma| F[Política accept]
    OK --> S[Contadores via nft em JSON]
    D --> S
    L --> J[Eventos via journal, quando disponíveis]
```

A CLI prepara a política uma vez. O kernel avalia cada pacote mesmo que a CLI já tenha terminado. Isso separa o custo de ler YAML do custo de filtrar tráfego.

- **Ao receber TCP 8080 de `192.0.2.20`**, a primeira regra aceita o pacote nesta cadeia. A segunda, que cobre toda a sub-rede, fica fora desse caminho.
- **Ao receber TCP 8080 de `192.0.2.10`**, a exceção falha. O pacote corresponde à segunda regra e é descartado.
- **Na ausência de correspondência**, `policy accept` deixa o pacote seguir. Outra cadeia ainda pode descartá-lo. Um `drop` encerra a avaliação.

Cada bloqueio produz duas instruções consecutivas com o mesmo filtro. A primeira limita o log a uma média de cinco registros por segundo, com rajada de dez. A segunda sempre contabiliza e descarta. Assim o limite de log não vira uma permissão acidental. Veja o [manual do nftables](https://netfilter.org/projects/nftables/manpage.html).

## 3. Estrutura de diretórios

```text
guardiao/
├── .github/workflows/tests.yml    # testes da CLI no GitHub
├── docs/evolucao.md               # critérios para versões futuras
├── examples/
│   ├── base.yaml                  # política vazia para iniciar
│   ├── lab.yaml                   # cenário com seis regras
│   ├── chain.json                 # amostra de regra com contador
│   └── events.jsonl               # três eventos sintéticos
├── src/guardiao/
│   ├── __init__.py
│   ├── policy.py                  # tipos, filtros e precedência
│   ├── storage.py                 # leitura e gravação de YAML
│   ├── nft.py                     # geração e comparação dos planos
│   ├── readings.py                # leitura dos dois formatos JSON
│   └── cli.py                     # comandos de terminal
├── tests/
│   ├── test_policy.py
│   ├── test_cli.py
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
| `id` | Único, até 32 caracteres. Começa por letra minúscula ASCII e admite também dígitos, `_` e `-`. |
| `action` e `enabled` | Ação obrigatória `accept` ou `drop`. Use `enabled: false` para desligar. O padrão é `true`. |
| `src` e `dst` | Endereço ou CIDR. Origem e destino precisam ser da mesma família. Use `192.0.2.0/24` para a rede e `192.0.2.10` para o host. |
| `proto` e `dport` | `tcp`, `udp`, `icmp` ou `icmpv6`. Porta inteira decimal de 1 a 65535 só com TCP ou UDP. |
| `iif` e `mac` | Interface de entrada e MAC unicast de origem no enlace local. Informe a interface ao filtrar por MAC. |

Os campos presentes devem coincidir juntos. Cada regra precisa de ao menos um filtro. O validador rejeita chaves repetidas, campos desconhecidos e regras habilitadas inteiramente cobertas por uma regra anterior. Inverter as duas primeiras regras do exemplo torna a exceção inalcançável. Sobreposições parciais e a cobertura pela soma de várias regras exigem revisão humana.

## 5. Plano de implementação por etapas

Estude o código em quatro passos. Os exemplos usam a instalação da seção 6.

| Etapa | Código e decisão | Critério de conclusão |
| --- | --- | --- |
| 1. Política local | [policy.py](src/guardiao/policy.py), [storage.py](src/guardiao/storage.py) e [cli.py](src/guardiao/cli.py) usam regras tipadas e validam antes de trocar o arquivo. | Uma edição inválida preserva o YAML. Habilitar ou remover uma regra altera a lista esperada. |
| 2. Plano | [nft.py](src/guardiao/nft.py) traduz apenas campos validados e mantém a ordem. | O mesmo YAML gera o mesmo texto. Desativar uma regra retira suas instruções do plano. |
| 3. Leituras | [readings.py](src/guardiao/readings.py) associa o comentário da regra ao contador e o prefixo do log ao evento. | A CLI filtra outras tabelas e mostra `-` para uma porta que não existe. |
| 4. Rede e recuperação | [lab.sh](tests/lab.sh) exercita os filtros em dois namespaces, com cópia da política em memória. | Os cinco contadores registram tráfego e, após o prazo de reversão, a política e o ping voltam ao estado inicial. |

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

## 6. Instalação e testes

### Ubuntu 24.04 em VM ou WSL 2

Abra um terminal na raiz do repositório. O projeto requer Python 3.10 ou superior. Os testes de rede precisam de IPv6, namespaces, veth e nftables habilitados no kernel.

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv nftables iproute2 iputils-ping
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

## 7. Riscos técnicos e limites

- **MAC e topologia.** `inet input` filtra IPv4 e IPv6 destinados ao próprio Linux. `ether saddr` vê o emissor do quadro no enlace de entrada. Após roteamento, esse endereço pode ser do roteador. Bloqueá-lo pode afetar vários clientes. Um MAC pode mudar ou ser falsificado. Confira a interface e o segmento local antes de usá-lo. A CLI confere o formato, sem inspecionar a topologia.
- **Bridge e roteador.** Quadros que apenas atravessam uma ponte passam por `bridge forward`. Pacotes IP roteados para outro host passam por `inet forward`. O MVP cobre `inet input`. Ele não desconecta dispositivos do Wi-Fi nem filtra ARP. [Famílias e pontos de filtragem](https://netfilter.org/projects/nftables/manpage.html).
- **SSH.** Uma regra válida pode bloquear a própria administração. O laboratório testa uma reversão com `sleep` dentro do namespace e guarda o backup em memória. Para uso remoto é necessário um temporizador independente, backup persistente e confirmação por uma nova conexão. [Plano de recuperação](docs/evolucao.md#aplicação-remota).
- **Outros firewalls.** Inspecione UFW, firewalld e regras de contêineres antes de combinar políticas. Evite a limpeza global do conjunto de regras. A ordem entre cadeias de mesma prioridade não é garantida.
- **IPv6 e disponibilidade.** Restringir todo ICMPv6 pode impedir descoberta de vizinhos e sinalização de MTU. Mantenha o teste de IPv6 restrito a TCP 8443.
- **Arquivos e privacidade.** A CLI reformata o YAML e perde comentários ao salvar. Use uma cópia e um editor de cada vez. Guarde dados reais em `local/`, ignorado pelo Git. Os exemplos usam endereços reservados para documentação.

Licença [MIT](LICENSE).
