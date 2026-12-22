# Conntrack e perfis restritivos

Imagine que um cliente já esteja conectado à porta TCP 8081. Você quer impedir conexões novas sem interromper esse cliente. O Guardião pode aceitar os pacotes de uma conexão já rastreada como `established` e descartar uma nova tentativa na mesma porta. A demonstração abaixo usa um servidor que continua escutando durante a troca de política.

## Ver a diferença sem alterar a rede

Após a [instalação](../README.md#6-instalação-e-testes), execute na raiz do projeto.

```bash
guardiao explain examples/stateful-input.yaml --src 192.0.2.10 --dst 192.0.2.1 --proto tcp --dport 8081 --iif lan0 --state new
guardiao explain examples/stateful-input.yaml --src 192.0.2.10 --dst 192.0.2.1 --proto tcp --dport 8081 --iif lan0 --state established
```

| Estado informado | Última linha da simulação |
| --- | --- |
| `new` | `Decisão prevista — drop (política padrão, regra policy-drop)` |
| `established` | `Decisão prevista — accept (regra established)` |

`explain` usa o estado que você informa. Ele não consulta a tabela de conexões do Linux. Quando falta um campo que pode mudar o resultado, a CLI pede esse campo. Na rede real, o kernel classifica cada pacote.

## Modelo da política

O campo `policy` no topo do YAML define a decisão quando nenhuma regra habilitada corresponde. O padrão continua sendo `accept` para preservar os arquivos existentes. Nos exemplos novos, `policy: drop` limita a entrada e o encaminhamento às exceções descritas em cada arquivo.

| `state` | Significado no laboratório |
| --- | --- |
| `new` | O fluxo está começando ou o rastreador ainda não observou resposta. |
| `established` | O rastreador já identificou tráfego nos dois sentidos. Também se aplica a UDP. |
| `related` | O pacote está associado a outro fluxo, como um erro ICMP referente a um datagrama UDP. |
| `invalid` | O rastreador não conseguiu associar o pacote a uma conexão válida. |
| `untracked` | O pacote foi excluído do rastreamento. O Guardião pode reconhecer esse estado. |

A regra aceita um estado por vez. Para liberar `established` e `related`, crie duas regras. A ordem importa. Nos perfis, as exceções para loopback ou ARP aparecem antes do descarte de `invalid`. Em seguida vêm `established`, `related`, as mensagens ICMPv6 e as novas conexões autorizadas. Veja os [estados reconhecidos pelo nftables](https://netfilter.org/projects/nftables/manpage.html#_data_types).

Quando `policy` é `drop`, o plano mantém essa política na cadeia e adiciona um descarte final com o ID reservado `policy-drop`. A instrução de log usa limite de frequência. O contador e o descarte funcionam para todos os pacotes que chegam a essa regra. Consulte `guardiao status` e `guardiao events` com o escopo desejado.

## Três exemplos para IPs estáticos

| Arquivo | Escopo e exceções |
| --- | --- |
| [stateful-input.yaml](../examples/stateful-input.yaml) | Entrada local. Permite loopback, SSH de `192.0.2.10` na porta TCP 2222 e os serviços de laboratório em `lan0`. |
| [stateful-routed.yaml](../examples/stateful-routed.yaml) | Encaminhamento IP. Os novos fluxos para os serviços de teste devem entrar por `lan0` e sair por `lan1`. |
| [stateful-bridge.yaml](../examples/stateful-bridge.yaml) | Ponte Ethernet. Além dos serviços, permite a resolução de endereços IPv4 com `ether_type: arp` e a descoberta de vizinhos IPv6. |

Os serviços de teste usam TCP 8080 e UDP 5353. A regra UDP usa essa porta para um eco unicast no laboratório. O perfil de encaminhamento não substitui o de entrada. Consulte as [topologias](encaminhamento.md) para escolher o arquivo.

O campo `icmpv6_type` exige `proto: icmpv6`. A CLI reconhece os tipos 1 a 4, 128 a 137 e 143. Os perfis permitem os erros 1 a 4, incluindo `Packet Too Big`, usado para descobrir a MTU do caminho. O host e a ponte também permitem os tipos 135 e 136 para descoberta de vizinhos. Em um roteador, essas mensagens são locais ao enlace. Para simular uma delas, use `--proto icmpv6 --icmpv6-type 135` com endereços IPv6 e os demais filtros aplicáveis.

**Antes de aplicar**, revise os endereços, as interfaces e a porta SSH. Estes perfis pressupõem endereços estáticos. Redes com DHCP, autoconfiguração IPv6, anúncios de roteador ou multicast podem exigir outras exceções. Avalie as [recomendações sobre ICMPv6 da RFC 4890](https://www.rfc-editor.org/rfc/rfc4890.html). Permitir conexões estabelecidas também pode manter sessões que você pretendia bloquear. Um fluxo iniciado antes de ativar o rastreamento pode não ser reconhecido como estabelecido.

## Editar uma cópia

```bash
mkdir -p local
cp examples/stateful-input.yaml local/restritiva.yaml
guardiao add local/restritiva.yaml web-segura accept --iif lan0 --state new --proto tcp --dport 443
guardiao validate local/restritiva.yaml
guardiao plan local/restritiva.yaml --against examples/stateful-input.yaml
```

`guardiao set-policy local/restritiva.yaml drop` grava a política padrão no arquivo. O comando de edição não altera o kernel. Para acrescentar ARP em uma cópia de uma política de ponte, use `add ARQUIVO arp accept --ether-type arp` se ainda não houver uma regra equivalente.

## Conferir as capturas do kernel

As três capturas foram salvas antes do tráfego. A comparação ignora valores dos contadores e verifica filtros, política padrão, logs, ordem e decisões.

```bash
guardiao compare examples/stateful-input.yaml examples/stateful-input-chain.json
guardiao compare examples/stateful-routed.yaml examples/stateful-routed-chain.json
guardiao compare examples/stateful-bridge.yaml examples/stateful-bridge-chain.json
```

## Repetir com tráfego real

Em Linux com nftables, namespaces, veth e suporte a `nf_conntrack` e `nft_ct`, execute separadamente os testes de entrada e de roteamento.

```bash
sudo bash tests/stateful.sh input
sudo bash tests/stateful.sh routed
sudo bash tests/remote.sh routed
```

A ponte requer suporte no kernel a `nf_tables_bridge` e `nf_conntrack_bridge`. Use uma VM compatível se estiverem ausentes no WSL. Para exercitar também a ponte, execute estes dois comandos na VM.

```bash
sudo bash tests/stateful.sh bridge
sudo bash tests/remote.sh routed bridge
```

O [ensaio de tráfego](../tests/stateful_traffic.py) habilita o rastreamento na rede descartável, estabelece uma conexão TCP e troca a política em lote. Verifica a continuidade da sessão, o bloqueio de uma nova tentativa na mesma porta, o retorno de TCP e UDP em IPv4 e IPv6, um erro ICMP relacionado e o incremento dos contadores. Após a reversão, a porta 8081 volta a aceitar conexões novas.

O [ensaio SSH](../tests/remote.sh) recusa uma política que só libera conexões novas e outra que só libera as estabelecidas. A aprovação exige outra conexão SSH real. Ao administrar uma VM, mantenha o console alternativo disponível e confira os serviços de ponta a ponta. O [guia de aplicação](aplicacao.md) detalha os comandos.

Após uma reinicialização, o [serviço opcional](inicializacao.md) recupera a política aprovada. As sessões TCP e o estado de conexão anterior não são restaurados.
