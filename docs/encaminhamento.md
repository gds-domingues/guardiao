# Bridge e roteamento no Guardião 0.5

O cliente A precisa acessar o equipamento Linux, mas precisa ter o acesso à porta TCP 8080 do cliente B bloqueado. Para escolher a cadeia, observe como o pacote chega ao destino.

| Caminho | Escopo do arquivo | Regra avaliada em |
| --- | --- | --- |
| A acessa o endereço do próprio Linux | `input`, padrão dos arquivos antigos | `inet guardiao input` |
| A alcança B por uma rota entre sub-redes | `routed` | `inet guardiao_route forward` |
| A e B estão na mesma LAN e a ponte encaminha o quadro | `bridge` | `bridge guardiao_bridge forward` |

## Duas topologias

```text
Roteador
A 192.0.2.10/24  ── lan0  [ Linux ]  lan1 ──  B 198.51.100.20/24
                    192.0.2.1    198.51.100.1

Ponte Ethernet
A 192.0.2.10/24  ── lan0  [  br0  ]  lan1 ──  B 192.0.2.20/24
                          192.0.2.1
```

Cada arquivo YAML descreve uma política independente. `iif` indica a interface de entrada e `oif` a de saída. Na ponte, os nomes identificam as portas do enlace. As regras abaixo só atingem a direção de `lan0` para `lan1`. Os testes usam um MAC de laboratório fixo no cliente A.

```yaml
version: 1
scope: bridge
rules:
  - id: bloqueia-web
    action: drop
    iif: lan0
    oif: lan1
    mac: "02:00:00:00:00:10"
    dst: 192.0.2.20
    proto: tcp
    dport: 8080
```

Veja os exemplos completos para [ponte](../examples/bridge.yaml) e [roteador](../examples/routed.yaml). A ponte usa o MAC de origem visível no enlace. Depois de um salto roteado esse MAC pode ser o do último roteador. O exemplo de roteamento identifica o cliente por IP ou CIDR. Uma regra de ponte sem protocolo nem IP pode atingir outros quadros, inclusive ARP. O simulador `explain` trabalha com pacotes IP.

A CLI gera os filtros a partir dos nomes das interfaces e não cria a ponte nem configura rotas. Confira os nomes com `ip -br link`. O módulo `br_netfilter` pode fazer o tráfego da ponte passar também por regras IP. Antes de combinar políticas, consulte a [documentação do kernel sobre pontes](https://docs.kernel.org/networking/bridge.html) e os [pontos de filtragem do nftables](https://netfilter.org/projects/nftables/manpage.html).

## Conferir sem privilégios

Na raiz do repositório, ative o ambiente da [instalação](../README.md#6-instalação-e-testes). As capturas JSON vêm de uma VM com nftables 1.0.9 antes de enviar os pacotes.

```bash
guardiao plan examples/routed.yaml
guardiao compare examples/routed.yaml examples/routed-chain.json
guardiao compare examples/bridge.yaml examples/bridge-chain.json
guardiao explain examples/bridge.yaml --src 192.0.2.10 --dst 192.0.2.20 --proto tcp --dport 8080 --iif lan0 --oif lan1 --mac 02:00:00:00:00:10
```

A última linha da previsão deve ser `Decisão prevista — drop (regra bloqueia-web)`. Repita com a porta `8081`. A decisão passa a ser `accept` pela política padrão. Use `plan --against` com duas versões do mesmo escopo.

## Enviar tráfego real

O [laboratório](../tests/forward.sh) cria dois clientes e um equipamento Linux em três namespaces descartáveis. Toda configuração de interfaces e encaminhamento é local a esses ambientes. O script não precisa de conexão externa.

```bash
sudo bash tests/forward.sh routed
sudo bash tests/forward.sh bridge
```

O segundo teste exige suporte do kernel à família `bridge` do nftables. No WSL 2 utilizado, o kernel permitiu criar uma ponte, mas recusou a tabela porque `CONFIG_NF_TABLES_BRIDGE` estava desabilitado. Execute esse teste em uma VM com suporte à família. Para verificar a capacidade de outro kernel sem tocar no firewall principal, rode `sudo unshare --net nft create table bridge guardiao_teste`. A tabela desaparece com o namespace.

| Verificação | Resultado esperado com a política ativa |
| --- | --- |
| A envia ping IPv4 para B | Descarte e incremento em `bloqueia-ping` |
| A acessa B por TCP 8080 em IPv4 e 8443 em IPv6 | Descarte nas regras `bloqueia-web` e `bloqueia-v6` |
| A envia ping para 192.0.2.1 | Resposta e incremento do contador `acesso-local` em `input` |
| A envia ping IPv6 para B | Resposta |
| A acessa B por TCP 8081 ou B acessa A por TCP 8080 | O destino responde que a porta está fechada, comprovando a passagem do pacote |

A reversão deve recuperar o ping IPv4 e as respostas TCP originais. O teste compara a cadeia ativa com o YAML e verifica as tabelas de entrada e de outro programa antes e depois da troca.

## Aplicar por SSH em uma VM já configurada

Use o [procedimento de administração remota](aplicacao.md) com acesso ao console. O comando `apply` obtém o escopo do arquivo. A opção `--iif` desse comando indica a interface usada pela sessão administrativa. No YAML, `iif` e `oif` descrevem o tráfego que atravessa o equipamento.

No exemplo a seguir, a VM usa SSH em TCP 2222 e responde ao administrador `192.0.2.10` por `lan0`. Só execute depois de ajustar os valores à sua VM.

```bash
sudo --preserve-env=SSH_CONNECTION /opt/guardiao/bin/guardiao apply examples/routed.yaml --admin-ip 192.0.2.10 --ssh-port 2222 --iif lan0 --console-ready --timeout 120
sudo /opt/guardiao/bin/guardiao pending --scope routed
sudo /opt/guardiao/bin/guardiao compare examples/routed.yaml --live
```

A conexão SSH termina no próprio host. Verifique também a comunicação entre os clientes antes de confirmar. Abra uma segunda conexão SSH sem multiplexação e use o ID da primeira.

```bash
sudo --preserve-env=SSH_CONNECTION /opt/guardiao/bin/guardiao confirm ID_DA_TRANSACAO --scope routed
```

Se precisar desfazer uma mudança ainda pendente, execute `sudo /opt/guardiao/bin/guardiao rollback ID_DA_TRANSACAO --scope routed` ou espere o prazo de reversão. Os comandos sem arquivo YAML usam `input` por padrão. Selecione `--scope bridge` para gerenciar a ponte. O estado de cada escopo fica separado, inclusive após [reiniciar o Linux](inicializacao.md#serviços-de-encaminhamento).

```bash
sudo nft -j list chain inet guardiao_route forward | guardiao status --scope routed
sudo journalctl -k -b -o json --no-pager | guardiao events --scope routed
sudo /opt/guardiao/bin/guardiao history --scope routed
sudo /opt/guardiao/bin/guardiao prune --scope routed --keep 10
```

## Repetir a recuperação com OpenSSH

Em Ubuntu com systemd, `sudo bash tests/remote.sh routed` testa a entrada e o roteamento. Em um kernel com suporte à ponte, use `sudo bash tests/remote.sh routed bridge` para os três escopos. O ensaio usa sessões SSH reais em uma rede descartável, verifica se uma tentativa de confirmar no escopo errado é recusada e testa a reversão manual e automática. O teste de conectividade entre os dois clientes é executado separadamente por `forward.sh`.
