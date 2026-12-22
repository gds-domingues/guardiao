# Painel de monitoramento

O Guardião serve a interface em `127.0.0.1`. O navegador consulta dados em memória. A aplicação, a confirmação e a reversão continuam na CLI. A interface usa os arquivos do pacote, sem CDN ou serviço externo.

## 1. Explorar a demonstração

Após a [instalação](../README.md#6-instalação-e-testes), ative o ambiente virtual na raiz do repositório e execute sem privilégios administrativos.

```bash
guardiao dashboard
```

Abra **o link completo** impresso no terminal, inclusive o trecho após `#`. No WSL 2, use o navegador do Windows na mesma máquina. O sistema escolhe uma porta livre. Para escolher outra, acrescente `--port 8765`. Encerre com **Ctrl+C**.

A demonstração é um recorte sintético estático. Nenhum programa consulta o kernel nesse modo. Na aba **Host**, clique na primeira origem para ver os eventos daquele IP. Em **Roteador → Divergências**, confira a troca de `192.0.2.10` para `192.0.2.20` na regra `ssh-admin`. Na **Ponte**, o plano está em dia.

![Visão geral da demonstração](painel.png)

## 2. Abrir capturas sem sudo

```bash
guardiao dashboard \
  --capture input=examples/lab-chain.json --policy input=examples/lab.yaml \
  --capture routed=examples/routed-chain.json --policy routed=examples/routed.yaml \
  --capture bridge=examples/bridge-chain.json --policy bridge=examples/bridge.yaml \
  --events examples/events.jsonl
```

| Aba | Escopo | Cadeia consultada | O que esperar neste exemplo |
| --- | --- | --- | --- |
| Host | `input` | `inet guardiao input` | Cinco regras com contador, um pacote permitido e seis descartados. |
| Roteador | `routed` | `inet guardiao_route forward` | Encaminhamento entre redes. A captura antecede o tráfego de teste. |
| Ponte | `bridge` | `bridge guardiao_bridge forward` | Quadros encaminhados pela ponte. A captura também antecede o tráfego. |

Cada `--capture` aceita uma exportação JSON de `nft -j list chain` que inclua o cabeçalho da cadeia. O escopo padrão é `input`. Use um arquivo por escopo, com até 8 MiB por JSON ou JSONL. As abas sem captura ficam desabilitadas. O horário de leitura indica quando o painel abriu os arquivos. Os eventos têm seus próprios horários UTC.

O YAML é opcional. Para exercitar uma divergência local sem editar arquivos, compare duas versões de exemplo da mesma cadeia.

```bash
guardiao dashboard --capture examples/lab-chain.json --policy examples/stateful-input.yaml
```

**Divergências** mostra a cadeia observada com `-` e a proposta com `+`. Uma expressão desconhecida torna a comparação inconclusiva. O painel avisa sobre regras omitidas, arquivos de política inválidos e linhas de log incompatíveis. As regras reconhecidas continuam visíveis se o YAML falhar.

Para guardar suas próprias leituras de uma cadeia já instalada, restrinja o acesso aos arquivos. O exemplo usa o journal do kernel no boot atual e filtra as mensagens identificadas pelo Guardião.

```bash
mkdir -p local
(
  umask 077
  sudo nft -j list chain inet guardiao input > local/input.json
  sudo journalctl -k --no-pager -o json --output-fields=MESSAGE --grep='^guardiao:' -n 500 > local/eventos.jsonl
)
guardiao dashboard --capture local/input.json --events local/eventos.jsonl
```

Use nomes novos para preservar capturas anteriores. Na ausência de eventos, omita `--events`. Os três eventos em [events.jsonl](../examples/events.jsonl) são sintéticos e independentes dos sete pacotes da captura. O gráfico de uma captura mostra as cinco regras com mais pacotes. A lista completa fica em **Regras**.

## 3. Acompanhar o Linux ao vivo

Use uma máquina Linux com cadeias do Guardião já instaladas. O coletor espera `/usr/sbin/nft` e `/usr/bin/journalctl`. O exemplo pressupõe uma [instalação administrativa revisada](aplicacao.md#2-preparar-uma-vm-administrada-por-ssh) da v0.7.0 em `/opt/guardiao` e uma CLI na conta comum. Apenas o coletor recebe `sudo`.

```bash
sudo /opt/guardiao/bin/guardiao collect | guardiao dashboard --live \
  --policy input=examples/lab.yaml --policy routed=examples/routed.yaml
```

O coletor consulta as três cadeias e procura as 500 mensagens mais recentes com o prefixo do Guardião no journal do kernel. Entre consultas, aguarda três segundos. O fluxo JSONL passa pela entrada padrão e não é gravado pelo Guardião. Não compartilhe esse fluxo. A interface usa apenas os campos de rede interpretados pelos leitores.

- **Regras** mostra a ordem das decisões reconhecidas, filtros, pacotes e bytes. Instruções de log não entram duas vezes. Um `accept` vale nesta cadeia. A aceitação implícita por `policy accept` não tem contador. Em `policy drop`, a regra `policy-drop` conta o descarte final.
- **Tráfego de pacotes** mostra diferenças entre leituras, em pacotes por intervalo. Leva duas coletas para obter o primeiro ponto. O histórico mantém até cinco minutos em memória e reinicia quando mudam os filtros, a ordem ou a política, um contador diminui ou o intervalo fica inválido. Uma substituição por regras idênticas com contadores maiores pode passar despercebida.
- **Eventos** e o ranking por IP dependem do log, que tem limite de frequência. A janela ao vivo é compartilhada pelos escopos. Em arquivo, ficam até 500 eventos por escopo. Mensagens sem IP ficam fora do ranking. O journal pode conter eventos anteriores à política atual e de outras redes do mesmo kernel. A seleção usa o prefixo do escopo.
- **Pausar** congela a visualização. A coleta continua. Se ela parar, o painel mantém a última amostra e sinaliza a interrupção. Uma cadeia indisponível aparece com um aviso e traços nos indicadores. As demais continuam independentes.

## 4. Limites e teste isolado

O servidor é para laboratório local. A [documentação do servidor HTTP do Python](https://docs.python.org/3/library/http.server.html) desaconselha seu uso em produção. Não encaminhe a porta para a rede. A CLI gera um token aleatório por sessão. O navegador lê o [fragmento da URL](https://developer.mozilla.org/en-US/docs/Web/URI/Reference/Fragment) e envia o token no cabeçalho `Authorization` das leituras da API. O link pode ficar no histórico do navegador. Mantenha o terminal, o link e as capturas privados.

A única rota de dados aceita `GET /api/snapshot` com o token. O servidor valida `Host` e, quando presente, `Origin`. As quatro rotas públicas entregam apenas a página, o script, o estilo e o ícone. A API não recebe caminhos, argumentos de comandos ou alterações de regras.

Para validar o fluxo em um laboratório Linux, use uma cópia revisada do projeto.

```bash
.venv/bin/python -m unittest discover -s tests
sudo .venv/bin/python tests/dashboard_lab.py
```

O [ensaio de integração](../tests/dashboard_lab.py) cria um namespace de rede e confere o isolamento antes de configurar o loopback. O teste instala uma política temporária, compara o YAML, envia um ping e lê o contador e o histórico pela API autenticada. Depois substitui a tabela no namespace e exige que o painel detecte uma nova regra. Ao sair, os processos são encerrados e a rede descartável deixa de existir.
