# Evolução do Guardião

## Evidências da v0.1

Execução de referência no Ubuntu 24.04 LTS em WSL 2, com kernel 6.18.58.1, nftables 1.0.9 e Python 3.12. A suíte passou nos 11 testes da CLI. O laboratório produziu estas leituras no servidor descartável antes da reversão.

| Regra | Ação | Pacotes | Bytes |
| --- | --- | ---: | ---: |
| libera-admin | accept | 1 | 60 |
| bloqueia-web | drop | 2 | 120 |
| bloqueia-ping | drop | 1 | 84 |
| bloqueia-lan | drop | 1 | 36 |
| bloqueia-v6 | drop | 2 | 160 |

O mesmo laboratório passou em uma VM QEMU com Alpine Linux, kernel 6.12.123 e nftables 1.1.3. O teste confirma o incremento dos contadores, a restauração da política anterior e o retorno do ping. A leitura de eventos foi verificada com amostras sintéticas.

## v0.2.0 — Explicar e comparar

O comando `explain` avalia um pacote hipotético. O comando `compare` verifica a cadeia de entrada a partir de um arquivo, da entrada padrão ou de uma consulta local ao nftables. Consulte os [exemplos de uso](../README.md#comparar-com-o-linux).

### Evidências da v0.2.0

No WSL 2, o laboratório produziu os cinco resultados da tabela acima. As previsões em [test_explain.py](../tests/test_explain.py) coincidiram com os IDs e as ações observados. A reversão recuperou o ping ao fim do ensaio.

| Ensaio | Resultado |
| --- | --- |
| Comparação da cadeia exportada pelo servidor após o tráfego | O plano coincidiu com a cadeia. |
| Alteração dos valores dos contadores e dos identificadores internos na [captura de exemplo](../examples/lab-chain.json) | Os valores novos não alteraram o resultado. |
| Inclusão de um descarte TCP na porta 9999 em um namespace descartável | `compare --live` mostrou a linha adicional e retornou `1`. |
| Inclusão de `ct state established accept` no mesmo namespace | A CLI apontou a expressão de estado que não interpreta e retornou `2`. |

Os [testes de comparação](../tests/test_compare.py) também cobrem a ordem da exceção, os comentários, as portas, os vereditos e os limites de log. A captura usa nftables 1.1.3. A consulta direta foi exercitada com nftables 1.0.9.

## Aplicação remota

**v0.3.0 implementada.** O [guia operacional](aplicacao.md) descreve a validação da sessão, o backup de `inet guardiao`, o ensaio da restauração, a troca em lote e a confirmação por outro transporte SSH.

No Ubuntu 24.04 em WSL 2 com systemd 255 e nftables 1.0.9, a suíte de Python passou nos 42 testes. O [ensaio SSH](../tests/remote.sh) usou dois namespaces e chaves efêmeras. O servidor ficava no mesmo kernel do WSL. A execução não incluiu reinicialização da máquina.

| Cenário | Evidência |
| --- | --- |
| Uma tabela de outro programa ocupa o nome reservado, ou uma regra fecha a porta administrativa | A aplicação é recusada antes da troca. |
| A conexão inicial termina sem confirmação e não havia tabela anterior | O temporizador remove a tabela temporária. Uma nova conexão SSH funciona. |
| A mesma conexão tenta confirmar | A CLI recusa. Uma segunda conexão iniciada após a carga consegue aprovar. |
| Duas alterações disputam a confirmação | A pendência bloqueia a segunda aplicação. Um ID antigo não desfaz a atual. |
| A CLI recebe `SIGKILL` após a carga | O serviço independente recupera a última política aprovada. A tabela de outro programa permanece intacta. |

## Próximas versões sugeridas

| Versão | Objetivo | Critério para concluir |
| --- | --- | --- |
| **0.4** | Recuperação após reinicialização, histórico de versões e retenção de backups | Em VM com console, reiniciar com mudança pendente e com política aprovada. Carregar apenas a última aprovada, preservar tabelas externas e registrar falhas. |
| **0.5** | Filtragem de tráfego roteado e em bridge | Ligar dois clientes por uma ponte e depois por um roteador. Distinguir `inet input`, `bridge forward` e `inet forward`. Bloquear o tráfego selecionado sem perder o acesso ao próprio host. |
| **0.6** | Rastreamento de conexões com conntrack e perfis restritivos | Diferenciar conexões novas, estabelecidas e relacionadas. Validar loopback, retorno TCP/UDP, mensagens necessárias de ICMPv6 e administração por nova sessão SSH. |

A ordem prioriza a recuperação antes de ampliar o alcance dos bloqueios. Até a v0.4, consulte o [procedimento de diagnóstico](aplicacao.md#5-arquivos-e-diagnóstico) se o sistema for reiniciado durante uma mudança.
