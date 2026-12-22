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

## Recuperação após reinicialização

**v0.4.0 implementada.** A suíte de Python passou nos 61 testes no Ubuntu 24.04 do WSL 2. Os dois laboratórios de rede também passaram. Em particular, o [ensaio SSH](../tests/remote.sh) restaurou o plano confirmado por outra conexão, preservou os contadores ao repetir o comando e manteve a aprovação e o backup mais recente após `prune --keep 1 --execute`.

Para testar a unidade do systemd, uma VM QEMU 8.2.2 com KVM dentro do WSL 2 iniciou seis vezes no mesmo disco ext4, com cinco reinicializações e seis IDs de boot distintos. A VM usou Ubuntu 24.04 mínimo, Linux 6.8.0-155, Python 3.12.3, nftables 1.0.9 e systemd 255, sem placa de rede e com console serial. O [gerador de dados](../tests/boot_fixture.py) preparou o estado de teste. O kernel recebeu as regras reais. A aprovação por SSH foi exercitada separadamente no WSL.

| Inicialização da VM | Resultado observado |
| --- | --- |
| 1. Estado vazio | `systemd-analyze verify` passou. Nenhuma tabela foi criada. Após introduzir uma pendência, o comando recusou descartá-la no mesmo boot. |
| 2. Pendência sem aprovação | O serviço descartou a pendência e manteve a tabela ausente. A prévia do plano seguinte também deixou a rede inalterada. |
| 3. Política aprovada | A cadeia correspondeu a `examples/lab.yaml`. Repetir a restauração reconheceu a tabela ativa. Uma mudança pendente passou a usar `examples/base.yaml`. |
| 4. Pendência com aprovação anterior | O serviço recuperou `lab.yaml` e registrou o descarte da pendência. |
| 5. Conflito de nome intencional | A tabela que continha a cadeia de outro programa permaneceu intacta. A unidade indicou falha e registrou o motivo no journal e em `audit.jsonl`. |
| 6. Conflito resolvido | O serviço recuperou a aprovação. A limpeza removeu o backup mais antigo e manteve a aprovação e o último backup encerrado. |

Uma unidade de teste criou `inet vizinha` com a cadeia `sentinela` antes do Guardião a cada boot. A cadeia permaneceu presente nas seis verificações. Consulte o [guia de inicialização](inicializacao.md) para repetir o teste em uma VM com console.

## Filtragem de tráfego encaminhado

**v0.5.0 implementada.** O [laboratório de encaminhamento](encaminhamento.md) diferencia o tráfego local, roteado e em ponte. A suíte de Python passou nos 76 testes no WSL 2. O teste de entrada da v0.1, o roteamento IPv4 e IPv6 e a recuperação por OpenSSH de `input` e `routed` passaram no Ubuntu 24.04 desse ambiente.

O kernel do WSL 2 utilizado, Linux 6.18.58.1, estava sem `CONFIG_NF_TABLES_BRIDGE`. A criação de uma tabela de ponte em namespace isolado retornou `Operation not supported`. A validação completa usou uma VM Ubuntu 24.04, Linux 6.8.0-155, nftables 1.0.9 e systemd 255, sob QEMU/KVM dentro do WSL 2.

| Cenário na VM | Evidência |
| --- | --- |
| Clientes separados por roteador ou ponte | Nos dois modos, ICMPv4 e TCP nas portas 8080 em IPv4 e 8443 em IPv6 foram bloqueados no sentido A para B. O ping ao equipamento, o ping IPv6 entre os clientes e os controles TCP passaram. |
| Acesso e reversão | `tests/remote.sh routed bridge` confirmou os três escopos por SSH. O temporizador e a reversão manual recuperaram cada política de encaminhamento. A tabela vizinha e a aprovação local foram preservadas. |
| Cinco inicializações no mesmo disco | A VM recebeu aprovações sintéticas para o ensaio de boot e recuperou as três políticas. Uma pendência da ponte foi descartada após reiniciar. Uma colisão de nome provocada no quarto boot preservou a tabela externa e afetou apenas a instância da ponte. No quinto boot, as três cadeias voltaram a corresponder aos exemplos. |

As capturas de [bridge](../examples/bridge-chain.json) e [roteamento](../examples/routed-chain.json) foram exportadas antes do tráfego. Durante os ensaios, os três contadores de descarte registraram pacotes em cada topologia. Após a reversão, o ping e as tentativas TCP antes bloqueadas voltaram a alcançar o destino.

## Rastreamento de conexões

**v0.6.0 implementada.** Os [perfis restritivos](conntrack.md) distinguem conexões novas, estabelecidas e relacionadas nos três escopos. Os arquivos anteriores continuam com `policy: accept` quando omitem a política padrão.

A suíte de Python passou nos 93 testes no Ubuntu 24.04 do WSL 2. O laboratório de entrada, o roteamento IPv4 e IPv6 e a aplicação por OpenSSH passaram no mesmo ambiente. O kernel usado no WSL não oferecia as opções `CONFIG_NF_TABLES_BRIDGE` e `CONFIG_NF_CONNTRACK_BRIDGE`. Os testes completos da ponte usaram Ubuntu 24.04 com Linux 6.8.0-155, nftables 1.0.9 e systemd 255 em QEMU/KVM dentro do WSL.

| Teste | Evidência |
| --- | --- |
| Troca da política com TCP ativo | O cliente continuou a trocar dados em TCP 8081. Outra tentativa na mesma porta expirou e o contador `policy-drop` avançou. A reversão voltou a permitir novas conexões. |
| Retorno e estado relacionado | O eco TCP 8080 e UDP 5353 funcionou em IPv4 e IPv6. Uma porta UDP fechada produziu um erro ICMP e o contador `related` avançou. |
| Tráfego de controle | O teste conferiu o contador de loopback no host, a descoberta de vizinhos IPv6 no host e na ponte e ARP na ponte. |
| SSH e recuperação | A aplicação recusou duas políticas incompletas, uma sem acesso `new` e outra sem `established`. A segunda sessão confirmou a política válida. A recuperação manual e por prazo preservou as tabelas independentes. |
| Cinco inicializações da VM | Com aprovações de teste preparadas no disco descartável, os três perfis foram recuperados. A pendência da ponte foi descartada após reiniciar. No quarto boot, uma colisão intencional afetou apenas a ponte. No quinto, todas as cadeias voltaram a corresponder aos exemplos. |

Os testes de inicialização conferem o conteúdo das políticas. O estado das conexões não persiste ao reiniciar o kernel.

## Painel local de monitoramento

**v0.7.0 implementada.** O [painel](painel.md) oferece uma demonstração sintética, leitura de capturas e atualização pelo coletor Linux. O processo HTTP pode rodar na conta comum. Apenas a CLI aplica ou confirma mudanças.

A suíte passou nos 125 testes no Ubuntu 24.04 do WSL 2, com Python 3.12 e nftables 1.0.9. Os ensaios de entrada, roteamento, estado de conexões e recuperação por SSH também passaram. A ponte foi verificada com as capturas das versões anteriores. O kernel do WSL utilizado não oferece a filtragem de ponte necessária para o ensaio ao vivo.

| Teste | Evidência |
| --- | --- |
| [Painel em namespace isolado](../tests/dashboard_lab.py) | Um ping no loopback acrescentou dois pacotes e 168 bytes. A variação apareceu no histórico. A troca do plano introduziu `dns-local` e gerou uma divergência. |
| [Leituras e comparação](../tests/test_monitor.py) | A captura do laboratório exibiu cinco regras, sete pacotes e três eventos sintéticos separados. As capturas com `policy drop` coincidiram com os três planos. |
| [Coleta](../tests/test_dashboard.py) | Os testes cobriram queda dos contadores, troca do filtro, leitura parcial, retenção de cinco minutos e interrupção do fluxo. |
| [Servidor](../tests/test_webserver.py) | A API recusou tokens incorretos e cabeçalhos de outra origem. Métodos de escrita e solicitações de arquivos fora da lista foram recusados. |
| Navegador | Chrome no Windows abriu a demonstração e as capturas servidas pelo WSL. A verificação passou em larguras de 320 a 1.536 pixels, incluindo navegação, filtros, paginação, gráfico e comparação. |

## Próximas versões sugeridas

| Versão | Objetivo | Critério para concluir |
| --- | --- | --- |
| **0.8** | Alertas de atividade incomum | Configurar limites por regra, testar a agregação com eventos sintéticos e evitar alertas duplicados. |
