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

**Projeto para v0.3.** A v0.2.0 não oferece `apply` para o host. O ensaio de quinze segundos testa o caminho de recuperação sem confirmação. Ele não comprova recuperação de uma sessão SSH perdida.

1. **Preparar.** Exigir console alternativo disponível na VM de teste. Informar IP ou rede de administração, interface e porta SSH efetivos. Checar a nova política para essa origem, inclusive para uma conexão nova.
2. **Preservar.** Serializar alterações com um bloqueio local. Verificar que a tabela pertence ao Guardião. Salvar apenas `inet guardiao` em arquivo restrito ao administrador ou registrar sua ausência. Guardar separadamente os contadores para auditoria.
3. **Validar.** Preparar o lote de troca e o de restauração. Usar `nft --check -f` em contexto compatível com cada estado inicial. Se antes não havia tabela, a restauração apenas desfaz a criação. Recusar alterações concorrentes.
4. **Armar a recuperação.** Usar um serviço do sistema com temporizador, por exemplo [systemd-run com --on-active](https://www.freedesktop.org/software/systemd/man/latest/systemd-run.html). Verificar que foi agendado antes de autorizar a carga. Vincular a restauração ao identificador único da mudança.
5. **Aplicar.** Enviar a substituição da tabela em um lote `nft -f`. Em falha, verificar o estado efetivo. Nenhuma operação deve apagar tabelas de outros programas.
6. **Confirmar.** Abrir outra sessão SSH sem reutilizar a conexão existente. Confirmar o identificador dentro do prazo, então cancelar o temporizador e persistir a versão aprovada. Sem confirmação, restaurar, verificar e registrar o resultado.

A etapa termina quando perder o SSH ou encerrar a CLI ainda dispara a recuperação, uma transação antiga não desfaz a nova e as outras tabelas continuam intactas. Repetir em uma VM com console local, com e sem política anterior.

## Bridge e estado das conexões

Criar um segundo cenário com dois clientes em lados opostos de uma ponte Linux. Filtrar os quadros em `bridge forward`. Tratar `inet forward` como cenário distinto para roteamento. Para uma política restritiva com rastreamento de conexões, definir primeiro como tratar loopback, conexões existentes, protocolos de controle e administração.

A etapa termina quando os testes distinguem tráfego destinado ao host, tráfego atravessando a ponte e tráfego roteado. Uma regra de bridge deve bloquear o quadro selecionado e preservar o acesso administrativo ao host.
