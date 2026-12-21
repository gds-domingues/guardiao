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

## v0.2 — Explicar e comparar

1. Receber uma descrição de pacote e percorrer as regras habilitadas na ordem do YAML. Mostrar a primeira decisão e os filtros que eliminaram as anteriores.
2. Ler a cadeia como JSON. Separar condições, comentários e vereditos de dados voláteis como contadores e identificadores internos.
3. Comparar o plano com a política ativa. Indicar explicitamente qualquer expressão desconhecida.

A etapa termina quando a explicação prevê as cinco decisões do laboratório e o simples aumento de um contador não aparece como mudança de política.

## Aplicação remota

**Projeto para v0.3.** A v0.1 não oferece `apply` para o host. O ensaio de quinze segundos testa o caminho de recuperação sem confirmação. Ele não comprova recuperação de uma sessão SSH perdida.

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
