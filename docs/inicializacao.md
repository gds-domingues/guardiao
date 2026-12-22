# Inicialização, histórico e backups

Desde a v0.4.0, o [serviço opcional do systemd](../systemd/guardiao-restore.service) recupera a política de entrada. A cada inicialização ele consulta `/var/lib/guardiao/state.json` e considera apenas a transação indicada por `approved`. A data dos arquivos não decide qual versão será usada.

## Instalar em uma VM de laboratório

Use Ubuntu 24.04, console do hipervisor disponível e uma cópia revisada do projeto. Antes de atualizar da v0.3, conclua qualquer mudança pendente. Se já houver um ambiente em `/opt/guardiao`, reutilize-o e atualize o pacote. A instalação da CLI com `pip` deixa o serviço desabilitado em uma instalação nova.

```bash
sudo apt-get install -y python3-venv nftables iproute2 util-linux
sudo python3 -m venv /opt/guardiao
sudo /opt/guardiao/bin/python -m pip install .
sudo /opt/guardiao/bin/guardiao --version
sudo /opt/guardiao/bin/guardiao pending
sudo /opt/guardiao/bin/guardiao restore-boot --check
```

A prévia usa o nftables em uma rede isolada. Se não houver aprovação local, ela informa que a tabela está ausente ou acusa um conflito. Para obter uma aprovação, siga o [procedimento com duas conexões SSH](aplicacao.md#3-aplicar-e-confirmar). Confira de novo a prévia antes de habilitar o serviço. Uma configuração que dava acesso ontem pode bloquear o administrador após uma mudança de endereço ou interface.

```bash
sudo install -o root -g root -m 0644 systemd/guardiao-restore.service /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/guardiao-restore.service
sudo systemctl daemon-reload
sudo systemctl enable guardiao-restore.service
```

A ativação vale para a próxima inicialização. A unidade pede [network-pre.target](https://www.freedesktop.org/software/systemd/man/latest/systemd.special.html#network-pre.target) e executa antes desse ponto, após os sistemas de arquivos locais e após `nftables.service` caso ele também esteja agendado. O serviço executa uma vez. **Uma falha não impede a rede de subir.** Outro gerenciador ainda pode modificar o firewall depois. Verifique o resultado pelo console.

## Serviços de encaminhamento

Na v0.5.0, o [modelo de unidade](../systemd/guardiao-restore@.service) permite habilitar a recuperação de cada escopo de encaminhamento separadamente. O escopo `routed` usa `/var/lib/guardiao/routed` e `bridge` usa `/var/lib/guardiao/bridge`. Cada pasta tem seu próprio `state.json`, histórico, bloqueio e auditoria. A unidade original continua responsável por `input`.

Após confirmar uma política de roteamento e conferir o console alternativo, instale o modelo e habilite a instância correspondente.

```bash
sudo install -o root -g root -m 0644 systemd/guardiao-restore@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemd-analyze verify guardiao-restore@routed.service
sudo /opt/guardiao/bin/guardiao restore-boot --scope routed --check
sudo systemctl enable guardiao-restore@routed.service
```

Para a ponte, use `bridge` no lugar de `routed` nos três últimos comandos. Habilite apenas os escopos que utilizar. Confira `sudo journalctl -b -u guardiao-restore@bridge.service --no-pager` para diagnosticar a ponte. Uma falha numa instância não impede a restauração das demais. Veja os [testes de tráfego](encaminhamento.md).

## Como a decisão é tomada

| Situação | Resultado |
| --- | --- |
| Pendência do boot atual | Recusa a operação. Continue o fluxo de `confirm` ou `rollback`. |
| Pendência de um boot anterior | Após verificar o resultado da recuperação, limpa a pendência e registra `discarded-at-boot`. |
| Nenhuma aprovação e nenhuma tabela | Mantém a tabela ausente. |
| Aprovação e tabela ausente | Reconstrói o plano, valida em uma rede descartável e aplica o lote com `create table`. |
| Tabela já igual à aprovada | Preserva as regras e os contadores. |
| Tabela divergente, dados inválidos ou erro no ensaio | Interrompe a operação e sinaliza a falha. Exige diagnóstico pelo console. |

O [restaurador](../src/guardiao/boot.py) revalida os filtros, gera novamente o texto e exige igualdade integral com `candidate.nft`, incluindo os logs e o ID. Em seguida compara a saída do kernel isolado com `expected.nft`. O lote usa [criação exclusiva](https://netfilter.org/projects/nftables/manpage.html#_tables) para falhar se outro programa ocupar o nome durante a verificação. A cópia dos contadores é histórica. Uma tabela recriada começa com novos contadores.

O formato de transação da v0.3 é aceito. Se outra versão do nftables produzir uma representação diferente da esperada, investigue a divergência antes de repetir a carga. Mantenha o diretório privado e preserve uma cópia independente do YAML. Os arquivos em `/run` de um namespace de laboratório são temporários.

## Conferir o resultado e tratar falhas

```bash
sudo systemctl status guardiao-restore.service --no-pager
sudo journalctl -b -u guardiao-restore.service --no-pager
sudo /opt/guardiao/bin/guardiao pending
sudo /opt/guardiao/bin/guardiao history
sudo tail /var/lib/guardiao/audit.jsonl
sudo nft -sn list table inet guardiao
```

Compare a cadeia com o YAML usado na aprovação, por exemplo `sudo /opt/guardiao/bin/guardiao compare local/ssh.yaml --live`. Se o serviço falhar, confira o journal, o conteúdo de `state.json` e quem controla a tabela. Preserve tabelas de outros programas. Resolva a causa pelo console, execute `restore-boot --check` e só então use `sudo systemctl restart guardiao-restore.service`. Sem o serviço instalado, `sudo /opt/guardiao/bin/guardiao restore-boot` faz a recuperação manual.

Para desabilitar a restauração nos próximos boots, use `sudo systemctl disable guardiao-restore.service`. A política já ativa continua no kernel. Se perder o acesso à VM, use o console alternativo.

## Histórico e retenção

```bash
sudo /opt/guardiao/bin/guardiao history
sudo /opt/guardiao/bin/guardiao prune --keep 10
```

`history` exibe a data UTC de criação, o ID e a situação da transação. A prévia de `prune` lista o que seria removido. O padrão conserva a aprovada atual, a pendente e até dez transações concluídas adicionais, ordenadas pela data de preparação. O mínimo de `--keep` é um. Tentativas sem conclusão, diretórios com links, dados incompletos ou arquivos desconhecidos ficam para revisão. A limpeza é manual.

Para excluir os itens elegíveis após revisar a prévia, use `sudo /opt/guardiao/bin/guardiao prune --keep 10 --execute`. O comando recalcula a lista sob bloqueio. Evite mudanças entre as duas execuções. A exclusão é permanente e inclui a auditoria e os contadores de cada transação removida. Para voltar a uma política antiga, aplique o YAML revisado e confirme por uma nova conexão.

## Repetir o ensaio de reinicialização

1. Use uma VM descartável com disco persistente, console e uma rede isolada. Crie um snapshot antes de iniciar. Deixe o WSL principal fora do teste de reinicialização.
2. Instale a unidade, aplique uma política de laboratório por SSH e confirme por outra conexão. Anote o ID aprovado e o valor de `cat /proc/sys/kernel/random/boot_id`.
3. Reinicie a VM pelo console. Confira se o ID do boot mudou e se `compare --live` para o YAML aprovado retorna zero.
4. Aplique uma política diferente com prazo suficiente, por exemplo `--timeout 300`. Reinicie a VM enquanto ela está pendente. A cadeia precisa voltar à aprovação anterior. Verifique o descarte em `history`.
5. Repita o teste em um snapshot sem aprovação anterior. A pendência deve ser descartada e a tabela permanecer ausente. Confira também o comportamento com outra tabela criada por um serviço independente antes do Guardião.

Na [execução de referência](evolucao.md#recuperação-após-reinicialização), a VM não tinha interface externa. O [gerador de dados de teste](../tests/boot_fixture.py) preparou transações sintéticas em uma pasta temporária privada criada por root com `mktemp -d /var/tmp/guardiao-vm.XXXXXXXX`. Ele aceita o caminho e o tipo `approved` ou `pending`. O laboratório usou esses arquivos exclusivamente no disco descartável da VM. O script `tests/remote.sh` exercita a confirmação SSH real separadamente, sem reiniciar o sistema.
