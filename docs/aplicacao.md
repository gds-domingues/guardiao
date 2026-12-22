# Aplicação remota e recuperação da sessão SSH

Este guia usa `input`, o escopo padrão da tabela `inet guardiao`. O Guardião aplica uma política temporária e exige uma nova conexão OpenSSH para aprová-la. Durante o prazo de confirmação, o systemd mantém uma tarefa de recuperação independente da CLI. Para administrar os escopos `routed` e `bridge`, veja o [guia de encaminhamento](encaminhamento.md).

## 1. Reproduzir o ensaio sem tocar na rede principal

Use Ubuntu 24.04 com systemd e Python 3.10 ou superior. Na raiz do projeto, depois da [instalação](../README.md#6-instalação-e-testes), execute os dois laboratórios separadamente.

```bash
bash tests/run.sh
sudo bash tests/remote.sh
```

O primeiro executa a suíte de Python e os testes de tráfego. O segundo cria dois namespaces, um enlace virtual e um servidor SSH em `192.0.2.1:2222`. Se faltar o servidor, o script usa o APT para baixar e extrair pacotes do Ubuntu em uma pasta temporária. Essa preparação precisa de acesso aos repositórios do APT. O servidor escuta apenas dentro do namespace de teste e aceita a chave efêmera do cliente. O script remove as chaves, os namespaces e o estado do ensaio ao sair.

O ensaio SSH usa uma janela de 12 segundos por transação e aguarda três expirações no escopo local. Uma CLI interrompida com `SIGKILL` faz parte do teste. Na etapa seguinte, o laboratório recupera o plano aprovado, confere a limpeza dos backups e aplica o perfil restritivo. A última mensagem da execução sem argumentos deve ser `OK — política restritiva, SSH novo e estabelecido, expiração e restauração.`

## 2. Preparar uma VM administrada por SSH

Tenha o console do hipervisor aberto e teste o acesso local antes de aplicar. A opção `--console-ready` registra sua declaração de que esse acesso existe. Ela não testa o console.

A VM precisa de systemd como PID 1, OpenSSH, acesso a `/proc`, nftables, iproute2 e util-linux. Os comandos administrativos requerem root. Para uma VM de laboratório, instale uma cópia revisada do projeto em um ambiente controlado pelo administrador.

```bash
sudo python3 -m venv /opt/guardiao
sudo /opt/guardiao/bin/python -m pip install .
sudo /opt/guardiao/bin/guardiao --version
```

O exemplo [ssh.yaml](../examples/ssh.yaml) permite TCP 2222 da origem `192.0.2.10` em `lan0` e descarta a mesma porta para os outros endereços da rede `192.0.2.0/24` nessa interface. O restante do tráfego segue a política `accept` desta cadeia. Ajuste os dados para a sua VM em uma cópia. Na sessão SSH inicial, confira o IP do cliente, a porta de origem, o IP do servidor e a porta do serviço, nessa ordem.

```bash
printf '%s\n' "$SSH_CONNECTION"
ip -br address
ip route get 192.0.2.10 from 192.0.2.1
mkdir -p local
cp examples/ssh.yaml local/ssh.yaml
/opt/guardiao/bin/guardiao validate local/ssh.yaml
/opt/guardiao/bin/guardiao plan local/ssh.yaml
/opt/guardiao/bin/guardiao explain local/ssh.yaml --src 192.0.2.10 --dst 192.0.2.1 --proto tcp --dport 2222 --iif lan0
```

## 3. Aplicar e confirmar

Na sessão inicial, com o console alternativo disponível, execute o comando com os valores verificados.

```bash
sudo --preserve-env=SSH_CONNECTION /opt/guardiao/bin/guardiao apply local/ssh.yaml \
  --admin-ip 192.0.2.10 --ssh-port 2222 --iif lan0 --timeout 120 --console-ready
```

A saída padrão contém um ID de 32 caracteres. O prazo começa quando a recuperação é agendada. O padrão é 120 segundos e o intervalo aceito vai de 10 a 900 segundos. Para conferir o prazo e recuperar o ID pelo console, use `sudo /opt/guardiao/bin/guardiao pending`.

Antes do vencimento, abra outro terminal no **cliente** e faça uma nova conexão sem reutilizar o transporte anterior. Use a conta administrativa da sua VM.

```bash
ssh -o ControlMaster=no -o ControlPath=none -p 2222 usuario@192.0.2.1
```

Na **segunda conexão**, verifique o acesso aos serviços necessários e substitua `ID_DA_TRANSACAO` pelo ID mostrado na primeira sessão.

```bash
sudo --preserve-env=SSH_CONNECTION /opt/guardiao/bin/guardiao confirm ID_DA_TRANSACAO
sudo /opt/guardiao/bin/guardiao pending
```

Se a segunda conexão falhar, deixe o prazo expirar. Para interromper antes dele, execute pelo console alternativo ou pela sessão ainda acessível.

```bash
sudo /opt/guardiao/bin/guardiao rollback ID_DA_TRANSACAO
```

`rollback` atua apenas sobre a alteração pendente. Para voltar a uma versão já substituída e confirmada, revise o YAML anterior e abra uma nova transação. Uma confirmação válida grava a referência da versão aprovada de forma atômica antes de cancelar o temporizador. Um evento atrasado só pode atuar sobre o mesmo ID pendente.

## 4. O que o Guardião verifica

- **Sessão real.** A CLI compara [SSH_CONNECTION](https://man.openbsd.org/ssh.1#SSH_CONNECTION) com um socket TCP estabelecido de um processo OpenSSH ancestral. Usa os [descritores](https://man7.org/linux/man-pages/man5/proc_pid_fd.5.html) e o [instante de criação do processo](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html). Um canal multiplexado na conexão antiga não serve para confirmar.
- **Caminho administrativo.** A origem precisa pertencer ao IP ou CIDR fornecido. O Guardião verifica a rota de retorno pela interface declarada. Redes assimétricas podem ser recusadas. Uma faixa CIDR não comprova acesso para todos os seus endereços. A confirmação exige os mesmos IPs e porta do servidor, nova porta do cliente e transporte iniciado após a carga.
- **Estado da sessão.** Em `input`, o Guardião simula os estados `new` e `established` para a origem, o destino e a porta da sessão. Se uma regra ou a política padrão negar um deles, a aplicação é recusada. Isso não garante a disponibilidade de serviços auxiliares nem a decisão de outros firewalls. Confira os [perfis restritivos](conntrack.md) antes de ativar `policy: drop`.
- **Exclusividade.** Um bloqueio de arquivo serializa as operações e há no máximo uma alteração pendente por escopo em cada namespace. Uma tabela preexistente precisa corresponder ao último plano aprovado, inclusive ao marcador do Guardião. Uma tabela criada manualmente ou pela v0.2 sem esse registro é recusada.
- **Validação e troca.** O [nftables](https://netfilter.org/projects/nftables/manpage.html) verifica a proposta com `--check`. Em uma rede descartável, o Guardião carrega a proposta, verifica a restauração, executa a restauração e compara o resultado com o backup. A operação efetiva usa um único lote, com exclusão pelo identificador da tabela anterior quando necessário.
- **Recuperação independente.** O [temporizador do systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd-run.html) precisa estar ativo antes da carga. Ele chama uma cópia privada do recuperador com o Python do sistema. Em uma rede nomeada, [NetworkNamespacePath](https://man7.org/linux/man-pages/man5/systemd.exec.5.html) vincula o serviço ao namespace correto.

## 5. Arquivos e diagnóstico

No host, o diretório `/var/lib/guardiao` tem modo `0700`. Em um namespace de teste nomeado, o estado fica em `/run/guardiao-NOME-INODE`. Consulte o caminho certo com `guardiao pending` como administrador.

| Arquivo | Conteúdo |
| --- | --- |
| `state.json` | IDs da transação pendente e da última aprovada |
| `ID/candidate.nft` | Plano gerado. Só está aprovado se o ID coincidir com `approved` |
| `ID/before.nft` | Backup sem os valores dos contadores. Fica vazio quando a tabela estava ausente |
| `ID/counters.json` | Captura da tabela anterior com os contadores, ou `null` quando ausente |
| `ID/expected.nft` e `ID/restore.nft` | Resultado esperado da carga e roteiro de restauração ensaiado |
| `ID/meta.json` e `ID/audit.jsonl` | Dados da sessão, prazo, eventos, resultado e erros |
| `ID/recover.py` | Cópia do recuperador usada pelo systemd |

No host, a aprovação persiste em disco. Reiniciar o Linux ou encerrar o WSL interrompe os temporizadores transitórios. A partir da v0.4.0, o [serviço opcional de inicialização](inicializacao.md) recupera a última aprovação e descarta pendências de outro boot. Sem o serviço, confira `restore-boot --check` pelo console. Se outra ferramenta modificar a tabela durante a janela, a recuperação pode recusar a substituição para preservar essa alteração.

```bash
sudo /opt/guardiao/bin/guardiao pending
sudo nft -sn list table inet guardiao
sudo systemctl list-timers --all 'guardiao-rollback-*'
sudo journalctl -u guardiao-rollback-ID_DA_TRANSACAO.service --no-pager
```

Evite edições concorrentes por outras ferramentas. O bloqueio coordena instâncias do Guardião. Ele não impede que outro administrador edite regras diretamente no kernel. O backup contém dados de rede e deve permanecer no diretório protegido.
