"""Vincular a sessão administrativa a um transporte OpenSSH do kernel Linux."""

import os
import struct
import time
from ipaddress import ip_address
from pathlib import Path

from .management import parse_connection

PROC = Path("/proc")


def current_ticks() -> int:
    """Mesma origem e unidade de starttime em /proc/PID/stat."""
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME) * os.sysconf("SC_CLK_TCK") // 1_000_000_000


def _endpoint(ip: str, port: int) -> str:
    # /proc/net/tcp{,6} mostra cada palavra de 32 bits na ordem nativa.
    words = struct.iter_unpack("=I", ip_address(ip).packed)
    return "".join(f"{word:08X}" for (word,) in words) + f":{port:04X}"


def _transport_socket(peer: dict) -> str:
    src, dst = peer["src"], peer["dst"]
    if ip_address(src).version == 4:
        # Um servidor com socket dual-stack pode exibir IPv4 mapeado em IPv6.
        tables = [("tcp", src, dst), ("tcp6", f"::ffff:{src}", f"::ffff:{dst}")]
    else:
        tables = [("tcp6", src, dst)]
    for table, client, server in tables:
        local = _endpoint(server, peer["dport"])
        remote = _endpoint(client, peer["sport"])
        path = PROC / "net" / table
        if not path.exists():
            continue
        with path.open(encoding="ascii") as stream:
            for row in stream:
                fields = row.split()
                if len(fields) >= 10 and fields[1:4] == [local, remote, "01"] and fields[9] != "0":
                    return f"socket:[{fields[9]}]"
    raise ValueError("SSH_CONNECTION não corresponde a uma conexão TCP estabelecida")


def _owns_transport(process: Path, transport: str) -> bool:
    executable = process / "exe"
    if Path(os.readlink(executable)).name not in ("sshd", "sshd-session"):
        return False
    info = executable.stat()
    if info.st_uid != 0 or info.st_mode & 0o022:
        return False
    for descriptor in (process / "fd").iterdir():
        try:
            if os.readlink(descriptor) == transport:
                return True
        except FileNotFoundError:
            # O processo pode fechar um descritor durante a leitura.
            continue
    return False


def verified_session() -> tuple[str, int]:
    """A variável de ambiente sozinha não prova que a CLI veio desse SSH."""
    connection = os.environ.get("SSH_CONNECTION", "")
    peer = parse_connection(connection)
    try:
        transport = _transport_socket(peer)
        pid = os.getppid()
        started = None
        while pid > 1:
            process = PROC / str(pid)
            # O nome entre parênteses pode conter espaços e até parênteses.
            fields = (process / "stat").read_bytes().rsplit(b")", 1)[1].split()
            if _owns_transport(process, transport):
                # O monitor e o processo de sessão podem compartilhar o socket.
                # Um novo canal multiplexado não renova o início do transporte.
                started = int(fields[19])
            pid = int(fields[1])
    except (OSError, IndexError) as exc:
        raise ValueError("não foi possível verificar o transporte SSH em /proc") from exc
    if started is None:
        raise ValueError("a conexão informada não pertence à sessão OpenSSH atual")
    return connection, started
