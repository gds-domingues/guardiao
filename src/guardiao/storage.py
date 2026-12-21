"""Leitura restrita de YAML e gravação por substituição do arquivo."""

import os
import re
from pathlib import Path
from tempfile import NamedTemporaryFile

import yaml

from .policy import Rule, validate


class PolicyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        keys = set()
        for key, _ in node.value:
            name = self.construct_object(key)
            if not isinstance(name, str) or name in keys:
                raise ValueError(f"chave inválida ou repetida na linha {key.start_mark.line + 1}")
            keys.add(name)
        return super().construct_mapping(node, deep)

    def construct_scalar(self, node):
        # Evita, por exemplo, que o inteiro 010 seja tratado como porta 8.
        if node.tag.endswith(":int") and not re.fullmatch(r"0|[1-9][0-9]*", node.value):
            raise ValueError(f"inteiro ambíguo na linha {node.start_mark.line + 1}")
        if node.tag.endswith(":bool") and node.value not in ("true", "false"):
            raise ValueError(f"use true ou false na linha {node.start_mark.line + 1}")
        return super().construct_scalar(node)


def load(path: Path) -> tuple[dict, list[Rule]]:
    try:
        doc = yaml.load(path.read_text(encoding="utf-8"), Loader=PolicyLoader)
        return doc, validate(doc)
    except (ValueError, yaml.YAMLError, RecursionError) as exc:
        raise ValueError(f"{path} — {exc}") from exc


def save(path: Path, doc: dict) -> None:
    validate(doc)
    content = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
    try:
        temp.write_text(content, encoding="utf-8", newline="\n")
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)
