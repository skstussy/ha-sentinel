"""Single-entry edits for standard Home Assistant IP ban files only."""

import os
from hashlib import sha256
from ipaddress import ip_address
from pathlib import Path
from stat import S_ISREG
from tempfile import NamedTemporaryFile
from threading import Lock

import yaml

_WRITE_LOCK = Lock()


def _parse(text):
    """Reject duplicate keys, aliases, unsupported structures and non-IP keys."""
    try:
        if any(
            isinstance(
                token,
                (
                    yaml.tokens.AliasToken,
                    yaml.tokens.AnchorToken,
                    yaml.tokens.TagToken,
                    yaml.tokens.DirectiveToken,
                ),
            )
            for token in yaml.scan(text)
        ):
            raise ValueError
        root = yaml.compose(text, Loader=yaml.SafeLoader)
        if root is None:
            return {}
        if not isinstance(root, yaml.MappingNode) or root.flow_style:
            raise ValueError
        rows = {}
        canonical = set()
        for key, value in root.value:
            if (
                not isinstance(key, yaml.ScalarNode)
                or key.start_mark.column
                or "%" in key.value
            ):
                raise ValueError
            address = ip_address(key.value)
            if address in canonical:
                raise ValueError
            canonical.add(address)
            if not isinstance(value, yaml.MappingNode) or len(value.value) > 1:
                raise ValueError
            for field, stamp in value.value:
                if field.value != "banned_at" or not isinstance(stamp, yaml.ScalarNode):
                    raise ValueError
            rows[key.value] = key.start_mark.line
        return rows
    except (yaml.YAMLError, RecursionError) as err:
        raise ValueError from err


def _read(path):
    info = path.lstat()
    if not S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 4_000_000:
        raise ValueError
    raw = path.read_bytes()
    return raw.decode("utf-8"), sha256(raw).digest()


def choices(path: Path):
    text, revision = _read(path)
    return list(_parse(text)), revision


def remove_one(path: Path, address: str, revision: bytes):
    """Preserve unrelated lines and reject concurrent edits before replacing."""
    with _WRITE_LOCK:
        text, actual = _read(path)
        if actual != revision:
            raise ValueError
        rows = _parse(text)
        if address not in rows:
            raise ValueError
        start = rows.pop(address)
        lines = text.splitlines(keepends=True)
        end = min((line for line in rows.values() if line > start), default=len(lines))
        kept = "".join(
            line
            for i, line in enumerate(lines)
            if i < start
            or i >= end
            or not line.strip()
            or line.lstrip().startswith("#")
        )
        if list(_parse(kept)) != list(rows):
            raise ValueError
        # Re-read both documents to ensure every remaining entry is identical.
        try:
            original = yaml.safe_load(text)
            del original[address]
            if original != (yaml.safe_load(kept) or {}):
                raise ValueError
        except (yaml.YAMLError, KeyError, TypeError) as err:
            raise ValueError from err
        temp = None
        try:
            with NamedTemporaryFile(
                dir=path.parent, prefix=".sentinel-", delete=False
            ) as out:
                temp = Path(out.name)
                out.write(kept.encode("utf-8"))
                out.flush()
                os.fsync(out.fileno())
            if _read(path)[1] != revision:
                raise ValueError
            os.replace(temp, path)
        finally:
            if temp is not None:
                temp.unlink(missing_ok=True)
