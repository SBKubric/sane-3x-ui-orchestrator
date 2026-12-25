"""O88: assemble the fixed offline kit without importing either source file."""

import argparse
import hashlib
import io
import os
import re
import shutil
import stat
import sys
import tempfile
import zipfile
from pathlib import Path


ARCHIVE = "o88-lab-readiness.zip"
GUIDE = "OPERATOR.ru.md"
MANIFEST = "SHA256SUMS"
# Reviewed source bytes. Change these only after reviewing both inputs again.
REVIEWED = {
    "tests/lab/bootstrap.py": "e2b417d6205d5058511eb789ad655caad5b64de144151f188a0a8bd2a1cfca37",
    "tools/lab_readiness/report.py": "d191c8e61180a398734029b13356fcf514c04bf7da7a81327888d46ba08b63f3",
}
NAMES = (GUIDE, *REVIEWED)
LIMIT = 64 * 1024


class KitError(Exception):
    pass


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def plain_directory(path):
    path = path.absolute()
    if ".." in path.parts:
        raise KitError("компонент '..' в пути запрещён")
    for directory in (*reversed(path.parents), path):
        if not stat.S_ISDIR(directory.lstat().st_mode):
            raise KitError("ожидается обычный каталог без симлинков")
    return path


def private_directory(path):
    path = plain_directory(path)
    uid = os.geteuid()
    info = path.lstat()
    if info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise KitError("нужен собственный каталог с правами 0700")
    for parent in path.parents:
        info = parent.lstat()
        sticky_root = info.st_uid == 0 and info.st_mode & stat.S_ISVTX
        if info.st_uid not in (0, uid) or (info.st_mode & 0o022 and not sticky_root):
            raise KitError("недоверенный родительский каталог")
    return path


def read_regular(path):
    """Check before opening and recheck the descriptor before any reads."""
    plain_directory(path.parent)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise KitError("ожидается обычный файл")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise KitError("ожидается обычный файл")
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise KitError("превышен размер файла комплекта")
    return data


def require_reviewed(payload):
    for name, expected in REVIEWED.items():
        if sha256(payload[name]) != expected:
            raise KitError(f"исходник не совпадает с проверенным: {name}")


def manifest(payload):
    return "".join(f"{sha256(payload[name])}  {name}\n" for name in NAMES).encode(
        "ascii"
    )


def archive_bytes(payload):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name in (*NAMES, MANIFEST):
            entry = zipfile.ZipInfo(
                name
            )  # fixed ZIP epoch; no source mtime or extra fields
            entry.create_system = (
                3  # uniform Unix mode, regardless of source permissions
            )
            entry.external_attr = (stat.S_IFREG | 0o600) << 16
            data = manifest(payload) if name == MANIFEST else payload[name]
            archive.writestr(entry, data, compress_type=zipfile.ZIP_STORED)
    return stream.getvalue()


def verified_payload(path, expected):
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise KitError("ожидается SHA-256 архива: 64 строчные шестнадцатеричные цифры")
    data = read_regular(path)
    if sha256(data) != expected:
        raise KitError("SHA-256 архива не совпадает с контрольным значением")
    allowed = {*NAMES, MANIFEST}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = archive.namelist()
            if set(names) - allowed or len(names) != len(set(names)):
                raise KitError("в архиве есть лишние или повторяющиеся файлы")
            if set(names) != allowed:
                raise KitError("в архиве нет обязательных файлов")
            for entry in archive.infolist():
                if (
                    entry.compress_type != zipfile.ZIP_STORED
                    or entry.flag_bits != 0
                    or entry.external_attr != (stat.S_IFREG | 0o600) << 16
                    or not 0 <= entry.file_size == entry.compress_size <= len(data)
                ):
                    raise KitError("недопустимый тип или метаданные записи ZIP")
            payload = {name: archive.read(name) for name in NAMES}
            if archive.read(MANIFEST) != manifest(payload):
                raise KitError("содержимое не совпадает с SHA256SUMS")
    except (zipfile.BadZipFile, ValueError, NotImplementedError):
        # zipfile can surface malformed offsets as a negative-seek ValueError.
        raise KitError("повреждённый ZIP") from None
    require_reviewed(payload)
    if archive_bytes(payload) != data:
        raise KitError("неканонический ZIP")
    return payload


def write_new(path, data):
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data)


def build(source, output):
    output = private_directory(output)
    payload = {GUIDE: read_regular(Path(__file__).with_name(GUIDE))}
    payload.update({name: read_regular(source / name) for name in REVIEWED})
    require_reviewed(payload)
    data = archive_bytes(payload)
    expected = sha256(data)
    with tempfile.TemporaryDirectory(prefix=".o88-build-", dir=output) as temp:
        stage = Path(temp)
        stage.chmod(0o700)
        staged = stage / ARCHIVE
        write_new(staged, data)
        if verified_payload(staged, expected) != payload:
            raise KitError("ошибка контрольного чтения архива")
        # Publish one complete file on the same filesystem without replacing any name.
        try:
            os.link(staged, output / ARCHIVE)
        except FileExistsError:
            raise KitError("архив уже существует; замена запрещена") from None
    print(f"{expected}  {ARCHIVE}")


def unpack(archive, expected, parent):
    payload = verified_payload(archive, expected)
    parent = private_directory(parent)
    stage = Path(tempfile.mkdtemp(prefix="o88-stage-", dir=parent))
    try:
        stage.chmod(0o700)
        payload[MANIFEST] = manifest(payload)
        # Write only known names and verified bytes, never extract using ZIP paths.
        for name in (*NAMES, MANIFEST):
            relative = Path(name)
            directory = stage
            for part in relative.parts[:-1]:
                directory /= part
                directory.mkdir(mode=0o700, exist_ok=True)
                directory.chmod(0o700)
            write_new(stage / relative, payload[name])
    except BaseException:
        shutil.rmtree(stage)
        raise
    return stage


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="O88: офлайн-комплект локальных наблюдений"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    builder = commands.add_parser(
        "build", help="собрать комплект из проверенных исходников"
    )
    builder.add_argument("--source-root", type=Path, default=Path("."))
    builder.add_argument("--output-dir", type=Path, required=True)
    verifier = commands.add_parser(
        "verify", help="сверить архив и состав без распаковки"
    )
    extractor = commands.add_parser(
        "unpack", help="проверить и распаковать в новый приватный каталог"
    )
    extractor.add_argument("--stage-parent", type=Path, required=True)
    for reader in (verifier, extractor):
        reader.add_argument("archive", type=Path)
        reader.add_argument("--sha256", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            build(args.source_root, args.output_dir)
        elif args.command == "verify":
            verified_payload(args.archive, args.sha256)
            print("Архив O88 проверен; допуска к запуску стенда нет.")
        else:
            print(unpack(args.archive, args.sha256, args.stage_parent))
    except KitError as error:
        print(f"Ошибка O88: {error}", file=sys.stderr)
        return 2
    except OSError:
        print(
            "Ошибка O88: не удалось прочитать или записать файл комплекта",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
