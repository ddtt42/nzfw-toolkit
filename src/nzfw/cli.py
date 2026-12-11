"""命令行入口：inspect / verify / extract。"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys

from nzfw.container import (
    Component, EncryptedPackage, FirmwarePackage, decrypt, pack, parse, repack,
)
from nzfw.crypto.material import AesMaterial
from nzfw.errors import FirmwareToolError, FormatError, UnsupportedModelError, VerificationError
from nzfw.profiles import ModelProfile, registry
from nzfw.verify import VerificationReport, verify

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_VERIFY_FAILED = 2
EXIT_UNSUPPORTED = 3

MATERIAL_SIZE = 48


def load_material(path: Path) -> AesMaterial:
    data = path.read_bytes()
    if len(data) != MATERIAL_SIZE:
        raise ValueError(f"AES 材料必须是 {MATERIAL_SIZE} 字节，实际 {len(data)}")
    return AesMaterial(data[:32], data[32:48])


def load_package(path: Path, material_path: Path | None
                 ) -> tuple[bytes, EncryptedPackage, FirmwarePackage | None]:
    raw = path.read_bytes()
    package = parse(raw, source=path)
    firmware = decrypt(package, load_material(material_path)) if material_path else None
    return raw, package, firmware


def read_components(directory: Path) -> tuple[Component, ...]:
    manifest = directory / "manifest.json"
    if manifest.is_file():
        entries = json.loads(manifest.read_text(encoding="utf-8")).get("modules", [])
        names = [entry["name"] for entry in entries]
    else:
        names = sorted(path.name for path in directory.iterdir()
                       if path.is_file() and path.name != "manifest.json")
    if not names:
        raise ValueError(f"目录中没有组件：{directory}")
    return tuple(Component(name, (directory / name).read_bytes()) for name in names)


def read_replacements(items: list[str]) -> dict[str, bytes]:
    replacements: dict[str, bytes] = {}
    for item in items:
        name, separator, path = item.partition("=")
        if not separator or not name or not path:
            raise ValueError(f"--replace 需要 NAME=FILE：{item!r}")
        replacements[name] = Path(path).read_bytes()
    return replacements


def resolve_profile(model: str | None, components: tuple[Component, ...]) -> ModelProfile:
    if model is not None:
        return registry.resolve(model)
    matches = [
        profile for profile in registry.profiles()
        if any(marker in component.data
               for component in components
               for marker in profile.identity_markers)
    ]
    if len(matches) != 1:
        raise UnsupportedModelError(
            f"无法唯一确定机型（匹配 {len(matches)} 个）；请用 --model 指定"
        )
    return matches[0]


def read_k8(path: Path | None) -> bytes | None:
    if path is None:
        return None
    data = path.read_bytes()
    if len(data) != 8:
        raise ValueError(f"K8 必须是 8 字节，实际 {len(data)}")
    return data


def write_output(path: Path, data: bytes) -> None:
    if path.exists():
        raise FileExistsError(f"输出已存在，拒绝覆盖：{path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(f".{path.name}.partial")
    partial.write_bytes(data)
    partial.replace(path)


def self_check(raw: bytes, material: AesMaterial, k8: bytes | None) -> None:
    """产物必须能重新解析、解密并通过 CRC（有 K8 时含摘要）检查。"""
    report = verify(decrypt(parse(raw), material), k8=k8)
    if not report.ok:
        raise VerificationError("产物未通过回读自证", report)


def command_pack(args: argparse.Namespace) -> int:
    components = read_components(args.components)
    header = args.header.read_bytes()[:0x260]
    profile = resolve_profile(args.model, components)
    material = load_material(args.material)
    k8 = read_k8(args.k8)
    raw = pack(components, header, material, profile, k8=k8)
    self_check(raw, material, k8)
    write_output(args.out, raw)
    print(f"已生成 {args.out}（{len(raw):,} 字节，机型 {profile.display_name}）")
    return EXIT_OK


def command_repack(args: argparse.Namespace) -> int:
    material = load_material(args.material)
    firmware = decrypt(parse(args.package.read_bytes(), source=args.package), material)
    profile = resolve_profile(args.model, firmware.components)
    replacements = read_replacements(args.replace)
    k8 = read_k8(args.k8)
    raw = repack(firmware, replacements, material, profile, k8=k8)
    self_check(raw, material, k8)
    write_output(args.out, raw)
    print(f"已生成 {args.out}（{len(raw):,} 字节，替换 {len(replacements)} 个模块）")
    return EXIT_OK


def describe_report(report: VerificationReport) -> list[str]:
    lines = [f"模块 {len(report.components)} 个："]
    for check in report.components:
        status = "OK" if check.ok else f"不符（存 {check.stored_crc:#06x}，算 {check.computed_crc:#06x}）"
        lines.append(f"  {check.name:<24} CRC {status}")
    whole = "通过" if report.whole_crc_ok else "不符"
    digest = "未校验（缺 K8）" if report.digest_ok is None else ("通过" if report.digest_ok else "不符")
    lines.append(f"整包 CRC：{whole}；外层摘要：{digest}")
    if report.digest_ok is None:
        lines.append("总体：CRC 通过（外层摘要未校验：未提供 K8）")
    else:
        lines.append(f"总体：{'通过' if report.ok else '失败'}")
    return lines


def command_inspect(args: argparse.Namespace) -> int:
    raw, package, firmware = load_package(args.package, args.material)
    digest = raw[0x240:0x254].hex()
    report = verify(firmware) if firmware is not None else None
    if args.json:
        data = {"package": str(args.package), "size": len(raw), "digest": digest}
        if firmware is not None and report is not None:
            data["components"] = [
                {"name": c.name, "offset": c.offset, "length": c.length,
                 "crc_ok": check.ok}
                for c, check in zip(firmware.components, report.components)
            ]
            data["verification"] = {
                "ok": report.ok,
                "whole_crc_ok": report.whole_crc_ok,
                "digest_ok": report.digest_ok,
            }
        print(json.dumps(data, indent=1, ensure_ascii=False))
        return EXIT_OK
    print(f"文件：{args.package}（{len(raw):,} 字节）")
    print(f"外层头：magic/mirror 有效；摘要 {digest}")
    if firmware is None:
        print("未提供 --material：只显示外层信息。")
    elif report is not None:
        for line in describe_report(report):
            print(line)
    return EXIT_OK


def command_verify(args: argparse.Namespace) -> int:
    _, _, firmware = load_package(args.package, args.material)
    assert firmware is not None
    report = verify(firmware, k8=read_k8(args.k8) if args.k8 else None)
    for line in describe_report(report):
        print(line)
    return EXIT_OK if report.ok else EXIT_VERIFY_FAILED


def command_extract(args: argparse.Namespace) -> int:
    _, _, firmware = load_package(args.package, args.material)
    assert firmware is not None
    output: Path = args.out
    if output.exists():
        raise FileExistsError(f"输出已存在，拒绝覆盖：{output}")
    output.mkdir(parents=True)
    root = output.resolve()
    report = verify(firmware)
    modules = []
    for component, check in zip(firmware.components, report.components):
        target = (output / component.name).resolve()
        if not target.is_relative_to(root):
            raise FormatError(f"模块名越出输出目录：{component.name!r}")
        target.write_bytes(component.data)
        modules.append({
            "name": component.name,
            "length": component.length,
            "sha256": hashlib.sha256(component.data).hexdigest(),
            "crc_ok": check.ok,
        })
        print(f"  {component.name:<24} {len(component.data):,} 字节  CRC {'OK' if check.ok else 'FAIL'}")
    (output / "manifest.json").write_text(
        json.dumps({"source": Path(args.package).name, "modules": modules},
                   indent=1, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"已输出到 {output}")
    return EXIT_OK if report.ok else EXIT_VERIFY_FAILED


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="nzfw", description="Nikon Z 系列固件工具")
    sub = parser.add_subparsers(dest="command", required=True)

    inspect = sub.add_parser("inspect", help="查看固件包结构，可选解密")
    inspect.add_argument("package", type=Path)
    inspect.add_argument("-m", "--material", type=Path, help="48 字节 AES 材料文件")
    inspect.add_argument("-j", "--json", action="store_true", help="输出 JSON")
    inspect.set_defaults(func=command_inspect)

    verify_cmd = sub.add_parser("verify", help="校验组件与整包 CRC")
    verify_cmd.add_argument("package", type=Path)
    verify_cmd.add_argument("-m", "--material", type=Path, required=True)
    verify_cmd.add_argument("-k", "--k8", type=Path,
                            help="8 字节 K8；提供时校验外层摘要")
    verify_cmd.set_defaults(func=command_verify)

    extract = sub.add_parser("extract", help="解出全部模块")
    extract.add_argument("package", type=Path)
    extract.add_argument("-m", "--material", type=Path, required=True)
    extract.add_argument("-o", "--out", type=Path, required=True)
    extract.set_defaults(func=command_extract)

    pack_cmd = sub.add_parser("pack", help="从组件目录重新打包")
    pack_cmd.add_argument("-c", "--components", type=Path, required=True,
                          help="组件目录（manifest.json 可指定顺序）")
    pack_cmd.add_argument("-H", "--header", type=Path, required=True,
                          help="提供外层头的原包或 0x260 头文件")
    pack_cmd.add_argument("-m", "--material", type=Path, required=True,
                          help="48 字节 AES 材料文件")
    pack_cmd.add_argument("-k", "--k8", type=Path,
                          help="8 字节 K8；省略时从 EG 模块推导")
    pack_cmd.add_argument("-M", "--model", help="机型 profile 名；省略时按组件内容识别")
    pack_cmd.add_argument("-o", "--out", type=Path, required=True)
    pack_cmd.set_defaults(func=command_pack)

    repack_cmd = sub.add_parser("repack", help="替换模块后重新打包")
    repack_cmd.add_argument("package", type=Path)
    repack_cmd.add_argument("-r", "--replace", action="append", default=[],
                            metavar="NAME=FILE", help="可重复：模块名=新文件")
    repack_cmd.add_argument("-m", "--material", type=Path, required=True)
    repack_cmd.add_argument("-k", "--k8", type=Path,
                            help="8 字节 K8；省略时从 EG 模块推导")
    repack_cmd.add_argument("-M", "--model")
    repack_cmd.add_argument("-o", "--out", type=Path, required=True)
    repack_cmd.set_defaults(func=command_repack)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except UnsupportedModelError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return EXIT_UNSUPPORTED
    except KeyError as exc:
        print(f"错误：未知模块 {exc}", file=sys.stderr)
        return EXIT_ERROR
    except (FirmwareToolError, OSError, ValueError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
