import json

from nzfw.cli import main
from nzfw.container import Component, decrypt, pack, parse
from nzfw.profiles import registry
from nzfw.verify import verify
from support import MAGIC, MATERIAL, build_package


def write_package(tmp_path, **kwargs):
    path = tmp_path / "pkg.bin"
    path.write_bytes(build_package(
        [("a.bin", b"hello"), ("b.bin", bytes(range(20)))], **kwargs
    ))
    return path


def write_material(tmp_path):
    path = tmp_path / "material.bin"
    path.write_bytes(MATERIAL.key + MATERIAL.iv)
    return path


def test_inspect_without_material(tmp_path, capsys):
    package = write_package(tmp_path)
    assert main(["inspect", str(package)]) == 0
    out = capsys.readouterr().out
    assert str(package) in out
    assert str(package.stat().st_size) in out
    assert "a.bin" not in out


def test_inspect_with_material_lists_components(tmp_path, capsys):
    package = write_package(tmp_path)
    material = write_material(tmp_path)
    assert main(["inspect", str(package), "--material", str(material)]) == 0
    out = capsys.readouterr().out
    assert "a.bin" in out
    assert "b.bin" in out


def test_inspect_json(tmp_path, capsys):
    package = write_package(tmp_path)
    material = write_material(tmp_path)
    assert main(["inspect", str(package), "--material", str(material), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [item["name"] for item in data["components"]] == ["a.bin", "b.bin"]
    assert data["verification"]["ok"] is True
    assert data["verification"]["digest_ok"] is None


def test_verify_exit_codes(tmp_path, capsys):
    material = write_material(tmp_path)
    good = write_package(tmp_path)
    assert main(["verify", str(good), "--material", str(material)]) == 0
    bad = tmp_path / "bad.bin"
    bad.write_bytes(build_package([("a.bin", b"hello")], corrupt_crc=True))
    assert main(["verify", str(bad), "--material", str(material)]) == 2


def test_extract_writes_components_and_manifest(tmp_path, capsys):
    package = write_package(tmp_path)
    material = write_material(tmp_path)
    out_dir = tmp_path / "out"
    assert main(["extract", str(package), "--material", str(material),
                 "--out", str(out_dir)]) == 0
    assert (out_dir / "a.bin").read_bytes() == b"hello"
    assert (out_dir / "b.bin").read_bytes() == bytes(range(20))
    manifest = json.loads((out_dir / "manifest.json").read_text(encoding="utf-8"))
    assert [item["name"] for item in manifest["modules"]] == ["a.bin", "b.bin"]
    assert all(item["crc_ok"] for item in manifest["modules"])


def test_extract_refuses_existing_output(tmp_path, capsys):
    package = write_package(tmp_path)
    material = write_material(tmp_path)
    out_dir = tmp_path / "out"
    assert main(["extract", str(package), "--material", str(material),
                 "--out", str(out_dir)]) == 0
    assert main(["extract", str(package), "--material", str(material),
                 "--out", str(out_dir)]) == 1


def test_bad_package_returns_error(tmp_path, capsys):
    path = tmp_path / "bad.bin"
    path.write_bytes(b"not a package")
    assert main(["inspect", str(path)]) == 1
    assert "错误" in capsys.readouterr().err


def test_missing_material_file_returns_error(tmp_path, capsys):
    package = write_package(tmp_path)
    assert main(["inspect", str(package), "--material", str(tmp_path / "missing.bin")]) == 1


# ---- pack / repack ----

K8 = b"12345678"


def write_k8(tmp_path):
    path = tmp_path / "k8.bin"
    path.write_bytes(K8)
    return path


def write_components(tmp_path, components):
    directory = tmp_path / "components"
    directory.mkdir()
    for name, data in components:
        (directory / name).write_bytes(data)
    (directory / "manifest.json").write_text(
        json.dumps({"modules": [{"name": name} for name, _ in components]}),
        encoding="utf-8",
    )
    return directory


def test_pack_builds_verifiable_package(tmp_path, capsys):
    header_source = write_package(tmp_path)
    directory = write_components(tmp_path, [("a.bin", b"hello"), ("b.bin", bytes(range(20)))])
    out = tmp_path / "packed.bin"
    assert main([
        "pack", "--components", str(directory), "--header", str(header_source),
        "--model", "z6iii", "--material", str(write_material(tmp_path)),
        "--k8", str(write_k8(tmp_path)), "--out", str(out),
    ]) == 0
    package = decrypt(parse(out.read_bytes()), MATERIAL)
    assert [c.data for c in package.components] == [b"hello", bytes(range(20))]
    assert verify(package).ok


def test_pack_resolves_model_from_components(tmp_path, capsys):
    header_source = write_package(tmp_path)
    directory = write_components(tmp_path, [("eg.bi", b"xxxx Z6_3 yyyy")])
    out = tmp_path / "packed.bin"
    assert main([
        "pack", "--components", str(directory), "--header", str(header_source),
        "--material", str(write_material(tmp_path)), "--k8", str(write_k8(tmp_path)),
        "--out", str(out),
    ]) == 0


def test_pack_without_k8_exits_unsupported(tmp_path, capsys):
    header_source = write_package(tmp_path)
    directory = write_components(tmp_path, [("a.bin", b"hello")])
    out = tmp_path / "packed.bin"
    assert main([
        "pack", "--components", str(directory), "--header", str(header_source),
        "--model", "z6iii", "--material", str(write_material(tmp_path)),
        "--out", str(out),
    ]) == 3
    assert not out.exists()


def test_repack_replaces_component(tmp_path, capsys):
    original = write_package(tmp_path)
    replacement = tmp_path / "new.bin"
    replacement.write_bytes(b"new data")
    out = tmp_path / "repacked.bin"
    assert main([
        "repack", str(original), "--replace", f"a.bin={replacement}",
        "--model", "z6iii", "--material", str(write_material(tmp_path)),
        "--k8", str(write_k8(tmp_path)), "--out", str(out),
    ]) == 0
    package = decrypt(parse(out.read_bytes()), MATERIAL)
    assert package.components[0].data == b"new data"
    assert verify(package).ok


def test_repack_unknown_component_returns_error(tmp_path, capsys):
    original = write_package(tmp_path)
    replacement = tmp_path / "new.bin"
    replacement.write_bytes(b"x")
    out = tmp_path / "repacked.bin"
    assert main([
        "repack", str(original), "--replace", f"missing.bin={replacement}",
        "--model", "z6iii", "--material", str(write_material(tmp_path)),
        "--k8", str(write_k8(tmp_path)), "--out", str(out),
    ]) == 1


def test_repack_refuses_existing_output(tmp_path, capsys):
    original = write_package(tmp_path)
    replacement = tmp_path / "new.bin"
    replacement.write_bytes(b"new data")
    out = tmp_path / "repacked.bin"
    args = [
        "repack", str(original), "--replace", f"a.bin={replacement}",
        "--model", "z6iii", "--material", str(write_material(tmp_path)),
        "--k8", str(write_k8(tmp_path)), "--out", str(out),
    ]
    assert main(args) == 0
    assert main(args) == 1


def test_short_options(tmp_path, capsys):
    package = write_package(tmp_path)
    material = write_material(tmp_path)
    assert main(["verify", str(package), "-m", str(material)]) == 0


def header(digest: bytes = bytes(20)) -> bytes:
    return MAGIC + bytes(0x200) + MAGIC[::-1] + digest + bytes(12)


def test_verify_with_k8(tmp_path, capsys):
    profile = registry.resolve("z6iii")
    package = tmp_path / "pkg.bin"
    package.write_bytes(pack([Component("a.bin", b"hello")], header(),
                             MATERIAL, profile, k8=K8))
    material = write_material(tmp_path)
    k8 = write_k8(tmp_path)
    assert main(["verify", str(package), "-m", str(material), "-k", str(k8)]) == 0
    wrong = tmp_path / "wrong.bin"
    wrong.write_bytes(b"00000000")
    assert main(["verify", str(package), "-m", str(material), "-k", str(wrong)]) == 2
