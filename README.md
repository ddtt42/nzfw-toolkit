# NZ Firmware Toolkit

`nzfw` 是一个纯离线的 Nikon Z 系列固件容器工具：解析、解密、校验、导出，以及在给定密钥材料时重新打包。

> N = Nikon / New（新加解密方式），Z = Z 系列相机。

本仓库只包含工具代码，**不包含**任何密钥、厂商固件或解密产物。请在本地自行准备合法获取的固件与材料。

## 支持范围

| 机型 | 解密 / 校验 / 导出 | 重打包 |
|---|---|---|
| Z 6III | 支持 | 支持（需提供 K8） |
| ZR | 支持 | 需要该机型的 K8 |
| Z5 II | 格式规则已知，待实机样本验证 | 需要该机型的 K8 |

向相机写入或刷写不在本工具范围内。

## 安装

需要 Python 3.12+。

```bash
# 使用 uv
uv venv
uv sync --extra dev

# 或使用 pip
pip install cryptography
```

## 使用

以源码方式运行（`src` 布局）：

```bash
export PYTHONPATH=src       # Windows PowerShell: $env:PYTHONPATH = 'src'
python -m nzfw --help
```

### 命令

| 命令 | 作用 |
|---|---|
| `inspect PACKAGE [-m MATERIAL] [-j]` | 查看外层结构；提供材料时解密并列出模块 |
| `verify PACKAGE -m MATERIAL [-k K8]` | 校验组件 CRC、整包 CRC，可选外层摘要 |
| `extract PACKAGE -m MATERIAL -o DIR` | 解出全部模块与 `manifest.json` |
| `pack -c DIR -H ORIGINAL -m MATERIAL [-k K8] [-M MODEL] -o NEW` | 从模块目录重新打包 |
| `repack PACKAGE [-r NAME=FILE ...] -m MATERIAL [-k K8] [-M MODEL] -o NEW` | 替换模块后重打包 |

参数说明：

| 参数 | 含义 |
|---|---|
| `PACKAGE` | 固件包文件 |
| `-m/--material FILE` | 48 字节 AES 材料（32 B Key + 16 B IV） |
| `-k/--k8 FILE` | 8 字节 K8；重算外层摘要时需要 |
| `-c/--components DIR` | 模块目录；有 `manifest.json` 时按其顺序 |
| `-H/--header FILE` | 提供外层头的原包或 0x260 头文件（RSA 槽不重算） |
| `-r/--replace NAME=FILE` | 可重复：替换指定模块 |
| `-M/--model NAME` | `z6iii` / `z5ii` / `zr`；省略时按模块内容识别 |
| `-o/--out PATH` | 输出路径；已存在时拒绝覆盖 |
| `-j/--json` | JSON 输出 |

### 示例

```bash
# 查看并校验
python -m nzfw inspect firmware.bin -m material.bin
python -m nzfw verify firmware.bin -m material.bin -k k8.bin

# 解包
python -m nzfw extract firmware.bin -m material.bin -o modules/

# 替换一个模块后重打包
python -m nzfw repack firmware.bin -r eg2010_0200i1.bi=patched.bi \
    -m material.bin -k k8.bin -o firmware.patched.bin

# 从模块目录重新打包（沿用原包的外层头）
python -m nzfw pack -c modules/ -H firmware.bin -m material.bin -k k8.bin -o rebuilt.bin
```

### 作为库使用

```python
from nzfw.container import decrypt, parse, to_body
from nzfw.crypto.material import AesMaterial
from nzfw.verify import verify

material = AesMaterial(key32, iv16)
package = decrypt(parse(open("firmware.bin", "rb").read()), material)
report = verify(package)
print(report.ok, [c.name for c in package.components])
```

## 项目结构

```
src/nzfw/
├── cli.py          命令行入口
├── container.py    容器解析 / 解密 / 加密 / pack / repack
├── verify.py       组件 CRC 与整包 CRC
├── errors.py       错误类型
├── crypto/
│   ├── material.py 密钥材料值对象（repr 脱敏）
│   ├── der.py      ASN.1 DER
│   ├── rsa.py      RSA 私钥与 PKCS#1 v1.5
│   └── aes.py      AES-256-CTR
└── profiles/       机型 profile 与注册表
tests/              pytest
```

## 退出码

| 码 | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 参数 / IO / 格式错误 |
| 2 | 校验失败 |
| 3 | 机型不支持或缺少所需密钥参数 |

## 测试

```bash
uv run --extra dev pytest -q
```

## 安全与法律

- 仅用于对本人所购设备进行固件研究；请遵守当地法律与厂商许可。
- 不要刷入修改后的固件：本工具不能保证产物可被相机接受，错误刷写可能导致设备损坏。
- 本工具不读取、不打印、不保存密钥的明文表示；密钥由调用方通过文件提供。
- Nikon 是 Nikon Corporation 的商标；本项目与 Nikon 无关联，也未获其认可。
- 更完整的法律资料汇总见 [LEGAL-NOTES.md](LEGAL-NOTES.md)（不构成法律意见）。

## 来源说明

本项目为独立实现，不包含其他 Nikon 固件项目的代码；容器格式信息来自本人合法持有的固件与公开资料。

## 许可

GPL-3.0-only，见 [LICENSE](LICENSE)。英文版说明见 [README.en.md](README.en.md)。
