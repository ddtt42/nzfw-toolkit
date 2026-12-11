"""工具包统一的错误类型。"""


class FirmwareToolError(Exception):
    """本项目所有可预期错误的基类。"""


class FormatError(FirmwareToolError):
    """固件包结构、长度或魔数不符合预期。"""


class KeyMaterialError(FirmwareToolError):
    """密钥材料的长度、填充或封装不匹配。"""


class UnsupportedModelError(FirmwareToolError):
    """机型不受支持，或缺少该机型重打包所需的参数。"""


class VerificationError(FirmwareToolError):
    """校验失败；``report`` 保存具体结果。"""

    def __init__(self, message: str, report=None) -> None:
        super().__init__(message)
        self.report = report
