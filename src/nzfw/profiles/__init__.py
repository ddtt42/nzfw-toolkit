from . import registry
from .base import ModelProfile

# 导入即自注册。
from . import z5ii, z6iii, zr  # noqa: F401,E402

__all__ = ["ModelProfile", "registry"]
