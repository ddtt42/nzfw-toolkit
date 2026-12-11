"""机型 profile 的值对象。"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModelProfile:
    """描述一种机型的容器差异。

    component_alignment: 模块在正文中的起始对齐（1 表示连续排列）。
    supports_repack:     是否允许替换模块后重打包。
    """

    name: str
    display_name: str
    identity_markers: tuple[bytes, ...]
    component_alignment: int
    supports_repack: bool

    def matches(self, data: bytes) -> bool:
        return any(marker in data for marker in self.identity_markers)
