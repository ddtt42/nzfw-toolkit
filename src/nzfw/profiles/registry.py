"""机型 profile 注册表。"""
from __future__ import annotations

from nzfw.errors import UnsupportedModelError

from .base import ModelProfile

_REGISTRY: dict[str, ModelProfile] = {}


def register(profile: ModelProfile) -> None:
    if profile.name in _REGISTRY:
        raise ValueError(f"机型 profile 重复注册：{profile.name}")
    _REGISTRY[profile.name] = profile


def resolve(name: str | None = None, data: bytes = b"") -> ModelProfile:
    """按显式名称，或按数据中的机型标识解析 profile。"""
    if name is not None:
        try:
            return _REGISTRY[name]
        except KeyError as exc:
            raise UnsupportedModelError(f"未知机型：{name}") from exc
    matches = [profile for profile in _REGISTRY.values() if profile.matches(data)]
    if len(matches) != 1:
        raise UnsupportedModelError(
            f"无法唯一确定机型（匹配 {len(matches)} 个）；请用 --model 指定"
        )
    return matches[0]


def profiles() -> tuple[ModelProfile, ...]:
    return tuple(_REGISTRY.values())
