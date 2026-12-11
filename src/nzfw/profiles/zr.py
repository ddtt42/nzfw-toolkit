"""ZR：模块按 16 字节对齐。"""
from .base import ModelProfile
from .registry import register

PROFILE = ModelProfile(
    name="zr",
    display_name="ZR",
    identity_markers=(b"ZR_",),
    component_alignment=16,
    supports_repack=False,
)

register(PROFILE)
