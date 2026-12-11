"""Z5 II：模块连续排列（格式待实机样本验证）。"""
from .base import ModelProfile
from .registry import register

PROFILE = ModelProfile(
    name="z5ii",
    display_name="Z5 II",
    identity_markers=(b"Z5_2",),
    component_alignment=1,
    supports_repack=False,
)

register(PROFILE)
