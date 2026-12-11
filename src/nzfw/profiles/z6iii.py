"""Z 6III：模块连续排列。"""
from .base import ModelProfile
from .registry import register

PROFILE = ModelProfile(
    name="z6iii",
    display_name="Z 6III",
    identity_markers=(b"Z6_3",),
    component_alignment=1,
    supports_repack=True,
)

register(PROFILE)
