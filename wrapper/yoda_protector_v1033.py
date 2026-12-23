"""
Yoda's Protector v1.03.3 GUI Automation Wrapper
"""

from yoda_protector_v103_base import YodaProtectorV103Base


class YodaProtectorV1033(YodaProtectorV103Base):
    """
    Wrapper for Yoda's Protector v1.03.3 GUI automation.
    Inherits all UI logic from YodaProtectorV103Base.
    """

    def get_packer_name(self):
        return "yoda_protector_v1.03.3"
