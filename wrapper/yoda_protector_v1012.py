"""
Yoda's Protector v1.01.2 GUI Automation Wrapper
"""

from yoda_protector_v101_base import YodaProtectorV101Base


class YodaProtectorV1012(YodaProtectorV101Base):
    """
    Wrapper for Yoda's Protector v1.01.2 GUI automation.
    Inherits all UI logic from YodaProtectorV101Base.
    """

    def get_packer_name(self):
        return "yoda_protector_v1.01.2"
