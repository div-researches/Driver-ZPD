import pefile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64


cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


def parse_pe_data(pe):
    return pe.OPTIONAL_HEADER.ImageBase


pe = pefile.PE("driver.bin")

print(hex(parse_pe_data(pe)))