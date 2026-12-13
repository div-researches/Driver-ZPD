import re

import pefile

from capstone import *
from capstone.x86 import *


# @ref: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-zwterminateprocess
# @ref: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-mmcopymemory

# ZwTerminateProcess can be used for AV/EDR killing.
# MmCopyMemory can be used for reading/writing kernel memory.
# MmMapIoSpace can be used for mapping physical memory.
SENSITIVE = {
    "ZwTerminateProcess",
    "NtTerminateProcess",
    "ZwOpenProcess",
    "PsLookupProcessByProcessId",
    "ObOpenObjectByPointer",
    "MmCopyMemory",
    "MmMapIoSpace",
    "MmMapIoSpaceEx",
    "MmGetPhysicalAddress",
    "ZwOpenSection",
    "ZwMapViewOfSection",
}

# @ref: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-seaccesscheck
# @ref: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iovalidatedeviceiocontrolaccess
AUTH = {
    "SeAccessCheck",
    "SeSinglePrivilegeCheck",
    "IoValidateDeviceIoControlAccess",
}


def imports(pe):
    names, iat = set(), {}

    # опять таки вронг ибо мальварь может резольвить по хешам.
    # @ref: https://www.ired.team/offensive-security/defense-evasion/windows-api-hashing-in-malware
    # todo: fix this check to be more accurate
    for dll in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for imp in dll.imports:
            if not imp.name:
                continue

            name = imp.name.decode(errors="ignore")
            names.add(name)

            if imp.address:
                iat[imp.address] = name

    return names, iat
 
def functions(pe):
    base = pe.OPTIONAL_HEADER.ImageBase
    out = []

    for x in getattr(pe, "DIRECTORY_ENTRY_EXCEPTION", []):
        out.append((
            base + x.struct.BeginAddress,
            base + x.struct.EndAddress,
        ))

    return sorted(out)


def function_at(addr, funcs):
    for start, end in funcs:
        if start <= addr < end:
            return start

        if start > addr:
            return


# @ref: mask = (1 << N) - 1
# @ref: https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/defining-i-o-control-codes
def ioctl(value):
    value &= (1 << 32) - 1

    return {
        "code": value,
        "common": (value >> 31) & (1 << 1) - 1,
        "access": (value >> 14) & (1 << 2) - 1,
        "function": (value >> 2) & (1 << 11) - 1,
        "method": value & (1 << 2) - 1,
    }


# todo: fix this check to be more accurate
def resolve(insn, iat):
    if insn.mnemonic not in {"call", "jmp"} or not insn.operands:
        return

    op = insn.operands[0]

    # call [rip+0x1000] -- detected
    # mov rax, [rip+0x1000] -- not detected
    # call rax -- not detected
    # win internals =((((

    # TODO:
    #
    # mov rax, [rip + offset]
    # call rax
    #

    if op.type != X86_OP_MEM:
        # Угадайте что! Верно это опять вронг.
        return

    mem = op.mem

    if mem.base != X86_REG_RIP:
        return

    addr = insn.address + insn.size + mem.disp

    return iat.get(addr)


#@ref: https://learn.microsoft.com/ru-ru/windows/win32/api/winnt/ns-winnt-image_section_header
IMAGE_SCN_MEM_EXECUTE = 0x20000000  # опять таки не лучшее решение, но пока что пойдет...


def scan(pe, iat):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True

    base = pe.OPTIONAL_HEADER.ImageBase
    funcs = functions(pe)

    ioctls = {}
    code = {}

    for section in pe.sections:
        # чек на исполняемый ли регион, ибо зачем нам сканить дата секции
        if not (section.Characteristics & IMAGE_SCN_MEM_EXECUTE):
            continue

        va = base + section.VirtualAddress

        for insn in md.disasm(section.get_data(), va):
            fn = function_at(insn.address, funcs)

            if fn:
                code.setdefault(fn, {
                    "ioctls": set(),
                    "calls": set(),
                })

            # чотко, на самом деле эт нейм асм инструкции
            if insn.mnemonic in {"cmp", "mov", "sub"}:
                for op in insn.operands:
                    if op.type != X86_OP_IMM:
                        # на самом то деле литерли вронг чек.
                        # потому-что существуют лигитимные драйвера которые делают:
                        #   mov rax, 0x222000
                        #   add rax, 4
                        # todo: fix this check to be more accurate

                        continue

                    x = ioctl(op.imm)

                    ioctls.setdefault(x["code"], x)

                    if fn:
                        code[fn]["ioctls"].add(x["code"])

                    # TODO:
                    # 0xC0000001
                    # 0xC000000D
                    # 0x80000005
                    #
                    # important:
                    # sub eax, 0x220000
                    # cmp eax, 0x5C0

            name = resolve(insn, iat)

            if fn and name in SENSITIVE:
                code[fn]["calls"].add(name)

    return ioctls, code


def analyze(path):
    raw = open(path, "rb").read()

    pe = pefile.PE(data=raw)

    # print(pe.FILE_HEADER)
    # 0xF4       0x0   Machine: 0x8664

    # if pe.FILE_HEADER.Machine != 0x8664:
    #     raise RuntimeError("x64 driver required")

    names, iat = imports(pe)

    ioctls, code = scan(pe, iat)

    sensitive = sorted(names & SENSITIVE)

    def has_sddl(data):
        strings = re.findall(
            rb"[\x20-\x7e]{4,}",
            data,
        )

        return any(
            re.search(
                rb"D:[PAI]*\([^)]{3,}\)",
                s,
            )
            for s in strings
        )

    sddl = has_sddl(raw)

    print(path)

    print("\n[security]")

    print(
        f"  IoCreateDevice:       "
        f"{'yes' if 'IoCreateDevice' in names else 'no'}"
    )

    print(
        f"  IoCreateDeviceSecure: "
        f"{'yes' if 'IoCreateDeviceSecure' in names else 'no'}"
    )

    print(
        f"  SDDL:                 "
        f"{'yes' if sddl else 'no'}"
    )

    print("\n[sensitive]")

    for name in sensitive:
        print(f"  {name}")

    if not sensitive:
        print("  none")

    # print("\n[ioctl]")
    #
    # for value in sorted(ioctls):
    #     x = ioctls[value]
    #
    #     print(
    #         f"  0x{value:08X} "
    #         f"fn=0x{x['function']:03X} "
    #
    #         # @ref:
    #         # https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/defining-i-o-control-codes#guidance-for-setting-the-access-bits
    #
    #         f"0x{x['access']:01X}"
    #     )

    print("\n[functions]")

    found = False

    for addr, x in code.items():
        if not x["ioctls"] or not x["calls"]:
            continue

        found = True

        print(f"  0x{addr:X}")

        print(
            "    ioctl:",
            " ".join(
                f"0x{value:08X}"
                for value in sorted(x["ioctls"])
            ),
        )

        print(
            "    calls:",
            ", ".join(sorted(x["calls"])),
        )

    if not found:
        print("  none")

    score = 0

    for x in code.values():
        if not x["ioctls"] or not x["calls"]:
            continue

        score += 1 * len(x["calls"])

        for code_ in x["ioctls"]:
            access = ioctls[code_]["access"]

            score += (access +2) * 2
            #if access == 0:
                ## FILE_ANY_ACCESS
                #score +=  1

            #elif access in {1, 2}:
                # FILE_READ_ACCESS или FILE_WRITE_ACCESS
                #score += 2

            #else:
                # FILE_READ_ACCESS | FILE_WRITE_ACCESS
                #score += 1

    if (
        "IoCreateDevice" in names
        and "IoCreateDeviceSecure" not in names
        and not sddl
    ):
        score += 15

    if found and not names & AUTH:
        score += 10

    # I don't know anything about what's around me, I'm just me and no more

    print(f"\n[risk] {score}")


analyze("driver.bin")
analyze("cpqsysio64.bin")
analyze("ADRMDRVSYS.bin")


# И в жизни нет смысла, а смерть — самоцель
