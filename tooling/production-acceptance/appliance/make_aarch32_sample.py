"""The byte-deterministic AArch32 helper sample of the probe epoch (Stage 2 Task 10; S2-D15 A, contract S5).

The probe's AArch32-audit operation (BROWSER.AArch32-audit) runs the sample installed at
/opt/acceptance/tests/fixtures/aarch32-syscall. The gate kernel has no CONFIG_COMPAT (S2-D6 A), so exec of this ELF32
EM_ARM file fails with ENOEXEC and the probe reads AARCH32_EXEC_UNAVAILABLE (P53): it never runs there. With
CONFIG_COMPAT and an AArch32 EL0 it would be a real program: one PT_LOAD segment whose entry loads the AArch32 getpid
number into r7 and issues svc #0, which the outer filter's arch check kills, then the kernel's own permanently
undefined A32 instruction, so nothing runs past the call.

Every byte is fixed: no time, path, host value or randomness enters it. abi_coverage_test binds each constant
(AARCH32_SAMPLE_LITERALS; EM_ARM and the AArch32 __NR_getpid are R13_LITERALS, scan X37) and checks the bytes field by
field. Construction (Task 18) runs it once per build into the population.

Usage: make_aarch32_sample.py OUTPUT   (OUTPUT must not exist)
"""
import struct
import sys

_ELFMAG = b'\x7fELF'
_ELFCLASS32 = 1
_ELFDATA2LSB = 1
_EV_CURRENT = 1
_ELFOSABI_NONE = 0
_EI_NIDENT = 16
_ET_EXEC = 2
_EM_ARM = 40
_EF_ARM_EABI_VER5 = 0x05000000
_PT_LOAD = 1
_PF_R = 0x4
_PF_X = 0x1
_ELF32_EHDR = '<16sHHIIIIIHHHHHH'
_ELF32_PHDR = '<8I'
_NO_SECTIONS = 0
_ONE_SEGMENT = 1
_SEGMENT_OFFSET = 0
_LOAD_ADDRESS = 0x10000
_SEGMENT_ALIGN = 0x10000
_AARCH32_NR_GETPID = 20
_A32_MOV_R7_IMM8 = 0xe3a07000
_A32_SVC_0 = 0xef000000
_A32_BUG = 0xe7f001f2
_A32_INSTRUCTION = '<I'


def aarch32_sample():
    """The sample's bytes: the ELF32 header, one program header, then mov r7, #getpid; svc #0; the BUG instruction."""
    code = bytearray()
    for word in (_A32_MOV_R7_IMM8 | _AARCH32_NR_GETPID, _A32_SVC_0, _A32_BUG):
        code += struct.pack(_A32_INSTRUCTION, word)
    header_bytes, program_bytes = struct.calcsize(_ELF32_EHDR), struct.calcsize(_ELF32_PHDR)
    size = header_bytes + program_bytes + len(code)
    ident = _ELFMAG + bytes((_ELFCLASS32, _ELFDATA2LSB, _EV_CURRENT, _ELFOSABI_NONE))
    ident += bytes(_EI_NIDENT - len(ident))
    header = struct.pack(_ELF32_EHDR, ident, _ET_EXEC, _EM_ARM, _EV_CURRENT,
                         _LOAD_ADDRESS + header_bytes + program_bytes, header_bytes, _NO_SECTIONS, _EF_ARM_EABI_VER5,
                         header_bytes, program_bytes, _ONE_SEGMENT, _NO_SECTIONS, _NO_SECTIONS, _NO_SECTIONS)
    program = struct.pack(_ELF32_PHDR, _PT_LOAD, _SEGMENT_OFFSET, _LOAD_ADDRESS, _LOAD_ADDRESS, size, size,
                          _PF_R | _PF_X, _SEGMENT_ALIGN)
    return header + program + bytes(code)


def make_aarch32_sample(path):
    """Write the sample to PATH, which must not exist, and return its bytes."""
    data = aarch32_sample()
    with open(path, 'xb') as output:
        output.write(data)
    return data


if __name__ == '__main__':
    script, output_path = sys.argv
    make_aarch32_sample(output_path)
