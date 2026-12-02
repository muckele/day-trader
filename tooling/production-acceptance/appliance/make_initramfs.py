"""The fixed, empty initramfs of the measurement appliance (Stage 2 Task 18a; contract S5, review N4).

The appliance boots its root filesystem directly from the read-only base, so the initramfs only has to unpack cleanly:
one uncompressed cpio "newc" archive holding nothing but its end-of-archive entry, TRAILER!!!, padded with zero bytes
to a 512-byte boundary. These are exactly the bytes linux-6.8/usr/gen_init_cpio.c writes for an empty list
(cpio_trailer, :78-106). It must be uncompressed: allnoconfig leaves every RD_* decompressor unset
(linux-6.8/usr/Kconfig:55-57), and a compressed archive would make init/initramfs.c:719 print "Initramfs unpacking
failed" at KERN_EMERG.

Every byte is fixed: no time, path, host value or randomness enters it. abi_coverage_test binds each constant
(INITRAMFS_LITERALS) and checks that the module holds no other int or bytes literal. Construction (Task 18b, build.sh
step 3) runs it once per build.

Usage: make_initramfs.py OUTPUT   (OUTPUT must not exist)
"""
import sys

_MAGIC = b'070701'
_FIELD = '%08X'
_TRAILER_NAME = b'TRAILER!!!'
_NAME_TERMINATOR = b'\x00'
_INO = 0
_MODE = 0
_UID = 0
_GID = 0
_NLINK = 1
_MTIME = 0
_FILESIZE = 0
_DEVMAJOR = 0
_DEVMINOR = 0
_RDEVMAJOR = 0
_RDEVMINOR = 0
_CHECK = 0
_NAME_ALIGN = 4
_BLOCK = 512


def initramfs():
    """The archive's bytes: the 110-byte trailer header (the magic, then thirteen 8-digit upper-case hex fields), the
    NUL-terminated name padded to a multiple of 4, then zero bytes to a multiple of 512."""
    name = _TRAILER_NAME + _NAME_TERMINATOR
    fields = (_INO, _MODE, _UID, _GID, _NLINK, _MTIME, _FILESIZE, _DEVMAJOR, _DEVMINOR, _RDEVMAJOR, _RDEVMINOR,
              len(name), _CHECK)
    data = _MAGIC + ''.join(_FIELD % value for value in fields).encode('ascii') + name
    data += bytes(-len(data) % _NAME_ALIGN)
    data += bytes(-len(data) % _BLOCK)
    return data


def make_initramfs(path):
    """Write the archive to PATH, which must not exist, and return its bytes."""
    data = initramfs()
    with open(path, 'xb') as output:
        output.write(data)
    return data


if __name__ == '__main__':
    script, output_path = sys.argv
    make_initramfs(output_path)
