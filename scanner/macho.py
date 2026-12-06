# -*- coding: utf-8 -*-
"""Mach-O 头与 FairPlay 加密标记（LC_ENCRYPTION_INFO / _64）的最小解析。

App Store 下发的 IPA，可执行文件通常是加密的（cryptid=1）：`__TEXT` 段在
磁盘上是密文，字符串表读出来是随机字节。不认这一点，「抽不到字符串」就会
被报告写成「包里没有隐私政策」——假阴性冒充结论，是 iOS 侧最容易翻车的一处。

只读文件头与 load commands（前几百 KB），不碰段数据；任何畸形输入都返回
None 而不是抛异常，扫描器不能因为一个坏头整份失败。
"""
import struct

MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM = 0xCEFAEDFE
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C

_ARCH = {
    7: "i386",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
}


def _parse_thin(data, base=0):
    """解析单个 Mach-O slice 的头与加密 load command。

    返回 dict；不是 Mach-O 或数据不足时返回 None。
    """
    if data is None or len(data) - base < 28:
        return None
    magic = struct.unpack_from("<I", data, base)[0]
    if magic == MH_MAGIC:
        endian, bits = "<", 32
    elif magic == MH_MAGIC_64:
        endian, bits = "<", 64
    elif magic == MH_CIGAM:
        endian, bits = ">", 32
    elif magic == MH_CIGAM_64:
        endian, bits = ">", 64
    else:
        return None

    header_size = 32 if bits == 64 else 28
    if len(data) - base < header_size:
        return None

    cputype = struct.unpack_from(endian + "I", data, base + 4)[0]
    ncmds = struct.unpack_from(endian + "I", data, base + 16)[0]
    sizeofcmds = struct.unpack_from(endian + "I", data, base + 20)[0]

    info = {
        "is_macho": True,
        "bits": bits,
        "endian": "little" if endian == "<" else "big",
        "cputype": cputype,
        "arch": _ARCH.get(cputype, hex(cputype)),
        "ncmds": ncmds,
        "encrypted": False,
        "cryptid": None,
        "cryptsize": None,
    }

    # load commands 起点；截断数据时只走得到的部分
    off = base + header_size
    end = min(len(data), off + sizeofcmds)
    # ncmds 上限保护：畸形头可能写一个巨大值
    for _ in range(min(int(ncmds), 4096)):
        if off + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, off)
        if cmdsize < 8:
            break
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            if off + 20 <= end:
                cryptsize = struct.unpack_from(endian + "I", data, off + 12)[0]
                cryptid = struct.unpack_from(endian + "I", data, off + 16)[0]
                info["cryptid"] = cryptid
                info["cryptsize"] = cryptsize
                info["encrypted"] = cryptid == 1
        off += cmdsize
    return info


def inspect_file(path, window=1 << 20):
    """检查一个 Mach-O 文件（支持 fat 二进制）。

    返回值：
      - 不是 Mach-O → None
      - thin      → dict（同 `_parse_thin`，附 path）
      - fat       → {"is_macho": True, "fat": True, "slices": [...],
                     "encrypted": 任一片加密, "cryptids": [...]}
    """
    try:
        with open(path, "rb") as f:
            head = f.read(window)
            if len(head) < 8:
                return None
            be_magic = struct.unpack(">I", head[:4])[0]
            if be_magic in (FAT_MAGIC, FAT_MAGIC_64):
                n = struct.unpack(">I", head[4:8])[0]
                step = 32 if be_magic == FAT_MAGIC_64 else 20
                slices = []
                for i in range(min(int(n), 16)):
                    base = 8 + i * step
                    if base + 16 > len(head):
                        break
                    if be_magic == FAT_MAGIC_64:
                        _cpu, _sub, off, size = struct.unpack(
                            ">IIQQ", head[base:base + 24])
                    else:
                        _cpu, _sub, off, size = struct.unpack(
                            ">IIII", head[base:base + 16])
                    f.seek(off)
                    chunk = f.read(min(int(size), 1 << 18))
                    info = _parse_thin(chunk, 0)
                    if info:
                        info["offset"] = int(off)
                        info["size"] = int(size)
                        slices.append(info)
                if not slices:
                    return None
                return {
                    "is_macho": True,
                    "fat": True,
                    "slices": slices,
                    "encrypted": any(s["encrypted"] for s in slices),
                    "cryptids": [s["cryptid"] for s in slices],
                    "path": path,
                }
            info = _parse_thin(head, 0)
            if info:
                info["path"] = path
            return info
    except Exception:
        return None


def is_encrypted(info):
    """统一判断：thin 与 fat 两种返回都能问。"""
    if not info:
        return False
    return bool(info.get("encrypted"))


def describe(info):
    """一行给报告用的描述；未加密或非 Mach-O 返回空串。"""
    if not info or not is_encrypted(info):
        return ""
    cryptids = info.get("cryptids") or [info.get("cryptid")]
    ids = ", ".join(str(x) for x in cryptids if x is not None) or "1"
    return "FairPlay 加密（cryptid=%s）" % ids
