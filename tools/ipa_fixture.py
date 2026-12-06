# -*- coding: utf-8 -*-
"""程序化构造一个最小可用 IPA，喂给 IPAScanner 走真实解包路径。

只依赖标准库：`Payload/Demo.app/` 下放 binary Info.plist、按 `CFBundleExecutable`
命名的 Mach-O 风格二进制（含 ASCII 与中文 UTF-8 字符串）、可选的
`PrivacyInfo.xcprivacy`，外加一个 `Frameworks/*.framework` 与一个 `PlugIns/*.appex`，
让 `_parse` 的每条分支都有真实输入。

被 `tests/test_ipa_end_to_end.py` 与 `tools/verify_package.py`（第 20 项）共用，
避免两处各写一份 fixture 后悄悄跑偏。
"""
import plistlib
import struct
import zipfile

STRINGS = [
    "MobClick", "WXApiObject", "JPUSHService",
    "https://example.com/privacy", "http://api.demo.com/user/profile",
    "device_id", "user_id", "getLocation", "UUID",
    "请阅读并同意《隐私政策》后继续", "已阅读用户协议",
]


def _macho(blob, encrypted=False):
    """最小 Mach-O：64 位 arm64 头 + 可选 LC_ENCRYPTION_INFO_64。

    未加密时 ncmds=0（只有头与字符串）；加密时 ncmds=1，load command 里
    cryptid=1 —— 与 App Store 下发包一致，字符串区在真实包里是密文，
    这里保留明文只为让测试能同时验证「抽到了字符串」与「结论被降级」。
    """
    if encrypted:
        cmds = struct.pack("<IIIIII", 0x2C, 24, 0, 0x4000, 1, 0)
    else:
        cmds = b""
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2,
                        1 if cmds else 0, len(cmds), 0, 0)
    return header + cmds + blob


def make_ipa(path, with_privacy=True, strings=None, encrypted=False):
    plist = {
        "CFBundleDisplayName": "示例 iOS 应用",
        "CFBundleIdentifier": "com.example.demoios",
        "CFBundleShortVersionString": "3.2.1",
        "CFBundleVersion": "321",
        "CFBundleExecutable": "Demo",
        "MinimumOSVersion": "14.0",
        "NSCameraUsageDescription": "拍照上传头像",
        "NSContactsUsageDescription": "邀请通讯录好友",
        "NSUserTrackingUsageDescription": "用于广告归因",
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True,
                                   "NSExceptionDomains": {"legacy.example.com": {}}},
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["demoios", "wx1234567890"]}],
    }
    blob = b"".join(s.encode("utf-8") + b"\x00" for s in (strings or STRINGS))
    macho = _macho(blob, encrypted=encrypted)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(plist, fmt=plistlib.FMT_BINARY))
        z.writestr("Payload/Demo.app/Demo", macho)
        if with_privacy:
            z.writestr("Payload/Demo.app/PrivacyInfo.xcprivacy",
                       b"<?xml version=\"1.0\"?><plist/>")
        z.writestr("Payload/Demo.app/Frameworks/Alamofire.framework/Alamofire",
                   b"\xCA\xFE\xBA\xBE" + b"\x00" * 64)
        z.writestr("Payload/Demo.app/PlugIns/Share.appex/Info.plist",
                   plistlib.dumps({"CFBundleIdentifier": "com.example.demoios.share"},
                                  fmt=plistlib.FMT_BINARY))
