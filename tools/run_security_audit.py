import sys
sys.path.insert(0, '.')
from scanner.security_hardening import get_security_auditor

auditor = get_security_auditor()
result = auditor.audit_codebase()
print('扫描文件数:', result['scanned_files'])
print('发现问题数:', result['findings_count'])
print('高危:', result['high_severity'])
print('中危:', result['medium_severity'])
if result['findings']:
    print('--- 前5条 ---')
    for f in result['findings'][:5]:
        sev = f['severity']
        ftype = f['type']
        ffile = f['file']
        fmatch = f['match']
        print(f'  [{sev}] {ftype}: {ffile} -> {fmatch}')
else:
    print('未发现硬编码秘密，代码安全')
