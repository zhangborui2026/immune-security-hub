# -*- coding: utf-8 -*-
"""规范化事件契约：与 PowerShell 版 ``ConvertFrom-SysmonEventData`` 逐字段对齐。

契约来源：``computer/Sysmon-Collector.ps1`` 第 536 行起的
``ConvertFrom-SysmonEventData``（字段名、顺序、时间格式以该函数为准）。
PS 侧返回 ``[pscustomobject]``，属性类型如下：

  · ``TimeCreated``  —— ``[datetime]``（本地时区）
  · ``EventId``      —— ``[int]``
  · 其余 24 个字段   —— ``[string]``（Sysmon ``EventData`` 的原始文本，不转数字）

关于“缺字段”：PS 里 ``$h['X']`` 缺失时是 ``$null``，而所有下游消费者都用
``[string]`` 取值（``Invoke-RuleEngine`` / ``Write-Alert``），落到 JSON 时等价于
空串。因此本契约统一把缺失字段规范化为 ``''``，并在 ``to_ps_dict()`` 中保持
该语义；对比工具在比较 PS 侧 ``$null`` 时也按 ``''`` 处理（见
``tools/compare-collectors.py``）。

字段来源（Sysmon EventData 名 → 契约字段名）只有一个重命名：
``Type`` → ``TamperType``（EventID 25 ProcessTampering）。
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, ClassVar, Dict, Tuple

#: 与 PS ``Write-Alert`` 的序列化格式一致：
#: ``$Alert.ts.ToString('yyyy-MM-ddTHH:mm:ss')``
TIMESTAMP_FORMAT = '%Y-%m-%dT%H:%M:%S'

#: ``ConvertFrom-SysmonEventData`` 的存储截断阈值：
#: ``if ($cmd.Length -gt 600) { $cmd.Substring(0, 600) + '...[truncated]' }``
COMMANDLINE_STORE_LIMIT = 600
COMMANDLINE_TRUNCATION_MARKER = '...[truncated]'

#: PS 规范化对象的字段顺序（与 ``ConvertFrom-SysmonEventData`` 返回顺序逐项对应）。
PS_FIELD_ORDER: Tuple[str, ...] = (
    'TimeCreated',
    'EventId',
    'Image',
    'CommandLine',
    'CmdScan',
    'ParentImage',
    'ParentCommandLine',
    'User',
    'IntegrityLevel',
    'ProcessId',
    'ParentProcessId',
    'TargetFilename',
    'TargetObject',
    'SourceImage',
    'TargetImage',
    'GrantedAccess',
    'CallTrace',
    'TamperType',
    'ImageLoaded',
    'DestinationIp',
    'DestinationPort',
    'QueryName',
    'Hashes',
    'Signed',
    'Signature',
    'SignatureStatus',
)

#: 契约字段名 → ``NormalizedEvent`` 属性名（同名字段省略）。
_PS_TO_ATTR: Dict[str, str] = {
    'TimeCreated': 'time_created',
    'EventId': 'event_id',
    'Image': 'image',
    'CommandLine': 'command_line',
    'CmdScan': 'cmd_scan',
    'ParentImage': 'parent_image',
    'ParentCommandLine': 'parent_command_line',
    'User': 'user',
    'IntegrityLevel': 'integrity_level',
    'ProcessId': 'process_id',
    'ParentProcessId': 'parent_process_id',
    'TargetFilename': 'target_filename',
    'TargetObject': 'target_object',
    'SourceImage': 'source_image',
    'TargetImage': 'target_image',
    'GrantedAccess': 'granted_access',
    'CallTrace': 'call_trace',
    'TamperType': 'tamper_type',
    'ImageLoaded': 'image_loaded',
    'DestinationIp': 'destination_ip',
    'DestinationPort': 'destination_port',
    'QueryName': 'query_name',
    'Hashes': 'hashes',
    'Signed': 'signed',
    'Signature': 'signature',
    'SignatureStatus': 'signature_status',
}


@dataclass(frozen=True)
class NormalizedEvent:
    """一条已规范化的 Sysmon 事件（不可变）。

    字段语义与 PS 版 ``ConvertFrom-SysmonEventData`` 完全一致：

    · ``command_line``：展示/落盘用，超过 600 字符截断并追加
      ``...[truncated]``（PS ``CommandLine``）；
    · ``cmd_scan``：规则判定用的**完整**命令行（PS ``CmdScan``）；
    · ``tamper_type``：来自 Sysmon 字段 ``Type``（PS ``TamperType``）；
    · 缺失字段统一为 ``''``。
    """

    time_created: datetime
    event_id: int
    image: str = ''
    command_line: str = ''
    cmd_scan: str = ''
    parent_image: str = ''
    parent_command_line: str = ''
    user: str = ''
    integrity_level: str = ''
    process_id: str = ''
    parent_process_id: str = ''
    target_filename: str = ''
    target_object: str = ''
    source_image: str = ''
    target_image: str = ''
    granted_access: str = ''
    call_trace: str = ''
    tamper_type: str = ''
    image_loaded: str = ''
    destination_ip: str = ''
    destination_port: str = ''
    query_name: str = ''
    hashes: str = ''
    signed: str = ''
    signature: str = ''
    signature_status: str = ''

    #: 契约字段名（类属性，便于 S2 与其测试引用）。
    PS_FIELDS: ClassVar[Tuple[str, ...]] = PS_FIELD_ORDER

    def get(self, ps_field: str) -> Any:
        """按 **PS 字段名** 取原始值（``TimeCreated`` 仍是 ``datetime``）。"""
        if ps_field not in _PS_TO_ATTR:
            raise KeyError('未知契约字段：%s' % ps_field)
        return getattr(self, _PS_TO_ATTR[ps_field])

    def to_ps_dict(self) -> Dict[str, Any]:
        """输出与 PS 规范化对象等价的字典（键名、键序、值类型、时间格式一致）。

        ``TimeCreated`` 格式化为本地 ``yyyy-MM-ddTHH:mm:ss``；
        ``EventId`` 为 ``int``；其余为 ``str``。
        """
        out: Dict[str, Any] = {}
        for ps_field in PS_FIELD_ORDER:
            value = getattr(self, _PS_TO_ATTR[ps_field])
            if ps_field == 'TimeCreated':
                out[ps_field] = value.strftime(TIMESTAMP_FORMAT)
            else:
                out[ps_field] = value
        return out

    @classmethod
    def field_types(cls) -> Dict[str, type]:
        """契约字段 → Python 类型（``TimeCreated``=datetime，``EventId``=int，其余 str）。"""
        types: Dict[str, type] = {}
        for ps_field in PS_FIELD_ORDER:
            if ps_field == 'TimeCreated':
                types[ps_field] = datetime
            elif ps_field == 'EventId':
                types[ps_field] = int
            else:
                types[ps_field] = str
        return types
