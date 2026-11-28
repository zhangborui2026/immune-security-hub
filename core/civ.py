"""CIV（Computer Immunodeficiency Virus）诊断与「先抚后剿」处置内核。

## 为什么单独一个模块

现有规则引擎回答的是「这条事件像不像攻击」；CIV 模块回答另一个问题：

    **这台机器的免疫系统本身，还完整吗？**

HIV 的可怕之处不在它自己造成多大破坏，而在于它把 CD4+ T 细胞拆掉之后，
任何机会性病原体都能长驱直入。计算机侧的对应物是「先拆防护、再放载荷」
的投递链：T1562 削弱防御 → T1070 抹除痕迹 → T1490 摧毁恢复力 → 载荷进场。

所以本模块的输入不是单条事件，而是 **免疫资产姿态 + 近期告警**；
输出不是「告警」，而是 **诊断（分期）+ 处置计划（抚 / 剿）**。

## 三条硬约束（与项目边界一致）

1. **先抚后剿**：首轮永远只抚不剿。剿必须建立在「抚过且无效」之上
   （``plan(rounds=0)`` 恒不产出剿动作，不是靠自觉，是靠代码）。
2. **以抚为主**：抚 = 修复自身免疫 + 隔离观察 + 取证固化，属自愈，可自动跑；
   剿 = 清除持久化 + 隔离载荷，属破坏性动作，必须人工确认（由调用方保证）。
3. **以剿为柱**：剿只在四条证据同时成立时出现（见 :func:`eradication_verdict`），
   任一条不成立就退回抚 —— 宁可漏剿，不可错剿。

## 与「十六字诀」的对应

| 阶段 | 触发条件 | 动作性质 |
| :--- | :--- | :--- |
| 敌进我退 | 关键免疫资产正在失效 / 有活动攻击 | 退守：冻结、限网、先修最关键的 1 项 |
| 敌驻我扰 | 毒株已驻留但无活动证据（潜伏期） | 扰动：诱饵、监控点、变更观察 |
| 敌疲我打 | 抚已执行且证据重复出现 | 出手：清除与隔离（剿） |
| 敌退我追 | 剿已执行 | 追击：残留扫描 + 写入免疫记忆 |

本模块只做**判定与计划**，不执行任何命令、不读写任何系统状态：
命令翻译在 ``adapters/<os>/civ.py``，执行在 ``computer/Invoke-CIVResponse.ps1``。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .models import Alert
from .policy import is_forbidden

# ---------------------------------------------------------------- schema / 枚举
SCHEMA_DIAGNOSIS = 'aegis-civ-diagnosis/v1'
SCHEMA_PLAN = 'aegis-civ-plan/v1'
SCHEMA_MEMORY = 'aegis-civ-memory/v1'

#: 免疫层（与《免疫型安全防御体系设计蓝图》三道防线 + 免疫器官对齐）
LAYER_BARRIER = 'barrier'        # 屏障：皮肤黏膜（防火墙 / 边界）
LAYER_ADAPTIVE = 'adaptive'      # 适应性免疫：B/T 细胞（实时防护 / 行为探针）
LAYER_REGULATORY = 'regulatory'  # 调节：神经—内分泌—免疫（审计策略）
LAYER_MEMORY = 'memory'          # 免疫记忆：日志 / 基线 / 恢复点
LAYER_LABELS = {
    LAYER_BARRIER: '屏障层',
    LAYER_ADAPTIVE: '适应性免疫层',
    LAYER_REGULATORY: '调节层',
    LAYER_MEMORY: '免疫记忆层',
}

#: 感染分期
STAGE_NEGATIVE = 'negative'
STAGE_ACUTE = 'acute'
STAGE_LATENT = 'latent'
STAGE_IMMUNODEFICIENCY = 'immunodeficiency'
STAGE_AIDS = 'aids'
STAGE_LABELS = {
    STAGE_NEGATIVE: '阴性（免疫完整）',
    STAGE_ACUTE: '急性期（新近受损）',
    STAGE_LATENT: '潜伏期（缺口存在、无活动）',
    STAGE_IMMUNODEFICIENCY: '免疫缺陷期（多层缺失）',
    STAGE_AIDS: '免疫崩溃期（机会性感染已发生）',
}

#: 十六字诀四拍
LADDER_RETREAT = 'retreat'
LADDER_HARASS = 'harass'
LADDER_STRIKE = 'strike'
LADDER_PURSUE = 'pursue'
LADDER_LABELS = {
    LADDER_RETREAT: '敌进我退',
    LADDER_HARASS: '敌驻我扰',
    LADDER_STRIKE: '敌疲我打',
    LADDER_PURSUE: '敌退我追',
}

#: 动作大类：抚（自愈，可自动）/ 剿（清除，须人工确认）
KIND_PACIFY = 'pacify'
KIND_ERADICATE = 'eradicate'
KIND_LABELS = {KIND_PACIFY: '抚', KIND_ERADICATE: '剿'}

# ---------------------------------------------------------------- 判定阈值
INDEX_IMMUNODEFICIENCY = 75   # 免疫指数低于此值 → 免疫缺陷期
INDEX_AIDS = 40               # 低于此值 → 免疫崩溃期
CRITICAL_BROKEN_AIDS = 3      # 关键资产失效达 3 项 → 直接判崩溃（即使指数未破 40）
DEFAULT_WINDOW_HOURS = 24     # 活动证据时间窗
ERADICATION_MIN_EVIDENCE = 2  # 「剿」的最低证据条数（同一镜像被 ≥2 条告警指向）

#: 机会性感染规则：免疫缺口打开后才会出现的载荷行为（R1/R2/R3/R5/R7）
OPPORTUNISTIC_RULES = ('R1', 'R2', 'R3', 'R5', 'R7')

#: 系统目录：位于此处的镜像一律不剿（交人工研判），防「免疫系统攻击自身」
SYSTEM_PATH_PREFIXES = (
    'c:\\windows\\', 'c:\\program files\\windowsapps\\',
    '/usr/', '/bin/', '/sbin/', '/lib/', '/lib64/', '/boot/',
)

# ---------------------------------------------------------------- 数据模型
@dataclass
class Asset:
    """一项免疫资产（免疫器官 / 免疫细胞群的工程对应物）。

    目录中的实例 ``healthy=None``（未探测）；探测结果用 :meth:`with_state` 派生新实例。
    """

    id: str
    name: str
    layer: str
    weight: int
    critical: bool
    strain: str
    probe: str
    repair: str
    healthy: Optional[bool] = None
    evidence: str = ''

    def with_state(self, healthy: Optional[bool], evidence: str = '') -> Asset:
        return Asset(self.id, self.name, self.layer, self.weight, self.critical,
                     self.strain, self.probe, self.repair, healthy, evidence)

    @property
    def layer_label(self) -> str:
        return LAYER_LABELS.get(self.layer, self.layer)

    @property
    def status_label(self) -> str:
        if self.healthy is None:
            return '未探测'
        return '健康' if self.healthy else '失效'

    def to_dict(self) -> Dict[str, Any]:
        return {
            'id': self.id, 'name': self.name, 'layer': self.layer,
            'layer_label': self.layer_label, 'weight': self.weight,
            'critical': self.critical, 'strain': self.strain,
            'probe': self.probe, 'repair': self.repair,
            'healthy': self.healthy, 'status': self.status_label,
            'evidence': self.evidence,
        }


@dataclass(frozen=True)
class Strain:
    """CIV 毒株：一种「拆免疫系统」的手法，对应现有规则产生的事件证据。

    ``rules`` 是能产出该毒株证据的规则号；``patterns`` 用于**共享规则内部细分**：
    R8 一条规则同时覆盖「关实时防护 / 停安全服务 / 关防火墙」三种手法，
    只看规则号会把三者混为一谈。规则命中且文本可用时，须再命中至少一条 pattern 才算阳性；
    文本缺失（如 R17/R18 注入事件无命令行）则退回「规则号即证据」。
    """

    id: str
    name: str
    biology: str
    technique: str
    rules: Tuple[str, ...]
    layer: str
    severity: str
    note: str
    patterns: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            'id': self.id, 'name': self.name, 'biology': self.biology,
            'technique': self.technique, 'rules': list(self.rules),
            'layer': self.layer, 'layer_label': LAYER_LABELS.get(self.layer, self.layer),
            'severity': self.severity, 'note': self.note,
            'patterns': list(self.patterns),
        }


#: 免疫资产目录。权重体现「缺了它整个免疫系统会不会塌」：
#: 3 = 塌方级，2 = 明显削弱，1 = 局部影响。
IMMUNE_ASSETS: Tuple[Asset, ...] = (
    Asset('av-realtime', '实时防护（恶意软件实时监控）', LAYER_ADAPTIVE, 3, True, 'C1',
          'Defender 实时监控开关 / 第三方 AV 实时状态', 'enable-av-realtime'),
    Asset('av-signature', '特征库与云保护', LAYER_ADAPTIVE, 2, False, 'C1',
          '签名库版本与更新通道 / 云保护等级', 'refresh-av-signature'),
    Asset('sensor', '行为探针（Sysmon / auditd）', LAYER_ADAPTIVE, 3, True, 'C2',
          'Sysmon 服务状态 + 配置哈希 + 通道可写', 'restore-sensor'),
    Asset('firewall', '边界防火墙（三档 profile）', LAYER_BARRIER, 2, True, 'C4',
          '各 profile 开关与默认入站动作', 'restore-firewall'),
    Asset('audit', '审计策略（进程创建 / 登录 / 对象访问）', LAYER_REGULATORY, 2, False, 'C3',
          'auditpol 关键子类别是否被改成「无审计」', 'restore-audit'),
    Asset('log', '日志通道与留存（Security / Sysmon / PowerShell）', LAYER_MEMORY, 2, True, 'C3',
          '关键通道是否被清空 / 被禁用 / 容量被压到极小', 'restore-log'),
    Asset('recovery', '恢复能力（卷影 / 系统还原 / 备份）', LAYER_MEMORY, 2, False, 'C5',
          '卷影副本数量 / 系统保护开关 / 备份计划', 'restore-recovery'),
    Asset('integrity', '自身完整性（脚本 / 白名单 / SBOM 哈希）', LAYER_MEMORY, 3, True, 'C6',
          '本项目脚本与 immune-tolerance.json 的 Git 基线比对', 'restore-integrity'),
)

ASSET_BY_ID: Dict[str, Asset] = {a.id: a for a in IMMUNE_ASSETS}

#: CIV 毒株目录。``rules`` 指现有规则引擎里能产出该毒株证据的规则号——
#: 本模块**不新增检测规则**，只把已有告警解释成「免疫系统被拆」。
STRAINS: Tuple[Strain, ...] = (
    Strain('C1', '免疫抑制（抑制免疫应答）',
           'HIV 下调 CD4 受体表达，使免疫细胞失去识别能力',
           'T1562.001', ('R8',), LAYER_ADAPTIVE, 'high',
           '关闭实时防护、添加排除项、下调云保护：机器「看得见也不管」',
           (r'(?i)set-mppreference.*-disable',
            r'(?i)add-mppreference.*-(exclusion|disable)',
            r'(?i)disable(realtime|antispyware|behaviormonitor|scriptscan|ioavprotection)',
            r'(?i)mpcmdrun.*-removedefinitions',
            r'(?i)set-executionpolicy\s+(bypass|unrestricted)')),
    Strain('C2', '免疫细胞溶解（拆掉哨兵）',
           'HIV 直接裂解 CD4+ T 细胞，哨兵数量断崖式下降',
           'T1562.001 / T1489', ('R8', 'R17', 'R18'), LAYER_ADAPTIVE, 'high',
           '停用/删除安全服务、卸载 Sysmon、注入或挂起安全进程',
           (r'(?i)(net|sc(\.exe)?)\s+stop\s+(\w+\\)?(windefend|sense|mpssvc|sysmon)',
            r'(?i)sc(\.exe)?\s+delete\s+(\w+\\)?(windefend|sense|sysmon)',
            r'(?i)stop-service\s+.*(windefend|sense|sysmon)',
            r'(?i)sysmon(64)?(\.exe)?\s+-u\b',
            r'(?i)uninstall.{0,20}sysmon')),
    Strain('C3', '记忆抹除（清空免疫记忆）',
           'HIV 破坏淋巴结滤泡结构，抹掉记忆细胞的「档案」',
           'T1070.001 / T1562.002', ('R9',), LAYER_MEMORY, 'high',
           '清事件日志、删 USN 日志、把审计子类别改成「无审计」'),
    Strain('C4', '屏障穿孔（拆掉皮肤黏膜）',
           '黏膜破损让病原体不经免疫识别直接进入体内',
           'T1562.004', ('R8',), LAYER_BARRIER, 'medium',
           '关闭防火墙、把默认入站改为放行、批量删规则',
           (r'(?i)netsh\s+(adv)?firewall.*(state\s+off|firewallpolicy)',
            r'(?i)set-netfirewallprofile.*enabled\s+(false|0)',
            r'(?i)new-netfirewallrule.*-action\s+allow',
            r'(?i)netsh\s+advfirewall\s+firewall\s+(add|delete)\s+rule')),
    Strain('C5', '恢复力摧毁（拆掉自愈与修复）',
           'HIV 破坏骨髓造血微环境，机体失去再生修复能力',
           'T1490', ('R10',), LAYER_MEMORY, 'high',
           '删除卷影副本与备份、关闭系统还原（勒索软件标准前置）'),
    Strain('C6', '抗原伪装 / 免疫替换',
           'HIV 高变异逃避免疫识别；或让免疫系统把「自己人」当敌人',
           'T1546.012 / T1112', ('R16', 'R4'), LAYER_ADAPTIVE, 'medium',
           'IFEO 劫持安全工具、白名单投毒、伪装成合法工具改安全配置'),
)

STRAIN_BY_ID: Dict[str, Strain] = {s.id: s for s in STRAINS}

#: 规则号 → 毒株（一条规则可能对应多种手法，取第一个匹配的毒株作为主判据）
RULE_TO_STRAINS: Dict[str, List[str]] = {}
for _s in STRAINS:
    for _r in _s.rules:
        RULE_TO_STRAINS.setdefault(_r, []).append(_s.id)


# ---------------------------------------------------------------- 输入归一化
def posture_from_dict(data: Dict[str, Any]) -> List[Asset]:
    """把探测结果（``{asset_id: {healthy, evidence}}`` 或全量 JSON）还原成资产列表。

    宽容解析：未知资产忽略、缺失资产按「未探测」处理——诊断不应因为输入不全而崩。
    """
    if not isinstance(data, dict):
        return [a.with_state(None) for a in IMMUNE_ASSETS]
    assets = data.get('assets')
    raw: Dict[str, Any] = assets if isinstance(assets, dict) else data
    out: List[Asset] = []
    for spec in IMMUNE_ASSETS:
        item = raw.get(spec.id)
        if isinstance(item, Asset):
            out.append(item)
        elif isinstance(item, dict):
            healthy = item.get('healthy')
            out.append(spec.with_state(healthy, str(item.get('evidence') or '')))
        elif isinstance(item, bool):
            out.append(spec.with_state(item))
        else:
            out.append(spec.with_state(None))
    return out


def normalize_posture(posture: Optional[Iterable[Any]]) -> List[Asset]:
    """接受 Asset 列表 / dict / None，统一成「目录顺序 + 全量」的资产列表。"""
    if posture is None:
        return [a.with_state(None) for a in IMMUNE_ASSETS]
    if isinstance(posture, dict):
        return posture_from_dict(posture)
    given = {a.id: a for a in posture if isinstance(a, Asset)}
    return [given.get(spec.id, spec.with_state(None)) for spec in IMMUNE_ASSETS]


def _parse_ts(ts: str) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace('Z', '+00:00'))
    except ValueError:
        return None
    if dt.tzinfo is None:  # 无时区视为本地时间，与写入端保持一致
        dt = dt.astimezone()
    return dt


def _in_window(alert: Alert, since: Optional[datetime], until: datetime) -> bool:
    """时间窗判定：时间戳无法解析时**计入窗口**（宁可多看一眼，不可漏看）。"""
    ts = _parse_ts(alert.ts)
    if ts is None:
        return True
    if since is not None and ts < since:
        return False
    return ts <= until


def _basename(path: str) -> str:
    return (path or '').replace('\\', '/').split('/')[-1]


#: 目标路径里出现这些字符一律拒绝自动处置：命令串由路径拼接而成，引号/换行会改写命令语义。
UNSAFE_TARGET_CHARS = ('"', "'", '`', '\r', '\n', '|', '&', ';', '>', '<')


def is_safe_target(path: str) -> bool:
    """目标路径是否可直接拼进命令行（防「用文件名做命令注入」）。"""
    p = path or ''
    if not p.strip():
        return False
    return not any(c in p for c in UNSAFE_TARGET_CHARS)


def _looks_windows(path: str) -> bool:
    p = path or ''
    return (len(p) > 2 and p[1] == ':') or '\\' in p

# ---------------------------------------------------------------- 持久化目标提取（受控根除）
# 只允许清理以下持久化位置；其余（系统关键键、任意路径）一律拒绝并记录原因。
PERSIST_REGISTRY_ROOT_RE = re.compile(r'(?i)^(HKCU|HKEY_CURRENT_USER|HKLM|HKEY_LOCAL_MACHINE)(\\|$)')
PERSIST_REGISTRY_ALLOWED_RE = re.compile(
    r'(?i)(\\(CurrentVersion\\Run(Once)?|Image File Execution Options|Winlogon)(\\|$))')
PERSIST_TASK_TN_RE = re.compile(r'(?i)/tn\s+"?([^"\s]+)"?')
PERSIST_TASK_REGISTER_RE = re.compile(r'(?i)-taskname\s+"?([^"\s]+)"?')
PERSIST_TASK_NAME_RE = re.compile(r'^[A-Za-z0-9_.\\ -]+$')
PERSIST_TASK_FORBIDDEN_RE = re.compile(r'(?i)^\\?(?:microsoft\\windows\\|microsoft\\windows\\)')
PERSIST_SERVICE_CMD_RE = re.compile(
    r'(?i)\b(?:sc(?:\.exe)?\s+(?:stop|delete)|net\s+stop|stop-service(?:\.exe)?(?:\s+-name)?)\s+"?([A-Za-z0-9_.-]+)"?')
PERSIST_SERVICE_NAME_RE = re.compile(r'^[A-Za-z0-9_.-]+$')
PERSIST_FORBIDDEN_SERVICES = frozenset({
    'windefend', 'sense', 'mpssvc', 'sysmon', 'sysmon64', 'eventlog',
    'wuauserv', 'bfe', 'dnscache', 'lanmanserver', 'lanmanworkstation',
    'rpcss', 'dcomlaunch', 'plugplay', 'profilesvc', 'securityhealthservice',
})
PERSIST_UNSAFE_CHARS = ('*', '?', '"', "'", '`', '\r', '\n', '|', '&', ';', '>', '<', '\t')
PERSIST_KINDS = ('registry', 'task', 'service')


def _as_alert(raw: Any) -> Optional[Alert]:
    if isinstance(raw, Alert):
        return raw
    try:
        return Alert.from_dict(raw)
    except Exception:
        return None


def _persist_usable(value: str, max_len: int = 300) -> Tuple[bool, str]:
    text = (value or '').strip()
    if not text:
        return False, '目标为空'
    if len(text) > max_len:
        return False, '目标过长（>%d）' % max_len
    if text != text.strip():
        return False, '目标含首尾空白'
    if any(c in text for c in PERSIST_UNSAFE_CHARS):
        return False, '目标含引号/通配符/换行/管道等危险字符'
    return True, ''


def _persist_registry_target(alert: Alert) -> Tuple[Optional[Dict[str, Any]], str]:
    key = (alert.target or '').strip()
    if not key:
        cmd = alert.cmdline or ''
        m = re.search(r'(?i)\breg(?:\.exe)?\s+add\s+"?([^"\s]+)"?', cmd)
        key = m.group(1) if m else ''
    ok, why = _persist_usable(key)
    if not ok:
        return None, why
    if not PERSIST_REGISTRY_ROOT_RE.search(key):
        return None, '注册表根不是 HKCU/HKLM'
    if not PERSIST_REGISTRY_ALLOWED_RE.search(key):
        return None, '注册表键不在允许的持久化位置（Run/RunOnce/IFEO/Winlogon）'
    return {'kind': 'registry', 'name': key, 'path': key}, ''


def _persist_task_target(alert: Alert) -> Tuple[Optional[Dict[str, Any]], str]:
    cmd = alert.cmdline or ''
    # 防“截断式”解析：/tn "Bad"Task” 会被正则截成 Bad；任务名里出现 * ? " 一律拒绝
    seg = re.search(r'(?i)/tn\s+("[^"]*"|\S+)', cmd)
    if seg:
        raw = seg.group(1)
        if any(c in raw for c in ('*', '?', '"')):
            return None, '计划任务名含通配符/引号/截断字符'
    m = PERSIST_TASK_TN_RE.search(cmd) or PERSIST_TASK_REGISTER_RE.search(cmd)
    name = ''
    if m:
        name = m.group(1).strip()
    elif alert.target:
        name = str(alert.target).strip()
    ok, why = _persist_usable(name)
    if not ok:
        return None, why
    if not PERSIST_TASK_NAME_RE.match(name) or '..' in name:
        return None, '计划任务名含非法字符/路径穿越'
    if PERSIST_TASK_FORBIDDEN_RE.search(name):
        return None, '计划任务位于系统保留目录（Microsoft\\Windows）'
    return {'kind': 'task', 'name': name, 'path': name}, ''


def _persist_service_target(alert: Alert) -> Tuple[Optional[Dict[str, Any]], str]:
    cmd = alert.cmdline or ''
    m = PERSIST_SERVICE_CMD_RE.search(cmd)
    name = (m.group(1).strip() if m else '')
    ok, why = _persist_usable(name)
    if not ok:
        return None, why
    if not PERSIST_SERVICE_NAME_RE.match(name):
        return None, '服务名含非法字符'
    if name.lower() in PERSIST_FORBIDDEN_SERVICES:
        return None, '服务属于系统关键服务，拒绝自动删除'
    return {'kind': 'service', 'name': name, 'path': name}, ''


def extract_persistence_targets(
        alerts: Iterable[Any],
        rejected: Optional[List[Dict[str, str]]] = None) -> List[Dict[str, Any]]:
    # 从告警中提取“可安全根除”的持久化目标（只读纯函数，不执行任何系统操作）。
    #
    # 支持：
    #   · R16：target 中的注册表键（仅 HKCU/HKLM 的 Run/RunOnce/IFEO/Winlogon）；
    #   · R4：命令行里的 /tn <name> / Register-ScheduledTask -TaskName <name>；
    #   · R8：命令行里的 sc stop|delete <name> / net stop <name> / Stop-Service <name>。
    #
    # 白名单模式之外的目标不会返回；若传入 rejected 列表，会把 {kind, value, reason}
    # 追加进去（供调用方审计“为什么没删”）。返回项结构：
    # {kind, name, path, evidence: [{rule, ts, image}], hits}
    groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
    order: List[Tuple[str, str]] = []

    def reject(kind: str, value: str, reason: str) -> None:
        if rejected is not None:
            rejected.append({'kind': kind, 'value': value, 'reason': reason})

    for raw in (alerts or []):
        alert = _as_alert(raw)
        if alert is None:
            reject('unknown', '', '无法解析的告警对象')
            continue
        rule = (alert.rule or '').upper()
        if rule == 'R16':
            parsed, why = _persist_registry_target(alert)
        elif rule == 'R4':
            parsed, why = _persist_task_target(alert)
        elif rule == 'R8':
            parsed, why = _persist_service_target(alert)
        else:
            continue
        if parsed is None:
            reject({'R16': 'registry', 'R4': 'task', 'R8': 'service'}[rule],
                   str(alert.target or alert.cmdline or '')[:120], why)
            continue
        key = (parsed['kind'], parsed['path'])
        if key not in groups:
            groups[key] = {**parsed, 'evidence': [], 'hits': 0}
            order.append(key)
        groups[key]['evidence'].append({
            'rule': alert.rule,
            'ts': alert.ts,
            'image': alert.image,
        })
        groups[key]['hits'] += 1

    return [groups[k] for k in order]




def _is_system_path(path: str) -> bool:
    """目标是否位于系统目录（是 → 只抚不剿，防「免疫系统攻击自身组织」）。"""
    p = (path or '').strip()
    if not p:
        return False
    if _looks_windows(p):
        norm = p.lower().replace('/', '\\')
        for pre in SYSTEM_PATH_PREFIXES:
            if ':' in pre or '\\' in pre:
                if norm.startswith(pre.replace('/', '\\').lower()):
                    return True
        return False
    norm = p.lower()
    return any(norm.startswith(pre) for pre in SYSTEM_PATH_PREFIXES if pre.startswith('/'))


def strain_ids_for_rule(rule: str) -> List[str]:
    """仅按规则号推断毒株（不做文本细分，用于粗粒度统计）。"""
    return list(RULE_TO_STRAINS.get((rule or '').upper(), ()))


def _alert_text(alert: Alert) -> str:
    return ' '.join(x for x in (alert.cmdline or '', alert.target or '', alert.detail or '') if x)


def strain_ids_for_alert(alert: Alert) -> List[str]:
    """按「规则号 + 命令行/目标特征」推断毒株，避免共享规则串味。

    文本缺失时退回规则号（注入类事件 R17/R18 没有命令行，不能因此漏判）。
    """
    text = _alert_text(alert)
    out: List[str] = []
    for sid in strain_ids_for_rule(alert.rule):
        strain = STRAIN_BY_ID.get(sid)
        if strain is None:
            continue
        if not strain.patterns or not text:
            out.append(sid)
            continue
        if any(re.search(p, text) for p in strain.patterns):
            out.append(sid)
    return out


# ---------------------------------------------------------------- 诊断
@dataclass
class Evidence:
    """窗口内的一条证据：谁（镜像）用什么规则，指向哪个毒株。"""

    ts: str
    rule: str
    rule_name: str
    level: str
    image: str
    target: str = ''
    strains: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            'ts': self.ts, 'rule': self.rule, 'rule_name': self.rule_name,
            'level': self.level, 'image': self.image, 'target': self.target,
            'strains': list(self.strains),
        }


@dataclass
class Diagnosis:
    """诊断结果：免疫指数 + 分期 + 毒株 + 证据。"""

    stage: str = STAGE_NEGATIVE
    index: int = 100
    cd4: int = 0
    weight_total: int = 0
    assets: List[Asset] = field(default_factory=list)
    broken: List[str] = field(default_factory=list)
    unknown: List[str] = field(default_factory=list)
    critical_broken: int = 0
    strains: List[str] = field(default_factory=list)        # 有活动证据的毒株
    silent_strains: List[str] = field(default_factory=list)  # 仅姿态缺口推断
    viral_load: int = 0
    opportunistic: List[Dict[str, str]] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    window_hours: int = DEFAULT_WINDOW_HOURS
    as_of: str = ''
    notes: List[str] = field(default_factory=list)
    schema: str = SCHEMA_DIAGNOSIS

    @property
    def stage_label(self) -> str:
        return STAGE_LABELS.get(self.stage, self.stage)

    @property
    def infected(self) -> bool:
        return self.stage != STAGE_NEGATIVE

    @property
    def cd4_percent(self) -> int:
        return round(100.0 * self.cd4 / self.weight_total) if self.weight_total else 0

    def asset(self, asset_id: str) -> Optional[Asset]:
        for a in self.assets:
            if a.id == asset_id:
                return a
        return None

    def to_dict(self) -> Dict[str, Any]:
        return {
            'schema': self.schema, 'stage': self.stage, 'stage_label': self.stage_label,
            'index': self.index, 'cd4': self.cd4, 'cd4_percent': self.cd4_percent,
            'weight_total': self.weight_total,
            'critical_broken': self.critical_broken,
            'broken': list(self.broken), 'unknown': list(self.unknown),
            'strains': list(self.strains), 'silent_strains': list(self.silent_strains),
            'viral_load': self.viral_load, 'opportunistic': list(self.opportunistic),
            'window_hours': self.window_hours, 'as_of': self.as_of,
            'notes': list(self.notes),
            'assets': [a.to_dict() for a in self.assets],
            'evidence': [e.to_dict() for e in self.evidence],
        }


def diagnose(posture: Optional[Iterable[Any]] = None,
             alerts: Optional[Iterable[Any]] = None,
             now: Optional[datetime] = None,
             window_hours: int = DEFAULT_WINDOW_HOURS) -> Diagnosis:
    """免疫诊断：吃「资产姿态 + 近期告警」，出「分期 + 毒株 + 证据」。

    判定顺序（全部显式，便于复核与回归）：

    1. 无缺口、无毒株 → 阴性；
    2. 指数 < 40 或关键资产失效 ≥ 3 项 → 免疫崩溃期；
    3. 指数 < 75 → 免疫缺陷期；
    4. 窗口内有活动证据 → 急性期；否则 → 潜伏期。
    """
    now = now or datetime.now().astimezone()
    since = now - timedelta(hours=max(1, int(window_hours)))
    assets = normalize_posture(posture)

    broken = [a for a in assets if a.healthy is False]
    unknown = [a for a in assets if a.healthy is None]
    weight_total = sum(a.weight for a in assets)
    healthy_weight = sum(a.weight for a in assets if a.healthy is not False)
    index = round(100.0 * healthy_weight / weight_total) if weight_total else 0
    critical_broken = sum(1 for a in broken if a.critical)

    evidence: List[Evidence] = []
    opportunistic: List[Dict[str, str]] = []
    for raw in (alerts or []):
        alert = raw if isinstance(raw, Alert) else Alert.from_dict(raw)
        if not _in_window(alert, since, now):
            continue
        ids = tuple(strain_ids_for_alert(alert))
        evidence.append(Evidence(ts=alert.ts, rule=alert.rule, rule_name=alert.rule_name,
                                 level=alert.level, image=alert.image,
                                 target=alert.target, strains=ids))
        if alert.rule in OPPORTUNISTIC_RULES:
            opportunistic.append({'image': alert.image, 'rule': alert.rule,
                                  'level': alert.level})

    active = sorted({sid for e in evidence for sid in e.strains})
    silent = sorted({a.strain for a in broken if a.strain and a.strain not in active})

    notes: List[str] = []
    if unknown:
        notes.append('%d 项免疫资产未探测（不计入缺口，但结论精度下降）：%s'
                     % (len(unknown), ', '.join(a.id for a in unknown)))
    if critical_broken:
        notes.append('关键免疫资产失效 %d 项：%s'
                     % (critical_broken, ', '.join(a.name for a in broken if a.critical)))

    # ---- 分期 ----
    if not broken and not active:
        stage = STAGE_NEGATIVE
    elif index < INDEX_AIDS or critical_broken >= CRITICAL_BROKEN_AIDS:
        stage = STAGE_AIDS
    elif index < INDEX_IMMUNODEFICIENCY:
        stage = STAGE_IMMUNODEFICIENCY
    elif evidence:
        stage = STAGE_ACUTE
    else:
        stage = STAGE_LATENT

    if stage == STAGE_AIDS and not opportunistic:
        notes.append('已达崩溃期判定线，但窗口内未观察到机会性感染行为（可能尚未投放载荷）')

    return Diagnosis(
        stage=stage, index=index, cd4=healthy_weight, weight_total=weight_total,
        assets=assets, broken=[a.id for a in broken],
        unknown=[a.id for a in unknown], critical_broken=critical_broken,
        strains=active, silent_strains=silent, viral_load=len(evidence),
        opportunistic=opportunistic, evidence=evidence,
        window_hours=window_hours, as_of=now.isoformat(timespec='seconds'),
        notes=notes,
    )


# ---------------------------------------------------------------- 处置计划
@dataclass
class Action:
    """一条处置动作。``key`` 是跨平台动作标识，由适配器翻译成具体命令。"""

    kind: str
    ladder: str
    key: str
    reason: str
    asset_id: str = ''
    strain_id: str = ''
    target: str = ''
    destructive: bool = False

    @property
    def kind_label(self) -> str:
        return KIND_LABELS.get(self.kind, self.kind)

    @property
    def ladder_label(self) -> str:
        return LADDER_LABELS.get(self.ladder, self.ladder)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'kind': self.kind, 'kind_label': self.kind_label,
            'ladder': self.ladder, 'ladder_label': self.ladder_label,
            'key': self.key, 'reason': self.reason, 'asset_id': self.asset_id,
            'strain_id': self.strain_id, 'target': self.target,
            'destructive': self.destructive,
        }


@dataclass
class Plan:
    """处置计划：抚在前、剿在后；未剿目标必须留下原因（可审查）。"""

    stage: str = STAGE_NEGATIVE
    index: int = 100
    rounds: int = 0
    pacify: List[Action] = field(default_factory=list)
    eradicate: List[Action] = field(default_factory=list)
    blocked: List[Dict[str, str]] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    schema: str = SCHEMA_PLAN

    @property
    def stage_label(self) -> str:
        return STAGE_LABELS.get(self.stage, self.stage)

    @property
    def has_eradication(self) -> bool:
        return any(a.destructive for a in self.eradicate)

    @property
    def destructive_count(self) -> int:
        return sum(1 for a in self.eradicate if a.destructive)

    def to_dict(self) -> Dict[str, Any]:
        return {
            'schema': self.schema, 'stage': self.stage, 'stage_label': self.stage_label,
            'index': self.index, 'rounds': self.rounds,
            'pacify': [a.to_dict() for a in self.pacify],
            'eradicate': [a.to_dict() for a in self.eradicate],
            'blocked': list(self.blocked), 'notes': list(self.notes),
            'destructive_count': self.destructive_count,
        }

    def render(self) -> str:
        """中文摘要：抚在前（主）、剿在后（柱），每项带理由。"""
        lines = ['诊断：%s · 免疫指数 %d/100 · 已抚 %d 轮'
                 % (self.stage_label, self.index, self.rounds)]
        if self.pacify:
            lines.append('')
            lines.append('【抚｜以抚为主】%d 项（修复自身免疫，可自动执行）' % len(self.pacify))
            for i, a in enumerate(self.pacify, 1):
                tag = '%s/%s' % (a.ladder_label, '修复' if a.key.startswith('repair:') else '扰动')
                tgt = (' → ' + a.target) if a.target else ''
                lines.append('  %d. [%s] %s%s　（%s）' % (i, tag, a.key, tgt, a.reason))
        if self.eradicate:
            lines.append('')
            lines.append('【剿｜以剿为柱】%d 项（破坏性 %d 项，须人工确认）'
                         % (len(self.eradicate), self.destructive_count))
            for i, a in enumerate(self.eradicate, 1):
                lines.append('  %d. [%s] %s　（%s）'
                             % (i, a.ladder_label, a.key, a.reason))
        if self.blocked:
            lines.append('')
            lines.append('【不剿｜证据不足或越界】%d 项' % len(self.blocked))
            for b in self.blocked:
                lines.append('  · %s：%s' % (b.get('target') or '-', b.get('reason')))
        if self.notes:
            lines.append('')
            for n in self.notes:
                lines.append('※ ' + n)
        return '\n'.join(lines)


def eradication_verdict(image: str, hits: int,
                        rounds: int = 0, tolerance: Any = None) -> Tuple[bool, str]:
    """「剿」的四条门槛，全部通过才返回 ``(True, '')``。

    这是「以剿为柱」在代码里的落点——任何一条不成立，就只能抚，不能剿：

    1. **先抚后剿**：至少执行过一轮抚（``rounds >= 1``）；
    2. **毒株明确**：该镜像在窗口内被 ≥ ``ERADICATION_MIN_EVIDENCE`` 条告警指向；
    3. **安全闸**：免疫耐受白名单必须健康（缺失/损坏一律 fail-closed）；
    4. **不伤自身**：目标非禁区、非系统目录（防「免疫系统攻击自身组织」）。
    """
    if rounds < 1:
        return False, '先抚后剿：尚未执行过抚（rounds=0），本轮只抚不剿'
    if hits < ERADICATION_MIN_EVIDENCE:
        return False, '证据不足：窗口内仅 %d 条告警（阈值 %d），先抚后观' % (
            hits, ERADICATION_MIN_EVIDENCE)
    if not is_safe_target(image):
        return False, '目标路径含引号/换行/管道等可疑字符：拒绝自动处置（防命令注入），交人工研判'
    if tolerance is None:
        return False, '白名单未加载：fail-closed，拒绝剿'
    if getattr(tolerance, 'status', 'missing') != 'ok':
        return False, '白名单不可信（status=%s）：fail-closed，拒绝剿' % getattr(
            tolerance, 'status', 'missing')
    name = _basename(image)
    if is_forbidden(tolerance, process_name=name, path=image):
        return False, '目标属禁区（系统关键进程）：仅抚，交人工研判'
    if _is_system_path(image):
        return False, '目标位于系统目录：仅抚，交人工研判'
    return True, ''


def plan(diag: Diagnosis, tolerance: Any = None, rounds: int = 0) -> Plan:
    """把诊断转成「抚 + 剿」计划。

    ``rounds`` 是已经执行过的抚的轮数（由执行端持久化，见
    ``computer/Invoke-CIVResponse.ps1`` 的 ``-StatePath``）。
    """
    pacify: List[Action] = []
    eradicate: List[Action] = []
    blocked: List[Dict[str, str]] = []
    notes: List[str] = []

    # ---- 抚 ①：修复失效的免疫资产（关键资产先修 = 敌进我退）----
    broken = sorted((a for a in diag.assets if a.healthy is False),
                    key=lambda a: (not a.critical, -a.weight, a.id))
    for a in broken:
        pacify.append(Action(
            kind=KIND_PACIFY,
            ladder=LADDER_RETREAT if a.critical else LADDER_HARASS,
            key='repair:' + a.id, asset_id=a.id,
            reason='%s不可用（%s）：先修自身免疫' % (a.name, a.evidence or '无探测细节')))

    # ---- 抚 ②：对活动毒株做扰动与固化证据（敌驻我扰）----
    for sid in diag.strains:
        strain = STRAIN_BY_ID.get(sid)
        if not strain:
            continue
        pacify.append(Action(
            kind=KIND_PACIFY, ladder=LADDER_HARASS, key='contain:' + sid,
            strain_id=sid,
            reason='%s：%s' % (strain.name, strain.note)))

    # ---- 抚 ③：机会性感染先冻结，不硬杀（敌进我退）----
    seen_images = set()
    for item in diag.opportunistic:
        image = item.get('image') or ''
        key = image.lower()
        if not image or key in seen_images:
            continue
        seen_images.add(key)
        if not is_safe_target(image):
            blocked.append({'target': image, 'hits': '',
                            'reason': '目标路径含可疑字符：拒绝自动处置（防命令注入），交人工研判'})
            continue
        pacify.append(Action(
            kind=KIND_PACIFY, ladder=LADDER_RETREAT, key='freeze:' + image,
            target=image,
            reason='机会性感染（%s）：免疫缺口打开后进场，先冻结取证' % item.get('rule')))

    # ---- 剿：逐目标过四道门槛（以剿为柱）----
    by_image: Dict[str, List[Evidence]] = {}
    for ev in diag.evidence:
        if not ev.image:
            continue
        by_image.setdefault(ev.image, []).append(ev)

    for image, evs in sorted(by_image.items()):
        hits = len(evs)
        ok, why = eradication_verdict(image, hits, rounds=rounds, tolerance=tolerance)
        if not ok:
            blocked.append({'target': image, 'hits': str(hits), 'reason': why})
            continue
        rules = sorted({e.rule for e in evs})
        eradicate.append(Action(
            kind=KIND_ERADICATE, ladder=LADDER_STRIKE, key='strike:' + image,
            target=image, destructive=True,
            reason='%s 条证据（%s）且已完成 %d 轮抚：清除持久化 + 隔离载荷'
                   % (hits, '/'.join(rules), rounds)))
        eradicate.append(Action(
            kind=KIND_ERADICATE, ladder=LADDER_PURSUE, key='pursue:' + image,
            target=image,
            reason='剿后追击：残留扫描 + 哈希入记忆库（防复发）'))

    # ---- 说明 ----
    if rounds < 1 and diag.infected:
        notes.append('先抚后剿：本轮不生成任何「剿」动作。抚执行完毕并以 -Record 记账后，'
                     '下一轮才允许剿。')
    if not diag.infected:
        notes.append('免疫系统完整：无需处置，维持诱饵轮换与基线比对。')
    if diag.stage == STAGE_LATENT:
        notes.append('潜伏期：缺口存在但无活动证据 —— 按「敌驻我扰」处理，只扰不剿。')
    if blocked and rounds >= 1:
        notes.append('以剿为柱：%d 个目标未达剿的门槛，已退回抚（理由见「不剿」）。'
                     % len(blocked))
    if any(a.critical for a in broken) and diag.opportunistic:
        notes.append('存在机会性感染且关键资产失效：优先修 av-realtime / sensor / log，'
                     '恢复「看得见」比「抓得到」更急。')

    return Plan(stage=diag.stage, index=diag.index, rounds=rounds,
                pacify=pacify, eradicate=eradicate, blocked=blocked, notes=notes)


def memory_record(diag: Diagnosis, aplan: Plan, host: str = '',
                  operator: str = '') -> Dict[str, Any]:
    """免疫记忆条目（疫苗）：剿过什么、凭什么、修复了什么，写进 Git 可审计。

    只记录判定与动作标识，不记录文件内容——避免把恶意样本「存进记忆」。
    """
    return {
        'schema': SCHEMA_MEMORY,
        'ts': diag.as_of,
        'host': host,
        'operator': operator,
        'stage': diag.stage,
        'index': diag.index,
        'broken': list(diag.broken),
        'strains': list(diag.strains),
        'rounds': aplan.rounds,
        'pacified': [a.key for a in aplan.pacify],
        'eradicated': [{'key': a.key, 'target': a.target, 'reason': a.reason}
                       for a in aplan.eradicate if a.destructive],
        'blocked': list(aplan.blocked),
        'note': '免疫记忆：同类迹象再次出现时按「二次应答」直接升级处置级别',
    }


def summary(diag: Diagnosis) -> str:
    """诊断摘要（控制台/日志用，一行一项）。"""
    lines = [
        '免疫指数 %d/100（CD4 等效 %d/%d，%d%%）' % (
            diag.index, diag.cd4, diag.weight_total, diag.cd4_percent),
        '分期：%s' % diag.stage_label,
        '缺口：%s' % ('、'.join(diag.broken) if diag.broken else '无'),
        '毒株：%s' % ('、'.join('%s %s' % (sid, STRAIN_BY_ID[sid].name)
                               for sid in diag.strains if sid in STRAIN_BY_ID) or '无'),
        '病毒载量：窗口 %dh 内 %d 条证据；机会性感染 %d 起' % (
            diag.window_hours, diag.viral_load, len(diag.opportunistic)),
    ]
    if diag.silent_strains:
        lines.append('静默毒株（仅姿态缺口）：%s' % '、'.join(diag.silent_strains))
    return '\n'.join(lines)
