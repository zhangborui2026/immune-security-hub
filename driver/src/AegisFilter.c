// AegisFilter.c —— Aegis-Immune 内核微过滤驱动（阶段三 M2 骨架）
//
// 目标（对应 PRR 阶段三 DoD 的前三项）：
//   1) minifilter 文件过滤：在 CreateFile 路径上做策略判定，实现「事前阻断」而非事后挂起
//   2) 进程内核回调：PsSetCreateProcessNotifyRoutineEx 捕获进程创建（含命令行不可见时的策略）
//   3) 用户态通信：通过 FilterCommunicationPort 上报事件、下策略（见 AegisComm.h）
//
// 设计约束：
//   · 策略由用户态下发（Aegis 侧 Sysmon 规则 → 策略），驱动自身不做启发式判断，避免内核态逻辑膨胀
//   · 内核态不分配非分页池以外的内存、不做文件 I/O、不引用用户态指针（除缓冲 IOCTL 外）
//   · 一切拦截动作可观测：blocked 计数 + 事件上报
//
// ⚠️ 状态：**未编译、未签名、未安装**。本机无 Visual Studio / WDK / 代码签名证书。
//    构建与签名流程见 ../README.md 与 ../build.ps1。

#include <fltKernel.h>
#include <dontuse.h>
#include <suppress.h>
#include "AegisComm.h"

#pragma prefast(disable:__WARNING_ENCODE_MEMBER_FUNCTION_POINTER, "kernel callbacks")

// ------------------------------------------------------------------ 全局
static PFLT_FILTER           g_Filter = NULL;
static PFLT_PORT             g_ServerPort = NULL;
static PFLT_PORT             g_ClientPort = NULL;
static AEGIS_POLICY          g_Policy;
static AEGIS_STATS           g_Stats;
static FAST_MUTEX            g_Lock;
static BOOLEAN               g_ProcessNotifyRegistered = FALSE;

// ------------------------------------------------------------------ 工具
static VOID
AegisLock(VOID)   { ExAcquireFastMutex(&g_Lock); }
static VOID
AegisUnlock(VOID) { ExReleaseFastMutex(&g_Lock); }

// 归一化：把 UNICODE_STRING 转小写到固定缓冲（截断保护）
static VOID
AegisNormalizePath(
    _In_  PCUNICODE_STRING Source,
    _Out_writes_(CCH) PWCHAR Dest,
    _In_  ULONG Cch)
{
    ULONG i;
    if (Dest == NULL || Cch == 0) { return; }
    RtlZeroMemory(Dest, Cch * sizeof(WCHAR));
    if (Source == NULL || Source->Buffer == NULL) { return; }

    ULONG copy = min(Source->Length / sizeof(WCHAR), Cch - 1);
    for (i = 0; i < copy; i++) {
        WCHAR ch = Source->Buffer[i];
        Dest[i] = (ch >= L'A' && ch <= L'Z') ? (WCHAR)(ch + 32) : ch;
    }
}

// 后缀匹配（文件扩展名）
static BOOLEAN
AegisHasExtension(_In_ PCUNICODE_STRING Path, _In_ PCWSTR Ext)
{
    UNICODE_STRING ext;
    RtlInitUnicodeString(&ext, Ext);
    return Path != NULL && Path->Length > ext.Length &&
           RtlCompareUnicodeString(&ext, &(UNICODE_STRING){
               (USHORT)ext.Length,
               (USHORT)(ext.Length + sizeof(WCHAR)),
               Path->Buffer + (Path->Length - ext.Length) / sizeof(WCHAR) - 1
           }, TRUE) == 0;
}

// 按策略判定（返回 AEGIS_ACTION）
static ULONG
AegisEvaluatePath(_In_ PCUNICODE_STRING Path)
{
    WCHAR norm[260];
    ULONG i, action = AegisActionAllow;

    AegisNormalizePath(Path, norm, ARRAYSIZE(norm));

    AegisLock();
    for (i = 0; i < g_Policy.RuleCount && i < ARRAYSIZE(g_Policy.Rules); i++) {
        if (wcsstr(norm, g_Policy.Rules[i].PathPrefix) != NULL) {
            if (g_Policy.Rules[i].Action > action) { action = g_Policy.Rules[i].Action; }
        }
    }
    AegisUnlock();
    return action;
}

// 上报事件（无客户端时静默丢弃，绝不阻塞）
static VOID
AegisSendEvent(_In_ ULONG Type, _In_ ULONG Pid, _In_ ULONG ParentPid, _In_opt_ PCUNICODE_STRING Image, _In_opt_ PCWSTR Detail)
{
    AEGIS_EVENT evt;
    if (g_ClientPort == NULL) { return; }

    RtlZeroMemory(&evt, sizeof(evt));
    evt.Type = Type;
    evt.ProcessId = Pid;
    evt.ParentProcessId = ParentPid;
    KeQuerySystemTimePrecise(&evt.TimeStamp);
    if (Image) { AegisNormalizePath(Image, evt.ImagePath, ARRAYSIZE(evt.ImagePath)); }
    if (Detail) { wcsncpy_s(evt.Detail, ARRAYSIZE(evt.Detail), Detail, _TRUNCATE); }

    FltSendMessage(g_Filter, &g_ClientPort, &evt, sizeof(evt), NULL, NULL, NULL);
    InterlockedIncrement((volatile LONG*)&g_Stats.EventsSent);
}

// ------------------------------------------------------------------ 文件过滤：CreateFile 前置
FLT_PREOP_CALLBACK_STATUS
AegisPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;
    ULONG action;

    // 只处理「打开/创建可执行文件或脚本」的请求
    if (Data->Iopb->MajorFunction != IRP_MJ_CREATE) { return FLT_PREOP_SUCCESS_NO_CALLBACK; }
    if (!(Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess &
          (FILE_EXECUTE | FILE_READ_DATA | FILE_WRITE_DATA))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(status)) { return FLT_PREOP_SUCCESS_NO_CALLBACK; }

    FltParseFileNameInformation(nameInfo);

    // 只关心可执行/脚本类扩展（策略面收窄，降低 I/O 路径开销）
    if (!AegisHasExtension(&nameInfo->Name, L".exe") &&
        !AegisHasExtension(&nameInfo->Name, L".dll") &&
        !AegisHasExtension(&nameInfo->Name, L".ps1") &&
        !AegisHasExtension(&nameInfo->Name, L".scr") &&
        !AegisHasExtension(&nameInfo->Name, L".hta")) {
        FltReleaseFileNameInformation(nameInfo);
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    action = AegisEvaluatePath(&nameInfo->Name);

    if (action == AegisActionBlock) {
        AegisSendEvent(AegisEventFileBlock,
                       (ULONG)PsGetCurrentProcessId(), 0, &nameInfo->Name, L"blocked by policy");
        InterlockedIncrement((volatile LONG*)&g_Stats.BlocksApplied);
        FltReleaseFileNameInformation(nameInfo);

        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;      // ← 事前阻断：文件根本打不开
    }

    if (action == AegisActionAlert) {
        AegisSendEvent(AegisEventFileBlock,
                       (ULONG)PsGetCurrentProcessId(), 0, &nameInfo->Name, L"alert only");
    }

    FltReleaseFileNameInformation(nameInfo);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

// ------------------------------------------------------------------ 进程内核回调
VOID
AegisProcessNotify(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _In_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UNREFERENCED_PARAMETER(Process);
    if (CreateInfo == NULL) { return; }   // 进程退出，忽略

    AegisSendEvent(AegisEventProcessCreate,
                   (ULONG)(ULONG_PTR)ProcessId,
                   (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId,
                   CreateInfo->ImageFileName,
                   L"kernel process notify");
}

// ------------------------------------------------------------------ 通信端口
NTSTATUS
AegisConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID* ConnectionPortCookie)
{
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    UNREFERENCED_PARAMETER(ConnectionPortCookie);

    if (g_ClientPort != NULL) { return STATUS_CONNECTION_COUNT_LIMIT; }  // 单客户端
    g_ClientPort = ClientPort;
    return STATUS_SUCCESS;
}

VOID
AegisDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    if (g_ClientPort) { FltCloseClientPort(g_Filter, &g_ClientPort); g_ClientPort = NULL; }
}

NTSTATUS
AegisMessage(
    _In_opt_ PVOID PortCookie,
    _In_opt_ PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_opt_ PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength)
{
    UNREFERENCED_PARAMETER(PortCookie);
    *ReturnOutputBufferLength = 0;
    if (InputBuffer == NULL) { return STATUS_INVALID_PARAMETER; }

    // 简化骨架：用户态消息体首字段为命令码（1=下发策略，2=取统计）
    ULONG cmd = *(PULONG)InputBuffer;

    if (cmd == 1 && InputBufferLength >= sizeof(AEGIS_POLICY) && OutputBufferLength == 0) {
        AegisLock();
        RtlCopyMemory(&g_Policy, InputBuffer, sizeof(AEGIS_POLICY));
        if (g_Policy.RuleCount > ARRAYSIZE(g_Policy.Rules)) { g_Policy.RuleCount = ARRAYSIZE(g_Policy.Rules); }
        g_Stats.RulesLoaded = g_Policy.RuleCount;
        AegisUnlock();
        return STATUS_SUCCESS;
    }

    if (cmd == 2 && OutputBuffer != NULL && OutputBufferLength >= sizeof(AEGIS_STATS)) {
        RtlCopyMemory(OutputBuffer, &g_Stats, sizeof(AEGIS_STATS));
        *ReturnOutputBufferLength = sizeof(AEGIS_STATS);
        return STATUS_SUCCESS;
    }

    return STATUS_INVALID_PARAMETER;
}

// ------------------------------------------------------------------ 注册与入口
static const FLT_OPERATION_REGISTRATION g_Callbacks[] = {
    { IRP_MJ_CREATE, 0, AegisPreCreate, NULL },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION g_FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,                          // Flags
    NULL,                       // Contexts
    g_Callbacks,                // Operation callbacks
    NULL,                       // Unload（用 FltRegisterFilter 的 MiniFilterUnload）
    NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

NTSTATUS
DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName;
    PSECURITY_DESCRIPTOR sd = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    ExInitializeFastMutex(&g_Lock);
    RtlZeroMemory(&g_Policy, sizeof(g_Policy));
    RtlZeroMemory(&g_Stats, sizeof(g_Stats));
    g_Policy.Version = AEGIS_DRIVER_VERSION;

    status = FltRegisterFilter(DriverObject, &g_FilterRegistration, &g_Filter);
    if (!NT_SUCCESS(status)) { return status; }

    // 进程创建回调（内核级可见性）
    status = PsSetCreateProcessNotifyRoutineEx((PCREATE_PROCESS_NOTIFY_ROUTINE_EX)AegisProcessNotify, FALSE);
    if (NT_SUCCESS(status)) { g_ProcessNotifyRegistered = TRUE; }

    // 通信端口
    RtlInitUnicodeString(&portName, AEGIS_PORT_NAME);
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        InitializeObjectAttributes(&oa, &portName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);
        status = FltCreateCommunicationPort(g_Filter, &g_ServerPort, &oa, NULL,
                                            AegisConnect, AegisDisconnect, AegisMessage, 1);
        FltFreeSecurityDescriptor(sd);
    }

    status = FltStartFiltering(g_Filter);
    if (!NT_SUCCESS(status)) {
        if (g_ServerPort) { FltCloseCommunicationPort(g_ServerPort); g_ServerPort = NULL; }
        FltUnregisterFilter(g_Filter);
        g_Filter = NULL;
    }
    return status;
}

// 说明：真实工程中应实现 DriverUnload（FltUnregisterFilter + 回调注销 + 端口关闭）。
// 骨架保留此注释作为 M3 待办，避免误以为"可直接上生产"。
