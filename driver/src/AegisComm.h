// AegisComm.h —— 用户态/内核态共享协议（阶段三 M2）
// 说明：本文件同时被驱动（kernel）与用户态客户端（Win32）引用，只能使用 C 语法与固定宽度类型。
#pragma once

// 驱动/端口标识
#define AEGIS_PORT_NAME        L"\\AegisCommPort"
#define AEGIS_DEVICE_NAME      L"\\Device\\AegisFilter"
#define AEGIS_DOS_DEVICE_NAME  L"\\DosDevices\\AegisFilter"
#define AEGIS_DRIVER_VERSION   0x00030000  // 3.0.0

// 与用户态约定的 IOCTL（自定义区间 0x800-0xFFF）
#define AEGIS_IOCTL_GET_VERSION   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define AEGIS_IOCTL_SET_POLICY    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define AEGIS_IOCTL_GET_STATS     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_ANY_ACCESS)

#pragma pack(push, 8)

// 策略下发：拦截规则（路径前缀 + 动作）
typedef enum _AEGIS_ACTION {
    AegisActionAllow = 0,
    AegisActionAlert = 1,
    AegisActionBlock = 2
} AEGIS_ACTION;

typedef struct _AEGIS_POLICY_RULE {
    WCHAR   PathPrefix[260];   // 归一化后的小写路径前缀（NT 路径）
    ULONG   Action;            // AEGIS_ACTION
    ULONG   Flags;             // 保留
} AEGIS_POLICY_RULE, *PAEGIS_POLICY_RULE;

typedef struct _AEGIS_POLICY {
    ULONG               Version;
    ULONG               RuleCount;
    AEGIS_POLICY_RULE   Rules[32];   // 固定上限，避免内核态动态分配
} AEGIS_POLICY, *PAEGIS_POLICY;

// 事件上报：进程创建 / 文件拦截
typedef enum _AEGIS_EVENT_TYPE {
    AegisEventProcessCreate = 1,
    AegisEventFileBlock     = 2,
    AegisEventSelfTamper    = 3
} AEGIS_EVENT_TYPE;

typedef struct _AEGIS_EVENT {
    ULONG   Type;
    ULONG   ProcessId;
    ULONG   ParentProcessId;
    WCHAR   ImagePath[260];
    WCHAR   Detail[260];
    LARGE_INTEGER TimeStamp;
} AEGIS_EVENT, *PAEGIS_EVENT;

// 统计
typedef struct _AEGIS_STATS {
    ULONG   EventsSent;
    ULONG   BlocksApplied;
    ULONG   RulesLoaded;
    ULONG   Reserved;
} AEGIS_STATS, *PAEGIS_STATS;

#pragma pack(pop)
