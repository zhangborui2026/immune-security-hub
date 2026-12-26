// SPDX-License-Identifier: Apache-2.0
//
// AegisSelfProtect.sys - user-mode termination guard for Aegis-Immune images.
//
// Scope:
//   * Strip PROCESS_TERMINATE from user-mode process handle create/duplicate
//     requests when the target image is one of the Aegis images below.
//   * Kernel handle operations (KernelHandle != 0) are intentionally ignored,
//     matching the documented ObRegisterCallbacks pattern.
//   * The protected image itself may still open/terminate itself.
//
// This is an independent implementation of the documented callback pattern.
// It is NOT a substitute for a signed driver: Windows will not load an
// unsigned/test-only kernel driver on a production machine. See README.md.
//
// Build prerequisites: Visual Studio C++ toolchain + WDK 10, x64. The driver
// is intentionally WDM-only (no device object, no IOCTLs, no WPP/ETW state).

#include <ntifs.h>

#define AEGIS_SELF_PROTECT_ALTITUDE L"389021"
#define AEGIS_PROTECTED_ACCESS      (PROCESS_TERMINATE)

// Image names are the values returned by PsGetProcessImageFileName() (base
// file name only). AegisConsole shares AegisEngine.exe, so it is covered by
// the first entry.
static const CHAR* const g_AegisProtectedImages[] = {
    "AegisEngine.exe",
    "AegisWatchdog.exe",
    "Aegis-Immune.exe",
    "AegisConsole.exe"
};

// PsGetProcessImageFileName is exported by ntoskrnl but is not consistently
// declared by all WDK header revisions. Resolve it explicitly at load time so
// the driver either builds with a clear failure path or fails to load loudly.
typedef
PCHAR
(NTAPI *AEGIS_PS_GET_PROCESS_IMAGE_FILE_NAME)(
    _In_ PEPROCESS Process
    );

static AEGIS_PS_GET_PROCESS_IMAGE_FILE_NAME g_PsGetProcessImageFileName = NULL;

static OB_OPERATION_REGISTRATION g_OperationRegistration;
static OB_CALLBACK_REGISTRATION g_CallbackRegistration;
static UNICODE_STRING g_Altitude = RTL_CONSTANT_STRING(AEGIS_SELF_PROTECT_ALTITUDE);
static PVOID g_RegistrationHandle = NULL;

// Microsoft documents the altitude as a decimal Unicode string. If another
// security driver already owns this altitude, ObRegisterCallbacks returns
// STATUS_FLT_INSTANCE_ALTITUDE_COLLISION; choose a new value and re-sign.
static BOOLEAN
AegisImageNameMatches(
    _In_z_ PCSTR ImageName,
    _In_z_ PCSTR ProtectedName)
{
    ANSI_STRING image;
    ANSI_STRING protectedName;

    RtlInitAnsiString(&image, ImageName);
    RtlInitAnsiString(&protectedName, ProtectedName);
    return RtlCompareString(&image, &protectedName, TRUE) == 0;
}

static BOOLEAN
AegisImageIsProtected(_In_ PEPROCESS Process)
{
    PCHAR imageName;
    ULONG index;

    if (g_PsGetProcessImageFileName == NULL) {
        return FALSE;
    }
    imageName = g_PsGetProcessImageFileName(Process);
    if (imageName == NULL) {
        return FALSE;
    }

    for (index = 0; index < ARRAYSIZE(g_AegisProtectedImages); index++) {
        if (AegisImageNameMatches(imageName, g_AegisProtectedImages[index])) {
            return TRUE;
        }
    }
    return FALSE;
}

static OB_PREOP_CALLBACK_STATUS
AegisPreOperationProcess(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInformation)
{
    PACCESS_MASK desiredAccess = NULL;
    PEPROCESS targetProcess;

    UNREFERENCED_PARAMETER(RegistrationContext);

    if (OperationInformation == NULL ||
        OperationInformation->ObjectType != *PsProcessType) {
        return OB_PREOP_SUCCESS;
    }

    // Only block user-mode handle operations. Kernel callers are trusted to
    // manage the protected service (including an explicit SCM stop).
    if (OperationInformation->KernelHandle != 0) {
        return OB_PREOP_SUCCESS;
    }

    // Do not make a protected process unable to terminate itself.
    if (OperationInformation->Object == PsGetCurrentProcess()) {
        return OB_PREOP_SUCCESS;
    }

    targetProcess = (PEPROCESS)OperationInformation->Object;
    if (!AegisImageIsProtected(targetProcess)) {
        return OB_PREOP_SUCCESS;
    }

    switch (OperationInformation->Operation) {
    case OB_OPERATION_HANDLE_CREATE:
        desiredAccess = &OperationInformation->Parameters->CreateHandleInformation.DesiredAccess;
        break;
    case OB_OPERATION_HANDLE_DUPLICATE:
        desiredAccess = &OperationInformation->Parameters->DuplicateHandleInformation.DesiredAccess;
        break;
    default:
        return OB_PREOP_SUCCESS;
    }

    // The Create/ Duplicate pre-operation may change DesiredAccess. The
    // original requested rights stay visible in OriginalDesiredAccess.
    *desiredAccess &= ~((ACCESS_MASK)AEGIS_PROTECTED_ACCESS);
    return OB_PREOP_SUCCESS;
}

DRIVER_INITIALIZE DriverEntry;

static VOID
AegisSelfProtectUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    if (g_RegistrationHandle != NULL) {
        ObUnRegisterCallbacks(g_RegistrationHandle);
        g_RegistrationHandle = NULL;
    }

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_TRACE_LEVEL,
               "AegisSelfProtect: unloaded\n");
}

NTSTATUS
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;
    UNICODE_STRING imageNameRoutine = RTL_CONSTANT_STRING(L"PsGetProcessImageFileName");

    UNREFERENCED_PARAMETER(RegistryPath);

    g_PsGetProcessImageFileName = (AEGIS_PS_GET_PROCESS_IMAGE_FILE_NAME)
        MmGetSystemRoutineAddress(&imageNameRoutine);
    if (g_PsGetProcessImageFileName == NULL) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                   "AegisSelfProtect: PsGetProcessImageFileName unavailable\n");
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    RtlZeroMemory(&g_OperationRegistration, sizeof(g_OperationRegistration));
    RtlZeroMemory(&g_CallbackRegistration, sizeof(g_CallbackRegistration));

    g_OperationRegistration.ObjectType = PsProcessType;
    g_OperationRegistration.Operations =
        OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    g_OperationRegistration.PreOperation = AegisPreOperationProcess;
    g_OperationRegistration.PostOperation = NULL;

    g_CallbackRegistration.Version = OB_FLT_REGISTRATION_VERSION;
    g_CallbackRegistration.OperationRegistrationCount = 1;
    g_CallbackRegistration.Altitude = g_Altitude;
    g_CallbackRegistration.RegistrationContext = NULL;
    g_CallbackRegistration.OperationRegistration = &g_OperationRegistration;

    status = ObRegisterCallbacks(&g_CallbackRegistration, &g_RegistrationHandle);
    if (!NT_SUCCESS(status)) {
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
                   "AegisSelfProtect: ObRegisterCallbacks failed 0x%08X\n", status);
        return status;
    }

    DriverObject->DriverUnload = AegisSelfProtectUnload;

    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_TRACE_LEVEL,
               "AegisSelfProtect: loaded (%u protected image names)\n",
               (ULONG)ARRAYSIZE(g_AegisProtectedImages));
    return STATUS_SUCCESS;
}
