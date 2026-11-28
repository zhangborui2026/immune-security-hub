; =============================================================================
; Aegis-Immune v2 · NSIS 自定义钩子（S6）
;
; 为什么要有这个文件
; ------------------
; electron-builder 的默认安装器只负责「复制文件 + 快捷方式 + 卸载条目」，它不知道
; 本产品还需要一个 **Windows 服务**。服务生命周期必须显式编排，而且顺序不能错：
;
;   安装：复制文件 → [钩子] 写配置/基线 → 注册 AegisEngine → 启动 → 复核
;   卸载：[钩子] 写看门狗禁用标记 → 停服务 → 删服务 →（Sysmon：仅代码路径）
;                → 清 AegisV2* 计划任务 → 保留数据目录 → 再删文件
;
; 编排逻辑不写在 NSIS 里（NSIS 写多了必错），而是调用安装包自带的
; `resources\engine\AegisEngine.exe` 的隐藏子命令：
;
;   --install-service     配置 + 注册（AUTO_START/LocalSystem）+ 恢复动作 + 启动
;   --uninstall-service   停 → 删 → 计划任务 → 残留；Sysmon 只算计划、不执行
;
; 三条红线（代码在 installer/nsis/engine_entry.py，这里只传参）：
;   1. **不执行 sysmon64 -u**：Sysmon 是本机唯一检测源。卸载钩子只传默认参数，
;      连 --remove-sysmon 都不传；真跑需要 --remove-sysmon + 确认令牌，NSIS 永不传。
;   2. 不创建注册表 Run 自启动项、不创建任何自启动计划任务：开机自启交给 SCM。
;   3. 卸载只停/删 **AegisEngine**；本机若存在开发期的 AegisWatchdog 服务（S3 遗留）
;      不动它，也不删 %ProgramData%\Aegis-Immune（配置/告警/日志是证据）。
;
; 注意：本文件只用 NSIS 内建指令（StrCmp/IfSilent/IfFileExists/Goto）与标准插件
; nsExec，不引入额外插件，也不用 PowerShell（任务书 C2）。NSIS 3.0.4 没有
; $PROGRAMDATA 变量，所以日志路径在提示文案里写成字面量 %ProgramData%\...。
; =============================================================================

!define AEGIS_ENGINE_REL "resources\engine\AegisEngine.exe"
!define AEGIS_SERVICE_NAME "AegisEngine"

; -----------------------------------------------------------------------------
; 解包前：如果本目录里已有一份引擎（重装/修复覆盖安装），先停服务并**等进程真正退出**
;
; 正常升级由 electron-builder 的 uninstallOldVersion 先跑旧卸载器完成（旧卸载器
; 会同步停服务、删文件），走不到这里；这里兜的是「文件在、卸载记录丢了/被手工拷过」
; 的情况。必须**等到进程退出**：`sc stop` 只是发起停止请求，进程没退干净时
; Windows 会拒绝覆盖 exe/pyd——NSIS 的 File 指令失败不会中断安装，结果是「装完
; 看起来成功、实际还是旧二进制」（S6 首轮实机验收就踩到了这个坑）。
; -----------------------------------------------------------------------------
!macro customInit
  IfFileExists "$INSTDIR\${AEGIS_ENGINE_REL}" 0 aegis_init_done
    DetailPrint "Aegis-Immune: 停止旧服务并等待进程退出（释放文件锁）..."
    nsExec::ExecToLog 'sc.exe stop ${AEGIS_SERVICE_NAME}'
    Pop $0
    StrCpy $R8 0
  aegis_init_wait:
    ; 管道要 cmd.exe；只做「sc query 里有没有 RUNNING」，不解析文本。
    nsExec::ExecToLog 'cmd.exe /c sc.exe query ${AEGIS_SERVICE_NAME} | findstr /C:RUNNING'
    Pop $0
    StrCmp $0 "0" 0 aegis_init_wait_done
    IntCmp $R8 30 aegis_init_wait_timeout 0 aegis_init_wait_sleep
  aegis_init_wait_sleep:
    Sleep 500
    IntOp $R8 $R8 + 1
    Goto aegis_init_wait
  aegis_init_wait_timeout:
    DetailPrint "Aegis-Immune: 旧服务 15 秒内未停止，强制结束 AegisEngine 进程"
    nsExec::ExecToLog 'taskkill /F /IM AegisEngine.exe'
    Pop $0
    Sleep 1500
  aegis_init_wait_done:
  aegis_init_done:
!macroend

; -----------------------------------------------------------------------------
; 安装后：注册并启动引擎服务
; -----------------------------------------------------------------------------
!macro customInstall
  DetailPrint "Aegis-Immune: 注册检测引擎服务 ${AEGIS_SERVICE_NAME} ..."
  IfFileExists "$INSTDIR\${AEGIS_ENGINE_REL}" 0 aegis_install_missing

  ; nsExec 不弹黑窗（GUI 安装器里调控制台程序必须用它，否则会闪一个 cmd 窗口）
  nsExec::ExecToLog '"$INSTDIR\${AEGIS_ENGINE_REL}" --install-service'
  Pop $0
  StrCmp $0 "0" aegis_install_ok

  DetailPrint "Aegis-Immune: 引擎服务注册失败（nsExec=$0），详见 %ProgramData%\Aegis-Immune\logs\installer.log"
  IfSilent +2 0
    MessageBox MB_ICONEXCLAMATION|MB_OK "检测引擎服务注册失败（代码 $0）。$\r$\n$\r$\n程序文件已就位，但后台检测未启动。$\r$\n请查看 %ProgramData%\Aegis-Immune\logs\installer.log，或以管理员身份重新安装。"
  SetErrorLevel 1
  Goto aegis_install_done

  aegis_install_missing:
    DetailPrint "Aegis-Immune: 安装包不完整，缺少 ${AEGIS_ENGINE_REL}"
    IfSilent +2 0
      MessageBox MB_ICONSTOP|MB_OK "安装包不完整：缺少 ${AEGIS_ENGINE_REL}。$\r$\n请重新下载安装包。"
    SetErrorLevel 1
    Goto aegis_install_done

  aegis_install_ok:
    DetailPrint "Aegis-Immune: 服务 ${AEGIS_SERVICE_NAME} 已注册并启动（Session 0）"

  aegis_install_done:
!macroend

; -----------------------------------------------------------------------------
; 卸载前：停服务 → 删服务 → 清 AegisV2* 计划任务（Sysmon 仅代码路径，不执行）
;
; 为什么放在「删文件之前」：customUnInstall 在卸载 section 里先于 RMDir 执行，
; 此时 AegisEngine.exe 还在，可以调它自己完成编排；文件删掉后再想停服务就只能靠
; sc.exe 硬编码，容易漏步骤。
; -----------------------------------------------------------------------------
!macro customUnInstall
  DetailPrint "Aegis-Immune: 停止并删除检测引擎服务 ..."

  IfFileExists "$INSTDIR\${AEGIS_ENGINE_REL}" 0 aegis_un_sc_fallback

  ; 默认参数 = 不碰 Sysmon（红线 1）。钩子**故意**不传 --remove-sysmon。
  nsExec::ExecToLog '"$INSTDIR\${AEGIS_ENGINE_REL}" --uninstall-service'
  Pop $0
  StrCmp $0 "0" aegis_un_ok
    DetailPrint "Aegis-Immune: 卸载编排返回 $0，改用 sc.exe 兜底（确保不留服务）"
    Goto aegis_un_sc_fallback

  aegis_un_sc_fallback:
    ; 兜底路径：即使引擎程序丢了/返回失败，也不能留下服务。
    nsExec::ExecToLog 'sc.exe stop ${AEGIS_SERVICE_NAME}'
    Pop $0
    nsExec::ExecToLog 'sc.exe delete ${AEGIS_SERVICE_NAME}'
    Pop $0
    DetailPrint "Aegis-Immune: 已执行 sc.exe stop/delete ${AEGIS_SERVICE_NAME}（兜底）"
    Goto aegis_un_done

  aegis_un_ok:
    DetailPrint "Aegis-Immune: 服务已删除，AegisV2* 计划任务已清理"
    DetailPrint "Aegis-Immune: 数据目录 %ProgramData%\Aegis-Immune 已保留（配置/告警/日志是证据）"
    DetailPrint "Aegis-Immune: 按红线 1 跳过 Sysmon 卸载（本机唯一检测数据源）"

  aegis_un_done:
!macroend
