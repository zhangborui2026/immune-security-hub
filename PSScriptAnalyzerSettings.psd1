@{
    # PSScriptAnalyzer 配置：只把「真正会引发缺陷」的规则设为阻断
    Severity = @('Error', 'Warning')

    # 排除在 CI 中噪音过大、或与项目风格冲突的规则
    ExcludeRules = @(
        'PSAvoidUsingWriteHost'            # CLI 工具需要彩色输出
        'PSAvoidUsingPositionalParameters' # 本仓库脚本以位置参数为主，已在文档中说明
        'PSUseShouldProcessForStateChangingFunctions' # 部分函数为纯计算
        'PSUseSingularNouns'               # 中文命名语境下不适用
        'PSAvoidUsingCmdletAliases'        # 允许少量约定俗成的别名
    )

    IncludeDefaultRules = $true

    Rules = @{
        PSUseCompatibleSyntax = @{
            Enable         = $true
            TargetVersions = @('5.1')
        }
        PSUseCompatibleCommands = @{
            Enable         = $false   # 依赖命令清单，离线环境易误报
        }
    }
}
