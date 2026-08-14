##########################################################################
# Evaluate-STIG module
# --------------------
# STIG:     Adobe ColdFusion
# Version:  V1R2
# Class:    UNCLASSIFIED
# Updated:  7/13/2026
# Author:   Naval Sea Systems Command (NAVSEA)
##########################################################################
$ErrorActionPreference = "Stop"

Function Get-V279030 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279030
        STIG ID    : APAS-CF-000001
        Rule ID    : SV-279030r1171489_rule
        CCI ID     : CCI-000054
        Rule Name  : SRG-APP-000001-AS-000001
        Rule Title : ColdFusion must limit concurrent sessions to the Administrator Console.
        DiscussMD5 : 771400692A06CB95A01640609B466547
        CheckMD5   : E1E73F75B06DA08B8E5372CD8419F162
        FixMD5     : 2C5BCC031D9AACC19195154E104DEEB0
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    # DYNAMIC COMPATIBILITY: Map correct key name based on ColdFusion generation
    $SettingName = "allowconcurrentadminlogin"
    if ($null -eq $CFInstance.Settings.Security.allowconcurrentadminlogin) {
        $SettingName = "admin.security.concurrent"
    }

    $SettingLocation = "Security"
    $ExpectedValue = "False"

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant) {
        $Status = "NF"

    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279031 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279031
        STIG ID    : APAS-CF-000010
        Rule ID    : SV-279031r1171492_rule
        CCI ID     : CCI-001453
        Rule Name  : SRG-APP-000015-AS-000010
        Rule Title : The ColdFusion built-in Tomcat Web Server must use FIPS-validated ciphers on secured connectors.
        DiscussMD5 : 2B892440294C9353E3A4E30D6F0F2C2E
        CheckMD5   : FB9FDBF079BBEF69F477994D327612B9
        FixMD5     : 2094CEA7F45E1C308FFBB72305E313DA
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingName = "FIPSMode"
    $ExpectedValue = "on"

    $ClassName = "Not Found"
    $State = "Not Found"
    $FoundValue = "Not Found"
    $ConfigFile = "Not Found"
    $Compliant = $false

    if (($CFInstance.Settings.Tomcat.Listeners | Where-Object className -Match "AprLifecycleListener")) {
        $FoundSetting = $CFInstance.Settings.Tomcat.Listeners | Where-Object className -Match "AprLifecycleListener"
        $ClassName = $FoundSetting.className
        if (($CFInstance.Settings.Tomcat.Listeners | Where-Object className -Match "AprLifecycleListener").$SettingName) {
            $State = "Found"
            $FoundValue = ($CFInstance.Settings.Tomcat.Listeners | Where-Object className -Match "AprLifecycleListener").$SettingName
            $ConfigFile = ($CFInstance.Settings.Tomcat.Listeners | Where-Object className -Match "AprLifecycleListener").ConfigFile
            if ($FoundValue -eq $ExpectedValue) {
                $Compliant = $true
            }
        }
    }

    $FindingDetails += "ClassName:`t`t$($ClassName)" | Out-String
    $FindingDetails += "Name:`t`t`t$($SettingName)" | Out-String
    $FindingDetails += "State:`t`t`t$($State)" | Out-String
    $FindingDetails += "ExpectedValue:`t$($ExpectedValue)" | Out-String
    $FindingDetails += "FoundValue:`t`t$($FoundValue)" | Out-String
    $FindingDetails += "ConfigFile:`t`t$($ConfigFile)" | Out-String
    $FindingDetails += "" | Out-String

    $FIPSStatus = $CFInstance.Settings.Diagnostics
    if ($FIPSStatus.FipsRuntimeErrorDetected -eq $true) {
        $Compliant = $false
        $FindingDetails += "FIPS error detected in $($FIPSStatus.ErrorLogPath)" | Out-String
    }
    else {
        $FindingDetails += "No FIPS error detected in $($FIPSStatus.ErrorLogPath)" | Out-String
    }

    if ($Compliant) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279032 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279032
        STIG ID    : APAS-CF-000035
        Rule ID    : SV-279032r1171325_rule
        CCI ID     : CCI-000166
        Rule Name  : SRG-APP-000080-AS-000045
        Rule Title : ColdFusion must require enforced authentication.
        DiscussMD5 : 2ACDB02137B2C61A8FA33E9B70FE58C6
        CheckMD5   : E6E4E38C05F2A6019DC3FF5146C8398E
        FixMD5     : B7BFC903AEF5E636FFBDC6542ECB2000
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingName = "admin.userid.required"
    $SettingLocation = "Security"
    $ExpectedValue = "True"

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279033 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279033
        STIG ID    : APAS-CF-000040
        Rule ID    : SV-279033r1171269_rule
        CCI ID     : CCI-000166
        Rule Name  : SRG-APP-000080-AS-000045
        Rule Title : ColdFusion must not have local users.
        DiscussMD5 : 274F8737569CFAC9EDE45714537FC82A
        CheckMD5   : DAB767A8B9381FE80B17FD284A06578C
        FixMD5     : 5C4828CA9C23DC78842316792C37A92A
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $AuthUsers = $CFInstance.Settings.Security.AuthorizedUsers
    $LocalUsersFound = [System.Collections.Generic.List[System.Object]]::new()

    if ($null -ne $AuthUsers) {
        foreach ($User in $AuthUsers.PSObject.Properties.Value) {
            if (-not($User.isLdap -or $User.isSaml)) {
                $NewObj = [PSCustomObject]@{
                    username = $User.username
                    isLdap   = $User.isLdap
                    isSaml   = $User.isSaml
                }
                $LocalUsersFound.Add($NewObj)
            }
        }

        if (($LocalUsersFound | Measure-Object).Count -eq 0) {
            $Status = "NF"
            $FindingDetails += "All authorized users are external." | Out-String
        }
        else {
            $Status = "O"
            $FindingDetails += "Local users found:" | Out-String
            $FindingDetails += "" | Out-String
            foreach ($User in $LocalUsersFound) {
                $FindingDetails += "UserName:`t$($User.username)" | Out-String
                $FindingDetails += "isLdap:`t`t$($User.isLdap)" | Out-String
                $FindingDetails += "isSaml:`t`t$($User.isSaml)" | Out-String
                $FindingDetails += "" | Out-String
            }
        }
    }
    else {
        $Status = "NF"
        $FindingDetails += "No configured authorized users found." | Out-String
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279034 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279034
        STIG ID    : APAS-CF-000070
        Rule ID    : SV-279034r1171436_rule
        CCI ID     : CCI-000130, CCI-000131, CCI-000132, CCI-000133, CCI-000134, CCI-000135, CCI-001487
        Rule Name  : SRG-APP-000095-AS-000056
        Rule Title : ColdFusion must produce log records containing information to establish what type of events occurred.
        DiscussMD5 : 0DFF305431FF22B0E49C01D24A8411A1
        CheckMD5   : FA856841CBE975796CF49E56AB63DE29
        FixMD5     : 3708926D05F9EB6590139CC72D28588A
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingName = "pattern"
    $SettingLocation = "Logging"
    $ExpectedValue = '^(?=.*%d\{"MM/dd/yy","HH:mm:ss"\})(?=.*%m)'

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue -IsRegEx
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279035 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279035
        STIG ID    : APAS-CF-000080
        Rule ID    : SV-279035r1171616_rule
        CCI ID     : CCI-000132
        Rule Name  : SRG-APP-000097-AS-000060
        Rule Title : ColdFusion must log scheduled tasks.
        DiscussMD5 : 5C8CE6F75B15E7854256BEFE259EBF6D
        CheckMD5   : 018EDCD601FC79BC8703B0CBD3C194A3
        FixMD5     : AE5D20E53DFC4DD28AB1C03C0EA00196
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingName = "logging"
    $SettingLocation = "Cron"
    $ExpectedValue = "True"

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant -or $FoundSetting.State -eq "Not Found") {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279040 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279040
        STIG ID    : APAS-CF-000190
        Rule ID    : SV-279040r1171341_rule
        CCI ID     : CCI-000197, CCI-000381, CCI-002385, CCI-002422
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must configure WebSocket Service.
        DiscussMD5 : B997BD708F6CAE47C52659786F332195
        CheckMD5   : 83BCF1DC45C48ED860E4D1A2950E741D
        FixMD5     : 8CC6569998CA6B893CF8A189FC20D237
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Websocket"

    # DYNAMIC COMPATIBILITY: Determine if WebSockets are available
    # For CF21+: Checked via the active OSGi package list.
    # For CF18-: Natively built-in if the Websocket settings block exists.
    $isWebsocketAvailable = [bool]($CFInstance.InstalledPackages | Where-Object { $_.Name -eq 'websocket' })
    if (-not $isWebsocketAvailable -and $null -ne $CFInstance.Settings.Websocket) {
        $isWebsocketAvailable = $true
    }

    # STIG Rule 1: If WebSockets are not available/installed, this is NA
    if (-not $isWebsocketAvailable) {
        $Status = "NA"
        $FindingDetails += "The 'websocket' package is not installed on this instance so this requirement is NA." | Out-String
    }
    else {
        $findings = 0

        # Check if the WebSocket Service is enabled
        $wsEnabled = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "startWebSocketService"
        $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $wsEnabled -NoExpectedValue -NoComplianceCheck
        $FindingDetails += "" | Out-String

        if ($wsEnabled.FoundValue -ne "True") {
            # Package is installed but disabled; the secure posture is met (Not a Finding)
            $Status = "NF"
            $FindingDetails += "The 'websocket' package is installed but the service is disabled." | Out-String
        }
        else {
            # Check 2 and 3: Use Proxy/Use Built-in WebSocket Server selected and Port
            $UseProxy = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "enableWebsocketOverProxyPort"
            if ($UseProxy.FoundValue -eq $true) {
                $FindingDetails += "'Use Proxy' is selected." | Out-String
                $FindingDetails += "" | Out-String
            }
            else {
                $FindingDetails += "'Use Built-in WebSocket Server' is selected." | Out-String
                $FindingDetails += "" | Out-String
            }

            # Non-SSL port checked
            $startListenerOnNormalPort = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "startListenerOnNormalPort" -ExpectedValue "False"
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $startListenerOnNormalPort
            if ($startListenerOnNormalPort.Compliant -ne $true) {
                $findings++
            }
            $FindingDetails += "" | Out-String

            # Check 4: SSL Port checked
            $sslEnabled = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "sslEnabled" -ExpectedValue "True"
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $sslEnabled
            if ($sslEnabled.Compliant -ne $true) {
                $findings++
            }
            $FindingDetails += "" | Out-String

            # Check 5: SSL Port number
            $sslPort = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "sslPort" -ExpectedValue "An Approved Port"
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $sslPort -NoComplianceCheck
            $FindingDetails += "" | Out-String

            # Check 6: Start Flash Policy Server
            $flashFallBack = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "flashFallBack" -ExpectedValue "False"
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $flashFallBack
            if ($sslEnabled.Compliant -ne $true) {
                # FIXED TYPO: Changed $SSLEnabled to match your scoped $sslEnabled variable
                $findings++
            }
            $FindingDetails += "" | Out-String

            # Check 7: Max Data Size
            $maxFrameSize = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "maxFrameSize" -ExpectedValue "Less than or equal to required maximum size"
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $maxFrameSize -NoComplianceCheck
        }

        if ($findings -gt 0) {
            $Status = "O"
        }
        else {
            $Status = "NF"
        }
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279041 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279041
        STIG ID    : APAS-CF-000195
        Rule ID    : SV-279041r1171343_rule
        CCI ID     : CCI-000381
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must have Event Gateway Services disabled when not in use.
        DiscussMD5 : BCE8922D17A0824D90F9434F69724DA8
        CheckMD5   : 07551571E7A88EB528DEB5FC1495B60B
        FixMD5     : FD547F32FDF477CE5677536D8FE24D8D
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingName = "ENABLEEVENTGATEWAYSERVICE"
    $SettingLocation = "Event.GLOBAL"

    # If the modern GLOBAL struct is missing, fall back to the legacy flat property
    if ($null -eq $CFInstance.Settings.Event.GLOBAL) {
        $SettingName = "event.enabled"
        $SettingLocation = "Event"
    }

    $ExpectedValue = "False"

    # Query the Event Gateway enabled setting dynamically
    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    # STIG Status Evaluation (Compliant if event.enabled/ENABLEEVENTGATEWAYSERVICE is False)
    if ($FoundSetting.Compliant) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279042 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279042
        STIG ID    : APAS-CF-000200
        Rule ID    : SV-279042r1171505_rule
        CCI ID     : CCI-000381
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must have Remote Development Services (RDS) disabled.
        DiscussMD5 : D3FFFA361534A54627D813428C551B83
        CheckMD5   : D99E13CAA346A0FB77CFBDDA9366420E
        FixMD5     : 2E906CA3071B6896CCE14420FABCF07B
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingName = "rds.enabled"
    $SettingLocation = "Security"
    $ExpectedValue = "False"

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279043 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279043
        STIG ID    : APAS-CF-000205
        Rule ID    : SV-279043r1171348_rule
        CCI ID     : CCI-000381
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must have example services removed.
        DiscussMD5 : 18DC13C97F412404621403709830675A
        CheckMD5   : B6B13CBE80A1F492A4DFB1C37E290703
        FixMD5     : EAC12DE49A0045792FE2F5D557087F28
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0

    # -------------------------------------------------------------
    # 1. Check Data Sources (cfartgallery, cfbookclub, cfcodeexplorer, cfdocexamples)
    # -------------------------------------------------------------
    $SettingLocation = "Datasource"
    $ProhibitedDataSources = @("cfartgallery", "cfbookclub", "cfcodeexplorer", "cfdocexamples")

    foreach ($ds in $ProhibitedDataSources) {
        $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $ds -ExpectedValue "Not Found"

        if ($FoundSetting.State -ne "Not Found") {
            # Since the setting exists when it shouldn't, it is a finding.
            # We artificially fail compliance for the formatted output.
            $FoundSetting.Compliant = $false
            $FoundSetting.ExpectedValue = "Not Found"
            $findings++
        }
        else {
            $FoundSetting.Compliant = $true
            $FoundSetting.ExpectedValue = "Not Found"
        }
        $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
        $FindingDetails += "" | Out-String
    }

    # -------------------------------------------------------------
    # 2. Check ColdFusion Collections (bookclub)
    # -------------------------------------------------------------
    $SettingLocation = "Solr"
    $SettingName = "bookclub"

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue "Not Found"

    if ($FoundSetting.State -ne "Not Found") {
        $FoundSetting.Compliant = $false
        $FoundSetting.ExpectedValue = "Not Found"
        $findings++
    }
    else {
        $FoundSetting.Compliant = $true
        $FoundSetting.ExpectedValue = "Not Found"
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
    $FindingDetails += "" | Out-String

    # -------------------------------------------------------------
    # 3. Check GraphQL Services (myservice)
    # -------------------------------------------------------------
    $SettingLocation = "GraphqlConfig.myservice"
    $SettingName = "endpointUrl"

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue "Not Found"

    $FindingDetails += "Service:`t`t`tmyservice" | Out-String
    if ($FoundSetting.State -ne "Not Found") {
        if ($FoundSetting.FoundValue -eq "https://apollo-fullstack-tutorial.herokuapp.com/graphql") {
            $FoundSetting.Compliant = $false
            $FoundSetting.ExpectedValue = "Not 'https://apollo-fullstack-tutorial.herokuapp.com/graphql'"
            $findings++
        }
        else {
            $FoundSetting.Compliant = $true
            $FoundSetting.ExpectedValue = "Not 'https://apollo-fullstack-tutorial.herokuapp.com/graphql'"
        }
    }
    else {
        $FoundSetting.Compliant = $true
        $FoundSetting.ExpectedValue = "Not Found"
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
    $FindingDetails += "" | Out-String

    # -------------------------------------------------------------
    # 4. Check Event Gateway Instances (SMS Menu App)
    # -------------------------------------------------------------
    $SMSInstances = $CFInstance.Settings.Event.INSTANCES | Where-Object GATEWAYID -Match '^SMS Menu App'
    if ($null -ne $SMSInstances -and ($SMSInstances | Measure-Object).Count -gt 0) {
        $findings++
        $FindingDetails += "SMS Menu App Instances:" | Out-String
        $FindingDetails += "" | Out-String
        foreach ($SMSInstance in $SMSInstances) {
            # Construct setting object to leverage formatting helper
            $settingObj = [PSCustomObject]@{
                Name          = "GATEWAYID"
                State         = "Found"
                ExpectedValue = "Not Found"
                FoundValue    = $SMSInstance.GATEWAYID
                ConfigFile    = $CFInstance.Settings.Event.ConfigFilePath
                Compliant     = $false
            }

            $FindingDetails += "Mode:`t`t`t$($SMSInstance.MODE)" | Out-String
            $FindingDetails += "Type:`t`t`t$($SMSInstance.TYPE)" | Out-String
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $settingObj
            $FindingDetails += "--------------------------------------------------------" | Out-String
        }
    }
    else {
        $FindingDetails += "No SMS Menu App instances found." | Out-String
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279044 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279044
        STIG ID    : APAS-CF-000220
        Rule ID    : SV-279044r1171508_rule
        CCI ID     : CCI-000381, CCI-001312
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must disable all remote and client-side debugging features, including Remote Inspection, Robust Exception Information, AJAX Debug Log Window, and Line Debugging.
        DiscussMD5 : 6E1352DA3A1200904E12087EE4D667E7
        CheckMD5   : AD5572DA0DB829DFF50E09D7E099B3CE
        FixMD5     : 707E94EE4BA39A7453F1BBCE55773E36
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Debug"
    $findings = 0

    # -------------------------------------------------------------
    # Check 1: Allow Remote Inspection (Removed in CF 2021+)
    # -------------------------------------------------------------
    $allowRemote = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "allowremoteinspection" -ExpectedValue '(False|Not Found)' -IsRegEx
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $allowRemote
    if ($allowRemote.Compliant -ne $true) {
        $findings++
    }
    $FindingDetails += "" | Out-String

    # -------------------------------------------------------------
    # Check 2: Robust Exception Information (Supports robustexception & robust_enabled)
    # -------------------------------------------------------------
    $robustKeyName = "robust_enabled"
    if ($null -eq $CFInstance.Settings.Debug.robust_enabled) {
        $robustKeyName = "robustexception"
    }

    $robustEx = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $robustKeyName -ExpectedValue "False"
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $robustEx
    if ($robustEx.Compliant -ne $true) {
        $findings++
    }
    $FindingDetails += "" | Out-String

    # -------------------------------------------------------------
    # Check 3: AJAX Debug Log Window (Supports enableajaxlog & ajax_enabled)
    # -------------------------------------------------------------
    $ajaxKeyName = "ajax_enabled"
    if ($null -eq $CFInstance.Settings.Debug.ajax_enabled) {
        $ajaxKeyName = "enableajaxlog"
    }

    $ajaxLog = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $ajaxKeyName -ExpectedValue "False"
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $ajaxLog
    if ($ajaxLog.Compliant -ne $true) {
        $findings++
    }
    $FindingDetails += "" | Out-String

    # -------------------------------------------------------------
    # Check 4: Allow Line Debugging (Supports allowLineDebugging & line_debugger_enabled)
    # -------------------------------------------------------------
    $lineKeyName = "LINE_DEBUGGER_ENABLED"

    # Handle casing variants or legacy key name
    if ($null -eq $CFInstance.Settings.Debug.LINE_DEBUGGER_ENABLED) {
        $lineKeyName = "allowLineDebugging"
    }

    $lineDebug = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $lineKeyName -ExpectedValue "(False|Not Found)" -IsRegEx
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $lineDebug
    if ($lineDebug.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279045 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279045
        STIG ID    : APAS-CF-000235
        Rule ID    : SV-279045r1171287_rule
        CCI ID     : CCI-000381
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must have any unused mappings removed.
        DiscussMD5 : 9C4800E13AD67BAED29453389400F34E
        CheckMD5   : E50CB5D9A398BCBBFD2B32087FDA111D
        FixMD5     : F8D9DC46BC32A86E75B4A6648CBFFBCF
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $FindingDetails += "Configured Mappings:" | Out-String
    $FindingDetails += "" | Out-String

    $mappingsFound = 0
    $runtimeSettings = $CFInstance.Settings.Runtime

    if ($null -ne $runtimeSettings) {
        # ** THE DYNAMIC COMPATIBILITY FIX **
        # If running on a pre-2025 version, the mappings live inside the nested context.
        # If running on 2025+, they live at the root of the Runtime settings.
        $mappingContainer = $runtimeSettings
        if ($null -ne $runtimeSettings.contexts -and $null -ne $runtimeSettings.contexts.'/') {
            $mappingContainer = $runtimeSettings.contexts.'/'
        }

        # Exclude known system paths to prevent false positives
        $systemMappings = @('/WEB-INF', '/CFIDE/classes', '/classes')

        foreach ($prop in $mappingContainer.PSObject.Properties) {
            # 1. Ensure the key starts with '/'
            # 2. Exclude any system path starting with '/WEB-INF'
            # 3. Exclude the default '/classes' path
            if ($prop.Name -match '^/' -and $prop.Name -notmatch '^/WEB-INF' -and $prop.Name -notin $systemMappings) {

                # 4. Verify that the value actually represents a physical file path
                if ($prop.Value -is [string] -and ($prop.Value -like '*\*' -or $prop.Value -like '*/*')) {
                    $mappingsFound++
                    $FindingDetails += "Virtual Path:`t$($prop.Name)" | Out-String
                    $FindingDetails += "Physical Path:`t$($prop.Value)" | Out-String
                    $FindingDetails += "--------------------------------------------------------" | Out-String
                }
            }
        }
    }

    if ($mappingsFound -eq 0) {
        $Status = "NF"
        $FindingDetails += "No custom directory mappings were found in neo-runtime.xml." | Out-String
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279046 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279046
        STIG ID    : APAS-CF-000240
        Rule ID    : SV-279046r1171510_rule
        CCI ID     : CCI-000381
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must have Central Configuration Server (CCS) disabled.
        DiscussMD5 : 3D88C1FD5FE5734BAACA926BB96AF1B9
        CheckMD5   : 785B676010B5D02CEC411E189CC970AE
        FixMD5     : D3EF7F02B7F78EAA1209EF5F6C41D0E7
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingName = "enabled"
    $SettingLocation = "Ccs"
    $ExpectedValue = '(false|False|Not Found)' # Supports CF2021/2023/2025 (False/false) and legacy versions where CCS doesn't exist (Not Found)

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue -IsRegEx
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279047 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279047
        STIG ID    : APAS-CF-000250
        Rule ID    : SV-279047r1171513_rule
        CCI ID     : CCI-000381
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must have only approved Tomcat connectors enabled.
        DiscussMD5 : 48BF028ADDBE09EA9CB3701846D23DFA
        CheckMD5   : B4ED2DA490949DAC5C0B25F1D72FCF01
        FixMD5     : 5092F8D25D1CB3E148CE61CA95E01E18
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $connectors = $CFInstance.Settings.Tomcat.Connectors
    if ($null -ne $connectors -and ($connectors | Measure-Object).Count -gt 0) {
        $FindingDetails += "Connectors:" | Out-String
        $FindingDetails += "" | Out-String
        foreach ($connector in $connectors) {
            $FindingDetails += "Protocol:`t`t$($connector.protocol)" | Out-String
            $FindingDetails += "Port:`t`t`t$($connector.port)" | Out-String
            $FindingDetails += "RedirectPort:`t$($connector.redirectPort)" | Out-String
            $FindingDetails += "ConfigFile:`t$($connector.ConfigFile)" | Out-String
            $FindingDetails += "--------------------------------------------------------" | Out-String
        }
    }
    else {
        # Edge case: No active connectors are defined in server.xml
        $Status = "NF"
        $FindingDetails += "No active Tomcat connectors were discovered in server.xml" | Out-String
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279048 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279048
        STIG ID    : APAS-CF-000255
        Rule ID    : SV-279048r1171516_rule
        CCI ID     : CCI-000381
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must have Tomcat configured with deployXML disabled.
        DiscussMD5 : 1270ACD842D076BD1D79F716D934880D
        CheckMD5   : 4FB466FCEFD2BA1E41C7D35EA3A3E4B3
        FixMD5     : 05B7980180DDC4F7916E4A4475CF3B28
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0
    $hosts = $CFInstance.Settings.Tomcat.Hosts

    if ($null -ne $hosts -and ($hosts | Measure-Object).Count -gt 0) {
        foreach ($hostNode in $hosts) {
            $hostName = $hostNode.name
            $deployXmlVal = if ($null -ne $hostNode.deployXML) {
                $hostNode.deployXML
            }
            else {
                "Not Defined"
            }

            # STIG Criteria: deployXML must explicitly be set to "false" to pass
            $isSecure = ($hostNode.deployXML -eq "false")

            # Construct setting object to leverage formatting helper
            $settingObj = [PSCustomObject]@{
                Name          = "Host (Name: $hostName)"
                State         = "Found"
                ExpectedValue = "deployXML='false'"
                FoundValue    = "deployXML='$deployXmlVal'"
                ConfigFile    = $hostNode.ConfigFile
                Compliant     = $isSecure
            }

            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $settingObj
            $FindingDetails += "" | Out-String

            if (-not $isSecure) {
                $findings++
            }
        }
    }
    else {
        # Edge case: No <Host> elements found in server.xml
        $Status = "O"
        $FindingDetails += "No active <Host> containers were discovered in server.xml." | Out-String
    }

    # Evaluate final STIG status
    if ($findings -gt 0) {
        $Status = "O"
    }
    else {
        $Status = "NF"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279049 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279049
        STIG ID    : APAS-CF-000260
        Rule ID    : SV-279049r1171519_rule
        CCI ID     : CCI-000381
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must be configured with autoDeploy disabled.
        DiscussMD5 : A85C84EE900A0B8F7306217B5DFEEB30
        CheckMD5   : C7B7E1C097BCB60858C5E4620CE3BD1E
        FixMD5     : 669E18EB64850A0AA0372099B1E3BB48
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0
    $hosts = $CFInstance.Settings.Tomcat.Hosts

    if ($null -ne $hosts -and ($hosts | Measure-Object).Count -gt 0) {
        foreach ($hostNode in $hosts) {
            $hostName = $hostNode.name
            $autoDeployVal = if ($null -ne $hostNode.autoDeploy) {
                $hostNode.autoDeploy
            }
            else {
                "Not Defined"
            }

            # STIG Criteria: autoDeploy must explicitly be set to "false" to pass
            $isSecure = ($hostNode.autoDeploy -eq "false")

            # Construct setting object to leverage formatting helper
            $settingObj = [PSCustomObject]@{
                Name          = "Host (Name: $hostName)"
                State         = "Found"
                ExpectedValue = "autoDeploy='false'"
                FoundValue    = "autoDeploy='$autoDeployVal'"
                ConfigFile    = $hostNode.ConfigFile
                Compliant     = $isSecure
            }

            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $settingObj
            $FindingDetails += "" | Out-String

            if (-not $isSecure) {
                $findings++
            }
        }
    }
    else {
        # Edge case: No <Host> elements found in server.xml
        $Status = "O"
        $FindingDetails += "No active <Host> containers were discovered in server.xml." | Out-String
    }

    # Evaluate final STIG status
    if ($findings -gt 0) {
        $Status = "O"
    }
    else {
        $Status = "NF"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279050 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279050
        STIG ID    : APAS-CF-000265
        Rule ID    : SV-279050r1171521_rule
        CCI ID     : CCI-000366, CCI-000381, CCI-001082, CCI-001312, CCI-001664, CCI-001813, CCI-002385, CCI-002420, CCI-002754
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must be configured with secure and approved server settings to enforce application hardening, input validation, error handling, and protection against common web vulnerabilities.
        DiscussMD5 : 28B33954BE1CC96B7D3EEC2A38521247
        CheckMD5   : 96BDDCDF9413DB2F0B852F556D4AF48E
        FixMD5     : 6578F65E6E76636C22934DC083B07D3D
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0
    $SettingLocation = "Runtime"

    # Helper scriptblock for evaluating numeric thresholds
    $CheckNumericThreshold = {
        param($SettingObj, $MaxAllowed)
        if ($SettingObj.State -eq "Found" -and $null -ne $SettingObj.FoundValue -and $SettingObj.FoundValue -ne "") {
            $val = [double]$SettingObj.FoundValue
            if ($val -le $MaxAllowed) {
                $SettingObj.Compliant = $true; $SettingObj.ExpectedValue = "<= $MaxAllowed"
            }
            else {
                $SettingObj.Compliant = $false; $SettingObj.ExpectedValue = "<= $MaxAllowed"; $script:findings++
            }
        }
        else {
            $SettingObj.Compliant = $false; $SettingObj.ExpectedValue = "<= $MaxAllowed"; $script:findings++
        }
        return $SettingObj
    }

    # Helper scriptblock for evaluating non-empty conditions
    $CheckNotEmpty = {
        param($SettingObj)
        if ($SettingObj.State -eq "Found" -and $null -ne $SettingObj.FoundValue -and "$($SettingObj.FoundValue)".Trim() -ne "") {
            $SettingObj.Compliant = $true; $SettingObj.ExpectedValue = "Not Blank"
        }
        else {
            $SettingObj.Compliant = $false; $SettingObj.ExpectedValue = "Not Blank"; $script:findings++
        }
        return $SettingObj
    }

    # 1. Timeout Requests after seconds
    $timeoutKeyName = "timeoutRequestTimeLimit"
    if ($null -eq $CFInstance.Settings.Runtime.timeoutRequestTimeLimit) {
        $timeoutKeyName = "timeout"
    }

    $chk_timeout = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $timeoutKeyName -ExpectedValue "5"
    if (-not $chk_timeout.Compliant) {
        $findings++
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_timeout
    $FindingDetails += "" | Out-String

    # 2. Disable access to internal Java components
    $javaKeyName = "disableServiceFactory"
    if ($null -eq $CFInstance.Settings.Runtime.disableServiceFactory) {
        $javaKeyName = "secureCFJavaObjects"
    }

    $chk_java = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $javaKeyName -ExpectedValue "True"
    if (-not $chk_java.Compliant) {
        $findings++
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_java
    $FindingDetails += "" | Out-String

    # 3. Allow REST Discovery
    $chk_rest = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "allowrestdiscovery" -ExpectedValue "False"
    if (-not $chk_rest.Compliant) {
        $findings++
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_rest
    $FindingDetails += "" | Out-String

    # 4. Allow Extra Attributes in AttributeCollection
    $chk_attr = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "allowExtraAttributesInAttrColl" -ExpectedValue "False"
    if (-not $chk_attr.Compliant) {
        $findings++
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_attr
    $FindingDetails += "" | Out-String

    # 5. Allowed file extensions for CFInclude
    $chk_cfinclude = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "compileextforinclude" -ExpectedValue ""
    if ("$($chk_cfinclude.FoundValue)" -match '\*\.\*') {
        $chk_cfinclude.Compliant = $false; $chk_cfinclude.ExpectedValue = "Not *.* (Empty or specific)"; $findings++
    }
    else {
        $chk_cfinclude.Compliant = $true; $chk_cfinclude.ExpectedValue = "Not *.* (Empty or specific)"
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_cfinclude
    $FindingDetails += "" | Out-String

    # 6. Disable creation of unnamed applications (Supports modern 'dumpunnamedappscope' and legacy 'disableUnnamedApp')
    $unnamedKeyName = "dumpunnamedappscope"
    if ($null -eq $CFInstance.Settings.Runtime.dumpunnamedappscope) {
        $unnamedKeyName = "disableUnnamedApp"
    }

    $chk_unnamed = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $unnamedKeyName -ExpectedValue "True"
    if (-not $chk_unnamed.Compliant) {
        $findings++
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_unnamed
    $FindingDetails += "" | Out-String

    # 7. Use UUID for cftoken (Supports CF2025 'Clientstore.uuidToken' and Legacy 'Runtime.uuidtoken')
    $uuidLocation = "Clientstore"
    $uuidKeyName = "uuidToken"

    # Fallback to legacy location if neo-clientstore.xml does not exist
    if ($null -eq $CFInstance.Settings.Clientstore) {
        $uuidLocation = "Runtime"
        $uuidKeyName = "uuidtoken"
    }

    $chk_uuid = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $uuidLocation -SettingName $uuidKeyName -ExpectedValue "True"
    if (-not $chk_uuid.Compliant) {
        $findings++
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_uuid
    $FindingDetails += "" | Out-String

    # 8. Allow adding app variables to Servlet Context (Supports CF2025 'allowappvarincontext' and Legacy 'applicationVariables')
    $appVarKeyName = "allowappvarincontext"
    if ($null -eq $CFInstance.Settings.Runtime.allowappvarincontext) {
        $appVarKeyName = "applicationVariables"
    }

    $chk_appVars = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $appVarKeyName -ExpectedValue "False"
    if (-not $chk_appVars.Compliant) {
        $findings++
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_appVars
    $FindingDetails += "" | Out-String

    # 9. Check configuration files for changes every (Supports CF2025 'Watch.watchEnabled' and Legacy 'Runtime.inspectTemplate')
    $inspectLocation = "Watch"
    $inspectKeyName = "watch.watchEnabled"

    # Fallback to legacy location if neo-watch.xml does not exist
    if ($null -eq $CFInstance.Settings.Watch) {
        $inspectLocation = "Runtime"
        $inspectKeyName = "inspectTemplate"
    }

    $chk_inspect = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $inspectLocation -SettingName $inspectKeyName -ExpectedValue "False"
    if (-not $chk_inspect.Compliant) {
        $findings++
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_inspect
    $FindingDetails += "" | Out-String

    # 10. Maximum number of POST request parameters (Supports CF2025 'postParametersLimit' and Legacy 'postlimit')
    $postKeyName = "postParametersLimit"
    if ($null -eq $CFInstance.Settings.Runtime.postParametersLimit) {
        $postKeyName = "postlimit"
    }

    $chk_post = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $postKeyName -ExpectedValue "50"
    if (-not $chk_post.Compliant) {
        $findings++
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_post
    $FindingDetails += "" | Out-String

    # 11. Maximum Output Buffer Size (Supports CF2025 'maxOutputBufferSize' and Legacy 'outBuffer')
    $bufferKeyName = "maxOutputBufferSize"
    if ($null -eq $CFInstance.Settings.Runtime.maxOutputBufferSize) {
        $bufferKeyName = "outBuffer"
    }

    $chk_buffer = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $bufferKeyName -ExpectedValue ""
    $chk_buffer = & $CheckNumericThreshold -SettingObj $chk_buffer -MaxAllowed 1024
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_buffer
    $FindingDetails += "" | Out-String

    # 12. Max Unzip Ratio (Supports CF2025 'maxUnzip' and Legacy 'maxunzipratio')
    $unzipKeyName = "maxUnzip"
    if ($null -eq $CFInstance.Settings.Runtime.maxUnzip) {
        $unzipKeyName = "maxunzipratio"
    }

    $chk_unzip = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $unzipKeyName -ExpectedValue ""
    $chk_unzip = & $CheckNumericThreshold -SettingObj $chk_unzip -MaxAllowed 100
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_unzip
    $FindingDetails += "" | Out-String

    # 13. Request Throttle Threshold
    $throttleKeyName = "throttle-threshold"
    $chk_throttle = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $throttleKeyName -ExpectedValue ""
    $chk_throttle = & $CheckNumericThreshold -SettingObj $chk_throttle -MaxAllowed 4
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_throttle
    $FindingDetails += "" | Out-String

    # 14. Disable CFC Type check (Supports CF2025 'cfcTypeCheckEnabled' and Legacy 'disableCfcTypeCheck')
    $cfcTypeKeyName = "cfcTypeCheckEnabled"
    $cfcTypeExpected = "True" # Modern: Type Check must be Enabled (True)

    if ($null -eq $CFInstance.Settings.Runtime.cfcTypeCheckEnabled) {
        $cfcTypeKeyName = "disableCfcTypeCheck"
        $cfcTypeExpected = "False" # Legacy: Disable Type Check must be False
    }

    $chk_cfcType = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $cfcTypeKeyName -ExpectedValue $cfcTypeExpected
    if (-not $chk_cfcType.Compliant) {
        $findings++
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_cfcType
    $FindingDetails += "" | Out-String

    # 15. Prefix serialized JSON with (Supports 'secureJSON')
    $jsonKeyName = "secureJSON"

    $chk_json = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $jsonKeyName -ExpectedValue "True"
    if (-not $chk_json.Compliant) {
        $findings++
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_json
    $FindingDetails += "" | Out-String

    # 16. Enable Global Script Protection (Supports 'scriptprotect')
    # Compliant value is the exact protected scopes string: "FORM,URL,COOKIE,CGI"
    $chk_scriptProtect = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation "Runtime" -SettingName "scriptprotect" -ExpectedValue "FORM,URL,COOKIE,CGI"

    if (-not $chk_scriptProtect.Compliant) {
        $findings++
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_scriptProtect
    $FindingDetails += "" | Out-String

    # 17. Default ScriptSrc Directory
    $chk_scriptSrc = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "cfformscriptsrc" -ExpectedValue ""
    if ("$($chk_scriptSrc.FoundValue)" -eq "/cf_scripts/scripts/") {
        $chk_scriptSrc.Compliant = $false; $chk_scriptSrc.ExpectedValue = "Not '/cf_scripts/scripts/'"; $findings++
    }
    else {
        $chk_scriptSrc.Compliant = $true; $chk_scriptSrc.ExpectedValue = "Not '/cf_scripts/scripts/'"
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_scriptSrc
    $FindingDetails += "" | Out-String

    # 18. Blocked file extensions for CFFile uploads
    $chk_blockExt = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "blockedExtForFileUpload" -ExpectedValue ""
    $chk_blockExt = & $CheckNotEmpty -SettingObj $chk_blockExt
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_blockExt
    $FindingDetails += "" | Out-String

    # 19. Missing Template Handler (Supports CF2025 'missing_template' and Legacy 'missingTemplate')
    $missingTmplKeyName = "missing_template"
    if ($missingTmplKeyName -notin ($CFInstance.Settings.Runtime | Get-Member -MemberType NoteProperty).Name) {
        $missingTmplKeyName = "missingTemplate"
    }

    $chk_missingTmpl = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $missingTmplKeyName -ExpectedValue ""
    $chk_missingTmpl = & $CheckNotEmpty -SettingObj $chk_missingTmpl

    # Only attempt to validate the physical file if a path is actually configured
    if ($chk_missingTmpl.Compliant) {
        # Construct the physical path: InstanceRoot/wwwroot + Configured Path
        $relativePath = $chk_missingTmpl.FoundValue -replace '^/', '' # Strip leading slash to prevent root override in Join-Path
        $physicalPath = Join-Path $CFInstance.InstanceRoot "wwwroot\$relativePath"

        if (Test-Path $physicalPath) {
            $chk_missingTmpl.ExpectedValue = "File Exists ($physicalPath)"
            $chk_missingTmpl.Compliant = $true
        }
        else {
            $chk_missingTmpl.ExpectedValue = "File Exists ($physicalPath)"
            $chk_missingTmpl.Compliant = $false
            $script:findings++
        }
    }

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_missingTmpl
    $FindingDetails += "" | Out-String

    # 20. Site-wide Error Handler (Must not be blank AND the template must physically exist)
    $siteErrorKeyName = "site_wide"
    if ($null -eq $CFInstance.Settings.Runtime.site_wide) {
        $siteErrorKeyName = "siteWideErrorHandler"
    }

    $chk_siteError = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $siteErrorKeyName -ExpectedValue ""
    $chk_siteError = & $CheckNotEmpty -SettingObj $chk_siteError

    # Only attempt to validate the physical file if a path is actually configured
    if ($chk_siteError.Compliant) {
        # Construct the physical path: InstanceRoot/wwwroot + Configured Path
        $relativePath = $chk_siteError.FoundValue -replace '^/', '' # Strip leading slash
        $physicalPath = Join-Path $CFInstance.InstanceRoot "wwwroot\$relativePath"

        if (Test-Path $physicalPath) {
            $chk_siteError.ExpectedValue = "File Exists ($physicalPath)"
            $chk_siteError.Compliant = $true
        }
        else {
            $chk_siteError.ExpectedValue = "File Exists ($physicalPath)"
            $chk_siteError.Compliant = $false
            $script:findings++
        }
    }

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $chk_siteError

    # Evaluate final STIG status
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279051 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279051
        STIG ID    : APAS-CF-000275
        Rule ID    : SV-279051r1171473_rule
        CCI ID     : CCI-000381
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must have the sample data directories removed.
        DiscussMD5 : E3F5EA60BB47E7D55AC099F2DDAD6AE0
        CheckMD5   : AE28438B5C06EFA5DCFEEAF938865C0D
        FixMD5     : CE72C071D895EFDE658E518AB1441FC1
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0

    # Define the base physical path for the active ColdFusion instance
    $rootPath = $CFInstance.InstanceRoot

    # -------------------------------------------------------------
    # Check 1: Verify the "db" subdirectory does not exist
    # -------------------------------------------------------------
    $dbPath = Join-Path $rootPath "db"
    if (Test-Path $dbPath) {
        $findings++
        $FindingDetails += "Directory:`t`t$dbPath`r`nStatus:`t`tFound (Prohibited)`r`nCompliant:`t[Finding]`r`n`r`n"
    }
    else {
        $FindingDetails += "Directory:`t`t$dbPath`r`nStatus:`t`tNot Found (Removed)`r`nCompliant:`tTrue`r`n`r`n"
    }

    # -------------------------------------------------------------
    # Check 2: Verify the "cfx" subdirectory does not exist
    # -------------------------------------------------------------
    $cfxPath = Join-Path $rootPath "cfx"
    if (Test-Path $cfxPath) {
        $findings++
        $FindingDetails += "Directory:`t`t$cfxPath`r`nStatus:`t`tFound (Prohibited)`r`nCompliant:`t[Finding]`r`n`r`n"
    }
    else {
        $FindingDetails += "Directory:`t`t$cfxPath`r`nStatus:`t`tNot Found (Removed)`r`nCompliant:`tTrue`r`n`r`n"
    }

    # -------------------------------------------------------------
    # Check 3: "gateway" directory must not exist UNLESS "eventgateways" is installed
    # -------------------------------------------------------------
    $gatewayPath = Join-Path $rootPath "gateway"
    $isGatewayInstalled = [bool]($CFInstance.InstalledPackages | Where-Object { $_.Name -eq 'eventgateways' })

    if (Test-Path $gatewayPath) {
        if (-not $isGatewayInstalled) {
            $findings++
            $FindingDetails += "Directory:`t`t$gatewayPath`r`nStatus:`t`tFound (eventgateways package NOT installed)`r`nCompliant:`t[Finding]`r`n`r`n"
        }
        else {
            $FindingDetails += "Directory:`t`t$gatewayPath`r`nStatus:`t`tFound (Authorized by active eventgateways package)`r`nCompliant:`tTrue`r`n`r`n"
        }
    }
    else {
        $FindingDetails += "Directory:`t`t$gatewayPath`r`nStatus:`t`tNot Found (Removed)`r`nCompliant:`tTrue`r`n`r`n"
    }

    # -------------------------------------------------------------
    # Check 4: "gql" directory must not exist UNLESS "graphqlclient" is installed
    # -------------------------------------------------------------
    $gqlPath = Join-Path $rootPath "gql"
    $isGqlInstalled = [bool]($CFInstance.InstalledPackages | Where-Object { $_.Name -eq 'graphqlclient' })

    if (Test-Path $gqlPath) {
        if (-not $isGqlInstalled) {
            $findings++
            $FindingDetails += "Directory:`t`t$gqlPath`r`nStatus:`t`tFound (graphqlclient package NOT installed)`r`nCompliant:`t[Finding]`r`n`r`n"
        }
        else {
            $FindingDetails += "Directory:`t`t$gqlPath`r`nStatus:`t`tFound (Authorized by active graphqlclient package)`r`nCompliant:`tTrue`r`n`r`n"
        }
    }
    else {
        $FindingDetails += "Directory:`t`t$gqlPath`r`nStatus:`t`tNot Found (Removed)`r`nCompliant:`tTrue`r`n`r`n"
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279052 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279052
        STIG ID    : APAS-CF-000285
        Rule ID    : SV-279052r1171523_rule
        CCI ID     : CCI-000381
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must have the CFSTAT feature disabled when not in use.
        DiscussMD5 : B252FD67640C6E251B7E4EB660591EB6
        CheckMD5   : 413ECBE35243DC9552CF527666B8B90E
        FixMD5     : 6AF4EBA75301526B3A2EF2B199F025CF
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    # DYNAMIC COMPATIBILITY: Detect if we are running on modern (CF21+) or legacy (CF18-)
    $SettingLocation = "Metric"
    $SettingName = "cfstat"

    # Fallback to legacy location (neo-debug.xml -> cfstatenabled) if neo-metric.xml does not exist
    if ($null -eq $CFInstance.Settings.Metric) {
        $SettingLocation = "Debug"
        $SettingName = "cfstatenabled"
    }

    $ExpectedValue = "False"

    # Query the CFSTAT enabled setting dynamically
    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279053 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279053
        STIG ID    : APAS-CF-000290
        Rule ID    : SV-279053r1171525_rule
        CCI ID     : CCI-000381
        Rule Name  : SRG-APP-000141-AS-000095
        Rule Title : ColdFusion must disable the In-Memory File System.
        DiscussMD5 : 485231EDAE9D02C33D202C4F21F81B78
        CheckMD5   : FF95FEFA4DFA92467E5EFC64AD3EAC69
        FixMD5     : 5DFAA852864466730F4717F993A89EE1
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Runtime"
    $SettingName = "enableInMemoryFileSystem"
    $ExpectedValue = "False"

    # Query the In-Memory File System setting
    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279055 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279055
        STIG ID    : APAS-CF-000310
        Rule ID    : SV-279055r1171527_rule
        CCI ID     : CCI-000162, CCI-000164, CCI-000172, CCI-000764, CCI-000765, CCI-000795, CCI-001499, CCI-001953, CCI-001954, CCI-002009, CCI-002010, CCI-002011, CCI-002014, CCI-003628
        Rule Name  : SRG-APP-000149-AS-000102
        Rule Title : ColdFusion must be using an enterprise solution for authentication.
        DiscussMD5 : 31C2B68C3B4BD94019AE68DAD8A3BE61
        CheckMD5   : 64D78A39DCB4548771B9FD7FE8AFAAA2
        FixMD5     : F15893D613F6FDADFF002CFA0FA21716
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Security"
    $SettingName = "ExternalAuth"
    $ExpectedValue = "Ldap"

    # Query the External Authentication setting
    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue

    # Handle cases where the setting might not exist, which is also a finding.
    if ($FoundSetting.State -eq "Not Found") {
        $FoundSetting.FoundValue = "NONE (Setting not found)"
        $FoundSetting.Compliant = $false
    }

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279057 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279057
        STIG ID    : APAS-CF-000335
        Rule ID    : SV-279057r1171529_rule
        CCI ID     : CCI-000196
        Rule Name  : SRG-APP-000171-AS-000119
        Rule Title : ColdFusion must store only encrypted representations of passwords.
        DiscussMD5 : 1013CE70EEBF58E13B7A80F730C099B2
        CheckMD5   : D0A1BA6E4C3038A96143CC71A0F9BBDF
        FixMD5     : ABACAF1C019EC73B9520A26B37F3A4CD
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0
    $SettingLocation = "Updates.proxy"

    # -------------------------------------------------------------
    # Check 1: Get Proxy hostname
    # -------------------------------------------------------------
    $SettingName = "hostname"

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting -NoComplianceCheck
    $FindingDetails += "" | Out-String

    # -------------------------------------------------------------
    # Check 2: Check Proxy username
    # -------------------------------------------------------------
    $SettingName = "username"
    $ExpectedValue = ""

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
    $FindingDetails += "" | Out-String

    if ($FoundSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Check 3: Check Proxy password
    # -------------------------------------------------------------
    $SettingName = "password"
    $ExpectedValue = ""

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    if ($FoundSetting.FoundValue) {
        $FoundSetting.FoundValue = "********"
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279058 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279058
        STIG ID    : APAS-CF-000345
        Rule ID    : SV-279058r1207648_rule
        CCI ID     : CCI-000197
        Rule Name  : SRG-APP-000172-AS-000120
        Rule Title : ColdFusion must transmit only encrypted representations of passwords to NoSQL data sources.
        DiscussMD5 : 5841973E0BEE4E371B62B39F3F7AC59E
        CheckMD5   : C9D91359865F4D79A887D180A1F71195
        FixMD5     : D97BCB7326C4B60A527A3E23B42C64F9
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0
    $SettingLocation = "Nosql-Datasource"

    # Check if the Nosql-Datasource settings object exists
    if ($null -ne $CFInstance.Settings.'Nosql-Datasource') {

        # Get all configured datasources by iterating through the properties of the object, skipping the ConfigFilePath
        $datasources = $CFInstance.Settings.'Nosql-Datasource'.PSObject.Properties | Where-Object { $_.Name -ne 'ConfigFilePath' }

        if (($datasources | Measure-Object).Count -gt 0) {
            foreach ($dsProperty in $datasources) {
                $dsName = $dsProperty.Name
                $FindingDetails += "--- NoSQL Datasource: $dsName ---" | Out-String

                # Check the 'ssl' setting for the current datasource
                $CurrentSettingLocation = "$SettingLocation.$dsName"
                $SettingName = "ssl"
                $ExpectedValue = "YES" # As shown in your screenshot for a compliant setting

                $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $CurrentSettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue

                $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
                $FindingDetails += "" | Out-String

                if ($FoundSetting.Compliant -ne $true) {
                    $findings++
                }
            }
        }
        else {
            $FindingDetails += "No NoSQL datasources are configured on this instance." | Out-String
        }
    }
    else {
        $FindingDetails += "NoSQL datasource configuration file not found or parsed." | Out-String
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        # No findings, or no datasources configured
        $Status = "NF"
    }
    else {
        # At least one datasource was not compliant
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279059 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279059
        STIG ID    : APAS-CF-000350
        Rule ID    : SV-279059r1207648_rule
        CCI ID     : CCI-000197
        Rule Name  : SRG-APP-000172-AS-000120
        Rule Title : ColdFusion must only transmit encrypted representations of passwords to the Solr Server.
        DiscussMD5 : F70316C21605319A789D6C022D2EE87E
        CheckMD5   : B20AAC10A5390E04AF62448535E8B529
        FixMD5     : 3EFA08152FA0F5C30EF0036DA51FEB37
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0
    $SettingLocation = "Solr"

    # -------------------------------------------------------------
    # Check 1: Applicability and Localhost Exemption
    # -------------------------------------------------------------

    # First, check if the Solr configuration exists. If not, the package isn't installed/configured.
    if ($null -eq $CFInstance.Settings.Solr) {
        $FindingDetails += "Solr package not installed or configured so this requirement is NA." | Out-String
        $Status = "NA" # Set status to Not Applicable
    }
    else {
        # Solr is configured, so proceed with checks.
        # Get the hostname to check for the 'localhost' exemption.
        $HostSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "solrhost"
        $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $HostSetting -NoComplianceCheck
        $FindingDetails += "" | Out-String

        if ($HostSetting.FoundValue -eq "localhost") {
            $Status = "NF"
        }
        else {
            # Host is not localhost, so encryption checks are required.

            # -------------------------------------------------------------
            # Check 2: Verify "httpsenabled" is YES
            # -------------------------------------------------------------
            $SettingName = "httpsenabled"
            $ExpectedValue = "YES"

            $HttpsEnabledSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $HttpsEnabledSetting
            $FindingDetails += "" | Out-String

            if ($HttpsEnabledSetting.Compliant -ne $true) {
                $findings++
            }

            # -------------------------------------------------------------
            # Check 3: Verify "solrhttpsport" is not zero
            # -------------------------------------------------------------
            $SettingName = "solrhttpsport"

            # We use a regex to check that the value is not a single digit '0'.
            $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue '^(?!0$).+' -IsRegEx

            # Manually set ExpectedValue for cleaner reporting.
            $FoundSetting.ExpectedValue = "Not 0"

            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

            if ($FoundSetting.Compliant -ne $true) {
                $findings++
            }

            # -------------------------------------------------------------
            # Evaluate Final STIG Status for remote host
            # -------------------------------------------------------------
            if ($findings -eq 0) {
                $Status = "NF"
            }
            else {
                $Status = "O"
            }
        }
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279060 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279060
        STIG ID    : APAS-CF-000355
        Rule ID    : SV-279060r1207648_rule
        CCI ID     : CCI-000197, CCI-000366, CCI-002385
        Rule Name  : SRG-APP-000172-AS-000120
        Rule Title : ColdFusion must transmit only encrypted representations of passwords to the mail server.
        DiscussMD5 : B99954F1C901FB5F176B74DBECBABFA2
        CheckMD5   : 231E725F279E0985D462FA3344D2C296
        FixMD5     : 17430BCAD2C0689AD1290B0ACC1C9265
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0
    $SettingLocation = "Mail"

    # -------------------------------------------------------------
    # Check 1: Applicability and Server Configuration
    # -------------------------------------------------------------

    # First, check if the Mail configuration exists.
    if ($null -eq $CFInstance.Settings.Mail) {
        $FindingDetails += "Mail package not installed or configured so this requirement is NA." | Out-String
        $Status = "NA" # Set status to Not Applicable
    }
    else {
        # Mail is configured, so proceed. Check if a server is defined.
        $ServerSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "server"

        if ([string]::IsNullOrEmpty($ServerSetting.FoundValue)) {
            $FindingDetails += "No mail server is configured." | Out-String
            $Status = "NF"
        }
        else {
            # A mail server is configured. Proceed with all checks.
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $ServerSetting -NoComplianceCheck
            $FindingDetails += "" | Out-String

            # -------------------------------------------------------------
            # Check 2: Encryption (SSL/TLS)
            # This only applies if a username is set.
            # -------------------------------------------------------------
            $UsernameSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "username"
            if ($UsernameSetting.State -eq "Found" -and -not [string]::IsNullOrEmpty($UsernameSetting.FoundValue)) {
                $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $UsernameSetting -NoComplianceCheck
                $FindingDetails += "" | Out-String
                $TlsSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "usetls" -ExpectedValue "True"
                $SslSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "usessl" -ExpectedValue "True"

                # If neither TLS nor SSL is enabled, it's a finding.
                if ($TlsSetting.Compliant -ne "True" -and $SslSetting.Compliant -ne "True") {
                    $findings++
                }
                $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $TlsSetting
                $FindingDetails += "" | Out-String
                $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $SslSetting
                $FindingDetails += "" | Out-String
            }

            # -------------------------------------------------------------
            # Check 3: Mail Spooling
            # Finding if spooling is enabled ('spoolenable' = True)
            # -------------------------------------------------------------
            $SettingName = "spoolenable"
            $ExpectedValue = "True"
            $SpoolSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $SpoolSetting
            $FindingDetails += "" | Out-String
            if ($SpoolSetting.Compliant -ne $true) {
                $findings++
            }

            # -------------------------------------------------------------
            # Check 4: Connection Timeout
            # -------------------------------------------------------------
            $SettingName = "timeout"
            $ExpectedValue = "15"
            $TimeoutSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
            # The value must be 15 or less.
            if ($TimeoutSetting.State -eq "Found" -and [int]$TimeoutSetting.FoundValue -gt 15) {
                $TimeoutSetting.Compliant = $false
                $findings++
            }
            else {
                $TimeoutSetting.Compliant = $true
            }
            $TimeoutSetting.ExpectedValue = "<= 15"
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $TimeoutSetting
            $FindingDetails += "" | Out-String

            # -------------------------------------------------------------
            # Check 5: Mail Logging Enabled
            # -------------------------------------------------------------
            $SettingName = "mailsentloggingenable"
            $ExpectedValue = "True"
            $LoggingSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $LoggingSetting
            $FindingDetails += "" | Out-String
            if ($LoggingSetting.Compliant -ne $true) {
                $findings++
            }

            # -------------------------------------------------------------
            # Check 6: Log Severity
            # -------------------------------------------------------------
            $SettingName = "severity"
            $ExpectedValue = "warning"
            $SeveritySetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $SeveritySetting
            if ($SeveritySetting.Compliant -ne $true) {
                $findings++
            }

            # -------------------------------------------------------------
            # Evaluate Final STIG Status
            # -------------------------------------------------------------
            if ($findings -eq 0) {
                $Status = "NF"
            }
            else {
                $Status = "O"
            }
        }
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279062 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279062
        STIG ID    : APAS-CF-000375
        Rule ID    : SV-279062r1207648_rule
        CCI ID     : CCI-000197
        Rule Name  : SRG-APP-000172-AS-000120
        Rule Title : JVM Arguments must be configured for encryption.
        DiscussMD5 : B9EA6D8EBB677152B44CB58476FEE8F9
        CheckMD5   : F36CBB027EEE9206A41BE44F4D043595
        FixMD5     : 5DA19158EA33E4755E81EF20F5C2371E
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Jvm"
    $SettingName = "java.args"
    $ExpectedValue = "Not Contains 'Dhttp.proxyHost'"

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    if ($FoundSetting.FoundValue -match "Dhttp\.proxyHost") {
        $FoundSetting.Compliant = $false
    }
    else {
        $FoundSetting.Compliant = $true
    }

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($FoundSetting.Compliant) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279073 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279073
        STIG ID    : APAS-CF-000555
        Rule ID    : SV-279073r1171560_rule
        CCI ID     : CCI-002385
        Rule Name  : SRG-APP-000295-AS-000263
        Rule Title : ColdFusion must set a maximum session timeout value.
        DiscussMD5 : 0B11473582F0697C49D92E3A03D69143
        CheckMD5   : F0ABE491373BD0015BA3B4F4353EBDB0
        FixMD5     : CCCF96FBF0FE61336CB039AE2FA09330
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Runtime.session"
    $SettingName = "maximum_timeout"
    $ExpectedValue = "0,1,0,0"

    # Define the maximum compliant timespan (1 hour)
    $MaxAllowedTimeSpan = New-TimeSpan -Hours 1

    # Get the setting from the ColdFusion instance
    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FoundSetting.ExpectedValue = "<= 1 Hour (0,1,0,0)" # Set a clear expected value for the report

    # Check if the setting was found before trying to parse it
    if ($FoundSetting.State -eq "Found" -and -not [string]::IsNullOrEmpty($FoundSetting.FoundValue)) {
        try {
            # Parse the 'Days,Hours,Minutes,Seconds' string
            $timeParts = $FoundSetting.FoundValue.Split(',')
            $days = [int]$timeParts[0]
            $hours = [int]$timeParts[1]
            $minutes = [int]$timeParts[2]
            $seconds = [int]$timeParts[3]

            # Create a TimeSpan object from the parsed parts
            $FoundTimeSpan = New-TimeSpan -Days $days -Hours $hours -Minutes $minutes -Seconds $seconds

            # Compare the found TimeSpan to the maximum allowed
            if ($FoundTimeSpan -gt $MaxAllowedTimeSpan) {
                # If the configured timeout is greater than 1 hour, it is not compliant
                $FoundSetting.Compliant = $false
            }
            else {
                $FoundSetting.Compliant = $true
            }
        }
        catch {
            # Handle cases where the time string is malformed
            $FindingDetails += "Could not parse the time value: '$($FoundSetting.FoundValue)'." | Out-String
            $FoundSetting.Compliant = $false
        }
    }
    else {
        # If the setting is not found, it is also considered not compliant
        $FoundSetting.Compliant = $false
    }

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($FoundSetting.Compliant -eq $true) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279074 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279074
        STIG ID    : APAS-CF-000580
        Rule ID    : SV-279074r1171609_rule
        CCI ID     : CCI-002314
        Rule Name  : SRG-APP-000315-AS-000094
        Rule Title : ColdFusion must control remote access to the Administrator Console.
        DiscussMD5 : D54EE03BB9D1F3041E1B8C8C4A9826AE
        CheckMD5   : 19DDE7FB6DCCB6C3AECC293A59791D38
        FixMD5     : 2C2F0448A9347D47011606FCF7597C0A
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Security"
    $SettingName = "allowedAdminIPList"
    $ExpectedValue = "Contains specific, non-wildcard IP addresses"

    # Get the setting from the ColdFusion instance
    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue

    # Check for compliance based on the STIG rule
    # A finding occurs if the list is blank (NULL) or contains a wildcard (*).
    if ($FoundSetting.State -eq "Found" -and -not [string]::IsNullOrEmpty($FoundSetting.FoundValue)) {
        # The setting exists and has a value. Now check for wildcards.
        # A common wildcard is '*' which means any IP address.
        if ($FoundSetting.FoundValue -match '\*') {
            # Found a wildcard, which is not compliant.
            $FoundSetting.Compliant = $false
        }
        else {
            # The list exists and contains no wildcards, which is compliant.
            $FoundSetting.Compliant = $true
        }
    }
    else {
        # The setting was not found or is empty, which is not compliant.
        $FoundSetting.Compliant = $false
    }

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting -NoComplianceCheck

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($FoundSetting.Compliant -ne $true) {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279075 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279075
        STIG ID    : APAS-CF-000585
        Rule ID    : SV-279075r1171564_rule
        CCI ID     : CCI-000366, CCI-002314
        Rule Name  : SRG-APP-000315-AS-000094
        Rule Title : ColdFusion must control remote access to Exposed Services.
        DiscussMD5 : BDF11328C336917E1AA910DC33AC73C1
        CheckMD5   : E8C62F0351EFD5B653739D6F346775A5
        FixMD5     : 699494C0FE7B73D8E505E4C0F1011FAC
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Security"
    $SettingName = "allowedIPList"
    $ExpectedValue = "Contains specific, non-wildcard IP addresses"

    # Get the setting from the ColdFusion instance
    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue

    # Check for compliance based on the STIG rule
    # A finding occurs if the list is blank (NULL) or contains a wildcard (*).
    if ($FoundSetting.State -eq "Found") {
        # The setting exists and has a value. Now check for wildcards.
        # A common wildcard is '*' which means any IP address.
        if ($FoundSetting.FoundValue -match '\*') {
            # Found a wildcard, which is not compliant.
            $FoundSetting.Compliant = $false
        }
        else {
            # The list exists and contains no wildcards, which is compliant.
            $FoundSetting.Compliant = $true
        }
    }
    else {
        # The setting was not found or is empty, which is not compliant.
        $FoundSetting.Compliant = $false
    }

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting -NoComplianceCheck

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($FoundSetting.Compliant -ne $true) {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279076 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279076
        STIG ID    : APAS-CF-000610
        Rule ID    : SV-279076r1172835_rule
        CCI ID     : CCI-001849
        Rule Name  : SRG-APP-000357-AS-000038
        Rule Title : ColdFusion must allocate log record storage capacity.
        DiscussMD5 : F520FEA984394254BA320FCCD9C5C73F
        CheckMD5   : 95B2FAA1FB6C8BC4294AEE048172919B
        FixMD5     : 087CE79BC72316E752D297196E7D72C8
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0
    $SettingLocation = "Logging"

    # -------------------------------------------------------------
    # Check 1: Gather Configuration Values
    # -------------------------------------------------------------
    $LogDirSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "logDirectory"
    $MaxSizeSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "maxFileSize"
    $MaxArchivesSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "maxFileBackup"

    $logDirectory = $LogDirSetting.FoundValue
    # Convert maxFileSize from Bytes to KiloBytes for calculation
    $maxFileSizeKB = [Math]::Round(($MaxSizeSetting.FoundValue / 1024), 0)
    $maxArchives = $MaxArchivesSetting.FoundValue

    # -------------------------------------------------------------
    # Check 2: Perform Calculations
    # -------------------------------------------------------------
    if (-not (Test-Path $logDirectory)) {
        $FindingDetails += "Log Directory '$logDirectory' does not exist. Cannot perform check." | Out-String
        $findings++
    }
    else {
        # Get the drive from the log directory path
        $logDrive = (Get-Item -Path $logDirectory).PSDrive.Name
        $driveInfo = Get-PSDrive -Name $logDrive
        $availableSpaceKB = [Math]::Round(($driveInfo.Free / 1024), 2)

        # Count the number of unique log file base names (e.g., 'application', 'audit', etc.)
        $logFiles = Get-ChildItem -Path $logDirectory -Filter "*.log" | Select-Object @{N = 'BaseName'; E = {$_.BaseName.Split('.')[0]}} -Unique
        $numberOfLogTypes = ($logFiles | Measure-Object).Count

        # Calculate potential storage consumption
        # Formula: (1 current log + archives) * size per file * number of log types
        [int]$potentialStorageKB = ([int]$maxArchives + 1) * [int]$maxFileSizeKB * [int]$numberOfLogTypes

        # Create a custom setting object for reporting the calculation results
        $CalcSetting = [PSCustomObject]@{
            Name          = "Log Storage Calculation"
            State         = "Calculated"
            FoundValue    = "$([Math]::Round($potentialStorageKB / 1024 / 1024, 2)) GB" # Display in GB for readability
            ExpectedValue = "Less than available disk space ($([Math]::Round($availableSpaceKB / 1024 / 1024, 2)) GB)"
            Compliant     = ($potentialStorageKB -lt $availableSpaceKB)
            ConfigFile    = $LogDirSetting.ConfigFile
        }

        $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $CalcSetting
        if ($CalcSetting.Compliant -ne $true) {
            $findings++
        }
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279077 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279077
        STIG ID    : APAS-CF-000640
        Rule ID    : SV-279077r1171570_rule
        CCI ID     : CCI-001890
        Rule Name  : SRG-APP-000374-AS-000210
        Rule Title : ColdFusion must record time stamps for log records that can be mapped system time.
        DiscussMD5 : 0CB99325A496C088F18A2EC28050AB27
        CheckMD5   : A4D5711A65EC545D1AE79514C0384CF9
        FixMD5     : FE53E63CF3819E91F0E8DC9FA81A07A7
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Jvm"
    $SettingName = "java.args"
    $ExpectedValue = '-Duser.\timezone='

    # Get the setting from the ColdFusion instance
    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue -IsRegEx

    # Check if the Jvm settings or the java.args property were found.
    if ($FoundSetting.State -ne "Found") {
        # Per our rule, if the setting cannot be verified because the file/property is missing, it is a finding.
        $FoundSetting.Compliant = $false
        $FoundSetting.FoundValue = "jvm.config file or java.args property not found."
    }
    else {
        # The java.args string was found. Check if it contains the required timezone argument.
        if ($FoundSetting.FoundValue -match "-Duser\.timezone=") {
            # The argument exists, which is compliant.
            $FoundSetting.Compliant = $true
        }
        else {
            # The argument does not exist, which is a finding.
            $FoundSetting.Compliant = $false
        }
    }

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($FoundSetting.Compliant -eq $true) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279079 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279079
        STIG ID    : APAS-CF-000735
        Rule ID    : SV-279079r1171576_rule
        CCI ID     : CCI-002385
        Rule Name  : SRG-APP-000435-AS-000163
        Rule Title : ColdFusion must set Request Tuning configurations.
        DiscussMD5 : CA665F34F690AA88D0C59899886A7A36
        CheckMD5   : 936B2E78910279DEB84D95A871F01674
        FixMD5     : 8A363EFAFBE5DA49BF4D2D4CA647033F
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0
    $SettingLocation = "Runtime"

    # -------------------------------------------------------------
    # Check 1: Maximum simultaneous Report threads
    # -------------------------------------------------------------
    $SettingName = "numSimultaneousReports"
    $ExpectedValue = "1"
    $ReportThreadsSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $ReportThreadsSetting
    $FindingDetails += "" | Out-String
    if ($ReportThreadsSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Check 2: Maximum simultaneous Template requests
    # -------------------------------------------------------------
    $SettingName = "requestlimit"
    $ExpectedValue = "1"
    $RequestLimitSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $RequestLimitSetting.ExpectedValue = ">= 24"
    if ($RequestLimitSetting.State -eq "Found" -and [int]$RequestLimitSetting.FoundValue -lt 24) {
        $RequestLimitSetting.Compliant = $false
        $findings++
    }
    else {
        $RequestLimitSetting.Compliant = $true
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $RequestLimitSetting
    $FindingDetails += "" | Out-String

    # -------------------------------------------------------------
    # Check 3: Timeout requests waiting in queue
    # -------------------------------------------------------------
    $SettingName = "queueTimeout"
    $ExpectedValue = "1"
    $QueueTimeoutSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $QueueTimeoutSetting.ExpectedValue = "<= 5"
    if ($QueueTimeoutSetting.State -eq "Found" -and [int]$QueueTimeoutSetting.FoundValue -gt 5) {
        $QueueTimeoutSetting.Compliant = $false
        $findings++
    }
    else {
        $QueueTimeoutSetting.Compliant = $true
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $QueueTimeoutSetting
    $FindingDetails += "" | Out-String

    # -------------------------------------------------------------
    # Check 4: Request Queue Timeout Page
    # -------------------------------------------------------------
    $SettingName = "queue_timeout"
    $DefaultTimeoutPage = "/CFIDE/administrator/templates/request_timeout_error.cfm"
    $ExpectedValue = "A valid, custom, non-default page"
    $TimeoutPageSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue

    # Sub-Check 5a: Not blank and not default
    if (($TimeoutPageSetting.State -ne "Found") -or `
        ([string]::IsNullOrEmpty($TimeoutPageSetting.FoundValue)) -or ($TimeoutPageSetting.FoundValue -eq $DefaultTimeoutPage)) {
        $TimeoutPageSetting.Compliant = $false
    }
    else {
        # Sub-Check 5b: File must exist using the wwwroot convention
        $relativePath = $TimeoutPageSetting.FoundValue -replace '^/', '' # Strip leading slash
        $physicalPath = Join-Path -Path $CFInstance.InstanceRoot -ChildPath "wwwroot\$relativePath"

        if (-not (Test-Path $physicalPath)) {
            $TimeoutPageSetting.FoundValue += " (File NOT FOUND at '$physicalPath')"
            $TimeoutPageSetting.Compliant = $false
        }
        else {
            $TimeoutPageSetting.FoundValue += " (File verified at '$physicalPath')"
            $TimeoutPageSetting.Compliant = $true
        }
    }

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $TimeoutPageSetting
    if ($TimeoutPageSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279080 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279080
        STIG ID    : APAS-CF-000740
        Rule ID    : SV-279080r1171402_rule
        CCI ID     : CCI-002385
        Rule Name  : SRG-APP-000435-AS-000163
        Rule Title : ColdFusion must limit the maximum number of threads available for CFTHREAD.
        DiscussMD5 : 4FCCD837106EB53FE7085086FF534833
        CheckMD5   : 3B9AF4E9A584FEAA57DE68C1B1CAE83C
        FixMD5     : FE7FC51BE557AB11A0180E8FF49A5817
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Runtime"
    $SettingName = "cfthreadpool"
    $ExpectedValue = 1

    # Get the current setting value
    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting -NoComplianceCheck

    if ($FoundSetting.Compliant -eq $true) {
        $Status = "NF"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279083 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279083
        STIG ID    : APAS-CF-000755
        Rule ID    : SV-279083r1171449_rule
        CCI ID     : CCI-000197, CCI-002385
        Rule Name  : SRG-APP-000435-AS-000163
        Rule Title : ColdFusion must configure Data Sources to limit SQL command and configure timeout.
        DiscussMD5 : 7E852998F80C940A2DF4A44465BE71B4
        CheckMD5   : 625805CB2B78F0ABBB72F28FCF369217
        FixMD5     : 1EFA404101D2DCB98A9F6B61977CF9EB
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0
    $SettingLocation = "Datasource"

    # Get all configured datasources by iterating through the properties, skipping non-datasource keys
    $datasources = $CFInstance.Settings.$SettingLocation.PSObject.Properties | Where-Object { $_.Name -notin @('ConfigFilePath', 'maxcachecount') }

    # Iterate through each discovered data source
    if ($null -ne $datasources -and ($datasources | Measure-Object).Count -gt 0) {
        foreach ($Obj in $datasources) {
            $FindingDetails += "--- Data Source: $($Obj.Name) ---" | Out-String
            $SettingSubLocation = "$($SettingLocation).$($Obj.Name).urlmap"

            # -------------------------------------------------------------
            # Check 1: Query Timeout is not 0
            # -------------------------------------------------------------
            $SettingName = "qTimeout"
            $ExpectedValue = '^[1-9]\d*$'

            $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingSubLocation -SettingName $SettingName -ExpectedValue $ExpectedValue -IsRegEx
            $FoundSetting.ExpectedValue = "Not '0'"
            if ($FoundSetting.Compliant -ne $true) {
                $findings++
            }
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
            $FindingDetails += "" | Out-String

            # -------------------------------------------------------------
            # Check 2: Login Timeout is 5 or less
            # -------------------------------------------------------------
            $SettingName = "_logintimeout"
            $ExpectedValue = "5"

            $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingSubLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
            $FoundSetting.ExpectedValue = "<= 5"
            if ($FoundSetting.State -eq "Found" -and [int]$FoundSetting.FoundValue -gt 5) {
                $FoundSetting.Compliant = $false
                $findings++
            }
            else {
                $FoundSetting.Compliant = $true
            }
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
            $FindingDetails += "" | Out-String

            # -------------------------------------------------------------
            # Check 4: Disallowed SQL Commands (CREATE, DROP, GRANT, REVOKE, ALTER)
            # -------------------------------------------------------------
            $SettingSubLocation = "$($SettingLocation).$($Obj.Name)"
            $ExpectedValue = "False"

            $disallowedCommands = @("create", "drop", "grant", "revoke", "alter")
            foreach ($cmd in $disallowedCommands) {
                $CmdSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingSubLocation -SettingName $cmd -ExpectedValue $ExpectedValue
                if ($CmdSetting.Compliant -ne $true) {
                    $findings++
                }
                $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $CmdSetting
                $FindingDetails += "" | Out-String
            }
            $FindingDetails += "---------------------------" | Out-String
            $FindingDetails += "" | Out-String
        }
    }
    else {
        $FindingDetails += "No configured data sources found." | Out-String
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279084 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279084
        STIG ID    : APAS-CF-000760
        Rule ID    : SV-279084r1171578_rule
        CCI ID     : CCI-002385
        Rule Name  : SRG-APP-000435-AS-000163
        Rule Title : ColdFusion must not store user information in the server registry.
        DiscussMD5 : A57A227BD156D9442364BC0B4BFE6469
        CheckMD5   : FE20556147E0C8B08E3A14BC95276E87
        FixMD5     : 7506D619FDBB576C707EF017788F41FD
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0
    $SettingLocation = "Clientstore"

    # -------------------------------------------------------------
    # Check 1: Default Storage Mechanism is not Registry
    # -------------------------------------------------------------
    $SettingName = "default"
    # We use -IsRegEx with a negative lookahead to check that the value is anything BUT 'Registry'.
    $DefaultStoreSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue '^(?!Registry$).*' -IsRegEx
    # Overwrite the ExpectedValue for a cleaner report.
    $DefaultStoreSetting.ExpectedValue = "Not 'Registry'"

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $DefaultStoreSetting
    $FindingDetails += "" | Out-String
    if ($DefaultStoreSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Check 2: Purge Interval is set to 1 hour and 7 minutes
    # -------------------------------------------------------------
    $SettingName = "PURGE_INTERVAL"
    $ExpectedValue = "1:7" # The format is H:M
    $PurgeIntervalSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $PurgeIntervalSetting
    if ($PurgeIntervalSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279085 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279085
        STIG ID    : APAS-CF-000795
        Rule ID    : SV-279085r1171029_rule
        CCI ID     : CCI-002385
        Rule Name  : SRG-APP-000435-AS-000163
        Rule Title : ColdFusion must limit the in-memory size of the virtual file system.
        DiscussMD5 : 09175796E6BBD2D1A3FFD5CA06B3B730
        CheckMD5   : 3EBF0B639D06A0CC072F952D625BF959
        FixMD5     : 94EDDE7B3CFB60ADB6A1739947E32804
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Runtime"
    $SettingName = "inMemoryFileSystemLimit"

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting -NoComplianceCheck
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279086 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279086
        STIG ID    : APAS-CF-000800
        Rule ID    : SV-279086r1171032_rule
        CCI ID     : CCI-002385
        Rule Name  : SRG-APP-000435-AS-000163
        Rule Title : ColdFusion must limit the default maximum thread count for parallel functions.
        DiscussMD5 : BF18DB3BC1D407729DC2DB2C20517E82
        CheckMD5   : 73A86BA7841CC005FA7A3ABEDD85785C
        FixMD5     : CB1E154DBAE25263C0B6177826699FD5
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Runtime"
    $SettingName = "maxThreadCountForParallelCalls"

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting -NoComplianceCheck
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279087 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279087
        STIG ID    : APAS-CF-000810
        Rule ID    : SV-279087r1171035_rule
        CCI ID     : CCI-002385
        Rule Name  : SRG-APP-000435-AS-000163
        Rule Title : ColdFusion must limit the maximum post data size.
        DiscussMD5 : 39E3D683667A49D68B616E3840B5EDDD
        CheckMD5   : 58A0AB60A866BAA9FB9E1CE257B9447E
        FixMD5     : 5FD560183D13D2CD68517A35218C0273
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Runtime"
    $SettingName = "postSizeLimit"

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting -NoComplianceCheck
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279088 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279088
        STIG ID    : APAS-CF-000820
        Rule ID    : SV-279088r1171038_rule
        CCI ID     : CCI-002385
        Rule Name  : SRG-APP-000435-AS-000163
        Rule Title : ColdFusion must limit the request throttle memory.
        DiscussMD5 : B5CE60A84387A8866ECFA9A175A06D55
        CheckMD5   : A13E265DDD786A7D57824DCECBD8A8AC
        FixMD5     : C7F3D4A4F01AB136F4492426790422E0
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0
    $SettingLocation = "Runtime"

    # -------------------------------------------------------------
    # Step 1: Gather all relevant configuration values
    # -------------------------------------------------------------
    $ThrottleThresholdSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "throttle-threshold"
    $ThrottleMemorySetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "total-throttle-memory"
    $PostSizeLimitSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName "postSizeLimit"

    # -------------------------------------------------------------
    # Step 2: Perform the compliance calculation
    # -------------------------------------------------------------
    # Determine the larger of 'Request Throttle Threshold' or 'Maximum size of post data'
    $baseValue = [Math]::Max([int]$ThrottleThresholdSetting.FoundValue, [int]$PostSizeLimitSetting.FoundValue)

    # Calculate the compliant range (10x to 25x the base value)
    $lowerBound = $baseValue * 10
    $upperBound = $baseValue * 25

    # Create a custom setting object for the compliance check
    $ThrottleMemoryCheck = [PSCustomObject]@{
        Name          = "Request Throttle Memory"
        State         = $ThrottleMemorySetting.State
        FoundValue    = $ThrottleMemorySetting.FoundValue
        ExpectedValue = "Between $lowerBound and $upperBound"
        Compliant     = $false # Assume non-compliant until verified
        ConfigFile    = $ThrottleMemorySetting.ConfigFile
    }

    # Verify if the found value is within the calculated compliant range
    if (($ThrottleMemoryCheck.State -eq "Found") -and `
        ([int]$ThrottleMemoryCheck.FoundValue -ge $lowerBound) -and `
        ([int]$ThrottleMemoryCheck.FoundValue -le $upperBound)) {

        $ThrottleMemoryCheck.Compliant = $true
    }

    # Add results to the finding details
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $ThrottleMemoryCheck
    $FindingDetails += "" | Out-String
    if ($ThrottleMemoryCheck.Compliant -ne $true) {
        $findings++
    }

    # Add the base values to the report for context, without a compliance check
    $FindingDetails += "--- Calculation based on: ---" | Out-String
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $ThrottleThresholdSetting -NoExpectedValue -NoComplianceCheck
    $FindingDetails += "" | Out-String
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $PostSizeLimitSetting -NoExpectedValue -NoComplianceCheck

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279089 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279089
        STIG ID    : APAS-CF-000830
        Rule ID    : SV-279089r1171580_rule
        CCI ID     : CCI-000366, CCI-002385
        Rule Name  : SRG-APP-000435-AS-000163
        Rule Title : ColdFusion must set an organization defined maximum number of cached templates.
        DiscussMD5 : 8E272007660AB21B570706531DEF92DF
        CheckMD5   : A0845CD837CE4EE32240ECD464013319
        FixMD5     : 6CEDF0CD765299F35412A217DAE9C04E
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0
    $SettingLocation = "Runtime"

    # -------------------------------------------------------------
    # Check 1: Maximum number of cached templates
    # -------------------------------------------------------------
    $SettingName = "templateCacheSize"
    $ExpectedValue = "Between 256 and 4096"
    $TemplateCacheSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue

    # Perform the range check
    if ($TemplateCacheSetting.State -eq "Found") {
        if (([int]$TemplateCacheSetting.FoundValue -ge 256) -and ([int]$TemplateCacheSetting.FoundValue -le 4096)) {

            $TemplateCacheSetting.Compliant = $true
        }
        else {
            $TemplateCacheSetting.Compliant = $false
        }
    }

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $TemplateCacheSetting
    $FindingDetails += "" | Out-String
    if ($TemplateCacheSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Check 2: Trusted Cache is enabled
    # -------------------------------------------------------------
    $SettingName = "trustedCacheEnabled"
    $ExpectedValue = "True"
    $TrustedCacheSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $TrustedCacheSetting
    if ($TrustedCacheSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279090 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279090
        STIG ID    : APAS-CF-000835
        Rule ID    : SV-279090r1171582_rule
        CCI ID     : CCI-002385
        Rule Name  : SRG-APP-000435-AS-000163
        Rule Title : ColdFusion must set an organization defined maximum JVM heap size.
        DiscussMD5 : 4F8FCA2794A7070FEB632D72F2A34512
        CheckMD5   : 4B3A70733D2C6E8770DD5ADDA09086EF
        FixMD5     : 426106CCBDD2EF2DB8B561DF1CE661F6
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Jvm"
    $SettingName = "java.args"

    # Get the full java.args string
    $JvmArgsSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName

    # --- Maximum JVM Heap Size (-Xmx) ---
    $XmxSetting = [PSCustomObject]@{
        Name       = "Maximum JVM Heap Size (-Xmx)"
        State      = "Not Found"
        FoundValue = "Not Found"
        ConfigFile = $JvmArgsSetting.ConfigFile
    }
    if ($JvmArgsSetting.FoundValue -match "-Xmx(\d+m)") {
        $XmxSetting.State = "Found"
        $XmxSetting.FoundValue = $Matches[1]
    }
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $XmxSetting -NoExpectedValue -NoComplianceCheck
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279092 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279092
        STIG ID    : APAS-CF-000860
        Rule ID    : SV-279092r1171584_rule
        CCI ID     : CCI-002418
        Rule Name  : SRG-APP-000439-AS-000155
        Rule Title : JVM Arguments must be configured for Transport Layer Security (TLS) 1.2 or higher.
        DiscussMD5 : 2312CFDCD7D3FEAA9AF021A9F6C9E920
        CheckMD5   : F7CD7D679E27033F140A0E9A4BDDB9FF
        FixMD5     : 8536E75656FE57AFBCDB162380E1D4DE
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Jvm"
    $SettingName = "java.args"
    $ExpectedValue = '-Dhttps\.protocols=(?:TLSv1\.[23])(?:,(?:TLSv1\.[23]))*(?=\s|$)'

    # Get the full java.args string
    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue -IsRegEx
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($FoundSetting.Compliant -eq $true) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279093 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279093
        STIG ID    : APAS-CF-000875
        Rule ID    : SV-279093r1171053_rule
        CCI ID     : CCI-002418
        Rule Name  : SRG-APP-000439-AS-000155
        Rule Title : ColdFusion must configure Lightweight Directory Access Protocol (LDAP) for Transport Layer Security (TLS).
        DiscussMD5 : D2C96778C7F4DCE23A095F9E677885B2
        CheckMD5   : A0D9E587EB9D07E1E6642296D6E9E77E
        FixMD5     : F73A17DEC48D430081B5AE03E958DE85
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Security.ldapConfiguration"
    $SettingName = "isSSLEnabled"
    $ExpectedValue = "True"

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($FoundSetting.Compliant -eq $true) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279095 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279095
        STIG ID    : APAS-CF-000885
        Rule ID    : SV-279095r1171617_rule
        CCI ID     : CCI-002421
        Rule Name  : SRG-APP-000440-AS-000167
        Rule Title : JVM arguments must be configured to use approved cryptographic mechanisms to protect data in transit.
        DiscussMD5 : 856262D09E8955FD229237F3D2EFCBA1
        CheckMD5   : 97C7990A6DC698A0A754D8BDFAE3AF67
        FixMD5     : 3174B3D7A9D2FC2A10F28E2EFCF0FAC5
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Jvm"
    $SettingName = "java.args"
    $ExpectedValue = '-Dcoldfusion\.enablefipscrypto=true'

    # Get the full java.args string
    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue -IsRegEx
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($FoundSetting.Compliant -eq $true) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279096 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279096
        STIG ID    : APAS-CF-000890
        Rule ID    : SV-279096r1171589_rule
        CCI ID     : CCI-002421
        Rule Name  : SRG-APP-000440-AS-000167
        Rule Title : ColdFusion must encrypt patch retrieval.
        DiscussMD5 : E3794329AEC909AE09E6870B973FAE87
        CheckMD5   : D3B48F22B81D305A5247D864FBE3DA08
        FixMD5     : E72FFADE8A3FB3FCD2705FEAD21A6D30
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0

    # -------------------------------------------------------------
    # Check 1: Update Site URL prefixed with https://
    # -------------------------------------------------------------
    $SettingLocation = "Updates.update"
    $SettingName = "url"
    $ExpectedValue = '^https://'

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue -IsRegEx
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
    $FindingDetails += "" | Out-String

    if ($FoundSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Check 2: Packages Site URL prefixed with https://
    # -------------------------------------------------------------
    $SettingLocation = "Updates.update"
    $SettingName = "packagesurl"
    $ExpectedValue = '^https://'

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue -IsRegEx
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -gt 0) {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279097 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279097
        STIG ID    : APAS-CF-000895
        Rule ID    : SV-279097r1171591_rule
        CCI ID     : CCI-002421
        Rule Name  : SRG-APP-000440-AS-000167
        Rule Title : ColdFusion must ensure that ColdFusion Package Manager (cfpm) packages are transmitted using encrypted protocols.
        DiscussMD5 : E62697BF3E54293420B94166B4630DF1
        CheckMD5   : A51300BEE238989934B791075BC183BE
        FixMD5     : 5C46FBCF94582C6CA685D4380FE33D99
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0

    # -------------------------------------------------------------
    # Check 1: Update Site URL prefixed with https://
    # -------------------------------------------------------------
    $SettingLocation = "Updates.update"
    $SettingName = "url"
    $ExpectedValue = '^https://'

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue -IsRegEx
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
    $FindingDetails += "" | Out-String

    if ($FoundSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Check 2: Packages Site URL prefixed with https://
    # -------------------------------------------------------------
    $SettingLocation = "Updates.update"
    $SettingName = "packagesurl"
    $ExpectedValue = '^https://'

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue -IsRegEx
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279098 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279098
        STIG ID    : APAS-CF-000910
        Rule ID    : SV-279098r1172830_rule
        CCI ID     : CCI-002422
        Rule Name  : SRG-APP-000442-AS-000259
        Rule Title : The ColdFusion administrator must be using HTTPS to maintain the confidentiality and integrity of information during reception.
        DiscussMD5 : 7BBB91F7BAB39310726A5BCB50B7C790
        CheckMD5   : 0B4A9837D42671EECF3512EAE1DBCD43
        FixMD5     : 8CDAD1AD3D3E1D615A8AA200045699D1
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0

    $connectors = $CFInstance.Settings.Tomcat.Connectors | Where-Object protocol -Match "http"
    if ($null -ne $connectors -and ($connectors | Measure-Object).Count -gt 0) {
        $FindingDetails += "HTTP Connectors:" | Out-String
        $FindingDetails += "" | Out-String
        foreach ($connector in $connectors) {
            if ("SSLEnabled" -in ($connectors | Get-Member -MemberType NoteProperty).Name) {
                $State = "Found"
                $FoundValue = $connector.SSLEnabled
            }
            else {
                $State = "Not Found"
                $FoundValue = "Not Found"
            }

            $SSLEnabled = ($connector.SSLEnabled -eq $true)

            # Construct setting object to leverage formatting helper
            $settingObj = [PSCustomObject]@{
                Name          = "SSLEnabled"
                State         = $State
                ExpectedValue = "True"
                FoundValue    = $FoundValue
                ConfigFile    = $connector.ConfigFile
                Compliant     = $SSLEnabled
            }

            $FindingDetails += "Protocol:`t`t`t$($connector.protocol)" | Out-String
            $FindingDetails += "Port:`t`t`t`t$($connector.port)" | Out-String
            $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $settingObj
            $FindingDetails += "--------------------------------------------------------" | Out-String

            if ($settingObj.Compliant -ne $true) {
                $findings++
            }
        }
    }
    else {
        # Edge case: No active connectors are defined in server.xml
        $FindingDetails += "No active HTTP connectors found." | Out-String
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279099 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279099
        STIG ID    : APAS-CF-000930
        Rule ID    : SV-279099r1172837_rule
        CCI ID     : CCI-002617
        Rule Name  : SRG-APP-000454-AS-000268
        Rule Title : ColdFusion Backup Directory must be deleted.
        DiscussMD5 : 33DB75C2EB60D2AE84ADF8C1D1448C07
        CheckMD5   : 0A7C808C0AE99E0C269BC30DB03C286F
        FixMD5     : 91AEA320DE526875B5964B0BB3E76AD7
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    # Construct the path to the hotfix updates directory
    $hfUpdatesPath = Join-Path -Path $CFInstance.InstanceRoot -ChildPath "hf-updates"

    # Check if the hf-updates directory itself exists
    if (-not (Test-Path $hfUpdatesPath)) {
        # If the directory doesn't exist, there can be no backups.
        $Status = "NF"
        $FindingDetails += "hf-updates directory does not exist."
    }
    else {
        # The directory exists, so check for any subdirectories within it.
        $FindingDetails += "Path: $($hfUpdatesPath)" | Out-String
        $FindingDetails += "" | Out-String
        # Any subdirectory is considered a backup of a hotfix.
        $backupDirs = Get-ChildItem -Path $hfUpdatesPath -Directory -ErrorAction SilentlyContinue

        if (($backupDirs | Measure-Object).Count -gt 0) {
            # Backup directories were found, which is a finding.
            $Status = "O"

            $FindingDetails += "Found the following backup directories [finding]:" | Out-String
            foreach ($Item in $backupDirs) {
                $FindingDetails += $Item.FullName | Out-String
            }
        }
        else {
            $Status = "NF"
            $FindingDetails += "No backup directories found" | Out-String
        }
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279100 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279100
        STIG ID    : APAS-CF-000935
        Rule ID    : SV-279100r1171595_rule
        CCI ID     : CCI-002605
        Rule Name  : SRG-APP-000456-AS-000266
        Rule Title : ColdFusion must be set to automatically check for updates.
        DiscussMD5 : 0A3047FB51674547C78EB6ADE7E80820
        CheckMD5   : 1019D762585547624468AEE464FBB238
        FixMD5     : 8202C1256B68E47C563575D2E900D7D0
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Updates.update"
    $SettingName = "autocheck"
    $ExpectedValue = $true

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($FoundSetting.Compliant -eq $true) {
        $Status = "NF"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279101 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279101
        STIG ID    : APAS-CF-000940
        Rule ID    : SV-279101r1171077_rule
        CCI ID     : CCI-002605
        Rule Name  : SRG-APP-000456-AS-000266
        Rule Title : ColdFusion must have notifications enabled when a server update is available.
        DiscussMD5 : 4F6B1EBF3F581466218A5FC4E0A9C702
        CheckMD5   : 571F07004D1D61ABD3645B73E6415A4F
        FixMD5     : A2BE13D8FB177E1AB3A1F0B7D68636B8
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0

    # -------------------------------------------------------------
    # Check 1: "checkperiodically" is true
    # -------------------------------------------------------------
    $SettingLocation = "Updates.update"
    $SettingName = "checkperiodically"
    $ExpectedValue = $true

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
    $FindingDetails += "" | Out-String

    if ($FoundSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Check 2: "checkinterval" is 1 or greater
    # -------------------------------------------------------------
    $SettingLocation = "Updates.update"
    $SettingName = "checkinterval"
    $ExpectedValue = '^[1-9]'

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue -IsRegEx
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
    $FindingDetails += "" | Out-String

    if ($FoundSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Check 3: "emaillist" contains valid email
    # -------------------------------------------------------------
    $SettingLocation = "Updates.update.notification"
    $SettingName = "emaillist"
    $ExpectedValue = '^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?:,[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})*$'

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue -IsRegEx
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279102 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279102
        STIG ID    : APAS-CF-000995
        Rule ID    : SV-279102r1171420_rule
        CCI ID     : CCI-000366
        Rule Name  : SRG-APP-000516-AS-000237
        Rule Title : Installed versions of ColdFusion must be supported by the vendor.
        DiscussMD5 : FF79985ED55560B161FC5DD08DEEEC17
        CheckMD5   : 92DD56AB6D9B98C91D6CA053E78E81D7
        FixMD5     : AEB4375AF5D699980F140248C4503F05
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $Compliant = $true

    # EOL from https://helpx.adobe.com/support/programs/eol-matrix.html
    switch -Regex ($CFInstance.Version) {
        '2016' {
            [DateTime]$EOLDate = Get-Date "2022-02-17"
        }
        '2018' {
            [DateTime]$EOLDate = Get-Date "2024-07-13"
        }
        '2021' {
            [DateTime]$EOLDate = Get-Date "2026-11-10"
        }
        '2023' {
            [DateTime]$EOLDate = Get-Date "2029-05-16"
        }
        '2025' {
            [DateTime]$EOLDate = Get-Date "2030-02-26"
        }
        default {
            $IsLegacy = $true
        }
    }

    if ($IsLegacy) {
        $Compliant = $false
        $SupportMsg = "Legacy version is no longer supported by the vendor. [finding]" | Out-String
    }
    else {
        if ((Get-Date) -ge $EOLDate) {
            $Compliant = $false
            $SupportMsg = "Support:`tVendor support ended on $(Get-Date $EOLDate -Format "MM/dd/yyyy"). [finding]" | Out-String
        }
        else {
            $SupportMsg = "Support:`tVendor support until $(Get-Date $EOLDate -Format "MM/dd/yyyy")." | Out-String
        }
    }

    $FindingDetails += "Version:`t$($CFInstance.Version)" | Out-String
    $FindingDetails += $SupportMsg | Out-String

    if ($Compliant) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279104 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279104
        STIG ID    : APAS-CF-001015
        Rule ID    : SV-279104r1171486_rule
        CCI ID     : CCI-000366
        Rule Name  : SRG-APP-000516-AS-000237
        Rule Title : The ColdFusion Root Administrator account must have a unique username.
        DiscussMD5 : 8FA3CA21F354D014C7AC833F1B160139
        CheckMD5   : C6798E70604B5C257B5A029C364C8557
        FixMD5     : 316E234FBAB2B5301495BC28A8E4E306
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Security"
    $SettingName = "admin.userid.root"
    $ExpectedValue = "Not 'admin' or 'administrator' (case-insensitive)"

    # Get the setting from the ColdFusion instance
    $UsernameSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue

    # Check if the username is a variation of 'admin' or 'administrator'
    if (($UsernameSetting.State -eq "Found") -and `
        ($UsernameSetting.FoundValue -eq "admin" -or $UsernameSetting.FoundValue -eq "administrator")) {

        # The check is case-insensitive, so if the found value equals one of the defaults, it's a finding.
        $UsernameSetting.Compliant = $false
    }
    else {
        $UsernameSetting.Compliant = $true
    }

    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $UsernameSetting

    if ($UsernameSetting.Compliant -eq $true) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279105 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279105
        STIG ID    : APAS-CF-001020
        Rule ID    : SV-279105r1171428_rule
        CCI ID     : CCI-000366
        Rule Name  : SRG-APP-000516-AS-000237
        Rule Title : ColdFusion must protect newly created objects.
        DiscussMD5 : 230462444B68F845AF9CFBACE4377047
        CheckMD5   : 60041F58384F6898C95FA5C7B1F9EA3C
        FixMD5     : C436B2DB3A4B88862E953879DE9CE9F4
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    if (-Not($IsLinux)) {
        $Status = "NA"
        $FindingDetails = "System is not running Linux so this requirement is NA."
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279106 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279106
        STIG ID    : APAS-CF-001030
        Rule ID    : SV-279106r1171597_rule
        CCI ID     : CCI-000366, CCI-000381, CCI-002418, CCI-002420
        Rule Name  : SRG-APP-000516-AS-000237
        Rule Title : ColdFusion must be configured to set the cookie settings.
        DiscussMD5 : 223613DD0E81C34227DB33C8EB2CECD2
        CheckMD5   : 2EB960F51E3DBAFFA1ECCD503B073FB3
        FixMD5     : 772A8D84BE1C73480DB9E3FAD0486144
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0

    # -------------------------------------------------------------
    # Check 1: "sessionCookieTimeout" is -60 (-1 in GUI)
    # -------------------------------------------------------------
    $SettingLocation = "Runtime"
    $SettingName = "sessionCookieTimeout"
    $ExpectedValue = "-60"

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FoundSetting.ExpectedValue = "-1"
    $FoundSetting.FoundValue = $FoundSetting.FoundValue / 60
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
    $FindingDetails += "" | Out-String

    if ($FoundSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Check 2: "internalCookiesDisableUpdate" is $true
    # -------------------------------------------------------------
    $SettingLocation = "Runtime"
    $SettingName = "internalCookiesDisableUpdate"
    $ExpectedValue = $true

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
    $FindingDetails += "" | Out-String

    if ($FoundSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Check 3: "sessionCookieSamesite" is Lax or Strict
    # -------------------------------------------------------------
    $SettingLocation = "Runtime"
    $SettingName = "sessionCookieSamesite"
    $ExpectedValue = '(Lax|Strict)'

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue -IsRegEx
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting

    if ($FoundSetting.Compliant -ne $true) {
        $findings++
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279108 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279108
        STIG ID    : APAS-CF-001070
        Rule ID    : SV-279108r1171098_rule
        CCI ID     : CCI-000366
        Rule Name  : SRG-APP-000516-AS-000237
        Rule Title : ColdFusion must be configured to set the HTTPOnly attribute on session cookies to prevent client-side scripts from accessing the cookies.
        DiscussMD5 : 663D26C64D4695F28244763022776863
        CheckMD5   : 57F3AB9A34B0165ACB2285FBE6E4738A
        FixMD5     : 209739D2C8EC6FBFA20670080FE282A7
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Runtime"
    $SettingName = "httpOnlySessionCookie"
    $ExpectedValue = $true

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
    $FindingDetails += "" | Out-String

    if ($FoundSetting.Compliant -eq $true) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279109 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279109
        STIG ID    : APAS-CF-001075
        Rule ID    : SV-279109r1171101_rule
        CCI ID     : CCI-000366
        Rule Name  : SRG-APP-000516-AS-000237
        Rule Title : ColdFusion must be configured to set the Secure attribute on session cookies to ensure that cookies are only transmitted over secure HTTPS connections.
        DiscussMD5 : 3AD86AC6D58E3C1CC2A9DED62476D6C2
        CheckMD5   : 2F953D1E58B199B3729776E97853B048
        FixMD5     : BD88F12271A683ADA6115800920C2FFE
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $SettingLocation = "Runtime"
    $SettingName = "secureSessionCookie"
    $ExpectedValue = $true

    $FoundSetting = Get-AdobeColdFusionSetting -Instance $CFInstance -SettingLocation $SettingLocation -SettingName $SettingName -ExpectedValue $ExpectedValue
    $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
    $FindingDetails += "" | Out-String

    if ($FoundSetting.Compliant -eq $true) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279110 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279110
        STIG ID    : APAS-CF-001100
        Rule ID    : SV-279110r1171432_rule
        CCI ID     : CCI-000366
        Rule Name  : SRG-APP-000516-AS-000237
        Rule Title : ColdFusion must have the Java Runtime Environment (JRE) updated to the latest version.
        DiscussMD5 : 1787C125A61D88DDAB9AF40560EC40EE
        CheckMD5   : F99C3B7303021BD2E54EEBEE06012AA9
        FixMD5     : AD472357DE07B2896391DE48E1340D0A
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $FindingDetails += "Java Version:`t$($CFInstance.JavaVersion)" | Out-String
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279111 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279111
        STIG ID    : APAS-CF-001105
        Rule ID    : SV-279111r1171107_rule
        CCI ID     : CCI-000366
        Rule Name  : SRG-APP-000516-AS-000237
        Rule Title : ColdFusion must have CFIDE blocked in the uriworkermap.properties file.
        DiscussMD5 : D61E75363A9AAE2DC4605911BBEDC8E3
        CheckMD5   : 8ED7BE823D869AC92B8DB4CCB73DD954
        FixMD5     : D6EB1222EFC74A6E6EB7C746443B1717
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $findings = 0

    # The wsconfig directory is located in the parent directory of the instance root (e.g., C:\ColdFusion2025\config)
    $wsconfigPath = Join-Path (Split-Path -Path $CFInstance.InstanceRoot -Parent) "config\wsconfig"

    if (-not (Test-Path $wsconfigPath)) {
        # If the wsconfig directory doesn't exist, this check is not a finding as there are no web connectors.
        $FindingDetails += "wsconfig directory not found at '$wsconfigPath'. No web server connectors configured." | Out-String
        $Status = "NF"
    }
    else {
        # Find all uriworkermap.properties files within the numbered subdirectories
        $workerFiles = Get-ChildItem -Path $wsconfigPath -Filter "uriworkermap.properties" -Recurse -ErrorAction SilentlyContinue

        if ($workerFiles.Count -eq 0) {
            # This case is unlikely if wsconfig exists, but we handle it.
            $FindingDetails += "No uriworkermap.properties files found in '$wsconfigPath'." | Out-String
            $Status = "NF"
        }
        else {
            foreach ($file in $workerFiles) {
                # The expected pattern. We are no longer using -Quiet.
                $expectedPattern = "^!/CFIDE\*.+=\s*cfusion"
                $matchInfo = Select-String -Path $file.FullName -Pattern $expectedPattern | Select-Object -First 1

                # Check if a match was found
                $isCompliant = $null -ne $matchInfo

                $foundValue = "Not Found"
                if ($isCompliant) {
                    # If a match is found, include the line number in the FoundValue.
                    $foundValue = "Found (Line $($matchInfo.LineNumber))"
                }

                $FoundSetting = [PSCustomObject]@{
                    Name          = "CFIDE Block Rule"
                    State         = "Checked"
                    FoundValue    = $foundValue
                    ExpectedValue = "!/CFIDE* = cfusion"
                    Compliant     = $isCompliant
                    ConfigFile    = $file.FullName
                }

                $FindingDetails += Get-AdobeColdFusionFormattedOutput -Setting $FoundSetting
                if ($FoundSetting.Compliant -ne $true) {
                    $findings++
                }
                $FindingDetails += "" | Out-String
            }
        }
    }

    # -------------------------------------------------------------
    # Evaluate Final STIG Status
    # -------------------------------------------------------------
    if ($findings -eq 0) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

Function Get-V279129 {
    <#
    .DESCRIPTION
        Vuln ID    : V-279129
        STIG ID    : APAS-CF-000485
        Rule ID    : SV-279129r1171553_rule
        CCI ID     : CCI-001199
        Rule Name  : SRG-APP-000231-AS-000133
        Rule Title : ColdFusion must not install the Performance Monitoring Toolset (PMT) Agent Package.
        DiscussMD5 : 3E6C54D0B12445763FBD9DB5EB935D57
        CheckMD5   : 889F9A59CF8191384A08115CC7EC9D4C
        FixMD5     : 5E91FB1464DE66BBCB20558D20BF3701
    #>

    param (
        [Parameter(Mandatory = $true)]
        [String]$ScanType,

        [Parameter(Mandatory = $false)]
        [String]$AnswerFile,

        [Parameter(Mandatory = $false)]
        [String]$AnswerKey,

        [Parameter(Mandatory = $false)]
        [String]$Instance,

        [Parameter(Mandatory = $false)]
        [String]$Database,

        [Parameter(Mandatory = $false)]
        [String]$SiteName
    )

    $ModuleName = (Get-Command $MyInvocation.MyCommand).Source
    $FuncDescription = ($MyInvocation.MyCommand.ScriptBlock -split "#>")[0].split("`r`n")
    $VulnID = ($FuncDescription | Select-String -Pattern "V-\d{4,6}$").Matches[0].Value
    $RuleID = ($FuncDescription | Select-String -Pattern "SV-\d{4,6}r\d{1,}_rule$").Matches[0].Value
    $Status = "NR"  # Default to Not Reviewed.  Custom code should update as needed.
    $FindingDetails = ""
    $SeverityOverride = ""  # Acceptable values are 'CAT_I', 'CAT_II', 'CAT_III'.  Only use if STIG calls for a severity change based on specified critera.
    $Justification = ""  # If SeverityOverride is used, a justification is required.

    #---=== Begin Custom Code ===---#
    $Compliant = $true
    $Package = "pmtagent"
    $ExpectedState = "Not Installed"

    $FindingDetails += "PackageName:`t`t$($Package)" | Out-String
    $FindingDetails += "ExpectedState:`t`t$($ExpectedState)" | Out-String

    if ($Package -in ($CFInstance.InstalledPackages).Name) {
        $Compliant = $false
        $PackageData = $CFInstance.InstalledPackages | Where-Object Name -EQ $Package
        $FoundState = "Installed ($($PackageData.Name) $($PackageData.Version)) [finding]" | Out-String
    }
    else {
        $FoundState = $ExpectedState
    }
    $FindingDetails += "FoundState:`t`t$($FoundState)" | Out-String

    if ($Compliant) {
        $Status = "NF"
    }
    else {
        $Status = "O"
    }
    #---=== End Custom Code ===---#

    if ($FindingDetails.Trim().Length -gt 0) {
        $ResultHash = Get-TextHash -Text $FindingDetails.Trim() -Algorithm SHA1
    }
    else {
        if  ((Convert-Status -InputObject $Status.Trim() -Output EvalSTIG) -ne "NR") {
            throw "Attempt to set Status without providing Finding Details."
        }
        $ResultHash = ""
    }

    if ($PSBoundParameters.AnswerFile) {
        $GetCorpParams = @{
            AnswerFile   = $PSBoundParameters.AnswerFile
            VulnID       = $VulnID
            RuleID       = $RuleID
            AnswerKey    = $PSBoundParameters.AnswerKey
            Status       = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
            Hostname     = $Hostname
            Username     = $Username
            UserSID      = $UserSID
            Instance     = $Instance
            Database     = $Database
            Site         = $Site
            ResultHash   = $ResultHash
            ResultData   = $FindingDetails.Trim()
            ShowRun      = $ShowRunningConfig
            ESPath       = $ESPath
            LogPath      = $LogPath
            LogComponent = $LogComponent
            OSPlatform   = $OSPlatform
        }

        $AnswerData = (Get-CorporateComment @GetCorpParams)
        if ($Status -eq $AnswerData.ExpectedStatus) {
            $SendAnswerData = $AnswerData
        }
    }

    $SendCheckParams = @{
        Module           = $ModuleName
        Status           = (Convert-Status -InputObject $Status.Trim() -Output EvalSTIG)
        FindingDetails   = $FindingDetails.Trim()
        AnswerData       = $SendAnswerData
        SeverityOverride = $SeverityOverride
        Justification    = $Justification
        HeadInstance     = $Instance
        HeadDatabase     = $Database
        HeadSite         = $Site
        HeadHash         = $ResultHash
    }
    if ($AF_UserHeader) {
        $SendCheckParams.Add("HeadUsername", $Username)
        $SendCheckParams.Add("HeadUserSID", $UserSID)
    }

    return Send-CheckResult @SendCheckParams
}

# SIG # Begin signature block
# MIIkCwYJKoZIhvcNAQcCoIIj/DCCI/gCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDkRmsxLaI0zWMo
# uGpiHzv89/4YS66+PX2vO0O8ufPUV6CCHiQwggUqMIIEEqADAgECAgMTYdUwDQYJ
# KoZIhvcNAQELBQAwWjELMAkGA1UEBhMCVVMxGDAWBgNVBAoTD1UuUy4gR292ZXJu
# bWVudDEMMAoGA1UECxMDRG9EMQwwCgYDVQQLEwNQS0kxFTATBgNVBAMTDERPRCBJ
# RCBDQS03MjAeFw0yNTAzMjUwMDAwMDBaFw0yODAzMjMyMzU5NTlaMIGOMQswCQYD
# VQQGEwJVUzEYMBYGA1UEChMPVS5TLiBHb3Zlcm5tZW50MQwwCgYDVQQLEwNEb0Qx
# DDAKBgNVBAsTA1BLSTEMMAoGA1UECxMDVVNOMTswOQYDVQQDEzJDUy5OQVZBTCBT
# VVJGQUNFIFdBUkZBUkUgQ0VOVEVSIENSQU5FIERJVklTSU9OLjAwMTCCASIwDQYJ
# KoZIhvcNAQEBBQADggEPADCCAQoCggEBALl8XR1aeL1ARA9c9RE46+zVmtnbYcsc
# D6WG/eVPobPKhzYePfW3HZS2FxQQ0yHXRPH6AS/+tjCqpGtpr+MA5J+r5X9XkqYb
# 1+nwfMlXHCQZDLAsmRN4bNDLAtADzEOp9YojDTTIE61H58sRSw6f4uJwmicVkYXq
# Z0xrPO2xC1/B0D7hzBVKmxeVEcWF81rB3Qf9rKOwiWz9icMZ1FkYZAynaScN5UIv
# V+PuLgH0m9ilY54JY4PWEnNByxM/2A34IV5xG3Avk5WiGFMGm1lKCx0BwsKn0PfX
# Kd0RIcu/fkOEcCz7Lm7NfsQQqtaTKRuBAE5mLiD9cmmbt2WcnfAQvPcCAwEAAaOC
# AcIwggG+MB8GA1UdIwQYMBaAFIP0XzXrzNpde5lPwlNEGEBave9ZMDcGA1UdHwQw
# MC4wLKAqoCiGJmh0dHA6Ly9jcmwuZGlzYS5taWwvY3JsL0RPRElEQ0FfNzIuY3Js
# MA4GA1UdDwEB/wQEAwIGwDAWBgNVHSAEDzANMAsGCWCGSAFlAgELKjAdBgNVHQ4E
# FgQUmWLtMKC6vsuXOz9nYQtTtn1sApcwZQYIKwYBBQUHAQEEWTBXMDMGCCsGAQUF
# BzAChidodHRwOi8vY3JsLmRpc2EubWlsL3NpZ24vRE9ESURDQV83Mi5jZXIwIAYI
# KwYBBQUHMAGGFGh0dHA6Ly9vY3NwLmRpc2EubWlsMIGSBgNVHREEgYowgYekgYQw
# gYExCzAJBgNVBAYTAlVTMRgwFgYDVQQKEw9VLlMuIEdvdmVybm1lbnQxDDAKBgNV
# BAsTA0RvRDEMMAoGA1UECxMDUEtJMQwwCgYDVQQLEwNVU04xLjAsBgNVBAMTJUlS
# RUxBTkQuREFOSUVMLkNIUklTVE9QSEVSLjEzODcxNTAzMzgwHwYDVR0lBBgwFgYK
# KwYBBAGCNwoDDQYIKwYBBQUHAwMwDQYJKoZIhvcNAQELBQADggEBAI7+Xt5NkiSp
# YYEaISRpmsKDnEpuoKzvHjEKl41gmTMLnj7mVTLQFm0IULnaLu8FHelUkI+RmFFW
# gHwaGTujbe0H9S6ySzKQGGSt7jrZijYGAWCG/BtRUVgOSLlWZsLxiVCU07femEGT
# 2JQTEhx5/6ADAE/ZT6FZieiDYa7CZ14+1yKZ07x+t5k+hKAHEqdI6+gkInxqwunZ
# 8VFUoPyTJDsiifDXj5LG7+vUr6YNWZfVh2QJJeQ3kmheKLXRIqNAX2Ova3gFUzme
# 05Wp9gAT4vM7Zk86cHAqVFtwOnK/IGRKBWyEW1btJGWM4yk98TxGKh5JSPN4EAln
# 3i2bAfl2BLAwggWNMIIEdaADAgECAhAOmxiO+dAt5+/bUOIIQBhaMA0GCSqGSIb3
# DQEBDAUAMGUxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAX
# BgNVBAsTEHd3dy5kaWdpY2VydC5jb20xJDAiBgNVBAMTG0RpZ2lDZXJ0IEFzc3Vy
# ZWQgSUQgUm9vdCBDQTAeFw0yMjA4MDEwMDAwMDBaFw0zMTExMDkyMzU5NTlaMGIx
# CzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3
# dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lDZXJ0IFRydXN0ZWQgUm9vdCBH
# NDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAL/mkHNo3rvkXUo8MCIw
# aTPswqclLskhPfKK2FnC4SmnPVirdprNrnsbhA3EMB/zG6Q4FutWxpdtHauyefLK
# EdLkX9YFPFIPUh/GnhWlfr6fqVcWWVVyr2iTcMKyunWZanMylNEQRBAu34LzB4Tm
# dDttceItDBvuINXJIB1jKS3O7F5OyJP4IWGbNOsFxl7sWxq868nPzaw0QF+xembu
# d8hIqGZXV59UWI4MK7dPpzDZVu7Ke13jrclPXuU15zHL2pNe3I6PgNq2kZhAkHnD
# eMe2scS1ahg4AxCN2NQ3pC4FfYj1gj4QkXCrVYJBMtfbBHMqbpEBfCFM1LyuGwN1
# XXhm2ToxRJozQL8I11pJpMLmqaBn3aQnvKFPObURWBf3JFxGj2T3wWmIdph2PVld
# QnaHiZdpekjw4KISG2aadMreSx7nDmOu5tTvkpI6nj3cAORFJYm2mkQZK37AlLTS
# YW3rM9nF30sEAMx9HJXDj/chsrIRt7t/8tWMcCxBYKqxYxhElRp2Yn72gLD76GSm
# M9GJB+G9t+ZDpBi4pncB4Q+UDCEdslQpJYls5Q5SUUd0viastkF13nqsX40/ybzT
# QRESW+UQUOsxxcpyFiIJ33xMdT9j7CFfxCBRa2+xq4aLT8LWRV+dIPyhHsXAj6Kx
# fgommfXkaS+YHS312amyHeUbAgMBAAGjggE6MIIBNjAPBgNVHRMBAf8EBTADAQH/
# MB0GA1UdDgQWBBTs1+OC0nFdZEzfLmc/57qYrhwPTzAfBgNVHSMEGDAWgBRF66Kv
# 9JLLgjEtUYunpyGd823IDzAOBgNVHQ8BAf8EBAMCAYYweQYIKwYBBQUHAQEEbTBr
# MCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdpY2VydC5jb20wQwYIKwYBBQUH
# MAKGN2h0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNvbS9EaWdpQ2VydEFzc3VyZWRJ
# RFJvb3RDQS5jcnQwRQYDVR0fBD4wPDA6oDigNoY0aHR0cDovL2NybDMuZGlnaWNl
# cnQuY29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENBLmNybDARBgNVHSAECjAIMAYG
# BFUdIAAwDQYJKoZIhvcNAQEMBQADggEBAHCgv0NcVec4X6CjdBs9thbX979XB72a
# rKGHLOyFXqkauyL4hxppVCLtpIh3bb0aFPQTSnovLbc47/T/gLn4offyct4kvFID
# yE7QKt76LVbP+fT3rDB6mouyXtTP0UNEm0Mh65ZyoUi0mcudT6cGAxN3J0TU53/o
# Wajwvy8LpunyNDzs9wPHh6jSTEAZNUZqaVSwuKFWjuyk1T3osdz9HNj0d1pcVIxv
# 76FQPfx2CWiEn2/K2yCNNWAcAgPLILCsWKAOQGPFmCLBsln1VWvPJ6tsds5vIy30
# fnFqI2si/xK4VC0nftg62fC2h5b9W9FcrBjDTZ9ztwGpn1eqXijiuZQwggW4MIID
# oKADAgECAgFIMA0GCSqGSIb3DQEBDAUAMFsxCzAJBgNVBAYTAlVTMRgwFgYDVQQK
# Ew9VLlMuIEdvdmVybm1lbnQxDDAKBgNVBAsTA0RvRDEMMAoGA1UECxMDUEtJMRYw
# FAYDVQQDEw1Eb0QgUm9vdCBDQSA2MB4XDTIzMDUxNjE2MDIyNloXDTI5MDUxNTE2
# MDIyNlowWjELMAkGA1UEBhMCVVMxGDAWBgNVBAoTD1UuUy4gR292ZXJubWVudDEM
# MAoGA1UECxMDRG9EMQwwCgYDVQQLEwNQS0kxFTATBgNVBAMTDERPRCBJRCBDQS03
# MjCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALi+DvkbsJrZ8W6Dbflh
# Bv6ONtCSv5QQ+HAE/TlN3/9qITfxmlSWc9S702/NjzgTxJv36Jj5xD0+shC9k+5X
# IQNEZHeCU0C6STdJJwoJt2ulrK5bY919JGa3B+/ctujJ6ZAFMROBwo0b18uzeykH
# +bRhuvNGrpYMJljoMRsqcdWbls+I78qz3YZQQuq5f3LziE03wD5eFRsmXt9PrCaR
# FiftqjezlmoiMOdGbr/DFaLDHkrf/fvtQmreIPKQuQFwmw190LvhdUa4yjshnTV9
# nv1Wo22Yc8US2N3vEOwr5oQPLt/bQyhPHvPt6WNJMqjr7grwSrScJNb2Yr7Fz3I/
# 1fECAwEAAaOCAYYwggGCMB8GA1UdIwQYMBaAFBNPPLvbXUUppZRwttqsnkziL8EL
# MB0GA1UdDgQWBBSD9F8168zaXXuZT8JTRBhAWr3vWTAOBgNVHQ8BAf8EBAMCAYYw
# ZwYDVR0gBGAwXjALBglghkgBZQIBCyQwCwYJYIZIAWUCAQsnMAsGCWCGSAFlAgEL
# KjALBglghkgBZQIBCzswDAYKYIZIAWUDAgEDDTAMBgpghkgBZQMCAQMRMAwGCmCG
# SAFlAwIBAycwEgYDVR0TAQH/BAgwBgEB/wIBADAMBgNVHSQEBTADgAEAMDcGA1Ud
# HwQwMC4wLKAqoCiGJmh0dHA6Ly9jcmwuZGlzYS5taWwvY3JsL0RPRFJPT1RDQTYu
# Y3JsMGwGCCsGAQUFBwEBBGAwXjA6BggrBgEFBQcwAoYuaHR0cDovL2NybC5kaXNh
# Lm1pbC9pc3N1ZWR0by9ET0RST09UQ0E2X0lULnA3YzAgBggrBgEFBQcwAYYUaHR0
# cDovL29jc3AuZGlzYS5taWwwDQYJKoZIhvcNAQEMBQADggIBALAs2CLSvmi9+W/r
# cF0rh09yoqQphPSu6lKv5uyc/3pz3mFL+lFUeIdAVihDbP4XKB+wr+Yz34LeeL82
# 79u3MBAEk4xrJOH29uiRBJFTtMdt8GvOecd2pZSGFbDMTt10Bh9N+IvGYclwMkvt
# 26Q+VlZysQr3fQQ8QdO6z4e9jTFR92QmoW4eLyx8CmgZT2CESRl60Ey0A6Gf87Hh
# ntetRp9k0VkFOk7hWfCSUFBhTrmuJBgNB9HP7e5DuPwKUZLICziVxVrZydoyUmyX
# Aki9q6VrUAsm/1/i/YeUInqtXJZ2vs3foMsNa/tVSQ1BG1Wn/1ZfVzWLd+sAA/nk
# CnbsMc61UG8Yec0jC4WMCsmsQKLEfPrt9/U+tEuX9mqeD3dtpR+vq18av8FNd1mY
# zRgFdNc2+P09daj70PslCCb64XAJh1RY4zHPsOA9o+OXdHAX0kpTackvueXyuLb6
# BM0FCaTpq83Y2oH55kM/pPN3brNHUcIkBzqTj48X3WgQbrrwvGTWh4PSGoitnvsB
# nxsBfAFbqugOUEnnIk0an2Vdl3zGXBooAiODnd/n87Ht7psLp7koapfXTGJBClZU
# mSFpdwtI15hvdw9KThK41bC0cLu8lZ4TEFAxSJyuGjxkhBKXeq7LrRSjO8T+bHte
# u6ud36J9k9xg5brIqTW2ripCBEEtMIIGtDCCBJygAwIBAgIQDcesVwX/IZkuQEMi
# DDpJhjANBgkqhkiG9w0BAQsFADBiMQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGln
# aUNlcnQgSW5jMRkwFwYDVQQLExB3d3cuZGlnaWNlcnQuY29tMSEwHwYDVQQDExhE
# aWdpQ2VydCBUcnVzdGVkIFJvb3QgRzQwHhcNMjUwNTA3MDAwMDAwWhcNMzgwMTE0
# MjM1OTU5WjBpMQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4x
# QTA/BgNVBAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQw
# OTYgU0hBMjU2IDIwMjUgQ0ExMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKC
# AgEAtHgx0wqYQXK+PEbAHKx126NGaHS0URedTa2NDZS1mZaDLFTtQ2oRjzUXMmxC
# qvkbsDpz4aH+qbxeLho8I6jY3xL1IusLopuW2qftJYJaDNs1+JH7Z+QdSKWM06qc
# hUP+AbdJgMQB3h2DZ0Mal5kYp77jYMVQXSZH++0trj6Ao+xh/AS7sQRuQL37QXbD
# hAktVJMQbzIBHYJBYgzWIjk8eDrYhXDEpKk7RdoX0M980EpLtlrNyHw0Xm+nt5pn
# YJU3Gmq6bNMI1I7Gb5IBZK4ivbVCiZv7PNBYqHEpNVWC2ZQ8BbfnFRQVESYOszFI
# 2Wv82wnJRfN20VRS3hpLgIR4hjzL0hpoYGk81coWJ+KdPvMvaB0WkE/2qHxJ0ucS
# 638ZxqU14lDnki7CcoKCz6eum5A19WZQHkqUJfdkDjHkccpL6uoG8pbF0LJAQQZx
# st7VvwDDjAmSFTUms+wV/FbWBqi7fTJnjq3hj0XbQcd8hjj/q8d6ylgxCZSKi17y
# Vp2NL+cnT6Toy+rN+nM8M7LnLqCrO2JP3oW//1sfuZDKiDEb1AQ8es9Xr/u6bDTn
# YCTKIsDq1BtmXUqEG1NqzJKS4kOmxkYp2WyODi7vQTCBZtVFJfVZ3j7OgWmnhFr4
# yUozZtqgPrHRVHhGNKlYzyjlroPxul+bgIspzOwbtmsgY1MCAwEAAaOCAV0wggFZ
# MBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYEFO9vU0rp5AZ8esrikFb2L9RJ
# 7MtOMB8GA1UdIwQYMBaAFOzX44LScV1kTN8uZz/nupiuHA9PMA4GA1UdDwEB/wQE
# AwIBhjATBgNVHSUEDDAKBggrBgEFBQcDCDB3BggrBgEFBQcBAQRrMGkwJAYIKwYB
# BQUHMAGGGGh0dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNvbTBBBggrBgEFBQcwAoY1aHR0
# cDovL2NhY2VydHMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZFJvb3RHNC5j
# cnQwQwYDVR0fBDwwOjA4oDagNIYyaHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0Rp
# Z2lDZXJ0VHJ1c3RlZFJvb3RHNC5jcmwwIAYDVR0gBBkwFzAIBgZngQwBBAIwCwYJ
# YIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUAA4ICAQAXzvsWgBz+Bz0RdnEwvb4LyLU0
# pn/N0IfFiBowf0/Dm1wGc/Do7oVMY2mhXZXjDNJQa8j00DNqhCT3t+s8G0iP5kvN
# 2n7Jd2E4/iEIUBO41P5F448rSYJ59Ib61eoalhnd6ywFLerycvZTAz40y8S4F3/a
# +Z1jEMK/DMm/axFSgoR8n6c3nuZB9BfBwAQYK9FHaoq2e26MHvVY9gCDA/JYsq7p
# GdogP8HRtrYfctSLANEBfHU16r3J05qX3kId+ZOczgj5kjatVB+NdADVZKON/gnZ
# ruMvNYY2o1f4MXRJDMdTSlOLh0HCn2cQLwQCqjFbqrXuvTPSegOOzr4EWj7PtspI
# HBldNE2K9i697cvaiIo2p61Ed2p8xMJb82Yosn0z4y25xUbI7GIN/TpVfHIqQ6Ku
# /qjTY6hc3hsXMrS+U0yy+GWqAXam4ToWd2UQ1KYT70kZjE4YtL8Pbzg0c1ugMZyZ
# Zd/BdHLiRu7hAWE6bTEm4XYRkA6Tl4KSFLFk43esaUeqGkH/wyW4N7OigizwJWeu
# kcyIPbAvjSabnf7+Pu0VrFgoiovRDiyx3zEdmcif/sYQsfch28bZeUz2rtY/9TCA
# 6TD8dC3JE3rYkrhLULy7Dc90G6e8BlqmyIjlgp2+VqsS9/wQD7yFylIz0scmbKvF
# oW2jNrbM1pD2T7m3XDCCBu0wggTVoAMCAQICEAqA7xhLjfEFgtHEdqeVdGgwDQYJ
# KoZIhvcNAQELBQAwaTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJ
# bmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFtcGluZyBS
# U0E0MDk2IFNIQTI1NiAyMDI1IENBMTAeFw0yNTA2MDQwMDAwMDBaFw0zNjA5MDMy
# MzU5NTlaMGMxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjE7
# MDkGA1UEAxMyRGlnaUNlcnQgU0hBMjU2IFJTQTQwOTYgVGltZXN0YW1wIFJlc3Bv
# bmRlciAyMDI1IDEwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQDQRqwt
# Esae0OquYFazK1e6b1H/hnAKAd/KN8wZQjBjMqiZ3xTWcfsLwOvRxUwXcGx8AUjn
# i6bz52fGTfr6PHRNv6T7zsf1Y/E3IU8kgNkeECqVQ+3bzWYesFtkepErvUSbf+EI
# YLkrLKd6qJnuzK8Vcn0DvbDMemQFoxQ2Dsw4vEjoT1FpS54dNApZfKY61HAldytx
# NM89PZXUP/5wWWURK+IfxiOg8W9lKMqzdIo7VA1R0V3Zp3DjjANwqAf4lEkTlCDQ
# 0/fKJLKLkzGBTpx6EYevvOi7XOc4zyh1uSqgr6UnbksIcFJqLbkIXIPbcNmA98Os
# kkkrvt6lPAw/p4oDSRZreiwB7x9ykrjS6GS3NR39iTTFS+ENTqW8m6THuOmHHjQN
# C3zbJ6nJ6SXiLSvw4Smz8U07hqF+8CTXaETkVWz0dVVZw7knh1WZXOLHgDvundrA
# tuvz0D3T+dYaNcwafsVCGZKUhQPL1naFKBy1p6llN3QgshRta6Eq4B40h5avMcpi
# 54wm0i2ePZD5pPIssoszQyF4//3DoK2O65Uck5Wggn8O2klETsJ7u8xEehGifgJY
# i+6I03UuT1j7FnrqVrOzaQoVJOeeStPeldYRNMmSF3voIgMFtNGh86w3ISHNm0Ia
# adCKCkUe2LnwJKa8TIlwCUNVwppwn4D3/Pt5pwIDAQABo4IBlTCCAZEwDAYDVR0T
# AQH/BAIwADAdBgNVHQ4EFgQU5Dv88jHt/f3X85FxYxlQQ89hjOgwHwYDVR0jBBgw
# FoAU729TSunkBnx6yuKQVvYv1Ensy04wDgYDVR0PAQH/BAQDAgeAMBYGA1UdJQEB
# /wQMMAoGCCsGAQUFBwMIMIGVBggrBgEFBQcBAQSBiDCBhTAkBggrBgEFBQcwAYYY
# aHR0cDovL29jc3AuZGlnaWNlcnQuY29tMF0GCCsGAQUFBzAChlFodHRwOi8vY2Fj
# ZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRUaW1lU3RhbXBpbmdS
# U0E0MDk2U0hBMjU2MjAyNUNBMS5jcnQwXwYDVR0fBFgwVjBUoFKgUIZOaHR0cDov
# L2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZEc0VGltZVN0YW1waW5n
# UlNBNDA5NlNIQTI1NjIwMjVDQTEuY3JsMCAGA1UdIAQZMBcwCAYGZ4EMAQQCMAsG
# CWCGSAGG/WwHATANBgkqhkiG9w0BAQsFAAOCAgEAZSqt8RwnBLmuYEHs0QhEnmNA
# ciH45PYiT9s1i6UKtW+FERp8FgXRGQ/YAavXzWjZhY+hIfP2JkQ38U+wtJPBVBaj
# YfrbIYG+Dui4I4PCvHpQuPqFgqp1PzC/ZRX4pvP/ciZmUnthfAEP1HShTrY+2DE5
# qjzvZs7JIIgt0GCFD9ktx0LxxtRQ7vllKluHWiKk6FxRPyUPxAAYH2Vy1lNM4kze
# kd8oEARzFAWgeW3az2xejEWLNN4eKGxDJ8WDl/FQUSntbjZ80FU3i54tpx5F/0Kr
# 15zW/mJAxZMVBrTE2oi0fcI8VMbtoRAmaaslNXdCG1+lqvP4FbrQ6IwSBXkZagHL
# hFU9HCrG/syTRLLhAezu/3Lr00GrJzPQFnCEH1Y58678IgmfORBPC1JKkYaEt2Od
# Dh4GmO0/5cHelAK2/gTlQJINqDr6JfwyYHXSd+V08X1JUPvB4ILfJdmL+66Gp3CS
# BXG6IwXMZUXBhtCyIaehr0XkBoDIGMUG1dUtwq1qmcwbdUfcSYCn+OwncVUXf53V
# JUNOaMWMts0VlRYxe5nK+At+DI96HAlXHAL5SlfYxJ7La54i71McVWRP66bW+yER
# NpbJCjyCYG2j+bdpxo/1Cy4uPcU3AWVPGrbn5PhDBf3Froguzzhk++ami+r3Qrx5
# bIbY3TVzgiFI7Gq3zWcxggU9MIIFOQIBATBhMFoxCzAJBgNVBAYTAlVTMRgwFgYD
# VQQKEw9VLlMuIEdvdmVybm1lbnQxDDAKBgNVBAsTA0RvRDEMMAoGA1UECxMDUEtJ
# MRUwEwYDVQQDEwxET0QgSUQgQ0EtNzICAxNh1TANBglghkgBZQMEAgEFAKCBhDAY
# BgorBgEEAYI3AgEMMQowCKACgAChAoAAMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3
# AgEEMBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEi
# BCColYvwerutZ/7W9QDpHaBTZ9ANZVJMlqe4NQMn2IxJBTANBgkqhkiG9w0BAQEF
# AASCAQCzjMew5xqOdqrUS+PkcOWWwYo5EoNbDkwLKU6TUIrdvD6or/9AjFwdBXOO
# gMnKF4SHFq1kjeqZycyWGOp0TwDyZgsRruhgjnbdl34doyN52GFSJXzwWnroVRMW
# hi0XEwRsZD66vjx0aIibFQM7H5h4eK4UifuDByjbtfTF4siV9AMQpVOLam5wvBDi
# rGoW/5O2Cd0i5uLDEMTiGdMhGXKXVL1b/jTrjxnQNHP4Oy6CqAPBY9nIPybcV7sd
# KT0BhEQHJSe66Iby9OO6H2qU9or5GuUgyk7ixwwSnIZZ0oTlX5ig8VrLQX4sSnw5
# aKsJqp9iCRbx+EgrgNFQKRpSTcGvoYIDJjCCAyIGCSqGSIb3DQEJBjGCAxMwggMP
# AgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEw
# PwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2
# IFNIQTI1NiAyMDI1IENBMQIQCoDvGEuN8QWC0cR2p5V0aDANBglghkgBZQMEAgEF
# AKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2
# MDcyNzE5MjMxNlowLwYJKoZIhvcNAQkEMSIEIPBZVn04r/6mpVC7+LvNQbyNGp27
# uUx99KwgDyakj+3UMA0GCSqGSIb3DQEBAQUABIICAHpgzeHsqeHgmUXaBVtkkzIP
# 67OR+nUWl4CgqMlTHmyyjSPqdJAR2Y9JR7mjOEafgO4oh1fwzNEqkwVurvyK0B/9
# pOYpypn+w+nYjcX0vbJYK1SWC5vDK0Us3I3fAMCqn9zxXA10bmr2tni4unhijXl0
# o+5lUABrDU73Xwr627OICn8iyACZwW4b6IRWhdG7fwK3QBzSDEE3c5+5vVbJtvu3
# Qp2GHCbj8KAfk61Q+5PakM0N9bmN9/58b9vZPwr3x7W4fiBi2kWCtyL1eHp/epxw
# /GUTAv1eCmiHr3wrvAcmBz+aOMdpkWayLjpibUFoqMfzEMJ5OQYR3kfBlHxx+MwK
# KSfuFZ371G6erQ6LcAPQwuRpYqMqxZehfh3Q2JhaD9chAAQZoDFZdVztMGDX4BCd
# YpKMITjpAk2edjkkDI7sezRswLMvVrltZPM3FcsSW2puPMAvnynKEOGg1ba7hbQm
# E/Ju9ZI7kB/+fj56X860Q55hnQSdtb5i/Jt03cxBkWBbC9pSj/MELGQwvF+bnONb
# U9oXI41VXho+jcHCOFpfAtebcdxk5UqnbxsYRJsSzb7G23enq2ZAB5mspcEyrEqJ
# T/u8m7w93xjmhXlwZSYqS2U0vQ0Sy1sNYXwdYdwyI6n6/4g9FgRYtXk0mdalQ1Eu
# WG9Z3TOKalDp8UfIpf3J
# SIG # End signature block
