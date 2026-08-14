##########################################################################
# Evaluate-STIG module
# --------------------
# STIG:     Cisco IOS XE Switch NDM
# Version:  V3R6
# Class:    UNCLASSIFIED
# Updated:  5/7/2026
# Author:   Naval Sea Systems Command (NAVSEA)
##########################################################################
$ErrorActionPreference = "Stop"

Function Get-V220518 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220518
        STIG ID    : CISC-ND-000010
        Rule ID    : SV-220518r960735_rule
        CCI ID     : CCI-000054
        Rule Name  : SRG-APP-000001-NDM-000200
        Rule Title : The Cisco switch must be configured to limit the number of concurrent management sessions to an organization-defined number.
        DiscussMD5 : F1519029437488F84FA9ED3FCE4716F8
        CheckMD5   : A4DD3AA3840B95F4328A1E4DAA92BA45
        FixMD5     : 1780A58217A7C5523CF47D5DEF736278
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
    $OpenFinding = $False
    $Exception = $False
    $CompliantConfig = @()
    $Status = "NR"
    $InputNone = 0
    $Session = 0
    $VTYLines = $ShowRunningConfig | Select-String -Pattern "^line vty"
    $HttpSecureServer = $ShowRunningConfig | Select-String -Pattern "^ip http secure-server"
    $NoHttpSecureServer = $ShowRunningConfig | Select-String -Pattern "^no ip http secure-server"
    $HttpMaxConn = $ShowRunningConfig | Select-String -Pattern "^ip http max-connections"

    If ($VTYLines) {
        $CompliantConfig += ("" | Out-String).Trim()
        $CompliantConfig += ("Below is the 'line vty' configuration for this device:" | Out-String).Trim()
        $CompliantConfig += ("------------------------------------------------------" | Out-String).Trim()
        ForEach ($line in $VTYLines) {
            If (-not $line) { continue }
            $VtyLinesConfig = Get-Section $ShowRunningConfig $line.ToString()
            If (-not $VtyLinesConfig) { continue }
            $TransportInput = $VtyLinesConfig | Select-String -Pattern "transport input"
            $SessionLimit = $VtyLinesConfig | Select-String -Pattern "session-limit"
            If ($TransportInput) {
                $CompliantConfig += ($line | Out-String).Trim()
                $CompliantConfig += ($TransportInput.ToString() | Out-String).Trim()
                If ($SessionLimit -and ($TransportInput | Select-String -Pattern "ssh")) {
                    $LineItems = $line -split '\s+'
                    $NumberOfItems = $LineItems.Count
                    $NumberOfSessions = [int]($SessionLimit.ToString() -replace '\D', '')
                    If ($NumberOfItems -eq 3)
                    {
                        If (!($NumberOfSessions -eq 1))
                        {
                            $CompliantConfig += ($SessionLimit.ToString() | Out-String).Trim()
                            $CompliantConfig += ("SSH session-limit is not properly configured under $line, this is a finding." | Out-String).Trim()
                            $CompliantConfig += ("" | Out-String).Trim()
                            $OpenFinding = $True
                        }
                        Else {
                            $CompliantConfig += ($SessionLimit.ToString() | Out-String).Trim()
                            $CompliantConfig += ("" | Out-String).Trim()
                            $Session += 1
                        }
                    }
                    ElseIf ($NumberOfItems -eq 4)
                    {
                        $NumberOfLines = [int]$LineItems[-1] - [int]$LineItems[-2]
                        If ($NumberOfSessions -gt $NumberOfLines)
                        {
                            $CompliantConfig += ($SessionLimit.ToString() | Out-String).Trim()
                            $CompliantConfig += ("SSH session-limit is not properly configured under $line, this is a finding." | Out-String).Trim()
                            $CompliantConfig += ("" | Out-String).Trim()
                            $OpenFinding = $True
                        }
                        Else {
                            $CompliantConfig += ($SessionLimit.ToString() | Out-String).Trim()
                            $CompliantConfig += ("" | Out-String).Trim()
                            $Session += 1
                        }
                    }
                }
                ElseIf ($TransportInput | Select-String -Pattern "none") {
                    $InputNone += 1
                }
                ElseIf (!($TransportInput | Select-String -Pattern "ssh") -and !($TransportInput | Select-String -Pattern "none")) {
                    $CompliantConfig += ("'$TransportInput' is configured on this device, this is a finding." | Out-String).Trim()
                    $CompliantConfig += ("" | Out-String).Trim()
                    $OpenFinding = $True
                }
                Else {
                    $CompliantConfig += ("If the command 'session-limit' is supported on this device, this is a finding." | Out-String).Trim()
                    $CompliantConfig += ("" | Out-String).Trim()
                    $Exception = $True
                }
            }
            Else {
                $CompliantConfig += ("" | Out-String).Trim()
                $OpenFinding = $True
                $CompliantConfig += ("'transport input' is not configured under $line, this is a finding." | Out-String).Trim()
                $CompliantConfig += ("" | Out-String).Trim()
                If ($SessionLimit) {
                    $CompliantConfig += ($line | Out-String).Trim()
                    $CompliantConfig += ($SessionLimit.ToString() | Out-String).Trim()
                }
            }
        }
        If (($InputNone -eq 0) -AND ($Session -eq 0) -AND $TransportInput) {
            $OpenFinding = $True
            $CompliantConfig += ("" | Out-String).Trim()
            $CompliantConfig += ("SSH sessions are not limited on this device. This is a finding." | Out-String).Trim()
        }
        Else {
            $CompliantConfig += ("" | Out-String).Trim()
            $CompliantConfig += ("SSH sessions are limited on this device." | Out-String).Trim()
        }
    }

    If ($NoHttpSecureServer) {
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is configured with 'no ip http secure-server'." | Out-String
        $FindingDetails += "" | Out-String
        If ($CompliantConfig) {
            $FindingDetails += $CompliantConfig | Out-String
            $FindingDetails += "" | Out-String
        }
    }
    ElseIf ($HttpSecureServer -AND $HttpMaxConn) {
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is configured to limit the number of concurrent HTTP/HTTPS management sessions:" | Out-String
        $FindingDetails += "-------------------------------------------------------------------------------------------" | Out-String
        $FindingDetails += ($HttpSecureServer.ToString() | Out-String).Trim()
        $FindingDetails += "" | Out-String
        $FindingDetails += ($HttpMaxConn.ToString() | Out-String).Trim()
        $FindingDetails += "" | Out-String
        $FindingDetails += $CompliantConfig | Out-String
        $FindingDetails += "" | Out-String
    }
    Else {
        $OpenFinding = $True
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device must be configured to limit the number of concurrent management sessions to an organization-defined number. Make finding determination based on STIG check guidance." | Out-String
        $FindingDetails += "" | Out-String
        If ($HttpSecureServer) {
            $FindingDetails += "The below configuration is present on this device:" | Out-String
            $FindingDetails += "--------------------------------------------------" | Out-String
            $FindingDetails += ($HttpSecureServer.ToString() | Out-String).Trim()
            $FindingDetails += "" | Out-String
        }
        If ($HttpMaxConn) {
            $FindingDetails += "The below configuration is present on this device:" | Out-String
            $FindingDetails += "--------------------------------------------------" | Out-String
            $FindingDetails += ($HttpMaxConn.ToString() | Out-String).Trim()
            $FindingDetails += "" | Out-String
        }
        If ($CompliantConfig) {
            $FindingDetails += $CompliantConfig | Out-String
            $FindingDetails += "" | Out-String
        }
    }

    If ($OpenFinding) {
        $Status = "O"
    }
    Else {
        $Status = "NF"
        If ($Exception)
        {
            $Status = "NR"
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

Function Get-V220519 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220519
        STIG ID    : CISC-ND-000090
        Rule ID    : SV-220519r1186338_rule
        CCI ID     : CCI-000018
        Rule Name  : SRG-APP-000026-NDM-000208
        Rule Title : The Cisco switch must be configured to automatically audit account creation.
        DiscussMD5 : 5BD5A3EBA7A250544DCD9F1F2F52573C
        CheckMD5   : 60750F7EDE498DB7B41CB5CDBD5A6A16
        FixMD5     : A1CCA0D83F23E4DD9AB3C2981E50ED82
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
    # Get archive configuration.
    $Archive = $ShowRunningConfig | Select-String -Pattern "^archive"
    If ($Archive) {
        $ArchiveConfig = Get-Section $ShowRunningConfig $Archive.ToString()
        # Check if log config, logging enable, logging size and notify syslog.
        If (!($ArchiveConfig | Select-String -Pattern "log config") -or !($ArchiveConfig | Select-String -Pattern "logging enable") -or !($ArchiveConfig | Select-String -Pattern "logging size") -or !($ArchiveConfig | Select-String -Pattern "notify syslog contenttype plaintext")) {
            $Status = "O"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is not properly configured to automatically audit account creation. Review the following configuration and make finding determination based on STIG guidance:" | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
        Else {
            $Status = "NF"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is configured to automatically audit account creation." | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
    }
    Else {
        $Status = "O"
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is not configured to automatically audit account creation. This is a finding." | Out-String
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

Function Get-V220520 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220520
        STIG ID    : CISC-ND-000100
        Rule ID    : SV-220520r1186340_rule
        CCI ID     : CCI-001403
        Rule Name  : SRG-APP-000027-NDM-000209
        Rule Title : The Cisco switch must be configured to automatically audit account modification.
        DiscussMD5 : FE4ADA94FF7F50F50F5543749CDD697D
        CheckMD5   : 8AF4D7DFB6D0B06596E6F0D31F71CF09
        FixMD5     : 8698B1549117C00A687AC7F0F6A6843C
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
    # Get archive configuration.
    $Archive = $ShowRunningConfig | Select-String -Pattern "^archive"
    If ($Archive) {
        $ArchiveConfig = Get-Section $ShowRunningConfig $Archive.ToString()
        # Check if log config, logging enable, logging size and notify syslog.
        If (!($ArchiveConfig | Select-String -Pattern "log config") -or !($ArchiveConfig | Select-String -Pattern "logging enable") -or !($ArchiveConfig | Select-String -Pattern "logging size") -or !($ArchiveConfig | Select-String -Pattern "notify syslog contenttype plaintext")) {
            $Status = "O"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is not properly configured to automatically audit account modification. Review the following configuration and make finding determination based on STIG guidance:" | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
        Else {
            $Status = "NF"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is configured to automatically audit account modification." | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
    }
    Else {
        $Status = "O"
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is not configured to automatically audit account modification. This is a finding." | Out-String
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

Function Get-V220521 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220521
        STIG ID    : CISC-ND-000110
        Rule ID    : SV-220521r1186342_rule
        CCI ID     : CCI-001404
        Rule Name  : SRG-APP-000028-NDM-000210
        Rule Title : The Cisco switch must be configured to automatically audit account disabling actions.
        DiscussMD5 : 64F37D91E5CA5F3B115451673F8DCFD8
        CheckMD5   : 884FD7C60457BD571EAB050E167A5462
        FixMD5     : 8E17F9FA7536C5248DE05DEE2594AFF7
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
    # Get archive configuration.
    $Archive = $ShowRunningConfig | Select-String -Pattern "^archive"
    If ($Archive) {
        $ArchiveConfig = Get-Section $ShowRunningConfig $Archive.ToString()
        # Check if log config, logging enable, logging size and notify syslog.
        If (!($ArchiveConfig | Select-String -Pattern "log config") -or !($ArchiveConfig | Select-String -Pattern "logging enable") -or !($ArchiveConfig | Select-String -Pattern "logging size") -or !($ArchiveConfig | Select-String -Pattern "notify syslog contenttype plaintext")) {
            $Status = "O"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is not properly configured to automatically audit account disabling actions. Review the following configuration and make finding determination based on STIG guidance:" | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
        Else {
            $Status = "NF"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is configured to automatically audit account disabling actions." | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
    }
    Else {
        $Status = "O"
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is not configured to automatically audit account disabling actions. This is a finding." | Out-String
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

Function Get-V220522 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220522
        STIG ID    : CISC-ND-000120
        Rule ID    : SV-220522r1186344_rule
        CCI ID     : CCI-001405
        Rule Name  : SRG-APP-000029-NDM-000211
        Rule Title : The Cisco switch must be configured to automatically audit account removal actions.
        DiscussMD5 : 75F19E046AC7A61605629AF0B990D588
        CheckMD5   : E93706269E8FEDD20FF98A3CEF3D37E3
        FixMD5     : 3F1446A8F60AF7031385738941AB5B80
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
    # Get archive configuration.
    $Archive = $ShowRunningConfig | Select-String -Pattern "^archive"
    If ($Archive) {
        $ArchiveConfig = Get-Section $ShowRunningConfig $Archive.ToString()
        # Check if log config, logging enable, logging size and notify syslog.
        If (!($ArchiveConfig | Select-String -Pattern "log config") -or !($ArchiveConfig | Select-String -Pattern "logging enable") -or !($ArchiveConfig | Select-String -Pattern "logging size") -or !($ArchiveConfig | Select-String -Pattern "notify syslog contenttype plaintext")) {
            $Status = "O"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is not properly configured to automatically audit account removal actions. Review the following configuration and make finding determination based on STIG guidance:" | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
        Else {
            $Status = "NF"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is configured to automatically audit account removal actions." | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
    }
    Else {
        $Status = "O"
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is not configured to automatically audit account removal actions. This is a finding." | Out-String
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

Function Get-V220523 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220523
        STIG ID    : CISC-ND-000140
        Rule ID    : SV-220523r1137875_rule
        CCI ID     : CCI-001368, CCI-004192
        Rule Name  : SRG-APP-000038-NDM-000213
        Rule Title : The Cisco switch must be configured to enforce approved authorizations for controlling the flow of management information within the device based on control policies.
        DiscussMD5 : 61B3FF6909A1F8732EFBB220FB482128
        CheckMD5   : 2A6AA4F0AD781690E10B69D79B966EE4
        FixMD5     : 38214E78EA3AAD158076B825C984CB56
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
    $OpenFinding = $False
    $Exception = $False
    $NonCompliantSsh = @()
    $CompliantSsh = @()
    $NonCompliantAcl = @()
    $CompliantAcl = @()
    $ACLConfigStandard = @()
    $ACLConfigExtended = @()

    # Get line vty configuration.
    $LineVtys = $ShowRunningConfig | Select-String -Pattern "^line vty"
    ForEach ($LineVty in $LineVtys) {
        $LineVtyConfig = Get-Section $ShowRunningConfig $LineVty.ToString()
        If (!($LineVtyConfig -like "transport input ssh") -and !($LineVtyConfig -like "transport input none")) {
            # Add line vty without transport input ssh or transport input none to FindingDetails
            $NonCompliantSsh += $LineVty.ToString()
            $OpenFinding = $True
        }
        Else {
            # Add line vty with transport input ssh or transport input none to FindingDetails
            $CompliantSsh += $LineVty.ToString()
        }

        If (!($LineVtyConfig -like "access-class * in") -and !($LineVtyConfig -like "access-class * in vrf-also")) {
            If ($LineVtyConfig -like "transport input none") {
                $NonCompliantAcl += "It is recommended to configure and inbound ACL to all vty lines." | Out-String
                $NonCompliantAcl += $LineVty.ToString()
            }
            Else {
                # Add line vty without an inbound ACL to FindingDetails
                $NonCompliantAcl += $LineVty.ToString()
                $OpenFinding = $True
            }
        }
        Else {
            $ACLName = ($LineVtyConfig | Select-String -Pattern "access-class .* in").ToString().Split([char[]]"") | Select-Object -Index 1
            $ACLExtended = $ShowRunningConfig | Select-String -Pattern "^ip access-list extended $ACLName`$"
            $ACLStandard = $ShowRunningConfig | Select-String -Pattern "^access-list $ACLName *"
            $CompliantAcl += $LineVty.ToString()
            If ($ACLExtended) {
                # Add extended ACL entries to FindingDetails
                $ACLConfigExtended += Get-Section $ShowRunningConfig $ACLExtended.ToString()
                $CompliantAcl += "Verify that the extended ACL $ACLName under $LineVty is configured to allow only hosts from the management network to access the device and make finding determination based on STIG check guidance." | Out-String
                $Exception = $True
            }
            ElseIf ($ACLStandard) {
                # Add standard ACL entries to FindingDetails
                $ACLConfigStandard += ($ACLStandard | Out-String).Trim()
                $CompliantAcl += "Verify that the standard ACL $ACLName under $LineVty is configured to allow only hosts from the management network to access the device and make finding determination based on STIG check guidance." | Out-String
                $Exception = $True
            }
            Else {
                $CompliantAcl += "ACL $ACLName under $LineVty is not configured." | Out-String
                $OpenFinding = $True
            }
        }
    }

    If ($NonCompliantSsh) {
        $FindingDetails += "" | Out-String
        $FindingDetails += "The below vty lines do not have 'transport input ssh' or 'transport input none' configured, make finding determination based on STIG check guidance. This is a finding:" | Out-String
        $FindingDetails += "--------------------------------------------------------------------------------------------------------" | Out-String
        $FindingDetails += ($NonCompliantSsh | Out-String).Trim()
        $FindingDetails += "" | Out-String
    }
    If ($CompliantSsh) {
        $FindingDetails += "" | Out-String
        $FindingDetails += "The below vty lines have 'transport input ssh' or 'transport input none' configured:" | Out-String
        $FindingDetails += "------------------------------------------------------------------------------------" | Out-String
        $FindingDetails += ($CompliantSsh | Out-String).Trim()
        $FindingDetails += "" | Out-String
    }
    If ($NonCompliantAcl) {
        $FindingDetails += "" | Out-String
        $FindingDetails += "The below vty lines do not have an inbound ACL applied, make finding determination based on STIG check guidance:" | Out-String
        $FindingDetails += "'line vty' without an inbound ACL configured:" | Out-String
        $FindingDetails += "---------------------------------------------" | Out-String
        $FindingDetails += ($NonCompliantAcl | Out-String).Trim()
        $FindingDetails += "" | Out-String
    }
    If ($CompliantAcl) {
        $FindingDetails += "" | Out-String
        $FindingDetails += "The below vty lines have an inbound ACL applied:" | Out-String
        $FindingDetails += "------------------------------------------------" | Out-String
        $FindingDetails += ($CompliantAcl | Out-String).Trim()
        $FindingDetails += "" | Out-String
    }
    If ($ACLConfigExtended -OR $ACLConfigStandard) {
        $ACLConfigs = ($ACLConfigStandard + $ACLConfigExtended) | Sort-Object -Unique
        $FindingDetails += "" | Out-String
        $FindingDetails += "Verify that the below ACLs are configured to allow only hosts from the management network to access the device and make finding determination based on STIG check guidance:" | Out-String
        $FindingDetails += "------------------------------------------------" | Out-String
        $FindingDetails += ($ACLConfigs | Out-String).Trim()
        $FindingDetails += "" | Out-String
    }

    If ($OpenFinding) {
        $Status = "O"
    }
    Else {
        If (-Not($Exception) -and $FindingDetails.Trim().Length -gt 0) {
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

Function Get-V220524 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220524
        STIG ID    : CISC-ND-000150
        Rule ID    : SV-220524r960840_rule
        CCI ID     : CCI-000044
        Rule Name  : SRG-APP-000065-NDM-000214
        Rule Title : The Cisco switch must be configured to enforce the limit of three consecutive invalid logon attempts, after which time it must lock out the user account from accessing the device for 15 minutes.
        DiscussMD5 : 65E729AE1725994BC038987712EED5E5
        CheckMD5   : 32F7806F04EF448B0D97F8ECB06C078D
        FixMD5     : 1C0A8255A309ED1D6A06014D66084410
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
    $OpenFinding = $False
    $LogonAttemptsConf = $ShowRunningConfig | Select-String -Pattern "login block-for"
    if (!$LogonAttemptsConf) {
        $FindingDetails += "Logon attempts are not limited" | Out-String
        $OpenFinding = $True
    }
    else {
        [INT]$LoginAttempts = (($LogonAttemptsConf | Out-String).Trim()).Split([char[]]"")[4]
        [INT]$LockOut = (($LogonAttemptsConf | Out-String).Trim()).Split([char[]]"")[2]
        if ($LoginAttempts -gt "3") {
            $OpenFinding = $True
        }
        if ($LockOut -lt "900") {
            $OpenFinding = $True
        }
        $FindingDetails += ($LogonAttemptsConf | Out-String).Trim()
    }
    if ($OpenFinding) {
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

Function Get-V220525 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220525
        STIG ID    : CISC-ND-000160
        Rule ID    : SV-220525r960843_rule
        CCI ID     : CCI-000048
        Rule Name  : SRG-APP-000068-NDM-000215
        Rule Title : The Cisco switch must be configured to display the Standard Mandatory DoD Notice and Consent Banner before granting access to the device.
        DiscussMD5 : 9D7E07DE147476969514B5748D04492E
        CheckMD5   : 428F693057D08984175BA7BEF5720831
        FixMD5     : EE8EDAF8A7A2AE0C09504488031775AB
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
    $BannerStartSTR = ($ShowRunningConfig | Select-String -Pattern "^banner login \^C.*" | Out-String).Trim()
    if ($BannerStartSTR) {
        $BannerEndSTR = "\^C"
        $BannerStartIndex = $ShowRunningConfig.indexof($BannerStartSTR) + 1
        $BannerEndIndex = $BannerStartIndex + ((($ShowRunningConfig | Select-Object -Index ($BannerStartIndex..$ShowRunningConfig.Count) | Select-String $BannerEndSTR)[0]).LineNumber - 1)
        $RTRBanner = ($ShowRunningConfig | Select-Object -Index ($BannerStartIndex..$BannerEndIndex)) -replace "\^C" | Out-String
        $FormattedRTRBanner = (($RTRBanner -replace "\s+", "" -replace "\W" | Out-String).Trim()).Replace("`n", "").ToLower()

        $DoDConsentBanner = "You are accessing a U.S. Government (USG) Information System (IS) that is provided for USG-authorized use only.`r`nBy using this IS (which includes any device attached to this IS), you consent to the following conditions:`r`n-The USG routinely intercepts and monitors communications on this IS for purposes including, but not limited to, penetration testing, COMSEC monitoring, network operations and defense, personnel misconduct (PM), law enforcement (LE), and counterintelligence (CI) investigations.`r`n-At any time, the USG may inspect and seize data stored on this IS.`r`n-Communications using, or data stored on, this IS are not private, are subject to routine monitoring, interception, and search, and may be disclosed or used for any USG-authorized purpose.`r`n-This IS includes security measures (e.g., authentication and access controls) to protect USG interests--not for your personal benefit or privacy.`r`n-Notwithstanding the above, using this IS does not constitute consent to PM, LE or CI investigative searching or monitoring of the content of privileged communications, or work product, related to personal representation or services by attorneys, psychotherapists, or clergy, and their assistants. Such communications and work product are private and confidential. See User Agreement for details."
        $FormattedDoDConsentBanner = (($DoDConsentBanner -replace "\s+", "" -replace "\W" | Out-String).Trim()).Replace("`n", "").ToLower()

        if ($FormattedRTRBanner -eq $FormattedDoDConsentBanner) {
            $Status = "NF"
            $FindingDetails += "Configured login banner matches Standard Mandatory DoD Notice and Consent Banner as identified in STIG." | Out-String
        }
        else {
            $Status = "O"
            $FindingDetails += "Configured login banner DOES NOT match Standard Mandatory DoD Notice and Consent Banner as identified in STIG." | Out-String
        }

        $FindingDetails += "" | Out-String
        $FindingDetails += "Configured login banner:" | Out-String
        $FindingDetails += $RTRBanner
    }
    else {
        $Status = "O"
        $FindingDetails += "Cisco switch is not configured to display the Standard Mandatory DoD Notice and Consent Banner before granting access to the device" | Out-String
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

Function Get-V220526 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220526
        STIG ID    : CISC-ND-000210
        Rule ID    : SV-220526r1186346_rule
        CCI ID     : CCI-000166, CCI-000172, CCI-002234
        Rule Name  : SRG-APP-000080-NDM-000220
        Rule Title : The Cisco device must be configured to audit all administrator activity.
        DiscussMD5 : DF73863590F776A7FFB87BC040502047
        CheckMD5   : 833D9DE6D35080E9C994E1A30079D83F
        FixMD5     : DC90CA32695BBC1C35D6943D19804363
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
    $OpenFinding = $False
    # Get logging userinfo
    If (!($ShowRunningConfig -contains "logging userinfo")) {
        $OpenFinding = $True
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is not properly configured with 'logging userinfo'. This is a finding." | Out-String
    }
    Else {
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is properly configured with 'logging userinfo'." | Out-String
    }

    # Get archive configuration.
    $Archive = $ShowRunningConfig | Select-String -Pattern "^archive"
    If ($Archive) {
        $ArchiveConfig = Get-Section $ShowRunningConfig $Archive.ToString()
        # Check if log config, logging enable, logging size and notify syslog.
        If (!($ArchiveConfig | Select-String -Pattern "log config") -or !($ArchiveConfig | Select-String -Pattern "logging enable") -or !($ArchiveConfig | Select-String -Pattern "logging size") -or !($ArchiveConfig | Select-String -Pattern "notify syslog contenttype plaintext")) {
            $OpenFinding = $True
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is not properly configured to automatically audit all administrator activity. Review the following configuration and make finding determination based on STIG guidance:" | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
        Else {
            $Status = "NF"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is configured to automatically audit all administrator activity." | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
    }
    Else {
        $OpenFinding = $True
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is not configured to automatically audit account all administrator activity. This is a finding." | Out-String
    }

    If ($OpenFinding) {
        $Status = "O"
    }
    Else {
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

Function Get-V220528 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220528
        STIG ID    : CISC-ND-000280
        Rule ID    : SV-220528r960894_rule
        CCI ID     : CCI-000131
        Rule Name  : SRG-APP-000096-NDM-000226
        Rule Title : The Cisco switch must produce audit records containing information to establish when (date and time) the events occurred.
        DiscussMD5 : D3221577E453F1B93CE67F6D72965A55
        CheckMD5   : 0BAC20B79A416FFE95666ACB3D35F57F
        FixMD5     : F10FA9C272459FA9BDB6E8D89B294CFA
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
    $TimeStamp = $ShowRunningConfig | Select-String -Pattern "service timestamps log datetime"
    if (!$TimeStamp) {
        $FindingDetails += "Date and Time timestamps are not configured" | Out-String
        $Status = "O"
    }
    else {
        $FindingDetails += ($TimeStamp | Out-String).Trim()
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

Function Get-V220529 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220529
        STIG ID    : CISC-ND-000290
        Rule ID    : SV-220529r960897_rule
        CCI ID     : CCI-000132
        Rule Name  : SRG-APP-000097-NDM-000227
        Rule Title : The Cisco switch must produce audit records containing information to establish where the events occurred.
        DiscussMD5 : AFF39330BBAA35F46273890D1E49DA4A
        CheckMD5   : F10D62B25DB17F2536133C03D915E773
        FixMD5     : 8120B8D8DF71CB16AB2E29281B03B8CB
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
    $Interfaces = $ShowRunningConfig | Select-String -Pattern "^interface" | Where-Object {$_ -notlike "*loopback*" -and $_ -notlike "*AppGigabitEthernet*"}
    $IPAccessListSectionNames = $ShowRunningConfig | Select-String -Pattern "^(ip access-list standard|ip access-list extended|ip access-list\s+\S+`$)" | Where-Object {$_ -notlike "*CoPP*"}
    $AclsMissingLogInput = [System.Collections.Generic.List[System.Object]]::new()
    $FoundInterfaceAcls = [System.Collections.Generic.List[System.Object]]::new()
    $StandardAclsOnInterface = [System.Collections.Generic.List[System.Object]]::new()
    $Compliant = $true

    if ($IPAccessListSectionNames) {
        foreach ($Interface in $Interfaces) {
            $InterfaceConfig = Get-Section $ShowRunningConfig $Interface.ToString()
            if ($InterfaceConfig -match "ip access-group*") {
                $InterfaceAclName = ($InterfaceConfig | Where-Object {$_ -like "*ip access-group*"} | Out-String).Trim().Split()[2]

                foreach ($SectionName in $IPAccessListSectionNames) {
                    $SectionAclName = ($SectionName | Out-String).Trim().Split()[-1]
                    if ($SectionAclName -eq $InterfaceAclName) {
                        if ($SectionName -like "*ip access-list standard*") {
                            $Compliant = $false
                            $NewObj = [PSCustomObject]@{
                                ACL_Name  = ($SectionName | Out-String).Trim() + " [finding]"
                                Interface = ($Interface | Out-String).Trim()
                            }
                            $StandardAclsOnInterface.Add($NewObj)
                        }
                        else {
                            if ($SectionAclName -notin $FoundInterfaceAcls) {
                                $FoundInterfaceAcls.Add($SectionAclName)

                                $DenyACL = Get-Section $ShowRunningConfig $SectionName | Select-String -Pattern "deny" | Where-Object {$_ -notmatch "remark"}
                                if ($DenyACL) {
                                    $LogInputMissing = $False
                                    $DenyStatements = [System.Collections.Generic.List[System.Object]]::new()
                                    foreach ($Deny in $DenyACL) {
                                        if ($Deny -notlike "*log-input*") {
                                            $Compliant = $False
                                            $LogInputMissing = $True
                                            $NewObj = [PSCustomObject]@{
                                                Deny = ($Deny | Out-String).Trim() + " [finding]"
                                            }
                                            $DenyStatements.Add($NewObj)
                                        }
                                    }
                                    if ($LogInputMissing) {
                                        $NewObj = [PSCustomObject]@{
                                            ACL_Name = ($SectionName | Out-String).Trim()
                                            Denies   = $DenyStatements
                                        }
                                        $AclsMissingLogInput.Add($NewObj)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    else {
        $Status = "NF"
        $FindingDetails += "IP Access Lists are not configured" | Out-String
    }

    if ($Compliant -ne $true) {
        $Status = "O"
        if ($AclsMissingLogInput) {
            $FindingDetails += "The following interface-bound ACL's have deny statements that are missing 'log-input':" | Out-String
            foreach ($Acl in $AclsMissingLogInput) {
                $FindingDetails += $Acl.ACL_Name | Out-String
                foreach ($Deny in $Acl.Denies) {
                    $FindingDetails += " $($Deny.Deny)" | Out-String
                }
                $FindingDetails += "" | Out-String
            }
        }
        if ($StandardAclsOnInterface) {
            $FindingDetails += "The following standard ACL's are bound to an interface. Standard ACL's are not capable of 'log-input' on deny statements:" | Out-String
            foreach ($StandardACL in $StandardAclsOnInterface) {
                $FindingDetails += "ACL Name: " + $StandardACL.ACL_Name | Out-String
                $FindingDetails += "Interface: " + $StandardACL.Interface | Out-String
                $FindingDetails += "" | Out-String
            }
        }
    }
    else {
        $Status = "NF"
        $FindingDetails += "All 'deny' statements are configured to log." | Out-String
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

Function Get-V220530 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220530
        STIG ID    : CISC-ND-000330
        Rule ID    : SV-220530r1186348_rule
        CCI ID     : CCI-000135
        Rule Name  : SRG-APP-000101-NDM-000231
        Rule Title : The Cisco switch must be configured to generate audit records containing the full-text recording of privileged commands.
        DiscussMD5 : FA987022CB17AFB37AA1F4920CF8B471
        CheckMD5   : BCD5E80916F3FF718EE7BBD0AF6FE0AD
        FixMD5     : 4B439ABAE091D605F687723EBD17638B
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
    # Get archive configuration.
    $Archive = $ShowRunningConfig | Select-String -Pattern "^archive"
    If ($Archive) {
        $ArchiveConfig = Get-Section $ShowRunningConfig $Archive.ToString()
        # Check if log config, logging enable, logging size and notify syslog.
        If (!($ArchiveConfig | Select-String -Pattern "log config") -or !($ArchiveConfig | Select-String -Pattern "logging enable") -or !($ArchiveConfig | Select-String -Pattern "logging size") -or !($ArchiveConfig | Select-String -Pattern "notify syslog contenttype plaintext")) {
            $Status = "O"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is not properly configured to generate audit records containing the full-text recording of privileged commands. Review the following configuration and make finding determination based on STIG guidance:" | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
        Else {
            $Status = "NF"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is configured to generate audit records containing the full-text recording of privileged commands." | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
    }
    Else {
        $Status = "O"
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is not configured to generate audit records containing the full-text recording of privileged commands. This is a finding." | Out-String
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

Function Get-V220531 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220531
        STIG ID    : CISC-ND-000380
        Rule ID    : SV-220531r960933_rule
        CCI ID     : CCI-000163
        Rule Name  : SRG-APP-000119-NDM-000236
        Rule Title : The Cisco switch must be configured to protect audit information from unauthorized modification.
        DiscussMD5 : 4B41337CEF97035D43B8316E7B0647F8
        CheckMD5   : BFC00156D76211950C2D7FA47A581BB2
        FixMD5     : 0FF443CC07E7AB366009C7DD3F38DDB3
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
    $LoggingPersistent = $ShowRunningConfig | Select-String -Pattern "^logging persistent"
    if (!$LoggingPersistent) {
        $FindingDetails += "Logging persistent not found, this requirement is not applicable" | Out-String
        $Status = "NA"
    }
    else {
        $FilePrivilege = $ShowRunningConfig | Select-String -Pattern "file privilege"
        if (!$FilePrivilege) {
            $FindingDetails += "File privilege configuration was not found" | Out-String
            $FindingDetails += "File privilege 15 configuration is assumed" | Out-String
            $FindingDetails += "Please verify settings on router" | Out-String
        }
        else {
            $FindingDetails += ($FilePrivilege | Out-String).Trim()
            $Status = "O"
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

Function Get-V220532 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220532
        STIG ID    : CISC-ND-000390
        Rule ID    : SV-220532r960936_rule
        CCI ID     : CCI-000164
        Rule Name  : SRG-APP-000120-NDM-000237
        Rule Title : The Cisco switch must be configured to protect audit information from unauthorized deletion.
        DiscussMD5 : 6114C7D76FD2C2EB038870814F4A6F91
        CheckMD5   : BFC00156D76211950C2D7FA47A581BB2
        FixMD5     : 0FF443CC07E7AB366009C7DD3F38DDB3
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
    $LoggingPersistent = $ShowRunningConfig | Select-String -Pattern "^logging persistent"
    if (!$LoggingPersistent) {
        $FindingDetails += "Logging persistent not found, this requirement is not applicable" | Out-String
        $Status = "NA"
    }
    else {
        $FilePrivilege = $ShowRunningConfig | Select-String -Pattern "file privilege"
        if (!$FilePrivilege) {
            $FindingDetails += "File privilege configuration was not found" | Out-String
            $FindingDetails += "File privilege 15 configuration is assumed" | Out-String
            $FindingDetails += "Please verify settings on router" | Out-String
        }
        else {
            $FindingDetails += ($FilePrivilege | Out-String).Trim()
            $Status = "O"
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

Function Get-V220533 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220533
        STIG ID    : CISC-ND-000460
        Rule ID    : SV-220533r960960_rule
        CCI ID     : CCI-001499
        Rule Name  : SRG-APP-000133-NDM-000244
        Rule Title : The Cisco switch must be configured to limit privileges to change the software resident within software libraries.
        DiscussMD5 : 481498A606DD89247A011C1C3394F033
        CheckMD5   : BFC00156D76211950C2D7FA47A581BB2
        FixMD5     : 0FF443CC07E7AB366009C7DD3F38DDB3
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
    $LoggingPersistent = $ShowRunningConfig | Select-String -Pattern "^logging persistent"
    if (!$LoggingPersistent) {
        $FindingDetails += "" | Out-String
        $FindingDetails += "Logging persistent not found, this requirement is not applicable." | Out-String
        $Status = "NA"
    }
    else {
        $FilePrivilege = $ShowRunningConfig | Select-String -Pattern "file privilege"
        if (!$FilePrivilege) {
            $FindingDetails += "" | Out-String
            $FindingDetails += "File privilege configuration was not found." | Out-String
            $FindingDetails += "File privilege 15 configuration is assumed." | Out-String
            $FindingDetails += "Please verify settings on this device." | Out-String
        }
        else {
            $FindingDetails += "" | Out-String
            $FindingDetails += "File privilege configuration:" | Out-String
            $FindingDetails += ($FilePrivilege | Out-String).Trim()
            $Status = "O"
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

Function Get-V220534 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220534
        STIG ID    : CISC-ND-000470
        Rule ID    : SV-220534r1043177_rule
        CCI ID     : CCI-000382
        Rule Name  : SRG-APP-000142-NDM-000245
        Rule Title : The Cisco switch must be configured to prohibit the use of all unnecessary and nonsecure functions and services.
        DiscussMD5 : 3E6CD5ADF99942F100B05BEF828F3687
        CheckMD5   : 786622CE89B9A76E63FED819873082DF
        FixMD5     : 460130077AF5AC5E256DCBC16C0E961B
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
    $OpenFinding = $False
    $DisallowedCommands = @(
        "boot network",
        "ip boot server",
        "ip bootp server",
        "ip dns server",
        "ip identd",
        "ip finger",
        "ip http server",
        "ip rcmd rcp-enable",
        "ip rcmd rsh-enable",
        "service config",
        "service finger",
        "service tcp-small-servers",
        "service udp-small-servers",
        "service pad",
        "service call-home"
    )
    foreach ($Command in $DisallowedCommands) {
        $CommandCheck = $ShowRunningConfig | Select-String -Pattern "^\s*$Command"
        if ([Bool]$CommandCheck) {
            $OpenFinding = $True
            $FindingDetails += "" | Out-String
            $FindingDetails += "The following configuration does not prohibit the use of all unnecessary and nonsecure functions and services. This is a finding:" | Out-String
            $FindingDetails += ([STRING]"'$CommandCheck'") | Out-String
        }
    }
    if ($OpenFinding) {
        $Status = "O"
    }
    else {
        $FindingDetails += "" | Out-String
        $FindingDetails += "The device has been configured to prohibit the use of all unnecessary and nonsecure functions and services." | Out-String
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

Function Get-V220535 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220535
        STIG ID    : CISC-ND-000490
        Rule ID    : SV-220535r1051115_rule
        CCI ID     : CCI-001358, CCI-002111
        Rule Name  : SRG-APP-000148-NDM-000346
        Rule Title : The Cisco switch must be configured with only one local account to be used as the account of last resort in the event the authentication server is unavailable.
        DiscussMD5 : FF3647871A1FBEE7CD0E05DE1C31F7E7
        CheckMD5   : 458E7C88D18BBA449261C052814F780C
        FixMD5     : 0DA229EEC89BB535C2A4A86B2486B9C1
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
    $OpenFinding = $False
    $NR = $False
    $AllUsers = $ShowRunningConfig | Select-String -Pattern "^username"
    $Users = @()
    $AAAGroupServer = $ShowRunningConfig | Select-String -Pattern "^aaa group server"
    $AAALoginMethod = $ShowRunningConfig | Select-String -Pattern "^aaa authentication login"

    #This removes pwd from variable
    foreach ($User in $AllUsers) {
        $PwdHash = (($User | Out-String).Trim()).Split([char[]]"") | Select-Object -Last 1
        $Users += (($User | Out-String).Trim()).Replace("$PwdHash", "<pwd removed>")
    }

    $FindingDetails += "Accounts" | Out-String
    $FindingDetails += ($Users | Out-String).Trim()
    $FindingDetails += "" | Out-String

    if ($AllUsers) {
        $UserLine = (-split $AllUsers[0])
        $PrivilegeIndex = -1

        # Find the index of "privilege" keyword
        for ($i = 0; $i -lt $UserLine.Length; $i++) {
            if ($UserLine[$i] -eq "privilege") {
                $PrivilegeIndex = $i + 1
                break
            }
        }

        # Check if privilege level exists and is a valid number
        if ($PrivilegeIndex -gt 0 -and $PrivilegeIndex -lt $UserLine.Length -and $UserLine[$PrivilegeIndex] -match '^\d+$') {
            [INT]$PrivLvl = [INT]$UserLine[$PrivilegeIndex]
            if (!($PrivLvl -eq "15")) {
                $NR = $True
                $FindingDetails += "Verify that a local account for last resort has been configured with a privilege level that will enable the administrator to troubleshoot connectivity to the authentication server." | Out-String
                $FindingDetails += "" | Out-String
            }
        }
        else {
            # No privilege level found or invalid format
            $NR = $True
            $FindingDetails += "No valid privilege level found for local account." | Out-String
            $FindingDetails += "Line: $($AllUsers[0])" | Out-String
            $FindingDetails += "" | Out-String
        }
    }

    if (!$AAAGroupServer) {
        $OpenFinding = $True; $FindingDetails += ("Authentication Group Server:" | Out-String).Trim(); $FindingDetails += ("AAA Group Server(s) not configured" | Out-String).Trim()
    }
    else {
        $AllowedAuthServers = @("tacacs+", "radius")
        foreach ($GroupServer in $AAAGroupServer) {
            $AAAAuthSrvrGroupName = ( -split ($GroupServer | Out-String).Trim().Replace("aaa group server ", ""))[1]
            $AllowedAuthServers += $AAAAuthSrvrGroupName
        }

        if (!$AAALoginMethod) {
            $OpenFinding = $True; $FindingDetails += "AAA authentication login method not configured"
        }
        else {
            $FindingDetails += "AAA Login Method:"
            $FindingDetails += "" | Out-String
            foreach ($LoginMethod in $AAALoginMethod) {
                $AAALoginAuthServer = ( -split ($LoginMethod | Out-String).Trim().Replace("aaa authentication login ", ""))
                if ($AAALoginAuthServer[2]) {
                    if (!($AAALoginAuthServer[2] -in $AllowedAuthServers -and $AAALoginAuthServer[3] -eq "local")) {
                        $OpenFinding = $True
                    }
                    $FindingDetails += ($LoginMethod | Out-String).Trim()
                    $FindingDetails += "" | Out-String
                }
                else {
                    $OpenFinding = $True
                    $FindingDetails += ($LoginMethod | Out-String).Trim() + " " + "- local is not defined after radius or tacas+ in the authentication order."
                    $FindingDetails += "" | Out-String
                }
            }
        }
    }

    if ($OpenFinding) {
        $Status = "O"
    }
    else {
        if (!$NR) {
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

Function Get-V220537 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220537
        STIG ID    : CISC-ND-000550
        Rule ID    : SV-220537r991912_rule
        CCI ID     : CCI-004066
        Rule Name  : SRG-APP-000164-NDM-000252
        Rule Title : The Cisco switch must be configured to enforce a minimum 15-character password length.
        DiscussMD5 : E86D767C7A84CA263D8A1284AD3C60EC
        CheckMD5   : A0EDE762BA888B838B00362CE59EB0A7
        FixMD5     : F2F8FFFC2A223425F4EC0925A63EEE74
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
    $SectionPattern = '^\s*aaa\s+common-criteria\s+policy'
    $SettingName = 'min-length'
    $MinimumValue = [int]15
    $OpenFinding = $false

    $PwdPolicySectionNames = $ShowRunningConfig | Select-String -Pattern $SectionPattern
    if (-not($PwdPolicySectionNames)) {
        $FindingDetails += "Password policy not configured" | Out-String
        $OpenFinding = $true
    }
    else {
        foreach ($PwdPolicySectionName in $PwdPolicySectionNames) {
            $FindingDetails += ($PwdPolicySectionName | Out-String).Trim()
            $FindingDetails += "" | Out-String

            $PwdPolicySettings = Get-Section $ShowRunningConfig $PwdPolicySectionName
            if ($PwdPolicySettings -match $SettingName) {
                $PolicySetting = [int]($PwdPolicySettings -match $SettingName -split "\s+")[1].Trim()
                if ($PolicySetting -ge $MinimumValue) {
                    $FindingDetails += " $($PwdPolicySettings -match $SettingName)" | Out-String
                }
                else {
                    $FindingDetails += " $($PwdPolicySettings -match $SettingName) [expected $($MinimumValue) or greater]" | Out-String
                    $OpenFinding = $true
                }
            }
            else {
                $FindingDetails += " '$($SettingName)' is not configured [finding]" | Out-String
                $OpenFinding = $true
            }
            $FindingDetails += "" | Out-String
        }
    }

    if ($OpenFinding) {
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

Function Get-V220538 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220538
        STIG ID    : CISC-ND-000570
        Rule ID    : SV-220538r991915_rule
        CCI ID     : CCI-004066
        Rule Name  : SRG-APP-000166-NDM-000254
        Rule Title : The Cisco switch must be configured to enforce password complexity by requiring that at least one uppercase character be used.
        DiscussMD5 : 36FEAE5F2BDE0023706C61CF0503DA74
        CheckMD5   : 2BB6D66D14B593D99AA4FA50CCA6B956
        FixMD5     : 862CD4C904D09308B4114CD466331C14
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
    $SectionPattern = '^\s*aaa\s+common-criteria\s+policy'
    $SettingName = 'upper-case'
    $MinimumValue = [int]1
    $OpenFinding = $false

    $PwdPolicySectionNames = $ShowRunningConfig | Select-String -Pattern $SectionPattern
    if (-not($PwdPolicySectionNames)) {
        $FindingDetails += "Password policy not configured" | Out-String
        $OpenFinding = $true
    }
    else {
        foreach ($PwdPolicySectionName in $PwdPolicySectionNames) {
            $FindingDetails += ($PwdPolicySectionName | Out-String).Trim()
            $FindingDetails += "" | Out-String

            $PwdPolicySettings = Get-Section $ShowRunningConfig $PwdPolicySectionName
            if ($PwdPolicySettings -match $SettingName) {
                $PolicySetting = [int]($PwdPolicySettings -match $SettingName -split "\s+")[1].Trim()
                if ($PolicySetting -ge $MinimumValue) {
                    $FindingDetails += " $($PwdPolicySettings -match $SettingName)" | Out-String
                }
                else {
                    $FindingDetails += " $($PwdPolicySettings -match $SettingName) [expected $($MinimumValue) or greater]" | Out-String
                    $OpenFinding = $true
                }
            }
            else {
                $FindingDetails += " '$($SettingName)' is not configured [finding]" | Out-String
                $OpenFinding = $true
            }
            $FindingDetails += "" | Out-String
        }
    }

    if ($OpenFinding) {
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

Function Get-V220539 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220539
        STIG ID    : CISC-ND-000580
        Rule ID    : SV-220539r991918_rule
        CCI ID     : CCI-004066
        Rule Name  : SRG-APP-000167-NDM-000255
        Rule Title : The Cisco switch must be configured to enforce password complexity by requiring that at least one lowercase character be used.
        DiscussMD5 : 3064BFCBB08D1423D8F28D13D9EB5B67
        CheckMD5   : 10043C9A7C37F3E29C0B0D16AEE98378
        FixMD5     : BB760591E5DD3363DA6038DA2399F1B3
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
    $SectionPattern = '^\s*aaa\s+common-criteria\s+policy'
    $SettingName = 'lower-case'
    $MinimumValue = [int]1
    $OpenFinding = $false

    $PwdPolicySectionNames = $ShowRunningConfig | Select-String -Pattern $SectionPattern
    if (-not($PwdPolicySectionNames)) {
        $FindingDetails += "Password policy not configured" | Out-String
        $OpenFinding = $true
    }
    else {
        foreach ($PwdPolicySectionName in $PwdPolicySectionNames) {
            $FindingDetails += ($PwdPolicySectionName | Out-String).Trim()
            $FindingDetails += "" | Out-String

            $PwdPolicySettings = Get-Section $ShowRunningConfig $PwdPolicySectionName
            if ($PwdPolicySettings -match $SettingName) {
                $PolicySetting = [int]($PwdPolicySettings -match $SettingName -split "\s+")[1].Trim()
                if ($PolicySetting -ge $MinimumValue) {
                    $FindingDetails += " $($PwdPolicySettings -match $SettingName)" | Out-String
                }
                else {
                    $FindingDetails += " $($PwdPolicySettings -match $SettingName) [expected $($MinimumValue) or greater]" | Out-String
                    $OpenFinding = $true
                }
            }
            else {
                $FindingDetails += " '$($SettingName)' is not configured [finding]" | Out-String
                $OpenFinding = $true
            }
            $FindingDetails += "" | Out-String
        }
    }

    if ($OpenFinding) {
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

Function Get-V220540 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220540
        STIG ID    : CISC-ND-000590
        Rule ID    : SV-220540r991919_rule
        CCI ID     : CCI-004066
        Rule Name  : SRG-APP-000168-NDM-000256
        Rule Title : The Cisco switch must be configured to enforce password complexity by requiring that at least one numeric character be used.
        DiscussMD5 : 3064BFCBB08D1423D8F28D13D9EB5B67
        CheckMD5   : BCE0954128C09A99F98BA3FC903FE51B
        FixMD5     : BF86284613618B64CD3DED18DC8E9B93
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
    $SectionPattern = '^\s*aaa\s+common-criteria\s+policy'
    $SettingName = 'numeric-count'
    $MinimumValue = [int]1
    $OpenFinding = $false

    $PwdPolicySectionNames = $ShowRunningConfig | Select-String -Pattern $SectionPattern
    if (-not($PwdPolicySectionNames)) {
        $FindingDetails += "Password policy not configured" | Out-String
        $OpenFinding = $true
    }
    else {
        foreach ($PwdPolicySectionName in $PwdPolicySectionNames) {
            $FindingDetails += ($PwdPolicySectionName | Out-String).Trim()
            $FindingDetails += "" | Out-String

            $PwdPolicySettings = Get-Section $ShowRunningConfig $PwdPolicySectionName
            if ($PwdPolicySettings -match $SettingName) {
                $PolicySetting = [int]($PwdPolicySettings -match $SettingName -split "\s+")[1].Trim()
                if ($PolicySetting -ge $MinimumValue) {
                    $FindingDetails += " $($PwdPolicySettings -match $SettingName)" | Out-String
                }
                else {
                    $FindingDetails += " $($PwdPolicySettings -match $SettingName) [expected $($MinimumValue) or greater]" | Out-String
                    $OpenFinding = $true
                }
            }
            else {
                $FindingDetails += " '$($SettingName)' is not configured [finding]" | Out-String
                $OpenFinding = $true
            }
            $FindingDetails += "" | Out-String
        }
    }

    if ($OpenFinding) {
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

Function Get-V220541 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220541
        STIG ID    : CISC-ND-000600
        Rule ID    : SV-220541r991920_rule
        CCI ID     : CCI-004066
        Rule Name  : SRG-APP-000169-NDM-000257
        Rule Title : The Cisco switch must be configured to enforce password complexity by requiring that at least one special character be used.
        DiscussMD5 : 3064BFCBB08D1423D8F28D13D9EB5B67
        CheckMD5   : 3B08234F26B095E7EA296D6FE692AB53
        FixMD5     : D7ECDBD396F4394785EA1008560BE56A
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
    $SectionPattern = '^\s*aaa\s+common-criteria\s+policy'
    $SettingName = 'special-case'
    $MinimumValue = [int]1
    $OpenFinding = $false

    $PwdPolicySectionNames = $ShowRunningConfig | Select-String -Pattern $SectionPattern
    if (-not($PwdPolicySectionNames)) {
        $FindingDetails += "Password policy not configured" | Out-String
        $OpenFinding = $true
    }
    else {
        foreach ($PwdPolicySectionName in $PwdPolicySectionNames) {
            $FindingDetails += ($PwdPolicySectionName | Out-String).Trim()
            $FindingDetails += "" | Out-String

            $PwdPolicySettings = Get-Section $ShowRunningConfig $PwdPolicySectionName
            if ($PwdPolicySettings -match $SettingName) {
                $PolicySetting = [int]($PwdPolicySettings -match $SettingName -split "\s+")[1].Trim()
                if ($PolicySetting -ge $MinimumValue) {
                    $FindingDetails += " $($PwdPolicySettings -match $SettingName)" | Out-String
                }
                else {
                    $FindingDetails += " $($PwdPolicySettings -match $SettingName) [expected $($MinimumValue) or greater]" | Out-String
                    $OpenFinding = $true
                }
            }
            else {
                $FindingDetails += " '$($SettingName)' is not configured [finding]" | Out-String
                $OpenFinding = $true
            }
            $FindingDetails += "" | Out-String
        }
    }

    if ($OpenFinding) {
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

Function Get-V220542 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220542
        STIG ID    : CISC-ND-000610
        Rule ID    : SV-220542r1043189_rule
        CCI ID     : CCI-004066
        Rule Name  : SRG-APP-000170-NDM-000329
        Rule Title : The Cisco switch must be configured to require that when a password is changed, the characters are changed in at least eight of the positions within the password.
        DiscussMD5 : 1BD1217C01F3BE8EB813263AE56D4A9F
        CheckMD5   : DC7FB84C1105A9E7F0E6BD0096096B9F
        FixMD5     : 6C7D8C224CE69D5679D39C1C182A66A0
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
    $SectionPattern = '^\s*aaa\s+common-criteria\s+policy'
    $SettingName = 'char-changes'
    $MinimumValue = [int]8
    $OpenFinding = $false

    $PwdPolicySectionNames = $ShowRunningConfig | Select-String -Pattern $SectionPattern
    if (-not($PwdPolicySectionNames)) {
        $FindingDetails += "Password policy not configured" | Out-String
        $OpenFinding = $true
    }
    else {
        foreach ($PwdPolicySectionName in $PwdPolicySectionNames) {
            $FindingDetails += ($PwdPolicySectionName | Out-String).Trim()
            $FindingDetails += "" | Out-String

            $PwdPolicySettings = Get-Section $ShowRunningConfig $PwdPolicySectionName
            if ($PwdPolicySettings -match $SettingName) {
                $PolicySetting = [int]($PwdPolicySettings -match $SettingName -split "\s+")[1].Trim()
                if ($PolicySetting -ge $MinimumValue) {
                    $FindingDetails += " $($PwdPolicySettings -match $SettingName)" | Out-String
                }
                else {
                    $FindingDetails += " $($PwdPolicySettings -match $SettingName) [expected $($MinimumValue) or greater]" | Out-String
                    $OpenFinding = $true
                }
            }
            else {
                $FindingDetails += " '$($SettingName)' is not configured [finding]" | Out-String
                $OpenFinding = $true
            }
            $FindingDetails += "" | Out-String
        }
    }

    if ($OpenFinding) {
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

Function Get-V220543 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220543
        STIG ID    : CISC-ND-000620
        Rule ID    : SV-220543r991922_rule
        CCI ID     : CCI-004062, CCI-004910
        Rule Name  : SRG-APP-000171-NDM-000258
        Rule Title : The Cisco switch must only store cryptographic representations of passwords.
        DiscussMD5 : 567338A4DCF9B517B41EDD04166B4766
        CheckMD5   : E17F520AD7B65F8383F0D156036B75FB
        FixMD5     : B0B18DF571B4061A70D25CD453E85A29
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
    $OpenFinding = $False
    $PWDEncryption = $ShowRunningConfig | Select-String -Pattern "^service password-encryption"
    $SecretEnabled = $ShowRunningConfig | Select-String -Pattern "^enable secret"
    if ($PWDEncryption) {
        $FindingDetails += "" | Out-String
        $FindingDetails += "Service password-encryption is configured:" | Out-String
        $FindingDetails += ($PWDEncryption | Out-String).Trim()
    }
    else {
        $FindingDetails += "" | Out-String
        $FindingDetails += "Service password-encryption is not configured. This is a finding." | Out-String
        $OpenFinding = $True
    }
    if ($SecretEnabled) {
        $PwdHash = (($SecretEnabled | Out-String).Trim()).Split([char[]]"") | Select-Object -Last 1
        $SecretEnabled = (($SecretEnabled | Out-String).Trim()).Replace("$PwdHash", "<pwd removed>")
        $FindingDetails += "" | Out-String
        $FindingDetails += "Enable secret is configured:" | Out-String
        $FindingDetails += ($SecretEnabled | Out-String).Trim()
    }
    else {
        $FindingDetails += "" | Out-String
        $FindingDetails += "Enable secret is not configured. This is a finding." | Out-String
        $OpenFinding = $True
    }
    if ($OpenFinding) {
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

Function Get-V220544 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220544
        STIG ID    : CISC-ND-000720
        Rule ID    : SV-220544r961068_rule
        CCI ID     : CCI-001133
        Rule Name  : SRG-APP-000190-NDM-000267
        Rule Title : The Cisco switch must be configured to terminate all network connections associated with device management after five minutes of inactivity.
        DiscussMD5 : 71A39441A8332A343AC77EF30757751C
        CheckMD5   : B6DE50D006CB217908DDDE6440E52CA5
        FixMD5     : A4658A08384E4B16C5A9CAC57C5EF163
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
    $OpenFinding = $False
    $NR = $False
    $HttpServer = $ShowRunningConfig | Select-String -Pattern "^no ip http"
    $LineConTimeOut = Get-Section $ShowRunningConfig "line con 0" | Where-Object {$_ -like "exec-timeout*"}
    $LineVtys = $ShowRunningConfig | Select-String -Pattern "^line vty"

    IF ($HttpServer -like "no ip http server" -AND $HttpServer -like "no ip http secure-server") {
        $FindingDetails += "IP HTTP Timeout Settings" | Out-String
        $FindingDetails += ($HttpServer | Out-String).Trim()
        $FindingDetails += "" | Out-String
        $FindingDetails += "http\https servers are disabled, http\https requirements are not applicable" | Out-String
        $FindingDetails += "" | Out-String
    }
    Else {
        $HttpTimeout = $ShowRunningConfig | Select-String -Pattern "^ip http timeout"
        IF ($HttpTimeout) {
            IF ((($HttpTimeout | Out-String).Trim()).Split([char[]]"")[4] -le "300") {
                $FindingDetails += "IP HTTP Timeout Settings" | Out-String
                $FindingDetails += ($HttpTimeout | Out-String).Trim()
                $FindingDetails += "" | Out-String
            }
            Else {
                $OpenFinding = $True
                $FindingDetails += "IP HTTP Timeout Settings" | Out-String
                $FindingDetails += ($HttpTimeout | Out-String).Trim()
                $FindingDetails += "" | Out-String
            }

        }
        Else {
            $OpenFinding = $True
            $FindingDetails += "IP HTTP Timeout Settings are not configured" | Out-String
            $FindingDetails += "" | Out-String
        }
    }

    IF ($LineConTimeOut) {
        IF (!([INT]$LineConTimeOut.Split([char[]]"")[1] -le "5")) {
            $OpenFinding = $True
        }
        $FindingDetails += "Console Port Timeout Settings" | Out-String
        $FindingDetails += "line con 0" | Out-String
        $FindingDetails += " " + ($LineConTimeOut | Out-String).Trim()
        $FindingDetails += "" | Out-String
    }
    Else {
        IF (Get-Section $ShowRunningConfig "line con 0") {
            $OpenFinding = $True
            $FindingDetails += "line con 0" | Out-String
            $FindingDetails += (Get-Section $ShowRunningConfig "line con 0" | Out-String).Trim()
            $FindingDetails += "" | Out-String
            $FindingDetails += "line con 0 exec-timeout is not configured. Default value of 10 is assumed" | Out-String
            $FindingDetails += "Confirm value is correctly configured by checking against 'show running-config all' configuration file" | Out-String
            $FindingDetails += "" | Out-String
        }
        Else {
            $FindingDetails += "Console Port Line Configuration not configured" | Out-String
            $FindingDetails += "" | Out-String
        }
    }

    IF ($LineVtys) {
        $FindingDetails += "Line VTY Timeout Settings"
        $VTYTimeout = Get-Section $ShowRunningConfig $LineVtys[0] | Where-Object {$_ -like "exec-timeout*"}
        IF ($VTYTimeout) {
            IF (!([INT]$VTYTimeout.Split([char[]]"")[1] -le "5")) {
                $OpenFinding = $True
            }
            $FindingDetails += ($LineVtys[0] | Out-String).Trim()
            $FindingDetails += "" | Out-String
            $FindingDetails += " " + ($VTYTimeout | Out-String).Trim()
            $FindingDetails += "" | Out-String
        }
        Else {
            $OpenFinding = $True
            $FindingDetails += ($LineVtys[0] | Out-String).Trim()
            $FindingDetails += "" | Out-String
            $FindingDetails += (Get-Section $ShowRunningConfig $LineVtys[0] | Out-String).Trim()
            $FindingDetails += "" | Out-String
            $FindingDetails += ($LineVtys[0] | Out-String).Trim() + " " + "exec-timeout is not configured. Default value of 10 is assumed" | Out-String
            $FindingDetails += "Confirm value is correctly configured by checking against 'show running-config all' configuration file" | Out-String
            $FindingDetails += "" | Out-String
        }

        $LineVtys | Select-Object -Skip 1 | ForEach-Object {
            $VTYTimeout = Get-Section $ShowRunningConfig $_ | Where-Object {$_ -like "exec-timeout*"}
            IF ($VTYTimeout) {
                IF (!([INT]$VTYTimeout.Split([char[]]"")[1] -le "5")) {
                    $OpenFinding = $True
                }
                $FindingDetails += ($_ | Out-String).Trim()
                $FindingDetails += "" | Out-String
                $FindingDetails += " " + ($VTYTimeout | Out-String).Trim()
                $FindingDetails += "" | Out-String
            }
            Else {
                $OpenFinding = $True
                $FindingDetails += ($_ | Out-String).Trim()
                $FindingDetails += "" | Out-String
                $FindingDetails += (Get-Section $ShowRunningConfig $_ | Out-String).Trim()
                $FindingDetails += "" | Out-String
                $FindingDetails += ($_ | Out-String).Trim() + " " + "exec-timeout is not configured. Default value of 10 is assumed" | Out-String
                $FindingDetails += "Confirm value is correctly configured by checking against 'show running-config all' configuration file" | Out-String
                $FindingDetails += "" | Out-String
            }
        }
    }
    Else {
        $OpenFinding = $True
        $FindingDetails += "Line VTY Timeout Settings not set" | Out-String
        $FindingDetails += ""
    }
    IF ($OpenFinding) {
        $Status = "O"
    }
    Else {
        IF (!$NR) {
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

Function Get-V220545 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220545
        STIG ID    : CISC-ND-000880
        Rule ID    : SV-220545r1186350_rule
        CCI ID     : CCI-002130
        Rule Name  : SRG-APP-000319-NDM-000283
        Rule Title : The Cisco switch must be configured to automatically audit account enabling actions.
        DiscussMD5 : 7F7DEDA73BE5190E575339FCA6BFD3B6
        CheckMD5   : FBF3211AE3F1513CBA5A903FC24E208D
        FixMD5     : D5AE13BF287E6FA8E5DB1B76241CE010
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
    # Get archive configuration.
    $Archive = $ShowRunningConfig | Select-String -Pattern "^archive"
    If ($Archive) {
        $ArchiveConfig = Get-Section $ShowRunningConfig $Archive.ToString()
        # Check if log config, logging enable, logging size and notify syslog.
        If (!($ArchiveConfig | Select-String -Pattern "log config") -or !($ArchiveConfig | Select-String -Pattern "logging enable") -or !($ArchiveConfig | Select-String -Pattern "logging size") -or !($ArchiveConfig | Select-String -Pattern "notify syslog contenttype plaintext")) {
            $Status = "O"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is not properly configured to automatically audit account enabling actions. Review the following configuration and make finding determination based on STIG guidance:" | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
        Else {
            $Status = "NF"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is configured to automatically audit account enabling actions." | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
    }
    Else {
        $Status = "O"
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is not configured to automatically audit account enabling actions. This is a finding." | Out-String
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

Function Get-V220547 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220547
        STIG ID    : CISC-ND-000980
        Rule ID    : SV-220547r961392_rule
        CCI ID     : CCI-001849
        Rule Name  : SRG-APP-000357-NDM-000293
        Rule Title : The Cisco switch must be configured to allocate audit record storage capacity in accordance with organization-defined audit record storage requirements.
        DiscussMD5 : 3796374344336078FA1BEEE6A23D7D08
        CheckMD5   : 0E2584D36412E7D39E9D461B9021EE25
        FixMD5     : 7BD612CDE8365117B7A0193511D3C3B1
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
    if ($ShowRunningConfig -like "logging buffered * informational") {
        $Status = "NF"
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is configured to allocate audit record storage capacity in accordance with organization-defined audit record storage requirements." | Out-String
    }
    else {
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is not configured to allocate audit record storage capacity in accordance with organization-defined audit record storage requirements. This is a finding." | Out-String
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

Function Get-V220548 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220548
        STIG ID    : CISC-ND-001000
        Rule ID    : SV-220548r991923_rule
        CCI ID     : CCI-001858, CCI-003831
        Rule Name  : SRG-APP-000360-NDM-000295
        Rule Title : The Cisco switch must be configured to generate an alert for all audit failure events.
        DiscussMD5 : 5A2FE043544D5FA66D313940CA473FE4
        CheckMD5   : CE7DE3C359919A1DEEBE2EB2C9EBAC22
        FixMD5     : 478B3DEB8B3A21A1A8C0D234E71C7B02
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
    $LoggingTrap = $ShowRunningConfig | Select-String -Pattern "^logging trap"
    if ($LoggingTrap) {
        $FindingDetails += ($LoggingTrap | Out-String).Trim()
        $Status = "NF"
    }
    else {
        if ($ShowRunningConfig | Select-String -Pattern "^no logging trap") {
            $FindingDetails += ($ShowRunningConfig | Select-String -Pattern "^no logging trap" | Out-String).Trim()
            $Status = "O"
        }
        else {
            $ShowLoggingStartStr = "------------------ show logging ------------------"
            $ShowLoggingEndStrPNP = "------------------ show pnp tech-support ------------------"
            $ShowLoggingEndStrLLDP = "------------------ show lldp neighbors detail ------------------"
            $startSTRPNP = "^-{18} show pnp tech-support -{18}"
            $startIndexPNP = ($ShowTech | Select-String $startSTRPNP)
            $startSTRLLDP = "^-{18} show lldp neighbors detail -{18}"
            $startIndexLLDP = ($ShowTech | Select-String $startSTRLLDP)
            $ShowLoggingendIndexLLDP = $ShowTech.indexof($ShowLoggingEndStrLLDP) - 1
            $ShowLoggingstartIndex = $ShowTech.indexof($ShowLoggingStartStr) + 1
            if ($startIndexPNP -ne $null) {
                $ShowLoggingendIndex = $ShowTech.indexof($ShowLoggingEndStrPNP) - 1
            }
            elseif ($startIndexLLDP -ne $null) {
                $ShowLoggingendIndex = $ShowTech.indexof($ShowLoggingEndStrLLDP) - 1
            }
            else {
                $ShowLoggingendIndex = $ShowLoggingstartIndex + 500
            }
            $ShowLoggingConfig = $ShowTech | Select-Object -Index ($ShowLoggingstartIndex..$ShowLoggingendIndex)
            $FindingDetails += ($ShowLoggingConfig | Select-String -Pattern "\sTrap logging.*" | Out-String).Trim()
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

Function Get-V220549 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220549
        STIG ID    : CISC-ND-001030
        Rule ID    : SV-220549r991924_rule
        CCI ID     : CCI-001889, CCI-001890, CCI-004922, CCI-004923, CCI-004928
        Rule Name  : SRG-APP-000373-NDM-000298
        Rule Title : The Cisco switch must be configured to synchronize its clock with the primary and secondary time sources using redundant authoritative time sources.
        DiscussMD5 : DDCB7B99A9C111819BBFC1DE39E2919A
        CheckMD5   : 6E0BFF51B8F16CCEBCDB2DF0CD75856D
        FixMD5     : 6A8E3BD4D9BF9838C76260760E115957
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
    $NTPServers = $ShowRunningConfig | Select-String -Pattern "^ntp server"
    IF ($NTPServers) {
        IF ($NTPServers.Count -gt "1") {
            # Check if first NTP server exists and has valid IP
            IF ($NTPServers[0] -and ($NTPServers[0] -match "\d+\.\d+\.\d+\.\d+")) {
                $NTPServerPrimary = $Matches[0]
            }
            ELSE {
                $NTPServerPrimary = $null
            }
            # Check if second NTP server exists and has valid IP
            IF ($NTPServers[1] -and ($NTPServers[1] -match "\d+\.\d+\.\d+\.\d+")) {
                $NTPServerBackup = $Matches[0]
            }
            ELSE {
                $NTPServerBackup = $null
            }
            IF ($NTPServerPrimary -AND $NTPServerPrimary -AND ($NTPServerPrimary -ne $NTPServerBackup)) {
                $FindingDetails += "" | Out-String
                $FindingDetails += "The following NTP servers are configured on this device, ensure that these IP addresses meet the STIG intent of redundant authoritative time sources:" | Out-String
                $FindingDetails += ($NTPServers | Out-String).Trim()
            }
            ELSE {
                $FindingDetails += "" | Out-String
                $FindingDetails += "Primary and Backup NTP servers are configured with the same IP Address." | Out-String
                $FindingDetails += "Redundant NTP Server is not configured." | Out-String
                $FindingDetails += ($NTPServers | Out-String).Trim()
                $Status = "O"
            }
        }
        ELSE {
            $FindingDetails += "" | Out-String
            $FindingDetails += "Redundant NTP Server is not configured, this is a finding:" | Out-String
            $FindingDetails += ($NTPServers | Out-String).Trim()
            $Status = "O"
        }
    }
    ELSE {
        $FindingDetails += "" | Out-String
        $FindingDetails += "There are no NTP servers configured on this device." | Out-String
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

Function Get-V220552 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220552
        STIG ID    : CISC-ND-001130
        Rule ID    : SV-220552r1107175_rule
        CCI ID     : CCI-001967
        Rule Name  : SRG-APP-000395-NDM-000310
        Rule Title : The Cisco switch must be configured to authenticate SNMP messages using a FIPS-validated Keyed-Hash Message Authentication Code (HMAC).
        DiscussMD5 : D496EF6E2854AA9218CFE0EDD0C58874
        CheckMD5   : C54E8F9C54F68D0F452FD1329E192034
        FixMD5     : 15B2E06C63E844CAE8AE7D62495D5046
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
    $OpenFinding = $False
    $Exception = $False

    # Get snmp-server configuration.
    $SnmpServerConfig = $ShowRunningConfig | Select-String -Pattern "^snmp-server"
    if ($SnmpServerConfig) {
        if ($SnmpServerConfig | Select-String -Pattern "^snmp-server group .* v3 (auth|priv) (read|write) .*") {
            $SnmpServerGroups = ($SnmpServerConfig | Select-String -Pattern "^snmp-server group .* v3 (auth|priv) (read|write) .*")
            $FindingDetails += "" | Out-String
            $FindingDetails += "SNMP Server Group Configuration:" | Out-String
            $FindingDetails += "--------------------------------" | Out-String
            foreach ($SnmpServerGroup in $SnmpServerGroups) {
                $FindingDetails += $SnmpServerGroup | Out-String
            }
        }
        else {
            $OpenFinding = $True
            $FindingDetails += "" | Out-String
            $FindingDetails += "Review the configuration to verify that this device is able to authenticate SNMP messages using a FIPS-validated Keyed-Hash Message Authentication Code (HMAC)." | Out-String
            $FindingDetails += "snmp-server group is not properly configured." | Out-String
        }
        if ($SnmpServerConfig | Select-String -Pattern "^snmp-server host .* version 3 auth|priv") {
            $Exception = $True
            $SnmpServerHostsPriv = $SnmpServerConfig | Select-String -Pattern "^snmp-server host .* version 3 priv"
            $FindingDetails += "" | Out-String
            $FindingDetails += "SNMP Server Host Configuration:" | Out-String
            $FindingDetails += "--------------------------------" | Out-String
            if ($SnmpServerHostsPriv) {
                foreach ($SnmpServerHost in $SnmpServerHostsPriv) {
                    $SnmpServerUser = ($SnmpServerHost).ToString().Split([char[]]"") | Select-Object -Last 1
                    $FindingDetails += "" | Out-String
                    $FindingDetails += "$SnmpServerHost is configured." | Out-String
                    if ($SnmpServerUser) {
                        $FindingDetails += "Do 'show snmp user' and verify that User Name is $SnmpServerUser and Authentication Protocol is SHA." | Out-String
                    }
                    else {
                        $FindingDetails += "Do 'show snmp user' and verify that Authentication Protocol is SHA." | Out-String
                    }
                }
            }
            $SnmpServerHostsAuth = $SnmpServerConfig | Select-String -Pattern "^snmp-server host .* version 3 auth"
            if ($SnmpServerHostsAuth) {
                foreach ($SnmpServerHost in $SnmpServerHostsAuth) {
                    $SnmpServerUser = ($SnmpServerHost).ToString().Split([char[]]"") | Select-Object -Last 1
                    $FindingDetails += "" | Out-String
                    $FindingDetails += "$SnmpServerHost is configured." | Out-String
                    if ($SnmpServerUser) {
                        $FindingDetails += "Do 'show snmp user' and verify that User Name is $SnmpServerUser and Authentication Protocol is SHA." | Out-String
                    }
                    else {
                        $FindingDetails += "Do 'show snmp user' and verify that Authentication Protocol is SHA." | Out-String
                    }
                }
            }
        }
        else {
            $OpenFinding = $True
            $FindingDetails += "" | Out-String
            $FindingDetails += "Review the configuration to verify that this device is able to authenticate SNMP messages using a FIPS-validated Keyed-Hash Message Authentication Code (HMAC)." | Out-String
            $FindingDetails += "snmp-server host is not properly configured." | Out-String
        }
    }
    else {
        $OpenFinding = $True
        $FindingDetails += "" | Out-String
        $FindingDetails += "Review the configuration to verify that this device is able to authenticate SNMP messages using a FIPS-validated Keyed-Hash Message Authentication Code (HMAC)." | Out-String
        $FindingDetails += "snmp-server configuration is missing." | Out-String
    }

    if ($OpenFinding) {
        $Status = "O"
    }
    else {
        If (-Not($Exception) -and $FindingDetails.Trim().Length -gt 0) {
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

Function Get-V220553 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220553
        STIG ID    : CISC-ND-001140
        Rule ID    : SV-220553r961506_rule
        CCI ID     : CCI-000068
        Rule Name  : SRG-APP-000395-NDM-000310
        Rule Title : The Cisco switch must be configured to encrypt SNMP messages using a FIPS 140-2 approved algorithm.
        DiscussMD5 : EC38084E1A006FA7ADEE0533040CE597
        CheckMD5   : 7DA5802D9012E0931A021ED9045AFB1E
        FixMD5     : D791B9D1E4C065090D184FF862B7AADE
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
    $FindingDetails += "Requires information not provide by show tech or show running configuration file" | Out-String
    $FindingDetails += ($ShowRunningConfig | Select-String -Pattern "^snmp-server" | Out-String).Trim()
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

Function Get-V220554 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220554
        STIG ID    : CISC-ND-001150
        Rule ID    : SV-220554r1107160_rule
        CCI ID     : CCI-001967
        Rule Name  : SRG-APP-000395-NDM-000347
        Rule Title : The Cisco switch must be configured to authenticate Network Time Protocol (NTP) sources using authentication that is cryptographically based.
        DiscussMD5 : B9CAD587304827035D1B323D3221D8E0
        CheckMD5   : 77C7D900B0AF6102DF79B4AA88E6227D
        FixMD5     : 57FDA4095C6AC7D22E93C2BCA6215FFF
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
    $OpenFinding = $False
    $Exception = $False
    $NtpServerKeyList = @()
    $NtpAuthList = @()
    $NtpTrustedList = @()
    $CommonKeys = @()

    # Get NTP configuration.
    $NtpConfig = $ShowRunningConfig | Select-String -Pattern "^ntp"
    if ($NtpConfig) {
        if (!($NtpConfig | Select-String -Pattern "^ntp authenticate")) {
            $OpenFinding = $True
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is not configured to authenticate Network Time Protocol (NTP) sources using authentication that is cryptographically based." | Out-String
            $FindingDetails += "'ntp authenticate' is missing." | Out-String
        }
        else {
            $FindingDetails += "" | Out-String
            $FindingDetails += "'ntp authenticate' is configured." | Out-String
        }
        if (!($NtpConfig | Select-String -Pattern "^ntp trusted-key")) {
            $OpenFinding = $True
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is not configured to authenticate Network Time Protocol (NTP) sources using authentication that is cryptographically based." | Out-String
            $FindingDetails += "'ntp trusted-key' is missing." | Out-String
        }
        else {
            if ($NtpConfig | Select-String -Pattern "^ntp trusted-key \d+`$") {
                $NtpTrustedKeyConfig = $NtpConfig | Select-String -Pattern "^ntp trusted-key \d+`$"
                foreach ($key in $NtpTrustedKeyConfig) {
                    $NtpTrustedList += ($key).ToString().Split([char[]]"") | Select-Object -Index 2
                    $FindingDetails += "" | Out-String
                    $FindingDetails += "$key is configured." | Out-String
                }
                $NtpTrustedList = $NtpTrustedList | Sort-Object | Get-Unique
            }
            if ($NtpConfig | Select-String -Pattern "^ntp trusted-key .* - .*") {
                $NtpTrustedKeyConfigRange = $NtpConfig | Select-String -Pattern "^ntp trusted-key .* - .*"
                foreach ($key in $NtpTrustedKeyConfigRange) {
                    $StartKey = ($key).ToString().Split([char[]]"") | Select-Object -Index 2
                    $EndKey = ($key).ToString().Split([char[]]"") | Select-Object -Index 4
                    $NtpTrustedList += $StartKey..$EndKey
                    $FindingDetails += "" | Out-String
                    $FindingDetails += "$key is configured." | Out-String
                }
            }
        }
        if (!($NtpConfig | Select-String -Pattern "^ntp authentication-key \d+ hmac-sha2-256")) {
            $OpenFinding = $True
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is not configured to authenticate Network Time Protocol (NTP) sources using authentication that is cryptographically based." | Out-String
            $FindingDetails += "'ntp authentication-key <key> hmac-sha2-256' is missing." | Out-String
        }
        else {
            $NtpAuthKeyConfigs = $NtpConfig | Select-String -Pattern "^ntp authentication-key \d+ hmac-sha2-256"
            foreach ($NtpAuthKeyConfig in $NtpAuthKeyConfigs) {
                $NtpAuthList += ($NtpAuthKeyConfig).ToString().Split([char[]]"") | Select-Object -Index 2
                $FindingDetails += "" | Out-String
                $FindingDetails += "$NtpAuthKeyConfig is configured." | Out-String
            }
            $NtpAuthList = $NtpAuthList | Sort-Object | Get-Unique
        }
        if (!($NtpConfig | Select-String -Pattern "^ntp server .* key")) {
            $OpenFinding = $True
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is not configured to authenticate Network Time Protocol (NTP) sources using authentication that is cryptographically based." | Out-String
            $FindingDetails += "'ntp server <IP> key' is missing." | Out-String
        }
        else {
            # Get NTP servers configuration.
            $NtpServers = $ShowRunningConfig | Select-String -Pattern "^ntp server .* key"
            if ($NtpServers.count -eq 1) {
                $FindingDetails += "" | Out-String
                $FindingDetails += "There is only one NTP server configured. Make finding determination based on STIG check guidance." | Out-String
                $Exception = $True
            }
            foreach ($NtpServer in $NtpServers) {
                $NtpServerKeyList += ($NtpServer).ToString().Split([char[]]"") | Select-Object -Last 1
                $FindingDetails += "" | Out-String
                $FindingDetails += "$NtpServer is configured." | Out-String
            }
            $NtpServerKeyList = $NtpServerKeyList | Sort-Object | Get-Unique
        }
        if ($NtpServerKeyList -and $NtpAuthList -and $NtpTrustedList) {
            foreach ($element in $NtpServerKeyList) {
                if ($NtpAuthList -contains $element) {
                    $CommonKeys += $element
                }
            }
            foreach ($element in $CommonKeys) {
                if ($NtpTrustedList -contains $element) {
                    $MatchKey = $True
                }
            }
            if (!($MatchKey)) {
                $Exception = $True
                $FindingDetails += "" | Out-String
                $FindingDetails += "NTP Keys configured on this device don't match. Make finding determination based on STIG check guidance." | Out-String
            }
        }
    }
    else {
        $OpenFinding = $True
        $FindingDetails += "This device is not configured to authenticate Network Time Protocol (NTP) sources using authentication that is cryptographically based." | Out-String
        $FindingDetails += "NTP configuration is missing." | Out-String
        $FindingDetails += "" | Out-String
    }

    if ($OpenFinding) {
        $Status = "O"
    }
    else {
        If (-Not($Exception) -and $FindingDetails.Trim().Length -gt 0) {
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

Function Get-V220555 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220555
        STIG ID    : CISC-ND-001200
        Rule ID    : SV-220555r961554_rule
        CCI ID     : CCI-001941, CCI-002890
        Rule Name  : SRG-APP-000411-NDM-000330
        Rule Title : The Cisco switch must be configured to use FIPS-validated Keyed-Hash Message Authentication Code (HMAC) to protect the integrity of remote maintenance sessions.
        DiscussMD5 : 75A9591A39E76A159027D07CD1844583
        CheckMD5   : AAF2028BD4D7BBBE4CF5A4E4AC839ED1
        FixMD5     : 2F382D32DE2957B5C7123D154A688AD8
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
    $OpenFinding = $False
    $Exception = $False
    $IPSSHSrvrEncAlgorithm = $ShowRunningConfig | Select-String -Pattern "^ip ssh server algorithm mac.*(?:hmac-sha2-512|hmac-sha2-256)"
    If ($IPSSHSrvrEncAlgorithm) {
        If ($IPSSHSrvrEncAlgorithm -match "hmac-sha1") {
            $FindingDetails += "SHA-1 algoritm is used for SSH. It is considered a compromised hashing standard and is being phased out of use by industry and Government standards. Unless required for legacy use, DoD systems should not be configured to use SHA-1 for integrity of remote access sessions. Make finding determination based on STIG check guidance." | Out-String
            $FindingDetails += "" | Out-String
            $FindingDetails += ($IPSSHSrvrEncAlgorithm | Out-String).Trim()
            $FindingDetails += ($ShowRunningConfig | Select-String -Pattern "^ip ssh" | Out-String).Trim()
            $FindingDetails += "" | Out-String
            $Exception = $True
        }
        Else {
            $FindingDetails += "SHA-2 algoritm is used for SSH which inherently means that SSHv2 is the protocol." | Out-String
            $FindingDetails += "" | Out-String
            $FindingDetails += ($IPSSHSrvrEncAlgorithm | Out-String).Trim()
            $FindingDetails += "" | Out-String
        }
    }
    Else {
        $OpenFinding = $True
        $FindingDetails += "SSH Server Algorithm is not configured per STIG check guidelines:" | Out-String
        $FindingDetails += ($ShowRunningConfig | Select-String -Pattern "^ip ssh" | Out-String).Trim()
        $FindingDetails += "" | Out-String
    }

    If ($OpenFinding) {
        $Status = "O"
    }
    Else {
        If (-Not($Exception) -and $FindingDetails.Trim().Length -gt 0) {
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

Function Get-V220556 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220556
        STIG ID    : CISC-ND-001210
        Rule ID    : SV-220556r961557_rule
        CCI ID     : CCI-003123
        Rule Name  : SRG-APP-000412-NDM-000331
        Rule Title : The Cisco switch must be configured to implement cryptographic mechanisms to protect the confidentiality of remote maintenance sessions.
        DiscussMD5 : 451042AAB21D5513C191D553EC3B6ADF
        CheckMD5   : E3DB1B9F94CA4FF07BE665E8A02843B9
        FixMD5     : 2CFD6EA1F70BCC1C813BA5F369E0B198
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
    $IPSSHSrvrEncAlgorithm = $ShowRunningConfig | Select-String -Pattern "^ip ssh server algorithm encryption(?: aes128-ctr| aes192-ctr| aes256-ctr)"
    if (!$IPSSHSrvrEncAlgorithm) {
        if ($null -eq ($ShowRunningConfig | Select-String -Pattern "^ip ssh server algorithm encryption")) {
            $FindingDetails += "ip ssh server algorithm encryption not configured" | Out-String
            $Status = "O"
        }
        else {
            $FindingDetails += ($ShowRunningConfig | Select-String -Pattern "^ip ssh server algorithm encryption" | Out-String).Trim()
            $Status = "O"
        }
    }
    else {
        $FindingDetails += ($IPSSHSrvrEncAlgorithm | Out-String).Trim()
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

Function Get-V220559 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220559
        STIG ID    : CISC-ND-001250
        Rule ID    : SV-220559r1186352_rule
        CCI ID     : CCI-000172
        Rule Name  : SRG-APP-000499-NDM-000319
        Rule Title : The Cisco switch must be configured to generate log records when administrator privileges are deleted.
        DiscussMD5 : FA1F339C351D1C903620B12A1C65FF0A
        CheckMD5   : AC62BFC513D103748D97A6DDBEB1932A
        FixMD5     : 91FC01D91C5293E73D96E8B060D42707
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
    # Get archive configuration.
    $Archive = $ShowRunningConfig | Select-String -Pattern "^archive"
    If ($Archive) {
        $ArchiveConfig = Get-Section $ShowRunningConfig $Archive.ToString()
        # Check if log config, logging enable, logging size and notify syslog.
        If (!($ArchiveConfig | Select-String -Pattern "log config") -or !($ArchiveConfig | Select-String -Pattern "logging enable") -or !($ArchiveConfig | Select-String -Pattern "logging size") -or !($ArchiveConfig | Select-String -Pattern "notify syslog contenttype plaintext")) {
            $Status = "O"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is not properly configured to generate log records when administrator privileges are deleted. Review the following configuration and make finding determination based on STIG guidance:" | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
        Else {
            $Status = "NF"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is configured to generate log records when administrator privileges are deleted." | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
    }
    Else {
        $Status = "O"
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is not configured to generate log records when administrator privileges are deleted. This is a finding." | Out-String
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

Function Get-V220560 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220560
        STIG ID    : CISC-ND-001260
        Rule ID    : SV-220560r961824_rule
        CCI ID     : CCI-000172
        Rule Name  : SRG-APP-000503-NDM-000320
        Rule Title : The Cisco switch must be configured to generate audit records when successful/unsuccessful logon attempts occur.
        DiscussMD5 : FA1F339C351D1C903620B12A1C65FF0A
        CheckMD5   : 6E886019F353401C830D7180C0943CBF
        FixMD5     : CDC701F28653A7BEE7D96009339089CE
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
    $OpenFinding = $False
    $LoginFailure = $ShowRunningConfig | Select-String -Pattern "login on-failure log"
    $LoginSuccess = $ShowRunningConfig | Select-String -Pattern "login on-success log"
    if (!$LoginFailure) {
        $LoginFailure = "login on-failure not configured" | Out-String
        $FindingDetails += "" | Out-String
        $OpenFinding = $True
    }
    if (!$LoginSuccess) {
        $LoginSuccess = "login on-success not configured" | Out-String
        $OpenFinding = $True
    }
    if ($OpenFinding) {
        $Status = "O"
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is not properly configured to generate audit records when successful/unsuccessful logon attempts occur." | Out-String
    }
    else {
        $Status = "NF"
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is configured to generate audit records when successful/unsuccessful logon attempts occur." | Out-String
    }
    $FindingDetails += ($LoginFailure | Out-String).Trim()
    $FindingDetails += "" | Out-String
    $FindingDetails += ($LoginSuccess | Out-String).Trim()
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

Function Get-V220561 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220561
        STIG ID    : CISC-ND-001270
        Rule ID    : SV-220561r1186354_rule
        CCI ID     : CCI-000172
        Rule Name  : SRG-APP-000504-NDM-000321
        Rule Title : The Cisco switch must be configured to generate log records for privileged activities.
        DiscussMD5 : FA1F339C351D1C903620B12A1C65FF0A
        CheckMD5   : 16EA7DBCF9E96114088AD4AB3A2D36C6
        FixMD5     : B7101F8F516D152E48AA04CC7451723E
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
    # Get archive configuration.
    $Archive = $ShowRunningConfig | Select-String -Pattern "^archive"
    If ($Archive) {
        $ArchiveConfig = Get-Section $ShowRunningConfig $Archive.ToString()
        # Check if log config, logging enable, logging size and notify syslog.
        If (!($ArchiveConfig | Select-String -Pattern "log config") -or !($ArchiveConfig | Select-String -Pattern "logging enable") -or !($ArchiveConfig | Select-String -Pattern "logging size") -or !($ArchiveConfig | Select-String -Pattern "notify syslog contenttype plaintext")) {
            $Status = "O"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is not properly configured to generate log records for privileged activities. Review the following configuration and make finding determination based on STIG guidance:" | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
        Else {
            $Status = "NF"
            $FindingDetails += "" | Out-String
            $FindingDetails += "This device is configured to generate log records for privileged activities." | Out-String
            $FindingDetails += "archive" | Out-String
            $FindingDetails += $ArchiveConfig | Out-String
        }
    }
    Else {
        $Status = "O"
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is not configured to generate log records for privileged activities. This is a finding." | Out-String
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

Function Get-V220565 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220565
        STIG ID    : CISC-ND-001370
        Rule ID    : SV-220565r1195273_rule
        CCI ID     : CCI-000370
        Rule Name  : SRG-APP-000516-NDM-000336
        Rule Title : The Cisco switch must be configured to use at least two authentication servers for the purpose of authenticating users prior to granting administrative access.
        DiscussMD5 : 638E2025366982CD0EFB5BCC41577C4A
        CheckMD5   : 8148B4DE0B6433A559D8F01895C75F49
        FixMD5     : 5865F00FB1AC75030245EF980B91F0E0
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
    $OpenFinding = $False
    $CompliantConfig = @()
    $NonCompliantConfig = @()
    $RadiusHosts = $ShowRunningConfig | Select-String -Pattern "^radius-server host .* key .*"
    $RadiusServers = $ShowRunningConfig | Select-String -Pattern "^radius server .*"
    $TacacsServers = $ShowRunningConfig | Select-String -Pattern "^tacacs server .*"
    $LineConnections = $ShowRunningConfig | Select-String -Pattern "^line (con|vty)"

    If ($RadiusHosts) {
        If ($RadiusHosts.count -lt 2) {
            $FindingDetails += "The Cisco router must be configured to use at least two authentication servers as the primary source for authentication. This is a finding." | Out-String
            If ($RadiusHosts) {
                $FindingDetails += "Radius server compliant host configuration detected:" | Out-String
                $FindingDetails += $RadiusHosts | Out-String
                $FindingDetails += "" | Out-String
            }
            $OpenFinding = $True
        }
        Else {
            $FindingDetails += "This device is properly configured with at least two authentication servers as the primary source for authentication." | Out-String
            $FindingDetails += "Radius server compliant host configuration detected:" | Out-String
            $FindingDetails += $RadiusHosts | Out-String
            $FindingDetails += "" | Out-String
        }
    }
    ElseIf ($RadiusServers) {
        If ($RadiusServers.count -ge 2) {
            ForEach ($RadiusServer in $RadiusServers) {
                $RadiusServerConfig = Get-Section $ShowRunningConfig $RadiusServer.ToString()
                If (!($RadiusServerConfig -match "address ipv4*") -or !($RadiusServerConfig -match "key*")) {
                    $NonCompliantConfig += $RadiusServer
                    $NonCompliantConfig += $RadiusServerConfig
                    $NonCompliantConfig += "" | Out-String
                }
                Else {
                    $CompliantConfig += $RadiusServer
                    $CompliantConfig += $RadiusServerConfig
                    $CompliantConfig += "" | Out-String
                    $RadiusCompliant += 1
                }
            }
            If ($RadiusCompliant -lt 2) {
                $OpenFinding = $True
            }
            If ($CompliantConfig) {
                $FindingDetails += "Radius server compliant configuration:" | Out-String
                $FindingDetails += $CompliantConfig | Out-String
                $FindingDetails += "" | Out-String
            }
            If ($NonCompliantConfig) {
                $FindingDetails += "The following Radius servers are not properly configured on this device." | Out-String
                $FindingDetails += $NonCompliantConfig | Out-String
                $FindingDetails += "" | Out-String
            }
        }
        Else {
            $FindingDetails += "This device is not properly configured with at least two authentication servers as the primary source for authentication. This is a finding." | Out-String
            $FindingDetails += "" | Out-String
            $OpenFinding = $True
        }
    }
    ElseIf ($TacacsServers) {
        If ($TacacsServers.count -ge 2) {
            ForEach ($TacacsServer in $TacacsServers) {
                $TacacsServerConfig = Get-Section $ShowRunningConfig $TacacsServer.ToString()
                # Flag as non-compliant if: missing IPv4 address OR (missing server key AND missing global tacacs-server key)
                If (!($TacacsServerConfig -match "address ipv4*") -or (!($TacacsServerConfig -match "key*") -and !($ShowRunningConfig | Select-String -Pattern "tacacs-server key"))) {
                    $NonCompliantConfig += $TacacsServer
                    $NonCompliantConfig += $TacacsServerConfig
                    $NonCompliantConfig += "" | Out-String
                }
                Else {
                    $CompliantConfig += $TacacsServer
                    $CompliantConfig += $TacacsServerConfig
                    $CompliantConfig += "" | Out-String
                    $TacacsCompliant += 1
                }
            }
            If ($TacacsCompliant -lt 2) {
                $OpenFinding = $True
            }
            If ($CompliantConfig) {
                $FindingDetails += "Tacacs server compliant configuration:" | Out-String
                If ($ShowRunningConfig | Select-String -Pattern "tacacs-server key") {
                    $CompliantConfig += $ShowRunningConfig | Select-String -Pattern "tacacs-server key"
                }
                $FindingDetails += $CompliantConfig | Out-String
                $FindingDetails += "" | Out-String
            }
            If ($NonCompliantConfig) {
                $FindingDetails += "The following Tacacs servers are not properly configured on this device." | Out-String
                $FindingDetails += $NonCompliantConfig | Out-String
                $FindingDetails += "" | Out-String
            }
        }
        Else {
            $FindingDetails += "This device is not properly configured with at least two authentication servers as the primary source for authentication. This is a finding." | Out-String
            $FindingDetails += "" | Out-String
            $OpenFinding = $True
        }
    }
    Else {
        $FindingDetails += "This device is not properly configured with at least two authentication servers as the primary source for authentication. This is a finding." | Out-String
        $FindingDetails += "" | Out-String
        $OpenFinding = $True
    }

    If (!($ShowRunningConfig -match "aaa authentication \w+ group radius local") -and !($ShowRunningConfig -match "aaa authentication login \w+ .* local")) {
        $FindingDetails += "The authentication servers are not properly configured as the primary source for authentication. This is a finding." | Out-String
        $FindingDetails += "" | Out-String
        $OpenFinding = $True
    }
    Else {
        $FindingDetails += "The authentication servers are configured as the primary source for authentication." | Out-String
        $FindingDetails += "" | Out-String
    }

    If ($ShowRunningConfig -like "no ip http server") {
        $FindingDetails += "HTTP server is disabled on this device." | Out-String
        $FindingDetails += "" | Out-String
    }
    ElseIf (!($ShowRunningConfig -like "ip http authentication aaa login-authentication *")) {
        $FindingDetails += "HTTP authentication is not properly configured. This is a finding." | Out-String
        $FindingDetails += "" | Out-String
        $OpenFinding = $True
    }
    Else {
        $FindingDetails += "HTTP authentication is properly configured." | Out-String
        $FindingDetails += "" | Out-String
    }

    If(!($ShowRunningConfig -match "aaa authentication login default")) {
        If ($LineConnections) {
            ForEach ($line in $LineConnections) {
                $LineConfig = Get-Section $ShowRunningConfig $line.ToString()
                If($LineConfig -like "transport input none") {
                    $FindingDetails += "Line '$line' is configured with 'transport input none'." | Out-String
                    $FindingDetails += $LineConfig | Out-String
                    $FindingDetails += "" | Out-String
                }
                ElseIf (!($LineConfig -like "login authentication *")) {
                    $FindingDetails += "All network connections associated with a device management must use the authentication servers for the purpose of login authentication. This is a finding." | Out-String
                    $FindingDetails += "No login authentication configuration found for connection: $line" | Out-String
                    $FindingDetails += "-------------------- $line Configuration --------------------" | Out-String
                    $FindingDetails += $LineConfig | Out-String
                    $FindingDetails += "" | Out-String
                    $OpenFinding = $True
                }
                Else {
                    $FindingDetails += "Line '$line' is configured using the authentication servers for the purpose of login authentication." | Out-String
                    $FindingDetails += $LineConfig | Out-String
                    $FindingDetails += "" | Out-String
                }
            }
        }
    }

    If ($OpenFinding) {
        $Status = "O"
    }
    Else {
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

Function Get-V220566 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220566
        STIG ID    : CISC-ND-001410
        Rule ID    : SV-220566r1186357_rule
        CCI ID     : CCI-000366, CCI-000537
        Rule Name  : SRG-APP-000516-NDM-000340
        Rule Title : The Cisco switch must be configured to support organizational requirements to conduct backups of the configuration when changes occur.
        DiscussMD5 : 6D8F1725F65C6027E6A4DB4EE39E1B5D
        CheckMD5   : 83C7CFAA29397EA384D03BA6934645F8
        FixMD5     : 08E0747D4430E2DA706E8B6F9084B9CD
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
    $EventManager = $ShowRunningConfig | Select-String -Pattern "^event manager applet"
    If ($EventManager) {
        $EventManagerConfig = Get-Section $ShowRunningConfig $EventManager.ToString()
    }

    If (!($EventManagerConfig | Select-String -Pattern 'event syslog pattern "%SYS-5-CONFIG_I') -or !($EventManagerConfig | Select-String -Pattern 'cli command "cop') -or !($ShowRunningConfig | Select-String -Pattern "file prompt quiet")) {
        $Status = "O"
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is not properly configured to support organizational requirements to conduct backups of the configuration when changes occur, review the configuration and make finding determination based on STIG guidance:" | Out-String
        $FindingDetails += $EventManager | Out-String
        $FindingDetails += $EventManagerConfig | Out-String
    }
    Else {
        $Status = "NF"
        $FindingDetails += "" | Out-String
        $FindingDetails += "This device is configured to support organizational requirements to conduct backups of the configuration when changes occur." | Out-String
        $FindingDetails += $EventManager | Out-String
        $FindingDetails += $EventManagerConfig | Out-String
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

Function Get-V220567 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220567
        STIG ID    : CISC-ND-001440
        Rule ID    : SV-220567r991926_rule
        CCI ID     : CCI-001159, CCI-004909
        Rule Name  : SRG-APP-000516-NDM-000344
        Rule Title : The Cisco switch must be configured to obtain its public key certificates from an appropriate certificate policy through an approved service provider.
        DiscussMD5 : 9C58869D9EF19C95CCBDB63FF5DF7345
        CheckMD5   : 83A5A29DC5D309150AF6698A021A7588
        FixMD5     : D5F1B89F2861E4ADB61EC627CBABF7FF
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
    $OpenFinding = $False
    $Trustpoint = $ShowRunningConfig | Select-String -Pattern "^crypto pki trustpoint"
    if ($Trustpoint) {
        foreach ($Point in $Trustpoint) {
            $Enrollment = Get-Section $ShowRunningConfig $Point.ToString() | Select-String -Pattern "enrollment"
            if ($Enrollment) {
                if ($Enrollment -like "*url*") {
                    $FindingDetails += ($Point | Out-String).Trim() + " - ensure url is from a trusted CA." | Out-String
                    $FindingDetails += ($Point | Out-String).Trim()
                    $FindingDetails += " " + ($Enrollment | Out-String).Trim()
                    $FindingDetails += "" | Out-String
                }
                else {
                    $OpenFinding = $True
                    $FindingDetails += ($Point | Out-String).Trim() + " is not configured for url enrollment" | Out-String
                    $FindingDetails += ($Point | Out-String).Trim()
                    $FindingDetails += " " + ($Enrollment | Out-String).Trim()
                    $FindingDetails += "" | Out-String
                }
            }
            else {
                $OpenFinding = $True
                $FindingDetails += "There is no enrollment configuration configured for: " + ($Point | Out-String).Trim()
                $FindingDetails += ($Point | Out-String).Trim()
                $FindingDetails += (Get-Section $ShowRunningConfig $Point.ToString() | Out-String).Trim()
            }
        }
    }
    else {
        $FindingDetails += "PKI trust point have not been configured" | Out-String
    }
    if ($OpenFinding) {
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

Function Get-V220568 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220568
        STIG ID    : CISC-ND-001450
        Rule ID    : SV-220568r1137890_rule
        CCI ID     : CCI-001851
        Rule Name  : SRG-APP-000516-NDM-000350
        Rule Title : The Cisco switch must be configured to send log data to at least two central log servers for the purpose of forwarding alerts to the administrators and the information system security officer (ISSO).
        DiscussMD5 : 2B60B499490110C0A7C4C1920395BB82
        CheckMD5   : 09A176BDB07833355444C883F6CE80C4
        FixMD5     : AF4594C52BA64E0B3C0E52795FFEFE4C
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
    $OpenFinding = $False
    $LoggingHost = $ShowRunningConfig | Select-String -Pattern "^logging host"
    $Interfaces = $ShowRunningConfig | Select-String -Pattern "^interface"
    $RouterIPs = @()
    ForEach ($Interface in $Interfaces) {
        $IP = (((Get-Section $ShowRunningConfig $Interface | Select-String -Pattern "ip address" | Out-String).Trim()).Replace("ip address ", "")).Split([char[]]"")[0]
        IF ($IP -match "\d+\.\d+\.\d+\.\d+") {
            $RouterIPs += $IP
        }
    }
    IF ($LoggingHost) {
        foreach ($SysLogServer in $LoggingHost) {
            $SysLogServer = (($SysLogServer | Out-String).Trim()).Replace("logging host ", "")
            IF ($SysLogServer -in $RouterIPs) {
                $OpenFinding = $True
                $FindingDetails += "The switch is not configured to off-load log records onto a different system." | Out-String
                $FindingDetails += "" | Out-String
            }
        }
        $FindingDetails += ($LoggingHost | Out-String).Trim()
    }
    Else {
        $FindingDetails += "The switch is not configured to send log data to the syslog server, this is a finding." | Out-String
        $OpenFinding = $True
    }

    If ($LoggingHost -and ($LoggingHost | Measure-Object).Count -lt 2) {
        $OpenFinding = $True
        $FindingDetails += "" | Out-String
        $FindingDetails += "A minimum of two syslog servers are required." | Out-String
    }

    IF ($OpenFinding) {
        $Status = "O"
    }
    Else {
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

Function Get-V220569 {
    <#
    .DESCRIPTION
        Vuln ID    : V-220569
        STIG ID    : CISC-ND-001470
        Rule ID    : SV-220569r961863_rule
        CCI ID     : CCI-000366, CCI-002605
        Rule Name  : SRG-APP-000516-NDM-000351
        Rule Title : The Cisco switch must be running an IOS release that is currently supported by Cisco Systems.
        DiscussMD5 : 48C9EDC8AEA8EE82D3771483542AB7DB
        CheckMD5   : 191644B437D7EDCC3BF86C1C6A87F08C
        FixMD5     : 0EA227F9EE7E51ECD6EC1707BBE9EF1C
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
    $FindingDetails += "Check with vendor for support status of the device" | Out-String
    $FindingDetails += "Device Info:" | Out-String
    $FindingDetails += ($DeviceInfo | Out-String).Trim()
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
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCC3T7YDkSCyat/+
# HMupoMnSfDfQlUX6ePW58wMb1BxIa6CCHiQwggUqMIIEEqADAgECAgMTYdUwDQYJ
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
# BCAvNBb2ChdoIWc3drMn180bBb3SaRnoEEOlMEpTz2I7OTANBgkqhkiG9w0BAQEF
# AASCAQASnADV8iZxSWD0xQzcmvEx3VT9r4HjwmYlhi+b0An6urUxEecQeDYr/yRu
# 1fZ1YilMb4j98CInJZvsa2m41zGSSjqzb3KNEEnnlXy2Moc05FzhrdA7u94K/hUf
# sq6ZQFI5jIoze6KYx5cWm8hD2NI+ZYSVFGUKsZogfanmAj8mDEXvJL7ucHgFW2dc
# /G6HoVQhTgMY4IAzVttysrLfD15W8MPU8FSxcUTYj1IJUstk2+q5oziZiKaw4meb
# gK83cJbq70f0m7D0BUKWDbRhXuO3sY9cwS9QVlol+dNeSClm+TcpruWBI0FU8O5a
# jN+TDsTio/jANZQTs9HonAL7DubToYIDJjCCAyIGCSqGSIb3DQEJBjGCAxMwggMP
# AgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEw
# PwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2
# IFNIQTI1NiAyMDI1IENBMQIQCoDvGEuN8QWC0cR2p5V0aDANBglghkgBZQMEAgEF
# AKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2
# MDcyODEzMzMwMVowLwYJKoZIhvcNAQkEMSIEIOoQnuR9v4xv0EZ9kr3H9+ba0UtJ
# XTqevFiZu3ySNJcbMA0GCSqGSIb3DQEBAQUABIICAJ5LzxJJyMelGZDewFwiqBPO
# ewgEslLNqCW07a6r/IOG7TQqixqtWWUE/MtVen1hbi2i+qN7vydOen8C4pt6T9Kb
# 4WbpjmGb9p9xaWBuXFI6cgaPQrqYQonMraXz3wX9+kmr8nUJc0zC/fLZtFJ7Gsp7
# /VYavzYILKvxdntt7n5PiGq91HBJx3HevO/6v1J85zUaJTgtavoRnnZCZpDlLzX4
# /POkwKrygDY1ZBi6h8gIRBt3YkqBwlR93Vp+rufy3mE2JmlsBX6NuOHmMHRYG+Gc
# ltHiGgjvjLSLJWEzCribd92hi6Lxjt+tRml0fcFf/Z8QZrFLMmLydfeu8MDMxqpI
# oFJuq/iE06kR/fbDQEi30qbs2jgbt9eLnNTp1CApE7hZIy7HkYaxmvvG3in+yj+B
# pbhM9qTXJEyEmJQcwGzaSAlon4RrDc+E6iRMWPqpGE5pW/WtFb0EX4Iv7gW2JisU
# dYJiRiZpRAT02dg+cFcgeMrXabVgVBQguxMCkMeY5/QlNtLbeH8OApdlwxSBqOwm
# STXX2RRtRmLKjcZwuDQOK8BUx8yWT+HBIHvmQMNVkpnte2k44o6cMTsUEzpo/+2J
# 6Z56ntVTDU20qvJ8mek31Hq9Ct6/5z4cTf5i4xzLbaZwtcV6voWt+OJ9wkpZCWnX
# 43NbmbK0yeH1bcMvfzD5
# SIG # End signature block
