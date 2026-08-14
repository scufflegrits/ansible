#######################################
## Apache functions for Evaluate-STIG #
#######################################

function Get-ApacheInventory {
    <#
    .SYNOPSIS
        A comprehensive, cross-platform audit function for Apache 2.4 instances.
    .DESCRIPTION
        This production-ready function discovers and parses Apache configurations on Windows,
        RHEL, and Ubuntu. It handles standard installations, embedded instances (Trellix ePO,
        Oracle OHS), and custom-compiled versions. It intelligently resolves process forks,
        de-duplicates instances, calculates effective settings, tracks block context, and
        enriches module and path data for a complete, structured audit output.
    #>
    [CmdletBinding()]
    param()

    process {
        # Robust OS Detection
        $isWinOS = if ($null -ne $IsWindows) {
            $IsWindows
        }
        else {
            $env:OS -eq "Windows_NT"
        }

        # List of known additive directives
        $additiveDirectives = @( "listen", "loadmodule", "include", "includeoptional", "define", "addtype", "addhandler", "alias", "scriptalias", "passenv", "setenv", "setenvif", "errordocument", "customlog", "transferlog", "logformat", "header", "requestheader", "proxypass", "proxypassreverse", "rewriterule", "rewritecond", "directoryindex", "require" )

        $processTuples = @()
        if ($isWinOS) {
            $procs = Get-CimInstance Win32_Process -Filter "name = 'httpd.exe' or name = 'apache.exe'" -ErrorAction SilentlyContinue
            foreach ($p in $procs) {
                $processTuples += [pscustomobject]@{ CommandLine = $p.CommandLine }
            }
        }
        else {
            $nativePs = (Get-Command ps -CommandType Application | Select-Object -First 1).Source
            $rawPids = & $nativePs -eo "pid,comm" | Where-Object { $_ -match "\b(httpd|apache2)$" } | ForEach-Object { if ($_ -match "^\s*(\d+)") {
                    $matches[1]
                } }
            if ($rawPids) {
                $pidList = $rawPids -join ","; $instances = & $nativePs -p $pidList -o "command="
                foreach ($cmd in $instances) {
                    if ($cmd -notmatch "grep|pwsh|ps ") {
                        $processTuples += [pscustomobject]@{ CommandLine = $cmd }
                    }
                }
            }
        }

        # --- Advanced De-duplication for multi-process apps like Trellix ePO ---
        $commandGroups = $processTuples | Group-Object { ($_.CommandLine -split '\s+')[0] }
        $canonicalCommands = foreach ($group in $commandGroups) {
            $runServiceCmd = $group.Group | Where-Object { $_.CommandLine -match "-k runservice" } | Select-Object -First 1
            $configFileCmd = $group.Group | Where-Object { $_.CommandLine -match "-f\s+" } | Select-Object -First 1

            if ($runServiceCmd -and $configFileCmd) {
                # Merge the -f path into the runservice command
                $confPathArg = ($configFileCmd.CommandLine -match '(-f\s+".*?"|-f\s+\S+)')[0]
                [pscustomobject]@{ CommandLine = "$($runServiceCmd.CommandLine) $confPathArg" }
            }
            elseif ($runServiceCmd) {
                $runServiceCmd # Standard service with default config
            }
            else {
                $group.Group # Standard non-service or Linux processes
            }
        }

        $uniqueInstances = @{}
        foreach ($tuple in $canonicalCommands) {
            $cmdLine = $tuple.CommandLine
            if (-not $cmdLine) {
                continue
            }
            if ($cmdLine -match '^"(?<bin>[^"]+)"' -or $cmdLine -match '^(?<bin>\S+)') {
                $binPath = $matches['bin']
            }
            else {
                continue
            }
            $binLeaf = Split-Path $binPath -Leaf
            if ($binLeaf -notmatch '(?i)^(httpd|apache2|apache)') {
                continue
            }
            $confPath = if ($cmdLine -match '-f\s+"?(?<path>[^"\s]+)"?') {
                $matches['path']
            }
            else {
                "Default"
            }
            $instanceKey = "$binPath|$confPath".ToLower()
            if (-not $uniqueInstances.ContainsKey($instanceKey)) {
                $uniqueInstances[$instanceKey] = $cmdLine
            }
        }

        if ($uniqueInstances.Count -eq 0) {
            Write-Warning "No running Apache instances detected."; return
        }

        $instanceIndex = 1
        $results = foreach ($cmdLine in $uniqueInstances.Values) {
            if ($cmdLine -match '^"(?<bin>[^"]+)"' -or $cmdLine -match '^(?<bin>\S+)') {
                $binPath = $matches['bin']
            }
            $confPath = if ($cmdLine -match '-f\s+"?(?<path>[^"\s]+)"?') {
                $matches['path']
            }
            else {
                "Default"
            }
            $queryBin = $binPath
            if (-not $isWinOS) {
                if ($binPath -match "apache2$") {
                    if (Test-Path "/usr/sbin/apache2ctl") {
                        $queryBin = "/usr/sbin/apache2ctl"
                    }
                }
            }
            try {
                $versionInfo = & $queryBin -v 2>$null | Out-String
                if ($versionInfo -match "Apache/(?<ver>2\.4\.\d+)") {
                    $verString = $matches['ver']
                }
                else {
                    continue
                }
                $builtString = "Unknown"; if ($versionInfo -match "built:\s+(.+)") {
                    $builtString = $matches[1].Trim()
                }
            }
            catch {
                continue
            }

            $dumpArgs = if ($confPath -ne "Default") {
                @("-f", $confPath, "-t", "-D", "DUMP_INCLUDES")
            }
            else {
                @("-t", "-D", "DUMP_INCLUDES")
            }
            $allConfigFiles = @(); $rawIncludes = & $queryBin $dumpArgs 2>&1 | ForEach-Object { $_.ToString() }
            foreach ($line in $rawIncludes) {
                if ($line -match "\(\s*(?:\*|\d+)\s*\)\s+(?<path>.+)$") {
                    $path = $matches['path'].Trim(); if ($isWinOS) {
                        $path = $path.Replace('/', '\')
                    }; $allConfigFiles += $path
                }
            }; $allConfigFiles = $allConfigFiles | Select-Object -Unique

            $globalSettings = @(); $virtualHosts = @(); $vhIndex = 1
            foreach ($file in $allConfigFiles) {
                if (-not (Test-Path $file)) {
                    continue
                }
                $lines = Get-Content $file -ErrorAction SilentlyContinue
                $currentVHost = $null; $lineNumber = 0; $accumulator = ""; $startLineNumber = 0; $blockStack = @()
                foreach ($rawLine in $lines) {
                    $lineNumber++; $line = $rawLine.Trim()
                    if ($line -eq "" -or $line.StartsWith("#")) {
                        continue
                    }
                    if ($line.EndsWith("\")) {
                        if (-not $accumulator) {
                            $startLineNumber = $lineNumber
                        }; $accumulator += $line.Substring(0, $line.Length - 1).TrimEnd() + " "; continue
                    }
                    if ($accumulator) {
                        $line = $accumulator + $line; $accumulator = ""; $effectiveLineNumber = $startLineNumber
                    }
                    else {
                        $effectiveLineNumber = $lineNumber
                    }
                    if ($line -match "(?i)^<(?<slash>/)?(?<name>\w+)") {
                        if ($matches.name -match "^(IfModule|IfDefine|VirtualHost)$") {
                        }
                        elseif ($matches.slash) {
                            if ($blockStack.Count > 1) {
                                $blockStack = $blockStack[0..($blockStack.Count - 2)]
                            }
                            else {
                                $blockStack = @()
                            }; continue
                        }
                        else {
                            $blockStack += $line; continue
                        }
                    }
                    if ($line -match "(?i)^<VirtualHost\s+(.+?)>") {
                        $bindVal = $matches[1]; $portVal = "Unspecified"; if ($bindVal -match ":(?<port>[^:]+)$") {
                            $portVal = $matches['port']
                        }; $currentVHost = [ordered]@{ Index = $vhIndex; Bind = $bindVal; SiteName = "Unset"; SitePort = $portVal; OriginFile = $file; OriginLine = $effectiveLineNumber; Settings = @() }; $blockStack = @(); continue
                    }
                    if ($line -match "(?i)^</VirtualHost>") {
                        if ($currentVHost) {
                            $virtualHosts += [PSCustomObject]$currentVHost; $currentVHost = $null; $vhIndex++
                        }; $blockStack = @(); continue
                    }
                    $currentContext = if ($blockStack.Count -gt 0) {
                        $blockStack -join ' > '
                    }
                    else {
                        "Root Context"
                    }; $dirName = $line; $dirValue = $null; if ($line -match "^(\S+)\s+(.+)$") {
                        $dirName = $matches[1]; $dirValue = $matches[2]
                    }
                    $settingObject = [PSCustomObject]@{ Directive = $dirName; Value = $dirValue; BlockContext = $currentContext; ConfigFile = $file; LineNumber = $effectiveLineNumber; ConfigFileLine = $line; IsEffective = $true }
                    if ($currentVHost) {
                        $currentVHost.Settings += $settingObject; if ($dirName -match "(?i)^ServerName$") {
                            $currentVHost.SiteName = $dirValue
                        }
                    }
                    else {
                        $globalSettings += $settingObject
                    }
                }
            }

            $createKey = { param($setting); $dirLower = $setting.Directive.ToLower(); if ($dirLower -eq 'sslrandomseed') {
                    $firstValuePart = ($setting.Value -split '\s+')[0]; if ($firstValuePart) {
                        return "$dirLower $firstValuePart"
                    }
                }; return $dirLower }
            $seenGlobal = @{}; for ($i = $globalSettings.Count - 1; $i -ge 0; $i--) {
                $setting = $globalSettings[$i]; $key = &$createKey $setting; if ($additiveDirectives -contains $setting.Directive.ToLower()) {
                    $setting.IsEffective = $true
                }
                else {
                    if ($seenGlobal.ContainsKey($key)) {
                        $setting.IsEffective = $false
                    }
                    else {
                        $setting.IsEffective = $true; $seenGlobal[$key] = $true
                    }
                }
            }
            foreach ($vh in $virtualHosts) {
                $seenVH = @{}; for ($i = $vh.Settings.Count - 1; $i -ge 0; $i--) {
                    $setting = $vh.Settings[$i]; $key = &$createKey $setting; if ($additiveDirectives -contains $setting.Directive.ToLower()) {
                        $setting.IsEffective = $true
                    }
                    else {
                        if ($seenVH.ContainsKey($key)) {
                            $setting.IsEffective = $false
                        }
                        else {
                            $setting.IsEffective = $true; $seenVH[$key] = $true
                        }
                    }
                }
            }

            $modArgs = if ($confPath -ne "Default") {
                @("-f", $confPath, "-M")
            }
            else {
                @("-M")
            }; $rawModOutput = & $queryBin $modArgs 2>&1 | ForEach-Object { $_.ToString() }; $enrichedModules = @()
            foreach ($mLine in $rawModOutput) {
                if ($mLine -match "^\s*(?<mod>\w+)\s+\((?<type>static|shared)\)") {
                    $modName = $matches['mod']; $modType = $matches['type']; $modConfFile = $null; $modLineNum = $null; $modLineText = $null; if ($modType -eq "shared") {
                        $loadDirective = $globalSettings | Where-Object { $_.Directive -eq "LoadModule" -and $_.Value -match "^$modName\b" } | Select-Object -First 1; if ($loadDirective) {
                            $modConfFile = $loadDirective.ConfigFile; $modLineNum = $loadDirective.LineNumber; $modLineText = $loadDirective.ConfigFileLine
                        }
                    }
                    else {
                        $modConfFile = "Compiled-in (Static)"
                    }; $enrichedModules += [PSCustomObject]@{ Name = $modName; Type = $modType; ConfigFile = $modConfFile; LineNumber = $modLineNum; ConfigFileLine = $modLineText }
                }
            }
            $definedVars = @{}; foreach ($def in ($globalSettings | Where-Object { $_.Directive -eq "Define" -and $_.IsEffective })) {
                $parts = $def.Value -split '\s+', 2; if ($parts.Count -eq 2) {
                    $definedVars[$parts[0]] = $parts[1].Trim('"')
                }
            }; $expandVars = { param([string]$inputStr); if ([string]::IsNullOrWhiteSpace($inputStr)) {
                    return $inputStr
                }; $result = $inputStr; foreach ($key in $definedVars.Keys) {
                    $result = $result.Replace("`${" + $key + "}", $definedVars[$key])
                }; return $result.Trim('"') }
            foreach ($vh in $virtualHosts) {
                if ($vh.SitePort -and $vh.SitePort -ne "Unspecified") {
                    $vh.SitePort = &$expandVars $vh.SitePort
                }; if ($vh.SiteName -and $vh.SiteName -ne "Unset") {
                    $vh.SiteName = (&$expandVars $vh.SiteName) -replace ':\d+$', ''
                }
            }
            $srvRootObj = $globalSettings | Where-Object { $_.Directive -eq "ServerRoot" -and $_.IsEffective } | Select-Object -First 1; $srvRoot = if ($srvRootObj) {
                &$expandVars $srvRootObj.Value
            }
            else {
                $null
            }
            $resolvedServerRoot = $null; if ($srvRoot) {
                $resolvedServerRoot = $srvRoot
            }
            else {
                if ($isWinOS) {
                    try {
                        $resolvedServerRoot = Split-Path (Split-Path $binPath -Parent) -Parent
                    }
                    catch {
                        $resolvedServerRoot = "C:\Apache24"
                    }
                }
                else {
                    if ($binPath -match "apache2$") {
                        $resolvedServerRoot = "/etc/apache2"
                    }
                    else {
                        $resolvedServerRoot = "/etc/httpd"
                    }
                }
            }; if ($resolvedServerRoot) {
                if ($isWinOS) {
                    $resolvedServerRoot = $resolvedServerRoot.Replace('/', '\')
                }
                else {
                    $resolvedServerRoot = $resolvedServerRoot.Replace('\', '/')
                }
            }
            $errLogObj = $globalSettings | Where-Object { $_.Directive -eq "ErrorLog" -and $_.IsEffective } | Select-Object -First 1; $errLogVal = if ($errLogObj) {
                &$expandVars $errLogObj.Value
            }
            else {
                $null
            }
            $resolvedLogPath = "Unknown"; if ($errLogVal) {
                $isAbsolute = $errLogVal -match '^([a-zA-Z]:|/)'; $fullErrLogPath = $errLogVal; if (-not $isAbsolute -and $srvRoot) {
                    $fullErrLogPath = Join-Path $resolvedServerRoot $errLogVal
                }; if ($isWinOS) {
                    $fullErrLogPath = $fullErrLogPath.Replace('/', '\')
                }
                else {
                    $fullErrLogPath = $fullErrLogPath.Replace('\', '/')
                }; try {
                    $resolvedLogPath = Split-Path $fullErrLogPath -Parent
                }
                catch {
                    $resolvedLogPath = $fullErrLogPath
                }
            }
            else {
                if ($isWinOS) {
                    $resolvedLogPath = Join-Path $resolvedServerRoot "logs"
                }
                else {
                    if ($binPath -match "apache2$") {
                        $resolvedLogPath = "/var/log/apache2"
                    }
                    else {
                        $resolvedLogPath = "/var/log/httpd"
                    }
                }
            }

            [PSCustomObject]@{ Index = $instanceIndex; Instance = $cmdLine; OS = if ($isWinOS) {
                    "Windows"
                }
                else {
                    "Linux"
                }; Version = [PSCustomObject]@{ Number = $verString; Built = $builtString }; Binary = $binPath; ServerRoot = $resolvedServerRoot; LogPath = $resolvedLogPath; Modules = $enrichedModules | Sort-Object Name; GlobalSettings = $globalSettings; VirtualHosts = $virtualHosts
            }
            $instanceIndex++
        }
        return $results
    }
}

function Get-ApacheDirectiveFromGlobalSettings {
    param (
        [Parameter(Mandatory)]
        [psobject]$ApacheInstance,

        [psobject]$VirtualHost,

        [Parameter(Mandatory)]
        [string]$DirectiveName,

        [string]$BlockRegEx,

        [string]$ValueRegEx
    )

    $Status = "Not Found"
    $Value = "Not Found"
    $BlockContext = if ($PSBoundParameters.BlockRegEx) {
        $PSBoundParameters.BlockRegEx
    }
    else {
        "Not Found"
    }
    $ConfigFileLine = "Not Found"
    $LineNumber = "Not Found"
    $ConfigFile = "Not Found"
    $IsEffective = $false

    $FoundCount = 0
    $DirectivesFound = [System.Collections.ArrayList]@()
    if ($ApacheInstance.GlobalSettings.Directive -contains $DirectiveName) {
        if ($PSBoundParameters.BlockRegEx) {
            # Block context filter requested.  Only get settings that are within context.
            $DirectivesToCheck = $ApacheInstance.GlobalSettings | Where-Object {$_.Directive -eq $DirectiveName -and $_.BlockContext -match $PSBoundParameters.BlockRegEx}
        }
        else {
            $DirectivesToCheck = $ApacheInstance.GlobalSettings | Where-Object {$_.Directive -eq $DirectiveName}
        }

        if ($PSBoundParameters.ValueRegEx) {
            # Only in-scope items are those where the Value matches the pattern
            $InScope = $DirectivesToCheck | Where-Object {$_.Directive -eq $DirectiveName -and $_.Value -match $PSBoundParameters.ValueRegEx}
        }
        else {
            $InScope = $DirectivesToCheck | Where-Object Directive -EQ $DirectiveName
        }

        foreach ($Item in $InScope) {
            #The directive exists
            $Directive = [PSCustomObject]@{
                Name           = $DirectiveName
                Status         = "Found" # Can be 'Enabled', 'Disabled', 'Found', 'Not Found'
                Value          = $Item.Value
                BlockContext   = $Item.BlockContext
                ConfigFileLine = $Item.ConfigFileLine # Actual Line in the config file
                LineNumber     = $Item.LineNumber
                ConfigFile     = $Item.ConfigFile # Absolute File path
                VirtualHost    = $null
                IsEffective    = $Item.IsEffective
            }
            [void]$DirectivesFound.Add($Directive)
            $FoundCount++
        }
    }

    #IF we STILL haven't found anything. Use our default values of not found.
    if ($FoundCount -le 0) {
        $Directive = [PSCustomObject]@{
            Name           = $DirectiveName
            Status         = $Status # Can be 'Enabled', 'Disabled', 'Found', 'Not Found'
            Value          = $Value
            BlockContext   = $BlockContext
            ConfigFileLine = $ConfigFileLine # Actual Line in the config file
            LineNumber     = $LineNumber
            ConfigFile     = $ConfigFile # Absolute File path
            VirtualHost    = $null
            IsEffective    = $IsEffective
        }
        [void]$DirectivesFound.Add($Directive)
    }

    return $DirectivesFound
}

function Get-ApacheDirectiveFromVirtualHostSettings {
    param (
        [psobject]$ApacheInstance,

        [Parameter(Mandatory)]
        [psobject]$VirtualHost,

        [Parameter(Mandatory)]
        [string]$DirectiveName,

        [string]$BlockRegEx,

        [string]$ValueRegEx
    )

    $Status = "Not Found"
    $Value = "Not Found"
    $BlockContext = if ($PSBoundParameters.BlockRegEx) {
        $PSBoundParameters.BlockRegEx
    }
    else {
        "Not Found"
    }
    $ConfigFileLine = "Not Found"
    $LineNumber = "Not Found"
    $ConfigFile = "Not Found"
    $VirtualHost = $VirtualHost
    $IsEffective = $false

    $FoundCount = 0
    $DirectivesFound = [System.Collections.ArrayList]@()
    if ($VirtualHost.Settings.Directive -contains $DirectiveName) {
        if ($PSBoundParameters.BlockRegEx) {
            # Block context filter requested.  Only get settings that are within context.
            $DirectivesToCheck = $VirtualHost.Settings | Where-Object {$_.Directive -eq $DirectiveName -and $_.BlockContext -match $PSBoundParameters.BlockRegEx}
        }
        else {
            $DirectivesToCheck = $VirtualHost.Settings | Where-Object {$_.Directive -eq $DirectiveName}
        }

        if ($PSBoundParameters.ValueRegEx) {
            # Only in-scope items are those where the Value matches the pattern
            $InScope = $DirectivesToCheck | Where-Object {$_.Directive -eq $DirectiveName -and $_.Value -match $PSBoundParameters.ValueRegEx}
        }
        else {
            $InScope = $DirectivesToCheck | Where-Object Directive -EQ $DirectiveName
        }

        foreach ($Item in $InScope) {
            #The directive exists
            $Directive = [PSCustomObject]@{
                Name           = $DirectiveName
                Status         = "Found" # Can be 'Enabled', 'Disabled', 'Found', 'Not Found'
                Value          = $Item.Value
                BlockContext   = $Item.BlockContext
                ConfigFileLine = $Item.ConfigFileLine # Actual Line in the config file
                LineNumber     = $Item.LineNumber
                ConfigFile     = $Item.ConfigFile # Absolute File path
                VirtualHost    = $VirtualHost
                IsEffective    = $Item.IsEffective
            }
            [void]$DirectivesFound.Add($Directive)
            $FoundCount++
        }
    }

    #IF we STILL haven't found anything. Use our default values of not found.
    if ($FoundCount -le 0) {
        $Directive = [PSCustomObject]@{
            Name           = $DirectiveName
            Status         = $Status # Can be 'Enabled', 'Disabled', 'Found', 'Not Found'
            Value          = $Value
            BlockContext   = $BlockContext
            ConfigFileLine = $ConfigFileLine # Actual Line in the config file
            LineNumber     = $LineNumber
            ConfigFile     = $ConfigFile # Absolute File path
            VirtualHost    = $VirtualHost
            IsEffective    = $IsEffective
        }
        [void]$DirectivesFound.Add($Directive)
    }

    return $DirectivesFound
}

function Get-ApacheDirective {
    param (
        [Parameter(Mandatory)]
        [psobject]$ApacheInstance,

        [Parameter(Mandatory)]
        [string]$DirectiveName,

        [psobject]$VirtualHost,

        [string]$BlockRegEx,

        [string]$ValueRegEx
    )

    $HashArguments = @{
        ApacheInstance = $PSBoundParameters.ApacheInstance
        DirectiveName  = $PSBoundParameters.DirectiveName
    }
    if ($PSBoundParameters.VirtualHost) {
        $HashArguments.Add("VirtualHost", $PSBoundParameters.VirtualHost)
    }
    if ($PSBoundParameters.BlockRegEx) {
        $HashArguments.Add("BlockRegEx", $PSBoundParameters.BlockRegEx)
    }
    if ($PSBoundParameters.ValueRegEx) {
        $HashArguments.Add("ValueRegEx", $PSBoundParameters.ValueRegEx)
    }

    $DirectivesFound = [System.Collections.ArrayList]@()
    if (-not($PSBoundParameters.VirtualHost)) {
        # Check GlobalSettings for the Directive.
        $DirectivesInGlobalConfig = [System.Collections.ArrayList]@(Get-ApacheDirectiveFromGlobalSettings @HashArguments)
        $DirectivesFound.AddRange($DirectivesInGlobalConfig)
    }
    else {
        # This will execute if you pass in a Virtual Host to the function.
        # Check the Virtual Host for the Directive.
        $DirectivesInVirtualHosts = [System.Collections.ArrayList]@(Get-ApacheDirectiveFromVirtualHostSettings @HashArguments)
        $DirectivesFound.AddRange($DirectivesInVirtualHosts)

        # Check GlobalSettings for the Directive.
        $DirectivesInGlobalConfig = [System.Collections.ArrayList]@(Get-ApacheDirectiveFromGlobalSettings @HashArguments)
        $DirectivesFound.AddRange($DirectivesInGlobalConfig)
    }

    return $DirectivesFound | Sort-Object IsEffective -Descending
}

function Get-ApacheModule {
    param (
        [Parameter(Mandatory)]
        [psobject]$ApacheInstance,

        [Parameter(Mandatory)]
        [string]$ModuleName
    )

    $Status = "Disabled"
    $Type = "Unknown"
    $ConfigFile = "Not Found"
    $LineNumber = "Not Found"
    $ConfigFileLine = "Not Found"
    $IsEffective = $false

    if ($null -eq $ApacheInstance) {
        $Module = [PSCustomObject]@{
            Name           = $ModuleName
            Status         = $Status # Can be 'Enabled', 'Disabled', 'Found', 'Not Found'
            Type           = $Type
            ConfigFile     = $ConfigFile # Absolute File path
            LineNumber     = $LineNumber
            ConfigFileLine = $ConfigFileLine # Actual Line in the config file
            IsEffective    = $IsEffective
        }

        return $Module
    }

    $ModuleFound = $ApacheInstance.Modules | Where-Object Name -EQ $ModuleName
    if ($null -eq $ModuleFound -or $ModuleFound -eq "") {
        $Status = "Disabled"
    }
    else {
        $Status = "Enabled"
        $Type = $ModuleFound.Type
        $ConfigFile = $ModuleFound.ConfigFile
        $LineNumber = $ModuleFound.LineNumber
        $ConfigFileLine = $ModuleFound.ConfigFileLine
        $IsEffective = $true
    }

    $Module = [PSCustomObject]@{
        Name           = $ModuleName
        Status         = $Status # Can be 'Enabled', 'Disabled', 'Found', 'Not Found'
        Type           = $Type
        ConfigFile     = $ConfigFile # Absolute File path
        LineNumber     = $LineNumber
        ConfigFileLine = $ConfigFileLine # Actual Line in the config file
        IsEffective    = $IsEffective
    }

    return $Module
}

function Get-ApacheFormattedOutput {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [psobject[]]$FoundValues,

        [Parameter(Mandatory)]
        [string]$ExpectedValue,

        [Parameter(Mandatory = $false)]
        [bool]$IsInGlobalConfig,

        [Parameter(Mandatory = $false)]
        [bool] $IsInAllVirtualHosts
    )

    begin {
        function Format-ApacheData ($FoundValues) {
            #This is a Directive
            if ($FoundValue.Status -eq "Found") {
                $FormattedOutput += "Directive:`t`t`t$($FoundValue.Name)" | Out-String
                $FormattedOutput += "Expected:`t`t`t$($ExpectedValue)" | Out-String
                $FormattedOutput += "Found:`t`t`t$($FoundValue.Value)" | Out-String
                $FormattedOutput += "BlockContext:`t`t$($FoundValue.BlockContext)" | Out-String
                $FormattedOutput += "ConfigFileLine:`t`t$($FoundValue.ConfigFileLine)" | Out-String
                $FormattedOutput += "LineNumber:`t`t$($FoundValue.LineNumber)" | Out-String
                $FormattedOutput += "ConfigFile:`t`t$($FoundValue.ConfigFile)" | Out-String

                if ($null -ne $FoundValue.VirtualHost) {
                    $FormattedOutput += "ConfigLevel:`t`tVirtual Host" | Out-String
                    $SiteName = $FoundValue.VirtualHost.SiteName + ":" + $FoundValue.VirtualHost.SitePort
                    $FormattedOutput += "SiteName:`t`t$SiteName" | Out-String
                }
                else {
                    $FormattedOutput += "ConfigLevel:`t`tGlobal" | Out-String
                }
                $FormattedOutput += "IsEffective:`t`t$($FoundValue.IsEffective)" | Out-String
                $FormattedOutput += "" | Out-String
            }
            #This is a Directive
            elseif ($FoundValue.Status -eq "Not Found") {
                if (((($null -eq $FoundValue.VirtualHost) -and ($IsInAllVirtualHosts -ne "$false")) -or (($null -ne $FoundValue.VirtualHost) -and ($IsInGlobalConfig -ne "$false")))) {
                    $FormattedOutput += "Directive:`t`t`t$($FoundValue.Name)" | Out-String
                    $FormattedOutput += "Expected:`t`t`t$($ExpectedValue)" | Out-String
                    $FormattedOutput += "Found:`t`t`t$($FoundValue.Value)" | Out-String
                    $FormattedOutput += "BlockContext:`t`t$($FoundValue.BlockContext)" | Out-String
                    $FormattedOutput += "ConfigFileLine:`t`t$($FoundValue.ConfigFileLine)" | Out-String
                    $FormattedOutput += "LineNumber:`t`t$($FoundValue.LineNumber)" | Out-String
                    $FormattedOutput += "ConfigFile:`t`t$($FoundValue.ConfigFile)" | Out-String

                    if ($null -ne $FoundValue.VirtualHost) {
                        $FormattedOutput += "ConfigLevel:`t`tVirtual Host" | Out-String
                        $SiteName = $FoundValue.VirtualHost.SiteName + ":" + $FoundValue.VirtualHost.SitePort
                        $FormattedOutput += "SiteName:`t`t$SiteName" | Out-String
                    }
                    else {
                        $FormattedOutput += "ConfigLevel:`t`tGlobal" | Out-String
                    }
                    $FormattedOutput += "IsEffective:`t`t$($FoundValue.IsEffective)" | Out-String
                    $FormattedOutput += "" | Out-String
                }
            }
            else {
                #This is a Module (Should be  'Enabled' or 'Disabled')
                $FormattedOutput += "Module:`t`t`t$($FoundValue.Name)" | Out-String
                $FormattedOutput += "Expected:`t`t`t$($ExpectedValue)" | Out-String
                $FormattedOutput += "Found:`t`t`t$($FoundValue.Status)" | Out-String
                if ($FoundValue.ConfigFileLine -ne "Not Found") {
                    $FormattedOutput += "ConfigFileLine:`t`t$($FoundValue.ConfigFileLine)" | Out-String
                    $FormattedOutput += "LineNumber:`t`t$($FoundValue.LineNumber)" | Out-String
                    $FormattedOutput += "ConfigFile:`t`t$($FoundValue.ConfigFile)" | Out-String
                }
                $FormattedOutput += "Is Effective:`t`t$($FoundValue.IsEffective)" | Out-String
                $FormattedOutput += "" | Out-String
            }

            return $FormattedOutput
        }
    }

    process {
        $Output = "" # Start with a clean slate.

        if ($FoundValues.IsEffective -eq $true) {
            foreach ($FoundValue in ($FoundValues | Where-Object {$_.IsEffective -eq $true})) {
                $Output += Format-ApacheData $FoundValue
            }
        }

        if ($FoundValues.IsEffective -ne $true) {
            foreach ($FoundValue in ($FoundValues | Where-Object {$_.IsEffective -ne $true})) {
                $Output += Format-ApacheData $FoundValue
            }
        }

        return $Output
    }
}

function Test-ApacheDirectiveInGlobal {
    param (
        [Parameter(Mandatory)]
        [psobject[]]$ApacheDirectives
    )

    foreach ($directive in $ApacheDirectives) {
        if ($null -eq $directive.VirtualHost) {
            return ($directive.Status -eq "Found")
        }
    }

    return $false
}

function Test-ApacheDirectiveInAllVirtualHosts {
    param (
        [Parameter(Mandatory)]
        [psobject]$ApacheInstance,

        [Parameter(Mandatory)]
        [psobject[]]$ApacheDirectives
    )

    $VhostCount = 0
    $VirtualHostArray = [System.Collections.ArrayList]@()
    $ApacheVhostsCount = ($ApacheInstance.VirtualHosts | Measure-Object).Count #- 1 # -1 to exclude the global config.

    if ($ApacheVhostsCount -eq 0) {
        return $false
    }

    foreach ($directive in $ApacheDirectives) {
        if (($null -eq $directive.VirtualHost) -or ($directive.Status -eq "Not Found")) {
            continue
        }

        $SiteName = $directive.VirtualHost.SiteName + ":" + $directive.VirtualHost.SitePort

        if ($VirtualHostArray.Contains($SiteName)) {
            continue
        }

        $VhostCount++
        [void]$VirtualHostArray.Add($SiteName)
    }

    return ($VhostCount -eq $ApacheVhostsCount)
}

# SIG # Begin signature block
# MIIkCwYJKoZIhvcNAQcCoIIj/DCCI/gCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDTlsqyKamA/Ai8
# wbkn9rlxvt/JtUunz5TA2CK0WuzTGqCCHiQwggUqMIIEEqADAgECAgMTYdUwDQYJ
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
# BCDTF699+q8a1GuJ9jDHR8JywgxIPvnJQTn3XPJG0/SA7zANBgkqhkiG9w0BAQEF
# AASCAQA8ElkRqYdSdzzXlbDkFvtcUIXN/Af1nMP65Draia9Lpgm1iT8tKxhewncU
# dLXbEvx8UscUmRMBKCAiCZJJ/oMCVMmdzlGDXckcl/J6DmBj71uJSs/a0ns9Q3ll
# 8k0N4hekaHbOIYlkIsPTqFpffG7+PsEuUwzhHi7q1b2+7VY9CptqFKE87l43XQzj
# wW5rBhW6H2SuVdWfOabha2X7qPPEBLMczt1US1iytLgyYvs+cH9IEtqFGLIF8H00
# Ma+yVbfkFx15Prrw8sEQFVLlWXkHn6DWz7/MvCMh2IY1/Wq7YiYKR5xShmQjcZlt
# zwhM+YYM8LEKknTRLeDGdpMEFAqGoYIDJjCCAyIGCSqGSIb3DQEJBjGCAxMwggMP
# AgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEw
# PwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2
# IFNIQTI1NiAyMDI1IENBMQIQCoDvGEuN8QWC0cR2p5V0aDANBglghkgBZQMEAgEF
# AKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2
# MDYyNTE3MDE1NlowLwYJKoZIhvcNAQkEMSIEIFNu1CX8ueLNJ3X2bomhG5Uc4l2s
# ZJhpGMaS4d9snxLaMA0GCSqGSIb3DQEBAQUABIICAMX9Gn+A1iygDchqgQ3Oe+96
# kFG91XetUXc84yb0HcjEI9i/fDLXCSDuDhWDwJhHmlScMeRQOLlITBsvWQRMH/ee
# +CY1VinYxy0VosP8g1oYbXTYcwm93873GaD8xVQwu+WcXAc3EjXbscz73NbCyAcO
# sDdDD0ZvKoDl3g+XjU1gh6qgcx0mj2nCqFiX3qZecP5QUHu+MuSQUXfG/2ZpHouB
# iGoG6mWjbAfhmcqt4Hm+rjYSczWtr9f04dE/lfbFtMJoPYEfY4vZ/g532kPdpi9P
# Ok/ME+96ElByDrPnDEdPdN10vZJhdj6gfnKhjHcCqebcuWlABkH24e7x2uur1QNQ
# JprZXei6LTnrYKnXKqVykdk2DZDGTLQhIub7SXUCNA681s3qANhwKuYKrpEFmKEx
# sjXrIOBJBxN0CbvEfojPFRKJn6NXIX8ZIWx5TKYx/xKpnsoALykUchFx6Fn7SXg+
# MD7DhSm8OsOygDO2qSgj3XiT8K7Qk21DiUYIy9D3o6gnAk+nDh31BMFoO4ZLEn1p
# UcW+/VKmTA/PksOGP/szlQqRbc11SHZIYDmKFGokS6KRwad0sT9Xug4UnRamfT2q
# dMbY/fTZ+M5UzCjb/CTcd2a//rk8JguU/0rasr1v/NCZN8n2km1QLbm/SycfNj2X
# bq7jCIrU1F9tXr7pnrqu
# SIG # End signature block
