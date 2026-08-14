#################################################
## Adobe ColdFusion functions for Evaluate-STIG #
#################################################

function Get-AdobeColdFusionInventory {
    <#
    .SYNOPSIS
        Auto-discovers and collects all Adobe ColdFusion configuration files on the local server into a single parsed object array.
    .DESCRIPTION
        Dynamically discovers ColdFusion installations (Windows/Linux) and parses all configuration files, with special handling for all known ColdFusion XML formatting anomalies.
    #>
    [CmdletBinding()]
    param()

    $results = @()
    $index = 1

    # Determine Operating System
    $isWin = $true
    if ($null -ne $IsLinux -and $IsLinux) {
        $isWin = $false
    }
    $osName = if ($isWin) {
        "Windows"
    }
    else {
        "Linux"
    }

    # HELPER FUNCTION: Recursive WDDX Parser
    function Convert-WddxNodeToPsObject {
        param($node)
        switch ($node.Name) {
            'boolean' {
                return [System.Convert]::ToBoolean($node.value)
            }
            'string' {
                return $node.'#text'
            }
            'number' {
                return [double]$node.'#text'
            }
            'data' {
                $childNode = $node.ChildNodes | Where-Object { $_.NodeType -eq 'Element' } | Select-Object -First 1; return Convert-WddxNodeToPsObject -node $childNode
            }
            'array' {
                $array = @(); foreach ($element in $node.ChildNodes) {
                    if ($element.NodeType -eq 'Element') {
                        $array += Convert-WddxNodeToPsObject -node $element
                    }
                }; return $array
            }
            'struct' {
                $obj = [ordered]@{}; foreach ($var in $node.var) {
                    $varName = $var.name; $childNode = $var.ChildNodes | Where-Object { $_.NodeType -eq 'Element' } | Select-Object -First 1
                    if ($null -ne $childNode) {
                        $obj[$varName] = Convert-WddxNodeToPsObject -node $childNode
                    }
                    else {
                        $obj[$varName] = $null
                    }
                }; return [PSCustomObject]$obj
            }
            default {
                return $node.OuterXml
            }
        }
    }

    # 1. DYNAMIC DISCOVERY PHASE
    $discoveredInstances = @()
    if ($isWin) {
        $cfServices = Get-CimInstance -ClassName Win32_Service -Filter "Name LIKE 'ColdFusion%'" -ErrorAction SilentlyContinue
        foreach ($service in $cfServices) {
            if ($service.PathName -match '"?([^"\s]+[/\\]bin[/\\][^"\s]+)"?') {
                $binPath = $Matches[1]; $instanceRoot = Split-Path (Split-Path $binPath -Parent) -Parent; $libPath = Join-Path $instanceRoot "lib"
                if (Test-Path $libPath) {
                    $discoveredInstances += [PSCustomObject]@{ LibPath = $libPath; ServiceAccount = $service.StartName }
                }
            }
        }
        if ($discoveredInstances.Count -eq 0) {
            $regPaths = @("HKLM:\SOFTWARE\Macromedia\ColdFusion\*", "HKLM:\SOFTWARE\Adobe\ColdFusion\*")
            foreach ($regPath in $regPaths) {
                if (Test-Path (Split-Path $regPath)) {
                    $subKeys = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
                    foreach ($key in $subKeys) {
                        if ($null -ne $key.InstallDir -and (Test-Path $key.InstallDir)) {
                            $potentialInstances = Get-ChildItem -Path $key.InstallDir -Directory -ErrorAction SilentlyContinue
                            foreach ($instanceFolder in $potentialInstances) {
                                $libPath = Join-Path $instanceFolder.FullName "lib"
                                if (Test-Path $libPath -and [bool](Get-ChildItem -Path $libPath -Filter "neo?*.xml" -ErrorAction SilentlyContinue)) {
                                    $discoveredInstances += [PSCustomObject]@{ LibPath = $libPath; ServiceAccount = "Unknown (Registry Fallback)" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    else {
        # Linux discovery logic
        $systemdPaths = @("/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"); foreach ($dir in $systemdPaths) {
            if (Test-Path $dir) {
                $services = Get-ChildItem -Path $dir -Filter "*coldfusion*.service" -EA 0; foreach ($srv in $services) {
                    $content = Get-Content -Path $srv.FullName -EA 0; $sa = "root"; if ($content -match 'User=([^\s]+)') {
                        $sa = $Matches[1]
                    }; if ($content -match 'ExecStart=.*?([/\w\d._-]+)/bin/coldfusion') {
                        $lp = Join-Path $Matches[1] "lib"; if (Test-Path $lp) {
                            $discoveredInstances += [PSCustomObject]@{ LibPath = $lp; ServiceAccount = $sa }
                        }
                    }
                }
            }
        }
        $javaProcesses = Get-Process -Name "java" -EA 0 -IncludeUserName; foreach ($proc in $javaProcesses) {
            $cp = "/proc/$($proc.Id)/cmdline"; if (Test-Path $cp) {
                try {
                    $ct = [System.IO.File]::ReadAllText($cp) -replace "\x00", " "; if ($ct -match '-Dcoldfusion\.home=([/\w\d._-]+)') {
                        $lp = Join-Path $Matches[1] "lib"; if (Test-Path $lp) {
                            $discoveredInstances += [PSCustomObject]@{ LibPath = $lp; ServiceAccount = $proc.UserName }
                        }
                    }
                }
                catch {
                }
            }
        }
        if ($discoveredInstances.Count -eq 0) {
            $sp = @("/opt/coldfusion*", "/opt/adobe/coldfusion*"); foreach ($p in $sp) {
                $pd = $p -replace '\*$', ''; if (Test-Path $pd) {
                    $cd = Get-ChildItem -Path (Split-Path $pd) -Filter (Split-Path $p -Leaf) -Directory -EA 0; foreach ($d in $cd) {
                        $id = Get-ChildItem -Path $d.FullName -Directory -EA 0; foreach ($i in $id) {
                            $lp = Join-Path $i.FullName "lib"; if (Test-Path $lp) {
                                $discoveredInstances += [PSCustomObject]@{ LibPath = $lp; ServiceAccount = "Unknown (Directory Fallback)" }
                            }
                        }
                    }
                }
            }
        }
    }
    $discoveredInstances = $discoveredInstances | Group-Object -Property LibPath | ForEach-Object { $_.Group[0] }
    if ($discoveredInstances.Count -eq 0) {
        return $results
    }

    # 2. PROCESSING PHASE
    foreach ($instObj in $discoveredInstances) {
        $libPath = $instObj.LibPath; $serviceAccount = $instObj.ServiceAccount
        $instanceRoot = Split-Path $libPath -Parent
        $pathParts = $libPath -split '[/\\]' | Where-Object { $_ -ne '' }; $instanceName = $pathParts[-2]; $cfVersion = $pathParts[-3]

        $instanceData = [ordered]@{
            "Index"             = $index
            "Instance"          = $instanceName
            "Version"           = $cfVersion
            "JavaVersion"       = "Unknown" # Placeholder, populated dynamically below
            "OS"                = $osName
            "ServiceAccount"    = $serviceAccount
            "InstanceRoot"      = $instanceRoot
            "InstalledPackages" = @()
            "Settings"          = [ordered]@{}
        }

        # --- A. PARSE INSTALLED PACKAGES FROM installedBundles.txt (100% OFFLINE) ---
        $bundlesTxtPath = Join-Path $libPath -ChildPath "installedBundles.txt"
        if (Test-Path $bundlesTxtPath) {
            try {
                $bundleLines = ((Get-Content -Path $bundlesTxtPath -ErrorAction SilentlyContinue | Select-String -Pattern 'packages=') -split '=')[1] -split ','
                $activePackages = @()

                foreach ($line in $bundleLines) {
                    # Line format: packagename\:version (e.g. websocket\:2025.0.08.331874)
                    if ($line -match '\\:') {
                        $activePackages += [PSCustomObject]@{
                            "Name"    = ($line -split '\\:')[0].Trim()
                            "Version" = ($line -split '\\:')[1].Trim()
                        }
                    }
                }
                $instanceData.InstalledPackages = $activePackages | Sort-Object Name -Unique
            }
            catch {
                Write-Verbose "Could not scan installedBundles.txt for instance $($instanceName): $_"
            }
        }

        # --- B. PARSE XML CONFIGURATION FILES ---
        # ** THE FINAL FIX IS HERE **
        $configFiles = Get-ChildItem -Path $libPath -Filter "neo?*.xml" -ErrorAction SilentlyContinue
        foreach ($file in $configFiles) {
            $groupName = (Get-Culture).TextInfo.ToTitleCase(($file.BaseName -replace '^neo[-_]', ''))
            try {
                [xml]$xml = Get-Content -Path $file.FullName -Raw

                # SPECIAL CASE: neo-graphql-config.xml is a JSON file
                if ($file.Name -eq 'neo-graphql-config.xml') {
                    $parsedJson = $xml | ConvertFrom-Json
                    $configObject = [PSCustomObject]@{ ConfigFilePath = $file.FullName }
                    if ($null -ne $parsedJson) {
                        foreach ($prop in $parsedJson.PSObject.Properties) {
                            $configObject | Add-Member -MemberType NoteProperty -Name $prop.Name -Value $prop.Value
                        }
                    }
                    $instanceData.Settings[$groupName] = $configObject
                }
                # SPECIAL CASE: neo_updates.xml is a standard XML file, not WDDX
                elseif ($file.Name -eq 'neo_updates.xml') {
                    $configObject = [PSCustomObject]@{ ConfigFilePath = $file.FullName }

                    # Recursively convert the XML nodes and their attributes to a PowerShell object
                    function Convert-XmlNodeToPsObject($xmlNode) {
                        $obj = [ordered]@{}

                        # First, process all attributes of the current node
                        foreach ($attribute in $xmlNode.Attributes) {
                            $obj[$attribute.Name] = $attribute.Value
                        }

                        # Then, process all child elements
                        foreach ($element in $xmlNode.ChildNodes) {
                            # --- VERSION COMPATIBILITY FIX ---
                            # Check if other elements with the same name exist to determine if we should group them in an array
                            $isGrouped = $false
                            $siblingCount = 0
                            foreach ($sibling in $element.ParentNode.ChildNodes) {
                                if ($sibling.Name -eq $element.Name) {
                                    $siblingCount++
                                }
                            }
                            if ($siblingCount -gt 1) {
                                $isGrouped = $true
                            }
                            # --- END OF FIX ---

                            if ($element.HasChildNodes -and $element.FirstChild.NodeType -eq 'Text') {
                                # Element with simple text value
                                if ($isGrouped) {
                                    if (-not $obj.ContainsKey($element.LocalName)) {
                                        $obj[$element.LocalName] = @()
                                    }
                                    $obj[$element.LocalName] += $element.InnerText
                                }
                                else {
                                    $obj[$element.LocalName] = $element.InnerText
                                }
                            }
                            else {
                                # Element with nested children, recurse
                                if ($isGrouped) {
                                    if (-not $obj.ContainsKey($element.LocalName)) {
                                        $obj[$element.LocalName] = @()
                                    }
                                    $obj[$element.LocalName] += (Convert-XmlNodeToPsObject $element)
                                }
                                else {
                                    $obj[$element.LocalName] = (Convert-XmlNodeToPsObject $element)
                                }
                            }
                        }
                        return [PSCustomObject]$obj
                    }

                    $parsedData = Convert-XmlNodeToPsObject $xml.settings
                    if ($parsedData) {
                        foreach ($prop in $parsedData.PSObject.Properties) {
                            $configObject | Add-Member -MemberType NoteProperty -Name $prop.Name -Value $prop.Value
                        }
                    }
                    $instanceData.Settings[$groupName] = $configObject
                }
                # Standard WDDX Parser for all other files
                else {
                    $dataNode = $xml.SelectSingleNode("//wddxPacket/data")
                    if ($null -ne $dataNode) {
                        $parsedData = Convert-WddxNodeToPsObject -node $dataNode; $configObject = [PSCustomObject]@{ ConfigFilePath = $file.FullName }
                        if ($null -ne $parsedData -and $parsedData -is [psobject]) {
                            foreach ($prop in $parsedData.PSObject.Properties) {
                                $configObject | Add-Member -MemberType NoteProperty -Name $prop.Name -Value $prop.Value
                            }
                        }
                        elseif ($null -ne $parsedData -and $parsedData -is [array]) {
                            if ($file.Name -eq 'neo-cron.xml' -and $parsedData.Count -ge 2) {
                                $configObject | Add-Member -MemberType NoteProperty -Name 'logging' -Value ([bool]$parsedData[1])
                            }
                            foreach ($item in $parsedData) {
                                if ($null -ne $item -and $item -is [psobject]) {
                                    foreach ($prop in $item.PSObject.Properties) {
                                        if ($null -eq $configObject.PSObject.Properties[$prop.Name]) {
                                            $configObject | Add-Member -MemberType NoteProperty -Name $prop.Name -Value $prop.Value
                                        }
                                    }
                                }
                            }
                        }
                        if ($file.Name -eq 'neo-runtime.xml') {
                            $looseStringNode = $xml.SelectSingleNode("//wddxPacket/data/array/string[not(preceding-sibling::var) and not(following-sibling::var)]"); if ($looseStringNode) {
                                $configObject | Add-Member -MemberType NoteProperty -Name "scriptprotect" -Value $looseStringNode.InnerText -Force
                            }
                        }
                        $instanceData.Settings[$groupName] = $configObject
                    }
                }
            }
            catch {
                Write-Verbose "Failed parsing $($file.Name): $_"
            }
        }

        # --- C. PARSE ccs.properties FILE ---
        $ccsPropPath = Join-Path $instanceRoot "lib/ccs/ccs.properties"
        if (Test-Path $ccsPropPath) {
            try {
                $configObject = [PSCustomObject]@{ ConfigFilePath = $ccsPropPath }
                $cleanLines = Get-Content -Path $ccsPropPath | Where-Object { $_ -and $_ -notmatch '^\s*[#!]' }
                if ($cleanLines.Count -gt 0) {
                    $ccsHash = ConvertFrom-StringData -String ($cleanLines -join "`n")
                    foreach ($key in $ccsHash.Keys) {
                        $configObject | Add-Member -MemberType NoteProperty -Name $key -Value $ccsHash[$key]
                    }
                }
                $instanceData.Settings["Ccs"] = $configObject
            }
            catch {
                Write-Verbose "Failed parsing ccs.properties: $_"
            }
        }

        # --- D. PARSE jvm.config FILE & EXTRACT JAVA VERSION ---
        $jvmConfigPath = Join-Path $instanceRoot "bin/jvm.config"
        if (Test-Path $jvmConfigPath) {
            try {
                $configObject = [PSCustomObject]@{ ConfigFilePath = $jvmConfigPath }

                # Filter out comments and blank lines, just like ccs.properties
                $cleanLines = Get-Content -Path $jvmConfigPath | Where-Object { $_ -and $_ -notmatch '^\s*[#!]' }
                if ($cleanLines.Count -gt 0) {
                    $jvmHash = ConvertFrom-StringData -String ($cleanLines -join "`n")
                    foreach ($key in $jvmHash.Keys) {
                        $configObject | Add-Member -MemberType NoteProperty -Name $key -Value $jvmHash[$key]
                    }
                }
                # Extract active Java version dynamically using the parsed java.home setting
                if ($null -ne $jvmHash['java.home']) {
                    $javaExe = if ($isWin) {
                        Join-Path $jvmHash['java.home'] "bin\java.exe"
                    }
                    else {
                        Join-Path $jvmHash['java.home'] "bin/java"
                    }
                    if (Test-Path $javaExe) {
                        try {
                            # java -version outputs to the error stream, so we must redirect 2>&1
                            $javaVerOutput = & $javaExe -version 2>&1 | Out-String
                            if ($javaVerOutput -match 'version "([^"]+)"') {
                                $instanceData.JavaVersion = $Matches[1]
                            }
                        }
                        catch {
                            Write-Verbose "Failed executing java.exe to determine version: $_"
                        }
                    }
                }

                $instanceData.Settings["Jvm"] = $configObject
            }
            catch {
                Write-Verbose "Failed parsing jvm.config: $_"
            }
        }

        # --- E. PARSE TOMCAT & OTHER XML FILES ---
        $tomcatConfig = [ordered]@{}; $serverXmlPath = Join-Path $instanceRoot "runtime/conf/server.xml"; $webXmlPath = Join-Path $instanceRoot "runtime/conf/web.xml"; $gqlPomPath = Join-Path $instanceRoot "gql/pom.xml"
        if (Test-Path $serverXmlPath) {
            $tomcatConfig["ConfigFilePath"] = $serverXmlPath
            try {
                [xml]$serverXml = Get-Content -Path $serverXmlPath -Raw
                $listeners = @(); foreach ($n in $serverXml.SelectNodes("//Listener")) {
                    $a = [ordered]@{ "ConfigFile" = $serverXmlPath }; foreach ($t in $n.Attributes) {
                        $a[$t.Name] = $t.Value
                    }; $listeners += [PSCustomObject]$a
                }; $tomcatConfig["Listeners"] = $listeners
                $connectors = @(); foreach ($n in $serverXml.SelectNodes("//Connector")) {
                    $a = [ordered]@{ "ConfigFile" = $serverXmlPath }; foreach ($t in $n.Attributes) {
                        $a[$t.Name] = $t.Value
                    }; $connectors += [PSCustomObject]$a
                }; $tomcatConfig["Connectors"] = $connectors
                $hosts = @(); foreach ($n in $serverXml.SelectNodes("//Host")) {
                    $a = [ordered]@{ "ConfigFile" = $serverXmlPath }; foreach ($t in $n.Attributes) {
                        $a[$t.Name] = $t.Value
                    }; $hosts += [PSCustomObject]$a
                }; $tomcatConfig["Hosts"] = $hosts
            }
            catch {
                Write-Verbose "Failed parsing server.xml"
            }
        }
        if (Test-Path $webXmlPath) {
            $webXmlData = [ordered]@{ "ConfigFilePath" = $webXmlPath }
            try {
                [xml]$webXml = Get-Content -Path $webXmlPath -Raw; $authNode = $webXml.SelectSingleNode("//*[local-name()='login-config']/*[local-name()='auth-method']"); $webXmlData["auth-method"] = if ($authNode) {
                    $authNode.InnerText.Trim()
                }
                else {
                    $null
                }
                $debugParamNode = $webXml.SelectSingleNode("//*[local-name()='servlet'][*[local-name()='servlet-name'='default']]/*[local-name()='init-param'][*[local-name()='param-name'='debug']]/*[local-name()='param-value']"); $webXmlData["DefaultServletDebugValue"] = if ($debugParamNode) {
                    $debugParamNode.InnerText.Trim()
                }
                else {
                    $null
                }
            }
            catch {
            }; $tomcatConfig["WebXml"] = [PSCustomObject]$webXmlData
        }
        if (Test-Path $gqlPomPath) {
            $graphqlConfig = [ordered]@{ "ConfigFilePath" = $gqlPomPath; "Services" = [ordered]@{} }
            try {
                $pomXml = [xml](Get-Content -Raw -Path $gqlPomPath)
                $myServiceNode = $pomXml.SelectSingleNode("//*[local-name()='plugin' and ./*[local-name()='artifactId'='apollo-client-maven-plugin']]//*[local-name()='services']/*[local-name()='myservice']")
                if ($null -ne $myServiceNode) {
                    $endpointUrl = $myServiceNode.SelectSingleNode(".//*[local-name()='endpointUrl']").InnerText; $graphqlConfig["myservice"] = [PSCustomObject]@{ endpointUrl = $endpointUrl }
                }
            }
            catch {
                Write-Verbose "Failed parsing gql/pom.xml: $_"
            }
            $instanceData.Settings["GraphqlConfig"] = [PSCustomObject]$graphqlConfig
        }
        $instanceData.Settings["Tomcat"] = [PSCustomObject]$tomcatConfig

        # --- F. PARSE LOGS ---
        $diagnostics = [ordered]@{}; $errorLogPath = Join-Path $instanceRoot "logs/coldfusion-error.log"; $outLogPath = Join-Path $instanceRoot "logs/coldfusion-out.log"
        if (Test-Path $errorLogPath) {
            $diagnostics["ErrorLogPath"] = $errorLogPath; $fipsPattern = "(failed to set property\[FIPSMODE\] to \[on\])|(Failed to enter FIPS mode)|(fingerprint does not match)"; $fipsError = [bool](Select-String -Path $errorLogPath -Pattern $fipsPattern -Quiet)
            if (-not $fipsError -and (Test-Path $outLogPath)) {
                $fipsError = [bool](Select-String -Path $outLogPath -Pattern $fipsPattern -Quiet)
            }; $diagnostics["FipsRuntimeErrorDetected"] = $fipsError
        }
        else {
            $diagnostics["FipsRuntimeErrorDetected"] = "Log Not Found"
        }
        $instanceData.Settings["Diagnostics"] = [PSCustomObject]$diagnostics

        $instanceData["Settings"] = [PSCustomObject]$instanceData.Settings
        $results += [PSCustomObject]$instanceData
        $index++
    }
    return $results
}

function Get-AdobeColdFusionSetting {
    param (
        [Parameter(Mandatory)]
        [psobject]$Instance,

        [Parameter(Mandatory)]
        [string]$SettingLocation,

        [Parameter(Mandatory)]
        [string]$SettingName,

        [Parameter()]
        [String]$ExpectedValue,

        [Parameter()]
        [switch]$IsRegEx
    )

    $State = "Not Found"
    $FoundValue = "Not Found"
    $ConfigFile = "Not Found"
    $Compliant = $false

    # Split the SettingLocation by dots (e.g., "Event.GLOBAL")
    $PathParts = $SettingLocation -split '\.'
    $RootCategory = $PathParts[0]

    if ($Instance.Settings.$RootCategory -and $Instance.Settings.$RootCategory.PSObject.Properties['ConfigFilePath']) {
        $ConfigFile = $Instance.Settings.$RootCategory.ConfigFilePath
    }

    $SettingObject = $Instance.Settings
    foreach ($part in $PathParts) {
        if ($null -ne $SettingObject) {
            $SettingObject = $SettingObject.$part
        }
    }

    if ($null -ne $SettingObject -and $SettingObject.PSObject.Properties[$SettingName]) {
        $State = "Found"
        $FoundValue = [String]$SettingObject.$SettingName
    }

    # ** THE FIX IS HERE **
    # Check if the parameter was PASSED, not what its value is.
    if ($PSBoundParameters.ContainsKey('ExpectedValue') -or $PSBoundParameters.ContainsKey('IsRegEx')) {
        if ($PSBoundParameters.IsRegEx) {
            if ([regex]::IsMatch($FoundValue, $ExpectedValue)) {
                $Compliant = $true
            }
        }
        else {
            if ("$FoundValue" -eq "$ExpectedValue") {
                $Compliant = $true
            }
        }
    }

    $Result = [PSCustomObject]@{
        Name       = $SettingName
        State      = $State
        FoundValue = $FoundValue
        ConfigFile = $ConfigFile
    }

    if ($PSBoundParameters.ContainsKey('ExpectedValue') -or $PSBoundParameters.ContainsKey('IsRegEx')) {
        $Result | Add-Member -MemberType NoteProperty -Name "ExpectedValue" -Value $ExpectedValue
        $Result | Add-Member -MemberType NoteProperty -Name "Compliant" -Value $Compliant
    }

    return $Result
}

function Get-AdobeColdFusionFormattedOutput {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [psobject]$Setting,

        [Switch]$NoExpectedValue,

        [Switch]$NoComplianceCheck
    )

    $FormattedOutput += "Setting:`t`t`t$($Setting.Name)" | Out-String
    if (-not($NoExpectedValue)) {
        $FormattedOutput += "ExpectedValue:`t$($Setting.ExpectedValue)" | Out-String
    }
    $FormattedOutput += "FoundValue:`t`t$($Setting.FoundValue)" | Out-String
    $FormattedOutput += "ConfigFile:`t`t$($Setting.ConfigFile)" | Out-String
    if (-not($NoComplianceCheck)) {
        if ($Setting.Compliant -eq $false) {
            $FormattedOutput += "Compliant:`t`t[Finding]" | Out-String
        }
        else {
            $FormattedOutput += "Compliant:`t`t$($Setting.Compliant)" | Out-String
        }
    }

    return $FormattedOutput
}

# SIG # Begin signature block
# MIIkCwYJKoZIhvcNAQcCoIIj/DCCI/gCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBImdWQYacV0TxP
# T/Imngldp8uA0GcqcooKjv5B3j4QaaCCHiQwggUqMIIEEqADAgECAgMTYdUwDQYJ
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
# BCBFONWHKXjlzbOoGcjdcjjEeJu4VLNIS/6iJj3UocD1mjANBgkqhkiG9w0BAQEF
# AASCAQA2Ma4S/5pzNXV160nGs/qLBmWYFTPQcqoihAMBtuc0EfhOCxOF/QISfjgo
# 9kvtBxgoY8IX1VdBUxitZIRNeVS6InZsFKowdj0cHDngj91/xoxDQDUGJHDuRbE6
# +B44IdQ4+myZ9qAUxWZLH4LC46nMLLpLSngmfzcHMizUrqs4kEkymjGbZrSz0Kes
# wATouHt11rgUc9P0o6GJYz6zcMNsGqt4dj+9l8N0tL/GAeoTmA01D/8NoiKjyuS0
# LGwfz0Ntp/ZjlItoReTj1itNs2fKXD/W8ifXXlcme5S3K97d/RV2WyRRTZUV0lS/
# 5+zvlI6WQ3rh/53Qc3kfKVrLSCTpoYIDJjCCAyIGCSqGSIb3DQEJBjGCAxMwggMP
# AgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEw
# PwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2
# IFNIQTI1NiAyMDI1IENBMQIQCoDvGEuN8QWC0cR2p5V0aDANBglghkgBZQMEAgEF
# AKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2
# MDcyNzE5MjMxMlowLwYJKoZIhvcNAQkEMSIEIIop0ZMmoNCDAG7enD4KsjPuDADJ
# fvL40qxSW+ui3u3FMA0GCSqGSIb3DQEBAQUABIICAGhV30tZp8m9SLZQrcYpm3PO
# gN6tjULwop0BJZPy07ifwjrFSvknuVukqhzFkG52ltEtgPm4vptKSzIumde5rSZu
# yThykJ2a87I0hV2i1CPsZRbofpmq+QVuZyTXv45j5rvNnkWmcp7Nzg+iV2lCTu1+
# yxkooDBZPKTcQEksagcNo8oTRVO9kO9QvzGSSkWzjdhndg565A6tndrJNus+r7Oj
# DdSUSjyQipgC8f2Q4U0BFGWUEYp3olNeVJcDuy03ERKRxE71e0EaksgsJPOI4wek
# jjDTr0fA/TQ4yHzBXeSyt20hoEq6z7Gy4tUpguwNgXmIrGEZEStT0nalQRA/XnEH
# 8Go5qtHFf1X2T/22ehen+eC4KhkNEQ5ptflIHFzB5gtSY0MexpXTeBHr1ZvA8Xsk
# PxojhJWsM86WWa2R+4caPcPRYbsKj6fbjB8FUYkEvKn9T7IY3tkAmglO2G/349UP
# IvIvRWkBNOtSHfsuyDp7h8/dUEy7N5DFY1cKXmbmLroaO5fxjTpPfCR+VYsCgxhl
# GUSG1oIYUehCr1tCi28LhFqERTo6FCv+1q6ui+D170Iw/WkWdiY+lUcR0W7DScEd
# h2O3mtBaISyd2Ac+o4GUorL+cUuW4nlEWSRJ1Fct7n2bu/GowyyKtuUUuY8soyN8
# h0c+1337cSa1aLKKQpB+
# SIG # End signature block
