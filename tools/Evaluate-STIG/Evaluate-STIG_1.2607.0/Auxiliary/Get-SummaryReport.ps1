<#
    .Synopsis
    Create an Report from completed STIG assessments.
    .DESCRIPTION
    Creates a report from Evaluate-STIG Summary Reports.  Suggest running Validate-Results.ps1 prior to creating this report.
    Excel is required be installed.
    .NOTES
    Version:        1.2026.07.27
    Author:         Naval Sea Systems Command (NAVSEA)
    .EXAMPLE
    PS C:\> Get-SummaryReport.ps1 -ESResultsPath C:\Results
    .INPUTS
    -ESResultsPath
        Path to the Evaluate-STIG results directory.  Expected structure - Results Directory -> HostName Directory -> Checklist Directory, SummaryReport.xml
    .INPUTS
    -MachineInfo
        Add a worksheet for per Machine findings (increases run time substantially).
    .INPUTS
    -STIGInfo
        Add worksheets for each STIG found in Summary Reports (increases run time substantially).
    .INPUTS
    -OutputPath
        Path to location to save Summary Report.
#>

Param (
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [String[]]$ESResultsPath,
    [Parameter(Mandatory = $false)]
    [switch]$MachineInfo,
    [Parameter(Mandatory = $false)]
    [switch]$STIGInfo,
    [Parameter(Mandatory = $false)]
    [ValidateNotNullOrEmpty()]
    [String]$Outputpath
)

Function Write-Log {
    <#
    .Synopsis
        Write to a CMTrace friendly .log file.
    .DESCRIPTION
        Takes the input and generates an entry for a CMTrace friendly .log file
        by utilizing a PSCustomObject and Generic List to hold the data.
        A string is created and added to the .log file.
    .EXAMPLE
       PS C:\> Write-Log -Path 'C:\Temp\sample.log' -Message 'Test Message' -Component 'Write-Log' -MessageType Verbose -OSPlatform Windows
    .INPUTS
        -Path
            Use of this parameter is required. Forced to be a String type. The path to where the .log file is located.
        -Message
            Use of this parameter is required. Forced to be a String type. The message to pass to the .log file.
        -Component
            Use of this parameter is required. Forced to be a String type. What is providing the Message.
            Typically this is the script or function name.
        -Type
            Use of this parameter is required. Forced to be a String type. What type of output to be. Choices are
            Info, Warning, Error and Verbose.
        -OSPlatform
            Use of this parameter is required. Forced to be a String type. What OS platform the system is. Choices are Windows or Linux.
    .OUTPUTS
        No output. Writes an entry to a .log file via Add-Content.
    .NOTES
        Resources/Credits:
            Dan Ireland - daniel.ireland@navy.mil
            Brent Betts - brent.betts@navy.mil
        Helpful URLs:
            Russ Slaten's Blog Post - Logging in CMTrace format from PowerShell
            https://blogs.msdn.microsoft.com/rslaten/2014/07/28/logging-in-cmtrace-format-from-powershell/
    #>
    Param (
        [Parameter(Mandatory = $true)]
        [String]$Path,
        [Parameter(Mandatory = $true)]
        [String]$Message,
        [Parameter(Mandatory = $true)]
        [String]$Component,
        [Parameter(Mandatory = $true)]
        [ValidateSet("Info", "Warning", "Error", "Verbose")]
        [String]$Type
    )
    # Obtain date/time
    $DateTime = New-Object -ComObject WbemScripting.SWbemDateTime
    $DateTime.SetVarDate($(Get-Date))
    $UtcValue = $DateTime.Value
    $UtcOffset = [Math]::Abs($UtcValue.Substring(21, $UtcValue.Length - 21))
    # Create Object to hold items to log
    $LogItems = New-Object System.Collections.Generic.List[System.Object]
    $NewObj = [PSCustomObject]@{
        Message   = $Message
        Time      = [Char]34 + (Get-Date -Format "HH:mm:ss.fff") + "+$UtcOffset" + [Char]34
        Date      = [Char]34 + (Get-Date -Format "MM-dd-yyyy") + [Char]34
        Component = [Char]34 + $Component + [Char]34
        Type      = [Char]34 + $Type + [Char]34
    }
    $LogItems.Add($NewObj)
    # Format Log Entry
    $Entry = "<![LOG[$($LogItems.Message)]LOG]!><time=$($LogItems.Time) date=$($LogItems.Date) component=$($LogItems.Component) type=$($LogItems.Type)"
    # Add to Log
    Add-Content -Path $Path -Value $Entry -ErrorAction SilentlyContinue | Out-Null
}

if (!($Outputpath)){
    $Outputpath = $PSScriptRoot
}
if (!($STIGInfo)){
    $STIGInfo = $false
}

$LogPath = "$OutputPath\Summary_Report_Log_$(Get-Date -Format yyyyMMdd_HHmmss).log"
$Report_Name = "Summary_Report_$(Get-Date -Format yyyyMMdd_HHmmss).xlsx"

Write-Log $LogPath "==========[Begin Logging]==========" "PreReq_Check" "Info"

Try {
    $ReportExcel = New-Object -ComObject Excel.Application

    # Capture the specific PID of this Excel instance
    $ExcelPID = (Get-Process -Name Excel | Where-Object { $_.MainWindowHandle -eq 0 } | Sort-Object StartTime -Descending | Select-Object -First 1).Id

    $ReportExcel.DisplayAlerts = $false # Suppress prompts and alert messages from Excel
    $originalSheetsCount = $ReportExcel.SheetsInNewWorkbook # Store the original number of sheets in a new workbook
    $ReportExcel.sheetsInNewWorkbook = 1 # Set the number of sheets in a new workbook to 1 to prevent creation of multiple sheets
    $XLCenter = -4108 # Excel constant for center alignment
}
Catch {
    Write-Host "Excel is not installed. Exiting" -ForegroundColor Red
    Write-Log $LogPath "Excel is not installed." "PreReq_Check" "Error"
    Write-Log $LogPath "==========[End Logging]==========" "PreReq_Check" "Info"
    return
}

Write-Host "Getting data..."
Write-Log $LogPath "Getting data..." "PreReq_Check" "Info"

$SummaryReports = New-Object -TypeName "System.Collections.ArrayList"
$SummaryReports = [System.Collections.ArrayList]@()
$Computer_count = New-Object -TypeName "System.Collections.ArrayList"
$Computer_count = [System.Collections.ArrayList]@()
$Findings_List = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
$Counts_CAT_I = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
$Counts_CAT_II = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
$Counts_CAT_III = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))
$null = $ESResultsPath | ForEach-Object { $SummaryReports += @(Get-ChildItem -Path $_ -Recurse -Filter "SummaryReport.xml" -File) | Where-Object { $_.FullName -notmatch "Previous" } }

if ($SummaryReports.Count -eq 0){
    Write-Host "No Summary Reports found.  Exiting." -ForegroundColor Red
    Write-Log $LogPath "No Summary Report found.  Exiting." "PreReq_Check" "Info"
    Write-Log $LogPath "==========[End Logging]==========" "PreReq_Check" "Info"
    return
}

$Summary_ScriptBlock = {
    param([xml]$SummaryXML, $Findings_List, $Counts_CAT_I, $Counts_CAT_II, $Counts_CAT_III, $Computer_count, $STIGInfo)
    # Create list of invalid characters
    $InvalidChars = [System.IO.Path]::GetInvalidFileNameChars() # Get system identified invalid characters - varies by OS
    $InvalidChars += @('<', '>', ':', '"', '/', '\', '|', '?', '*')     # Add known invalid characters for Windows OS
    $InvalidChars = $InvalidChars | Select-Object -Unique       # Remove any duplicates
    if ([version]$SummaryXML.Summary.Computer.EvalSTIGVer -ge "1.2401.0"){
        $Results = $SummaryXML.Summary.Results.Result
    }
    else{
        $Results = $SummaryXML.Summary.Checklists.Checklist
    }
    ForEach ($Checklist in $Results) {
        $STIGName = [String]"$($Checklist.STIG -replace '_', ' ') V$($Checklist.Version)R$($Checklist.Release)"
        if ([version]$SummaryXML.Summary.Computer.EvalSTIGVer -ge "1.2501.0"){
            $BaseFileName = $($Checklist.ShortName)
        }
        else{
            $BaseFileName = $($Checklist.STIG)
        }
        $WebDB = $null
        If ($Checklist.Instance) {
            $STIGName = $STIGName + " ($($Checklist.Instance))"
            $WebDB = $Checklist.Instance
        }
        If ($Checklist.Site) {
            $STIGName = $STIGName + " ($($Checklist.Site))"
            $WebDB += "_$($Checklist.Site)"
        }
        if ($STIGInfo){
            $TempPath = [System.IO.Path]::GetTempPath() + $BaseFileName + ".csv"
            [System.Threading.Monitor]::Enter($Findings_List.SyncRoot)
            $Findings_List.Add($TempPath)
            [System.Threading.Monitor]::Exit($Findings_List.SyncRoot)
        }
        $findings = New-Object -TypeName "System.Collections.ArrayList"
        $findings_CAT_I = New-Object -TypeName "System.Collections.ArrayList"
        $findings_CAT_II = New-Object -TypeName "System.Collections.ArrayList"
        $findings_CAT_III = New-Object -TypeName "System.Collections.ArrayList"
        $findings = [System.Collections.ArrayList]@()
        $findings_CAT_I = [System.Collections.ArrayList]@()
        $findings_CAT_II = [System.Collections.ArrayList]@()
        $findings_CAT_III = [System.Collections.ArrayList]@()
        $Computer_count.add($SummaryXML.Summary.Computer.Name)

        [System.Threading.Monitor]::Enter($Counts_CAT_I.SyncRoot)
        $Counts_CAT_I.Add([PSCustomObject]@{
            STIG     = $STIGName
            Hostname = $SummaryXML.Summary.Computer.Name
            Total    = $Checklist.CAT_I.Total
            Open     = $Checklist.CAT_I.O
            NA       = $Checklist.CAT_I.NA
            NF       = $Checklist.CAT_I.NF
            NR       = $Checklist.CAT_I.NR
        })
        [System.Threading.Monitor]::Exit($Counts_CAT_I.SyncRoot)

        [System.Threading.Monitor]::Enter($Counts_CAT_II.SyncRoot)
        $Counts_CAT_II.Add([PSCustomObject]@{
                STIG     = $STIGName
                Hostname = $SummaryXML.Summary.Computer.Name
                Total    = $Checklist.CAT_II.Total
                Open     = $Checklist.CAT_II.O
                NA       = $Checklist.CAT_II.NA
                NF       = $Checklist.CAT_II.NF
                NR       = $Checklist.CAT_II.MR
            })
        [System.Threading.Monitor]::Exit($Counts_CAT_II.SyncRoot)

        [System.Threading.Monitor]::Enter($Counts_CAT_III.SyncRoot)
        $Counts_CAT_III.Add([PSCustomObject]@{
                STIG     = $STIGName
                Hostname = $SummaryXML.Summary.Computer.Name
                Total    = $Checklist.CAT_III.Total
                Open     = $Checklist.CAT_III.O
                NA       = $Checklist.CAT_III.NA
                NF       = $Checklist.CAT_III.NF
                NR       = $Checklist.CAT_III.NR
            })
        [System.Threading.Monitor]::Exit($Counts_CAT_III.SyncRoot)

        ForEach ($Vuln in $Checklist.CAT_I.Vuln) {
            $findings_CAT_I.Add([PSCustomObject]@{
                ScanDate       = ([datetime]$Checklist.StartTime).ToString("yyyy-MM-dd HH:mm:ss")
                Hostname       = $SummaryXML.Summary.Computer.Name
                WebDB          = $WebDB
                Status         = $Vuln.Status
                Severity       = "CAT I"
                ID             = $Vuln.ID
                LegacyIDs      = $Vuln.LegacyIDs
                FindingDetails = ($Vuln.FindingDetails.'#text' -replace '\r\n|\n|\r', '##NEWLINE##')
                Comment        = ($Vuln.AnswerFile.'#text' -replace '\r\n|\n|\r', '##NEWLINE##')
                Override       = $Vuln.Override.Overridden
                PreSeverity    = $Vuln.Override.PreviousSeverity
                Justification  = ($Vuln.Override.'#text' -replace '\r\n|\n|\r', '##NEWLINE##')
                AFStatusChange = $Vuln.AnswerFile.StatusChanged
                PreAFStatus    = $Vuln.AnswerFile.PreAFStatus
                RuleTitle      = $Vuln.RuleTitle
            })
        }
        ForEach ($Vuln in $Checklist.CAT_II.Vuln) {
                $findings_CAT_II.Add([PSCustomObject]@{
                ScanDate       = ([datetime]$Checklist.StartTime).ToString("yyyy-MM-dd HH:mm:ss")
                Hostname       = $SummaryXML.Summary.Computer.Name
                WebDB          = $WebDB
                Status         = $Vuln.Status
                Severity       = "CAT II"
                ID             = $Vuln.ID
                LegacyIDs      = $Vuln.LegacyIDs
                FindingDetails = ($Vuln.FindingDetails.'#text' -replace '\r\n|\n|\r', '##NEWLINE##')
                Comment        = ($Vuln.AnswerFile.'#text' -replace '\r\n|\n|\r', '##NEWLINE##')
                Override       = $Vuln.Override.Overridden
                PreSeverity    = $Vuln.Override.PreviousSeverity
                Justification  = ($Vuln.Override.'#text' -replace '\r\n|\n|\r', '##NEWLINE##')
                AFStatusChange = $Vuln.AnswerFile.StatusChanged
                PreAFStatus    = $Vuln.AnswerFile.PreAFStatus
                RuleTitle      = $Vuln.RuleTitle
            })
        }
        ForEach ($Vuln in $Checklist.CAT_III.Vuln) {
                $findings_CAT_III.Add([PSCustomObject]@{
                ScanDate       = ([datetime]$Checklist.StartTime).ToString("yyyy-MM-dd HH:mm:ss")
                Hostname       = $SummaryXML.Summary.Computer.Name
                WebDB          = $WebDB
                Status         = $Vuln.Status
                Severity       = "CAT III"
                ID             = $Vuln.ID
                LegacyIDs      = $Vuln.LegacyIDs
                FindingDetails = ($Vuln.FindingDetails.'#text' -replace '\r\n|\n|\r', '##NEWLINE##')
                Comment        = ($Vuln.AnswerFile.'#text' -replace '\r\n|\n|\r', '##NEWLINE##')
                Override       = $Vuln.Override.Overridden
                PreSeverity    = $Vuln.Override.PreviousSeverity
                Justification  = ($Vuln.Override.'#text' -replace '\r\n|\n|\r', '##NEWLINE##')
                AFStatusChange = $Vuln.AnswerFile.StatusChanged
                PreAFStatus    = $Vuln.AnswerFile.PreAFStatus
                RuleTitle      = $Vuln.RuleTitle
            })
        }
        $Findings = $findings_CAT_I + $findings_CAT_II + $findings_CAT_III
        if ($STIGInfo){
            $Findings | Export-Csv $TempPath -NoTypeInformation -Append
        }
    }
}

Write-Host "Generating data from Summary Reports..."
Write-Log $LogPath "Generating data from Summary Reports..." "Summary Reports" "Info"

$MaxThreads = 10
$RunspacePool = [runspacefactory]::CreateRunspacePool(1, $MaxThreads)
$RunspacePool.ApartmentState = "MTA"
$RunspacePool.Open()
$Jobs = @()

$Scandate = New-Object -TypeName "System.Collections.ArrayList"
$Scandate = [System.Collections.ArrayList]@()

$SummaryReports | ForEach-Object {
    $SummaryXML = New-Object -TypeName System.Xml.XmlDataDocument
    Try{
        $SummaryXML.Load($_.FullName)
        $null = $Scandate.Add([PSCustomObject]@{
                Hostname = $SummaryXML.Summary.Computer.Name
                ScanDate = $SummaryXML.Summary.Computer.ScanDate
            })
    }
    Catch{
        Write-Host "Error loading $($_.FullName)" -ForegroundColor Red
        Write-Log $LogPath "Error loading $($_.FullName)" "Summary Reports" "Error"
        Continue
    }
    $Job = [powershell]::Create().AddScript($Summary_ScriptBlock).AddArgument($SummaryXML).AddArgument($Findings_List).AddArgument($Counts_CAT_I).AddArgument($Counts_CAT_II).AddArgument($Counts_CAT_III).AddArgument($Computer_count).AddArgument($STIGInfo)
    $Job.RunspacePool = $RunspacePool
    $Jobs += [PSCustomObject]@{Runspace = $Job; Status = $Job.BeginInvoke()}
}

while ($Jobs.IsCompleted -contains $false) {
    Start-Sleep 1
}

foreach ($Job In $Jobs) {
    $null = $Job.Runspace.EndInvoke($Job.Status)
    $job.Runspace.Dispose()
}
$RunspacePool.Close()
$RunspacePool.Dispose()

$Findings_List = $Findings_List | Sort-Object -Unique

Write-Host "Creating Excel Data..."
Write-Log $LogPath "Creating Excel Data..." "Excel" "Info"

$ReportExcel.visible = $false
Start-Sleep 2
$Finding_CSV = 1
$ReportExcel.sheetsInNewWorkbook = $Findings_List.count + 3
$workbooks = $ReportExcel.Workbooks.Add()
$InfoWKST = $workbooks.Worksheets.Item($Finding_CSV)

Write-Log $LogPath "Adding Information Data..." "Information Worksheet" "Info"
$InfoWKST.Name = "Information"
$Range = $InfoWKST.Range("B1:U1")
$Range.Value2 = "STIG Information per Evaluate-STIG"
$Range.Merge()
$Range.HorizontalAlignment = $XLCenter
$Range.Font.Size = 18
$Computer_count = $Computer_count | Sort-Object -Unique

$InfoWKST.Cells.Item(2, 1) = "STIG Totals for $($Computer_count.count) Computer(s)"
$InfoWKST.Cells.Item(2, 1).Font.Size = 18
$InfoWKST.Cells.Item(2, 1).HorizontalAlignment = $XLCenter

$InfoWKST.Cells.Item(4, 2) = ($Counts_CAT_I | Measure-Object Open -Sum).Sum
$InfoWKST.Cells.Item(4, 3) = ($Counts_CAT_I | Measure-Object NR -Sum).Sum
$InfoWKST.Cells.Item(4, 4) = ($Counts_CAT_I | Measure-Object NF -Sum).Sum
$InfoWKST.Cells.Item(4, 5) = ($Counts_CAT_I | Measure-Object NA -Sum).Sum
$InfoWKST.Cells.Item(4, 6) = ($Counts_CAT_I | Measure-Object Open -Sum).Sum + ($Counts_CAT_I | Measure-Object NR -Sum).Sum
$InfoWKST.Cells.Item(4, 7) = ($Counts_CAT_I | Measure-Object Total -Sum).Sum - ($Counts_CAT_I | Measure-Object NA -Sum).Sum

$InfoWKST.Cells.Item(5, 2) = ($Counts_CAT_II | Measure-Object Open -Sum).Sum
$InfoWKST.Cells.Item(5, 3) = ($Counts_CAT_II | Measure-Object NR -Sum).Sum
$InfoWKST.Cells.Item(5, 4) = ($Counts_CAT_II | Measure-Object NF -Sum).Sum
$InfoWKST.Cells.Item(5, 5) = ($Counts_CAT_II | Measure-Object NA -Sum).Sum
$InfoWKST.Cells.Item(5, 6) = ($Counts_CAT_II | Measure-Object Open -Sum).Sum + ($Counts_CAT_II | Measure-Object NR -Sum).Sum
$InfoWKST.Cells.Item(5, 7) = ($Counts_CAT_II | Measure-Object Total -Sum).Sum - ($Counts_CAT_II | Measure-Object NA -Sum).Sum

$InfoWKST.Cells.Item(6, 2) = ($Counts_CAT_III | Measure-Object Open -Sum).Sum
$InfoWKST.Cells.Item(6, 3) = ($Counts_CAT_III | Measure-Object NR -Sum).Sum
$InfoWKST.Cells.Item(6, 4) = ($Counts_CAT_III | Measure-Object NF -Sum).Sum
$InfoWKST.Cells.Item(6, 5) = ($Counts_CAT_III | Measure-Object NA -Sum).Sum
$InfoWKST.Cells.Item(6, 6) = ($Counts_CAT_III | Measure-Object Open -Sum).Sum + ($Counts_CAT_III | Measure-Object NR -Sum).Sum
$InfoWKST.Cells.Item(6, 7) = ($Counts_CAT_III | Measure-Object Total -Sum).Sum - ($Counts_CAT_III | Measure-Object NA -Sum).Sum

$Range = $InfoWKST.Range("B8:G8")
$Range.Value2 = "CAT I"
$Range.Merge()
$Range.HorizontalAlignment = $XLCenter
$Range.Font.Size = 18

$Range = $InfoWKST.Range("I8:N8")
$Range.Value2 = "CAT II"
$Range.Merge()
$Range.HorizontalAlignment = $XLCenter
$Range.Font.Size = 18

$Range = $InfoWKST.Range("P8:U8")
$Range.Value2 = "CAT III"
$Range.Merge()
$Range.HorizontalAlignment = $XLCenter
$Range.Font.Size = 18

$InfoWKST.Cells.Item(3, 2) = "Open"
$InfoWKST.Cells.Item(3, 3) = "NR"
$InfoWKST.Cells.Item(3, 4) = "NF"
$InfoWKST.Cells.Item(3, 5) = "NA"
$InfoWKST.Cells.Item(3, 6) = "Total Open"
$InfoWKST.Cells.Item(3, 7) = "Possible"

$InfoWKST.Cells.Item(4, 1) = "CAT I"
$InfoWKST.Cells.Item(5, 1) = "CAT II"
$InfoWKST.Cells.Item(6, 1) = "CAT III"

$InfoWKST.Cells.Item(9, 2) = "Open"
$InfoWKST.Cells.Item(9, 3) = "NR"
$InfoWKST.Cells.Item(9, 4) = "NF"
$InfoWKST.Cells.Item(9, 5) = "NA"
$InfoWKST.Cells.Item(9, 6) = "Total Open"
$InfoWKST.Cells.Item(9, 7) = "Possible"

$InfoWKST.Cells.Item(9, 9) = "Open"
$InfoWKST.Cells.Item(9, 10) = "NR"
$InfoWKST.Cells.Item(9, 11) = "NF"
$InfoWKST.Cells.Item(9, 12) = "NA"
$InfoWKST.Cells.Item(9, 13) = "Total Open"
$InfoWKST.Cells.Item(9, 14) = "Possible"

$InfoWKST.Cells.Item(9, 16) = "Open"
$InfoWKST.Cells.Item(9, 17) = "NR"
$InfoWKST.Cells.Item(9, 18) = "NF"
$InfoWKST.Cells.Item(9, 19) = "NA"
$InfoWKST.Cells.Item(9, 20) = "Total Open"
$InfoWKST.Cells.Item(9, 21) = "Possible"

$cellcount = 10
$count = 0

Write-Log $LogPath "Adding CAT I Data..." "Information Worksheet" "Info"
Foreach ($STIG in ($Counts_CAT_I.STIG | Where-Object {$_} | Sort-Object -Unique)) {
    Write-Progress -Activity "Counting CAT I Findings" -Status $STIG -PercentComplete ($count / @($Counts_CAT_I.STIG | Select-Object -Unique).count * 100)
    $InfoWKST.Cells.Item($cellcount, 1) = $STIG
    $InfoWKST.Cells.Item($cellcount, 2) = (($Counts_CAT_I | Where-Object { $_.STIG -eq $STIG }) | Measure-Object Open -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 3) = (($Counts_CAT_I | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NR -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 4) = (($Counts_CAT_I | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NF -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 5) = (($Counts_CAT_I | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NA -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 6) = (($Counts_CAT_I | Where-Object { $_.STIG -eq $STIG }) | Measure-Object Open -Sum).Sum + (($Counts_CAT_I | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NR -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 7) = (($Counts_CAT_I | Where-Object { $_.STIG -eq $STIG }) | Measure-Object Total -Sum).Sum - (($Counts_CAT_I | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NA -Sum).Sum
    $cellcount++
    $count++
}
Write-Progress -Activity "Counting CAT I Findings" -Completed

$cellcount = 10
$count = 0
Write-Log $LogPath "Adding CAT II Data..." "Information Worksheet" "Info"
Foreach ($STIG in ($Counts_CAT_II.STIG | Where-Object {$_} | Sort-Object -Unique)) {
    Write-Progress -Activity "Counting CAT II Findings" -Status $STIG -PercentComplete ($count / @($Counts_CAT_II.STIG | Select-Object -Unique).count * 100)
    $InfoWKST.Cells.Item($cellcount, 9) = (($Counts_CAT_II | Where-Object { $_.STIG -eq $STIG }) | Measure-Object Open -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 10) = (($Counts_CAT_II | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NR -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 11) = (($Counts_CAT_II | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NF -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 12) = (($Counts_CAT_II | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NA -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 13) = (($Counts_CAT_II | Where-Object { $_.STIG -eq $STIG }) | Measure-Object Open -Sum).Sum + (($Counts_CAT_II | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NR -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 14) = (($Counts_CAT_II | Where-Object { $_.STIG -eq $STIG }) | Measure-Object Total -Sum).Sum - (($Counts_CAT_II | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NA -Sum).Sum
    $cellcount++
    $count++
}
Write-Progress -Activity "Counting CAT II Findings" -Completed

$cellcount = 10
$count = 0
Write-Log $LogPath "Adding CAT III Data..." "Information Worksheet" "Info"
Foreach ($STIG in ($Counts_CAT_III.STIG | Where-Object {$_} | Sort-Object -Unique)) {
    Write-Progress -Activity "Counting CAT III Findings" -Status $STIG -PercentComplete ($count / @($Counts_CAT_III.STIG | Select-Object -Unique).count * 100)
    $InfoWKST.Cells.Item($cellcount, 16) = (($Counts_CAT_III | Where-Object { $_.STIG -eq $STIG }) | Measure-Object Open -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 17) = (($Counts_CAT_III | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NR -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 18) = (($Counts_CAT_III | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NF -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 19) = (($Counts_CAT_III | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NA -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 20) = (($Counts_CAT_III | Where-Object { $_.STIG -eq $STIG }) | Measure-Object Open -Sum).Sum + (($Counts_CAT_III | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NR -Sum).Sum
    $InfoWKST.Cells.Item($cellcount, 21) = (($Counts_CAT_III | Where-Object { $_.STIG -eq $STIG }) | Measure-Object Total -Sum).Sum - (($Counts_CAT_III | Where-Object { $_.STIG -eq $STIG }) | Measure-Object NA -Sum).Sum
    $cellcount++
    $count++
}
$null = $InfoWKST.UsedRange.Columns.AutoFit()
$Finding_CSV++
Write-Progress -Activity "Counting CAT III Findings" -Completed

if ($MachineInfo){
    Write-Log $LogPath "Adding Machine Info..." "Machine Info" "Info"
    $MachineInfoWKST = $workbooks.Worksheets.Item($Finding_CSV)
    $MachineInfoWKST.Name = "Machine Information"
    $Range = $MachineInfoWKST.Range("D1:S1")
    $Range.Value2 = "Per Machine STIG Information per Evaluate-STIG"
    $Range.Merge()
    $Range.HorizontalAlignment = $XLCenter
    $Range.Font.Size = 18

    $MachineInfoWKST.Cells.Item(4, 2) = "Scan Date"
    $Range = $MachineInfoWKST.Range("D3:G3")
    $Range.Value2 = "CAT I"
    $Range.Merge()
    $Range.HorizontalAlignment = $XLCenter
    $Range.Font.Size = 18
    $Range = $MachineInfoWKST.Range("J3:M3")
    $Range.Value2 = "CAT II"
    $Range.Merge()
    $Range.HorizontalAlignment = $XLCenter
    $Range.Font.Size = 18
    $Range = $MachineInfoWKST.Range("P3:S3")
    $Range.Value2 = "CAT III"
    $Range.Merge()
    $Range.HorizontalAlignment = $XLCenter
    $Range.Font.Size = 18

    $MachineInfoWKST.Cells.Item(4, 4) = "Open"
    $MachineInfoWKST.Cells.Item(4, 5) = "NR"
    $MachineInfoWKST.Cells.Item(4, 6) = "NF"
    $MachineInfoWKST.Cells.Item(4, 7) = "NA"
    $MachineInfoWKST.Cells.Item(4, 10) = "Open"
    $MachineInfoWKST.Cells.Item(4, 11) = "NR"
    $MachineInfoWKST.Cells.Item(4, 12) = "NF"
    $MachineInfoWKST.Cells.Item(4, 13) = "NA"
    $MachineInfoWKST.Cells.Item(4, 16) = "Open"
    $MachineInfoWKST.Cells.Item(4, 17) = "NR"
    $MachineInfoWKST.Cells.Item(4, 18) = "NF"
    $MachineInfoWKST.Cells.Item(4, 19) = "NA"

    $cellcount = 5
    $count = 0
    Foreach ($Hostname in ($Counts_CAT_I.Hostname | Sort-Object -Unique)) {
        Write-Progress -Activity "Counting CAT I Findings for Assets" -Status $HostName -PercentComplete ($count / @($Counts_CAT_I.HostName | Select-Object -Unique).count * 100)
        Write-Log $LogPath "  Adding $Hostname CAT I Info..." "Machine Info" "Info"
        $MachineInfoWKST.Cells.Item($cellcount, 1) = $Hostname
        $MachineInfoWKST.Cells.Item($cellcount, 2) = ($Scandate | Where-Object { $_.Hostname -eq $Hostname }).ScanDate
        $MachineInfoWKST.Cells.Item($cellcount, 4) = (($Counts_CAT_I | Where-Object { $_.Hostname -eq $Hostname }) | Measure-Object Open -Sum).Sum
        $MachineInfoWKST.Cells.Item($cellcount, 5) = (($Counts_CAT_I | Where-Object { $_.Hostname -eq $Hostname }) | Measure-Object NR -Sum).Sum
        $MachineInfoWKST.Cells.Item($cellcount, 6) = (($Counts_CAT_I | Where-Object { $_.Hostname -eq $Hostname }) | Measure-Object NF -Sum).Sum
        $MachineInfoWKST.Cells.Item($cellcount, 7) = (($Counts_CAT_I | Where-Object { $_.Hostname -eq $Hostname }) | Measure-Object NA -Sum).Sum
        $cellcount++
        $count++
    }
    Write-Progress -Activity "Counting CAT I Findings for Assets" -Completed

    $cellcount = 5
    $count = 0
    Foreach ($Hostname in ($Counts_CAT_II.Hostname | Sort-Object -Unique)) {
        Write-Progress -Activity "Counting CAT II Findings for Assets" -Status $HostName -PercentComplete ($count / @($Counts_CAT_II.HostName | Select-Object -Unique).count * 100)
        Write-Log $LogPath "  Adding $Hostname CAT II Info..." "Machine Info" "Info"
        $MachineInfoWKST.Cells.Item($cellcount, 10) = (($Counts_CAT_II | Where-Object { $_.Hostname -eq $Hostname }) | Measure-Object Open -Sum).Sum
        $MachineInfoWKST.Cells.Item($cellcount, 11) = (($Counts_CAT_II | Where-Object { $_.Hostname -eq $Hostname }) | Measure-Object NR -Sum).Sum
        $MachineInfoWKST.Cells.Item($cellcount, 12) = (($Counts_CAT_II | Where-Object { $_.Hostname -eq $Hostname }) | Measure-Object NF -Sum).Sum
        $MachineInfoWKST.Cells.Item($cellcount, 13) = (($Counts_CAT_II | Where-Object { $_.Hostname -eq $Hostname }) | Measure-Object NA -Sum).Sum
        $cellcount++
        $count++
    }
    Write-Progress -Activity "Counting CAT II Findings for Assets" -Completed

    $cellcount = 5
    $count = 0
    Foreach ($Hostname in ($Counts_CAT_III.Hostname | Sort-Object -Unique)) {
        Write-Progress -Activity "Counting CAT III Findings for Assets" -Status $HostName -PercentComplete ($count / @($Counts_CAT_III.HostName | Select-Object -Unique).count * 100)
        Write-Log $LogPath "  Adding $Hostname CAT III Info..." "Machine Info" "Info"
        $MachineInfoWKST.Cells.Item($cellcount, 16) = (($Counts_CAT_III | Where-Object { $_.Hostname -eq $Hostname }) | Measure-Object Open -Sum).Sum
        $MachineInfoWKST.Cells.Item($cellcount, 17) = (($Counts_CAT_III | Where-Object { $_.Hostname -eq $Hostname }) | Measure-Object NR -Sum).Sum
        $MachineInfoWKST.Cells.Item($cellcount, 18) = (($Counts_CAT_III | Where-Object { $_.Hostname -eq $Hostname }) | Measure-Object NF -Sum).Sum
        $MachineInfoWKST.Cells.Item($cellcount, 19) = (($Counts_CAT_III | Where-Object { $_.Hostname -eq $Hostname }) | Measure-Object NA -Sum).Sum
        $cellcount++
        $count++
    }
    Write-Progress -Activity "Counting CAT III Findings for Assets" -Completed

    $null = $MachineInfoWKST.UsedRange.Columns.AutoFit()
    $Finding_CSV++
}

Write-Host "Combining Finding data to Excel spreadsheet."
Write-Log $LogPath "Combining Finding data to Excel spreadsheet." "Excel" "Info"

if ($STIGInfo){
    forEach ($Finding in $Findings_List) {
        $WorkSheet_Name = $Finding.replace([System.IO.Path]::GetTempPath(), "").replace(".csv", "")
        $WorkSheet_Name = $WorkSheet_Name.Substring(0, [System.Math]::Min(31, $WorkSheet_Name.Length))
        $worksheet = $workbooks.Worksheets.Item($Finding_CSV)
        $sheet = $workbooks.worksheets | Where-Object {$_.Name -eq $WorkSheet_Name}
        if (!($sheet)){
            $worksheet.Name = $WorkSheet_Name
        }
        $TxtConnector = ("TEXT;" + $Finding)
        $Cellref = $Worksheet.Range("A1")

        $Connector = $worksheet.QueryTables.add($TxtConnector,$Cellref)
        $worksheet.QueryTables.item($Connector.name).TextFileCommaDelimiter = $true
        $worksheet.QueryTables.item($Connector.name).TextFileParseType = 1

        # explicitly tell Excel that text is qualified with double quotes
        $worksheet.QueryTables.item($Connector.name).TextFileTextQualifier = 1

        $null = $worksheet.QueryTables.item($Connector.name).Refresh()
        $null = $worksheet.QueryTables.item($Connector.name).delete()

        # 1. Restore the native line break character (LF / Line Feed)
        $null = $worksheet.UsedRange.Replace('##NEWLINE##', "`n", 2)

        # 2. Enable text wrapping so Excel physically renders the line breaks
        $worksheet.UsedRange.WrapText = $true

        # 3. Set row height to 60 for all rows except Row 1 (Header)
        $LastRow = $worksheet.UsedRange.Rows.Count
        if ($LastRow -gt 1) {
            $worksheet.Range("2:$LastRow").RowHeight = 60
        }

        # Enable text wrapping so Excel physically renders the line breaks in the cells
        $worksheet.UsedRange.WrapText = $true

        $null = $worksheet.UsedRange.EntireColumn.AutoFit()
        $Finding_CSV++
    }
    $Findings_List | ForEach-Object {Remove-Item $_ -Force}
}

$ReportExcel.SheetsInNewWorkbook = $originalSheetsCount # Reset the sheets in new workbook to original count to prevent extra blank sheets when saving

# Set vertical alignment to middle (-4108) on all used cells across all worksheets
foreach ($ws in $workbooks.Worksheets) {
    $ws.UsedRange.VerticalAlignment = $XLCenter
}

Try {
    $workbooks.SaveAs("$(join-path $Outputpath -ChildPath $Report_Name)", 51)
    Write-Host "Combined excel spreadsheet saved as $(Join-Path $Outputpath -ChildPath $Report_Name)"
    Write-Host "Log saved as $LogPath"
    Write-Log $LogPath "Combined excel spreadsheet saved as $(Join-Path $Outputpath -ChildPath $Report_Name)" "Finish" "Info"
}
Catch{
    $workbooks.SaveAs("$(Join-Path $PSScriptRoot -ChildPath $Report_Name)", 51)
    Write-Host "$OutputPath was not accessible.  Saving to script directory."
    Write-Host "Combined excel spreadsheet saved as $(Join-Path $PSScriptRoot -ChildPath $Report_Name)"
    Write-Host "Log saved as $LogPath"
    Write-Log $LogPath "$OutputPath was not accessible.  Saving to script directory." "Finish" "Info"
    Write-Log $LogPath "Combined excel spreadsheet saved as $(Join-Path $PSScriptRoot -ChildPath $Report_Name)" "Finish" "Info"
}

# Close the workbooks
$workbooks.Close()

# Explicitly release all COM variables in reverse order of creation
$null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($Range)
$null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($InfoWKST)

if ($MachineInfoWKST) {
    $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($MachineInfoWKST)
}
if ($worksheet) {
    $null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($worksheet)
}

$null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($workbooks)

# Quit Excel and release the main application handle
$ReportExcel.Quit()
$null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($ReportExcel)

# Release COM objects as a best practice
$null = [System.Runtime.InteropServices.Marshal]::ReleaseComObject($ReportExcel)

# Forcefully terminate the specific process if it's still alive
if ($ExcelPID) {
    Stop-Process -Id $ExcelPID -Force -ErrorAction SilentlyContinue
}

# Clear variables from PowerShell session memory
Remove-Variable Range, InfoWKST, MachineInfoWKST, worksheet, workbooks, ReportExcel -ErrorAction SilentlyContinue

# Force Garbage Collection to flush remaining implicit wrappers
[GC]::Collect()
[GC]::WaitForPendingFinalizers()

Write-Log $LogPath "==========[End Logging]==========" "Finish" "Info"

# SIG # Begin signature block
# MIIkCwYJKoZIhvcNAQcCoIIj/DCCI/gCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCDRcCOGsawXKra
# 6IS4uj6NGHZ3rSd0ISjnczMUgFIGtaCCHiQwggUqMIIEEqADAgECAgMTYdUwDQYJ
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
# BCBce9xd9Wah3JjFOV9NB47eFuyEVyl5a4ikPSN6W6NWyDANBgkqhkiG9w0BAQEF
# AASCAQCnhVrrsg4cPtQTsded3eOB3CtVwvL+bc6TqLOJXdx6LYh3D02gxdE255AI
# MG9yLx0d9T8tTF5lYiebOjwIta0cQnYlyz5o34ESx4kR+pJdl4OF8A9ZYACoefx/
# Gl2tBbNasQXlBsSdU1C/QhPLt3Xlp3wiStklr2G7JDVSm7KktSwErbDnaKUWNA3o
# l4yJl+IH/BTEOjaikSd3u43rYKFutecW9rtwAcMoUghOWk1cxKwH5xJYBbAbPFKZ
# 0qkr2EF4tb2HmzTzepQdkRRE4uvThMSSuv6qPmo3FaaV2mPrVTlmcbnU3rPCLqDX
# 0hQwa1eoHfdaMf539cq3R50/nNy7oYIDJjCCAyIGCSqGSIb3DQEJBjGCAxMwggMP
# AgEBMH0waTELMAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEw
# PwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVkIEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2
# IFNIQTI1NiAyMDI1IENBMQIQCoDvGEuN8QWC0cR2p5V0aDANBglghkgBZQMEAgEF
# AKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2
# MDcyNzE5MjMxMVowLwYJKoZIhvcNAQkEMSIEII1rGlDqvgkELobAvRKmiRkac+IC
# HN1joeQGup/H78FeMA0GCSqGSIb3DQEBAQUABIICAEXTkJNAnt4+j6UpE5X4OIY0
# Wm+7UdApOu4Bsb2Fuh16wV1S8jDnp7qTvhw5g+s4liRQuPGLKu7NwrOWJVftzXzM
# lZd0ypwft15tFPGuO3UxsFV3fIeEvSZGK+qfdvUgLTryBnQdUb+WD7w3H16o9yJq
# EBF2in1O6+iiGq1MyD90o9BbZyVLCUc71/MZMCKXXH4WQ1hrnF0sIt1FbV3qYPJt
# FcxFOjG13rJCdwrARzydDYnmngQBLECj50YabDxmXe7YY8/Gls1zGwGVRKltwwDS
# OMyichFLYLKSw+bCsRQWoR7y66kLO42rQpE7rmbxOxdIjdrAdGu3cvS7BZieDii0
# +RDkjSGua5RXCjmgohCBbVYv/BYDzYLK76fQLr7lw5Ut6p4C99GOSbxFiELU+h/B
# ToOOJEQXbyoBuENQhmHt6h8eAKd2sWc8/UabrCT5YqjqahbckhytiCvaqbsVLVhF
# +b0SG3HsQvueZcIgBYKfZGsEIIslQMniEjbNDDlurteeUHB0JG1XskTrCzKSmZRk
# 9RhLAkRSGpqxEU7kW/KXXi9rSne+6HOM2051gz5J1DmEAmXKlUuUBF6PesgRDIKj
# uZC7oqTAx9TASjjQTP8tsMPGbzDXsHIsq5d10KF3lvlhyzwAS3LB0Xp+jmCjrjbX
# Xn5+C8DJgA00hOHiJb8+
# SIG # End signature block
