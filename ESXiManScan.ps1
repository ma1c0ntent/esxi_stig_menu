#Requires -Version 5.1

Add-Type -AssemblyName PresentationFramework
Add-Type -AssemblyName PresentationCore
Add-Type -AssemblyName WindowsBase

if (-not ('EsxiManScanStigUiV3.StigRuleRowViewModel' -as [type])) {
    Add-Type @'
using System;
using System.ComponentModel;

namespace EsxiManScanStigUiV3
{
    public class StigRuleRowViewModel : INotifyPropertyChanged
    {
        public static Action NotifySelectionDirty;
        public static bool SuppressSelectionCallbacks;

        private bool _isSelected;
        private string _stigId = "";
        private string _vulnId = "";
        private string _severity = "";
        private string _title = "";
        private string _esxiVersion = "";

        public event PropertyChangedEventHandler PropertyChanged;

        void Raise(string name)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
        }

        public string StigId
        {
            get => _stigId;
            set { if (_stigId != value) { _stigId = value ?? ""; Raise(nameof(StigId)); } }
        }

        public string VulnId
        {
            get => _vulnId;
            set { if (_vulnId != value) { _vulnId = value ?? ""; Raise(nameof(VulnId)); } }
        }

        public string Severity
        {
            get => _severity;
            set { if (_severity != value) { _severity = value ?? ""; Raise(nameof(Severity)); } }
        }

        public string Title
        {
            get => _title;
            set { if (_title != value) { _title = value ?? ""; Raise(nameof(Title)); } }
        }

        public string ESXiVersion
        {
            get => _esxiVersion;
            set { if (_esxiVersion != value) { _esxiVersion = value ?? ""; Raise(nameof(ESXiVersion)); } }
        }

        public object RuleDefinition { get; set; }

        public bool IsSelected
        {
            get => _isSelected;
            set
            {
                if (_isSelected == value) return;
                _isSelected = value;
                Raise(nameof(IsSelected));
                if (!SuppressSelectionCallbacks)
                    NotifySelectionDirty?.Invoke();
            }
        }
    }
}
'@
}

$ScriptRoot = $PSScriptRoot
$ViewsPath  = Join-Path $ScriptRoot 'Views'
$ThemesPath = Join-Path $ScriptRoot 'Themes'

$script:EsxiManScanValidThemes = @(
    'CatppuccinMocha',
    'LightStudio',
    'ThemeBlue',
    'ThemeGreen',
    'ThemePurple'
)

function Get-EsxiManScanSettingsPath {
    Join-Path $ScriptRoot 'settings.json'
}

function Get-EsxiManScanSettings {
    $p = Get-EsxiManScanSettingsPath
    if (-not (Test-Path -LiteralPath $p)) {
        return [PSCustomObject]@{ Theme = 'CatppuccinMocha' }
    }
    try {
        $o = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
        $t = if ($null -ne $o.Theme) { [string]$o.Theme } else { 'CatppuccinMocha' }
        if ($t -notin $script:EsxiManScanValidThemes) { $t = 'CatppuccinMocha' }
        return [PSCustomObject]@{ Theme = $t }
    }
    catch {
        return [PSCustomObject]@{ Theme = 'CatppuccinMocha' }
    }
}

function Save-EsxiManScanSettings {
    param([Parameter(Mandatory)]$Settings)
    $p = Get-EsxiManScanSettingsPath
    $dir = Split-Path -Parent $p
    if (-not (Test-Path -LiteralPath $dir)) {
        $null = New-Item -ItemType Directory -Path $dir -Force
    }
    (@{ Theme = $Settings.Theme } | ConvertTo-Json -Depth 3) + [Environment]::NewLine |
        Set-Content -LiteralPath $p -Encoding UTF8
}

function Initialize-EsxiManScanTheme {
    param([string]$ThemeId)
    $map = @{
        CatppuccinMocha = 'CatppuccinMocha.xaml'
        LightStudio     = 'LightStudio.xaml'
        ThemeBlue       = 'ThemeBlue.xaml'
        ThemeGreen      = 'ThemeGreen.xaml'
        ThemePurple     = 'ThemePurple.xaml'
    }
    if (-not $map.ContainsKey($ThemeId)) { $ThemeId = 'CatppuccinMocha' }
    $themePath = Join-Path $ThemesPath $map[$ThemeId]
    if (-not (Test-Path -LiteralPath $themePath)) {
        $themePath = Join-Path $ThemesPath 'CatppuccinMocha.xaml'
    }
    $themeXaml   = [xml](Get-Content -LiteralPath $themePath -Raw)
    $themeReader = [System.Xml.XmlNodeReader]::new($themeXaml)
    $themeDict   = [System.Windows.Markup.XamlReader]::Load($themeReader)
    $null = $App.Resources.MergedDictionaries.Clear()
    $App.Resources.MergedDictionaries.Add($themeDict)
}

# One Application per AppDomain; reruns in the same PowerShell session must reuse Current
$App = [System.Windows.Application]::Current
if ($null -eq $App) {
    $App = [System.Windows.Application]::new()
}

# Default is OnLastWindowClose, which calls Shutdown() when the dialog closes and kills the dispatcher.
# OnExplicitShutdown keeps the Application alive so ShowDialog() works on later runs in this session.
if ($App.Dispatcher -and -not $App.Dispatcher.HasShutdownStarted) {
    $App.ShutdownMode = [System.Windows.ShutdownMode]::OnExplicitShutdown
}

$script:EsxiManScanSettings = Get-EsxiManScanSettings
Initialize-EsxiManScanTheme -ThemeId $script:EsxiManScanSettings.Theme

function Import-Xaml {
    param([string]$Path)
    $xaml = [xml](Get-Content -Path $Path -Raw)
    $xaml.DocumentElement.RemoveAttribute('x:Class')
    $reader = [System.Xml.XmlNodeReader]::new($xaml)
    return [System.Windows.Markup.XamlReader]::Load($reader)
}

function Find-Element {
    param($Root, [string]$Name)
    return $Root.FindName($Name)
}

function Get-EsxiManScanThemeBrush {
    param([Parameter(Mandatory)][string]$Key)
    $obj = $App.TryFindResource($Key)
    if ($null -ne $obj -and $obj -is [System.Windows.Media.Brush]) {
        return [System.Windows.Media.Brush]$obj
    }
    return [System.Windows.Media.Brushes]::Gray
}

function New-ManagedHostEntry {
    param(
        [Parameter(Mandatory)][string]$Hostname,
        [string]$DisplayName = '',
        [string]$ESXiVersion = ''
    )
    [PSCustomObject]@{
        Hostname         = $Hostname
        DisplayName      = $DisplayName
        ConnectionStatus = 'Disconnected'
        ESXiVersion      = $ESXiVersion.Trim()
        ConnectionType   = ''
        ErrorMessage     = ''
    }
}

function Add-ManagedHostIfNew {
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.ObjectModel.ObservableCollection[PSCustomObject]]$Collection,
        [Parameter(Mandatory)][string]$Hostname,
        [string]$DisplayName = '',
        [string]$ESXiVersion = ''
    )
    $hn = $Hostname.Trim().TrimStart([char]0xFEFF)
    if ([string]::IsNullOrWhiteSpace($hn)) {
        return [pscustomobject]@{ Ok = $false; Kind = 'Empty'; Entry = $null }
    }
    foreach ($existing in $Collection) {
        if ([string]::Equals($existing.Hostname, $hn, [StringComparison]::OrdinalIgnoreCase)) {
            return [pscustomobject]@{ Ok = $false; Kind = 'Duplicate'; Entry = $null }
        }
    }
    $entry = New-ManagedHostEntry -Hostname $hn -DisplayName $DisplayName.Trim() -ESXiVersion $ESXiVersion
    $Collection.Add($entry)
    return [pscustomobject]@{ Ok = $true; Kind = 'Added'; Entry = $entry }
}

function Import-ManagedHostsFromPath {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.ObjectModel.ObservableCollection[PSCustomObject]]$Collection
    )
    $added     = 0
    $skipDup   = 0
    $skipEmpty = 0
    $ext       = [System.IO.Path]::GetExtension($Path)

    if ([string]::Equals($ext, '.txt', [StringComparison]::OrdinalIgnoreCase)) {
        $lines = Get-Content -LiteralPath $Path -ErrorAction Stop
        foreach ($line in $lines) {
            $t = $line.Trim().TrimStart([char]0xFEFF)
            if ($t.Length -eq 0) { continue }
            if ($t.StartsWith('#')) { continue }
            $r = Add-ManagedHostIfNew -Collection $Collection -Hostname $t -DisplayName ''
            if ($r.Ok) { $added++ }
            elseif ($r.Kind -eq 'Duplicate') { $skipDup++ }
            elseif ($r.Kind -eq 'Empty') { $skipEmpty++ }
        }
        return @{ Added = $added; SkipDup = $skipDup; SkipEmpty = $skipEmpty; Warning = $null; Err = $null }
    }

    if ([string]::Equals($ext, '.csv', [StringComparison]::OrdinalIgnoreCase)) {
        $rows = Import-Csv -LiteralPath $Path -ErrorAction Stop
        $list = @($rows)
        if ($list.Count -eq 0) {
            return @{ Added = 0; SkipDup = 0; SkipEmpty = 0; Warning = 'CSV has no data rows.'; Err = $null }
        }
        $pnames  = $list[0].PSObject.Properties.Name
        $hostCol = $null
        $dispCol = $null
        $esxiCol = $null
        foreach ($pn in $pnames) {
            $norm = $pn.Trim().TrimStart([char]0xFEFF)
            if ([string]::Equals($norm, 'Hostname', [StringComparison]::OrdinalIgnoreCase)) { $hostCol = $pn }
            if ([string]::Equals($norm, 'DisplayName', [StringComparison]::OrdinalIgnoreCase)) { $dispCol = $pn }
            if ([string]::Equals($norm, 'ESXiVersion', [StringComparison]::OrdinalIgnoreCase)) { $esxiCol = $pn }
        }
        if (-not $hostCol) {
            return @{ Added = 0; SkipDup = 0; SkipEmpty = 0; Warning = $null; Err = 'CSV must include a Hostname column in the header row.' }
        }

        foreach ($row in $list) {
            $hnVal = ([string]$row.$hostCol).Trim().TrimStart([char]0xFEFF)
            $dnVal = if ($dispCol) { ([string]$row.$dispCol).Trim().TrimStart([char]0xFEFF) } else { '' }
            $exVal = if ($esxiCol) { ([string]$row.$esxiCol).Trim().TrimStart([char]0xFEFF) } else { '' }
            $r = Add-ManagedHostIfNew -Collection $Collection -Hostname $hnVal -DisplayName $dnVal -ESXiVersion $exVal
            if ($r.Ok) {
                $added++
                if ($r.Entry) {
                    $r.Entry.ErrorMessage = if ($exVal) { "Imported from CSV (ESXi $exVal)." } else { 'Imported from CSV.' }
                }
            }
            elseif ($r.Kind -eq 'Duplicate') { $skipDup++ }
            elseif ($r.Kind -eq 'Empty') { $skipEmpty++ }
        }
        return @{ Added = $added; SkipDup = $skipDup; SkipEmpty = $skipEmpty; Warning = $null; Err = $null }
    }

    return @{ Added = 0; SkipDup = 0; SkipEmpty = 0; Warning = $null; Err = 'Choose a .csv or .txt file.' }
}

function Get-StigRuleDisplayTitle {
    param([string]$FailComments)
    if ([string]::IsNullOrWhiteSpace($FailComments)) { return '(No description)' }
    $t = $FailComments.Trim()
    $take = [Math]::Min(240, $t.Length)
    $seg = $t.Substring(0, $take)
    $dot = $seg.IndexOf('.')
    if ($dot -ge 48) {
        return $t.Substring(0, [Math]::Min($dot + 1, $t.Length)).Trim()
    }
    if ($t.Length -gt 220) {
        return $t.Substring(0, 217).Trim() + '...'
    }
    return $t
}

function Get-StigSeverityFromFailComments {
    param([string]$FailComments)
    if ([string]::IsNullOrWhiteSpace($FailComments)) { return 'CAT2' }
    if ($FailComments -match '(?i)\bCAT\s*I\b') { return 'CAT1' }
    if ($FailComments -match '(?i)\bCAT\s*(III|3)\b') { return 'CAT3' }
    if ($FailComments -match '(?i)\bCAT\s+III\b') { return 'CAT3' }
    return 'CAT2'
}

function Convert-ChecklistSeverityToCat {
    param([string]$ChecklistSeverity)
    if ([string]::IsNullOrWhiteSpace($ChecklistSeverity)) { return 'CAT2' }
    switch ($ChecklistSeverity.Trim().ToLowerInvariant()) {
        'high' { return 'CAT1' }
        'medium' { return 'CAT2' }
        'low' { return 'CAT3' }
        default { return 'CAT2' }
    }
}

function Import-StigRulePackFromPath {
    param(
        [Parameter(Mandatory)][string]$RulePackPath,
        [Parameter(Mandatory)][string]$ESXiVersionLabel,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.ObjectModel.ObservableCollection[EsxiManScanStigUiV3.StigRuleRowViewModel]]$TargetCollection
    )
    if (-not (Test-Path -LiteralPath $RulePackPath)) {
        throw "Rule pack not found: $RulePackPath"
    }
    $rules = [System.Collections.ArrayList]@()
    . $RulePackPath
    $wasSuppressed = [EsxiManScanStigUiV3.StigRuleRowViewModel]::SuppressSelectionCallbacks
    [EsxiManScanStigUiV3.StigRuleRowViewModel]::SuppressSelectionCallbacks = $true
    try {
        foreach ($r in $rules) {
            $fail = [string]$r.FailComments
            $ckProp = $r.PSObject.Properties['Severity']
            $ckSev = if ($null -ne $ckProp -and $null -ne $ckProp.Value) { [string]$ckProp.Value } else { '' }
            $catSev = if (-not [string]::IsNullOrWhiteSpace($ckSev)) {
                Convert-ChecklistSeverityToCat -ChecklistSeverity $ckSev
            }
            else {
                Get-StigSeverityFromFailComments $fail
            }
            $rtProp = $r.PSObject.Properties['RuleTitle']
            $titleText = if ($null -ne $rtProp -and -not [string]::IsNullOrWhiteSpace([string]$rtProp.Value)) {
                ([string]$rtProp.Value).Trim()
            }
            else {
                Get-StigRuleDisplayTitle $fail
            }
            $vm = [EsxiManScanStigUiV3.StigRuleRowViewModel]::new()
            $vm.StigId = [string]$r.STIG_ID
            $vm.VulnId = [string]$r.VULN_ID
            $vm.Severity = $catSev
            $vm.Title = $titleText
            $vm.ESXiVersion = $ESXiVersionLabel
            $vm.RuleDefinition = $r
            $vm.IsSelected = $true
            $TargetCollection.Add($vm)
        }
    }
    finally {
        [EsxiManScanStigUiV3.StigRuleRowViewModel]::SuppressSelectionCallbacks = $wasSuppressed
    }
    Remove-Variable -Name rules -Scope Local -ErrorAction SilentlyContinue
}

function Get-EsxiManScanDataDirectory {
    $d = Join-Path $env:APPDATA 'ESXiManScan'
    if (-not (Test-Path -LiteralPath $d)) {
        $null = New-Item -ItemType Directory -Path $d -Force
    }
    return $d
}

function Get-EsxiManScanHostsJsonPath {
    Join-Path $ScriptRoot 'hosts.json'
}

function Get-EsxiManScanLegacyHostsJsonPath {
    Join-Path (Get-EsxiManScanDataDirectory) 'hosts.json'
}

function Get-EsxiManScanLogsDirectory {
    $d = Join-Path $ScriptRoot 'Logs'
    if (-not (Test-Path -LiteralPath $d)) {
        $null = New-Item -ItemType Directory -Path $d -Force
    }
    return $d
}

function Get-EsxiManScanAppLogsJsonPath {
    Join-Path (Get-EsxiManScanLogsDirectory) 'app-logs.json'
}

function Get-EsxiManScanScanLogsJsonPath {
    Join-Path (Get-EsxiManScanLogsDirectory) 'scan-logs.json'
}

# Previous releases stored a single logs.json under AppData; import once if scan-logs.json is missing locally.
function Get-EsxiManScanLegacyLogsJsonPath {
    Join-Path (Get-EsxiManScanDataDirectory) 'logs.json'
}

function Import-HostEntriesFromJson {
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.ObjectModel.ObservableCollection[PSCustomObject]]$Collection,
        [Parameter(Mandatory)][string]$JsonPath
    )
    if (-not (Test-Path -LiteralPath $JsonPath)) { return }
    try {
        $arr = Get-Content -LiteralPath $JsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -eq $arr) { return }
        $Collection.Clear()
        foreach ($item in @($arr)) {
            if ([string]::IsNullOrWhiteSpace($item.Hostname)) { continue }
            $Collection.Add([pscustomobject]@{
                    Hostname         = [string]$item.Hostname
                    DisplayName      = [string]$item.DisplayName
                    ConnectionStatus = if ($null -ne $item.ConnectionStatus -and -not [string]::IsNullOrWhiteSpace([string]$item.ConnectionStatus)) { [string]$item.ConnectionStatus } else { 'Disconnected' }
                    ESXiVersion      = [string]$item.ESXiVersion
                    ConnectionType   = [string]$item.ConnectionType
                    ErrorMessage     = [string]$item.ErrorMessage
                })
        }
    }
    catch {
        Write-Warning "Could not load hosts from ${JsonPath}: $($_.Exception.Message)"
    }
}

function Save-HostEntriesToJson {
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.ObjectModel.ObservableCollection[PSCustomObject]]$Collection,
        [Parameter(Mandatory)][string]$JsonPath
    )
    $dir = Split-Path -Parent $JsonPath
    if (-not (Test-Path -LiteralPath $dir)) {
        $null = New-Item -ItemType Directory -Path $dir -Force
    }
    $list = foreach ($r in $Collection) {
        [ordered]@{
            Hostname         = $r.Hostname
            DisplayName      = $r.DisplayName
            ConnectionStatus = $r.ConnectionStatus
            ESXiVersion      = $r.ESXiVersion
            ConnectionType   = $r.ConnectionType
            ErrorMessage     = $r.ErrorMessage
        }
    }
    $json = $list | ConvertTo-Json -Depth 6
    if ($null -eq $json -or ([string]::IsNullOrWhiteSpace([string]$json)) -or ([string]$json).Trim() -eq 'null') {
        $json = '[]'
    }
    $json | Set-Content -LiteralPath $JsonPath -Encoding UTF8
}

function Import-LogEntriesFromJson {
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.ObjectModel.ObservableCollection[PSCustomObject]]$Collection,
        [Parameter(Mandatory)][string]$JsonPath
    )
    if (-not (Test-Path -LiteralPath $JsonPath)) { return }
    try {
        $arr = Get-Content -LiteralPath $JsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -eq $arr) { return }
        $Collection.Clear()
        foreach ($item in @($arr)) {
            $Collection.Add([pscustomobject]@{
                    Timestamp = [string]$item.Timestamp
                    Level     = [string]$item.Level
                    Hostname  = [string]$item.Hostname
                    StigId    = [string]$item.StigId
                    Message   = [string]$item.Message
                })
        }
    }
    catch {
        Write-Warning "Could not load logs from ${JsonPath}: $($_.Exception.Message)"
    }
}

function Save-LogEntriesToJson {
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [System.Collections.ObjectModel.ObservableCollection[PSCustomObject]]$Collection,
        [Parameter(Mandatory)][string]$JsonPath
    )
    $dir = Split-Path -Parent $JsonPath
    if (-not (Test-Path -LiteralPath $dir)) {
        $null = New-Item -ItemType Directory -Path $dir -Force
    }
    $list = foreach ($r in $Collection) {
        [ordered]@{
            Timestamp = $r.Timestamp
            Level     = $r.Level
            Hostname  = $r.Hostname
            StigId    = $r.StigId
            Message   = $r.Message
        }
    }
    $json = $list | ConvertTo-Json -Depth 6
    if ($null -eq $json -or ([string]::IsNullOrWhiteSpace([string]$json)) -or ([string]$json).Trim() -eq 'null') {
        $json = '[]'
    }
    $json | Set-Content -LiteralPath $JsonPath -Encoding UTF8
}

$HostsJsonPath       = Get-EsxiManScanHostsJsonPath
$LegacyHostsJsonPath = Get-EsxiManScanLegacyHostsJsonPath
$AppLogsJsonPath     = Get-EsxiManScanAppLogsJsonPath
$ScanLogsJsonPath    = Get-EsxiManScanScanLogsJsonPath
$LegacyLogsJsonPath  = Get-EsxiManScanLegacyLogsJsonPath

# Load main window
$MainWindow = Import-Xaml -Path (Join-Path $ViewsPath 'MainWindow.xaml')

$ContentFrame   = Find-Element $MainWindow 'ContentFrame'
$PageTitle      = Find-Element $MainWindow 'PageTitle'
$PageSubtitle   = Find-Element $MainWindow 'PageSubtitle'
$StatusMessage  = Find-Element $MainWindow 'StatusMessage'
$StatusTime     = Find-Element $MainWindow 'StatusTime'
$ConnectedCount = Find-Element $MainWindow 'ConnectedCount'
$FailedCount    = Find-Element $MainWindow 'FailedCount'
$NavHosts         = Find-Element $MainWindow 'NavHosts'
$NavStigSelection = Find-Element $MainWindow 'NavStigSelection'
$NavScan          = Find-Element $MainWindow 'NavScan'
$NavResults       = Find-Element $MainWindow 'NavResults'
$NavLogs          = Find-Element $MainWindow 'NavLogs'

# Pre-load all views
$Views = @{
    Hosts         = Import-Xaml -Path (Join-Path $ViewsPath 'HostsView.xaml')
    StigSelection = Import-Xaml -Path (Join-Path $ViewsPath 'StigSelectionView.xaml')
    Scan          = Import-Xaml -Path (Join-Path $ViewsPath 'ScanView.xaml')
    Results       = Import-Xaml -Path (Join-Path $ViewsPath 'ResultsView.xaml')
    Logs          = Import-Xaml -Path (Join-Path $ViewsPath 'LogsView.xaml')
}

$PageMeta = @{
    Hosts         = @{ Title = 'Hosts';          Subtitle = 'Manage hosts (persisted to hosts.json next to this script)' }
    StigSelection = @{ Title = 'STIG Selection'; Subtitle = 'Rules from Rules\ESXi80_Rules.ps1 (ESXi 8.0 pack); filter, search, and select for scan' }
    Scan          = @{ Title = 'Scan';            Subtitle = 'Run STIG checks against connected hosts' }
    Results       = @{ Title = 'Results';         Subtitle = 'Review findings from the last scan' }
    Logs          = @{ Title = 'Logs';            Subtitle = 'App and scan logs in .\Logs; hosts in hosts.json beside this script' }
}

function Switch-View {
    param([string]$ViewName)
    $script:EsxiManScanCurrentView = $ViewName
    $ContentFrame.Content  = $Views[$ViewName]
    $PageTitle.Text        = $PageMeta[$ViewName].Title
    $PageSubtitle.Text     = $PageMeta[$ViewName].Subtitle
    $StatusMessage.Text    = "Viewing: $($PageMeta[$ViewName].Title)"
    $StatusTime.Text       = (Get-Date -Format 'HH:mm:ss')

    $allNavButtons = @($NavHosts, $NavStigSelection, $NavScan, $NavResults, $NavLogs)
    foreach ($btn in $allNavButtons) {
        $btn.Background = [System.Windows.Media.Brushes]::Transparent
        $btn.Foreground = Get-EsxiManScanThemeBrush -Key 'BrushSubtext1'
    }

    $activeBtn = switch ($ViewName) {
        'Hosts'         { $NavHosts }
        'StigSelection' { $NavStigSelection }
        'Scan'          { $NavScan }
        'Results'       { $NavResults }
        'Logs'          { $NavLogs }
    }
    if ($activeBtn) {
        $activeBtn.Background = Get-EsxiManScanThemeBrush -Key 'BrushSurface0'
        $activeBtn.Foreground = Get-EsxiManScanThemeBrush -Key 'BrushBlue'
    }
}

$NavClickHandler = {
    param($sender, $e)
    Switch-View -ViewName $sender.Tag
}

$NavHosts.Add_Click($NavClickHandler)
$NavStigSelection.Add_Click($NavClickHandler)
$NavScan.Add_Click($NavClickHandler)
$NavResults.Add_Click($NavClickHandler)
$NavLogs.Add_Click($NavClickHandler)

if (-not $script:EsxiManScanCurrentView) {
    $script:EsxiManScanCurrentView = 'Hosts'
}

$CboTheme = Find-Element $MainWindow 'CboTheme'
if ($CboTheme) {
    $script:EsxiManScanThemeComboReady = $false
    foreach ($it in @($CboTheme.Items)) {
        $ci = $it -as [System.Windows.Controls.ComboBoxItem]
        if ($null -ne $ci -and [string]$ci.Tag -eq $script:EsxiManScanSettings.Theme) {
            $CboTheme.SelectedItem = $ci
            break
        }
    }
    $CboTheme.Add_SelectionChanged({
        if (-not $script:EsxiManScanThemeComboReady) { return }
        $sel = $CboTheme.SelectedItem -as [System.Windows.Controls.ComboBoxItem]
        if ($null -eq $sel) { return }
        $tid = [string]$sel.Tag
        if ([string]::IsNullOrWhiteSpace($tid)) { return }
        if ($tid -notin $script:EsxiManScanValidThemes) { return }
        $script:EsxiManScanSettings.Theme = $tid
        try { Save-EsxiManScanSettings -Settings $script:EsxiManScanSettings }
        catch { }
        try {
            Initialize-EsxiManScanTheme -ThemeId $tid
            $cv = $script:EsxiManScanCurrentView
            if (-not [string]::IsNullOrWhiteSpace($cv)) { Switch-View -ViewName $cv }
        }
        catch {
            if ($StatusMessage) { $StatusMessage.Text = "Theme load failed: $($_.Exception.Message)" }
        }
    })
    $script:EsxiManScanThemeComboReady = $true
}

# Status bar clock
$ClockTimer          = [System.Windows.Threading.DispatcherTimer]::new()
$ClockTimer.Interval = [TimeSpan]::FromSeconds(1)
$ClockTimer.Add_Tick({ $StatusTime.Text = (Get-Date -Format 'HH:mm:ss') })
$ClockTimer.Start()

# ---------- Log data (shared by app events and Logs view) ----------
$AppLogData  = [System.Collections.ObjectModel.ObservableCollection[PSCustomObject]]::new()
$ScanLogData = [System.Collections.ObjectModel.ObservableCollection[PSCustomObject]]::new()
Import-LogEntriesFromJson -Collection $AppLogData -JsonPath $AppLogsJsonPath
Import-LogEntriesFromJson -Collection $ScanLogData -JsonPath $ScanLogsJsonPath
if (-not (Test-Path -LiteralPath $ScanLogsJsonPath) -and (Test-Path -LiteralPath $LegacyLogsJsonPath)) {
    Import-LogEntriesFromJson -Collection $ScanLogData -JsonPath $LegacyLogsJsonPath
    try { Save-LogEntriesToJson -Collection $ScanLogData -JsonPath $ScanLogsJsonPath }
    catch { }
}

function Write-EsxiManScanAppLog {
    param(
        [ValidateSet('INFO', 'WARN', 'ERROR', 'DEBUG')][string]$Level = 'INFO',
        [Parameter(Mandatory)][string]$Message,
        [string]$Hostname = '',
        [string]$StigId = ''
    )
    $AppLogData.Add([pscustomobject]@{
            Timestamp = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff')
            Level     = $Level
            Hostname  = $Hostname
            StigId    = $StigId
            Message   = $Message
        })
}

# ---------- Hosts view ----------
$HostEntries = [System.Collections.ObjectModel.ObservableCollection[PSCustomObject]]::new()
if (-not (Test-Path -LiteralPath $HostsJsonPath) -and (Test-Path -LiteralPath $LegacyHostsJsonPath)) {
    Import-HostEntriesFromJson -Collection $HostEntries -JsonPath $LegacyHostsJsonPath
    try {
        Save-HostEntriesToJson -Collection $HostEntries -JsonPath $HostsJsonPath
        Write-EsxiManScanAppLog -Level INFO -Message "Migrated host list from AppData to ${HostsJsonPath}."
    }
    catch {
        Write-EsxiManScanAppLog -Level ERROR -Message "Host migration save failed: $($_.Exception.Message)"
    }
}
else {
    Import-HostEntriesFromJson -Collection $HostEntries -JsonPath $HostsJsonPath
}

$HostsView         = $Views['Hosts']
$TxtHostname       = Find-Element $HostsView 'TxtHostname'
$TxtDisplayName    = Find-Element $HostsView 'TxtDisplayName'
$TxtEsxiVersion    = Find-Element $HostsView 'TxtEsxiVersion'
$BtnAddHost        = Find-Element $HostsView 'BtnAddHost'
$BtnImportHosts    = Find-Element $HostsView 'BtnImportHosts'
$BtnRemoveSelected = Find-Element $HostsView 'BtnRemoveSelected'

$HostGrid = Find-Element $HostsView 'HostGrid'
if ($HostGrid) {
    $HostGrid.ItemsSource = $HostEntries
}

$BtnAddHost.Add_Click({
    $hn = $TxtHostname.Text.Trim()
    $dn = $TxtDisplayName.Text.Trim()
    $ex = if ($TxtEsxiVersion) { $TxtEsxiVersion.Text.Trim() } else { '' }
    $r = Add-ManagedHostIfNew -Collection $HostEntries -Hostname $TxtHostname.Text -DisplayName $dn -ESXiVersion $ex
    if (-not $r.Ok) {
        if ($r.Kind -eq 'Empty') {
            if ($StatusMessage) { $StatusMessage.Text = 'Enter a hostname or IP to add a host.' }
            Write-EsxiManScanAppLog -Level DEBUG -Message 'Add host skipped: empty hostname.'
        }
        elseif ($r.Kind -eq 'Duplicate') {
            if ($StatusMessage) { $StatusMessage.Text = "That host is already in the list: $hn" }
            Write-EsxiManScanAppLog -Level WARN -Message 'Add host skipped: duplicate.' -Hostname $hn
        }
        return
    }
    $msgParts = @("Host added to the list")
    if ($ex) { $msgParts += "ESXi $ex" }
    if ($dn) { $msgParts += "display name `"$dn`"" }
    $rowMsg = ($msgParts -join '; ') + '.'
    if ($r.Entry) { $r.Entry.ErrorMessage = $rowMsg }

    $TxtHostname.Clear()
    $TxtDisplayName.Clear()
    if ($TxtEsxiVersion) { $TxtEsxiVersion.Clear() }

    $statusParts = @("Added host $hn")
    if ($ex) { $statusParts += "ESXi $ex" }
    if ($StatusMessage) { $StatusMessage.Text = ($statusParts -join ' · ') }

    $logMsg = if ($ex -and $dn) { "Host added: $hn (ESXi $ex, display name: $dn)." }
    elseif ($ex) { "Host added: $hn (ESXi $ex)." }
    elseif ($dn) { "Host added: $hn (display name: $dn)." }
    else { "Host added: $hn." }
    Write-EsxiManScanAppLog -Level INFO -Message $logMsg -Hostname $hn
    try {
        Save-HostEntriesToJson -Collection $HostEntries -JsonPath $HostsJsonPath
    }
    catch {
        if ($StatusMessage) { $StatusMessage.Text = "Added host but could not save hosts.json: $($_.Exception.Message)" }
        Write-EsxiManScanAppLog -Level ERROR -Message "Save hosts.json failed after add: $($_.Exception.Message)" -Hostname $hn
    }
})

$BtnImportHosts.Add_Click({
    $dlg = [Microsoft.Win32.OpenFileDialog]::new()
    $dlg.Filter = 'CSV and text|*.csv;*.txt|CSV (*.csv)|*.csv|Text (*.txt)|*.txt'
    $dlg.Title = 'Import hosts'
    if (-not $dlg.ShowDialog()) { return }
    $importPath = $dlg.FileName
    Write-EsxiManScanAppLog -Level INFO -Message "Host import started: $importPath"
    try {
        $result = Import-ManagedHostsFromPath -Path $importPath -Collection $HostEntries
        if ($result.Err) {
            if ($StatusMessage) { $StatusMessage.Text = $result.Err }
            Write-EsxiManScanAppLog -Level WARN -Message "Host import finished with error: $($result.Err) Path: $importPath"
            return
        }
        $msgParts = @("Imported $($result.Added) host(s)")
        if ($result.SkipDup -gt 0) { $msgParts += "$($result.SkipDup) duplicate(s) skipped" }
        if ($result.SkipEmpty -gt 0) { $msgParts += "$($result.SkipEmpty) empty row(s) skipped" }
        if ($result.Warning) { $msgParts += $result.Warning }
        if ($StatusMessage) { $StatusMessage.Text = ($msgParts -join ' · ') }
        if ($HostGrid) {
            $HostGrid.ItemsSource = $HostEntries
            $HostGrid.Items.Refresh()
        }
        Save-HostEntriesToJson -Collection $HostEntries -JsonPath $HostsJsonPath
        Write-EsxiManScanAppLog -Level INFO -Message ("Host import completed from {0} — {1}" -f $importPath, ($msgParts -join ' · '))
    }
    catch {
        if ($StatusMessage) { $StatusMessage.Text = "Import failed: $($_.Exception.Message)" }
        Write-EsxiManScanAppLog -Level ERROR -Message "Host import failed: $($_.Exception.Message)"
    }
})

$BtnRemoveSelected.Add_Click({
    $sel = $HostGrid.SelectedItem
    if ($null -eq $sel) {
        if ($StatusMessage) { $StatusMessage.Text = 'Select a host in the grid, then click Remove.' }
        Write-EsxiManScanAppLog -Level DEBUG -Message 'Remove host skipped: no row selected.'
        return
    }
    $removedName = $sel.Hostname
    [void]$HostEntries.Remove($sel)
    if ($StatusMessage) { $StatusMessage.Text = "Removed host: $removedName" }
    Write-EsxiManScanAppLog -Level INFO -Message "Host removed: $removedName." -Hostname $removedName
    try {
        Save-HostEntriesToJson -Collection $HostEntries -JsonPath $HostsJsonPath
    }
    catch {
        if ($StatusMessage) { $StatusMessage.Text = "Removed host but could not save hosts.json: $($_.Exception.Message)" }
        Write-EsxiManScanAppLog -Level ERROR -Message "Save hosts.json failed after remove: $($_.Exception.Message)" -Hostname $removedName
    }
})

# ---------- STIG Selection (Rules folder) ----------
$StigView    = $Views['StigSelection']
$StigRuleRows = [System.Collections.ObjectModel.ObservableCollection[EsxiManScanStigUiV3.StigRuleRowViewModel]]::new()
$StigRulesPath = Join-Path $ScriptRoot 'Rules\ESXi80_Rules.ps1'
try {
    Import-StigRulePackFromPath -RulePackPath $StigRulesPath -ESXiVersionLabel '8.0' -TargetCollection $StigRuleRows
    Write-EsxiManScanAppLog -Level INFO -Message "Loaded $($StigRuleRows.Count) STIG rules from Rules\ESXi80_Rules.ps1."
}
catch {
    Write-EsxiManScanAppLog -Level ERROR -Message "STIG rule load failed: $($_.Exception.Message)"
    if ($StatusMessage) { $StatusMessage.Text = "Could not load STIG rules: $($_.Exception.Message)" }
}

$RuleGrid         = Find-Element $StigView 'RuleGrid'
$TxtSelectedCount = Find-Element $StigView 'TxtSelectedCount'
$TxtTotalCount    = Find-Element $StigView 'TxtTotalCount'
$TxtSearch        = Find-Element $StigView 'TxtSearch'
$ChkESXi9         = Find-Element $StigView 'ChkESXi9'
$ChkESXi8         = Find-Element $StigView 'ChkESXi8'
$ChkESXi7         = Find-Element $StigView 'ChkESXi7'
$ChkCat1          = Find-Element $StigView 'ChkCat1'
$ChkCat2          = Find-Element $StigView 'ChkCat2'
$ChkCat3          = Find-Element $StigView 'ChkCat3'
$BtnSelectAll     = Find-Element $StigView 'BtnSelectAll'
$BtnDeselectAll   = Find-Element $StigView 'BtnDeselectAll'

function Update-StigSelectionFooterCount {
    $view = [System.Windows.Data.CollectionViewSource]::GetDefaultView($StigRuleRows)
    $visible = @($view).Count
    $selInView = 0
    foreach ($x in $view) {
        if ($null -ne $x -and $x.IsSelected) { $selInView++ }
    }
    if ($TxtSelectedCount) { $TxtSelectedCount.Text = "$selInView rules selected" }
    if ($TxtTotalCount) {
        if ($StigRuleRows.Count -eq 0) {
            $TxtTotalCount.Text = '0 loaded'
        }
        else {
            $TxtTotalCount.Text = "$visible of $($StigRuleRows.Count) shown"
        }
    }
}

function Update-StigRuleGridFilter {
    $view = [System.Windows.Data.CollectionViewSource]::GetDefaultView($StigRuleRows)
    if (-not $view) { return }
    # Predicate must read filter UI when invoked (not capture locals from this function).
    $view.Filter = [System.Predicate[object]]{
        param([object]$item)
        if ($null -eq $item) { return $false }
        $want9 = ($ChkESXi9 -and $ChkESXi9.IsChecked -eq $true)
        $want8 = ($ChkESXi8 -and $ChkESXi8.IsChecked -eq $true)
        $want7 = ($ChkESXi7 -and $ChkESXi7.IsChecked -eq $true)
        $wantCat1 = ($ChkCat1 -and $ChkCat1.IsChecked -eq $true)
        $wantCat2 = ($ChkCat2 -and $ChkCat2.IsChecked -eq $true)
        $wantCat3 = ($ChkCat3 -and $ChkCat3.IsChecked -eq $true)
        $search = if ($TxtSearch) { $TxtSearch.Text.Trim() } else { '' }

        $anyEsxi = $want9 -or $want8 -or $want7
        if ($anyEsxi) {
            $ver = [string]$item.ESXiVersion
            $matchEsxi = ($want9 -and $ver -eq '9.0') -or ($want8 -and $ver -eq '8.0') -or ($want7 -and $ver -eq '7.0')
            if (-not $matchEsxi) { return $false }
        }
        $anySev = $wantCat1 -or $wantCat2 -or $wantCat3
        if ($anySev) {
            $sev = [string]$item.Severity
            $matchSev = ($wantCat1 -and $sev -eq 'CAT1') -or ($wantCat2 -and $sev -eq 'CAT2') -or ($wantCat3 -and $sev -eq 'CAT3')
            if (-not $matchSev) { return $false }
        }
        if ($search.Length -gt 0) {
            $hay = [string]$item.StigId + [string]$item.VulnId + [string]$item.Title
            if ($hay.IndexOf($search, [StringComparison]::OrdinalIgnoreCase) -lt 0) { return $false }
        }
        return $true
    }
    $null = $view.Refresh()
    Update-StigSelectionFooterCount
}

$StigSearchDebounce = [System.Windows.Threading.DispatcherTimer]::new()
$StigSearchDebounce.Interval = [TimeSpan]::FromMilliseconds(350)
$StigSearchDebounce.Add_Tick({
    $StigSearchDebounce.Stop()
    Update-StigRuleGridFilter
})

if ($RuleGrid) {
    $RuleGrid.ItemsSource = $StigRuleRows
    [EsxiManScanStigUiV3.StigRuleRowViewModel]::NotifySelectionDirty = [action]{
        if ($RuleGrid -and $RuleGrid.Dispatcher) {
            $null = $RuleGrid.Dispatcher.BeginInvoke(
                [action] { Update-StigSelectionFooterCount },
                [System.Windows.Threading.DispatcherPriority]::DataBind)
        }
    }
}

$filterTick = { Update-StigRuleGridFilter }
foreach ($c in @($ChkESXi9, $ChkESXi8, $ChkESXi7, $ChkCat1, $ChkCat2, $ChkCat3)) {
    if ($c) {
        $c.Add_Checked($filterTick)
        $c.Add_Unchecked($filterTick)
    }
}
if ($TxtSearch) {
    $TxtSearch.Add_TextChanged({
        $StigSearchDebounce.Stop()
        $StigSearchDebounce.Start()
    })
}
if ($BtnSelectAll) {
    $BtnSelectAll.Add_Click({
        $view = [System.Windows.Data.CollectionViewSource]::GetDefaultView($StigRuleRows)
        [EsxiManScanStigUiV3.StigRuleRowViewModel]::SuppressSelectionCallbacks = $true
        try {
            foreach ($row in @($view)) {
                $row.IsSelected = $true
            }
        }
        finally {
            [EsxiManScanStigUiV3.StigRuleRowViewModel]::SuppressSelectionCallbacks = $false
        }
        if ($RuleGrid) { $RuleGrid.Items.Refresh() }
        Update-StigSelectionFooterCount
    })
}
if ($BtnDeselectAll) {
    $BtnDeselectAll.Add_Click({
        [EsxiManScanStigUiV3.StigRuleRowViewModel]::SuppressSelectionCallbacks = $true
        try {
            foreach ($row in $StigRuleRows) {
                $row.IsSelected = $false
            }
        }
        finally {
            [EsxiManScanStigUiV3.StigRuleRowViewModel]::SuppressSelectionCallbacks = $false
        }
        if ($RuleGrid) { $RuleGrid.Items.Refresh() }
        Update-StigSelectionFooterCount
    })
}

Update-StigRuleGridFilter

$NavStigSelection.Add_Click({ Update-StigSelectionFooterCount })

# ---------- Scan view sample data ----------
$ScanView   = $Views['Scan']
$SampleLogs = [System.Collections.ObjectModel.ObservableCollection[PSCustomObject]]::new()
@(
    [PSCustomObject]@{ Timestamp='10:24:01'; Level='INFO';  Hostname='esxi-host-01'; StigId='';               Message='Scan started - 10 rules selected across 1 host' }
    [PSCustomObject]@{ Timestamp='10:24:02'; Level='INFO';  Hostname='esxi-host-01'; StigId='VCFE-9X-000014'; Message='Checking TLS enforcement...' }
    [PSCustomObject]@{ Timestamp='10:24:03'; Level='PASS';  Hostname='esxi-host-01'; StigId='VCFE-9X-000014'; Message='TLS 1.2 enforced - PASS' }
    [PSCustomObject]@{ Timestamp='10:24:04'; Level='INFO';  Hostname='esxi-host-01'; StigId='VCFE-9X-000042'; Message='Checking password max age...' }
    [PSCustomObject]@{ Timestamp='10:24:05'; Level='FAIL';  Hostname='esxi-host-01'; StigId='VCFE-9X-000042'; Message='Password max age not configured - OPEN' }
    [PSCustomObject]@{ Timestamp='10:24:06'; Level='PASS';  Hostname='esxi-host-01'; StigId='VCFE-9X-000046'; Message='MOB disabled - PASS' }
    [PSCustomObject]@{ Timestamp='10:24:07'; Level='WARN';  Hostname='esxi-host-01'; StigId='VCFE-9X-000229'; Message='No TPM found - downgrading to CAT III' }
    [PSCustomObject]@{ Timestamp='10:24:08'; Level='INFO';  Hostname='esxi-host-01'; StigId='VCFE-9X-000230'; Message='No syslog targets configured - Not Applicable' }
    [PSCustomObject]@{ Timestamp='10:24:09'; Level='ERROR'; Hostname='esxi-host-01'; StigId='VCFE-9X-000096'; Message='esxcli command failed: session expired' }
) | ForEach-Object { $SampleLogs.Add($_) }

$LiveLogList = Find-Element $ScanView 'LiveLogList'
if ($LiveLogList) { $LiveLogList.ItemsSource = $SampleLogs }

$SampleHostProgress = [System.Collections.ObjectModel.ObservableCollection[PSCustomObject]]::new()
@(
    [PSCustomObject]@{ Hostname='esxi-host-01.lab.local'; Progress=80; CurrentRule='VCFE-9X-000240'; ScanStatus='Running'; StatusText='Running...' }
    [PSCustomObject]@{ Hostname='esxi-host-02.lab.local'; Progress=0;  CurrentRule='';               ScanStatus='Waiting'; StatusText='Waiting'    }
) | ForEach-Object { $SampleHostProgress.Add($_) }

$HostProgressList = Find-Element $ScanView 'HostProgressList'
if ($HostProgressList) { $HostProgressList.ItemsSource = $SampleHostProgress }

@{ CountTotal='10'; CountPass='3'; CountFail='1'; CountNA='1'; CountError='1' }.GetEnumerator() | ForEach-Object {
    $el = Find-Element $ScanView $_.Key
    if ($el) { $el.Text = $_.Value }
}
$prog = Find-Element $ScanView 'OverallProgress'
$pct  = Find-Element $ScanView 'TxtProgressPct'
if ($prog) { $prog.Value = 80 }
if ($pct)  { $pct.Text   = '80%' }

# ---------- Results view sample data ----------
$ResultsView   = $Views['Results']
$SampleResults = [System.Collections.ObjectModel.ObservableCollection[PSCustomObject]]::new()
@(
    [PSCustomObject]@{ Status='Pass';          StigId='VCFE-9X-000014'; Severity='CAT1'; Title='ESXi host must enforce TLS 1.2 or higher';                   Duration='0.4s'; Comments='TLS profile correctly set.';           OverrideText='' }
    [PSCustomObject]@{ Status='Open';          StigId='VCFE-9X-000042'; Severity='CAT2'; Title='ESXi host must set password maximum age';                     Duration='0.3s'; Comments='Password max age not configured.';     OverrideText='' }
    [PSCustomObject]@{ Status='Pass';          StigId='VCFE-9X-000046'; Severity='CAT2'; Title='ESXi host must disable Managed Object Browser';               Duration='0.2s'; Comments='MOB disabled.';                        OverrideText='' }
    [PSCustomObject]@{ Status='Open';          StigId='VCFE-9X-000096'; Severity='CAT1'; Title='ESXi host must disable SSH TCP forwarding';                   Duration='0.5s'; Comments='allowtcpforwarding is set to yes.';    OverrideText='' }
    [PSCustomObject]@{ Status='Pass';          StigId='VCFE-9X-000108'; Severity='CAT2'; Title='ESXi host must set account unlock timeout';                   Duration='0.3s'; Comments='Unlock timeout set to 900.';           OverrideText='' }
    [PSCustomObject]@{ Status='NotApplicable'; StigId='VCFE-9X-000229'; Severity='CAT2'; Title='ESXi host must enforce ExecInstalledOnly';                    Duration='0.6s'; Comments='ExecInstalledOnly enabled, no TPM.';   OverrideText='No TPM present. Downgraded to CAT III.' }
    [PSCustomObject]@{ Status='NotApplicable'; StigId='VCFE-9X-000230'; Severity='CAT2'; Title='ESXi host must verify SSL syslog endpoint x509 certificates'; Duration='0.2s'; Comments='No syslog targets configured.';        OverrideText='No SSL syslog targets. Rule not applicable.' }
    [PSCustomObject]@{ Status='Error';         StigId='VCFE-9X-000240'; Severity='CAT2'; Title='ESXi host must disable esxAdminsGroupAutoAdd';                Duration='1.2s'; Comments='esxcli session expired during check.'; OverrideText='' }
) | ForEach-Object { $SampleResults.Add($_) }

$ResultsGrid = Find-Element $ResultsView 'ResultsGrid'
if ($ResultsGrid) {
    $ResultsGrid.ItemsSource = $SampleResults
    $ResultsGrid.Add_SelectionChanged({
        $selected = $ResultsGrid.SelectedItem
        if ($selected) {
            $el = Find-Element $ResultsView 'DetailStigId';   if ($el) { $el.Text = $selected.StigId }
            $el = Find-Element $ResultsView 'DetailTitle';    if ($el) { $el.Text = $selected.Title }
            $el = Find-Element $ResultsView 'DetailComments'; if ($el) { $el.Text = $selected.Comments }
            $el = Find-Element $ResultsView 'DetailOverride'; if ($el) { $el.Text = if ($selected.OverrideText) { $selected.OverrideText } else { 'No override.' } }
        }
    })
}

# ---------- Logs view (app-logs.json + scan-logs.json) ----------
$LogsView = $Views['Logs']

$CboLogSource = Find-Element $LogsView 'CboLogSource'
$LogViewer    = Find-Element $LogsView 'LogViewer'
$logPath      = Find-Element $LogsView 'TxtLogFilePath'

function Update-LogsViewForSelectedSource {
    if (-not $LogViewer) { return }
    $useApp = $true
    if ($CboLogSource -and $CboLogSource.SelectedIndex -gt 0) { $useApp = $false }
    if ($useApp) {
        $LogViewer.ItemsSource = $AppLogData
        if ($logPath) { $logPath.Text = $AppLogsJsonPath }
    }
    else {
        $LogViewer.ItemsSource = $ScanLogData
        if ($logPath) { $logPath.Text = $ScanLogsJsonPath }
    }
}

Update-LogsViewForSelectedSource
if ($CboLogSource) {
    $CboLogSource.Add_SelectionChanged({ Update-LogsViewForSelectedSource })
}

$BtnClearLogs     = Find-Element $LogsView 'BtnClearLogs'
$BtnOpenLogFolder = Find-Element $LogsView 'BtnOpenLogFolder'
if ($BtnClearLogs) {
    $BtnClearLogs.Add_Click({
        $useApp = $true
        if ($CboLogSource -and $CboLogSource.SelectedIndex -gt 0) { $useApp = $false }
        $fileName = if ($useApp) { 'app-logs.json' } else { 'scan-logs.json' }
        $confirm = [System.Windows.MessageBox]::Show(
            "Clear all entries from the current list and overwrite ${fileName}?",
            'ESXiManScan',
            [System.Windows.MessageBoxButton]::OKCancel,
            [System.Windows.MessageBoxImage]::Warning)
        if ($confirm -ne [System.Windows.MessageBoxResult]::OK) { return }
        if ($useApp) {
            $AppLogData.Clear()
            try {
                Save-LogEntriesToJson -Collection $AppLogData -JsonPath $AppLogsJsonPath
                if ($StatusMessage) { $StatusMessage.Text = 'App logs cleared.' }
            }
            catch {
                if ($StatusMessage) { $StatusMessage.Text = "Could not save app-logs.json: $($_.Exception.Message)" }
            }
        }
        else {
            $ScanLogData.Clear()
            try {
                Save-LogEntriesToJson -Collection $ScanLogData -JsonPath $ScanLogsJsonPath
                if ($StatusMessage) { $StatusMessage.Text = 'Scan logs cleared.' }
            }
            catch {
                if ($StatusMessage) { $StatusMessage.Text = "Could not save scan-logs.json: $($_.Exception.Message)" }
            }
        }
    })
}
if ($BtnOpenLogFolder) {
    $BtnOpenLogFolder.Add_Click({
        $folder = Get-EsxiManScanLogsDirectory
        Start-Process explorer.exe -ArgumentList $folder
    })
}

$MainWindow.Add_Loaded({
    Write-EsxiManScanAppLog -Level INFO -Message 'Application window opened.'
})

$MainWindow.Add_Closing({
    try { Write-EsxiManScanAppLog -Level INFO -Message 'Application window closing.' }
    catch { }
    try { Save-HostEntriesToJson -Collection $HostEntries -JsonPath $HostsJsonPath }
    catch { }
    try { Save-LogEntriesToJson -Collection $AppLogData -JsonPath $AppLogsJsonPath }
    catch { }
    try { Save-LogEntriesToJson -Collection $ScanLogData -JsonPath $ScanLogsJsonPath }
    catch { }
})

# ---------- Launch ----------
Switch-View -ViewName 'Hosts'
$MainWindow.ShowDialog() | Out-Null
$ClockTimer.Stop()
