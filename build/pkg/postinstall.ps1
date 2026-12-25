# Crypt postinstall script
# Version: {{VERSION}}

$installPath = 'C:\Program Files\Crypt'
$configDir = 'C:\ProgramData\ManagedEncryption'
$configFile = Join-Path $configDir 'config.yaml'

Write-Host "Crypt {{VERSION}} - Post-installation" -ForegroundColor Cyan

# Add to system PATH
$currentPath = [Environment]::GetEnvironmentVariable('PATH', 'Machine')
if ($currentPath -notlike "*$installPath*") {
    $newPath = "$currentPath;$installPath"
    [Environment]::SetEnvironmentVariable('PATH', $newPath, 'Machine')
    Write-Host "Added $installPath to system PATH" -ForegroundColor Green
} else {
    Write-Host "PATH already configured" -ForegroundColor Cyan
}

# Create the data directory and lock it to administrators. The escrow task runs as
# SYSTEM and reads config.yaml and its state files from here, and a folder created
# under ProgramData would otherwise let any user add files to it.
if (-not (Test-Path $configDir)) {
    New-Item -ItemType Directory -Path $configDir -Force | Out-Null
    Write-Host "Created config directory: $configDir" -ForegroundColor Green
}

$dirItem = Get-Item -LiteralPath $configDir -Force
if ($dirItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    # A link in place of the folder would send every read and write somewhere else.
    $dirItem.Delete()
    New-Item -ItemType Directory -Path $configDir -Force | Out-Null
    Write-Host "Replaced $configDir`: it was a link" -ForegroundColor Yellow
}

$trustedOwners = @(
    'S-1-5-18',
    'S-1-5-32-544',
    'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
)

# Direct members of the local Administrators group. Membership through a nested group
# (an Entra ID role, a domain group) cannot be resolved here, and the lookup itself can
# fail on such members; either way those owners count as unresolved.
$adminMembers = @()
try {
    $adminMembers = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.SID.Value })
} catch { }

# Locked: not inherited, owned by an administrator, and no one else may create, delete,
# change or re-permission anything in it.
# -Strict also counts inherit-only, CREATOR OWNER and OWNER RIGHTS entries, for a folder
# whose permissions what is in it takes on.
function Test-Locked([string]$Path, [switch]$Strict) {
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl.AreAccessRulesProtected) { return $false }
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($trustedOwners -notcontains $owner -and $adminMembers -notcontains $owner) { return $false }
    # WriteData, AppendData, DeleteSubdirectoriesAndFiles, Delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE
    $writeMask = [long](0x2 -bor 0x4 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000)
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        if (-not $Strict -and ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        $sid = $rule.IdentityReference.Value
        if ($trustedOwners -contains $sid -or $adminMembers -contains $sid) { continue }
        if (-not $Strict -and $sid -in 'S-1-3-0', 'S-1-3-4') { continue }
        if (([long][int]$rule.FileSystemRights -band 0xFFFFFFFFL) -band $writeMask) { return $false }
    }
    return $true
}

# Whether this is the folder's first lockdown decides what happens to files an
# unresolved account owns: before it, any user could have created them.
$wasLocked = Test-Locked $configDir -Strict

# SYSTEM and Administrators full control, Users read, inheritance from ProgramData off.
# The whole list is replaced, so no entry another account was given survives.
try {
    $folderAcl = New-Object Security.AccessControl.DirectorySecurity
    $folderAcl.SetAccessRuleProtection($true, $false)
    foreach ($grant in @(('S-1-5-18', 'FullControl'), ('S-1-5-32-544', 'FullControl'), ('S-1-5-32-545', 'ReadAndExecute'))) {
        $folderAcl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object Security.Principal.SecurityIdentifier $grant[0]), $grant[1],
            'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    Set-Acl -LiteralPath $configDir -AclObject $folderAcl -ErrorAction Stop
} catch {
    Write-Host "Could not set permissions on $configDir`: $_" -ForegroundColor Red
    exit 1
}
& icacls.exe $configDir /setowner '*S-1-5-32-544' /Q | Out-Null

# Below it: links are removed, never followed. An entry an individual account owns gets
# Administrators as its owner when the folder was already locked, when the owner is a
# known administrator, or when it is a log. On the first lockdown, anything else may have
# come from a standard user: it is moved to quarantine\<timestamp>, never deleted.
$rootFull = (Get-Item -LiteralPath $configDir -Force).FullName
$logsDir = Join-Path $rootFull 'logs'
$quarantineRoot = Join-Path $rootFull 'quarantine'
$quarantine = Join-Path $quarantineRoot (Get-Date -Format 'yyyyMMdd-HHmmss')

function Remove-Links([IO.DirectoryInfo]$Directory) {
    foreach ($item in $Directory.GetFileSystemInfos()) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            $item.Delete()
            Write-Host "Removed $($item.FullName): a link" -ForegroundColor Yellow
        } elseif ($item -is [IO.DirectoryInfo]) {
            Remove-Links $item
        }
    }
}

function Protect-Entries([IO.DirectoryInfo]$Directory) {
    foreach ($item in $Directory.GetFileSystemInfos()) {
        if ($item.FullName -eq $quarantineRoot) { continue }
        try {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                $item.Delete()
                Write-Host "Removed $($item.FullName): a link" -ForegroundColor Yellow
                continue
            }
            $owner = (Get-Acl -LiteralPath $item.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value
            $underLogs = $item.FullName -eq $logsDir -or $item.FullName -like "$logsDir\*"
            if ($trustedOwners -contains $owner) {
                if ($item -is [IO.DirectoryInfo]) { Protect-Entries $item }
            } elseif ($underLogs -or $wasLocked -or $adminMembers -contains $owner) {
                & icacls.exe $item.FullName /setowner '*S-1-5-32-544' /Q | Out-Null
                Write-Host "Set the owner of $($item.FullName) to Administrators (was $owner)" -ForegroundColor Yellow
                if ($item -is [IO.DirectoryInfo]) { Protect-Entries $item }
            } else {
                if ($item -is [IO.DirectoryInfo]) { Remove-Links $item }
                $target = Join-Path $quarantine $item.FullName.Substring($rootFull.Length).TrimStart('\')
                New-Item -ItemType Directory -Path (Split-Path $target) -Force | Out-Null
                Move-Item -LiteralPath $item.FullName -Destination $target
                Write-Host "Quarantined $($item.FullName) to $target`: it predates the lockdown and its owner ($owner) is not a known administrator" -ForegroundColor Yellow
            }
        } catch {
            Write-Host "Could not check $($item.FullName): $_" -ForegroundColor Yellow
        }
    }
}
Protect-Entries (Get-Item -LiteralPath $configDir -Force)

# Children inherit the folder's ACL, which lets Users read. Permissions an administrator
# set in an already locked folder are kept when no one else can change what they cover.
# Replacing permissions never widens read access: the folder's ACL is inherited again only
# by what already inherited or was readable by every user. Anything else, and any client
# certificate key, is restricted to SYSTEM and Administrators.
function Test-KeyFile([IO.FileSystemInfo]$Item) {
    $Item -is [IO.FileInfo] -and $Item.Extension -in '.pfx', '.p12', '.pem', '.key'
}

# For a folder, whether every user can read what it holds.
function Test-EveryUserCanRead([string]$Path) {
    $isFolder = (Get-Item -LiteralPath $Path -Force).PSIsContainer
    # ReadData, GENERIC_ALL, GENERIC_READ
    $readMask = [long](0x1 -bor 0x10000000 -bor 0x80000000L)
    foreach ($rule in (Get-Acl -LiteralPath $Path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -ne 'Allow') { continue }
        # Everyone, Authenticated Users, Interactive, Users
        if ($rule.IdentityReference.Value -notin 'S-1-1-0', 'S-1-5-11', 'S-1-5-4', 'S-1-5-32-545') { continue }
        # ContainerInherit and ObjectInherit
        if ($isFolder -and ([int]$rule.InheritanceFlags -band 3) -ne 3) { continue }
        if (([long][int]$rule.FileSystemRights -band 0xFFFFFFFFL) -band $readMask) { return $true }
    }
    return $false
}

# Owner and permissions are applied together, so nothing is readable in between.
function Protect-Entry([IO.FileSystemInfo]$Item) {
    if ($Item -is [IO.DirectoryInfo]) {
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $inherit = 'ContainerInherit, ObjectInherit'
    } else {
        $acl = New-Object Security.AccessControl.FileSecurity
        $inherit = 'None'
    }
    $acl.SetOwner((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'))
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', $inherit, 'None', 'Allow')))
    }
    Set-Acl -LiteralPath $Item.FullName -AclObject $acl -ErrorAction Stop
}

function Set-ChildAccess([IO.DirectoryInfo]$Directory) {
    foreach ($item in $Directory.GetFileSystemInfos()) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
        try {
            $keep = $wasLocked -and (Test-Locked $item.FullName -Strict:($item -is [IO.DirectoryInfo]))
            $key = Test-KeyFile $item
            if (-not $keep -or ($key -and (Test-EveryUserCanRead $item.FullName))) {
                $locked = (Get-Acl -LiteralPath $item.FullName).AreAccessRulesProtected
                if ($key -or ($locked -and -not (Test-EveryUserCanRead $item.FullName))) {
                    Protect-Entry $item
                    Write-Host "Restricted $($item.FullName) to SYSTEM and Administrators" -ForegroundColor Yellow
                } else {
                    & icacls.exe $item.FullName /reset /Q | Out-Null
                }
            }
        } catch {
            Write-Host "Could not set permissions on $($item.FullName): $_" -ForegroundColor Yellow
        }
        if ($item -is [IO.DirectoryInfo]) { Set-ChildAccess $item }
    }
}
Set-ChildAccess (Get-Item -LiteralPath $configDir -Force)
Write-Host "Secured $configDir" -ForegroundColor Green

# Create logs directory
if (-not (Test-Path $logsDir)) {
    New-Item -ItemType Directory -Path $logsDir -Force | Out-Null
}

# A server URL handed over in the machine environment goes into the machine settings
# key, which only administrators can write. Policy still overrides it.
$settingsKey = 'HKLM:\SOFTWARE\Crypt\ManagedEncryption\Settings'
$serverUrl = [Environment]::GetEnvironmentVariable('CRYPT_ESCROW_SERVER_URL', 'Machine')
if ($serverUrl) {
    if (-not (Test-Path $settingsKey)) {
        New-Item -Path $settingsKey -Force | Out-Null
    }
    if (-not (Get-ItemProperty -Path $settingsKey -Name 'ServerUrl' -ErrorAction SilentlyContinue)) {
        New-ItemProperty -Path $settingsKey -Name 'ServerUrl' -Value $serverUrl -PropertyType String -Force | Out-Null
        Write-Host "Configured Crypt server: $serverUrl" -ForegroundColor Green
    }
}

# Credentials live in a registry key only SYSTEM and Administrators can read. If its
# ACL cannot be set, the install fails rather than leave a credential readable.
$secretsPath = 'SOFTWARE\Crypt\ManagedEncryption\Secrets'
$trustedSids = @('S-1-5-18', 'S-1-5-32-544')
try {
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    $secretsKey = $hklm.CreateSubKey($secretsPath, $true)
    $acl = New-Object System.Security.AccessControl.RegistrySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $trustedSids) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule(
            (New-Object System.Security.Principal.SecurityIdentifier $sid),
            'FullControl', 'ContainerInherit', 'None', 'Allow')))
    }
    $secretsKey.SetAccessControl($acl)
    $applied = $secretsKey.GetAccessControl()
    $others = $applied.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.AccessControlType -eq 'Allow' -and $trustedSids -notcontains $_.IdentityReference.Value }
    if (-not $applied.AreAccessRulesProtected -or $others) {
        throw 'other accounts can still read it'
    }
    $secretsKey.Dispose()
    Write-Host "Secured HKLM\$secretsPath" -ForegroundColor Green
} catch {
    Write-Host "Could not protect HKLM\$secretsPath`: $_" -ForegroundColor Red
    exit 1
}

# Start Menu shortcut for every user, for the app installed beside checkin.exe
$appExe = Join-Path $installPath 'Managed Encryption Escrow.exe'
if (Test-Path $appExe) {
    try {
        $shortcutPath = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Managed Encryption Escrow.lnk'
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut($shortcutPath)
        $shortcut.TargetPath = $appExe
        $shortcut.WorkingDirectory = $installPath
        $shortcut.IconLocation = "$appExe,0"
        $shortcut.Description = 'BitLocker recovery key escrow settings, runs and logs'
        $shortcut.Save()
        Write-Host "Start Menu shortcut: $shortcutPath" -ForegroundColor Green
    } catch {
        Write-Host "Could not create the Start Menu shortcut: $_" -ForegroundColor Yellow
    }
} else {
    Write-Host "Managed Encryption Escrow.exe not found in $installPath - no shortcut created" -ForegroundColor Yellow
}

# Register scheduled task for automatic key rotation
try {
    $cryptExe = Join-Path $installPath 'checkin.exe'
    if (Test-Path $cryptExe) {
        Write-Host "Registering hourly scheduled task..." -ForegroundColor Cyan
        & $cryptExe register-task --frequency hourly 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "Scheduled task registered successfully" -ForegroundColor Green
        }
    }
} catch {
    Write-Host "Could not register scheduled task: $_" -ForegroundColor Yellow
}

# Move any credential still in policy, settings, the machine environment or config.yaml
# into the protected store. Each copy is removed only after the store holds it.
$cryptExe = Join-Path $installPath 'checkin.exe'
if (Test-Path $cryptExe) {
    & $cryptExe migrate-secrets 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "Some credentials could not be moved to the protected store; see the log" -ForegroundColor Yellow
    }
}

Write-Host "`nCrypt installation complete!" -ForegroundColor Green
Write-Host "Usage: checkin --help" -ForegroundColor Cyan
Write-Host "Configure: checkin config set server.url https://your-crypt-server (elevated), or by policy" -ForegroundColor Yellow
