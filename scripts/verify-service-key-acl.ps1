<#
.SYNOPSIS
Verify the Windows ACL of a SEM Service Identity key file (deployment prerequisite).

.DESCRIPTION
sem-server enforces key-file permissions at runtime only on Unix (mode 0600, regular
file, no symlink, parent directory not group/other writable). On Windows the ACL is a
DEPLOYMENT PREREQUISITE that the server does NOT verify at startup.

Run this script on the SEM host to check the prerequisite. It inspects the security
descriptor only; it never reads or prints the key content.

Checks (all must pass):
  A1  the path exists and is a regular file (not a reparse point / symbolic link)
  A2  inheritance is disabled on the file (unless -AllowInheritance is given):
      an inherited ACE lets any parent-ACL change widen access silently
  A3  the owner is an allowed principal
  A4  every Allow ACE belongs to an allowed principal
  A5  the file has at least one Allow ACE (no empty or null DACL)

.PARAMETER Path
  Full path of the service identity key file.

.PARAMETER AllowedPrincipal
  Principals that may access the key file, as account names or SIDs, for example
  'DOMAIN\sem-svc', 'S-1-5-18' (SYSTEM) and 'S-1-5-32-544' (Administrators).
  There is NO implicit allow-list: list every principal that is allowed, including
  SYSTEM and Administrators if they must retain access.

.PARAMETER AllowInheritance
  Accept inherited ACEs. Only use this when the parent directory ACL itself is
  verified to be restricted to the same principals.

.EXAMPLE
PS> .\verify-service-key-acl.ps1 -Path C:\sem\data\sem-service-key.json `
      -AllowedPrincipal 'CONTOSO\sem-svc','S-1-5-18','S-1-5-32-544'

Exit code: 0 = all checks passed, 1 = at least one check failed, 2 = usage error.
This script is verification aid, not runtime enforcement, and not a security review.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [Parameter(Mandatory = $true)][string[]]$AllowedPrincipal,
    [switch]$AllowInheritance
)

$ErrorActionPreference = 'Stop'
$script:failures = New-Object System.Collections.Generic.List[string]

function Write-Result([string]$Status, [string]$Id, [string]$Message) {
    Write-Host ("[{0}] {1} {2}" -f $Status, $Id, $Message)
}
function Pass([string]$Id, [string]$Message) { Write-Result 'PASS' $Id $Message }
function Fail([string]$Id, [string]$Message) {
    Write-Result 'FAIL' $Id $Message
    $script:failures.Add("$Id $Message")
}

function ConvertTo-SidString([string]$principal) {
    try {
        if ($principal -match '^S-1-') { return $principal }
        $account = New-Object System.Security.Principal.NTAccount($principal)
        return $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
    catch {
        Write-Warning "cannot translate principal '$principal' to a SID; it will not match any ACE"
        return $principal
    }
}

if (-not (Test-Path -LiteralPath $Path)) {
    Fail 'A1' "key file not found: $Path"
    exit 1
}

$item = Get-Item -LiteralPath $Path -Force
if ($item.PSIsContainer) {
    Fail 'A1' "path is a directory, not a key file: $Path"
    exit 1
}
if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Fail 'A1' "key file is a reparse point (symbolic link / junction); it must be a regular file"
}
else {
    Pass 'A1' 'key file is a regular file'
}

# Resolve the real target even if A1 failed, so the remaining checks still report something.
$acl = Get-Acl -LiteralPath $Path
$allowed = @{}
foreach ($principal in $AllowedPrincipal) {
    $allowed[(ConvertTo-SidString $principal)] = $principal
}

if (-not $acl.AreAccessRulesProtected -and -not $AllowInheritance) {
    Fail 'A2' 'ACE inheritance is enabled on the key file; protect the ACL (disable inheritance) or verify the parent directory ACL and pass -AllowInheritance'
}
elseif ($acl.AreAccessRulesProtected) {
    Pass 'A2' 'ACE inheritance is disabled on the key file'
}
else {
    Pass 'A2' 'ACE inheritance is enabled but explicitly accepted with -AllowInheritance'
}

$ownerSid = $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
if ($allowed.ContainsKey($ownerSid)) {
    Pass 'A3' ("owner {0} ({1}) is an allowed principal" -f $allowed[$ownerSid], $ownerSid)
}
else {
    Fail 'A3' "owner SID $ownerSid is not in -AllowedPrincipal; only the service identity and approved administrators should own the key"
}

$rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
$allowRules = @($rules | Where-Object { $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow })
$unexpected = @()
foreach ($rule in $allowRules) {
    $sid = $rule.IdentityReference.Value
    $inherited = if ($rule.IsInherited) { 'inherited' } else { 'explicit' }
    if ($allowed.ContainsKey($sid)) {
        $name = $allowed[$sid]
        Write-Host ("[INFO] A4 allow ACE ({0}) {1} ({2}): {3}" -f $inherited, $name, $sid, $rule.FileSystemRights)
    }
    else {
        $unexpected += ("{0} {1}: {2}" -f $inherited, $sid, $rule.FileSystemRights)
    }
}
if ($unexpected.Count -eq 0) {
    Pass 'A4' 'every Allow ACE belongs to an allowed principal'
}
else {
    Fail 'A4' ("unexpected principals have access: " + ($unexpected -join '; '))
}

if ($allowRules.Count -eq 0) {
    Fail 'A5' 'the key file has no Allow ACE; either the DACL is empty (nobody can read it) or it is malformed'
}
else {
    Pass 'A5' ("the key file has {0} Allow ACE(s)" -f $allowRules.Count)
}

$denyRules = @($rules | Where-Object { $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Deny })
foreach ($rule in $denyRules) {
    Write-Host ("[INFO] A4 deny ACE {0}: {1} (restrictive; ignored)" -f $rule.IdentityReference.Value, $rule.FileSystemRights)
}

Write-Host ''
if ($script:failures.Count -gt 0) {
    Write-Host ("summary: fail={0}" -f $script:failures.Count)
    Write-Host 'RESULT: FAIL - fix the ACL before starting sem-server with this key file'
    exit 1
}
Write-Host 'summary: pass=5 fail=0'
Write-Host 'RESULT: PASS (ACL of this file only; this is a deployment prerequisite check, not runtime enforcement)'
exit 0
