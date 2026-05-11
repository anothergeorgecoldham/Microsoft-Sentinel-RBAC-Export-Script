<#
.SYNOPSIS
Exports Microsoft Sentinel workspace RBAC assignments to a CSV file.

.DESCRIPTION
This script discovers Microsoft Sentinel-enabled Log Analytics workspaces in the selected Azure subscription scope and exports direct Azure RBAC assignments at each workspace scope.

The script is intended for customer environment discovery and assessment work. It does not create, update, or delete Azure resources. The only write operations are creating the local CSV export file and, when needed, creating the local output folder explicitly provided in OutputPath. These local write operations support PowerShell -WhatIf behavior.

Azure subscription context changes are scoped to the current PowerShell process by using Set-AzContext -Scope Process.

.PARAMETER OutputPath
The local CSV file path to create. If omitted, the script writes a timestamped Sentinel_RBAC_Export_yyyyMMdd_HHmmss.csv file in the current working directory.

OutputPath must resolve to a local file path, not a directory. If the parent folder does not exist, the script creates it unless -WhatIf is used.

.PARAMETER SubscriptionId
One or more Azure subscription IDs to scan. If omitted, all subscriptions visible to the signed-in account are scanned.

The script validates subscription IDs before connecting to Azure subscription scope.

.EXAMPLE
.\Sentinel-Details.ps1 -WhatIf

Scans all visible subscriptions and shows the local CSV write operation that would occur without creating the output file.

.EXAMPLE
.\Sentinel-Details.ps1

Scans all visible subscriptions and creates a timestamped CSV in the current directory.

.EXAMPLE
.\Sentinel-Details.ps1 -SubscriptionId "00000000-0000-0000-0000-000000000000"

Scans a single subscription and creates a timestamped CSV in the current directory.

.EXAMPLE
.\Sentinel-Details.ps1 -SubscriptionId "00000000-0000-0000-0000-000000000000", "11111111-1111-1111-1111-111111111111" -OutputPath ".\Exports\Sentinel_RBAC_Export.csv"

Scans two subscriptions and writes the CSV to the specified local path.

.NOTES
Prerequisites:
- PowerShell 5.1 or later, or PowerShell 7.x.
- Az.Accounts, Az.OperationalInsights, and Az.Resources modules installed.
- Reader access to subscriptions and workspaces being assessed.
- Microsoft.Authorization/roleAssignments/read permission for RBAC assignment export.

Install prerequisites if needed:
Install-Module Az -Scope CurrentUser -Repository PSGallery

Output columns include subscription, resource group, workspace, Sentinel detection resource, direct workspace-scope RBAC assignment details, principal details, and notes.
#>

#Requires -Version 5.1

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = "Low")]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$OutputPath = (Join-Path -Path (Get-Location) -ChildPath ("Sentinel_RBAC_Export_{0}.csv" -f (Get-Date -Format "yyyyMMdd_HHmmss"))),

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [ValidatePattern("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")]
    [string[]]$SubscriptionId
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version 3.0

function Get-UtcTimestamp {
    [CmdletBinding()]
    param()

    (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", [System.Globalization.CultureInfo]::InvariantCulture)
}

function Write-Status {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    Write-Information -MessageData $Message -InformationAction Continue
}

function Get-ObjectPropertyValue {
    [CmdletBinding()]
    param(
        [Parameter()]
        [AllowNull()]
        [object]$InputObject,

        [Parameter(Mandatory = $true)]
        [string]$PropertyName
    )

    if ($null -eq $InputObject) {
        return $null
    }

    $property = $InputObject.PSObject.Properties |
        Where-Object { $_.Name -ieq $PropertyName } |
        Select-Object -First 1

    if ($property) {
        return $property.Value
    }

    return $null
}

function Get-SentinelWorkspaceSolution {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Workspace,

        [Parameter(Mandatory = $true)]
        [string]$WorkspaceScope,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [object[]]$SecurityInsightsSolutions
    )

    foreach ($solution in $SecurityInsightsSolutions) {
        $solutionWorkspaceResourceId = Get-ObjectPropertyValue -InputObject $solution.Properties -PropertyName "workspaceResourceId"
        if ($solutionWorkspaceResourceId -and ($solutionWorkspaceResourceId -eq $WorkspaceScope)) {
            return $solution
        }

        $expectedSolutionName = "SecurityInsights($($Workspace.Name))"
        if (($solution.Name -eq $expectedSolutionName) -and ($solution.ResourceGroupName -eq $Workspace.ResourceGroupName)) {
            return $solution
        }
    }

    return $null
}

function ConvertTo-SentinelRbacExportRow {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Subscription,

        [Parameter(Mandatory = $true)]
        [object]$Workspace,

        [Parameter(Mandatory = $true)]
        [string]$WorkspaceScope,

        [Parameter(Mandatory = $true)]
        [object]$SentinelDetectionResource,

        [Parameter()]
        [AllowNull()]
        [object]$RoleAssignment,

        [Parameter()]
        [AllowNull()]
        [string]$Notes
    )

    [PSCustomObject]@{
        ExportedAtUtc       = Get-UtcTimestamp
        SubscriptionName    = $Subscription.Name
        SubscriptionId      = $Subscription.Id
        ResourceGroup       = $Workspace.ResourceGroupName
        WorkspaceName       = $Workspace.Name
        WorkspaceLocation   = $Workspace.Location
        WorkspaceSku        = $Workspace.Sku
        WorkspaceScope      = $WorkspaceScope
        SentinelState       = $SentinelDetectionResource.Name
        RoleName            = if ($RoleAssignment) { $RoleAssignment.RoleDefinitionName } else { $null }
        RoleAssignmentId    = if ($RoleAssignment) { $RoleAssignment.RoleAssignmentId } else { $null }
        RoleAssignmentScope = if ($RoleAssignment) { $RoleAssignment.Scope } else { $null }
        PrincipalType       = if ($RoleAssignment) { $RoleAssignment.ObjectType } else { $null }
        PrincipalName       = if ($RoleAssignment) { $RoleAssignment.DisplayName } else { $null }
        PrincipalSignIn     = if ($RoleAssignment) { $RoleAssignment.SignInName } else { $null }
        PrincipalObjectId   = if ($RoleAssignment) { $RoleAssignment.ObjectId } else { $null }
        CanDelegate         = if ($RoleAssignment) { $RoleAssignment.CanDelegate } else { $null }
        Notes               = $Notes
    }
}

#region Prerequisites

$requiredModules = @(
    "Az.Accounts",
    "Az.OperationalInsights",
    "Az.Resources"
)

$missingModules = foreach ($moduleName in $requiredModules) {
    if (-not (Get-Module -ListAvailable -Name $moduleName)) {
        $moduleName
    }
}

if ($missingModules) {
    throw "Missing required PowerShell module(s): $($missingModules -join ', '). Install them before running this read-only export, for example: Install-Module Az -Scope CurrentUser -Repository PSGallery"
}

foreach ($moduleName in $requiredModules) {
    Import-Module $moduleName -ErrorAction Stop
}

#endregion Prerequisites

#region Authentication and scope selection

$context = Get-AzContext -ErrorAction Stop
if (-not $context) {
    Connect-AzAccount -ErrorAction Stop | Out-Null
}

$subscriptions = if ($SubscriptionId) {
    foreach ($id in ($SubscriptionId | Select-Object -Unique)) {
        Get-AzSubscription -SubscriptionId $id -ErrorAction Stop
    }
}
else {
    Get-AzSubscription -ErrorAction Stop
}

$subscriptions = @($subscriptions)
if ($subscriptions.Count -eq 0) {
    throw "No Azure subscriptions were returned for the signed-in account or provided SubscriptionId value(s)."
}

#endregion Authentication and scope selection

#region Export schema

$exportColumns = @(
    "ExportedAtUtc",
    "SubscriptionName",
    "SubscriptionId",
    "ResourceGroup",
    "WorkspaceName",
    "WorkspaceLocation",
    "WorkspaceSku",
    "WorkspaceScope",
    "SentinelState",
    "RoleName",
    "RoleAssignmentId",
    "RoleAssignmentScope",
    "PrincipalType",
    "PrincipalName",
    "PrincipalSignIn",
    "PrincipalObjectId",
    "CanDelegate",
    "Notes"
)

#endregion Export schema

#region Discovery and collection

$results = @(foreach ($subscription in $subscriptions) {
    Write-Status "Processing subscription: $($subscription.Name) [$($subscription.Id)]"

    Set-AzContext -SubscriptionId $subscription.Id -Scope Process -ErrorAction Stop | Out-Null

    $workspaces = @(Get-AzOperationalInsightsWorkspace -ErrorAction Stop)
    $securityInsightsSolutions = @(Get-AzResource -ResourceType "Microsoft.OperationsManagement/solutions" -ErrorAction Stop |
        Where-Object {
            ($_.Name -like "SecurityInsights(*)") -or
            ((Get-ObjectPropertyValue -InputObject $_.Plan -PropertyName "Product") -eq "OMSGallery/SecurityInsights")
        })

    foreach ($workspace in $workspaces) {
        $scope = "/subscriptions/$($subscription.Id)/resourceGroups/$($workspace.ResourceGroupName)/providers/Microsoft.OperationalInsights/workspaces/$($workspace.Name)"
        $sentinelDetectionResource = Get-SentinelWorkspaceSolution `
            -Workspace $workspace `
            -WorkspaceScope $scope `
            -SecurityInsightsSolutions $securityInsightsSolutions

        if (-not $sentinelDetectionResource) {
            continue
        }

        Write-Status "  Found Sentinel workspace: $($workspace.Name)"

        $roleAssignments = @(Get-AzRoleAssignment -Scope $scope -ErrorAction Stop)

        if ($roleAssignments.Count -eq 0) {
            ConvertTo-SentinelRbacExportRow `
                -Subscription $subscription `
                -Workspace $workspace `
                -WorkspaceScope $scope `
                -SentinelDetectionResource $sentinelDetectionResource `
                -Notes "No role assignments returned at the workspace scope. Check subscription or resource group scopes for inherited access."

            continue
        }

        foreach ($roleAssignment in $roleAssignments) {
            ConvertTo-SentinelRbacExportRow `
                -Subscription $subscription `
                -Workspace $workspace `
                -WorkspaceScope $scope `
                -SentinelDetectionResource $sentinelDetectionResource `
                -RoleAssignment $roleAssignment
        }
    }
})

#endregion Discovery and collection

#region Export

$resolvedOutputPath = try {
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
}
catch {
    throw "OutputPath must be a valid local file system path. $($_.Exception.Message)"
}

if ((Test-Path -LiteralPath $resolvedOutputPath -PathType Container)) {
    throw "OutputPath must be a CSV file path, not an existing directory: $resolvedOutputPath"
}

$outputDirectory = [System.IO.Path]::GetDirectoryName($resolvedOutputPath)
if ([string]::IsNullOrWhiteSpace($outputDirectory)) {
    throw "OutputPath must resolve to a local file path: $OutputPath"
}

if ((Test-Path -LiteralPath $outputDirectory) -and -not (Test-Path -LiteralPath $outputDirectory -PathType Container)) {
    throw "OutputPath parent exists but is not a directory: $outputDirectory"
}

if (-not (Test-Path -LiteralPath $outputDirectory)) {
    if ($PSCmdlet.ShouldProcess($outputDirectory, "Create output directory")) {
        New-Item -Path $outputDirectory -ItemType Directory -Force | Out-Null
    }
}

if ($results.Count -eq 0) {
    $results = @(
        [PSCustomObject]@{
            ExportedAtUtc       = Get-UtcTimestamp
            SubscriptionName    = $null
            SubscriptionId      = $null
            ResourceGroup       = $null
            WorkspaceName       = $null
            WorkspaceLocation   = $null
            WorkspaceSku        = $null
            WorkspaceScope      = $null
            SentinelState       = $null
            RoleName            = $null
            RoleAssignmentId    = $null
            RoleAssignmentScope = $null
            PrincipalType       = $null
            PrincipalName       = $null
            PrincipalSignIn     = $null
            PrincipalObjectId   = $null
            CanDelegate         = $null
            Notes               = "No Sentinel workspaces were found in the selected subscription scope."
        }
    )
}

if ($PSCmdlet.ShouldProcess($resolvedOutputPath, "Export Sentinel workspace RBAC assignments to CSV")) {
    $results |
        Select-Object $exportColumns |
        Sort-Object SubscriptionName, ResourceGroup, WorkspaceName, RoleName, PrincipalName |
        Export-Csv -LiteralPath $resolvedOutputPath -NoTypeInformation -Encoding UTF8

    Write-Status "Export completed: $resolvedOutputPath"
    Write-Status "Rows exported: $($results.Count)"
}

#endregion Export

