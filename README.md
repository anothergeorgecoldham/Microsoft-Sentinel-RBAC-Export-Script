# Microsoft Sentinel RBAC Export Script

## Purpose

`Sentinel-Details.ps1` is a read-only discovery script that identifies Microsoft Sentinel-enabled Log Analytics workspaces in one or more Azure subscriptions and exports direct workspace-scope Azure RBAC assignments to a CSV file.

The script is intended to support customer environment discovery and assessment activities.

## What the script does

- Scans all visible Azure subscriptions, or specific subscription IDs if provided.
- Detects Log Analytics workspaces onboarded to Microsoft Sentinel.
- Exports direct RBAC assignments configured at each Sentinel workspace scope.
- Creates a local CSV report.
- Creates the local output folder if it does not already exist.

## What the script does not do

- It does not create, modify, or delete Azure resources.
- It does not change Azure RBAC assignments.
- It does not persist Azure context changes outside the current PowerShell process.
- It does not export inherited RBAC assignments from subscription or resource group scopes.

## Prerequisites

- PowerShell 5.1 or later, or PowerShell 7.x.
- Azure PowerShell modules:
  - `Az.Accounts`
  - `Az.OperationalInsights`
  - `Az.Resources`
- Azure access to the subscriptions and workspaces being assessed.
- Permission to read role assignments, such as `Microsoft.Authorization/roleAssignments/read`.

If the Azure PowerShell modules are not installed, install them with:

```powershell
Install-Module Az -Scope CurrentUser -Repository PSGallery
```

## Usage

Run from the folder containing the script:

```powershell
.\Sentinel-Details.ps1
```

This scans all subscriptions visible to the signed-in account and creates a timestamped CSV file in the current folder.

Scan a single subscription:

```powershell
.\Sentinel-Details.ps1 -SubscriptionId "00000000-0000-0000-0000-000000000000"
```

Scan multiple subscriptions and specify the output file:

```powershell
.\Sentinel-Details.ps1 -SubscriptionId "00000000-0000-0000-0000-000000000000", "11111111-1111-1111-1111-111111111111" -OutputPath ".\Exports\Sentinel_RBAC_Export.csv"
```

Preview the local write operation without creating the CSV file:

```powershell
.\Sentinel-Details.ps1 -WhatIf
```

## Output

The CSV includes:

- Subscription name and ID
- Resource group
- Workspace name, location, SKU, and resource scope
- Sentinel detection resource
- Direct workspace-scope RBAC role assignment details
- Principal name, sign-in name, object ID, and type
- Notes for workspaces with no direct workspace-scope assignments

If no Sentinel workspaces are found, the script still creates a CSV with a note explaining that no Sentinel workspaces were found in the selected subscription scope.

## Safety notes

The script is designed to be safe for assessment use:

- Azure context changes use `Set-AzContext -Scope Process`.
- Subscription IDs are validated before use.
- Output paths are validated before writing.
- Sentinel workspaces are detected using the `Microsoft.OperationsManagement/solutions` `SecurityInsights(...)` solution resource, avoiding region-specific Sentinel onboarding API calls.
- Local file and folder creation supports PowerShell `-WhatIf`.

## Important limitation

The report includes direct RBAC assignments at the Sentinel workspace scope only. To review inherited access, also check RBAC assignments at the resource group, subscription, management group, and Microsoft Entra ID levels as appropriate.
