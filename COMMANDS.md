# TechToolbox Command Reference

Back to project overview: [README.md](https://github.com/dan-damit/TechToolbox/blob/main/README.md)

This is a quick operator index for exported public commands.
Use this file to find the right command quickly, then use help for full usage.

## Getting Full Details

```powershell
Get-Help <Command-Name> -Detailed
Get-Help <Command-Name> -Examples
Get-Help <Command-Name> -Online
Get-ToolboxHelp
Get-ToolboxHelp -List
Get-ToolboxHelp <Command-Name>
```

To view the live export set:

```powershell
Import-Module .\TechToolbox.psd1 -Force
Get-Command -Module TechToolbox | Sort-Object Name
```

## Flags

- `WhatIf`: supports `-WhatIf`
- `Risk`: can make impactful changes
- `Elevated`: typically requires admin privileges
- `Remote`: built for remoting or remote targets
- `Interactive`: prompts or runs interactively

---

## Core

| Command | Summary | Flags |
|---|---|---|
| Get-TechToolboxConfig | Return merged runtime config, including secrets overlay. | |
| Get-ToolboxHelp | Show module help, lists, and command summaries. | |
| Test-TTPathRoots | Validate toolbox path roots and optionally create missing directories. | |

## Active Directory and Identity

| Command | Summary | Flags |
|---|---|---|
| Disable-User | Disable an AD user and optionally run lifecycle actions. | WhatIf, Risk |
| Get-AllUsers | Return AD users with optional filters. | |
| Get-DomainAdminCredential | Retrieve stored domain admin credential if initialized. | |
| Initialize-TTWordList | Load or generate the password word list. | |
| New-OnPremUserFromTemplate | Create an on-prem AD user from a template identity. | Risk |
| Reset-ADPassword | Reset an AD user password, optionally random. | Risk |
| Search-User | Search AD users by lifecycle, attributes, or stale criteria. | |
| Set-EmailAlias | Add or update AD email alias attributes. | Risk |
| Set-ProxyAddress | Manage proxyAddresses for hybrid identity scenarios. | Risk |
| Unlock-User | Unlock a locked AD user account. | WhatIf |

## Exchange, Purview, and Messaging

| Command | Summary | Flags |
|---|---|---|
| Get-AuditSharedMailboxDeletions | Retrieve shared mailbox deletion audit events. | |
| Get-AutodiscoverXmlInteractive | Run interactive Autodiscover XML retrieval for troubleshooting. | Interactive |
| Get-MessageTrace | Run Exchange Online message trace by ID or filter. | |
| Get-SharedMailboxPermissions | Show effective permissions for a shared mailbox. | |
| Invoke-PurviewPurge | Execute Purview purge action against case and search. | WhatIf, Risk |
| Test-MailHeaderAuth | Analyze SPF, DKIM, and DMARC from message headers. | |

## Endpoint and System Operations

| Command | Summary | Flags |
|---|---|---|
| Enable-NetFx3 | Enable .NET Framework 3.5 on Windows systems. | Elevated |
| Find-LargeFiles | Find large files across drives or directories. | |
| Get-BatteryHealth | Generate battery health report via powercfg. | |
| Get-LocalAdminMembers | List members of local Administrators group. | Elevated |
| Get-ErrorEvents | Retrieve recent critical and error event logs. | |
| Get-PDQDiagLogs | Collect PDQ Deploy and Inventory diagnostic logs. | |
| Get-SystemSnapshot | Capture quick system health snapshot. | |
| Get-SystemTrustDiagnostic | Run trust chain and certificate diagnostics. | |
| Get-SystemUptime | Return friendly uptime view. | |
| Get-WindowsProductKey | Read Windows product key from registry. | Elevated |
| Get-FilesUsingKeywords | Search files for keyword matches. | |
| Get-CUCredentialManagerContents | List stored Windows Credential Manager items. | |
| Invoke-DownloadsCleanup | Clean Downloads folder by age and size rules. | WhatIf, Risk |
| Invoke-RestartService | Restart a service with retry and wait logic. | Elevated, Risk |
| Invoke-SystemRepair | Run DISM and SFC repair workflows. | Elevated, Risk |
| Remove-EpicorEdgeAgent | Remove Epicor Edge Agent components. | Elevated, Risk |
| Reset-WindowsUpdateComponents | Safely reset Windows Update components. | Elevated, Risk |
| Set-OneTimeReboot | Schedule one-time reboot locally or remotely. | Remote, Risk |
| Set-PageFileSize | Configure pagefile size locally or remotely. | Elevated, Remote, Risk |
| Start-PDQDiagLocalElevated | Launch local PDQ diagnostics elevated. | Elevated |

## Network, Browser, and File Operations

| Command | Summary | Flags |
|---|---|---|
| Clear-BrowserProfileData | Remove browser cache, cookies, and local storage. | WhatIf, Risk |
| Copy-Directory | Copy directory tree with robust error handling. | |
| Get-InstalledPrinters | List installed printers on the current system. | |
| Invoke-SubnetScan | Scan subnet for active hosts and selected ports. | |
| Remove-Printers | Remove printers matching provided filters. | WhatIf, Risk |
| Start-DnsQueryLogger | Start DNS query logging session to output path. | |
| Watch-ISPConnection | Monitor ISP connectivity and log outages. | |

## Remoting and Worker Orchestration

| Command | Summary | Flags |
|---|---|---|
| Get-RemoteInstalledSoftware | Collect installed software from remote hosts. | Remote |
| Invoke-AADSyncRemote | Trigger remote AAD Connect sync (Delta or Initial). | Remote, Risk |
| Start-NewPSRemoteSession | Start new PowerShell remoting session with defaults. | Remote |
| Stop-PSRemoteSession | Stop active PowerShell remoting session. | Remote |
| Test-PathAs | Test path access under alternate credentials. | Remote |

## AI-Assisted Workflows

| Command | Summary | Flags |
|---|---|---|
| Install-TechAgentRuntime | Verify Ollama runtime and optionally pull the Tech agent model. | Risk |
| Get-TechAgentQualitySummary | Summarize TechAgent run quality telemetry from memory history and trend data. | |
| Invoke-TechAgent | Run tool-using AI agent prompt workflow (Ollama local by default, cloud providers optional). | Interactive |
| Set-TechAgentApiKey | Set, rotate, or clear DPAPI-encrypted cloud API key used by TechAgent providers. | Risk, Interactive |
| Set-TechAgentSearchWebApiKey | Set, rotate, or clear DPAPI-encrypted SEARCH-WEB API key used by the web search tool. | Risk, Interactive |
| Test-TechAgentProvider | Validate LLM provider configuration and optional live connectivity test. | |
| Use-TechAgentTaskTemplate | List, filter, preview, pick, open, or copy reusable TechAgent task templates. | Interactive |

`Invoke-TechAgent` shows the iteration within the current attempt and labels restarts as `Attempt 2`, `Attempt 3`, and so on. `idle` is the time since the last recorded progress, not the total time spent in the iteration. If bounded retries end in an HTTP 429, the run reports the provider failure without restarting the task in another retry tier.

OpenAI GPT Astra and Sol models pace requests against an estimated 900,000 tokens per rolling minute, leaving headroom below a 1,000,000 TPM quota. The budget includes estimated prompt tokens and the configured output allowance; it does not shorten prompts or lower output limits. The client also honors provider retry delays for these models. Other clients and processes can still consume the shared provider quota, and Luna's pacing is unchanged.

### TechAgent NOAA Payload Diagnostics

Use this when you need schema/key-shape visibility for NOAA payloads without printing full raw JSON.

Example prompt:

```powershell
Invoke-TechAgent -Mode execute -Prompt "Call GET-NOAA-FORECAST with toolArgs {\"zipCode\":\"54914\",\"includePayloadShape\":true} and return the payloadShape object only."
```

The `payloadShape` block includes points/forecast top-level keys, `properties` keys, first-period keys, and period count.

### TechAgent Weather Output Reliability Notes

- If weather markdown output shows repeated headings, update to a build that includes the 2026-09-09 TechAgent weather-output reliability patch and restart the session.

---

## Maintainer Note

The authoritative export list lives in `TechToolbox.psd1` under `FunctionsToExport`.
When adding or removing commands, update both `FunctionsToExport` and this file.
