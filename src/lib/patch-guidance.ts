import type { AdvisoryDTO, PatchGuidance, VendorKey } from "./types";

export interface GuidanceInput {
  vendor: VendorKey;
  externalId: string;
  kbId?: string | null;
  patchVersion?: string | null;
  affectedPackages?: string[];
  rebootRequired?: boolean;
  customVendorName?: string | null;
}

const RHEL_STATE_SNAPSHOT = (phase: string) =>
  `echo && echo "$(printf '=%.0s' {1..12}) STATE INFORMATION - ${phase} $(printf '=%.0s' {1..12})" && echo "1. Hostname : $(hostname)" && echo "2. IP Address : $(hostname -I)" && echo "3. Machine ID : $(cat /etc/machine-id)" && echo "4. Chassis & Virt : $(hostnamectl | grep Chassis | awk '{print $2}') & $(hostnamectl | grep Virtualization | awk '{print $2}')" && echo "5. OS Release : $(cat /etc/redhat-release)" && echo "6. Kernel : $(uname -r)" && echo "7. Date & Time : $(date)" && echo "8. Uptime : $(uptime)" && echo "9. Last Reboot :" && last reboot | head -4 && echo && echo "10. Disk Usage:" && df -h && echo && echo "11. Latest Installed Packages:" && rpm -qa --last | head -n 10 && echo "$(printf '=%.0s' {1..80})"`;

const WINDOWS_STATE_SNAPSHOT = (phase: string, useWmic = false) =>
  `echo ""; Write-Output "$(('=' * 20)) STATE INFORMATION - ${phase} $(('=' * 20))"; ${
    useWmic
      ? "wmic qfe list brief"
      : "Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 15"
  }; Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Where-Object { $_.InstallDate -match '^\\d+$' } | Sort-Object {[datetime]::ParseExact($_.InstallDate, 'yyyyMMdd', $null)} -Descending | Select-Object -First 10 DisplayName, DisplayVersion, Publisher, InstallDate | Format-Table -AutoSize; Write-Output "Caption: $((Get-WmiObject Win32_OperatingSystem).Caption)"; Write-Output "Hostname: $(hostname)"; Write-Output "IP Address: $(((Get-WmiObject -Class Win32_NetworkAdapterConfiguration | Where-Object { $_.IPEnabled -eq $true }).IPAddress | Where-Object { $_ -match '\\.' }) -join ', ')"; Write-Output "Current Date/Time: $(Get-Date -Format 'MM/dd/yyyy HH:mm:ss')"; Write-Output "Last Boot Time: $((Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime)"; Write-Output "Up Time: $($u=(Get-Date)-(Get-CimInstance Win32_OperatingSystem).LastBootUpTime; '{0:D2}:{1:D2}:{2:D2}:{3:D2}' -f $u.Days,$u.Hours,$u.Minutes,$u.Seconds)"; Write-Output "$(('=' * 80))"`;

const SOLARIS_STATE_SNAPSHOT = (phase: string) =>
  `echo && echo "$(printf '=%.0s' {1..12}) STATE INFORMATION - ${phase} $(printf '=%.0s' {1..12})" && echo "1. Hostname : $(hostname)" && echo "2. IP Address : $(ipadm show-addr | awk '{print $4}')" && echo "3. Host ID : $(hostid)" && echo "4. OS : $(uname -sr)" && echo "5. Kernel : $(uname -v)" && echo "6. Date & Time : $(date)" && echo "7. Uptime : $(uptime)" && echo "8. Last Reboot :" && last reboot | head -4 && echo "9. Installed SRU : $(pkg list entire | grep entire | awk '{print $2}')" && echo && echo "10. Boot Environments (beadm list):" && beadm list && echo && echo "11. Disk Usage (df -kh):" && df -kh && echo && echo "12. ZFS Pool Status:" && zpool list && zpool status && echo "13. Fault Manager (fmadm faulty):" && fmadm faulty && echo "$(printf '=%.0s' {1..80})"`;

export function generatePatchGuidance(input: GuidanceInput): PatchGuidance {
  const vendor = input.vendor;
  const pkgs = (input.affectedPackages ?? []).filter(Boolean);
  const pkgList = pkgs.length > 0 ? pkgs.join(" ") : "<package-name>";

  // ---------- WINDOWS MSRC & SQL SERVER ----------
  if (vendor === "msrc") {
    const kb = (
      input.kbId ||
      input.externalId.match(/KB\d{6,8}/i)?.[0] ||
      "KBXXXXXXX"
    ).toUpperCase();
    const kbNum = kb.replace(/^KB/i, "");
    const kbLower = kb.toLowerCase();
    return {
      platform: "Windows Server / Microsoft SQL Server",
      advisoryRef: kb,
      rebootRequired: input.rebootRequired ?? true,
      estimatedDowntime: input.rebootRequired
        ? "15–30 min (includes reboot)"
        : "5–10 min (no reboot expected)",
      preChecks: [
        {
          label: "Component store health check & repair (run if servicing errors appear)",
          command: `DISM /Online /Cleanup-Image /CheckHealth\nDISM /Online /Cleanup-Image /ScanHealth\nDISM /Online /Cleanup-Image /RestoreHealth\nsfc /scannow`,
          description: "Ensures Windows CBS component store is healthy before applying SSU/CU.",
        },
        {
          label: "Stage patch files from repository share to local disk",
          command: `# PowerShell Copy-Item:\nCopy-Item -Path "\\\\<source-share>\\Microsoft\\<windows-ver>\\<month_year>" -Destination "D:\\Source\\Microsoft\\<month_year>" -Recurse -Force\n\n# Or robocopy (recommended for large CU packages):\nrobocopy "\\\\<source-share>\\Microsoft\\<windows-ver>\\<month_year>" "D:\\Source\\Microsoft\\<month_year>\\" /E`,
        },
        {
          label: "STATE INFORMATION — Before Patch and Before Restart (PowerShell)",
          command: WINDOWS_STATE_SNAPSHOT("Before Patch and Before Restart"),
          description: "Capture screenshot/log evidence of hotfixes, installed apps, IP, boot time, and uptime.",
        },
        {
          label: "Check SQL Server, ODBC & OLE DB Driver versions (if SQL host)",
          command: `Get-WmiObject -Query "SELECT * FROM Win32_Product WHERE Name LIKE 'Microsoft SQL Server%' OR Name LIKE 'Microsoft ODBC Driver%' OR Name LIKE 'Microsoft OLE DB Driver%'" | Format-Table Name, Version -AutoSize`,
        },
        {
          label: "Check .NET Framework version & exact DLL build (Before Patch)",
          command: `# 1. Minimum .NET Framework 4.x release check (394802=4.6.2, 460798=4.7, 461308=4.7.1, 461808=4.7.2, 528040=4.8, 533320=4.8.1)\n$rel = Get-ItemPropertyValue -LiteralPath 'HKLM:\\SOFTWARE\\Microsoft\\NET Framework Setup\\NDP\\v4\\Full' -Name Release\nWrite-Output ".NET Release DWORD: $rel (4.6.2+ min check: $($rel -ge 394802))"\n\n# 2. Exact installed .NET Framework build (mscorlib.dll & System.Web.dll — compare before vs. after patch)\nGet-ChildItem "$env:windir\\Microsoft.NET\\Framework\\v4.0.30319\\mscorlib.dll", "$env:windir\\Microsoft.NET\\Framework64\\v4.0.30319\\mscorlib.dll", "$env:windir\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Web.dll" -ErrorAction SilentlyContinue | Select-Object FullName, @{N='FileVersion';E={$_.VersionInfo.FileVersion}}, @{N='ProductVersion';E={$_.VersionInfo.ProductVersion}} | Format-Table -AutoSize`,
          description: "Compare mscorlib.dll / System.Web.dll ProductVersion before and after applying .NET Framework security patches.",
        },
      ],
      methods: [
        {
          id: "dism_ssu_cu",
          name: "DISM (SSU → CU Sequential)",
          badge: "Recommended",
          summary:
            "Extract and install SSU first, return to parent directory, then extract and install CU using DISM from CMD.",
          bestFor: "Windows Server 2016 / 2019 / 2022 / 2025 manual CLI patching",
          requiresDownload: true,
          commands: [
            {
              label: "Step 1 — Install SSU package first (if separate SSU is provided)",
              command: `cd /d D:\\Source\\Microsoft\\<month_year>\nmkdir <ssu_kb> && expand -f:* <windows-ssu-kb>.msu <ssu_kb> && cd <ssu_kb> && for /r . %i in (*<ssu_kb>*.cab) do DISM /Online /Add-Package /PackagePath:%i\n\n# Always return to the parent folder where .msu files are placed:\ncd ..`,
              description: "For Windows Server 2016/2019 releases with separate SSU, always apply SSU before CU.",
            },
            {
              label: "Step 2 — Extract & install Cumulative Update (CU) via DISM",
              command: `mkdir ${kbLower} && expand -f:* windows*-${kbLower}-x64_*.msu ${kbLower} && cd ${kbLower} && for /r . %i in (*${kbLower}*.cab) do DISM /Online /Add-Package /PackagePath:%i`,
              description: "Add /NoRestart if reboot must wait for the maintenance window approval.",
            },
          ],
        },
        {
          id: "gui_msu",
          name: "Manual GUI (.msu)",
          badge: "UI",
          summary:
            "Double-click the downloaded .msu package, click Yes to install, wait for Installation complete, and reboot only when approved.",
          bestFor: "Single server RDP maintenance window",
          requiresDownload: true,
          commands: [
            {
              label: "Interactive .msu workflow (or silent wusa.exe)",
              command: `# Interactive UI:\n# 1. Navigate to D:\\Source\\Microsoft\\<month_year>\\\n# 2. Double-click <windows-${kbLower}-x64>.msu\n# 3. Click 'Yes' and wait until 'Installation complete' dialog appears\n# 4. Choose 'Close' (reboot later) or 'Restart Now' per window\n\n# Silent alternative (CMD/PowerShell):\nwusa.exe D:\\Source\\Microsoft\\<month_year>\\${kb}.msu /quiet /norestart /log:D:\\Source\\Microsoft\\${kb}.evtx`,
              description: "Exit codes: 0 = Success, 3010 = Success (reboot required), 2359302 = Already installed.",
            },
          ],
        },
        {
          id: "gui_sql_exe",
          name: "Manual GUI / Silent .exe (SQL Server)",
          badge: "SQL / Runtime",
          summary:
            "Apply SQL Server GDR/CU .exe updates via setup wizard or unattended flags after verifying DB services state.",
          bestFor: "Microsoft SQL Server 2016 / 2017 / 2019 / 2022 & standalone .exe patches",
          requiresDownload: true,
          commands: [
            {
              label: "SQL Server GUI checklist & unattended CLI option",
              command: `# Pre-check: verify digital signature & confirm SQL DB services state (stopped if required):\nGet-AuthenticodeSignature D:\\Source\\Microsoft\\SQL\\<sql-update>.exe\nGet-Service MSSQL*, SQLSERVERAGENT*\n\n# GUI Wizard Steps:\n# 1. Double-click sqlserver<ver>-kb<num>-x64.exe\n# 2. Click Next: License Terms -> Select Features -> Check Files In Use -> Ready to Update\n# 3. Wait for 'Complete' and verify Summary_*.txt log path\n\n# Unattended SQL Patch CLI option:\nD:\\Source\\Microsoft\\SQL\\<sql-update>.exe /QS /IAcceptSQLServerLicenseTerms /Action=Patch /AllInstances`,
              description: "Verify Database Engine, Replication, Browser, Writer, and Setup Support Files show 'Succeeded'.",
            },
          ],
        },
        {
          id: "wsus",
          name: "WSUS (Managed Fleet)",
          badge: "Fleet",
          summary: "Approve KB in WSUS pilot → production target groups.",
          bestFor: "Active Directory fleets with WSUS / MECM",
          commands: [
            {
              label: "Approve KB on WSUS server (PowerShell)",
              command: `$wsus = Get-WsusServer\n$update = Get-WsusUpdate | Where-Object { $_.Update.KnowledgebaseArticles -contains "${kbNum}" }\n$targetGroup = Get-WsusComputerTargetGroup -Name "Pilot-Servers"\n$update | Approve-WsusUpdate -Action Install -TargetGroupName $targetGroup.Name`,
            },
            {
              label: "Trigger client scan immediately",
              command: `UsoClient.exe StartInteractiveScan`,
            },
          ],
        },
        {
          id: "pswu",
          name: "PowerShell (PSWindowsUpdate)",
          badge: "Automation",
          summary: "Install a single KB directly from Microsoft Update on internet-reachable hosts.",
          bestFor: "Standalone cloud/connected servers",
          commands: [
            {
              label: "Query & install KB",
              command: `Get-WindowsUpdate -KBArticleID "${kb}"\nInstall-WindowsUpdate -KBArticleID "${kb}" -AcceptAll -IgnoreReboot`,
            },
          ],
        },
      ],
      verification: [
        {
          label: "STATE INFORMATION — After Patch and Before Restart",
          command: WINDOWS_STATE_SNAPSHOT("After Patch and Before Restart", true),
          description: "Capture installed QFE state immediately after patch before rebooting.",
        },
        {
          label: "STATE INFORMATION — After Patch and After Restart",
          command: WINDOWS_STATE_SNAPSHOT("After Patch and After Restart"),
          description: "Confirm new LastBootUpTime and verify KB appears in Get-HotFix.",
        },
        {
          label: "Verify .NET Framework DLL build updated (After Patch)",
          command: `Get-ChildItem "$env:windir\\Microsoft.NET\\Framework64\\v4.0.30319\\mscorlib.dll", "$env:windir\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Web.dll" -ErrorAction SilentlyContinue | Select-Object FullName, @{N='FileVersion';E={$_.VersionInfo.FileVersion}}, @{N='ProductVersion';E={$_.VersionInfo.ProductVersion}} | Format-Table -AutoSize`,
          description: "Confirm ProductVersion / FileVersion incremented compared to your pre-patch snapshot.",
        },
      ],
      rollback: [
        {
          label: "Uninstall KB via wusa.exe",
          command: `wusa.exe /uninstall /kb:${kbNum} /quiet /norestart`,
        },
        {
          label: "Uninstall package via DISM (if wusa fails)",
          command: `DISM /Online /Get-Packages | findstr /I "${kb}"\nDISM /Online /Remove-Package /PackageName:<Exact_Package_Identity> /NoRestart`,
        },
      ],
      notes: [
        "When separate SSU and CU .msu files exist, always install SSU first and `cd ..` before extracting CU.",
        "Capture all three state snapshots (Before Patch, After Patch Before Restart, After Restart) for change evidence.",
        "For SQL Server updates, verify all listed SQL features report 'Succeeded' in the Summary log.",
      ],
    };
  }

  // ---------- RED HAT ENTERPRISE LINUX & ORACLE LINUX ELSA ----------
  if (vendor === "redhat" || vendor === "oracle_elsa") {
    const isElsa = vendor === "oracle_elsa";
    const advId = input.externalId;
    return {
      platform: isElsa
        ? "Oracle Linux 8 / 9 (ELSA / OVAL)"
        : "Red Hat Enterprise Linux 7 / 8 / 9 / 10",
      advisoryRef: advId,
      rebootRequired: input.rebootRequired ?? false,
      estimatedDowntime: input.rebootRequired
        ? "10–20 min (includes kernel reboot)"
        : "2–5 min (service restart)",
      preChecks: [
        {
          label: "Verify internal repo CA certificate & proxy bypass (Non-Prod / Air-Gapped)",
          command: `# Test repository TLS certificate:\ncurl -v --cacert /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem https://<repo-server>/rhel-<ver>-server-rpms/repodata/repomd.xml\n\n# Backup proxy environment & bypass internal repo IP:\nenv | grep -i proxy > /tmp/backup_proxy\nexport no_proxy="$no_proxy,<repo-server-ip>"\nls -la /etc/yum.repos.d/`,
          description: "Inspect *.repo files under /etc/yum.repos.d/ to confirm only approved patch repos are active.",
        },
        {
          label: "Refresh metadata, check security errata & host info",
          command: `dnf clean all && dnf repolist -v && echo "hostname: $(hostname)" && echo "IP Address: $(hostname -I)"\ndnf updateinfo && dnf updateinfo list security`,
        },
        {
          label: "CRITICAL CHECK — Verify whether java, jdk, or tzdata are in the update plan",
          command: `# Check if sensitive packages (java, jdk, tzdata) appear:\ndnf update --assumeno | grep -E "java|jdk|tzdata"\n\n# Confirm exclusions keep java, jdk, tzdata untouched:\ndnf update --exclude=java* --exclude=jdk* --exclude=tzdata* --assumeno | grep -E "java|jdk|tzdata"`,
          description: "If java/jdk/tzdata appear, ALWAYS apply --exclude flags to prevent breaking middleware runtimes.",
        },
        {
          label: "STATE INFORMATION — Before Patch and Before Restart",
          command: RHEL_STATE_SNAPSHOT("Before Patch and Before Restart"),
        },
      ],
      methods: [
        {
          id: "dnf_exclude",
          name: "dnf (Exclude java/jdk/tzdata)",
          badge: "Recommended",
          summary:
            "Standard production dry-run and apply workflow excluding Java, JDK, and tzdata packages to protect running applications.",
          bestFor: "RHEL 8 / 9 / 10 and Oracle Linux 8 / 9 servers",
          commands: [
            {
              label: "1. List planned update packages safely (dry-run)",
              command: `dnf update --exclude=java* --exclude=jdk* --exclude=tzdata* --assumeno`,
              description: "Review every Installing/Upgrading/Removing package before executing.",
            },
            {
              label: "2. Apply patch update (interactive review — press 'y' after verifying)",
              command: `dnf update --exclude=java* --exclude=jdk* --exclude=tzdata*`,
              description: "Wait until transaction completes and verify Installed/Upgraded/Removed summary.",
            },
            {
              label: "Alternative — Apply ONLY this specific advisory",
              command: `sudo dnf update --advisory=${advId} --exclude=java* --exclude=jdk* --exclude=tzdata* -y`,
            },
          ],
        },
        {
          id: "yum_legacy",
          name: "yum (RHEL 7 / OL 7 Legacy)",
          badge: "Legacy",
          summary:
            "Legacy yum workflow with standard runtime exclusions and optional kernel-debug/microcode/ca-cert holds.",
          bestFor: "RHEL 7 / Oracle Linux 7 environments",
          commands: [
            {
              label: "Dry-run security & package review",
              command: `yum clean all && yum repolist\nyum updateinfo && yum updateinfo list security\nyum update --exclude=java* --exclude=jdk* --exclude=tzdata* --assumeno`,
            },
            {
              label: "Optional extended exclusions (use only when required by app team)",
              command: `yum update --exclude=java* --exclude=jdk* --exclude=tzdata* --exclude=kernel-debug* --exclude=kernel-devel* --assumeno\n# Other selective holds if needed:\n# --exclude=ca-certificates* --exclude=copy-jdk-configs* --exclude=microcode_ctl*`,
            },
            {
              label: "Apply update after transaction review",
              command: `yum update --exclude=java* --exclude=jdk* --exclude=tzdata*`,
            },
          ],
        },
        {
          id: "needs_restart",
          name: "Post-Patch Service Restart",
          badge: "Ops",
          summary: "Check processes holding stale pre-patch libraries or requiring reboot.",
          bestFor: "OpenSSL, glibc, OpenSSH, httpd, database hosts",
          commands: [
            {
              label: "Detect services needing restart / reboot",
              command: `sudo dnf needs-restarting -r || echo "Reboot required"\nsudo dnf needs-restarting -s`,
            },
          ],
        },
      ],
      verification: [
        {
          label: "Confirm specific advisory is installed & check remaining security list",
          command: `dnf updateinfo && dnf updateinfo list security && echo "hostname: $(hostname)" && echo "IP Address: $(hostname -I)"\ndnf updateinfo list installed | grep -E "${advId}"`,
        },
        {
          label: "STATE INFORMATION — After Patch and Before Restart",
          command: RHEL_STATE_SNAPSHOT("After Patch and Before Restart"),
        },
        {
          label: "STATE INFORMATION — After Patch and After Restart",
          command: RHEL_STATE_SNAPSHOT("After Patch and After Restart"),
        },
      ],
      rollback: [
        {
          label: "Rollback last dnf / yum transaction",
          command: `sudo dnf history list\nsudo dnf history undo last -y`,
        },
        ...(isElsa
          ? [
              {
                label: "Revert default UEK kernel (if needed)",
                command: `sudo grubby --info=ALL | grep -E "index|title"\n# sudo grubby --set-default-index=<prev_index>`,
              },
            ]
          : []),
      ],
      notes: [
        "Always check `grep -E \"java|jdk|tzdata\"` before confirming an update to prevent unintended JVM/timezone upgrades.",
        isElsa
          ? "Check `uname -r` to confirm whether the host boots UEK (`kernel-uek`) or RHCK (`kernel`)."
          : "Verify internal repo CA certificate and `no_proxy` bypass in non-prod/air-gapped zones before running `dnf clean all`.",
      ],
    };
  }

  // ---------- ORACLE SOLARIS 11.4 SRU ----------
  if (vendor === "oracle_solaris") {
    const sruNum =
      input.externalId.match(/11\.4\.(\d+)/)?.[1] ||
      input.patchVersion?.match(/11\.4\.(\d+)/)?.[1] ||
      "XX";
    const beName = `sol.11.4.${sruNum}`;
    return {
      platform: "Oracle Solaris 11.4 (SPARC / x86_64)",
      advisoryRef: input.externalId,
      rebootRequired: input.rebootRequired ?? true,
      estimatedDowntime: "25–60 min (ISO prep, BE update, reboot)",
      preChecks: [
        {
          label: "STATE INFORMATION — Before SRU Upgrade (13-point evidence)",
          command: SOLARIS_STATE_SNAPSHOT("Before SRU Upgrade"),
        },
        {
          label: "Verify ISO SHA-256 checksum (Windows staging / Solaris host)",
          command: `# On Windows jump/download host:\ncertutil -hashfile "<path-to-sru.iso>" SHA256\n\n# On Solaris host:\ndigest -a sha256 <sru-repo-filename>.iso`,
          description: "Always confirm CPU architecture matches the host: SPARC (64-bit) vs x86_64!",
        },
        {
          label: "Backup critical system configs & JDK (before patching)",
          command: `mkdir -p /backup_solaris\ncp /etc/passwd /backup_solaris/passwd_bak\ncp /etc/shadow /backup_solaris/shadow_bak\ncp /etc/ssh/ssh_config /backup_solaris/ssh_config_bak\ncp /etc/ssh/sshd_config /backup_solaris/sshd_config_bak\n# Optional JDK archive (adjust JDK path as installed):\n# tar cvfpE - /usr/jdk/instances/<jdk-dir>/* | gzip > /backup_solaris/java_backup.tar.gz`,
        },
      ],
      methods: [
        {
          id: "iso_mount_be",
          name: "Offline ISO Mount + Boot Environment",
          badge: "Recommended",
          summary:
            "Mount base repo ISO and SRU incremental ISO via hsfs, switch IPS publisher, dry-run, and update into a new named Boot Environment.",
          bestFor: "Air-gapped / enterprise Solaris 11.4 servers",
          requiresDownload: true,
          commands: [
            {
              label: "1. Reset publisher & mount base + SRU ISOs",
              command: `pkg publisher\npkg unset-publisher solaris\nfind / -type f -name "*.iso" 2>/dev/null\n\nmount -f hsfs <path-to-sol-11_4-repo.iso> /repo\nmount -f hsfs <path-to-sol-11_4_SRU-incr-repo.iso> /sru`,
            },
            {
              label: "2. Configure local file:// IPS publishers",
              command: `pkg set-publisher -g file:///repo/repo/ solaris\npkg set-publisher -g file:///sru/repo/ solaris\npkg publisher`,
            },
            {
              label: "3. Dry-run update into named Boot Environment",
              command: `pkg update --be-name ${beName} -nv entire`,
              description: "Review all planned packages, zones, and kernel updates before applying.",
            },
            {
              label: "4. Apply SRU into new Boot Environment & reboot",
              command: `pkg update --be-name ${beName} --accept entire\nbeadm list\n\n# Capture 'After SRU Before Restart' state before running:\ninit 6`,
            },
          ],
        },
        {
          id: "build_iso",
          name: "Build SRU .iso from 10-Part .zip Bundle",
          badge: "Staging Prep",
          summary:
            "Combine all 10 SRU zip parts and verify SHA-256 digests with install-repo.ksh (watch for SPARC vs x86_64 mismatch!).",
          bestFor: "Preparing MOS SRU bundles before patching servers",
          requiresDownload: true,
          commands: [
            {
              label: "1. Confirm all 10 part .zip files + 1 install guide .zip & unzip guide",
              command: `cd /backup/sru${sruNum}\nls -la\nunzip <patch-install-guide>.zip\nchmod 775 install-repo.ksh`,
              description: "Verify filename says SOLARIS64 (for SPARC) or Solaris86-64 (for x86) — mismatched digests mean wrong architecture!",
            },
            {
              label: "2. Combine parts into bootable ISO with digest verification",
              command: `./install-repo.ksh -d . -I -c`,
              description: "-d: destination, -I: create ISO image, -c: compare SHA-256 digests against manifest.",
            },
            {
              label: "3. Transfer SRU bundle to target staging server via SFTP",
              command: `sftp <user>@<staging-server-ip>\n# Inside sftp prompt:\n# get /<source-path>/sru${sruNum}/* /<local-backup-path>/sru${sruNum}/\n# Compare ls -la byte sizes on both servers before running install-repo.ksh`,
            },
          ],
        },
      ],
      verification: [
        {
          label: "STATE INFORMATION — After SRU Upgrade Before Restart",
          command: SOLARIS_STATE_SNAPSHOT("After SRU Upgrade Before Restart"),
        },
        {
          label: "STATE INFORMATION — After SRU Upgrade After Restart & Service Check",
          command: `${SOLARIS_STATE_SNAPSHOT("After SRU Upgrade After Restart")}\nsvcs -xv`,
          description: "`svcs -xv` should return empty (no services in maintenance state).",
        },
      ],
      rollback: [
        {
          label: "Activate previous Boot Environment & reboot",
          command: `beadm list\npfexec beadm activate <previous-be-name>\npfexec init 6`,
        },
      ],
      notes: [
        "If `install-repo.ksh -c` reports digest mismatch, double-check you downloaded the matching architecture (SPARC 64-bit vs x86_64).",
        "Remove temporary staging copies from `/tmp/Patch` once copied to `/backup/sruXX` so root/tmp does not fill up.",
      ],
    };
  }

  // ---------- EDB / POSTGRESQL ----------
  if (vendor === "edb") {
    return {
      platform: "EDB Postgres Advanced Server / PostgreSQL 15–18",
      advisoryRef: input.externalId,
      rebootRequired: input.rebootRequired ?? false,
      estimatedDowntime: "1–5 min per node (rolling standby → primary)",
      preChecks: [
        {
          label: "Check current Postgres/EDB version, replication & active connections",
          command: `psql -U <db-user> -d <db-name> -c "SELECT version();"\npsql -U <db-user> -d <db-name> -c "SELECT client_addr, state, sync_state, replay_lag FROM pg_stat_replication;"`,
        },
        {
          label: "Verify recent backup & WAL archiving before upgrade",
          command: `barman list-backup --minimal || ls -lh /var/lib/edb/backups/`,
        },
      ],
      methods: [
        {
          id: "dnf_edb",
          name: "dnf / yum (RHEL / Oracle Linux)",
          badge: "Recommended",
          summary:
            "Patch standby replicas first from configured repo, verify replay lag, perform switchover, then patch former primary.",
          bestFor: "EDB EPAS / PEM / PostgreSQL on RHEL or Oracle Linux",
          commands: [
            {
              label: "Check & apply minor version upgrade",
              command: `sudo dnf check-update ${pkgList}\nsudo dnf update ${pkgList} -y\nsudo systemctl restart edb-as-16\nsudo systemctl status edb-as-16 --no-pager`,
              description: "Replace unit name (edb-as-15, edb-as-16, postgresql-16) to match your installed major version.",
            },
          ],
        },
        {
          id: "apt_edb",
          name: "apt (Ubuntu / Debian)",
          badge: "Debian",
          summary: "Minor security update workflow on Debian/Ubuntu deployments.",
          bestFor: "PostgreSQL / EDB on Ubuntu LTS or Debian",
          commands: [
            {
              label: "Upgrade packages via apt",
              command: `sudo apt-get update\nsudo apt-get install --only-upgrade -y ${pkgList}\nsudo systemctl restart edb-as-16`,
            },
          ],
        },
        {
          id: "rolling",
          name: "HA Rolling Sequence",
          badge: "Zero/Low Downtime",
          summary: "Safe patch order for EFM / Patroni / streaming replication clusters.",
          bestFor: "Production HA Postgres clusters",
          commands: [
            {
              label: "Node-by-node upgrade order",
              command: `# 1. Set HA maintenance mode (if using EFM / Patroni)\n# 2. Patch & restart STANDBY node(s) first and verify replay_lag = 0\n# 3. Perform controlled switchover to a patched standby\n# 4. Patch & restart former primary\n# 5. Re-enable HA auto-failover and validate cluster status`,
            },
          ],
        },
      ],
      verification: [
        {
          label: "Confirm updated version & extensions",
          command: `psql -U <db-user> -d <db-name> -c "SELECT version();"\npsql -U <db-user> -d <db-name> -c "SELECT extname, extversion FROM pg_extension;"`,
        },
      ],
      rollback: [
        {
          label: "Rollback minor RPM transaction",
          command: `sudo dnf history list\nsudo dnf history undo last -y`,
        },
      ],
      notes: [
        "Minor Postgres/EDB releases keep on-disk data format compatibility.",
        "Always check release notes for any post-upgrade `ALTER EXTENSION ... UPDATE` requirement.",
      ],
    };
  }

  // ---------- CUSTOM / CORPORATE VENDORS ----------
  const label = input.customVendorName || "Corporate Appliance / Middleware";
  return {
    platform: `${label} (${input.externalId})`,
    advisoryRef: input.externalId,
    rebootRequired: input.rebootRequired ?? false,
    estimatedDowntime: input.rebootRequired
      ? "Maintenance window with reboot"
      : "Varies by vendor",
    preChecks: [
      {
        label: "Backup running config, capture version & verify SHA-256 checksum",
        command: `# Record current version/build and export config backup\n# Linux/Solaris checksum:\nsha256sum <patch-bundle>\n# Windows checksum:\ncertutil -hashfile "<patch-bundle>" SHA256`,
      },
    ],
    methods: [
      {
        id: "vendor_standard",
        name: "Vendor Maintenance Upgrade",
        badge: "Standard",
        summary: `Follow ${label}'s official upgrade sequence for ${input.patchVersion || input.externalId}.`,
        bestFor: `${label} production & DR environments`,
        requiresDownload: true,
        commands: [
          {
            label: "Oracle WebLogic OPatch example (if applicable)",
            command: `$ORACLE_HOME/OPatch/opatch lsinventory\ncd <unzipped-patch-dir>\n$ORACLE_HOME/OPatch/opatch apply\n$ORACLE_HOME/OPatch/opatch lsinventory`,
          },
          {
            label: "VMware ESXi example (if applicable)",
            command: `esxcli system maintenanceMode set --enable true\nesxcli software profile update -d /vmfs/volumes/<datastore>/<bundle>.zip -p <profile-name>`,
          },
        ],
      },
    ],
    verification: [
      {
        label: "Verify target build & service health",
        command: `# Confirm version matches ${input.patchVersion || "advisory fixed build"}\n# Run authenticated vulnerability rescan to confirm remediation`,
      },
    ],
    rollback: [
      {
        label: "Revert configuration backup or VM snapshot",
        command: `# Restore backup/snapshot or run OPatch rollback:\n# $ORACLE_HOME/OPatch/opatch rollback -id <patch-id>`,
      },
    ],
    notes: [
      "Document exact vendor CLI steps in advisory triage notes for repeatable team execution.",
    ],
  };
}

export function generateGuidanceFromAdvisory(adv: AdvisoryDTO): PatchGuidance {
  return generatePatchGuidance({
    vendor: adv.vendor,
    externalId: adv.externalId,
    kbId: adv.kbId,
    patchVersion: adv.patchVersion,
    affectedPackages: adv.affectedPackages,
    rebootRequired: adv.rebootRequired,
    customVendorName: adv.customVendorName,
  });
}
