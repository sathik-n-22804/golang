package main

import "os"

// ============================================================
// CIS VALIDATION
// Contains:
//   CisValidation() ← cis_validation()
//
// Runs CIS security benchmark checks — file content, ownership,
// permissions, service state, package state, and same-content
// checks. Only executes for specific DCs; all others skip via
// early return from ShouldRunCisValidation().
//
// All worker functions live in helpers.go.
// Constants / slices live in types.go.
// ============================================================

// CisValidation
// Mirrors: def cis_validation()
func CisValidation() {

	// ── DC gate — skip entirely for non-CIS DCs ───────────────
	// Mirrors:
	//   dc_list = ["UAE1", "UAE2", "NCC1", "NCC2", "INEC1", "INEC2", "IN1ZCORP"]
	//   report_file_paths = ["/opt/report.txt", "/root/report.txt"]
	//   if not should_run_cis_validation(dc_list, report_file_paths): return
	dcList := []string{"UAE1", "UAE2", "NCC1", "NCC2", "INEC1", "INEC2", "IN1ZCORP"}
	reportFilePaths := []string{"/opt/report.txt", "/root/report.txt"}

	if !ShouldRunCisValidation(dcList, reportFilePaths) {
		return
	}

	// ── sudo / file checks ────────────────────────────────────

	// Mirrors: sudo_check(cis_path, cis_checkline, "ssh_config")
	SudoCheck(CisPath, CisCheckline, "ssh_config")

	// Mirrors: sudo_check(cis_path_8, cis_checkline_7, "cron_allow")
	SudoCheck(CisPath8, CisCheckline7, "cron_allow")

	// Mirrors: check_file_list(cis_path_1, cis_checkline_2, "Sysctl Config")
	CheckFileList(CisPath1, CisCheckline2, "Sysctl Config")

	// Mirrors: check_file_list(cis_path_2, cis_checkline_3, "Hardening Config")
	CheckFileList(CisPath2, CisCheckline3, "Hardening Config")

	// Mirrors: check_file(cis_path_3, cis_checkline_4, "Core Config")
	CheckFile(CisPath3, CisCheckline4, "Core Config")

	// Mirrors: check_file(cis_path_4, cis_checkline_5, "Logrotate Alternative")
	CheckFile(CisPath4, CisCheckline5, "Logrotate Alternative")

	// Mirrors: check_file(cis_path_5, cis_checkline_5, "Logrotate dpkg")
	CheckFile(CisPath5, CisCheckline5, "Logrotate dpkg")

	// Mirrors: check_file(cis_path_6, cis_checkline_5, "Logrotate apt")
	CheckFile(CisPath6, CisCheckline5, "Logrotate apt")

	// Mirrors: check_file(cis_path_7, cis_checkline_6, "rsyslog Service")
	CheckFile(CisPath7, CisCheckline6, "rsyslog Service")

	// Mirrors: check_file(cis_path_9[0], cis_checkline_8, "Bashrc Config")
	CheckFile(CisPath9[0], CisCheckline8, "Bashrc Config")

	// Mirrors: check_file(cis_path_9[1], cis_checkline_8, "Profile Config")
	CheckFile(CisPath9[1], CisCheckline8, "Profile Config")

	// Mirrors: check_file(cis_path_11, cis_line_to_check_10, "Security Controls")
	CheckFile(CisPath11, CisLineToCheck10, "Security Controls")

	// Mirrors: check_file(cis_path_12, cis_line_to_check_11, "System Configuration")
	CheckFile(CisPath12, CisLineToCheck11, "System Configuration")

	// ── Ownership check ───────────────────────────────────────
	// Mirrors: check_file_ownership("/var/log/sas.log", "root", "sas", "ownership_sas_log")
	CheckFileOwnership("/var/log/sas.log", "root", "sas", "ownership_sas_log")

	// ── File permission checks ────────────────────────────────
	// Mirrors: check_file_permission(cis_log_files, "640", "File Permission 640")
	CheckFilePermission(CisLogFiles, "640", "File Permission 640")

	// Mirrors: check_file_permission(cis_path_files_700, "700", "File Permission 700")
	CheckFilePermission(CisPathFiles700, "700", "File Permission 700")

	// Mirrors: check_file_permission(cis_path_files_600, "600", "File Permission 600")
	CheckFilePermission(CisPathFiles600, "600", "File Permission 600")

	// Mirrors: check_file_permission(cis_path_files_400, "400", "File Permission 400")
	CheckFilePermission(CisPathFiles400, "400", "File Permission 400")

	// Mirrors:
	//   for ossec_file in cis_path_files_0755:
	//       if os.path.exists(ossec_file):
	//           check_file_permission_sudo([ossec_file], "755", "File Permission 755")
	//
	// NOTE: Only files that exist are checked — missing files are silently skipped.
	// check_file_permission (non-sudo) logs missing files; check_file_permission_sudo
	// does not — this per-file existence gate is intentional in Python.
	for _, ossecFile := range CisPathFiles0755 {
		if _, err := os.Stat(ossecFile); err == nil {
			CheckFilePermissionSudo([]string{ossecFile}, "755", "File Permission 755")
		}
	}

	// ── Service check ─────────────────────────────────────────
	// Mirrors: service_check("rsync.service", "rsync Service check")
	ServiceCheck("rsync.service", "rsync Service check")

	// ── Package checks ────────────────────────────────────────
	// Mirrors: uninstalled_packages("tcpd", "Uninstalled Packages check")
	// NOTE: Python comment says "installed Packages" but calls uninstalled_packages —
	// the comment is wrong; the code is correct. We follow the code.
	UninstalledPackages("tcpd", "Uninstalled Packages check")

	// Mirrors: uninstalled_packages("nftables", "Uninstalled Packages check")
	UninstalledPackages("nftables", "Uninstalled Packages check")

	// ── Same-content check ────────────────────────────────────
	// Mirrors:
	//   file_pairs_to_check = [
	//       ("/etc/motd", "/etc/issue"),
	//       ("/etc/motd", "/etc/issue.net")
	//   ]
	//   same_content(file_pairs_to_check, "Same Content Check")
	filePairsToCheck := [][2]string{
		{"/etc/motd", "/etc/issue"},
		{"/etc/motd", "/etc/issue.net"},
	}
	SameContent(filePairsToCheck, "Same Content Check")

	// ── DC-specific additional sudo check ────────────────────
	// Mirrors:
	//   if should_run_check(dc_list, report_file_paths):
	//       sudo_check(cis_path, cis_checkline_1, "Security Controls")
	//
	// NOTE: should_run_check and should_run_cis_validation are two different
	// functions with different matching logic. should_run_check is the generic
	// version; should_run_cis_validation is the stricter CIS-specific one.
	// This final block deliberately uses should_run_check (not cis_validation).
	if ShouldRunCheck(dcList, reportFilePaths) {
		SudoCheck(CisPath, CisCheckline1, "Security Controls")
	}
}