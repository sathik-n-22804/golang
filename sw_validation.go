package main

import (
	"fmt"
	"os"
	"strings"
)

// ============================================================
// SW VALIDATION
// Contains:
//   IsDisabled()           ← isdisabled(default_disable_list, client_vars)
//   IsEnabled()            ← isenabled(default_enable_service_list, client_vars)
//   CustomDebValidation()  ← custom_deb_validation(client_vars)
//   ContainerValidation()  ← container_validation()
//   SwValidation()         ← sw_validation(client_vars, args)
// ============================================================

// ------------------------------------------------------------
// IsDisabled
// Mirrors: def isdisabled(default_disable_list, client_vars)
//
// Checks every service in default_disable_list is both
// disabled (systemctl is-enabled → non-zero) AND
// inactive (systemctl is-active  → non-zero).
// NVMe_OF_initiator profile: lvm2-monitor.service is removed
// from the list before checking (it must stay enabled there).
// ------------------------------------------------------------
func IsDisabled(defaultDisableList []string, clientVars map[string]string) {
	// Work on a local copy so the global DefaultDisableList is not mutated.
	disableList := make([]string, len(defaultDisableList))
	copy(disableList, defaultDisableList)

	// NVMe_OF_initiator: lvm2-monitor.service should NOT be in the disabled list
	// Mirrors: if client_vars['zac_os_profile'] == "NVMe_OF_initiator":
	//              default_disable_list.remove('lvm2-monitor.service')
	if clientVars["zac_os_profile"] == "NVMe_OF_initiator" {
		removeFromSlice(&disableList, "lvm2-monitor.service")
	}

	// Collect every service that is BOTH enabled AND active
	listAllEnabledService := []string{}
	for _, svc := range disableList {
		statusEnabled := RunCmd(fmt.Sprintf("systemctl is-enabled %s", svc))
		statusActive := RunCmd(fmt.Sprintf("systemctl is-active %s", svc))
		if statusEnabled == 0 && statusActive == 0 {
			listAllEnabledService = append(listAllEnabledService, svc)
		}
	}

	// Build per-service result entries
	serviceDisabled := []ValidationEntry{}
	flag := []int{}
	for _, service := range disableList {
		if contains(listAllEnabledService, service) {
			// Service is still running → FAIL
			serviceDisabled = append(serviceDisabled, ValidationEntry{
				Name:     service,
				Expected: "disabled",
				Actual:   "enabled",
				State:    "False",
			})
			flag = append(flag, 1)
		} else {
			// Service is properly disabled/inactive → PASS
			serviceDisabled = append(serviceDisabled, ValidationEntry{
				Name:     service,
				Expected: "disabled",
				Actual:   "disabled",
				State:    "True",
			})
		}
	}

	AppendList("Services",
		"Disabled services",
		"Expected service should be disabled and stopped",
		"service",
		serviceDisabled, flag)
}

// ------------------------------------------------------------
// IsEnabled
// Mirrors: def isenabled(default_enable_service_list, client_vars)
//
// Checks every service in default_enable_service_list is both
// enabled AND active.
// Also hard-checks wazuh-agent via ps (not systemctl).
// NVMe_OF_initiator profile: adds lvm2-monitor.service to list.
// ------------------------------------------------------------
func IsEnabled(defaultEnableServiceList []string, clientVars map[string]string) {
	// Work on a local copy to avoid mutating the global slice
	enableList := make([]string, len(defaultEnableServiceList))
	copy(enableList, defaultEnableServiceList)

	// NVMe_OF_initiator: lvm2-monitor.service must be enabled
	// Mirrors: if client_vars['zac_os_profile'] == "NVMe_OF_initiator":
	//              default_enable_service_list.append('lvm2-monitor.service')
	if clientVars["zac_os_profile"] == "NVMe_OF_initiator" {
		enableList = append(enableList, "lvm2-monitor.service")
	}

	// Collect every service that is BOTH enabled AND active
	listAllEnabledService := []string{}
	for _, svc := range enableList {
		statusEnabled := RunCmd(fmt.Sprintf("systemctl is-enabled %s", svc))
		statusActive := RunCmd(fmt.Sprintf("systemctl is-active %s", svc))
		if statusEnabled == 0 && statusActive == 0 {
			listAllEnabledService = append(listAllEnabledService, svc)
		}
	}

	serviceEnabled := []ValidationEntry{}
	flag := []int{}

	// ── wazuh-agent: checked via ps, not systemctl ────────────
	// Mirrors: wazuh_status = call("ps -ef | grep wazuh-agent | grep -v grep", ...)
	wazuhStatus := RunCmd("ps -ef | grep wazuh-agent | grep -v grep")
	if wazuhStatus == 0 {
		serviceEnabled = append(serviceEnabled, ValidationEntry{
			Name:     "wazuh-agent.service",
			Expected: "enabled",
			Actual:   "enabled",
			State:    "True",
		})
	} else {
		serviceEnabled = append(serviceEnabled, ValidationEntry{
			Name:     "wazuh-agent.service",
			Expected: "enabled",
			Actual:   "disabled",
			State:    "False",
		})
		flag = append(flag, 1)
	}

	// ── remaining services ────────────────────────────────────
	for _, service := range enableList {
		if !contains(listAllEnabledService, service) {
			serviceEnabled = append(serviceEnabled, ValidationEntry{
				Name:     service,
				Expected: "enabled",
				Actual:   "disabled",
				State:    "False",
			})
			flag = append(flag, 1)
		} else {
			serviceEnabled = append(serviceEnabled, ValidationEntry{
				Name:     service,
				Expected: "enabled",
				Actual:   "enabled",
				State:    "True",
			})
		}
	}

	AppendList("Services",
		"Enabled Services",
		"Expected service should be enabled and started",
		"service",
		serviceEnabled, flag)
}

// ------------------------------------------------------------
// CustomDebValidation
// Mirrors: def custom_deb_validation(client_vars)
//
// Validates Zoho-specific custom .deb packages are installed
// from the Zoho internal dpkg admin directories.
// Handles NIC variant, laurel binary fallback, DC-specific
// remove-lists (SecureApt, AuditdPam, AMD fix, VM disk).
// ------------------------------------------------------------
func CustomDebValidation(clientVars map[string]string) {
	// ── Gather installed custom deb packages ──────────────────
	installedCustDebList := []string{}
	adminDirs := []string{
		"/var/lib/zohorpmdbkvm/",
		"/var/lib/zohorpmdb",
		"/var/lib/zohorpmdbcontainer/",
	}
	for _, dir := range adminDirs {
		out, err := RunCmdOutput(
			fmt.Sprintf("dpkg-query --admindir=%s -f '${binary:Package}\\n' -W", dir))
		if err == nil && out != "" {
			for _, pkg := range strings.Fields(out) {
				installedCustDebList = append(installedCustDebList, pkg)
			}
		}
	}

	// Add zoho-archive-keyring if present in standard dpkg
	keyRing, _ := RunCmdOutput("dpkg -l | awk '/zoho-archive-keyring/ {print $2}'")
	if keyRing != "" && !contains(installedCustDebList, keyRing) {
		installedCustDebList = append(installedCustDebList, keyRing)
	}

	dc := clientVars["dcspecific_DCName"]

	// Detect AMD CPU model for amd-fix package decision
	amdFix, _ := RunCmdOutput(
		`cat /proc/cpuinfo | grep -i "model name" | cut -d : -f 2 | grep AMD | grep -o "7[0-9][0-9][0-9]" | uniq`)

	// ── Build working copy of CustDebPkgList ──────────────────
	// Python mutates the global cust_deb_pkg_list in-place.
	// We work on a local copy to be safe.
	workingList := make([]string, len(CustDebPkgList))
	copy(workingList, CustDebPkgList)

	// ── Conditional remove-list (mirrors Python remove_list) ──
	type removeRule struct {
		condition bool
		packages  []string
	}
	removeRules := []removeRule{
		{!contains(SecureAptEnabledDCs, dc),
			[]string{"zoho-secure-apt", "zoho-archive-keyring"}},
		{!contains(AuditdPamEnabledDCs, dc),
			[]string{"zoho-nic-laurel.0.6.3", "zoho-debian-common-pam-files.1.0"}},
		{clientVars["bootdrive"] == VmDisk,
			[]string{"zoho-debian-containerhost-files.1.0",
				"zoho-debian-kvmhost-files.1.0",
				"zoho-debian-amd-fix.1.0"}},
		{!strings.Contains(strings.ToUpper(clientVars["profile_name"]), "KVM"),
			[]string{"zoho-debian-kvmhost-files.1.0"}},
		{!strings.Contains(clientVars["profile_name"], "CONTAINER"),
			[]string{"zoho-debian-containerhost-files.1.0"}},
		{!contains([]string{"7000", "7100", "7200", "7300", "7400", "7500"}, amdFix),
			[]string{"zoho-debian-amd-fix.1.0"}},
	}
	for _, rule := range removeRules {
		if rule.condition {
			for _, pkg := range rule.packages {
				removeFromSlice(&workingList, pkg)
			}
		}
	}

	// ── NIC variant: replace expected kvmhost package name ────
	// if the -nic variant is already installed, expect -nic instead
	if contains(installedCustDebList, "zoho-debian-kvmhost-files.1.0-nic") &&
		contains(workingList, "zoho-debian-kvmhost-files.1.0") {
		for i, v := range workingList {
			if v == "zoho-debian-kvmhost-files.1.0" {
				workingList[i] = "zoho-debian-kvmhost-files.1.0-nic"
				break
			}
		}
	}

	// ── common-files: remove whichever variant is NOT installed
	pkgToRemove := "zoho-debian-common-files.1.0-nic"
	if contains(installedCustDebList, "zoho-debian-common-files.1.0") {
		pkgToRemove = "zoho-debian-common-files.1.0"
	}
	removeFromSlice(&workingList, pkgToRemove)

	// ── laurel version swap ───────────────────────────────────
	if contains(installedCustDebList, "zoho-nic-laurel.0.6.0") &&
		contains(workingList, "zoho-nic-laurel.0.6.3") {
		for i, v := range workingList {
			if v == "zoho-nic-laurel.0.6.3" {
				workingList[i] = "zoho-nic-laurel.0.6.0"
				break
			}
		}
	}

	// ── Per-package check loop ────────────────────────────────
	custDebList := []ValidationEntry{}
	flag := []int{}

	for _, pkg := range workingList {
		switch {
		// ── Special case: kvmhost (either base or -nic is acceptable)
		case pkg == "zoho-debian-kvmhost-files.1.0":
			kvmInstalled := contains(installedCustDebList, pkg) ||
				contains(installedCustDebList, "zoho-debian-kvmhost-files.1.0-nic")
			if !kvmInstalled {
				custDebList = append(custDebList, ValidationEntry{
					Name:     pkg,
					Desc:     fmt.Sprintf("%s or zoho-debian-kvmhost-files.1.0-nic should be installed", pkg),
					Type:     "custom deb",
					Expected: "installed",
					Actual:   "not installed",
					State:    "False",
				})
				flag = append(flag, 1)
			} else {
				actualPkg := pkg
				if !contains(installedCustDebList, pkg) {
					actualPkg = "zoho-debian-kvmhost-files.1.0-nic"
				}
				custDebList = append(custDebList, ValidationEntry{
					Name:     pkg,
					Desc:     fmt.Sprintf("%s or zoho-debian-kvmhost-files.1.0-nic should be installed", pkg),
					Type:     "custom deb",
					Expected: "installed",
					Actual:   fmt.Sprintf("%s installed", actualPkg),
					State:    "True",
				})
			}

		// ── Package not found in installed list
		case !contains(installedCustDebList, pkg):
			// laurel: binary fallback check
			if strings.Contains(pkg, "zoho-nic-laurel") {
				laurelBinary := ""
				for _, lpath := range []string{"/usr/local/sbin/laurel"} {
					info, err := os.Stat(lpath)
					if err == nil && !info.IsDir() {
						// Check executable bit (mirrors os.access(lpath, os.X_OK))
						if info.Mode()&0111 != 0 {
							laurelBinary = lpath
							break
						}
					}
				}
				// Fallback: which laurel
				if laurelBinary == "" {
					lb, _ := RunCmdOutput("which laurel 2>/dev/null")
					laurelBinary = lb
				}
				if laurelBinary != "" {
					custDebList = append(custDebList, ValidationEntry{
						Name:     pkg,
						Desc:     fmt.Sprintf("%s should be installed", pkg),
						Type:     "custom deb",
						Expected: "installed",
						Actual:   fmt.Sprintf("binary found at %s", laurelBinary),
						State:    "True",
					})
				} else {
					custDebList = append(custDebList, ValidationEntry{
						Name:     pkg,
						Desc:     fmt.Sprintf("%s should be installed", pkg),
						Type:     "custom deb",
						Expected: "installed",
						Actual:   "not installed",
						State:    "False",
					})
					flag = append(flag, 1)
				}
			} else {
				// Standard missing package
				custDebList = append(custDebList, ValidationEntry{
					Name:     pkg,
					Desc:     fmt.Sprintf("%s should be installed", pkg),
					Type:     "custom deb",
					Expected: "installed",
					Actual:   "not installed",
					State:    "False",
				})
				flag = append(flag, 1)
			}

		// ── Package is installed
		default:
			custDebList = append(custDebList, ValidationEntry{
				Name:     pkg,
				Desc:     fmt.Sprintf("%s should be installed", pkg),
				Type:     "custom deb",
				Expected: "installed",
				Actual:   "installed",
				State:    "True",
			})
		}
	}

	AppendList("OS Packages",
		"Custom Deb Validation",
		"should have expected custom deb packages installed",
		"custom deb",
		custDebList, flag)
}

// ------------------------------------------------------------
// ContainerValidation
// Mirrors: def container_validation()
//
// Runs validations for container-type machines.
// Called from main() when virt_what == "container".
// ------------------------------------------------------------
func ContainerValidation(osDistro string) {
	// ── Get installed package list ────────────────────────────
	installedRpmListRaw, _ := RunCmdOutput("dpkg-query -f '${binary:Package}\\n' -W")
	installedRpmList := strings.Fields(installedRpmListRaw)

	// Mirrors: ipvalidation(hostname)
	IpValidation(Hostname)

	// Mirrors: check_apparmor({})  — empty client_vars for containers
	CheckApparmor(map[string]string{})

	// Mirrors: check_resolver()
	CheckResolver()

	// Mirrors: check_port_listening()
	CheckPortListening()

	// Mirrors: check_iptables({})
	CheckIptables(map[string]string{})

	// Mirrors: check_bash_login_users({})
	CheckBashLoginUsers(map[string]string{})

	// Mirrors: check_rm_trash()
	CheckRmTrash()

	// Mirrors: if 'OSQuery' in perm_755: perm_755.pop('OSQuery')
	// Access() uses the global Perm755 map — remove OSQuery for containers
	delete(Perm755, "OSQuery")

	// Mirrors: access()
	Access()

	moduleOsconf := "OS Config"

	// ── Config file checks ────────────────────────────────────
	OpenAFile("/usr/lib/systemd/system/getty@.service",
		`ExecStart=-/sbin/agetty --long-hostname(.*)`,
		"Long Hostname", moduleOsconf)
	OpenAFile("/etc/ssh/sshd_config", "UseDNS no", "Reverse DNS Lookup", moduleOsconf)
	OpenAFile("/etc/ssh/sshd_config", `(.*)REMOTE_USER(.*)`, "Remote User Environment", moduleOsconf)
	OpenAFile("/etc/ssh/sshd_config", "X11Forwarding no", "X11Forwarding", moduleOsconf)
	OpenAFile("/etc/ssh/sshd_config", "PermitRootLogin no", "Permit root login", moduleOsconf)

	// Mirrors: sudopermissions(PATCHER_SUDO, "patcher", {})
	SudoPermissions(PatcherSudo, "patcher", map[string]string{})

	// ── Package list build (container-specific) ───────────────
	// Python mutates the global origlist in-place; we use a local working copy.
	workingPkgList := make([]string, len(Origlist))
	copy(workingPkgList, Origlist)

	// Mirrors the container package selection cascade:
	//   if os_distro == os_version_container   → deb11.7 container path
	//   if "12.9" in os_distro                 → deb12.9 container path
	//   elif "12." in os_distro                → deb12.6 container path
	//   else                                   → generic container pkg
	//
	// NOTE: Python uses if/if (not if/elif) for the first two blocks,
	// meaning BOTH deb11 and deb12 branches can fire if the first
	// condition also matched. We preserve that exact if/if/elif/else order.

	if osDistro == OsVersionContainer {
		// Remove ignored packages for deb11.7 container
		for _, i := range OriglistPkgIgContainerDebian117 {
			removeFromSlice(&workingPkgList, i)
		}
		workingPkgList = append(workingPkgList, OriglistContainerPkg...)
		workingPkgList = append(workingPkgList, OriglistPkgDebian117...)
	}

	if strings.Contains(osDistro, "12.9") {
		for _, i := range OriglistPkgIgContainerDebian12 {
			removeFromSlice(&workingPkgList, i)
		}
		workingPkgList = append(workingPkgList, OriglistContainerPkgDeb12...)
		workingPkgList = append(workingPkgList, OriglistPkgDebian129...)
	} else if strings.Contains(osDistro, "12.") {
		for _, i := range OriglistPkgIgContainerDebian12 {
			removeFromSlice(&workingPkgList, i)
		}
		workingPkgList = append(workingPkgList, OriglistContainerPkgDeb12...)
		workingPkgList = append(workingPkgList, OriglistPkgDebian126...)
	} else {
		workingPkgList = append(workingPkgList, OriglistContainerPkg...)
	}

	// Mirrors: funcforpkg(origlist, installed_rpm_list, PackagesNotInstalled, "Required PACKAGES INSTALLED")
	FuncForPkg(workingPkgList, installedRpmList, &PackagesNotInstalled, "Required PACKAGES INSTALLED")

	// Mirrors: for name, puppet_bin in puppet_binary.items(): is_file_symlink(puppet_bin, name)
	for name, puppetBin := range PuppetBinary {
		IsFileSymlink(puppetBin, name)
	}

	// Mirrors: for name, log in logs_config.items(): openafile(logrotate_syslog_config, log, name, "OS Config")
	for name, log := range LogsConfig {
		OpenAFile(LogrotateSyslogConfig, log, name, "OS Config")
	}

	// Mirrors: service_status_cont(service_status_container)
	ServiceStatusCont(ContainerProcesses)
}

// ------------------------------------------------------------
// SwValidation
// Mirrors: def sw_validation(client_vars, args)
//
// Main software validation orchestrator for non-container machines.
// Called from main() for both --detail and --all modes.
// `serverAllocation` mirrors: args.server_allocation
// `osDistro` mirrors the global os_distro
// ------------------------------------------------------------
func SwValidation(clientVars map[string]string, serverAllocation bool, osDistro string) {

	// ── Get installed package list ────────────────────────────
	// Mirrors: installed_rpm_list = check_output("dpkg-query ...").decode().strip().split()
	installedRpmListRaw, _ := RunCmdOutput("dpkg-query -f '${binary:Package}\\n' -W")
	installedRpmList := strings.Fields(installedRpmListRaw)

	// Store in global for other uses (e.g. is_kvm_package_exits)
	PackageMu.Lock()
	InstalledRpmList = installedRpmList
	PackageMu.Unlock()

	// ── Service checks ────────────────────────────────────────
	IsDisabled(DefaultDisableList, clientVars)
	IsEnabled(DefaultEnableServiceList, clientVars)
	IsServiceMasked(MaskedService)

	// ── System config checks ──────────────────────────────────
	CheckPortListening()
	CheckIptables(clientVars)
	CheckBashLoginUsers(clientVars)
	CheckRmTrash()

	// ── Access / permissions / ownership ─────────────────────
	// Mirrors: access()  [defined in access_validation.go]
	Access()

	// ── Kernel and OS ─────────────────────────────────────────
	// OS version check is commented-out in Python; we preserve that.
	// Mirrors: #os_version_check(client_vars, os_distro)
	KernelVersionCheck(KernelVersion, OsDefaultVersion)
	IpValidation(Hostname)

	// ── Time / NTP ────────────────────────────────────────────
	CheckTimeZone(TimeZone, clientVars)
	CheckTimeZoneInfo(TzInfo, clientVars)
	CheckNtpTimeLag(NtpTimeLagThreshold, clientVars)
	CheckNtpSourceSync(clientVars)

	// ── Security ──────────────────────────────────────────────
	CheckApparmor(clientVars)

	// Secure boot: only for specific DCs
	// Mirrors: if client_vars['dcspecific_DCName'] in SECURE_BOOT_ENABLED_DCs:
	if contains(SecureBootEnabledDCs, clientVars["dcspecific_DCName"]) {
		CheckSecureBoot()
	}

	CheckZohoUnlockBootEntry(clientVars)
	CheckResolver()

	// ── Hugepage check (KVM only) ─────────────────────────────
	// Mirrors:
	//   try:
	//     if client_vars['partition_type'] == partition_type_kvm:
	//         check_hugepage()
	//   except (TypeError, KeyError): → "Variables partition_type should be exists..."
	partitionType, ptOk := clientVars["partition_type"]
	if !ptOk {
		AppendEntry("OS Properties", ValidationEntry{
			Name:     "Hugepage Configuration",
			Desc:     fmt.Sprintf("Variables partition_type should be exists in %s file", OsProperties),
			Type:     "variables",
			Expected: "exists",
			Actual:   "not exists",
			State:    "False",
		})
	} else if partitionType == PartitionTypeKvm {
		CheckHugepage()
	}

	// ── Package validation ────────────────────────────────────
	// Mirrors the large try/except block around the if/elif package cascade.
	// INTENTIONAL DEVIATION (documented):
	//   Python catches (TypeError, KeyError) for the whole block but the individual
	//   .get() calls inside mean many missing-key paths are silently ignored.
	//   Go checks each key explicitly and emits the correct error entry.
	ptVal, ptExists := clientVars["partition_type"]
	bdVal, bdExists := clientVars["bootdrive"]
	// INTENTIONAL DEVIATION — documented bug fix:
	// Python accesses client_vars['profile_name'] without .get() inside the try block.
	// If profile_name is missing, Python immediately throws KeyError → jumps to except →
	// prints the "Package Validation" error. In Go, map access returns "" silently,
	// so we must check existence explicitly to replicate the intended KeyError behaviour.
	profileName, profileExists := clientVars["profile_name"]

	if !ptExists || !bdExists || !profileExists {
		AppendEntry("OS Properties", ValidationEntry{
			Name:     "Package Validation",
			Desc:     fmt.Sprintf("Variables partition_type, bootdrive and profile_name should be exists in %s file", OsProperties),
			Type:     "variables",
			Expected: "exists",
			Actual:   "not exists",
			State:    "False",
		})
	} else {
		// Work on a local copy of Origlist — Python mutates the global in-place
		workingPkgList := make([]string, len(Origlist))
		copy(workingPkgList, Origlist)

		switch {
		// ── KVM + Debian11.7 ──────────────────────────────────
		case ptVal == PartitionTypeKvm && strings.Contains(profileName, OsVersion):
			for _, i := range OriglistPkgIgDebian117 {
				removeFromSlice(&workingPkgList, i)
			}
			workingPkgList = append(workingPkgList, OriglistKvmPkg...)
			workingPkgList = append(workingPkgList, OriglistPkgDebian117...)

		// ── KVM + Debian12 ────────────────────────────────────
		case ptVal == PartitionTypeKvm && strings.HasPrefix(profileName, OsVersion12):
			for _, i := range OriglistPkgIgDebian12 {
				removeFromSlice(&workingPkgList, i)
			}
			workingPkgList = append(workingPkgList, OriglistKvmPkg...)
			workingPkgList = append(workingPkgList, OriglistPkgDebian12...)

		// ── KVM (generic) ─────────────────────────────────────
		case ptVal == PartitionTypeKvm:
			workingPkgList = append(workingPkgList, OriglistKvmPkg...)

		// ── Container + Debian12 ──────────────────────────────
		case ptVal == PartitionTypeCont && strings.HasPrefix(profileName, OsVersion12):
			for _, i := range OriglistPkgIgDebian12 {
				removeFromSlice(&workingPkgList, i)
			}
			workingPkgList = append(workingPkgList, OriglistPkgDebian126...)
			workingPkgList = append(workingPkgList, OriglistContainerPkgDeb12...)

		// ── Container (generic) ───────────────────────────────
		case ptVal == PartitionTypeCont:
			for _, i := range OriglistPkgIgDebian117 {
				removeFromSlice(&workingPkgList, i)
			}
			workingPkgList = append(workingPkgList, OriglistPkgDebian117...)
			workingPkgList = append(workingPkgList, OriglistContainerPkg...)

		// ── Debian 13 ─────────────────────────────────────────
		case strings.Contains(profileName, "13") || strings.Contains(osDistro, "13."):
			for _, i := range OriglistPkgIgDebian13 {
				removeFromSlice(&workingPkgList, i)
			}
			workingPkgList = append(workingPkgList, OriglistPkgDebian13...)

			if ptVal == PartitionTypeCont {
				workingPkgList = append(workingPkgList, OriglistContainerPkgDeb13...)
			}
			if bdVal == VmDisk {
				workingPkgList = append(workingPkgList, OriglistVmPkg...)
				// Remove hardware packages not present on VMs
				vmRemoveList := append(OriglistIgVmPkg, "hdparm")
				for _, pkg := range vmRemoveList {
					removeFromSlice(&workingPkgList, pkg)
				}
			}

		// ── VM + Debian11 ─────────────────────────────────────
		case bdVal == VmDisk &&
			(strings.Contains(profileName, OsVersion) || strings.HasPrefix(profileName, OsVersion11)):
			for _, i := range OriglistPkgIgDebian117 {
				removeFromSlice(&workingPkgList, i)
			}
			for _, i := range OriglistIgVmPkg {
				removeFromSlice(&workingPkgList, i)
			}
			workingPkgList = append(workingPkgList, OriglistVmPkg...)
			workingPkgList = append(workingPkgList, OriglistPkgDebian117...)
			if contains(OsVersion1111, profileName) {
				removeFromSlice(&workingPkgList, "linux-image-5.10.191")
			}

		// ── VM + Debian12 ─────────────────────────────────────
		case bdVal == VmDisk && strings.Contains(profileName, OsVersion12):
			for _, i := range OriglistPkgIgDebian12 {
				removeFromSlice(&workingPkgList, i)
			}
			for _, i := range OriglistIgVmPkg {
				removeFromSlice(&workingPkgList, i)
			}
			workingPkgList = append(workingPkgList, OriglistPkgDebian12...)

		// ── VM (generic) ──────────────────────────────────────
		case bdVal == VmDisk:
			workingPkgList = append(workingPkgList, OriglistVmPkg...)

		// ── Debian12 (physical) ───────────────────────────────
		case strings.Contains(profileName, OsVersion12):
			for _, i := range OriglistPkgIgDebian12 {
				removeFromSlice(&workingPkgList, i)
			}
			workingPkgList = append(workingPkgList, OriglistPkgDebian12...)

		// ── Debian11 (physical) / SAN ─────────────────────────
		case strings.Contains(profileName, OsVersion) ||
			ptVal == PartitionTypeSan ||
			strings.HasPrefix(profileName, OsVersion11):
			for _, i := range OriglistPkgIgDebian117 {
				removeFromSlice(&workingPkgList, i)
			}
			workingPkgList = append(workingPkgList, OriglistPkgDebian117...)
			if contains(OsVersion1111, profileName) {
				removeFromSlice(&workingPkgList, "linux-image-5.10.191")
			}
		}

		// ── SRIOV / vf interface: remove tcpdump ─────────────
		// Mirrors:
		//   if_name = open("/sys/class/net/bond0/bonding/primary").read()
		//   if "vf" in if_name or "sriov" in profile_name: origlist.remove('tcpdump')
		ifName := ""
		if data, err := os.ReadFile("/sys/class/net/bond0/bonding/primary"); err == nil {
			ifName = strings.TrimSpace(string(data))
		}
		if strings.Contains(ifName, "vf") ||
			strings.Contains(strings.ToLower(profileName), "sriov") {
			removeFromSlice(&workingPkgList, "tcpdump")
		}

		// ── NVMe-OF target: remove mdadm ─────────────────────
		profileLower := strings.ToLower(clientVars["profile_name"])
		if strings.Contains(profileLower, "nvme_of_target") ||
			strings.Contains(profileLower, "nvme-of-target") {
			removeFromSlice(&workingPkgList, "mdadm")
		}

		// ── Run package check ─────────────────────────────────
		// Mirrors: funcforpkg(origlist, installed_rpm_list, PackagesNotInstalled, "Required PACKAGES INSTALLED")
		FuncForPkg(workingPkgList, installedRpmList, &PackagesNotInstalled, "Required PACKAGES INSTALLED")

		// Mirrors: custom_deb_validation(client_vars)
		CustomDebValidation(clientVars)
	}

	// ── Kernel config / OS config file checks ─────────────────
	moduleKopts := "Kernel Config"
	moduleOsconf := "OS Config"

	// CGroup disable=memory for KVM (not Debian12)
	// Mirrors:
	//   try:
	//     if client_vars['partition_type'] == partition_type_kvm:
	//       if os_version_12 not in client_vars['profile_name']:
	//           kopts.update({'CGroup':'cgroup_disable=memory'})
	//           openafile("/sys/.../khugepaged/defrag", "0", ...)
	//   except: pass
	if ptOk && ptVal == PartitionTypeKvm &&
		!strings.Contains(clientVars["profile_name"], OsVersion12) {
		Kopts["CGroup"] = "cgroup_disable=memory"
		OpenAFile("/sys/kernel/mm/transparent_hugepage/khugepaged/defrag",
			"0", "Transparent KHugepage Defrag", moduleOsconf)
	}

	// Debian13: remove 'Quite' from kopts
	// Mirrors: if "13" in client_vars.get('profile_name','') or "13." in os_distro:
	//              if 'Quite' in kopts: kopts.pop('Quite')
	if strings.Contains(clientVars["profile_name"], "13") ||
		strings.Contains(osDistro, "13.") {
		delete(Kopts, "Quite")
	}

	// Mirrors: for name, options in kopts.items(): openafile("/proc/cmdline", options, name, ...)
	for name, options := range Kopts {
		// VM: if crashkernel=256M in options, replace with 128M when VM uses 128M
		if bdExists && bdVal == VmDisk {
			crashKernelVal, _ := RunCmdOutput(
				"cat /proc/cmdline | tr ' ' '\\n' | grep crashkernel | cut -d= -f2")
			if crashKernelVal == "128M" {
				options = strings.ReplaceAll(options, "256M", "128M")
			}
		}
		// Debian13.1 + RAID: skip kopts check
		// Mirrors: if client_vars.get('profileName') == 'Debian13.1' and client_vars.get('hwraid') == 'RAID': continue
		if clientVars["profileName"] == "Debian13.1" && clientVars["hwraid"] == "RAID" {
			continue
		}
		OpenAFile("/proc/cmdline", options, name, moduleKopts)
	}

	OpenAFile("/usr/lib/systemd/system/getty@.service",
		`ExecStart=-/sbin/agetty --long-hostname(.*)`,
		"Long Hostname", moduleOsconf)
	OpenAFile("/sys/kernel/mm/transparent_hugepage/enabled",
		`(.*)[never]`, "Transparent Hugepage", moduleOsconf)
	OpenAFile("/sys/kernel/mm/transparent_hugepage/defrag",
		`(.*)[never]`, "Transparent Hugepage Defrag", moduleOsconf)

	// ── SSH config checks ─────────────────────────────────────
	OpenAFile("/etc/ssh/sshd_config", "UseDNS no", "Reverse DNS Lookup", moduleOsconf)
	OpenAFile("/etc/ssh/sshd_config", `(.*)REMOTE_USER(.*)`, "Remote User Environment", moduleOsconf)
	OpenAFile("/etc/ssh/sshd_config", "X11Forwarding no", "X11Forwarding", moduleOsconf)
	OpenAFile("/etc/sysconfig/lldpd", `LLDPD_OPTIONS="-r"`, "LLDPD Options", moduleOsconf)

	// ── PermitRootLogin depends on partition type ─────────────
	// Mirrors:
	//   try:
	//     if partition_type not in (kvm, cont, san) and "GRAID" not in profile:
	//         openafile(..., "PermitRootLogin no", ...)
	//     else:
	//         openafile(..., "PermitRootLogin yes", ...)
	//   except (TypeError, KeyError): → "Variables partition_type should be exists..."
	//
	// INTENTIONAL DEVIATION: Python throws KeyError on client_vars['profile_name']
	// if missing. Go silently returns "". We check profileExists explicitly.
	if !ptOk || !profileExists {
		AppendEntry("OS Properties", ValidationEntry{
			Name:     "SSH Configuration",
			Desc:     fmt.Sprintf("Variables partition_type should be exists in %s file", OsProperties),
			Type:     "variables",
			Expected: "exists",
			Actual:   "not exists",
			State:    "False",
		})
	} else if ptVal != PartitionTypeKvm &&
		ptVal != PartitionTypeCont &&
		ptVal != PartitionTypeSan &&
		!strings.Contains(clientVars["profile_name"], "GRAID") {
		OpenAFile("/etc/ssh/sshd_config", "PermitRootLogin no", "Permit root login", moduleOsconf)
	} else {
		OpenAFile("/etc/ssh/sshd_config", "PermitRootLogin yes", "Permit root login", moduleOsconf)
	}

	// ── Sudo permissions for patcher ─────────────────────────
	// Mirrors:
	//   try:
	//     if partition_type == kvm: PATCHER_SUDO['virsh_cmds'] = PATCHER_KVM_VIRSHCMD_SUDO
	//     if bootdrive == vm_disk:
	//         PATCHER_SUDO.pop('ipmiutils')
	//         PATCHER_SUDO['nvmesmartctl'].remove('/usr/sbin/smartctl -a /dev/nvme?')
	//     sudopermissions(PATCHER_SUDO, "patcher", client_vars)
	//   except (TypeError, KeyError): → "Variables partition_type, bootdrive should be exists..."
	//
	// INTENTIONAL DEVIATION: Python also accesses client_vars['profile_name'] in
	// sudopermissions() without .get(). Missing profile_name → KeyError → except branch.
	// We check all three keys to replicate that intent faithfully.
	if !ptOk || !bdExists || !profileExists {
		AppendEntry("OS Properties", ValidationEntry{
			Name:     "KVM Partition Check",
			Desc:     fmt.Sprintf("Variables partition_type,bootdrive should be exists in %s file", OsProperties),
			Type:     "variables",
			Expected: "exists",
			Actual:   "not exists",
			State:    "False",
		})
	} else {
		// Work on a local copy of PatcherSudo to avoid permanent mutation
		localPatcherSudo := copyStringSliceMap(PatcherSudo)

		if ptVal == PartitionTypeKvm {
			localPatcherSudo["virsh_cmds"] = PatcherKvmVirshCmdSudo
		}
		if bdVal == VmDisk {
			delete(localPatcherSudo, "ipmiutils")
			// Remove smartctl nvme? entry from nvmesmartctl list
			if nvmeList, exists := localPatcherSudo["nvmesmartctl"]; exists {
				newNvme := make([]string, 0, len(nvmeList))
				for _, v := range nvmeList {
					if v != "/usr/sbin/smartctl -a /dev/nvme?" {
						newNvme = append(newNvme, v)
					}
				}
				localPatcherSudo["nvmesmartctl"] = newNvme
			}
		}
		SudoPermissions(localPatcherSudo, "patcher", clientVars)
	}

	// ── Puppet symlink check ──────────────────────────────────
	// Mirrors: for name, puppet_bin in puppet_binary.items(): is_file_symlink(puppet_bin, name)
	for name, puppetBin := range PuppetBinary {
		IsFileSymlink(puppetBin, name)
	}

	// ── Logrotate config checks ───────────────────────────────
	// Mirrors: for name, log in logs_config.items(): openafile(logrotate_syslog_config, log, name, "OS Config")
	for name, log := range LogsConfig {
		OpenAFile(LogrotateSyslogConfig, log, name, "OS Config")
	}

	// ── DC-specific sudoers files ─────────────────────────────
	// Mirrors: check_sudoers_files(client_vars)
	CheckSudoersFiles(clientVars)

	// ── Physical machine: asset tag, IPMI, NIC, network ──────
	// Mirrors:
	//   try:
	//     if client_vars['bootdrive'] != vm_disk:  → physical path
	//     else:                                    → VM path
	//   except (TypeError, KeyError): → "Variables BOOTDRIVE, dcspecific_DCName..."
	if !bdExists {
		AppendEntry("OS Properties", ValidationEntry{
			Name:     "Physical Machine",
			Desc:     fmt.Sprintf("Variables BOOTDRIVE, dcspecific_DCName, partition_type and asset_tag should be exists in %s file", OsProperties),
			Type:     "variables",
			Expected: "exists",
			Actual:   "not exists",
			State:    "False",
		})
		return
	}

	if bdVal != VmDisk {
		// ── Physical machine path ─────────────────────────────

		// Mirrors: is_asset_tag_set(client_vars)
		IsAssetTagSet(clientVars)

		// Mirrors: if not args.server_allocation: check_ipmi_ip()
		if !serverAllocation {
			CheckIpmiIp()
		}

		// KVM: rc.local vm_arpupdate check is commented-out in Python; preserved here.
		// if ptVal == PartitionTypeKvm { ... }

		// Mirrors: if partition_type == kvm: is_kvm_package_exits(kvm_packages, installed_rpm_list)
		if ptOk && ptVal == PartitionTypeKvm {
			IsKvmPackageExists(KvmPackages, installedRpmList)
		}

		// ── Interface discovery ───────────────────────────────
		// Mirrors:
		//   count = 0
		//   while os.path.isdir("/sys/class/net/eth{count}") or isdir("phy_eth{count}"):
		//       interface.append(...)
		//       count += 1
		count := 0
		iface := []string{}
		for {
			hasEth := IsDir(fmt.Sprintf("/sys/class/net/eth%d", count))
			hasPhyEth := IsDir(fmt.Sprintf("/sys/class/net/phy_eth%d", count))
			if !hasEth && !hasPhyEth {
				break
			}
			if hasEth {
				iface = append(iface, fmt.Sprintf("eth%d", count))
			}
			if IsDir(fmt.Sprintf("/sys/class/net/eth%d-mgmt", count)) {
				iface = append(iface, fmt.Sprintf("eth%d-mgmt", count))
			}
			if hasPhyEth {
				iface = append(iface, fmt.Sprintf("phy_eth%d", count))
			}
			count++
		}

		dc := clientVars["dcspecific_DCName"]
		ethInterfaceCount := []string{}

		if dc == "CT1" || dc == "CT2" {
			// ── Localzoho path ────────────────────────────────
			for _, eth := range iface {
				EthInterfaceConfig(eth, &ethInterfaceCount)
			}
			if len(ethInterfaceCount) >= 1 {
				AppendEntry("NetworkConfig", ValidationEntry{
					Name:     "Interface Configuration",
					Desc:     fmt.Sprintf("number of ethernet configuration %v file count should be at least one", iface),
					Type:     "ethernet configuration count",
					Expected: "1 or more",
					Actual:   fmt.Sprintf("%d", len(ethInterfaceCount)),
					State:    "True",
				})
			} else {
				AppendEntry("NetworkConfig", ValidationEntry{
					Name:     "Interface Configuration",
					Desc:     fmt.Sprintf("number of ethernet configuration %v file count should be at least one", iface),
					Type:     "ethernet config count",
					Expected: "1 or more",
					Actual:   fmt.Sprintf("%d", len(iface)),
					State:    "False",
				})
			}

			// Active interface check
			activeInterface := []string{}
			for _, i := range ethInterfaceCount {
				st := RunCmd(fmt.Sprintf("/usr/sbin/ethtool %s | grep 'Link detected' | grep -i yes", i))
				if st == 0 {
					activeInterface = append(activeInterface, i)
				}
			}
			activeInterfaceCount := len(activeInterface)

			if serverAllocation {
				NwValidationSaAllocation(activeInterfaceCount, activeInterface, clientVars)
			} else {
				NwValidation(activeInterfaceCount, activeInterface, clientVars)
			}

		} else if len(iface) >= 2 {
			// ── IDC path ──────────────────────────────────────
			for _, eth := range iface {
				EthInterfaceConfig(eth, &ethInterfaceCount)
			}
			if len(ethInterfaceCount) >= 2 {
				AppendEntry("NetworkConfig", ValidationEntry{
					Name:     "Interface Configuration",
					Desc:     fmt.Sprintf("number of ethernet configuration %v file count should be at least two", iface),
					Type:     "ethernet configuration count",
					Expected: "2 or more",
					Actual:   fmt.Sprintf("%d", len(ethInterfaceCount)),
					State:    "True",
				})
			} else {
				AppendEntry("NetworkConfig", ValidationEntry{
					Name:     "Interface Configuration",
					Desc:     fmt.Sprintf("number of ethernet configuration %v file count", iface),
					Type:     "ethernet config count",
					Expected: "2 or more",
					Actual:   fmt.Sprintf("%d", len(iface)),
					State:    "False",
				})
			}

			// Active interface check
			activeInterface := []string{}
			for _, i := range ethInterfaceCount {
				st := RunCmd(fmt.Sprintf("/usr/sbin/ethtool %s | grep 'Link detected' | grep -i yes", i))
				if st == 0 {
					activeInterface = append(activeInterface, i)
				}
			}
			activeInterfaceCount := len(activeInterface)

			if serverAllocation {
				NwValidationSaAllocation(activeInterfaceCount, activeInterface, clientVars)
			} else {
				NwValidation(activeInterfaceCount, activeInterface, clientVars)
			}
		}

	} else {
		// ── VM path ───────────────────────────────────────────
		// Mirrors: vm_bond_config_exist(bond_config)
		VmBondConfigExist(BondConfig)

		// Mirrors: vm_vf_eth_config_exist()
		VmVfEthConfigExist()

		// Mirrors: mtu_check(bond_config, client_vars)
		// NOTE: Python passes bond_config (string) as production_interface arg here.
		// MtuCheck expects []string; we wrap it consistently.
		MtuCheck([]string{BondConfig}, clientVars)
	}
}