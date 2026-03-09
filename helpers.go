package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"os/user"
)

// ============================================================
// CORE COMMAND EXECUTION UTILITIES
// Mirrors: call(), check_output(), Popen() from Python
// ============================================================

// RunCmd executes a shell command and returns the exit code.
// Mirrors: call(cmd, shell=True, stdout=DEVNULL, stderr=DEVNULL)
func RunCmd(cmd string) int {
	c := exec.Command("bash", "-c", cmd)
	c.Stdout = nil
	c.Stderr = nil
	err := c.Run()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode()
		}
		return 1
	}
	return 0
}

// RunCmdOutput executes a shell command and returns trimmed stdout.
// Mirrors: check_output(cmd, shell=True).decode().strip()
func RunCmdOutput(cmd string) (string, error) {
	c := exec.Command("bash", "-c", cmd)
	out, err := c.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// RunCmdWithStderr executes a command and returns stdout, stderr, and exit code.
// Mirrors: Popen(cmd, shell=True, stdin=PIPE, stdout=PIPE, stderr=PIPE) + communicate()
func RunCmdWithStderr(cmd string) (string, string, int) {
	c := exec.Command("bash", "-c", cmd)
	var stdout, stderr strings.Builder
	c.Stdout = &stdout
	c.Stderr = &stderr
	err := c.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			code = 1
		}
	}
	return strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()), code
}

// RunCmdArgs runs a command with explicit args (no shell) and returns exit code.
// Mirrors: subprocess.run([...], stdout=PIPE, stderr=PIPE)
func RunCmdArgs(args ...string) (string, int) {
	if len(args) == 0 {
		return "", 1
	}
	c := exec.Command(args[0], args[1:]...)
	out, err := c.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return "", exitErr.ExitCode()
		}
		return "", 1
	}
	return strings.TrimSpace(string(out)), 0
}

// FileExists reports whether path exists (file or directory).
// Mirrors: os.path.exists()
func FileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// IsFile reports whether path is a regular file.
// Mirrors: os.path.isfile()
func IsFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// IsDir reports whether path is a directory.
// Mirrors: os.path.isdir()
func IsDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// IsSymlink reports whether path is a symbolic link.
// Mirrors: os.path.islink()
func IsSymlink(path string) bool {
	info, err := os.Lstat(path)
	return err == nil && (info.Mode()&os.ModeSymlink != 0)
}

// ============================================================
// JSON OUTPUT HELPERS
// ============================================================

// AppendList appends a single ValidationEntry to the named section of GlobalJsonFormat.
// If flag is non-empty the state is "False", otherwise "True".
// Mirrors: append_list(config_module, name, desc, type_of_check, output_list, flag)
func AppendList(configModule, name, desc, typeOfCheck string, outputList interface{}, flag []int) {
	state := "True"
	if len(flag) != 0 {
		state = "False"
	}
	entry := ValidationEntry{
		Name:     name,
		Desc:     desc,
		Type:     typeOfCheck,
		Expected: outputList,
		Actual:   outputList,
		State:    state,
	}
	appendToSection(configModule, entry)
}

// AppendEntry appends a fully-formed ValidationEntry to a named section.
func AppendEntry(section string, e ValidationEntry) {
	appendToSection(section, e)
}

// appendToSection dispatches the entry to the correct slice in GlobalJsonFormat.
func appendToSection(section string, e ValidationEntry) {
	switch section {
	case "Access":
		GlobalJsonFormat.Access = append(GlobalJsonFormat.Access, e)
	case "Asset Tag":
		GlobalJsonFormat.AssetTag = append(GlobalJsonFormat.AssetTag, e)
	case "CIS Validation":
		GlobalJsonFormat.CISValidation = append(GlobalJsonFormat.CISValidation, e)
	case "DNS Config":
		GlobalJsonFormat.DNSConfig = append(GlobalJsonFormat.DNSConfig, e)
	case "HW Config":
		GlobalJsonFormat.HWConfig = append(GlobalJsonFormat.HWConfig, e)
	case "Hypervisor Packages":
		GlobalJsonFormat.HypervisorPackages = append(GlobalJsonFormat.HypervisorPackages, e)
	case "Kernel Config":
		GlobalJsonFormat.KernelConfig = append(GlobalJsonFormat.KernelConfig, e)
	case "NetworkConfig":
		GlobalJsonFormat.NetworkConfig = append(GlobalJsonFormat.NetworkConfig, e)
	case "OS Config":
		GlobalJsonFormat.OSConfig = append(GlobalJsonFormat.OSConfig, e)
	case "OS Properties":
		GlobalJsonFormat.OSProperties = append(GlobalJsonFormat.OSProperties, e)
	case "OS Packages":
		GlobalJsonFormat.OSPackages = append(GlobalJsonFormat.OSPackages, e)
	case "SecurityConfig":
		GlobalJsonFormat.SecurityConfig = append(GlobalJsonFormat.SecurityConfig, e)
	case "Services":
		GlobalJsonFormat.Services = append(GlobalJsonFormat.Services, e)
	case "Sudoers":
		GlobalJsonFormat.Sudoers = append(GlobalJsonFormat.Sudoers, e)
	case "System Config":
		GlobalJsonFormat.SystemConfig = append(GlobalJsonFormat.SystemConfig, e)
	}
}

// getSectionSlice returns a pointer reference length for a given section (used by removing_empty_key).
func getSectionLen(jf *JsonFormat, section string) int {
	switch section {
	case "Access":
		return len(jf.Access)
	case "Asset Tag":
		return len(jf.AssetTag)
	case "CIS Validation":
		return len(jf.CISValidation)
	case "DNS Config":
		return len(jf.DNSConfig)
	case "HW Config":
		return len(jf.HWConfig)
	case "Hypervisor Packages":
		return len(jf.HypervisorPackages)
	case "Kernel Config":
		return len(jf.KernelConfig)
	case "NetworkConfig":
		return len(jf.NetworkConfig)
	case "OS Config":
		return len(jf.OSConfig)
	case "OS Properties":
		return len(jf.OSProperties)
	case "OS Packages":
		return len(jf.OSPackages)
	case "SecurityConfig":
		return len(jf.SecurityConfig)
	case "Services":
		return len(jf.Services)
	case "Sudoers":
		return len(jf.Sudoers)
	case "System Config":
		return len(jf.SystemConfig)
	}
	return 0
}

// AllSections returns all section names in the same order as the Python OrderedDict.
func AllSections() []string {
	return []string{
		"Access", "Asset Tag", "CIS Validation", "DNS Config",
		"HW Config", "Hypervisor Packages", "Kernel Config", "NetworkConfig",
		"OS Config", "OS Properties", "OS Packages", "SecurityConfig",
		"Services", "Sudoers", "System Config",
	}
}

// RemovingEmptyKey removes sections with zero entries from the JsonFormat.
// Mirrors: removing_empty_key(remove_emp_dic)
// In Go we achieve this by zeroing the slice; the JSON omitempty tag handles the rest.
func RemovingEmptyKey(jf *JsonFormat) {
	// Nothing is physically deleted; sections with len==0 are simply not printed
	// because we iterate AllSections() in the serialiser.
	// This is a no-op placeholder kept for API parity — the MarshalJSON in main.go
	// will skip empty sections.
	_ = jf
}

// JsonBriefFormat collapses each section to a single True/False string.
// Mirrors: json_brief_format(json_format_in, json_result)
func JsonBriefFormat(jfIn *JsonFormat, result JsonFormatBrief) {
	sectionEntries := map[string][]ValidationEntry{
		"Access":             jfIn.Access,
		"Asset Tag":          jfIn.AssetTag,
		"CIS Validation":     jfIn.CISValidation,
		"DNS Config":         jfIn.DNSConfig,
		"HW Config":          jfIn.HWConfig,
		"Hypervisor Packages": jfIn.HypervisorPackages,
		"Kernel Config":      jfIn.KernelConfig,
		"NetworkConfig":      jfIn.NetworkConfig,
		"OS Config":          jfIn.OSConfig,
		"OS Properties":      jfIn.OSProperties,
		"OS Packages":        jfIn.OSPackages,
		"SecurityConfig":     jfIn.SecurityConfig,
		"Services":           jfIn.Services,
		"Sudoers":            jfIn.Sudoers,
		"System Config":      jfIn.SystemConfig,
	}
	for _, key := range AllSections() {
		entries := sectionEntries[key]
		if len(entries) == 0 {
			continue
		}
		flag := []int{}
		for _, e := range entries {
			if e.State == "False" {
				flag = append(flag, 1)
			}
		}
		if len(flag) == 0 {
			result[key] = "True"
		} else {
			result[key] = "False"
		}
	}
}

// JsonExactFailure copies only failed entries into json_result.
// Mirrors: json_exact_failure(json_format_in, json_result)
func JsonExactFailure(jfIn *JsonFormat, jfOut *JsonDetailedFailure) {
	sectionIn := map[string][]ValidationEntry{
		"Access":             jfIn.Access,
		"Asset Tag":          jfIn.AssetTag,
		"CIS Validation":     jfIn.CISValidation,
		"DNS Config":         jfIn.DNSConfig,
		"HW Config":          jfIn.HWConfig,
		"Hypervisor Packages": jfIn.HypervisorPackages,
		"Kernel Config":      jfIn.KernelConfig,
		"NetworkConfig":      jfIn.NetworkConfig,
		"OS Config":          jfIn.OSConfig,
		"OS Properties":      jfIn.OSProperties,
		"OS Packages":        jfIn.OSPackages,
		"SecurityConfig":     jfIn.SecurityConfig,
		"Services":           jfIn.Services,
		"Sudoers":            jfIn.Sudoers,
		"System Config":      jfIn.SystemConfig,
	}
	for _, key := range AllSections() {
		for _, e := range sectionIn[key] {
			if e.State == "False" {
				appendToSectionPtr(jfOut, key, e)
			}
		}
	}
}

func appendToSectionPtr(jf *JsonDetailedFailure, section string, e ValidationEntry) {
	appendToSection(section, e) // JsonDetailedFailure is an alias for JsonFormat
}

// ============================================================
// FILE SYSTEM HELPERS
// ============================================================

// CapturePermission returns the last 4 octal digits of a file's mode.
// Mirrors: capture_permission(file_or_dir)  →  oct(os.stat().st_mode)[-4:]
func CapturePermission(fileOrDir string) (string, error) {
	info, err := os.Stat(fileOrDir)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%04o", info.Mode().Perm()), nil
}

// CaptureUserAndGroup resolves the username and group name for a path.
// Mirrors: capture_user_and_group(user_group, flag, ownership_list)
func CaptureUserAndGroup(path string, flag *[]int, ownershipList *[]ValidationEntry) (string, string) {
	info, err := os.Stat(path)
	if err != nil {
		*ownershipList = append(*ownershipList, ValidationEntry{
			Name:     path,
			Desc:     fmt.Sprintf("%s not exist or UID or GID of %s not exist", path, path),
			Expected: "present",
			Actual:   "absent",
			State:    "False",
		})
		*flag = append(*flag, 1)
		return "", ""
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		*ownershipList = append(*ownershipList, ValidationEntry{
			Name:     path,
			Desc:     fmt.Sprintf("%s not exist or UID or GID of %s not exist", path, path),
			Expected: "present",
			Actual:   "absent",
			State:    "False",
		})
		*flag = append(*flag, 1)
		return "", ""
	}
	u, err := user.LookupId(strconv.Itoa(int(stat.Uid)))
	if err != nil {
		*flag = append(*flag, 1)
		return "", ""
	}
	g, err := user.LookupGroupId(strconv.Itoa(int(stat.Gid)))
	if err != nil {
		*flag = append(*flag, 1)
		return "", ""
	}
	return u.Username, g.Name
}

// IsSuidGuid checks whether each binary in the map has its SUID/GUID bit set.
// Returns a map[binaryPath]octalDigit4 and removes missing entries from the input map.
// Mirrors: is_suid_guid(suid_and_guid)
//
// CRITICAL — os.FileMode vs raw POSIX st_mode:
//   Python oct(os.stat(f).st_mode) gives the raw POSIX uint32, e.g. "0o104755".
//   Go's os.FileInfo.Mode() is os.FileMode, which REMAPS the Unix bits (SUID sits
//   at bit 23 instead of bit 11), so fmt.Sprintf("%08o", uint32(info.Mode())) yields
//   the wrong string and breaks the [4]-index logic entirely.
//   Fix: call syscall.Stat() directly to obtain the raw Stat_t.Mode (== Python st_mode).
func IsSuidGuid(suidAndGuid map[string]string) map[string]string {
	sFlag := map[string]string{}
	missing := []string{}

	for name, binaryFile := range suidAndGuid {
		var st syscall.Stat_t
		if err := syscall.Stat(binaryFile, &st); err != nil {
			AppendEntry("System Config", ValidationEntry{
				Name:     name,
				Desc:     fmt.Sprintf("%s binary should be exists or unable to access file from patcher user", binaryFile),
				Type:     "binary",
				Expected: "exists",
				Actual:   "not exists",
				State:    "False",
			})
			missing = append(missing, name)
			continue
		}
		// st.Mode is the raw POSIX uint32 — identical to Python's st_mode.
		// Example: a 4755 binary → st.Mode = 0o104755
		// fmt.Sprintf("%08o", 0o104755) → "00104755"
		// index [4] → '4'  (SUID only)
		// For SUID+SGID (6xxx): index [4] → '6'  ← what SuidGuidCheck expects
		modeStr := fmt.Sprintf("%08o", st.Mode)
		if len(modeStr) >= 5 {
			sFlag[binaryFile] = string(modeStr[4])
		}
	}

	for _, m := range missing {
		delete(suidAndGuid, m)
	}
	return sFlag
}

// SuidGuidCheck validates the SUID+GUID flag character is '6'.
// Mirrors: suid_guid_check(s_flag_dict, suid_and_guid_bin, name, flag, flag_list)
func SuidGuidCheck(sFlagDict map[string]string, bin, name string, flag *[]int, flagList *[]ValidationEntry) {
	val, exists := sFlagDict[bin]
	if !exists || val != "6" {
		*flagList = append(*flagList, ValidationEntry{
			Name:     name,
			Desc:     fmt.Sprintf("setuid and setgid flags to be enabled for %s", bin),
			Expected: "enabled",
			Actual:   "disabled",
			State:    "False",
		})
		*flag = append(*flag, 1)
	} else {
		*flagList = append(*flagList, ValidationEntry{
			Name:     name,
			Desc:     fmt.Sprintf("setuid and setgid flags to be enabled for %s", bin),
			Expected: "enabled",
			Actual:   "enabled",
			State:    "True",
		})
	}
}

// OwnershipCheck validates file/directory ownership against an expected "user:group".
// Mirrors: ownership_check(user, group, file_dir, checker, name, flag, ownership_list)
func OwnershipCheck(u, g, fileDir, checker, name string, flag *[]int, ownershipList *[]ValidationEntry) {
	actual := fmt.Sprintf("%s:%s", u, g)
	if name == "Fexec" {
		*ownershipList = append(*ownershipList, ValidationEntry{
			Name:     name,
			Desc:     fmt.Sprintf("ownership should be %s for %s", checker, fileDir),
			Expected: checker,
			Actual:   actual,
			State:    "True",
		})
		return
	}
	if actual != checker {
		*ownershipList = append(*ownershipList, ValidationEntry{
			Name:     name,
			Desc:     fmt.Sprintf("ownership should be %s for %s", checker, fileDir),
			Expected: checker,
			Actual:   actual,
			State:    "False",
		})
		*flag = append(*flag, 1)
	} else {
		*ownershipList = append(*ownershipList, ValidationEntry{
			Name:     name,
			Desc:     fmt.Sprintf("ownership should be %s for %s", checker, fileDir),
			Expected: checker,
			Actual:   actual,
			State:    "True",
		})
	}
}

// PermissionCheck checks file permission against an expected octal string.
// Mirrors: permission_check(mode, perm, file_or_dir, name, flag, permission_list, mi_temp_perm_755)
func PermissionCheck(mode, perm, fileOrDir, name string, flag *[]int, permList *[]ValidationEntry, miTemp map[string]string) {
	// skip check when file is in mi_temp_perm_755
	for _, v := range miTemp {
		if fileOrDir == v {
			*permList = append(*permList, ValidationEntry{
				Name:     name,
				Desc:     fmt.Sprintf("permission should be %s for %s", perm, fileOrDir),
				Expected: perm,
				Actual:   mode,
				State:    "True",
			})
			return
		}
	}
	if mode != perm {
		*permList = append(*permList, ValidationEntry{
			Name:     name,
			Desc:     fmt.Sprintf("permission should be %s for %s", perm, fileOrDir),
			Expected: perm,
			Actual:   mode,
			State:    "False",
		})
		*flag = append(*flag, 1)
	} else {
		*permList = append(*permList, ValidationEntry{
			Name:     name,
			Desc:     fmt.Sprintf("permission should be %s for %s", perm, fileOrDir),
			Expected: perm,
			Actual:   mode,
			State:    "True",
		})
	}
}

// IsServiceMasked checks whether a systemd service unit is a symlink (masked).
// Mirrors: is_service_masked(service_mask)
func IsServiceMasked(serviceMask string) {
	path := fmt.Sprintf("/usr/lib/systemd/system/%s", serviceMask)
	if !IsSymlink(path) {
		AppendEntry("Services", ValidationEntry{
			Name:     serviceMask,
			Desc:     fmt.Sprintf("Service %s should be masked", serviceMask),
			Type:     "service",
			Expected: "masked",
			Actual:   "unmasked",
			State:    "False",
		})
	} else {
		AppendEntry("Services", ValidationEntry{
			Name:     serviceMask,
			Desc:     fmt.Sprintf("Service %s should be masked", serviceMask),
			Type:     "service",
			Expected: "masked",
			Actual:   "masked",
			State:    "True",
		})
	}
}

// IsFileSymlink checks whether a file is a symbolic link.
// Mirrors: is_file_symlink(symlink_file, name)
func IsFileSymlink(symlinkFile, name string) {
	if !IsSymlink(symlinkFile) {
		AppendEntry("Access", ValidationEntry{
			Name:     name,
			Desc:     fmt.Sprintf("Binary %s should be a symbolic link", symlinkFile),
			Type:     "symlink",
			Expected: "link",
			Actual:   "no link",
			State:    "False",
		})
	} else {
		AppendEntry("Access", ValidationEntry{
			Name:     name,
			Desc:     fmt.Sprintf("Binary %s should be a symbolic link", symlinkFile),
			Type:     "symlink",
			Expected: "link",
			Actual:   "link",
			State:    "True",
		})
	}
}

// CheckPermOptZoho validates permission and ownership of /opt/zoho.
// Mirrors: check_perm_opt_zoho(directory, name, flag, permission_list, ownership_list)
func CheckPermOptZoho(directory, name string, flag *[]int, permList, ownershipList *[]ValidationEntry) {
	if IsDir(directory) {
		optZohoDir := "/opt/zoho"
		perm := "0755"
		checker := "root:root"
		mode, err := CapturePermission(optZohoDir)
		if err == nil {
			PermissionCheck(mode, perm, optZohoDir, name, flag, permList, MiTempPerm755)
		}
		u, g := CaptureUserAndGroup(optZohoDir, flag, ownershipList)
		if u != "" {
			OwnershipCheck(u, g, optZohoDir, checker, name, flag, ownershipList)
		}
	} else {
		AppendEntry("Access", ValidationEntry{
			Name:     "OptCustomDirectoryForZoho",
			Desc:     "/opt/zoho/bin directory should be exists",
			Type:     "path",
			Expected: "exists",
			Actual:   "not exists",
			State:    "False",
		})
	}
}

// ============================================================
// CLIENT VARIABLE / REPORT.TXT
// ============================================================

// GatherClientVariable reads report.txt and returns a key-value map.
// Mirrors: gather_client_variable(os_properties)
func GatherClientVariable(osProperties string) map[string]string {
	data, err := os.ReadFile(osProperties)
	if err != nil {
		AppendEntry("OS Properties", ValidationEntry{
			Name:     "OS Properties File",
			Desc:     fmt.Sprintf("%s should be exists", osProperties),
			Type:     "file",
			Expected: "exists",
			Actual:   "not exists",
			State:    "False",
		})
		return nil
	}
	content := strings.TrimSpace(string(data))
	content = strings.ReplaceAll(content, "\n", ", ")
	content = strings.ReplaceAll(content, "=", ":")
	result := map[string]string{}
	for _, sub := range strings.Split(content, ", ") {
		if !strings.Contains(sub, ":") {
			continue
		}
		parts := strings.SplitN(sub, ":", 2)
		if len(parts) == 2 {
			result[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}
	return result
}

// ============================================================
// ASSET TAG
// ============================================================

// IsAssetTagSet checks whether the machine asset tag is configured.
// Mirrors: is_asset_tag_set(client_vars)
func IsAssetTagSet(clientVars map[string]string) {
	dc := clientVars["dcspecific_DCName"]
	if dc == "CN2" || dc == "CN3" {
		return
	}
	status := RunCmd("timeout 10s sudo ifru -b 2>/dev/null")
	if status == 0 {
		tag, err := RunCmdOutput("sudo ifru -b 2>/dev/null | grep 'Asset Tag' | cut -d ':' -f2 2>/dev/null")
		if err != nil || tag == "" {
			AppendEntry("Asset Tag", ValidationEntry{
				Name:     "Machine Label",
				Desc:     "Asset tag should be set",
				Type:     "label",
				Expected: "exists",
				Actual:   "not exists",
				State:    "False",
			})
		} else {
			AppendEntry("Asset Tag", ValidationEntry{
				Name:     "Machine Label",
				Desc:     "Asset tag should be set",
				Type:     "label",
				Expected: "exists",
				Actual:   "exists",
				State:    "True",
			})
		}
	} else {
		AppendEntry("Asset Tag", ValidationEntry{
			Name:     "Asset Tag",
			Desc:     "Unable to get ifru readings or Slowness(more than 10 sec) in getting ifru readings to get asset tag details",
			Type:     "idrac",
			Expected: "ifru readings",
			Actual:   "no ifru readings",
			State:    "False",
		})
	}
}

// ============================================================
// PACKAGE HELPERS
// ============================================================

// IsKvmPackageExists checks KVM hypervisor packages.
// Mirrors: is_kvm_package_exits(kvm_packages, installed_rpm_list)
func IsKvmPackageExists(kvmPackages, installedRpmList []string) {
	count := 0
	actualPkg := []string{}
	for _, pkg := range kvmPackages {
		found := false
		for _, inst := range installedRpmList {
			if pkg == inst {
				found = true
				break
			}
		}
		if found {
			actualPkg = append(actualPkg, pkg)
		} else {
			count++
		}
	}
	state := "True"
	if count > 0 {
		state = "False"
	}
	AppendEntry("Hypervisor Packages", ValidationEntry{
		Name:     "kvm",
		Desc:     "Hypervisor packages should be installed",
		Type:     "package",
		Expected: kvmPackages,
		Actual:   actualPkg,
		State:    state,
	})
}

// FuncForPkg checks which required packages are missing and records the result.
// Mirrors: funcforpkg(first, second, third, fourth)
func FuncForPkg(origPkgList, installedList []string, notInstalled *[]string, label string) {
	*notInstalled = []string{}
	installedPkgLst := []string{}

	// Allowed linux-image versions (wildcard supported)
	allowedLinuxImages := []string{
		"linux-image-6.1.123", "linux-image-6.1.112", "linux-image-6.12.*",
	}

	for _, pkg := range origPkgList {
		if contains(installedList, pkg) {
			installedPkgLst = append(installedPkgLst, pkg)
			continue
		}
		if strings.HasPrefix(pkg, "linux-image-") {
			found := false
			for _, allowed := range allowedLinuxImages {
				if strings.Contains(allowed, "*") {
					// Convert glob to regex: e.g. "6.12.*" → "6\.12\..*"
					pat := strings.ReplaceAll(allowed, ".", `\.`)
					pat = strings.ReplaceAll(pat, `\*`, ".*")
					rx := regexp.MustCompile(pat)
					for _, inst := range installedList {
						if rx.MatchString(inst) {
							found = true
							installedPkgLst = append(installedPkgLst, allowed)
							break
						}
					}
				} else if contains(installedList, allowed) {
					found = true
					installedPkgLst = append(installedPkgLst, allowed)
				}
				if found {
					break
				}
			}
			if !found {
				*notInstalled = append(*notInstalled, pkg)
			}
		} else {
			*notInstalled = append(*notInstalled, pkg)
			// Remove tcpdump if present (patch workaround)
			if strings.Contains(pkg, "tcpdump") {
				removeFromSlice(notInstalled, "tcpdump")
			}
		}
	}

	if label == "Required PACKAGES INSTALLED" {
		if len(*notInstalled) != 0 {
			AppendEntry("OS Packages", ValidationEntry{
				Name:     "Required Packages",
				Desc:     fmt.Sprintf("Required packages %v should be installed", *notInstalled),
				Type:     "packages",
				Expected: origPkgList,
				Actual:   installedPkgLst,
				State:    "False",
			})
		} else {
			AppendEntry("OS Packages", ValidationEntry{
				Name:     "Required Packages",
				Desc:     "All packages are installed properly",
				Type:     "packages",
				Expected: origPkgList,
				Actual:   installedPkgLst,
				State:    "True",
			})
		}
	}
}

// ============================================================
// IP / HOSTNAME
// ============================================================

// IpValidation validates that the hostname is a 4-octet IP.
// Mirrors: ipvalidation(ip)
func IpValidation(ip string) {
	parts := strings.Split(ip, ".")
	state := "True"
	actual := "enabled"
	if len(parts) != 4 {
		state = "False"
		actual = "disabled"
	}
	AppendEntry("System Config", ValidationEntry{
		Name:     "HOSTNAME",
		Desc:     "Machine IP should be set as hostname",
		Type:     "hostname",
		Expected: "enabled",
		Actual:   actual,
		State:    state,
	})
}

// ============================================================
// CONFIG FILE GREP HELPER
// ============================================================

// OpenAFile checks whether a regex pattern exists in a file.
// Mirrors: openafile(filename, string, filecomment, config_module)
func OpenAFile(filename, pattern, fileComment, configModule string) {
	if !FileExists(filename) {
		return
	}
	var cmd string
	if filename == "/etc/ssh/sshd_config" {
		cmd = fmt.Sprintf(`sudo cat %s | grep -E '(^|\s)%s(\s|$)'`, filename, pattern)
	} else {
		cmd = fmt.Sprintf(`cat %s | grep -E '(^|\s)%s(\s|$)'`, filename, pattern)
	}
	ret := RunCmd(cmd)
	if ret != 0 {
		AppendEntry(configModule, ValidationEntry{
			Name:     fileComment,
			Desc:     fmt.Sprintf("Configuration(%s) should be exists in %s configuration file", pattern, filename),
			Type:     "config",
			Expected: pattern,
			Actual:   "None",
			State:    "False",
		})
	} else {
		AppendEntry(configModule, ValidationEntry{
			Name:     fileComment,
			Desc:     fmt.Sprintf("Configuration(%s) should be exists in %s configuration file", pattern, filename),
			Type:     "config",
			Expected: pattern,
			Actual:   pattern,
			State:    "True",
		})
	}
}

// ============================================================
// OS / KERNEL VERSION
// ============================================================

// OsVersionCheck validates the installed OS version against the expected default.
// Mirrors: os_version_check(client_vars, distro)
func OsVersionCheck(clientVars map[string]string, distro string) {
	profileName, ok := clientVars["profileName"]
	if !ok {
		AppendEntry("OS Properties", ValidationEntry{
			Name:     "OS Version",
			Desc:     fmt.Sprintf("Variable profileName should be exists in %s", OsProperties),
			Type:     "variables",
			Expected: "exists",
			Actual:   "not exists",
			State:    "False",
		})
		return
	}
	state := "True"
	if distro != OsDefaultVersion {
		state = "False"
	}
	AppendEntry("OS Config", ValidationEntry{
		Name:     profileName,
		Desc:     "Should be installed with proper OS",
		Type:     "os version",
		Expected: OsDefaultVersion,
		Actual:   distro,
		State:    state,
	})
}

// KernelVersionCheck validates the running kernel against the expected pattern.
// Mirrors: kernel_version_check(kernel_version, default_os_ver)
func KernelVersionCheck(kernelVersion map[string]string, defaultOsVer string) {
	osKernel, _, _ := RunCmdWithStderr("uname -r")
	majorVersion := strings.SplitN(osKernel, ".", 2)[0]
	if majorVersion == "6" {
		defaultOsVer = "12"
	}
	pattern, ok := kernelVersion[defaultOsVer]
	if !ok {
		AppendEntry("Kernel Config", ValidationEntry{
			Name:     "Kernel Version",
			Desc:     fmt.Sprintf("Machine should be installed with %s OS and %s kernel", defaultOsVer, "unknown"),
			Type:     "kernel version",
			Expected: "unknown",
			Actual:   osKernel,
			State:    "False",
		})
		return
	}
	matched, err := regexp.MatchString(pattern, osKernel)
	if err != nil || !matched {
		AppendEntry("Kernel Config", ValidationEntry{
			Name:     "Kernel Version",
			Desc:     fmt.Sprintf("Machine should be installed with proper kernel with %s OS", defaultOsVer),
			Type:     "kernel version",
			Expected: pattern,
			Actual:   osKernel,
			State:    "False",
		})
	} else {
		AppendEntry("Kernel Config", ValidationEntry{
			Name:     "Kernel Version",
			Desc:     fmt.Sprintf("Machine should be installed with proper kernel with %s OS", defaultOsVer),
			Type:     "kernel version",
			Expected: pattern,
			Actual:   osKernel,
			State:    "True",
		})
	}
}

// ============================================================
// TIME / NTP
// ============================================================

// CheckTimeZone validates the system timezone abbreviation.
// Mirrors: check_time_zone(time_zone, client_vars)
func CheckTimeZone(timeZone map[string][]string, clientVars map[string]string) {
	tmZone, _ := RunCmdOutput("date +%Z")
	dcFull, ok := clientVars["dcspecific_DCName"]
	if !ok || len(dcFull) < 2 {
		AppendEntry("OS Properties", ValidationEntry{
			Name:     "Time Zone",
			Desc:     fmt.Sprintf("Variable dcspecific_DCName should be exists in %s", OsProperties),
			Type:     "variables",
			Expected: "exists",
			Actual:   "not exists",
			State:    "False",
		})
		return
	}
	dc := dcFull[:2]
	tzList, exists := timeZone[dc]
	if !exists {
		AppendEntry("OS Properties", ValidationEntry{
			Name:     "Time Zone",
			Desc:     fmt.Sprintf("Variable dcspecific_DCName should be exists in %s", OsProperties),
			Type:     "variables",
			Expected: "exists",
			Actual:   "not exists",
			State:    "False",
		})
		return
	}
	if tmZone != tzList[0] && tmZone != tzList[1] {
		AppendEntry("System Config", ValidationEntry{
			Name:     "Timezone",
			Desc:     fmt.Sprintf("Timezone should be set properly for %s DC", dc),
			Type:     "timezone",
			Expected: fmt.Sprintf("%s or %s", tzList[0], tzList[1]),
			Actual:   tmZone,
			State:    "False",
		})
	} else {
		AppendEntry("System Config", ValidationEntry{
			Name:     "Timezone",
			Desc:     fmt.Sprintf("Timezone should be set properly for %s DC", dc),
			Type:     "timezone",
			Expected: fmt.Sprintf("%s or %s", tzList[0], tzList[1]),
			Actual:   tmZone,
			State:    "True",
		})
	}
}

// CheckTimeZoneInfo validates /etc/timezone against expected IANA zone.
// Mirrors: check_time_zone_info(tz_info, client_vars)
func CheckTimeZoneInfo(tzInfo map[string][]string, clientVars map[string]string) {
	data, err := os.ReadFile("/etc/timezone")
	if err != nil {
		return
	}
	timezoneInfo := strings.TrimSpace(string(data))
	dcFull, ok := clientVars["dcspecific_DCName"]
	if !ok || len(dcFull) < 2 {
		AppendEntry("OS Properties", ValidationEntry{
			Name:     "Time Zone",
			Desc:     fmt.Sprintf("Variable dcspecific_DCName should be exists in %s", OsProperties),
			Type:     "variables",
			Expected: "exists",
			Actual:   "not exists",
			State:    "False",
		})
		return
	}
	dc := dcFull[:2]
	tzList, exists := tzInfo[dc]
	if !exists {
		AppendEntry("OS Properties", ValidationEntry{
			Name:     "Time Zone",
			Desc:     fmt.Sprintf("Variable dcspecific_DCName should be exists in %s", OsProperties),
			Type:     "variables",
			Expected: "exists",
			Actual:   "not exists",
			State:    "False",
		})
		return
	}
	if timezoneInfo != tzList[0] {
		AppendEntry("System Config", ValidationEntry{
			Name:     "Timezone",
			Desc:     fmt.Sprintf("Timezone in /etc/timezone file should be set properly for %s DC", dc),
			Type:     "timezone_info",
			Expected: tzList[0],
			Actual:   timezoneInfo,
			State:    "False",
		})
	} else {
		AppendEntry("System Config", ValidationEntry{
			Name:     "Timezone",
			Desc:     fmt.Sprintf("Timezone in /etc/timezone file should be set properly for %s DC", dc),
			Type:     "timezone_info",
			Expected: tzList[0],
			Actual:   timezoneInfo,
			State:    "True",
		})
	}
}

// CheckNtpTimeLag checks chrony time synchronization lag.
// Mirrors: check_ntp_time_lag(NTP_TIME_LAG_THRESHOLD, client_vars)
func CheckNtpTimeLag(ntpTimeLagThreshold int, clientVars map[string]string) {
	if clientVars["DNS"] == "yes" {
		return
	}
	// Check if chronyd is already listening on port 123
	netstatOut, err := RunCmdOutput("netstat -lntup | grep 123")
	if err == nil && strings.Contains(netstatOut, "123") && strings.Contains(netstatOut, "chronyd") {
		AppendEntry("Services", ValidationEntry{
			Name:     "Network Time Lag",
			Desc:     "chronyd is already listening on port 123, skipping NTP lag check",
			Type:     "ntp",
			Expected: "skipped",
			Actual:   "skipped",
			State:    "Skipped",
		})
		return
	}
	status := RunCmd("which chronyc")
	if status == 0 {
		st := RunCmd("systemctl status chronyd.service")
		if st == 0 {
			sysTime, err := RunCmdOutput(`/usr/bin/chronyc -n -p 323 tracking |grep -i "System time" || /usr/bin/chronyc -n -p 123 tracking |grep -i "System time"`)
			if err == nil {
				parts := strings.Fields(sysTime)
				diff := "0"
				if len(parts) >= 8 {
					diff = strings.SplitN(parts[7], ".", 2)[0]
				}
				diffInt, _ := strconv.Atoi(diff)
				if diffInt > ntpTimeLagThreshold {
					AppendEntry("Services", ValidationEntry{
						Name:     "Network Time Lag",
						Desc:     "Machine should not have any NTP lag",
						Type:     "ntp",
						Expected: fmt.Sprintf("%d or less", ntpTimeLagThreshold),
						Actual:   diff,
						State:    "False",
					})
				} else {
					AppendEntry("Services", ValidationEntry{
						Name:     "Network Time Lag",
						Desc:     "Machine should not have any NTP lag",
						Type:     "ntp",
						Expected: fmt.Sprintf("%d or less", ntpTimeLagThreshold),
						Actual:   diff,
						State:    "True",
					})
				}
			}
		} else {
			AppendEntry("Services", ValidationEntry{
				Name:     "Chronyd",
				Desc:     "Chronyd service should be started",
				Type:     "service",
				Expected: "started",
				Actual:   "not started",
				State:    "False",
			})
		}
	} else {
		AppendEntry("Services", ValidationEntry{
			Name:     "Chronyd",
			Desc:     "Machine should have chronyd installed",
			Type:     "package",
			Expected: "installed",
			Actual:   "not installed",
			State:    "False",
		})
	}
}

// CheckNtpSourceSync verifies each chrony NTP source has a non-zero reach value.
// Mirrors: check_ntp_source_sync(client_vars)
func CheckNtpSourceSync(clientVars map[string]string) {
	if clientVars["DNS"] == "yes" {
		return
	}
	chronyFormat := []ValidationEntry{}
	flag := []int{}
	status := RunCmd("which chronyc")
	if status == 0 {
		st := RunCmd("systemctl status chronyd.service")
		if st == 0 {
			output, _ := RunCmdOutput("/usr/bin/chronyc -n -p 323 sources | sed 1,2d | awk '{print $5}'")
			sources, _ := RunCmdOutput("/usr/bin/chronyc -n -p 323 sources | sed 1,2d | awk '{print $2}'")
			sourceList := strings.Split(strings.TrimSpace(sources), "\n")
			reachValues := strings.Split(strings.TrimSpace(output), "\n")
			chronySource := map[string]string{}
			for i, src := range sourceList {
				if i < len(reachValues) {
					chronySource[src] = reachValues[i]
				}
			}
			for _, src := range sourceList {
				reach := chronySource[src]
				if reach == "0" || reach == "" {
					chronyFormat = append(chronyFormat, ValidationEntry{
						Name:     fmt.Sprintf("Chrony Source %s", src),
						Expected: "non zero",
						Actual:   reach,
						State:    "False",
					})
					flag = append(flag, 1)
				} else {
					chronyFormat = append(chronyFormat, ValidationEntry{
						Name:     fmt.Sprintf("Chrony Source %s", src),
						Expected: "non zero",
						Actual:   reach,
						State:    "True",
					})
				}
			}
		} else {
			AppendEntry("Services", ValidationEntry{Name: "Chronyd", Desc: "Chronyd service should be started", Type: "service", Expected: "started", Actual: "not started", State: "False"})
		}
	} else {
		AppendEntry("Services", ValidationEntry{Name: "Chronyd", Desc: "Machine should have chronyd installed", Type: "package", Expected: "installed", Actual: "not installed", State: "False"})
	}
	AppendList("Services", "Chrony sources", "NTP servers should be in sync", "reach value", chronyFormat, flag)
}

// ============================================================
// SECURITY CHECKS
// ============================================================

// CheckApparmor validates AppArmor service state.
// Mirrors: check_apparmor(client_vars)
func CheckApparmor(clientVars map[string]string) {
	appArmorStatus := RunCmd("systemctl status apparmor.service")
	dc := clientVars["dcspecific_DCName"]
	isUbi := strings.HasPrefix(dc, "UBI")

	if isUbi {
		state := "True"
		actual := "present"
		if appArmorStatus != 1 {
			actual = "absent"
		}
		AppendEntry("SecurityConfig", ValidationEntry{
			Name: "AppArmor", Desc: "apparmor should be present for UBI data centers",
			Type: "apparmor", Expected: "present", Actual: actual, State: state,
		})
	} else {
		if appArmorStatus == 0 {
			AppendEntry("SecurityConfig", ValidationEntry{
				Name: "AppArmor", Desc: "apparmor should not be exist",
				Type: "apparmor", Expected: "absent", Actual: "present", State: "False",
			})
		} else {
			AppendEntry("SecurityConfig", ValidationEntry{
				Name: "AppArmor", Desc: "apparmor should not be exist",
				Type: "apparmor", Expected: "absent", Actual: "absent", State: "True",
			})
		}
	}
}

// CheckSecureBoot validates secure boot status via bootctl.
// Mirrors: check_secure_boot()
func CheckSecureBoot() {
	secureBoot, _ := RunCmdOutput("bootctl 2>/dev/null | grep 'Secure Boot'")
	if strings.Contains(secureBoot, "enabled") {
		AppendEntry("SecurityConfig", ValidationEntry{
			Name: "Secure_boot", Desc: "Secure_boot should be enabled",
			Type: "secure_boot", Expected: "enabled", Actual: "enabled", State: "True",
		})
	} else {
		AppendEntry("SecurityConfig", ValidationEntry{
			Name: "Secure_boot", Desc: "Secure_boot should be enabled",
			Type: "secure_boot", Expected: "enabled", Actual: "disabled", State: "False",
		})
	}
}

// CheckResolver tests DNS resolution for z-image.
// Mirrors: check_resolver()
func CheckResolver() {
	ret := RunCmd("nslookup -timeout=2 z-image")
	retStr := strconv.Itoa(ret)
	if ret != 0 {
		AppendEntry("DNS Config", ValidationEntry{
			Name: "Domain Resolution", Desc: "z-image domain should have domain resolution",
			Type: "return status", Expected: "0", Actual: retStr, State: "False",
		})
	} else {
		AppendEntry("DNS Config", ValidationEntry{
			Name: "Domain Resolution", Desc: "z-image domain should have domain resolution",
			Type: "return status", Expected: "0", Actual: retStr, State: "True",
		})
	}
}

// CheckPortListening verifies the sas user has no unexpected processes.
// Mirrors: check_port_listening()
func CheckPortListening() {
	ret := RunCmd("/usr/bin/ps -u sas | sed 1d | grep -Ev 'sshd|bash'")
	if ret == 0 {
		AppendEntry("System Config", ValidationEntry{
			Name: "Listening Ports", Desc: "sas accounts should not have running processes",
			Type: "running process", Expected: "absent", Actual: "present", State: "False",
		})
	} else {
		AppendEntry("System Config", ValidationEntry{
			Name: "Listening Ports", Desc: "sas accounts should not have running processes",
			Type: "running process", Expected: "absent", Actual: "absent", State: "True",
		})
	}
}

// CheckIptables verifies no NAT REDIRECT rules exist.
// Mirrors: check_iptables(client_vars)
func CheckIptables(clientVars map[string]string) {
	if clientVars["DNS"] == "yes" {
		return
	}
	out, _ := RunCmdOutput("sudo iptables -L -t nat | grep 'REDIRECT' | wc -l")
	count, _ := strconv.Atoi(out)
	if count != 0 {
		AppendEntry("System Config", ValidationEntry{
			Name: "iptable rule", Desc: "machine should not have any iptable rules",
			Type: "iptable", Expected: "absent", Actual: "present", State: "False",
		})
	} else {
		AppendEntry("System Config", ValidationEntry{
			Name: "iptable rule", Desc: "machine should not have any iptable rules",
			Type: "iptable", Expected: "absent", Actual: "absent", State: "True",
		})
	}
}

// CheckZohocaPub verifies zohoca.pub exists.
// Mirrors: check_zohoca_pub()
func CheckZohocaPub() {
	ret := RunCmd("stat /usr/local/zoho/sshtrustedca/zohoca.pub")
	if ret == 0 {
		AppendEntry("System Config", ValidationEntry{
			Name: "SSH Trusted CA", Desc: "zohoca.pub file should exist",
			Type: "file", Expected: "present", Actual: "present", State: "True",
		})
	} else {
		AppendEntry("System Config", ValidationEntry{
			Name: "SSH Trusted CA", Desc: "zohoca.pub file should exist",
			Type: "file", Expected: "present", Actual: "absent", State: "False",
		})
	}
}

// CheckHugepage verifies hugepages are enabled (non-zero).
// Mirrors: check_hugepage()
func CheckHugepage() {
	val, _ := RunCmdOutput("cat /proc/sys/vm/nr_hugepages")
	n, _ := strconv.Atoi(val)
	if n == 0 {
		AppendEntry("OS Config", ValidationEntry{
			Name: "Hugepage", Desc: "hugepage should be enabled for KVM/Container host",
			Type: "hugepage", Expected: "non zero", Actual: val, State: "False",
		})
	} else {
		AppendEntry("OS Config", ValidationEntry{
			Name: "Hugepage", Desc: "hugepage should be enabled for KVM/Container host",
			Type: "hugepage", Expected: "non zero", Actual: val, State: "True",
		})
	}
}

// CheckRmTrash verifies /usr/local/zoho/bin/rm is a symlink to rm.trash.
// Mirrors: check_rm_trash()
func CheckRmTrash() {
	ret := RunCmd("/bin/readlink /usr/local/zoho/bin/rm")
	if ret != 0 {
		AppendEntry("OS Config", ValidationEntry{
			Name: "rm trash", Desc: "rm command should points to rm.trash script in /usr/local/zoho/bin/ as a non root user",
			Type: "hugepage", Expected: "present", Actual: "absent", State: "False",
		})
	} else {
		AppendEntry("OS Config", ValidationEntry{
			Name: "rm trash", Desc: "rm command should points to rm.trash script in /usr/local/zoho/bin/ as a non root user",
			Type: "config", Expected: "present", Actual: "present", State: "True",
		})
	}
}

// CheckIpmiIp verifies the machine has an IPMI IP address.
// Mirrors: check_ipmi_ip()
func CheckIpmiIp() {
	ipmiIP, _, code := RunCmdWithStderr("sudo /usr/sbin/ilan | grep 'IP address' | cut -d ':' -f2 | sed 's/^ //'")
	if code == 0 {
		parts := strings.Split(ipmiIP, ".")
		if len(parts) != 4 {
			AppendEntry("System Config", ValidationEntry{
				Name: "IPMI IP", Desc: "machine should have IPMI IP",
				Type: "ipmi", Expected: "present", Actual: "absent", State: "False",
			})
		} else {
			AppendEntry("System Config", ValidationEntry{
				Name: "IPMI IP", Desc: "machine should have IPMI IP",
				Type: "ipmi", Expected: "present", Actual: "present", State: "True",
			})
		}
	} else {
		AppendEntry("System Config", ValidationEntry{
			Name: "IPMI IP", Desc: "Unable to get ilan readings or Slowness(more than 10 sec) in getting ilan readings to get IPMI IP status",
			Type: "idrac", Expected: "ilan readings", Actual: "no ilan readings", State: "False",
		})
	}
}

// CheckBashLoginUsers verifies no unexpected shell-login users exist.
// Mirrors: check_bash_login_users(client_vars)
func CheckBashLoginUsers(clientVars map[string]string) {
	dc := clientVars["dcspecific_DCName"]
	isUbi := strings.HasPrefix(dc, "UBI")
	var ret int
	if isUbi {
		ret = RunCmd("cat /etc/passwd | grep -E '/bin/bash|/bin/sh' | egrep -v 'root|sas|patcher|zcpops|ubivascanner|bmcdiscovery'")
	} else {
		ret = RunCmd("cat /etc/passwd | grep -E '/bin/bash|/bin/sh' | egrep -v 'root|sas|patcher|zcpops'")
	}
	if ret == 0 {
		AppendEntry("System Config", ValidationEntry{
			Name: "Shell Access", Desc: "machine should not have additional users with shell access enabled(/bin/bash or /bin/sh) other than default users(sas,root and patcher)",
			Type: "users", Expected: "absent", Actual: "present", State: "False",
		})
	} else {
		AppendEntry("System Config", ValidationEntry{
			Name: "Shell Access", Desc: "machine should not have additional users with shell access enabled(/bin/bash or /bin/sh) other than default users(sas,root and patcher)",
			Type: "users", Expected: "absent", Actual: "absent", State: "True",
		})
	}
}

// ============================================================
// SUDO PERMISSIONS
// ============================================================

// SudoPermissions validates patcher's sudo permissions against expected commands.
// Mirrors: sudopermissions(user_sudo_perm, sudouser, client_vars)
func SudoPermissions(userSudoPerm map[string][]string, sudoUser string, clientVars map[string]string) {
	if clientVars["DNS"] == "yes" {
		return
	}
	cmd := "sudo -l -U " + sudoUser + " | grep '(.*)' | awk -F 'NOPASSWD:' '{print $2}'"
	sudoOut, _ := RunCmdOutput(cmd)
	rawList := strings.Split(strings.ReplaceAll(sudoOut, "\n", ","), ",")
	SUDOOUTPUT := []string{}
	for _, s := range rawList {
		trimmed := strings.TrimSpace(s)
		if trimmed != "" {
			SUDOOUTPUT = append(SUDOOUTPUT, trimmed)
		}
	}

	osProfile := clientVars["zac_os_profile"]
	osProfileGraid := clientVars["profile_name"]

	localPerm := copyStringSliceMap(userSudoPerm)
	if osProfile == "NVMe_OF_initiator" {
		for k, v := range PatcherNvmeInitiatorCmds {
			localPerm[k] = v
		}
	} else if osProfileGraid == "Debian12-GRAID" || osProfileGraid == "Debian11-GRAID" {
		for k, v := range PatcherGraidSudo {
			localPerm[k] = v
		}
	}

	virtWhat, _ := RunCmdOutput("sudo virt-what")
	isVirtualized := virtWhat == "kvm"

	allSpecialCmds := []string{
		"/usr/bin/lshw -class CPU",
		"/usr/sbin/dmidecode -t bios",
		"/usr/sbin/smartctl -a /dev/nvme?",
		"/usr/sbin/storcli",
		"/usr/bin/storcli",
		"/usr/bin/cat /etc/cron.allow",
		"/usr/bin/mount -t efivarfs none /sys/firmware/efi/efivars",
		"/usr/bin/stat -c %a /var/ossec/.ssh",
		"/usr/bin/stat -c %a /var/ossec/etc/scripts/py_pack.sh",
		"/usr/bin/stat -c %a /var/ossec/etc/scripts/npm_pack.sh",
	}

	dcName := clientVars["dcspecific_DCName"]
	if (dcName == "INEC1" || dcName == "INEC2") && !isVirtualized && virtWhat != "container" {
		cpuInfo, _ := RunCmdOutput("cat /proc/cpuinfo | grep vendor_id | uniq")
		if strings.Contains(cpuInfo, "GenuineIntel") {
			allSpecialCmds = append(allSpecialCmds, "/home/patcher/.hw/tme-checker")
		}
	}

	var specialCmds []string
	if isVirtualized {
		delete(localPerm, "patcher_storcli")
		delete(localPerm, "STORCLI")
		delete(localPerm, "storecli")
		specialCmds = []string{
			"/usr/bin/lshw -class CPU",
			"/usr/sbin/dmidecode -t bios",
			"/usr/sbin/smartctl -a /dev/nvme?",
			"/usr/sbin/storcli",
			"/usr/bin/storcli",
			"/usr/bin/cat /etc/cron.allow",
			"/usr/bin/mount -t efivarfs none /sys/firmware/efi/efivars",
			"/usr/bin/stat -c %a /var/ossec/.ssh",
			"/usr/bin/stat -c %a /var/ossec/etc/scripts/py_pack.sh",
			"/usr/bin/stat -c %a /var/ossec/etc/scripts/npm_pack.sh",
		}
	} else {
		specialCmds = allSpecialCmds
	}

	origSudoList := []string{}
	actualSudo := []ValidationEntry{}
	flag := []int{}

	for val, cmds := range localPerm {
		for _, binKey := range cmds {
			origSudoList = append(origSudoList, binKey)
			isSpecial := contains(specialCmds, binKey) || (!isVirtualized && strings.Contains(binKey, "/storcli"))
			if !contains(SUDOOUTPUT, binKey) {
				if isSpecial {
					actualSudo = append(actualSudo, ValidationEntry{
						Name: val, Expected: binKey, Actual: "None - Optional Command", State: "True",
					})
				} else {
					actualSudo = append(actualSudo, ValidationEntry{
						Name: val, Expected: binKey, Actual: "None", State: "False",
					})
					flag = append(flag, 1)
				}
			} else {
				if isSpecial {
					actualSudo = append(actualSudo, ValidationEntry{
						Name: val, Expected: binKey,
						Actual: fmt.Sprintf("%s - Optional Command (Always Pass)", binKey), State: "True",
					})
				} else {
					actualSudo = append(actualSudo, ValidationEntry{
						Name: val, Expected: binKey, Actual: binKey, State: "True",
					})
				}
			}
		}
	}

	AppendList("Sudoers", "Sudoer access for patcher", "Machine should have expected sudoer access for patcher user", "sudoer", actualSudo, flag)

	// Additional / Required access checks
	if len(origSudoList) > len(SUDOOUTPUT) {
		requiredAccess := []string{}
		for _, i := range origSudoList {
			if !contains(SUDOOUTPUT, i) &&
				!contains(specialCmds, i) &&
				!(!isVirtualized && strings.Contains(i, "/storcli")) {
				requiredAccess = append(requiredAccess, i)
			}
		}
		if len(requiredAccess) != 0 {
			AppendEntry("Sudoers", ValidationEntry{
				Name:     "Missing access",
				Desc:     fmt.Sprintf("Machine should have this %v missing sudoer access for patcher user", requiredAccess),
				Type:     "sudoer",
				Expected: "present",
				Actual:   "absent",
				State:    "False",
			})
		}
	}

	if len(origSudoList) < len(SUDOOUTPUT) {
		additionalAccess := []string{}
		for _, i := range SUDOOUTPUT {
			if !contains(origSudoList, i) &&
				!contains(specialCmds, i) &&
				!(!isVirtualized && strings.Contains(i, "/storcli")) {
				additionalAccess = append(additionalAccess, i)
			}
		}
		// Remove allowed temp cmd
		vmMacVal := PatcherSudoTemp["get_vm_mac"][0]
		removeFromSlice(&additionalAccess, vmMacVal)
		if len(additionalAccess) != 0 {
			AppendEntry("Sudoers", ValidationEntry{
				Name:     "Unwanted access",
				Desc:     fmt.Sprintf("Machine should not have this %v unwanted sudoer access for patcher user", additionalAccess),
				Type:     "sudoer",
				Expected: "absent",
				Actual:   "present",
				State:    "False",
			})
		}
	}

	// TME checker file check for INTEL servers in INEC1/INEC2
	if (dcName == "INEC1" || dcName == "INEC2") && !isVirtualized && virtWhat != "container" {
		cpuInfo, _ := RunCmdOutput("cat /proc/cpuinfo | grep vendor_id | uniq")
		if strings.Contains(cpuInfo, "GenuineIntel") {
			tmeFile := "/home/patcher/.hw/tme-checker"
			if FileExists(tmeFile) {
				AppendEntry("System Config", ValidationEntry{
					Name: "TME Checker File",
					Desc: fmt.Sprintf("TME checker file should exist for INTEL server in %s", dcName),
					Type: "file", Expected: "exists", Actual: "exists", State: "True",
				})
			} else {
				AppendEntry("System Config", ValidationEntry{
					Name: "TME Checker File",
					Desc: fmt.Sprintf("TME checker file should exist for INTEL server in %s", dcName),
					Type: "file", Expected: "exists", Actual: "not exists", State: "False",
				})
			}
		}
	}
}

// ============================================================
// NETWORK INTERFACE HELPERS
// ============================================================

// EthInterfaceConfig checks if eth interface is up and appends to list.
// Mirrors: eth_interface_config(eth, eth_interface_count)
func EthInterfaceConfig(eth string, ethInterfaceCount *[]string) {
	status := RunCmd(fmt.Sprintf("/sbin/ifconfig %s", eth))
	if status == 0 {
		*ethInterfaceCount = append(*ethInterfaceCount, eth)
	}
}

// IsEthFileExist verifies an ethernet interface is configured.
// Mirrors: is_eth_file_exist(eth)
func IsEthFileExist(eth string) {
	status := RunCmd(fmt.Sprintf("/sbin/ifconfig %s", eth))
	if status != 0 {
		AppendEntry("NetworkConfig", ValidationEntry{
			Name:     fmt.Sprintf("Ethernet Configuration For %s", eth),
			Desc:     fmt.Sprintf("Ethernet configuration(%s) should be exists", eth),
			Type:     "config", Expected: "present", Actual: "absent", State: "False",
		})
	} else {
		AppendEntry("NetworkConfig", ValidationEntry{
			Name:     fmt.Sprintf("Ethernet Configuration For %s", eth),
			Desc:     fmt.Sprintf("Ethernet configuration(%s) should be exists", eth),
			Type:     "config", Expected: "present", Actual: "present", State: "True",
		})
	}
}

// NumberOfSlaves checks that bond0 has 2 slave interfaces.
// Mirrors: number_of_slaves(client_vars)
func NumberOfSlaves(clientVars map[string]string) {
	out, _ := RunCmdOutput("cat /sys/class/net/bond0/bonding/slaves")
	slaves := strings.Fields(out)
	dc := clientVars["dcspecific_DCName"]
	if dc != "CT1" && dc != "CT2" {
		if len(slaves) != 2 {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Slave Configuration", Desc: "number of slaves should be two",
				Type: "slave count", Expected: "2", Actual: strconv.Itoa(len(slaves)), State: "False",
			})
		} else {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Slave Configuration", Desc: "number of slaves should be two",
				Type: "slave count", Expected: "2", Actual: strconv.Itoa(len(slaves)), State: "True",
			})
		}
	} else {
		if len(slaves) == 1 || len(slaves) == 2 {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Slave Configuration", Desc: "number of slaves atleast one or two for localzoho",
				Type: "slave count", Expected: "1 or 2", Actual: strconv.Itoa(len(slaves)), State: "True",
			})
		} else {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Slave Configuration", Desc: "number of slaves atleast one or two for localzoho",
				Type: "slave count", Expected: "1 or 2", Actual: strconv.Itoa(len(slaves)), State: "False",
			})
		}
	}
}

// BondingCheck validates the bonding mode for bond0.
// Mirrors: bonding_check(client_vars, bond_config)
func BondingCheck(clientVars map[string]string, bondCfg string) {
	module := "NetworkConfig"

	// DNS servers: allow active-backup or 802.3ad
	if clientVars["DNS"] == "yes" {
		mode, err := RunCmdOutput("cat /sys/class/net/bond0/bonding/mode")
		if err != nil {
			AppendEntry(module, ValidationEntry{
				Name: "BOND Configuration (DNS Server)", Desc: "Unable to read bonding mode",
				Type: "config", Expected: "active-backup or 802.3ad", Actual: "unable to read", State: "False",
			})
			return
		}
		if strings.Contains(mode, "active-backup") {
			AppendEntry(module, ValidationEntry{
				Name: "BOND Configuration (DNS Server)", Desc: "DNS servers can use either Active-Backup or 802.3ad mode",
				Type: "config", Expected: "active-backup or 802.3ad", Actual: "active-backup", State: "True",
			})
		} else if strings.Contains(mode, "802.3ad") {
			AppendEntry(module, ValidationEntry{
				Name: "BOND Configuration (DNS Server)", Desc: "DNS servers can use either Active-Backup or 802.3ad mode",
				Type: "config", Expected: "active-backup or 802.3ad", Actual: "802.3ad", State: "True",
			})
		} else {
			AppendEntry(module, ValidationEntry{
				Name: "BOND Configuration (DNS Server)", Desc: "DNS servers should use either Active-Backup or 802.3ad mode",
				Type: "config", Expected: "active-backup or 802.3ad", Actual: mode, State: "False",
			})
		}
		return
	}

	shouldUseActiveBackup := false
	dc := clientVars["dcspecific_DCName"]
	profileName := strings.ToLower(clientVars["profile_name"])

	if strings.Contains(profileName, "sriov") {
		shouldUseActiveBackup = true
	} else if contains([]string{"EU1", "EU2", "US4pilot1", "US4pilot2", "CT1", "NICLABS1", "SL1", "SL2", "CN2", "CN3", "UBI1", "UBI2"}, dc) ||
		clientVars["L3"] == "yes" {
		shouldUseActiveBackup = true
	} else if dc == "US4" || dc == "US3" {
		assetTag, err := RunCmdOutput("sudo ifru -b 2>/dev/null | grep 'Asset Tag' | cut -d ':' -f2 2>/dev/null")
		if err == nil && assetTag != "" {
			rowOut, _ := RunCmdOutput(fmt.Sprintf("echo %s | awk -F- '{print $1}' | tr -d 'A-Z'", assetTag))
			cageOut, _ := RunCmdOutput(fmt.Sprintf("echo %s | awk -F- '{print $1}' | tr -d '0-9'", assetTag))
			if (dc == "US4" && cageOut == "QA" && !contains(US4Row, rowOut)) ||
				(dc == "US3" && cageOut == "TA") {
				shouldUseActiveBackup = true
			}
		} else if err != nil {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Asset Tag", Desc: "Unable to get asset tag details from IPMI",
				Type: "config", Expected: "present", Actual: "absent", State: "False",
			})
		}
	}

	if shouldUseActiveBackup {
		OpenAFile("/sys/class/net/bond0/bonding/mode", `(.*)active-backup(.*)`, "BOND Active-Backup", module)
	} else {
		OpenAFile("/sys/class/net/bond0/bonding/mode", `(.*)802.3ad(.*)`, "BOND Active-Active", module)
	}
}

// IsBondConfigExist checks that bond0 interface exists and validates bonding.
// Mirrors: is_bond_config_exist(bond_config, client_vars, bridge_config, macvtap_config, sriov_svc)
func IsBondConfigExist(bondCfg string, clientVars map[string]string, bridgeCfg, macvtapCfg, sriovSvc string) {
	status := RunCmd(fmt.Sprintf("/sbin/ifconfig %s", bondCfg))
	if status == 0 {
		AppendEntry("NetworkConfig", ValidationEntry{
			Name: "Bonding Configuration", Desc: fmt.Sprintf("bond config(%s) should be exists", bondCfg),
			Type: "config", Expected: "present", Actual: "present", State: "True",
		})
		BondingCheck(clientVars, bondCfg)
		NumberOfSlaves(clientVars)
		if strings.Contains(strings.ToLower(clientVars["profileName"]), "sriov") &&
			clientVars["partition_type"] == PartitionTypeKvm {
			CheckSriovStatus(sriovSvc)
		}
	} else {
		AppendEntry("NetworkConfig", ValidationEntry{
			Name: "Bonding Configuration", Desc: fmt.Sprintf("bond config(%s) file should be exists", bondCfg),
			Type: "config", Expected: "present", Actual: "absent", State: "False",
		})
	}
}

// VmBondConfigExist checks VM bond0 exists.
// Mirrors: vm_bond_config_exist(bond_config)
func VmBondConfigExist(bondCfg string) {
	status := RunCmd(fmt.Sprintf("/sbin/ifconfig %s", bondCfg))
	if status == 0 {
		AppendEntry("NetworkConfig", ValidationEntry{
			Name: "VM Bonding Configuration", Desc: fmt.Sprintf("VM bond config(%s) should be exists", bondCfg),
			Type: "config", Expected: "present", Actual: "present", State: "True",
		})
	} else {
		AppendEntry("NetworkConfig", ValidationEntry{
			Name: "VM Bonding Configuration", Desc: fmt.Sprintf("VM bond config(%s) should be exists", bondCfg),
			Type: "config", Expected: "present", Actual: "absent", State: "False",
		})
	}
}

// VmVfEthConfigExist checks VF ethernet interfaces are up.
// Mirrors: vm_vf_eth_config_exist()
func VmVfEthConfigExist() {
	flag := []int{}
	vfEthernetConfig := []ValidationEntry{}
	count := 0
	vfInterfaces := []string{}
	for {
		path := fmt.Sprintf("/sys/class/net/vf_eth%d", count)
		if !IsDir(path) {
			break
		}
		vfInterfaces = append(vfInterfaces, fmt.Sprintf("vf_eth%d", count))
		count++
	}
	for _, vfEth := range vfInterfaces {
		operstatePath := fmt.Sprintf("/sys/class/net/%s/operstate", vfEth)
		data, err := os.ReadFile(operstatePath)
		operstate := "unknown"
		if err == nil {
			operstate = strings.TrimSpace(string(data))
		}
		if operstate != "up" {
			vfEthernetConfig = append(vfEthernetConfig, ValidationEntry{
				Name: fmt.Sprintf("vf_ethernet Configuration %s", vfEth),
				Expected: "present and link up", Actual: "present and link down", State: "False",
			})
			flag = append(flag, 1)
		} else {
			vfEthernetConfig = append(vfEthernetConfig, ValidationEntry{
				Name: fmt.Sprintf("vf_ethernet Configuration %s", vfEth),
				Expected: "present and link up", Actual: "present and link up", State: "True",
			})
		}
	}
	AppendList("NetworkConfig", "vf_ethernet Configuration",
		"vf_ethernet config should be exists and link should be up", "link status", vfEthernetConfig, flag)
}

// IsMacvtapConfigExist checks macvtap0 interface exists.
// Mirrors: is_macvtap_config_exist(macvtap_config)
func IsMacvtapConfigExist(macvtapCfg string) {
	status := RunCmd(fmt.Sprintf("/sbin/ifconfig %s", macvtapCfg))
	if status != 0 {
		AppendEntry("NetworkConfig", ValidationEntry{
			Name: "MacVTap Configuration", Desc: fmt.Sprintf("Macvtab config(%s) should be exists", macvtapCfg),
			Type: "config", Expected: "present", Actual: "absent", State: "False",
		})
	} else {
		AppendEntry("NetworkConfig", ValidationEntry{
			Name: "MacVTap Configuration", Desc: fmt.Sprintf("Macvtab config(%s) should be exists", macvtapCfg),
			Type: "config", Expected: "present", Actual: "present", State: "True",
		})
	}
}

// CheckSriovStatus validates sriov_vf.service is active.
// Mirrors: check_sriov_status(sriov_svc)
func CheckSriovStatus(sriovSvc string) {
	status := RunCmd("systemctl status sriov_vf.service")
	if status != 0 {
		AppendEntry("Services", ValidationEntry{
			Name: "SRIOV", Desc: "sriov_vf.service should be active",
			Type: "config", Expected: "active", Actual: "inactive", State: "False",
		})
	} else {
		AppendEntry("Services", ValidationEntry{
			Name: "SRIOV", Desc: "sriov_vf.service should be active",
			Type: "config", Expected: "active", Actual: "active", State: "True",
		})
	}
}

// IsBridgeConfigExist checks br0 interface exists.
// Mirrors: is_bridge_config_exist(bridge_config)
func IsBridgeConfigExist(bridgeCfg string) {
	status := RunCmd(fmt.Sprintf("/sbin/ifconfig %s", bridgeCfg))
	if status != 0 {
		AppendEntry("NetworkConfig", ValidationEntry{
			Name: "Bridge Configuration", Desc: fmt.Sprintf("Bridge config(%s) should be exists", bridgeCfg),
			Type: "config", Expected: "present", Actual: "absent", State: "False",
		})
	} else {
		AppendEntry("NetworkConfig", ValidationEntry{
			Name: "Bridge Configuration", Desc: fmt.Sprintf("Bridge config %s file should be exists", bridgeCfg),
			Type: "file", Expected: "present", Actual: "present", State: "True",
		})
	}
}

// ============================================================
// LLDPD
// ============================================================

// LldpdStart starts the lldpd service.
// Mirrors: lldpd_start()
func LldpdStart() {
	status := RunCmd("sudo /etc/init.d/lldpd start")
	if status != 0 {
		AppendEntry("Services", ValidationEntry{
			Name: "lldpd", Desc: "Service lldpd should be started",
			Type: "service", Expected: "started", Actual: "not started", State: "False",
		})
	}
}

// LldpdStop stops the lldpd service.
// Mirrors: lldpd_stop()
func LldpdStop() {
	status := RunCmd("sudo /etc/init.d/lldpd stop")
	if status != 0 {
		AppendEntry("Services", ValidationEntry{
			Name: "lldpd", Desc: "Service lldpd should be stopped",
			Type: "service", Expected: "stopped", Actual: "not stopped", State: "False",
		})
	}
}

// LldpdDiscovery waits up to 60 seconds for lldpctl to discover all active interfaces.
// Mirrors: lldpd_discovery(active_interface_count, active_interface)
func LldpdDiscovery(activeInterfaceCount int, activeInterface []string) {
	for count := 0; count < 60; count++ {
		lldpInterface := []string{}
		status := RunCmd("sudo lldpctl | grep Interface")
		if status == 0 {
			out, _ := RunCmdOutput("sudo lldpctl | grep Interface")
			for _, word := range strings.Fields(out) {
				if strings.HasPrefix(word, "eth") || strings.HasPrefix(word, "phy_eth") {
					// strip trailing comma
					name := strings.TrimRight(word, ",")
					lldpInterface = append(lldpInterface, name)
				}
			}
			if len(lldpInterface) == activeInterfaceCount {
				AppendEntry("Services", ValidationEntry{
					Name: "Link Layer Discovery",
					Desc: fmt.Sprintf("LLDPCTL information should be discovered for interfaces %v", activeInterface),
					Type: "service", Expected: "discovered", Actual: "discovered", State: "True",
				})
				return
			}
		}
		time.Sleep(1 * time.Second)
	}
	AppendEntry("Services", ValidationEntry{
		Name: "Link Layer Discovery",
		Desc: fmt.Sprintf("LLDPCTL information should be discovered for interfaces %v", activeInterface),
		Type: "service", Expected: "discovered", Actual: "not discovered", State: "False",
	})
	LldpdStop()
}

// ============================================================
// MANAGEMENT INTERFACE CHECK (stateful: runs only once)
// ============================================================

var mgmtIfaceOnce sync.Once

// IsManagementInterface reports whether an interface name contains "mgmt".
// Mirrors: is_management_interface(interface_name)
func IsManagementInterface(name string) bool {
	return strings.Contains(strings.ToLower(name), "mgmt")
}

// IsProductionInterface reports whether an interface starts with "phy_".
// Mirrors: is_production_interface(interface_name)
func IsProductionInterface(name string) bool {
	return strings.HasPrefix(name, "phy_")
}

// GetBondMasterName returns the bond master for a slave interface.
// Mirrors: get_bond_master_name(interface_name)
func GetBondMasterName(ifaceName string) string {
	masterPath := fmt.Sprintf("/sys/class/net/%s/master", ifaceName)
	if !IsSymlink(masterPath) {
		return ""
	}
	link, err := os.Readlink(masterPath)
	if err != nil {
		return ""
	}
	return filepath.Base(link)
}

// GetBondSlaves returns all slave interface names for a bond.
// Mirrors: get_bond_slaves(bond_name)
func GetBondSlaves(bondName string) []string {
	slavesPath := fmt.Sprintf("/sys/class/net/%s/bonding/slaves", bondName)
	if !FileExists(slavesPath) {
		return []string{}
	}
	data, err := os.ReadFile(slavesPath)
	if err != nil {
		return []string{}
	}
	return strings.Fields(strings.TrimSpace(string(data)))
}

// GetInterfaceOperstate returns the operational state of a network interface.
// Mirrors: get_interface_operstate(interface_name)
func GetInterfaceOperstate(ifaceName string) string {
	path := fmt.Sprintf("/sys/class/net/%s/operstate", ifaceName)
	if !FileExists(path) {
		return "unknown"
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}
	return strings.ToLower(strings.TrimSpace(string(data)))
}

// GetInterfaceSpeed returns the speed in Mbps for a network interface.
// Returns -1 when unavailable.
// Mirrors: get_interface_speed(interface_name) → int | None
func GetInterfaceSpeed(ifaceName string) int {
	path := fmt.Sprintf("/sys/class/net/%s/speed", ifaceName)
	if !FileExists(path) {
		return -1
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return -1
	}
	speed, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || speed <= 0 {
		return -1
	}
	return speed
}

// ManagementInterfaceCheck validates management interface bonding (runs once).
// Mirrors: management_interface_check(manage_int)
func ManagementInterfaceCheck(manageInt string) {
	mgmtIfaceOnce.Do(func() {
		netPath := "/sys/class/net"
		if !FileExists(netPath) {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Management Interface",
				Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
				Type: "config", Expected: "absent",
				Actual: "error: /sys/class/net not accessible", State: "False",
			})
			return
		}
		entries, err := os.ReadDir(netPath)
		if err != nil {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Management Interface",
				Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
				Type: "config", Expected: "absent",
				Actual: fmt.Sprintf("error: Cannot read /sys/class/net - %s", err), State: "False",
			})
			return
		}

		mgmtBonded := map[string]string{}
		for _, e := range entries {
			name := e.Name()
			if IsManagementInterface(name) {
				master := GetBondMasterName(name)
				if master != "" {
					mgmtBonded[name] = master
				}
			}
		}

		if len(mgmtBonded) == 0 {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Management Interface",
				Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
				Type: "config", Expected: "absent", Actual: "absent", State: "True",
			})
			return
		}

		if len(mgmtBonded) == 1 {
			for iface, bond := range mgmtBonded {
				AppendEntry("NetworkConfig", ValidationEntry{
					Name: "Management Interface",
					Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
					Type: "config", Expected: "absent",
					Actual: fmt.Sprintf("present: Single management interface '%s' configured as bond-slave in '%s'", iface, bond),
					State: "False",
				})
			}
			return
		}

		uniqueBonds := map[string]bool{}
		for _, b := range mgmtBonded {
			uniqueBonds[b] = true
		}
		if len(uniqueBonds) > 1 {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Management Interface",
				Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
				Type: "config", Expected: "absent",
				Actual: fmt.Sprintf("present: Management interfaces bonded to different bonds: %v", mgmtBonded),
				State: "False",
			})
			return
		}

		bondName := ""
		for _, b := range mgmtBonded {
			bondName = b
			break
		}

		if !IsManagementInterface(bondName) {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Management Interface",
				Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
				Type: "config", Expected: "absent",
				Actual: fmt.Sprintf("present: Management bond '%s' does not contain 'mgmt' in name", bondName),
				State: "False",
			})
			return
		}

		allSlaves := GetBondSlaves(bondName)
		if len(allSlaves) == 0 {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Management Interface",
				Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
				Type: "config", Expected: "absent",
				Actual: fmt.Sprintf("error: Cannot read slaves for bond '%s'", bondName),
				State: "False",
			})
			return
		}
		if len(allSlaves) != 2 {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Management Interface",
				Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
				Type: "config", Expected: "absent",
				Actual: fmt.Sprintf("present: Management bond '%s' has %d slaves (expected 2): %v", bondName, len(allSlaves), allSlaves),
				State: "False",
			})
			return
		}

		mgmtSlaveCount := 0
		productionSlaves := []string{}
		nonMgmtSlaves := []string{}
		slaveStates := map[string]string{}
		slaveSpeeds := map[string]int{}

		for _, slave := range allSlaves {
			if IsManagementInterface(slave) {
				mgmtSlaveCount++
				slaveStates[slave] = GetInterfaceOperstate(slave)
				slaveSpeeds[slave] = GetInterfaceSpeed(slave)
			} else if IsProductionInterface(slave) {
				productionSlaves = append(productionSlaves, slave)
			} else {
				nonMgmtSlaves = append(nonMgmtSlaves, slave)
			}
		}

		if len(productionSlaves) > 0 {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Management Interface",
				Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
				Type: "config", Expected: "absent",
				Actual: fmt.Sprintf("present: Production interfaces %v bonded with management interfaces in '%s'", productionSlaves, bondName),
				State: "False",
			})
			return
		}
		if len(nonMgmtSlaves) > 0 {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Management Interface",
				Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
				Type: "config", Expected: "absent",
				Actual: fmt.Sprintf("present: Non-management interfaces %v bonded in management bond '%s'", nonMgmtSlaves, bondName),
				State: "False",
			})
			return
		}
		if mgmtSlaveCount != 2 {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Management Interface",
				Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
				Type: "config", Expected: "absent",
				Actual: fmt.Sprintf("present: Management bond '%s' does not have exactly 2 management interfaces (found %d)", bondName, mgmtSlaveCount),
				State: "False",
			})
			return
		}

		downInterfaces := []string{}
		for iface, state := range slaveStates {
			if state != "up" {
				downInterfaces = append(downInterfaces, iface)
			}
		}
		if len(downInterfaces) > 0 {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Management Interface",
				Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
				Type: "config", Expected: "absent",
				Actual: fmt.Sprintf("present: Management interface(s) %v in bond '%s' are not in 'up' state: %v", downInterfaces, bondName, slaveStates),
				State: "False",
			})
			return
		}

		validSpeeds := []int{}
		for _, spd := range slaveSpeeds {
			if spd > 0 {
				validSpeeds = append(validSpeeds, spd)
			}
		}
		if len(validSpeeds) < 2 {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Management Interface",
				Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
				Type: "config", Expected: "absent",
				Actual: fmt.Sprintf("present: Cannot determine speed for management interfaces in '%s': %v", bondName, slaveSpeeds),
				State: "False",
			})
			return
		}
		if validSpeeds[0] != validSpeeds[1] {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "Management Interface",
				Desc: "Management Interface should not be configured with (bond-slaves) in network configuration",
				Type: "config", Expected: "absent",
				Actual: fmt.Sprintf("present: Management interfaces in '%s' have different speeds: %v", bondName, slaveSpeeds),
				State: "False",
			})
			return
		}

		// All validations passed
		AppendEntry("NetworkConfig", ValidationEntry{
			Name: "Management Interface",
			Desc: fmt.Sprintf("Management interfaces %v properly bonded as '%s' (both up, speed: %d Mbps)", allSlaves, bondName, validSpeeds[0]),
			Type: "config", Expected: "absent", Actual: "absent", State: "True",
		})
	})
}

// ============================================================
// HW HELPERS
// ============================================================

// HddErrorCheck checks dmesg for hard disk errors.
// Mirrors: hdd_error_check()
func HddErrorCheck() {
	status := RunCmd(`dmesg | egrep -wi 'I/O.*error|EXT2-fs.*error|EXT3-fs.*error|EXT4-fs.*error|UncorrectableError|DriveReady SeekComplete Error|I/O Error Detected|Unrecovered read error|mysqld Tainted|EXT.*fs.*error'`)
	if status == 0 {
		AppendEntry("HW Config", ValidationEntry{
			Name: "Disk", Desc: "Machine should not have any HDD errors I/O.*error, EXT2-fs.*error, EXT3-fs.*error, EXT4-fs.*error, UncorrectableError, DriveReady SeekComplete Error, I/O Error Detected, Unrecovered read error, mysqld Tainted and EXT.*fs.*error",
			Type: "disk", Expected: "no error", Actual: "error", State: "False",
		})
	} else {
		AppendEntry("HW Config", ValidationEntry{
			Name: "Disk", Desc: "Machine should not have any HDD errors I/O.*error, EXT2-fs.*error, EXT3-fs.*error, EXT4-fs.*error, UncorrectableError, DriveReady SeekComplete Error, I/O Error Detected, Unrecovered read error, mysqld Tainted and EXT.*fs.*error",
			Type: "disk", Expected: "no error", Actual: "no error", State: "True",
		})
	}
}

// RaidStatusCheck checks RAID state or battery state via megacli/storcli.
// Mirrors: raid_status_check(cmd, com)
func RaidStatusCheck(cmd, com string) {
	lsiCount, _ := RunCmdOutput("/usr/sbin/lspci |grep -i LSI |wc -l")
	n, _ := strconv.Atoi(lsiCount)
	if n <= 0 {
		return
	}

	megacliPath, _ := RunCmdOutput("which megacli 2>/dev/null || which MegaCli 2>/dev/null || which MegaCli64 2>/dev/null || echo ''")
	storcliPath, _ := RunCmdOutput("which storcli 2>/dev/null || which storcli64 2>/dev/null || echo ''")

	var actualCmd, cmdType string
	if megacliPath != "" {
		cmdType = "megacli"
		if com == "RAID STATE" {
			actualCmd = fmt.Sprintf("sudo %s -LdPdInfo -aALL -NoLog | egrep '^State|Slot Number:|Firmware state:'", megacliPath)
		} else if com == "RAID BATTERY STATE" {
			actualCmd = fmt.Sprintf("sudo %s -AdpBbuCmd -GetBbuStatus -aALL -NoLog | grep 'Battery State'", megacliPath)
		}
	} else if storcliPath != "" {
		cmdType = "storcli"
		if com == "RAID STATE" {
			actualCmd = fmt.Sprintf("sudo %s /cALL show all | grep -E 'Controller Status.*Optimal|RAID.*Optl'", storcliPath)
		} else if com == "RAID BATTERY STATE" {
			actualCmd = fmt.Sprintf("sudo %s /cALL /cv show | grep 'CVPM.*Optimal'", storcliPath)
		}
	} else {
		return
	}

	status := RunCmd(actualCmd)
	if status != 0 {
		return
	}
	raidStatus, _ := RunCmdOutput(actualCmd)

	if cmdType == "storcli" {
		if com == "RAID STATE" {
			if strings.Contains(raidStatus, "Optimal") || strings.Contains(raidStatus, "Optl") {
				AppendEntry("HW Config", ValidationEntry{Name: "Raid", Desc: "Machine should not have any RAID DEGRADE issue", Type: "raid status", Expected: "optimal", Actual: "optimal", State: "True"})
			} else {
				AppendEntry("HW Config", ValidationEntry{Name: "Raid", Desc: "Machine should not have any RAID DEGRADE issue", Type: "raid status", Expected: "optimal", Actual: "not optimal", State: "False"})
			}
		} else if com == "RAID BATTERY STATE" {
			if strings.Contains(raidStatus, "Optimal") {
				AppendEntry("HW Config", ValidationEntry{Name: "Raid Battery", Desc: "Machine should not have any RAID BATTERY issue", Type: "raid battery status", Expected: "optimal", Actual: "optimal", State: "True"})
			} else {
				AppendEntry("HW Config", ValidationEntry{Name: "Raid Battery", Desc: "Machine should not have any RAID BATTERY issue", Type: "raid battery status", Expected: "optimal", Actual: "not optimal", State: "False"})
			}
		}
	} else {
		lines := strings.Split(raidStatus, "\n")
		if com == "RAID STATE" {
			found := false
			for _, l := range lines {
				if l == "State               : Optimal" {
					found = true
					break
				}
			}
			if !found {
				AppendEntry("HW Config", ValidationEntry{Name: "Raid", Desc: "Machine should not have any RAID DEGRADE issue", Type: "raid status", Expected: "optimal", Actual: "not optimal", State: "False"})
			} else {
				AppendEntry("HW Config", ValidationEntry{Name: "Raid", Desc: "Machine should not have any RAID DEGRADE issue", Type: "raid status", Expected: "optimal", Actual: "optimal", State: "True"})
			}
		} else if com == "RAID BATTERY STATE" {
			found := false
			for _, l := range lines {
				if l == "Battery State: Optimal" {
					found = true
					break
				}
			}
			if !found {
				AppendEntry("HW Config", ValidationEntry{Name: "Raid Battery", Desc: "Machine should not have any RAID BATTERY issue", Type: "raid battery status", Expected: "optimal", Actual: "not optimal", State: "False"})
			} else {
				AppendEntry("HW Config", ValidationEntry{Name: "Raid Battery", Desc: "Machine should not have any RAID BATTERY issue", Type: "raid battery status", Expected: "optimal", Actual: "optimal", State: "True"})
			}
		}
	}
}

// NicDegradeCheck verifies NIC speeds are not degraded.
// Mirrors: nic_degrade_check(client_vars)
func NicDegradeCheck(clientVars map[string]string) {
	slavesRaw, _ := RunCmdOutput("cat /proc/net/bonding/bond0 | grep 'Interface' | awk -F ':' '{print $2}' | cut -d ' ' -f 2")
	speedsRaw, _ := RunCmdOutput("cat /proc/net/bonding/bond0 | grep Speed | cut -d ':' -f 2 | awk '{print $1}'")
	slaveInterfaces := strings.Split(strings.TrimSpace(slavesRaw), "\n")
	slaveSpeedsStr := strings.Split(strings.TrimSpace(speedsRaw), "\n")
	slave := map[string]string{}
	for i, iface := range slaveInterfaces {
		if i < len(slaveSpeedsStr) {
			slave[iface] = slaveSpeedsStr[i]
		}
	}
	dc := clientVars["dcspecific_DCName"]
	if dc == "CT1" || dc == "CT2" {
		spd, err := strconv.Atoi(slaveSpeedsStr[0])
		if err == nil && spd >= 1000 {
			AppendEntry("HW Config", ValidationEntry{
				Name: "NIC Degrade", Desc: fmt.Sprintf("Machine should not have any NIC SPEED DEGRADE issue for %s interface", slaveInterfaces[0]),
				Type: "interface speed", Expected: "1000 or 10000", Actual: slave[slaveInterfaces[0]], State: "True",
			})
		} else {
			AppendEntry("HW Config", ValidationEntry{
				Name: "NIC Degrade", Desc: fmt.Sprintf("Machine should not have any NIC SPEED DEGRADE issue for %s interface", slaveInterfaces[0]),
				Type: "interface speed", Expected: "1000 or 10000", Actual: slave[slaveInterfaces[0]], State: "False",
			})
		}
		return
	}
	if len(slaveSpeedsStr) == 2 {
		s0, err0 := strconv.Atoi(slaveSpeedsStr[0])
		s1, err1 := strconv.Atoi(slaveSpeedsStr[1])
		if err0 != nil || err1 != nil {
			if slaveSpeedsStr[0] == "Unknown" {
				AppendEntry("HW Config", ValidationEntry{
					Name: "NIC Degrade", Desc: fmt.Sprintf("Machine should not have any NIC SPEED DEGRADE issue for %s interface", slaveInterfaces[0]),
					Type: "interface speed", Expected: "10000 or more", Actual: slave[slaveInterfaces[0]], State: "False",
				})
			}
			return
		}
		if s0 == s1 {
			AppendEntry("HW Config", ValidationEntry{Name: "NIC Degrade", Desc: fmt.Sprintf("Machine should not have any NIC SPEED DEGRADE issue for %s interface", slaveInterfaces[0]), Type: "interface speed", Expected: "10000 or more", Actual: slave[slaveInterfaces[0]], State: "True"})
			AppendEntry("HW Config", ValidationEntry{Name: "NIC Degrade", Desc: fmt.Sprintf("Machine should not have any NIC SPEED DEGRADE issue for %s interface", slaveInterfaces[1]), Type: "interface speed", Expected: "10000 or more", Actual: slave[slaveInterfaces[1]], State: "True"})
		} else if s0 < s1 {
			AppendEntry("HW Config", ValidationEntry{Name: "NIC Degrade", Desc: fmt.Sprintf("Machine should not have any NIC SPEED DEGRADE issue for %s interface", slaveInterfaces[0]), Type: "interface speed", Expected: "10000 or more", Actual: slave[slaveInterfaces[0]], State: "False"})
		} else {
			AppendEntry("HW Config", ValidationEntry{Name: "NIC Degrade", Desc: fmt.Sprintf("Machine should not have any NIC SPEED DEGRADE issue for %s interface", slaveInterfaces[1]), Type: "interface speed", Expected: "10000 or more", Actual: slave[slaveInterfaces[1]], State: "False"})
		}
	} else {
		AppendEntry("HW Config", ValidationEntry{
			Name: "NIC Degrade", Desc: "Machine should not have atleast two active interfaces",
			Type: "production interface count", Expected: "2", Actual: strconv.Itoa(len(slaveSpeedsStr)), State: "False",
		})
	}
}

// CheckNicFlap checks dmesg for NIC link-down events in the last hour.
// Mirrors: check_nic_flap()
func CheckNicFlap() {
	slavesRaw, _ := RunCmdOutput("cat /proc/net/bonding/bond0 | grep 'Interface' | awk -F ':' '{print $2}' | cut -d ' ' -f 2")
	dtLastHour, _ := RunCmdOutput("date -d -1hour +'%a %b %d %H:.* %Y'")
	dtCurrentHour, _ := RunCmdOutput("date +'%a %b %d %H:.* %Y'")
	slaveInterfaces := strings.Split(strings.TrimSpace(slavesRaw), "\n")
	interfaceFlap := map[string]string{}
	for _, eth := range slaveInterfaces {
		flapCount, _ := RunCmdOutput(fmt.Sprintf("dmesg -T | grep -E '%s|%s' | grep '%s' | grep 'down link' | wc -l", dtLastHour, dtCurrentHour, eth))
		interfaceFlap[eth] = flapCount
	}
	for _, intKey := range slaveInterfaces {
		count, _ := strconv.Atoi(interfaceFlap[intKey])
		if count > 5 {
			AppendEntry("HW Config", ValidationEntry{
				Name: fmt.Sprintf("NIC Flap For %s", intKey),
				Desc: fmt.Sprintf("Machine should not have any NIC FLAP for %s interface", intKey),
				Type: "nic flap count", Expected: "<=5", Actual: interfaceFlap[intKey], State: "False",
			})
		} else {
			AppendEntry("HW Config", ValidationEntry{
				Name: fmt.Sprintf("NIC Flap For %s", intKey),
				Desc: fmt.Sprintf("Machine should not have any NIC FLAP for %s interface", intKey),
				Type: "nic flap count", Expected: "<=5", Actual: interfaceFlap[intKey], State: "True",
			})
		}
	}
}

// CheckDiffVlan checks both production interfaces are in the same VLAN.
// Mirrors: check_diff_vlan(interface, switch_vendor)
func CheckDiffVlan(iface []string, switchVendor string) {
	vlanIDs := []string{}
	for _, eth := range iface {
		lldpVlan, err := RunCmdOutput(fmt.Sprintf("sudo lldpctl %s | grep VLAN", eth))
		if err != nil {
			vlanIDs = append(vlanIDs, "None")
			continue
		}
		parts := strings.Fields(lldpVlan)
		if len(parts) >= 2 {
			vlanIDs = append(vlanIDs, strings.TrimRight(parts[1], ","))
		} else {
			vlanIDs = append(vlanIDs, "None")
		}
	}
	if !contains(vlanIDs, "None") && len(vlanIDs) == 2 {
		if vlanIDs[0] != vlanIDs[1] {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "VLAN Configuration", Desc: fmt.Sprintf("Both interfaces %v should be in same vlan %v", iface, vlanIDs),
				Type: "vlan diff", Expected: "no diff", Actual: "diff", State: "False",
			})
		} else {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "VLAN Configuration", Desc: fmt.Sprintf("Both interfaces %v should be in same vlan %v", iface, vlanIDs),
				Type: "vlan diff", Expected: "no diff", Actual: "no diff", State: "True",
			})
		}
	} else if strings.Contains(switchVendor, "SONiC") || strings.Contains(switchVendor, "Cumulus") {
		AppendEntry("Services", ValidationEntry{
			Name: "Link Layer Discovery",
			Desc: fmt.Sprintf("LLDPCTL information should not be discovered for interfaces %v because SONiC,Cumulus switches not provide VLan details", iface),
			Type: "service", Expected: "discovered", Actual: "not discovered", State: "True",
		})
	} else {
		AppendEntry("Services", ValidationEntry{
			Name: "Link Layer Discovery",
			Desc: fmt.Sprintf("LLDPCTL information should be discovered for interfaces %v", iface),
			Type: "service", Expected: "discovered", Actual: "not discovered", State: "False",
		})
	}
}

// MemoryErrorCheck checks IPMI/dmesg for memory errors.
// Mirrors: memory_error_check()
func MemoryErrorCheck() {
	status := RunCmd("timeout 10s sudo /usr/sbin/isel -s 2 | egrep 'Uncorrectable ECC|CPLD CATERR Asserted|Correctable ECC' && dmesg | grep 'memory read error'")
	if status == 0 {
		AppendEntry("HW Config", ValidationEntry{
			Name: "Memory", Desc: "Machine should not have any Memory Errors Uncorrectable ECC, CPLD CATERR Asserted and Correctable ECC",
			Type: "memory", Expected: "no error", Actual: "error", State: "False",
		})
	} else if status == 137 {
		AppendEntry("HW Config", ValidationEntry{
			Name: "ISEL ouput", Desc: "Unable to get ISEL readings or Slowness(more than 10 sec) in getting isel readings to see any memory error",
			Type: "isel", Expected: "isel readings", Actual: "no isel readings", State: "False",
		})
	} else {
		AppendEntry("HW Config", ValidationEntry{
			Name: "Memory", Desc: "Machine should not have any Memory Errors Uncorrectable ECC, CPLD CATERR Asserted and Correctable ECC",
			Type: "memory", Expected: "no error", Actual: "no error", State: "True",
		})
	}
}

// CheckPsuStatus validates PSU presence and count via isensor.
// Mirrors: check_psu_status()
func CheckPsuStatus() {
	// Detect H200
	isH200 := false
	h200Check, _ := RunCmdOutput("grep -Roh 'H200' /proc/driver/nvidia/gpus/*/information 2>/dev/null | head -n1")
	if h200Check == "H200" {
		isH200 = true
	}
	// Detect HPE
	isHpe := false
	sysVendor, _ := RunCmdOutput("cat /sys/class/dmi/id/sys_vendor")
	if strings.Contains(sysVendor, "HPE") || strings.Contains(sysVendor, "HP") {
		isHpe = true
	}
	// Skip PowerEdge C6320
	serverModel, _ := RunCmdOutput("cat /sys/devices/virtual/dmi/id/product_name")
	if serverModel == "PowerEdge C6320" {
		AppendEntry("HW Config", ValidationEntry{Name: "PSU Status", Desc: fmt.Sprintf("Server model %s cant able to get this PSU status", serverModel), Type: "psu status", Expected: "Present", Actual: "Present", State: "True"})
		AppendEntry("HW Config", ValidationEntry{Name: "PSU Count", Desc: "PSU count check bypassed for PowerEdge C6320 server model", Type: "psu count", Expected: "2", Actual: "2", State: "True"})
		return
	}

	var isensorCmd string
	if isHpe {
		isensorCmd = "sudo /usr/sbin/isensor -c -g power | grep -E 'Power Supply [0-9]+' | grep -v 'NotAvailable'"
	} else {
		isensorCmd = "sudo /usr/sbin/isensor -c -g power | grep 'Power Supply' | grep -i 'Status' | grep -v 'NotAvailable'"
	}

	output, _, code := RunCmdWithStderr(isensorCmd)
	if code != 0 {
		AppendEntry("HW Config", ValidationEntry{
			Name: "PSU Status", Desc: "Unable to get isensor readings or Slowness(more than 10 sec) in getting isensor readings to get PSU status",
			Type: "idrac", Expected: "isensor readings", Actual: "no isensor readings", State: "False",
		})
		return
	}

	psStatus := map[string]string{}
	psSlice := []ValidationEntry{}
	flag := []int{}
	count := 0

	for _, ps := range strings.Split(output, "\n") {
		if ps == "" {
			continue
		}
		parts := strings.Split(ps, "|")
		val := ""
		if len(parts) >= 6 {
			val = strings.TrimSpace(parts[5])
			if len(strings.Fields(val)) == 2 {
				val = strings.Fields(val)[1]
			}
		}
		key := fmt.Sprintf("PSU_%d", count)
		psStatus[key] = val
		count++
	}

	if isH200 {
		presentCount := 0
		for _, v := range psStatus {
			if v == "Present" {
				presentCount++
			}
		}
		for key, val := range psStatus {
			if val != "Present" {
				psSlice = append(psSlice, ValidationEntry{Name: fmt.Sprintf("PSU Status %s", key), Expected: "Present", Actual: val, State: "False"})
			} else {
				psSlice = append(psSlice, ValidationEntry{Name: fmt.Sprintf("PSU Status %s", key), Expected: "Present", Actual: val, State: "True"})
			}
		}
		if presentCount >= 6 {
			AppendList("HW Config", "PSU Status", fmt.Sprintf("H200 server - at least 6 out of %d PSUs should be Present", count), "psu status", psSlice, []int{})
			AppendEntry("HW Config", ValidationEntry{Name: "PSU Count", Desc: fmt.Sprintf("H200 server has %d PSUs with %d Present (minimum 6 required)", count, presentCount), Type: "psu count", Expected: "6", Actual: strconv.Itoa(presentCount), State: "True"})
		} else {
			flag = append(flag, 1)
			AppendList("HW Config", "PSU Status", fmt.Sprintf("H200 server - at least 6 out of %d PSUs should be Present", count), "psu status", psSlice, flag)
			AppendEntry("HW Config", ValidationEntry{Name: "PSU Count", Desc: fmt.Sprintf("H200 server has %d PSUs with %d Present (minimum 6 required)", count, presentCount), Type: "psu count", Expected: "6", Actual: strconv.Itoa(presentCount), State: "False"})
		}
	} else {
		for key, val := range psStatus {
			if val != "Present" {
				psSlice = append(psSlice, ValidationEntry{Name: fmt.Sprintf("PSU Status %s", key), Expected: "Present", Actual: val, State: "False"})
				flag = append(flag, 1)
			} else {
				psSlice = append(psSlice, ValidationEntry{Name: fmt.Sprintf("PSU Status %s", key), Expected: "Present", Actual: val, State: "True"})
			}
		}
		AppendList("HW Config", "PSU Status", "Machine should not have any psu failure", "psu status", psSlice, flag)
		if count < 2 {
			AppendEntry("HW Config", ValidationEntry{Name: "PSU Count", Desc: "Machine should have atleast two psu", Type: "psu count", Expected: "2", Actual: strconv.Itoa(count), State: "False"})
		} else {
			AppendEntry("HW Config", ValidationEntry{Name: "PSU Count", Desc: "Machine should have atleast two psu", Type: "psu count", Expected: "2", Actual: strconv.Itoa(count), State: "True"})
		}
	}
}

// NumaMemoryDistribution checks NUMA node memory distribution.
// Mirrors: numa_memory_distribution()
func NumaMemoryDistribution() {
	status := RunCmd("numactl --hardware")
	if status != 0 {
		return
	}
	numaOut, _ := RunCmdOutput("numactl --hardware")
	numaDict := map[string]string{}
	for _, line := range strings.Split(numaOut, "\n") {
		if strings.Contains(line, "available") || strings.Contains(line, "size") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				numaDict[strings.TrimSpace(parts[0])] = strings.Fields(strings.TrimSpace(parts[1]))[0]
			}
		}
	}
	totalMemStr, _ := RunCmdOutput("cat /proc/meminfo | grep 'MemTotal' | awk -F ':' '{print $2/1024}'")
	totalMem, _ := strconv.ParseFloat(strings.TrimSpace(totalMemStr), 64)
	numNodes, _ := strconv.ParseFloat(numaDict["available"], 64)
	if numNodes == 0 {
		return
	}
	eachNumaMem := totalMem / numNodes
	for key, val := range numaDict {
		if strings.HasPrefix(key, "node") {
			nodeSize, _ := strconv.ParseFloat(val, 64)
			nodeSize += 1024
			if nodeSize >= eachNumaMem {
				AppendEntry("HW Config", ValidationEntry{
					Name: fmt.Sprintf("MemoryDistribution(%s)", key),
					Desc: fmt.Sprintf("Memory should be distributed equally across numa nodes(%s)", key),
					Type: "numa", Expected: fmt.Sprintf("%v or more", eachNumaMem), Actual: fmt.Sprintf("%v", nodeSize), State: "True",
				})
			} else {
				AppendEntry("HW Config", ValidationEntry{
					Name: fmt.Sprintf("MemoryDistribution(%s)", key),
					Desc: fmt.Sprintf("Memory should be distributed equally across numa nodes(%s)", key),
					Type: "numa", Expected: fmt.Sprintf("%v or more", eachNumaMem), Actual: fmt.Sprintf("%v", nodeSize), State: "False",
				})
			}
		}
	}
}

// ServiceStatusCont checks required processes run in containers.
// Mirrors: service_status_cont(service_status_container)
func ServiceStatusCont(serviceStatusContainer []string) {
	for _, proc := range serviceStatusContainer {
		status := RunCmd(fmt.Sprintf("ps -aux | grep %s | grep -v grep", proc))
		if status == 0 {
			AppendEntry("Services", ValidationEntry{
				Name: proc, Desc: fmt.Sprintf("%s should run as a process for containers", proc),
				Type: "service", Expected: "present", Actual: "present", State: "True",
			})
		} else {
			AppendEntry("Services", ValidationEntry{
				Name: proc, Desc: fmt.Sprintf("%s should run as a process for containers", proc),
				Type: "service", Expected: "present", Actual: "absent", State: "False",
			})
		}
	}
}

// MtuCheck validates MTU is 9000 for applicable DCs.
// Mirrors: mtu_check(production_interface, client_vars)
func MtuCheck(productionInterface []string, clientVars map[string]string) {
	dc := clientVars["dcspecific_DCName"]
	if dc != "SG1" && dc != "SG2" && dc != "IN1ZCORP" && dc != "IN2ZCORP" {
		return
	}
	if clientVars["KVMDEV"] == VmDisk {
		productionInterface = []string{"vf_eth0", "vf_eth1"}
	}
	mtuSize := []ValidationEntry{}
	flag := []int{}
	mtuInterfaces := append(productionInterface, "bond0")
	for _, prod := range mtuInterfaces {
		data, err := os.ReadFile(fmt.Sprintf("/sys/class/net/%s/mtu", prod))
		if err != nil {
			AppendEntry("NetworkConfig", ValidationEntry{
				Name: "NetworkConfig", Desc: fmt.Sprintf("MTU file should be exists for %s", prod),
				Type: "NetworkConfig", Expected: "exists", Actual: "not exists", State: "False",
			})
			continue
		}
		mtu := strings.TrimSpace(string(data))
		if mtu == "9000" {
			mtuSize = append(mtuSize, ValidationEntry{
				Name: "MTU Configuration", Desc: fmt.Sprintf("MTU should be set to 9000 for %s", prod),
				Type: "NetworkConfig", Expected: "9000", Actual: mtu, State: "True",
			})
		} else {
			mtuSize = append(mtuSize, ValidationEntry{
				Name: "MTU Configuration", Desc: fmt.Sprintf("MTU should be set to 9000 for %s", prod),
				Type: "NetworkConfig", Expected: "9000", Actual: mtu, State: "False",
			})
			flag = append(flag, 1)
		}
	}
	AppendList("NetworkConfig", "MTU Configuration", "MTU should be set to 9000", "mtu", mtuSize, flag)
}

// ============================================================
// CIS VALIDATION HELPERS
// ============================================================

// SudoCheck reads a file with sudo and checks for required config lines.
// Mirrors: sudo_check(path, lines_to_check, config_name)
func SudoCheck(path string, linesToCheck []string, configName string) {
	sshConfigList := []ValidationEntry{}
	flag := []int{}

	result, code := RunCmdArgs("sudo", "cat", path)
	if code == 0 {
		for _, line := range linesToCheck {
			if !strings.Contains(result, line) {
				if strings.HasPrefix(line, "AllowUsers ") && strings.Contains(result, "AllowUsers *") {
					sshConfigList = append(sshConfigList, ValidationEntry{
						Name: line, Expected: "present", Actual: "AllowUsers * (wildcard accepted)", State: "True",
					})
				} else {
					sshConfigList = append(sshConfigList, ValidationEntry{
						Name: line, Expected: "present", Actual: "absent", State: "False",
					})
					flag = append(flag, 1)
				}
			} else {
				sshConfigList = append(sshConfigList, ValidationEntry{
					Name: line, Expected: "present", Actual: "present", State: "True",
				})
			}
		}
	} else {
		sshConfigList = append(sshConfigList, ValidationEntry{
			Name: path, Expected: "exists", Actual: "not exists", State: "False",
		})
		flag = append(flag, 1)
	}
	AppendList("CIS Validation", configName, fmt.Sprintf("Check if the following lines exist in %s file", path), "config", sshConfigList, flag)
}

// CheckFileList checks each line exists in a file (substring match per stored line).
// Mirrors: check_file_list(path, lines_to_check, config_module)
func CheckFileList(path string, linesToCheck []string, configModule string) {
	flag := []int{}
	actualVal := interface{}(linesToCheck)

	if IsFile(path) {
		f, err := os.Open(path)
		if err == nil {
			defer f.Close()
			store := []string{}
			scanner := bufio.NewScanner(f)
			for scanner.Scan() {
				store = append(store, scanner.Text())
			}
			missing := []string{}
			for _, line := range linesToCheck {
				found := false
				for _, stored := range store {
					if strings.Contains(stored, line) {
						found = true
						break
					}
				}
				if !found {
					missing = append(missing, line)
				}
			}
			if len(missing) > 0 {
				flag = append(flag, 1)
				actualVal = fmt.Sprintf("Missing: %s", strings.Join(missing, ", "))
			}
		}
	} else {
		flag = append(flag, 1)
		actualVal = "File path not found"
	}

	state := "True"
	if len(flag) > 0 {
		state = "False"
	}
	AppendEntry("CIS Validation", ValidationEntry{
		Name:     configModule,
		Desc:     fmt.Sprintf("Check if the following lines exist in %s file", path),
		Type:     "Config",
		Expected: linesToCheck,
		Actual:   actualVal,
		State:    state,
	})
}

// CheckFile checks config lines with normalised whitespace comparison.
// Mirrors: check_file(path, lines_to_check, config_module)
func CheckFile(path string, linesToCheck []string, configModule string) {
	flag := []int{}
	expected := "Present"
	actual := "Present"
	desc := fmt.Sprintf("Check if the following lines exist in %s file", path)

	if IsFile(path) {
		f, err := os.Open(path)
		if err == nil {
			defer f.Close()
			store := []string{}
			scanner := bufio.NewScanner(f)
			for scanner.Scan() {
				store = append(store, scanner.Text())
			}
			// Normalise stored lines
			normStore := make([]string, len(store))
			for i, s := range store {
				normStore[i] = strings.Join(strings.Fields(s), " ")
			}
			missing := []string{}
			for _, line := range linesToCheck {
				normLine := strings.Join(strings.Fields(line), " ")
				found := false
				for _, ns := range normStore {
					if strings.Contains(ns, normLine) {
						found = true
						break
					}
				}
				if !found {
					missing = append(missing, line)
				}
			}
			if len(missing) > 0 {
				flag = append(flag, 1)
				actual = "Absent"
				desc = fmt.Sprintf("These lines: %s are missing from the %s file", strings.Join(missing, ", "), path)
			}
		}
	} else {
		flag = append(flag, 1)
		actual = "File path not found"
	}

	state := "True"
	if len(flag) > 0 {
		state = "False"
	}
	AppendEntry("CIS Validation", ValidationEntry{
		Name: configModule, Desc: desc, Type: "Config",
		Expected: expected, Actual: actual, State: state,
	})
}

// CheckFileOwnership verifies a file's user:group ownership.
// Mirrors: check_file_ownership(path, expect_user, expect_group, config_module)
func CheckFileOwnership(path, expectUser, expectGroup, configModule string) {
	flag := []int{}
	expected := "Matched"
	actual := "Matched"

	if IsFile(path) {
		info, err := os.Stat(path)
		if err == nil {
			stat := info.Sys().(*syscall.Stat_t)
			u, _ := user.LookupId(strconv.Itoa(int(stat.Uid)))
			g, _ := user.LookupGroupId(strconv.Itoa(int(stat.Gid)))
			actualUser := ""
			actualGroup := ""
			if u != nil {
				actualUser = u.Username
			}
			if g != nil {
				actualGroup = g.Name
			}
			if actualUser != expectUser || actualGroup != expectGroup {
				flag = append(flag, 1)
				actual = "Not Matched"
			}
		}
	} else {
		actual = "File path not found"
		flag = append(flag, 1)
	}

	state := "True"
	if len(flag) > 0 {
		state = "False"
	}
	AppendEntry("CIS Validation", ValidationEntry{
		Name:     configModule,
		Desc:     fmt.Sprintf("Check ownership of %s file having %s:%s", path, expectUser, expectGroup),
		Type:     "Config", Expected: expected, Actual: actual, State: state,
	})
}

// CheckFilePermission checks a list of paths for an expected octal permission.
// Mirrors: check_file_permission(paths, expect_permission, config_module)
func CheckFilePermission(paths []string, expectPermission, configModule string) {
	permList := []ValidationEntry{}
	flag := []int{}

	virtWhat, _ := RunCmdOutput("sudo virt-what")
	isVirtualized := virtWhat == "kvm"

	for _, filePath := range paths {
		if filePath == "/var/log/ipmiutil_wdt" && isVirtualized {
			continue
		}
		info, err := os.Stat(filePath)
		if err != nil {
			permList = append(permList, ValidationEntry{
				Name: filePath, Expected: expectPermission, Actual: "File not found", State: "False",
			})
			flag = append(flag, 1)
			continue
		}
		actualPerm := fmt.Sprintf("%03o", info.Mode().Perm())
		permMatch := false
		if filePath == "/var/log/wtmp" && (actualPerm == "640" || actualPerm == "660") {
			permMatch = true
		} else if filePath == "/var/log/lastlog" && (actualPerm == "640" || actualPerm == "664") {
			permMatch = true
		} else {
			permMatch = (actualPerm == expectPermission)
		}
		if !permMatch {
			permList = append(permList, ValidationEntry{
				Name: filePath, Expected: expectPermission, Actual: actualPerm, State: "False",
			})
			flag = append(flag, 1)
		} else {
			permList = append(permList, ValidationEntry{
				Name: filePath, Expected: expectPermission, Actual: actualPerm, State: "True",
			})
		}
	}
	AppendList("CIS Validation", configModule, fmt.Sprintf("Check permission of files/directories having %s", expectPermission), "permission", permList, flag)
}

// CheckFilePermissionSudo checks file permissions using `sudo stat -c %a`.
// Mirrors: check_file_permission_sudo(paths, expect_permission, config_module)
func CheckFilePermissionSudo(paths []string, expectPermission, configModule string) {
	permList := []ValidationEntry{}
	flag := []int{}

	for _, filePath := range paths {
		result, code := RunCmdArgs("sudo", "stat", "-c", "%a", filePath)
		if code == 0 {
			if result != expectPermission {
				permList = append(permList, ValidationEntry{
					Name: filePath, Expected: expectPermission, Actual: result, State: "False",
				})
				flag = append(flag, 1)
			} else {
				permList = append(permList, ValidationEntry{
					Name: filePath, Expected: expectPermission, Actual: result, State: "True",
				})
			}
		} else {
			permList = append(permList, ValidationEntry{
				Name: filePath, Expected: expectPermission, Actual: "File not found or permission denied", State: "False",
			})
			flag = append(flag, 1)
		}
	}
	AppendList("CIS Validation", configModule, fmt.Sprintf("Check permission of files/directories having %s", expectPermission), "permission", permList, flag)
}

// ServiceCheck verifies a systemd service is masked.
// Mirrors: service_check(name, config_modules)
func ServiceCheck(name, configModule string) {
	result, _ := RunCmdArgs("systemctl", "is-enabled", name)
	expected := "Masked"
	actual := "Masked"
	flag := []int{}
	if strings.TrimSpace(result) != "masked" {
		actual = "Not Masked"
		flag = append(flag, 1)
	}
	state := "True"
	if len(flag) > 0 {
		state = "False"
	}
	AppendEntry("CIS Validation", ValidationEntry{
		Name: configModule, Desc: fmt.Sprintf("Check if %s service is masked", name),
		Type: "Service", Expected: expected, Actual: actual, State: state,
	})
}

// InstalledPackages checks that a package is installed via dpkg.
// Mirrors: installed_packages(name, config_module)
func InstalledPackages(name, configModule string) {
	_, code := RunCmdArgs("dpkg", "-l", name)
	actual := "Installed"
	flag := []int{}
	if code != 0 {
		actual = "Not Installed"
		flag = append(flag, 1)
	}
	state := "True"
	if len(flag) > 0 {
		state = "False"
	}
	AppendEntry("CIS Validation", ValidationEntry{
		Name: configModule, Desc: fmt.Sprintf("Check if %s package is installed", name),
		Type: "Package", Expected: "Installed", Actual: actual, State: state,
	})
}

// UninstalledPackages checks that a package is NOT installed via dpkg -s.
// Mirrors: uninstalled_packages(name, config_module)
func UninstalledPackages(name, configModule string) {
	c := exec.Command("dpkg", "-s", name)
	c.Stdout = nil
	c.Stderr = nil
	err := c.Run()
	actual := "Not Installed"
	flag := []int{}
	if err == nil {
		actual = "Installed"
		flag = append(flag, 1)
	}
	state := "True"
	if len(flag) > 0 {
		state = "False"
	}
	AppendEntry("CIS Validation", ValidationEntry{
		Name: configModule, Desc: fmt.Sprintf("Check if %s package is installed", name),
		Type: "Package", Expected: "Not Installed", Actual: actual, State: state,
	})
}

// SameContent compares pairs of files for identical content.
// Mirrors: same_content(file_pairs, config_module)
func SameContent(filePairs [][2]string, configModule string) {
	contentList := []ValidationEntry{}
	flag := []int{}

	for _, pair := range filePairs {
		r1, _ := RunCmdArgs("cat", pair[0])
		r2, _ := RunCmdArgs("cat", pair[1])
		if r1 != r2 {
			contentList = append(contentList, ValidationEntry{
				Name:     fmt.Sprintf("%s vs %s", pair[0], pair[1]),
				Expected: "Same", Actual: "Not Same", State: "False",
			})
			flag = append(flag, 1)
		} else {
			contentList = append(contentList, ValidationEntry{
				Name:     fmt.Sprintf("%s vs %s", pair[0], pair[1]),
				Expected: "Same", Actual: "Same", State: "True",
			})
		}
	}
	AppendList("CIS Validation", configModule, "Check if specified file pairs have same content", "File content comparison", contentList, flag)
}

// ShouldRunCheck returns true if the current DC is in dc_list (from report.txt).
// Mirrors: should_run_check(dc_list, report_file_paths)
func ShouldRunCheck(dcList, reportFilePaths []string) bool {
	for _, reportFile := range reportFilePaths {
		if !IsFile(reportFile) {
			continue
		}
		f, err := os.Open(reportFile)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			for _, dc := range dcList {
				if strings.Contains(line, fmt.Sprintf(`dcspecific_DCName = "%s"`, dc)) {
					f.Close()
					return true
				}
			}
			if strings.Contains(line, "KVMDEV=") &&
				strings.TrimSpace(strings.SplitN(line, "=", 2)[1]) == "" {
				f.Close()
				return true
			}
		}
		f.Close()
	}
	return false
}

// ShouldRunCisValidation checks if the current DC is in the CIS-allowed list.
// Mirrors: should_run_cis_validation(allowed_dc_list, report_file_paths)
func ShouldRunCisValidation(allowedDcList, reportFilePaths []string) bool {
	for _, reportFile := range reportFilePaths {
		if !IsFile(reportFile) {
			continue
		}
		f, err := os.Open(reportFile)
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			for _, dc := range allowedDcList {
				if strings.Contains(line, fmt.Sprintf(`dcspecific_DCName = "%s"`, dc)) ||
					strings.Contains(line, fmt.Sprintf(`dcspecific_DCName=%s`, dc)) {
					f.Close()
					return true
				}
			}
		}
		f.Close()
	}
	return false
}

// CheckSudoersFiles validates required sudoers files exist for specific DCs.
// Mirrors: check_sudoers_files(client_vars)
func CheckSudoersFiles(clientVars map[string]string) {
	dc := clientVars["dcspecific_DCName"]
	kvmdev := clientVars["KVMDEV"]
	if (dc == "NRC2" || dc == "SG1" || dc == "SG2" || dc == "IN1ZCORP") && kvmdev != "vda" {
		sudoersFiles := []string{
			"/etc/sudoers.d/zcpops_VALIDATEKEK",
			"/etc/sudoers.d/zcpops_SEEDTOKEN",
		}
		for _, sf := range sudoersFiles {
			status := RunCmd(fmt.Sprintf("ls %s", sf))
			if status == 0 {
				AppendEntry("Sudoers", ValidationEntry{
					Name: fmt.Sprintf("Sudoers File %s", sf),
					Desc: fmt.Sprintf("Sudoers file %s should exist", sf),
					Type: "file", Expected: "exists", Actual: "exists", State: "True",
				})
			} else {
				AppendEntry("Sudoers", ValidationEntry{
					Name: fmt.Sprintf("Sudoers File %s", sf),
					Desc: fmt.Sprintf("Sudoers file %s should exist", sf),
					Type: "file", Expected: "exists", Actual: "not exists", State: "False",
				})
			}
		}
	}
}

// CheckZohoUnlockBootEntry validates ZOHO-UNLOCK is first in EFI boot order.
// Mirrors: check_zoho_unlock_boot_entry(client_vars)
func CheckZohoUnlockBootEntry(clientVars map[string]string) {
	dc := strings.ToLower(clientVars["dcspecific_DCName"])
	profile := strings.ToLower(clientVars["profile_name"])
	if strings.HasPrefix(dc, "ct") || strings.Contains(profile, "graid") {
		return
	}
	if !FileExists("/sys/firmware/efi") {
		AppendEntry("System Config", ValidationEntry{
			Name: "ZOHO-UNLOCK Boot Entry", Desc: "Check for ZOHO-UNLOCK in EFI Boot Order",
			Type: "boot entry", Expected: "EFI System", Actual: "Legacy Boot (EFI not supported)", State: "True",
		})
		return
	}
	satadom := clientVars["satadom"]
	TCGO := clientVars["TCGO"]
	TCGE := clientVars["TCGE"]
	profileName := clientVars["profile_name"]
	isDebian13 := strings.HasPrefix(strings.ToLower(profileName), "debian13")

	if (satadom == "" || satadom != "sg") && (TCGO != "" || TCGE != "") {
		if isDebian13 {
			RunCmd("sudo /usr/bin/mount -t efivarfs none /sys/firmware/efi/efivars")
		}
		status := RunCmd("/usr/bin/efibootmgr -v")
		if status != 0 {
			AppendEntry("System Config", ValidationEntry{
				Name: "ZOHO-UNLOCK Boot Entry", Desc: "Cannot read EFI boot entries (efibootmgr failed)",
				Type: "boot entry", Expected: "readable", Actual: "not readable", State: "False",
			})
			return
		}
		efiOutput, _ := RunCmdOutput("/usr/bin/efibootmgr -v")
		var zohoBootNumber, bootOrder string
		for _, line := range strings.Split(efiOutput, "\n") {
			if strings.Contains(line, "ZOHO-UNLOCK") && strings.HasPrefix(line, "Boot") {
				if len(line) >= 8 {
					zohoBootNumber = line[4:8]
				}
			} else if strings.HasPrefix(line, "BootOrder:") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					bootOrder = strings.SplitN(strings.TrimSpace(parts[1]), ",", 2)[0]
				}
			}
		}
		if zohoBootNumber != "" && bootOrder != "" && zohoBootNumber == bootOrder {
			AppendEntry("System Config", ValidationEntry{
				Name: "ZOHO-UNLOCK Boot Entry", Desc: "ZOHO-UNLOCK is first in boot order",
				Type: "boot entry", Expected: "Boot Order - 1", Actual: "Boot Order - 1", State: "True",
			})
		} else {
			AppendEntry("System Config", ValidationEntry{
				Name: "ZOHO-UNLOCK Boot Entry", Desc: "ZOHO-UNLOCK should be first in boot order",
				Type: "boot entry", Expected: "Boot Order - 1", Actual: "Boot Entry Not found or Not an 1st in Boot Order", State: "False",
			})
		}
	} else {
		AppendEntry("System Config", ValidationEntry{
			Name: "ZOHO-UNLOCK Boot Entry", Desc: "ZOHO-UNLOCK boot entry validation failed - invalid satadom",
			Type: "boot entry", Expected: "valid configuration", Actual: "satadom empty or xsg", State: "False",
		})
	}
}

// ============================================================
// INTERNAL UTILITY HELPERS
// ============================================================

// contains returns true if slice s contains elem.
func contains(s []string, elem string) bool {
	for _, v := range s {
		if v == elem {
			return true
		}
	}
	return false
}

// removeFromSlice removes the first occurrence of val from *s.
func removeFromSlice(s *[]string, val string) {
	for i, v := range *s {
		if v == val {
			*s = append((*s)[:i], (*s)[i+1:]...)
			return
		}
	}
}

// copyStringSliceMap makes a shallow copy of a map[string][]string.
func copyStringSliceMap(m map[string][]string) map[string][]string {
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// OsProperties holds the resolved path to report.txt (set at startup in main).
var OsProperties string