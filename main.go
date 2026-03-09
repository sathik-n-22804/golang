package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

// ============================================================
// MAIN — Entry Point, Runtime Init, CLI Flags, JSON Output
//
// Mirrors the Python module-level init block (lines 57–177)
// and def main(virt_what) + the script entry point (lines 3333–3337).
//
// Python init order (replicated in main() below):
//   1. os_properties   — /opt/report.txt or /root/report.txt
//   2. arch            — "arch" command → extend Origlist + OriglistKvmPkg
//   3. os_distro       — /etc/debian_version
//   4. hostname        — os.uname()[1]
//   5. virt_what       — sudo virt-what
//   6. client_vars     — gather_client_variable(os_properties) if not container
//   7. CLI dispatch
// ============================================================

func main() {

	// ── 0. Verify this is a Debian system ────────────────────
	// Mirrors:
	//   out = os.popen("cat /etc/os-release | grep -w 'ID' | ...").read().strip()
	//   if re.search(out, 'debian'): ...
	//
	// NOTE: Python re.search(out,'debian') has its args REVERSED — it searches
	// for 'debian' as the string and `out` as the pattern. This is a Python bug:
	// re.search(pattern, string). So it is actually searching for the OS ID value
	// as a regex pattern in the literal string "debian". In practice for Debian
	// systems `out` is "debian" and re.search("debian","debian") returns a match,
	// so the script runs. We replicate the intent (check if OS is Debian).
	osID, _ := RunCmdOutput("cat /etc/os-release | grep -w 'ID' | awk -F '=' '{print $2}' | tr -d '\"'")
	if !strings.Contains(strings.ToLower(osID), "debian") {
		fmt.Println("This script is intended for Debian systems only.")
		os.Exit(1)
	}

	// ── 1. os_properties: locate report.txt ──────────────────
	// Mirrors:
	//   if os.path.isfile("/opt/report.txt") and os.access("/opt/report.txt", os.R_OK):
	//       os_properties = "/opt/report.txt"
	//   elif os.path.isfile("/root/report.txt") and os.access("/root/report.txt", os.R_OK):
	//       os_properties = "/root/report.txt"
	if info, err := os.Stat("/opt/report.txt"); err == nil && !info.IsDir() {
		if f, err := os.Open("/opt/report.txt"); err == nil {
			f.Close()
			OsProperties = "/opt/report.txt"
		}
	} else if info, err := os.Stat("/root/report.txt"); err == nil && !info.IsDir() {
		if f, err := os.Open("/root/report.txt"); err == nil {
			f.Close()
			OsProperties = "/root/report.txt"
		}
	}

	// ── 2. arch detection → extend Origlist + OriglistKvmPkg ─
	// Mirrors:
	//   arch = check_output("arch").decode().strip()
	//   if arch == "x86_64":
	//       origlist.extend(arch_amd); origlist_kvm_pkg.extend(arch_amd_kvm_pkg)
	//   else:
	//       origlist.extend(arch_arm); origlist_kvm_pkg.extend(arch_arm_kvm_pkg)
	arch, _ := RunCmdOutput("arch")
	arch = strings.TrimSpace(arch)
	if arch == "x86_64" {
		Origlist = append(Origlist, ArchAmd...)
		OriglistKvmPkg = append(OriglistKvmPkg, ArchAmdKvmPkg...)
	} else {
		Origlist = append(Origlist, ArchArm...)
		OriglistKvmPkg = append(OriglistKvmPkg, ArchArmKvmPkg...)
	}

	// ── 3. os_distro: read /etc/debian_version ───────────────
	// Mirrors: os_distro = check_output("cat /etc/debian_version").decode().strip()
	osDistro, _ := RunCmdOutput("cat /etc/debian_version")
	osDistro = strings.TrimSpace(osDistro)

	// ── 4. hostname ───────────────────────────────────────────
	// Mirrors: hostname = os.uname()[1]
	hn, err := os.Hostname()
	if err == nil {
		Hostname = hn
	}

	// ── 5. virt_what ──────────────────────────────────────────
	// Mirrors: virt_what = check_output("sudo virt-what").decode().strip()
	virtWhat, _ := RunCmdOutput("sudo virt-what")
	virtWhat = strings.TrimSpace(virtWhat)

	// ── 5b. Initialise nil maps ───────────────────────────────
	// JsonFormatBrief is map[string]string — declared nil at package level.
	// Must be initialised before JsonBriefFormat writes into it.
	GlobalJsonFormatBrief = make(JsonFormatBrief)
	GlobalJsonFormatBriefSw = make(JsonFormatBrief)
	GlobalJsonFormatBriefHw = make(JsonFormatBrief)

	// ── 6. client_vars (non-container only) ──────────────────
	// Mirrors:
	//   if str(virt_what) != "container":
	//       client_vars = gather_client_variable(os_properties)
	var clientVars map[string]string
	if virtWhat != "container" {
		clientVars = GatherClientVariable(OsProperties)
	}

	// ── 7. CLI flag definitions ───────────────────────────────
	// Mirrors: argparse.ArgumentParser(...)
	// NOTE: Python uses if/if/if (not if/elif) for each mode, so multiple
	// flags can be active simultaneously. Go flag package matches this —
	// we check each flag independently after Parse().
	//
	// Python flags → Go flags:
	//   -v / --version         → flagVersion
	//   -a / --all             → flagAll
	//   -b / --brief           → flagBrief
	//   -d / --detail          → flagDetail
	//   -hw / --hardware       → flagHardware
	//   -sw / --software       → flagSoftware
	//   -e / --exact_failure   → flagExactFailure
	//   -sa / --server_allocation → flagServerAllocation
	//   -cis / --cis           → flagCis
	flagVersion := flag.Bool("version", false, "Version of osvalidation library")
	flag.Bool("v", false, "Version of osvalidation library (short)")
	flagAll := flag.Bool("all", false, "Print server validation report in boolean result")
	flag.Bool("a", false, "Print server validation report in boolean result (short)")
	flagBrief := flag.Bool("brief", false, "Print server validation report in brief format")
	flag.Bool("b", false, "Print server validation report in brief format (short)")
	flagDetail := flag.Bool("detail", false, "Print server validation report in detailed format")
	flag.Bool("d", false, "Print server validation report in detailed format (short)")
	flagHardware := flag.Bool("hardware", false, "Print server validation report related to hardware")
	flag.Bool("hw", false, "Print server validation report related to hardware (short)")
	flagSoftware := flag.Bool("software", false, "Print server validation report related to software")
	flag.Bool("sw", false, "Print server validation report related to software (short)")
	flagExactFailure := flag.Bool("exact_failure", false, "Print server validation report related to detailed failure")
	flag.Bool("e", false, "Print server validation report related to detailed failure (short)")
	flagServerAllocation := flag.Bool("server_allocation", false, "To run validation during server allocation")
	flag.Bool("sa", false, "To run validation during server allocation (short)")
	flagCis := flag.Bool("cis", false, "Print server validation report related to CIS compliance")

	// Mirrors: if len(argv) == 1: parser.print_help(); exit(102)
	// Go: if no args provided after binary name, print usage and exit.
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "os_val script is a library to validate the server configurations and list the result in JSON format.\n\n")
		fmt.Fprintf(os.Stderr, "Usage:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	// Resolve short-flag aliases — check both long and short forms
	// (Go flag package treats -v and --version as independent bools)
	versionFlag := *flagVersion || isFlagPassed("v")
	allFlag := *flagAll || isFlagPassed("a")
	briefFlag := *flagBrief || isFlagPassed("b")
	detailFlag := *flagDetail || isFlagPassed("d")
	hardwareFlag := *flagHardware || isFlagPassed("hw")
	softwareFlag := *flagSoftware || isFlagPassed("sw")
	exactFailureFlag := *flagExactFailure || isFlagPassed("e")
	serverAllocationFlag := *flagServerAllocation || isFlagPassed("sa")
	cisFlag := *flagCis

	// Exit 102 if no flags given — mirrors: if len(argv) == 1: exit(102)
	if !versionFlag && !allFlag && !briefFlag && !detailFlag &&
		!hardwareFlag && !softwareFlag && !exactFailureFlag &&
		!serverAllocationFlag && !cisFlag {
		flag.Usage()
		os.Exit(102)
	}

	// ── 8. Start LLDP if needed ───────────────────────────────
	// Mirrors:
	//   if not args.server_allocation:
	//       if virt_what not in ["container", "kvm"]:
	//           lldpd_start()
	if !serverAllocationFlag {
		if virtWhat != "container" && virtWhat != "kvm" {
			LldpdStart()
		}
	}

	// ── Helper: run full validation suite (non-container) ─────
	// Python repeats hw+sw+cis in every mode block. We factor it out.
	runFullValidation := func() {
		if virtWhat != "container" {
			HwValidation(clientVars)
			SwValidation(clientVars, serverAllocationFlag, osDistro)
			CisValidation()
		} else {
			ContainerValidation(osDistro)
		}
	}

	// ── 9. Mode dispatch ──────────────────────────────────────
	// NOTE: Python uses independent `if` statements (not if/elif), so multiple
	// modes fire if multiple flags are passed. We replicate that exactly.

	// ── --detail ─────────────────────────────────────────────
	// Mirrors:
	//   if args.detail:
	//       hw_validation / sw_validation / cis_validation OR container_validation
	//       removing_empty_key(json_format)
	//       print(json.dumps(json_format, indent=4))
	if detailFlag {
		runFullValidation()
		RemovingEmptyKey(&GlobalJsonFormat)
		printJSON(GlobalJsonFormat)
	}

	// ── --brief ───────────────────────────────────────────────
	// Mirrors:
	//   if args.brief:
	//       ...
	//       removing_empty_key(json_format)
	//       json_brief_format(json_format, json_format_brief)
	//       print(json.dumps(json_format_brief, indent=4))
	if briefFlag {
		runFullValidation()
		RemovingEmptyKey(&GlobalJsonFormat)
		JsonBriefFormat(&GlobalJsonFormat, GlobalJsonFormatBrief)
		printJSON(GlobalJsonFormatBrief)
	}

	// ── --exact_failure ───────────────────────────────────────
	// Mirrors:
	//   if args.exact_failure:
	//       ...
	//       removing_empty_key(json_format)
	//       json_exact_failure(json_format, json_detailed_failure)
	//       removing_empty_key(json_detailed_failure)
	//       print(json.dumps(json_detailed_failure, indent=4))
	if exactFailureFlag {
		runFullValidation()
		RemovingEmptyKey(&GlobalJsonFormat)
		JsonExactFailure(&GlobalJsonFormat, &GlobalJsonDetailedFailure)
		RemovingEmptyKey(&GlobalJsonDetailedFailure)
		printJSON(GlobalJsonDetailedFailure)
	}

	// ── --hardware ────────────────────────────────────────────
	// Mirrors:
	//   if args.hardware:
	//       if virt_what != "container":
	//           hw_validation(client_vars)
	//           removing_empty_key(json_format)
	//           json_brief_format(json_format, json_format_brief_hw)
	//           print(json.dumps(json_format_brief_hw, indent=4))
	//       else:
	//           print("hw option not supported for containers, try other options")
	if hardwareFlag {
		if virtWhat != "container" {
			HwValidation(clientVars)
			RemovingEmptyKey(&GlobalJsonFormat)
			JsonBriefFormat(&GlobalJsonFormat, GlobalJsonFormatBriefHw)
			printJSON(GlobalJsonFormatBriefHw)
		} else {
			fmt.Println("hw option not supported for containers, try other options")
		}
	}

	// ── --software ────────────────────────────────────────────
	// Mirrors:
	//   if args.software:
	//       if virt_what != "container":
	//           sw_validation(client_vars, args)
	//           cis_validation()
	//       else:
	//           container_validation()
	//       removing_empty_key(json_format)
	//       json_brief_format(json_format, json_format_brief_sw)
	//       print(json.dumps(json_format_brief_sw, indent=4))
	if softwareFlag {
		if virtWhat != "container" {
			SwValidation(clientVars, serverAllocationFlag, osDistro)
			CisValidation()
		} else {
			ContainerValidation(osDistro)
		}
		RemovingEmptyKey(&GlobalJsonFormat)
		JsonBriefFormat(&GlobalJsonFormat, GlobalJsonFormatBriefSw)
		printJSON(GlobalJsonFormatBriefSw)
	}

	// ── --server_allocation ───────────────────────────────────
	// Mirrors:
	//   if args.server_allocation:
	//       json_format_bool = {"state": ""}
	//       flag = []
	//       hw + sw + cis OR container
	//       json_brief_format(json_format, json_format_brief)
	//       for _, values in json_format_brief.items():
	//           if values != "True": flag.append(1)
	//       json_format_bool['state'] = "True"/"False"
	//       flag = []
	//       print(json.dumps(json_format_bool, indent=4, sort_keys=True))
	if serverAllocationFlag {
		jsonFormatBool := JsonFormatBool{}
		flag := []int{}

		runFullValidation()
		// NOTE: Python has removing_empty_key commented out here — preserved
		JsonBriefFormat(&GlobalJsonFormat, GlobalJsonFormatBrief)

		for _, v := range GlobalJsonFormatBrief {
			if v != "True" {
				flag = append(flag, 1)
			}
		}
		if len(flag) == 0 {
			jsonFormatBool.State = "True"
		} else {
			jsonFormatBool.State = "False"
		}
		flag = []int{} // mirrors: flag = []  (reset, then discarded)
		printJSONSorted(jsonFormatBool)
	}

	// ── --cis ─────────────────────────────────────────────────
	// Mirrors:
	//   if args.cis:
	//       if virt_what != "container":
	//           cis_validation()
	//           removing_empty_key(json_format)
	//           json_exact_failure(json_format, json_detailed_failure)
	//           removing_empty_key(json_detailed_failure)
	//           print(json.dumps(json_detailed_failure, indent=4))
	//       else:
	//           print("CIS validation not supported for containers")
	if cisFlag {
		if virtWhat != "container" {
			CisValidation()
			RemovingEmptyKey(&GlobalJsonFormat)
			JsonExactFailure(&GlobalJsonFormat, &GlobalJsonDetailedFailure)
			RemovingEmptyKey(&GlobalJsonDetailedFailure)
			printJSON(GlobalJsonDetailedFailure)
		} else {
			fmt.Println("CIS validation not supported for containers")
		}
	}

	// ── --all ─────────────────────────────────────────────────
	// Mirrors:
	//   if args.all:
	//       json_format_bool = {"state": ""}
	//       flag = []
	//       hw + sw + cis OR container
	//       json_brief_format(json_format, json_format_brief)
	//       for _, values in json_format_brief.items():
	//           if values != "True": flag.append(1)
	//       json_format_bool['state'] = "True"/"False"
	//       flag = []
	//       print(json.dumps(json_format_bool, indent=4, sort_keys=True))
	//
	// NOTE: --all and --server_allocation have identical logic in Python.
	// Both are kept as separate independent if blocks — exactly as Python does.
	if allFlag {
		jsonFormatBool := JsonFormatBool{}
		flag := []int{}

		runFullValidation()
		JsonBriefFormat(&GlobalJsonFormat, GlobalJsonFormatBrief)

		for _, v := range GlobalJsonFormatBrief {
			if v != "True" {
				flag = append(flag, 1)
			}
		}
		if len(flag) == 0 {
			jsonFormatBool.State = "True"
		} else {
			jsonFormatBool.State = "False"
		}
		flag = []int{} // mirrors: flag = []
		printJSONSorted(jsonFormatBool)
	}

	// ── --version ─────────────────────────────────────────────
	// Mirrors: if args.version: print(json.dumps(json_format_ver, indent=4, sort_keys=True))
	if versionFlag {
		printJSONSorted(GlobalJsonFormatVer)
	}

	// ── 10. Stop LLDP ─────────────────────────────────────────
	// Mirrors:
	//   if not args.server_allocation:
	//       if virt_what not in ["container", "kvm"]:
	//           lldpd_stop()
	if !serverAllocationFlag {
		if virtWhat != "container" && virtWhat != "kvm" {
			LldpdStop()
		}
	}
}

// ── JSON output helpers ───────────────────────────────────────

// printJSON mirrors: print(json.dumps(obj, indent=4))
func printJSON(v interface{}) {
	out, err := json.MarshalIndent(v, "", "    ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "JSON marshal error: %v\n", err)
		return
	}
	fmt.Println(string(out))
}

// printJSONSorted mirrors: print(json.dumps(obj, indent=4, sort_keys=True))
// Go's encoding/json always sorts map keys alphabetically, matching Python's sort_keys=True.
func printJSONSorted(v interface{}) {
	printJSON(v) // Go marshals struct fields in declaration order; maps are sorted automatically
}

// isFlagPassed reports whether a named flag was explicitly set on the command line.
// Used to unify short-form and long-form flag aliases.
func isFlagPassed(name string) bool {
	found := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}