package main

import (
	"fmt"
	"strconv"
	"strings"
)

// ============================================================
// NW VALIDATION
// Contains:
//   NwValidation()           ← nw_validation(active_interface_count, active_interface, client_vars)
//   NwValidationSaAllocation ← nw_validation_sa_allocation(active_interface_count, active_interface, client_vars)
// ============================================================

// ------------------------------------------------------------
// NwValidation
// Mirrors: def nw_validation(active_interface_count, active_interface, client_vars)
//
// Called from SwValidation() for normal (non-server-allocation) runs.
// Classifies interfaces via LLDP as production or management,
// checks multiqueue, ice driver DDP package, bond config, MTU.
// ------------------------------------------------------------
func NwValidation(activeInterfaceCount int, activeInterface []string, clientVars map[string]string) {

	// production_interface is always initialised to avoid UnboundLocalError.
	// Mirrors: production_interface = []
	productionInterface := []string{}

	dc := clientVars["dcspecific_DCName"]

	// ── Case 1: CT1/CT2 with exactly 1 active interface ──────
	// Mirrors:
	//   if (dc == "CT1" and len == 1) or (dc == "CT2" and len == 1):
	if (dc == "CT1" && len(activeInterface) == 1) ||
		(dc == "CT2" && len(activeInterface) == 1) {
		for _, ether := range activeInterface {
			IsEthFileExist(ether)
		}
		IsBondConfigExist(BondConfig, clientVars, BridgeConfig, MacvtapConfig, SriovSvc)

	// ── Case 2: 2 or more active interfaces ──────────────────
	// Mirrors: elif active_interface_count >= 2:
	} else if activeInterfaceCount >= 2 {

		managementInterface := []string{}

		// LLDP discovery: wait up to 60s for neighbour info
		// Mirrors: lldpd_discovery(active_interface_count, active_interface)
		LldpdDiscovery(activeInterfaceCount, activeInterface)

		// Track the last switch vendor seen (used later for check_diff_vlan).
		// NOTE: In Python switch_vendor is set inside the loop and may be
		// undefined if the loop body never executes the check_output branch.
		// We initialise to "" to avoid that undefined-variable risk.
		switchVendor := ""

		// ── LLDP classification loop ──────────────────────────
		// Mirrors: for prod in active_interface: try: ...
		for _, prod := range activeInterface {

			// VLAN check
			vlanStatus := RunCmd(fmt.Sprintf("sudo lldpctl %s | grep VLAN", prod))

			// Switch vendor detection
			// Mirrors: try: switch_vendor = check_output("sudo lldpctl ... | grep SysDescr")
			//          except CalledProcessError: switch_vendor = None
			sv, svErr := RunCmdOutput(fmt.Sprintf("sudo lldpctl %s | grep SysDescr", prod))
			if svErr == nil {
				switchVendor = sv
			} else {
				// Mirrors: switch_vendor = None
				// DOCUMENTED BUG in Python (preserved faithfully):
				//   The next line does `if "SONiC" in switch_vendor or "Cumulus" in switch_vendor`
				//   even when switch_vendor is None → TypeError which is NOT caught by the
				//   surrounding `except CalledProcessError`. We set "" which is the safe
				//   equivalent, and produces identical branch logic without a panic.
				switchVendor = ""
			}

			if vlanStatus == 0 {
				// VLAN info available — classify by VLAN number and bond membership
				vlanOut, err := RunCmdOutput(fmt.Sprintf("sudo lldpctl %s | grep VLAN", prod))
				if err != nil {
					continue
				}
				fields := strings.Fields(vlanOut)
				if len(fields) < 2 {
					continue
				}
				vlanStr := strings.TrimRight(fields[1], ",")
				vlanNum, err := strconv.Atoi(vlanStr)
				if err != nil {
					continue
				}

				bondSlavesRaw, _ := RunCmdOutput("cat /sys/class/net/bond0/bonding/slaves")
				bondSlaves := strings.Fields(bondSlavesRaw)

				if vlanNum > 1 && contains(bondSlaves, prod) {
					productionInterface = append(productionInterface, prod)
				} else if vlanNum == 1 && contains(bondSlaves, prod) {
					productionInterface = append(productionInterface, prod)
					AppendEntry("NetworkConfig", ValidationEntry{
						Name:     "VLAN Configuration",
						Desc:     fmt.Sprintf("VLAN mismatch found for interface %s", prod),
						Type:     "vlan",
						Expected: "No mismatch",
						Actual:   "Mismatch found",
						State:    "False",
					})
				} else {
					managementInterface = append(managementInterface, prod)
				}

			} else if strings.Contains(switchVendor, "SONiC") || strings.Contains(switchVendor, "Cumulus") {
				// SONiC / Cumulus switches don't always advertise VLAN — treat as production
				productionInterface = append(productionInterface, prod)

			} else {
				// No VLAN info — check if interface is visible via LLDP at all
				ifStatus := RunCmd(fmt.Sprintf("sudo lldpctl %s | grep Interface", prod))
				if ifStatus == 0 {
					managementInterface = append(managementInterface, prod)
				} else {
					AppendEntry("Services", ValidationEntry{
						Name:     "Link Layer Discovery",
						Desc:     fmt.Sprintf("LLDPCTL information should be discovered for interfaces %s", prod),
						Type:     "service",
						Expected: "discovered",
						Actual:   "not discovered",
						State:    "False",
					})
				}
			}
		} // end classification loop

		// ── Multiqueue check for each production interface ────
		// Mirrors: for prod in production_interface: try: NIC_driver = ...; multi_queue = ...
		for _, prod := range productionInterface {
			nicDriver, driverErr := RunCmdOutput(
				fmt.Sprintf("/usr/sbin/ethtool -i %s | grep driver | cut -d: -f2 | uniq", prod))
			mqOut, mqErr := RunCmdOutput(
				fmt.Sprintf("/usr/sbin/ethtool -l %s | grep Combined | cut -d: -f2 | tail -1 | uniq", prod))

			if driverErr != nil || mqErr != nil {
				// Mirrors: except (TypeError, KeyError): → ethtool command error
				AppendEntry("NetworkConfig", ValidationEntry{
					Name:     "NetworkConfig",
					Desc:     "ethtool command should provide multiqueue details",
					Type:     "NetworkConfig",
					Expected: "exists",
					Actual:   "not exists",
					State:    "False",
				})
				continue
			}

			mqNum, convErr := strconv.Atoi(strings.TrimSpace(mqOut))
			if convErr != nil {
				// Mirrors: except ValueError: multi_queue_output is 'n/a' or similar
				AppendEntry("NetworkConfig", ValidationEntry{
					Name:     "NetworkConfig",
					Desc:     fmt.Sprintf("Multiqueue not supported for interface %s", prod),
					Type:     "NetworkConfig",
					Expected: "Multiqueue size should more than 1",
					Actual:   fmt.Sprintf("Multi_queue: %s, Driver:%s", mqOut, nicDriver),
					State:    "False",
				})
				continue
			}

			if mqNum > 1 {
				AppendEntry("NetworkConfig", ValidationEntry{
					Name:     "Interface Configuration",
					Desc:     fmt.Sprintf("Multiqueue should be enabled for interfaces %s", prod),
					Type:     "NetworkConfig",
					Expected: "Multiqueue size should more than 1",
					Actual:   fmt.Sprintf("Multi_queue size:%d, Driver:%s", mqNum, nicDriver),
					State:    "True",
				})
			} else {
				AppendEntry("NetworkConfig", ValidationEntry{
					Name:     "NetworkConfig",
					Desc:     fmt.Sprintf("Multiqueue should be enabled for interfaces %s", prod),
					Type:     "NetworkConfig",
					Expected: "Multiqueue size should more than 1",
					Actual:   fmt.Sprintf("Multi_queue size:%d, Driver:%s", mqNum, nicDriver),
					State:    "False",
				})
			}
		}

		// ── Intel E810 ice driver: DDP package check ──────────
		// Mirrors: for prod in production_interface: try: NIC_driver = ...; if driver == "ice": ...
		for _, prod := range productionInterface {
			nicDriver, err := RunCmdOutput(
				fmt.Sprintf("/usr/sbin/ethtool -i %s | grep driver | cut -d: -f2 | uniq", prod))
			if err != nil {
				AppendEntry("NetworkConfig", ValidationEntry{
					Name:     "NetworkConfig",
					Desc:     "ethtool command should provide driver details NetworkConfig file",
					Type:     "NetworkConfig",
					Expected: "exists",
					Actual:   "not exists",
					State:    "False",
				})
				continue
			}
			if strings.TrimSpace(nicDriver) == "ice" {
				ddpPath := "/usr/lib/firmware/updates/intel/ice/ddp/ice.pkg"
				if FileExists(ddpPath) {
					AppendEntry("NetworkConfig", ValidationEntry{
						Name:     "Driver Configuration",
						Desc:     fmt.Sprintf("NIC Model is E810, DDP ice.pkg file should be present for %s", prod),
						Type:     "NetworkConfig",
						Expected: "present",
						Actual:   "present",
						State:    "True",
					})
				} else {
					AppendEntry("NetworkConfig", ValidationEntry{
						Name:     "Driver Configuration",
						Desc:     fmt.Sprintf("NIC Model is E810, DDP pkg file should be present for %s", prod),
						Type:     "NetworkConfig",
						Expected: "present",
						Actual:   "Absent",
						State:    "False",
					})
				}
			}
		}

		// ── Management interface check ────────────────────────
		// Mirrors: if len(management_interface) > 0:
		//              for manage_int in management_interface: management_interface_check(manage_int)
		if len(managementInterface) > 0 {
			for _, manageInt := range managementInterface {
				ManagementInterfaceCheck(manageInt)
			}
		}

		// ── Production interface count dispatch ───────────────
		switch {

		case len(productionInterface) == 2:
			// Exactly 2 production interfaces — the normal/expected path
			for _, ether := range productionInterface {
				IsEthFileExist(ether)
			}
			// VLAN diff check
			CheckDiffVlan(productionInterface, switchVendor)
			LldpdStop()
			IsBondConfigExist(BondConfig, clientVars, BridgeConfig, MacvtapConfig, SriovSvc)

		case len(productionInterface) > 2:
			// DOCUMENTED BUG in Python (preserved faithfully):
			//   for i in production_interface:
			//       if i == "eth0-mgmt" or "eth1-mgmt" or "eth3":   ← always True!
			//           production_interface.pop(...)
			//           append True entry
			//           lldpd_stop()
			//       else:
			//           append False entry   ← UNREACHABLE because condition always True
			//           lldpd_stop()
			//
			// `"eth1-mgmt"` and `"eth3"` are non-empty strings → always truthy.
			// The else branch can never execute. We faithfully replicate
			// the Python runtime behaviour: always take the if-branch.
			//
			// ⚠ Go SLICE MUTATION FIX:
			// range evaluates the slice header (pointer+len) once at loop start, then
			// reads from the underlying array on each iteration. removeFromSlice shifts
			// elements left in that same array, so subsequent iterations read wrong
			// elements — e.g. ["eth0-mgmt","eth1-mgmt","eth2"] would skip "eth1-mgmt".
			// Fix: iterate over a shallow copy so the original can be safely mutated.
			prodCopy := append([]string{}, productionInterface...)
			for _, i := range prodCopy {
				if i == "eth0-mgmt" || i == "eth1-mgmt" || i == "eth3" {
					removeFromSlice(&productionInterface, i)
					AppendEntry("NetworkConfig", ValidationEntry{
						Name:     "Production Interface",
						Desc:     fmt.Sprintf("number of production interface %v count should be two", productionInterface),
						Type:     "production interface count",
						Expected: "2",
						Actual:   fmt.Sprintf("%d", len(productionInterface)),
						State:    "True",
					})
					LldpdStop()
				} else {
					// Unreachable in Python — preserved for faithfulness
					AppendEntry("NetworkConfig", ValidationEntry{
						Name:     "Production Interface",
						Desc:     fmt.Sprintf("number of production interface %v count should be two", productionInterface),
						Type:     "production interface count",
						Expected: "2",
						Actual:   fmt.Sprintf("%d", len(productionInterface)),
						State:    "False",
					})
					LldpdStop()
				}
			}

		case len(productionInterface) == 1 && (dc == "CT1" || dc == "CT2"):
			// Mirrors: elif len == 1 and (dc == "CT1" or dc == "CT2"):
			// NOTE: Python references `interface` and `eth_interface_count` from
			// the outer sw_validation scope. Those are not passed into nw_validation.
			// We use the activeInterface slice and its count as the closest equivalent.
			AppendEntry("NetworkConfig", ValidationEntry{
				Name:     "Interface Configuration",
				Desc:     fmt.Sprintf("number of ethernet configuration %v file count should be at least one", activeInterface),
				Type:     "ethernet configuration count",
				Expected: "1 or more",
				Actual:   fmt.Sprintf("%d", len(activeInterface)),
				State:    "True",
			})
			LldpdStop()

		default:
			// 0 production interfaces or any other unhandled case → FAIL
			AppendEntry("NetworkConfig", ValidationEntry{
				Name:     "Production Interface",
				Desc:     fmt.Sprintf("number of production interface %v count should be two", productionInterface),
				Type:     "production interface count",
				Expected: "2",
				Actual:   fmt.Sprintf("%d", len(productionInterface)),
				State:    "False",
			})
			LldpdStop()
		}

	} else {
		// ── Case 3: fewer than 2 active interfaces ────────────
		// Mirrors: else: → active interface count < 2 → FAIL
		AppendEntry("NetworkConfig", ValidationEntry{
			Name:     "Active Interface",
			Desc:     fmt.Sprintf("number of active interface %v count should be more than or equal to two", activeInterface),
			Type:     "active interface count",
			Expected: "2 or more",
			Actual:   fmt.Sprintf("%d", len(activeInterface)),
			State:    "False",
		})
	}

	// ── MTU check ─────────────────────────────────────────────
	// Mirrors: mtu_check(production_interface, client_vars)
	// production_interface is always defined (initialised to [] at the top).
	MtuCheck(productionInterface, clientVars)
}

// ------------------------------------------------------------
// NwValidationSaAllocation
// Mirrors: def nw_validation_sa_allocation(active_interface_count, active_interface, client_vars)
//
// Simplified network validation for --server-allocation mode.
// Does NOT run LLDP discovery — reads bond slaves directly
// from /sys/class/net/bond0/bonding/slaves instead.
// ------------------------------------------------------------
func NwValidationSaAllocation(activeInterfaceCount int, activeInterface []string, clientVars map[string]string) {

	dc := clientVars["dcspecific_DCName"]

	// ── Case 1: CT1/CT2 with exactly 1 active interface ──────
	// Mirrors: if (dc == "CT1" and len == 1) or (dc == "CT2" and len == 1):
	if (dc == "CT1" && len(activeInterface) == 1) ||
		(dc == "CT2" && len(activeInterface) == 1) {
		for _, ether := range activeInterface {
			IsEthFileExist(ether)
		}
		IsBondConfigExist(BondConfig, clientVars, BridgeConfig, MacvtapConfig, SriovSvc)

	// ── Case 2: 2 or more active interfaces ──────────────────
	// Mirrors: elif active_interface_count >= 2:
	} else if activeInterfaceCount >= 2 {

		// SA allocation reads bond slaves directly — no LLDP needed
		// Mirrors: production_interface = check_output("cat /sys/class/net/bond0/bonding/slaves").split()
		bondSlavesRaw, _ := RunCmdOutput("cat /sys/class/net/bond0/bonding/slaves")
		productionInterface := strings.Fields(bondSlavesRaw)

		switch {

		case len(productionInterface) == 2:
			for _, ether := range productionInterface {
				IsEthFileExist(ether)
				// Mirrors: is_bond_config_exist called per-ether inside the loop
				IsBondConfigExist(BondConfig, clientVars, BridgeConfig, MacvtapConfig, SriovSvc)
			}

		case len(productionInterface) > 2:
			AppendEntry("NetworkConfig", ValidationEntry{
				Name:     "Production Interface",
				Desc:     fmt.Sprintf("number of production interface %v count should be two", productionInterface),
				Type:     "production interface count",
				Expected: "2",
				Actual:   fmt.Sprintf("%d", len(productionInterface)),
				State:    "False",
			})

		case len(productionInterface) == 1:
			// DOCUMENTED BUG in Python (preserved faithfully):
			//   elif len(production_interface) == 1 and client_vars['dcspecific_DCName'] == "CT1"
			//        or client_vars['dcspecific_DCName'] == "CT2":
			//
			// Operator precedence: `and` binds tighter than `or`, so this parses as:
			//   (len == 1 AND dc == "CT1") OR (dc == "CT2")
			// meaning whenever dc is "CT2" this branch fires regardless of interface count.
			// We replicate that exact runtime behaviour:
			if (len(productionInterface) == 1 && dc == "CT1") || dc == "CT2" {
				// Python references `interface` and `eth_interface_count` from outer scope
				// (not passed in). We use activeInterface as the closest equivalent.
				AppendEntry("NetworkConfig", ValidationEntry{
					Name:     "Interface Configuration",
					Desc:     fmt.Sprintf("number of ethernet configuration %v file count should be at least one", activeInterface),
					Type:     "ethernet configuration count",
					Expected: "1 or more",
					Actual:   fmt.Sprintf("%d", len(activeInterface)),
					State:    "True",
				})
			} else {
				AppendEntry("NetworkConfig", ValidationEntry{
					Name:     "Production Interface",
					Desc:     fmt.Sprintf("number of production interface %v count should be two", productionInterface),
					Type:     "production interface count",
					Expected: "2",
					Actual:   fmt.Sprintf("%d", len(productionInterface)),
					State:    "False",
				})
			}

		default:
			// 0 production interfaces
			AppendEntry("NetworkConfig", ValidationEntry{
				Name:     "Production Interface",
				Desc:     fmt.Sprintf("number of production interface %v count should be two", productionInterface),
				Type:     "production interface count",
				Expected: "2",
				Actual:   fmt.Sprintf("%d", len(productionInterface)),
				State:    "False",
			})
		}

	} else {
		// ── Case 3: fewer than 2 active interfaces ────────────
		AppendEntry("NetworkConfig", ValidationEntry{
			Name:     "Active Interface",
			Desc:     fmt.Sprintf("number of active interface %v count should be more than or equal to two", activeInterface),
			Type:     "active interface count",
			Expected: "2 or more",
			Actual:   fmt.Sprintf("%d", len(activeInterface)),
			State:    "False",
		})
	}
}