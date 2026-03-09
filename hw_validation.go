package main

import "fmt"

// ============================================================
// HW VALIDATION
// Mirrors: hw_validation(client_vars)
// ============================================================
//
// Called only for non-container machines (virt_what != "container").
// Runs a series of hardware health checks on physical machines only
// (i.e. when bootdrive != vm_disk / "vda").
//
// Python equivalence map:
//   hdd_error_check()          → HddErrorCheck()
//   raid_status_check()        → RaidStatusCheck()
//   nic_degrade_check()        → NicDegradeCheck()
//   check_nic_flap()           → CheckNicFlap()
//   memory_error_check()       → MemoryErrorCheck()
//   check_psu_status()         → CheckPsuStatus()
//   numa_memory_distribution() → NumaMemoryDistribution()
//
// All worker functions live in helpers.go.
// ============================================================

// HwValidation is the entry-point for hardware validation.
// Mirrors: def hw_validation(client_vars)
func HwValidation(clientVars map[string]string) {

	// INTENTIONAL DEVIATION FROM PYTHON — documented bug fix:
	//
	// Python original:
	//   client_vars.get('bootdrive', 'sda')
	//   except (TypeError, KeyError): → "Variables BOOTDRIVE should be exists..."
	//
	// The .get('bootdrive', 'sda') default means if bootdrive is MISSING from
	// report.txt, Python silently defaults to 'sda', evaluates 'sda' != 'vda'
	// as True, and runs ALL physical hardware checks on an unconfigured machine.
	// The except (TypeError, KeyError) branch for bootdrive is therefore
	// UNREACHABLE — the error message "Variables BOOTDRIVE should be exists"
	// is a dead letter that can never actually fire at runtime.
	//
	// Go fix: explicit map key check forces the intended author behaviour —
	// if bootdrive is missing, abort immediately with the intended error entry.
	// This is what the original author clearly meant to write.

	bootdrive, ok := clientVars["bootdrive"]
	if !ok {
		// Key missing  →  mirrors the except (TypeError, KeyError) branch
		AppendEntry("OS Properties", ValidationEntry{
			Name:     "HW",
			Desc:     fmt.Sprintf("Variables BOOTDRIVE should be exists in %s file", OsProperties),
			Type:     "variables",
			Expected: "exists",
			Actual:   "not exists",
			State:    "False",
		})
		return
	}

	// Physical machine only  (bootdrive != "vda")
	// Mirrors: if client_vars.get('bootdrive', 'sda') != vm_disk:
	if bootdrive != VmDisk {

		// ── 1. HDD error check ────────────────────────────────────────
		// Mirrors: hdd_error_check()
		HddErrorCheck()

		// ── 2. RAID state check ───────────────────────────────────────
		// Mirrors: raid_status_check("", "RAID STATE")
		// Note: cmd arg is empty string — RaidStatusCheck auto-detects
		// megacli / storcli internally (same as Python).
		RaidStatusCheck("", "RAID STATE")

		// ── 3. RAID battery state check ───────────────────────────────
		// Mirrors: raid_status_check("", "RAID BATTERY STATE")
		RaidStatusCheck("", "RAID BATTERY STATE")

		// ── 4. NIC speed degrade check ────────────────────────────────
		// Mirrors: nic_degrade_check(client_vars)
		NicDegradeCheck(clientVars)

		// ── 5. NIC flap check ─────────────────────────────────────────
		// Mirrors: check_nic_flap()
		CheckNicFlap()

		// ── 6. Memory error check ─────────────────────────────────────
		// Mirrors: memory_error_check()
		MemoryErrorCheck()

		// ── 7. PSU status check ───────────────────────────────────────
		// Mirrors: check_psu_status()
		CheckPsuStatus()

		// ── 8. NUMA node memory distribution check ────────────────────
		// Mirrors: numa_memory_distribution()
		NumaMemoryDistribution()
	}

	// NOTE: The Python else-branch (VM path) is intentionally absent here.
	// When bootdrive == vm_disk the Python hw_validation does nothing —
	// VM-specific network checks (vm_bond_config_exist, vm_vf_eth_config_exist,
	// mtu_check) are handled inside sw_validation(), exactly as in Python.
}