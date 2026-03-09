package main

import (
	"fmt"
	"os"
)

// ============================================================
// ACCESS VALIDATION
// Contains:
//   Access() ← access()
// ============================================================

// Access
// Mirrors: def access()
func Access() {

	// ── 1. SUID / GUID flag check ─────────────────────────────
	// Mirrors:
	//   s_flag_dict = is_suid_guid(suid_and_guid)
	//   for name, suid_guid_bin in suid_and_guid.items():
	//       suid_guid_check(s_flag_dict, suid_guid_bin, name, flag, flag_list)
	//   append_list('Access', 'Flags', ...)
	//
	// Local copy: IsSuidGuid mutates its argument (removes missing binaries).
	// We protect the global SuidAndGuid from permanent alteration.
	localSuidAndGuid := make(map[string]string)
	for k, v := range SuidAndGuid {
		localSuidAndGuid[k] = v
	}

	flagList := []ValidationEntry{}
	suidFlag := []int{}

	sFlagDict := IsSuidGuid(localSuidAndGuid)
	for name, suidGuidBin := range localSuidAndGuid {
		SuidGuidCheck(sFlagDict, suidGuidBin, name, &suidFlag, &flagList)
	}
	AppendList("Access", "Flags",
		"expected setuid and setgid flags to be enabled",
		"access flags", flagList, suidFlag)

	// ── 2. Ownership check ────────────────────────────────────
	// Mirrors:
	//   virt_what = check_output("sudo virt-what")  ← DEAD VARIABLE: assigned, never read
	//   check_user[index(user_root)].pop('OSQuery')
	//   check_user.pop(index(user_root_ossec))       ← user_root_ossec excluded entirely
	//   for user_group_check in ['root:root', 'patcher:patcher', 'root:ossec']:
	//       ...
	// ⚠ DO NOT AppendList here — deferred to step 5 (see explanation there).
	_, _ = RunCmdOutput("sudo virt-what") // dead variable — preserved for behavioural fidelity

	localUserRoot := make(map[string]string)
	for k, v := range UserRoot {
		localUserRoot[k] = v
	}
	delete(localUserRoot, "OSQuery") // mirrors: check_user[index(user_root)].pop('OSQuery')

	localUserPatcher := make(map[string]string)
	for k, v := range UserPatcher {
		localUserPatcher[k] = v
	}

	// user_root_ossec is popped entirely → only [user_root, user_patcher] remain
	checkUser := []map[string]string{localUserRoot, localUserPatcher}
	userGroupChecks := []string{"root:root", "patcher:patcher", "root:ossec"}

	ownershipList := []ValidationEntry{}
	ownershipFlag := []int{}

	for count, userGroupCheck := range userGroupChecks {
		if count >= len(checkUser) {
			break
		}
		for name, fileDir := range checkUser[count] {
			if IsFile(fileDir) || IsDir(fileDir) {
				user, group := CaptureUserAndGroup(fileDir, &ownershipFlag, &ownershipList)
				if user == "" && group == "" {
					continue
				}
				OwnershipCheck(user, group, fileDir, userGroupCheck, name, &ownershipFlag, &ownershipList)
			}
		}
	}
	// ⚠ AppendList deferred — CheckPermOptZoho will append to ownershipList at step 5.

	// ── 3. new_temp_patch existence check (always state=True) ─
	// Mirrors:
	//   for name, check_file in new_temp_patch.items():
	//       actual_value = "exists" / "not exists"
	//       new_temp_files_list.append(... state='True' ...)
	//   append_list('Access', 'Permission', 'File Should be exist', ...)
	//
	// state is always 'True' regardless of existence — intentional in Python.
	newTempFilesList := []ValidationEntry{}
	for name, checkFile := range NewTempPatch {
		actualValue := "not exists"
		if _, err := os.Stat(checkFile); err == nil {
			actualValue = "exists"
		}
		newTempFilesList = append(newTempFilesList, ValidationEntry{
			Name:     name,
			Desc:     fmt.Sprintf("file %s should be exists or unable to access file from patcher user", checkFile),
			Expected: "exists",
			Actual:   actualValue,
			State:    "True", // always True — intentional in Python
		})
	}
	if len(newTempFilesList) > 0 {
		AppendList("Access", "Permission",
			"File Should be exist",
			"file", newTempFilesList, []int{})
	}

	// ── 4. Permission checks ──────────────────────────────────
	permissionFlag := []int{}
	permissionList := []ValidationEntry{}

	// ── 4a. perm_4755: accept 4755 OR 0755 (SUID removal ticket) ─
	for name, checkFile := range Perm4755 {
		if _, err := os.Stat(checkFile); err == nil {
			mode, mErr := CapturePermission(checkFile)
			if mErr != nil {
				mode = "unknown"
			}
			if mode != "4755" && mode != "0755" {
				permissionList = append(permissionList, ValidationEntry{
					Name:     name,
					Desc:     fmt.Sprintf("permission should be 4755 or 0755 for %s", checkFile),
					Expected: "4755 or 0755",
					Actual:   mode,
					State:    "False",
				})
				permissionFlag = append(permissionFlag, 1)
			} else {
				permissionList = append(permissionList, ValidationEntry{
					Name:     name,
					Desc:     fmt.Sprintf("permission should be 4755 or 0755 for %s", checkFile),
					Expected: "4755 or 0755",
					Actual:   mode,
					State:    "True",
				})
			}
		} else {
			AppendEntry("System Config", ValidationEntry{
				Name:     name,
				Desc:     fmt.Sprintf("file %s should be exists or unable to access file from patcher user", checkFile),
				Type:     "file",
				Expected: "exists",
				Actual:   "not exists",
				State:    "False",
			})
		}
	}

	// ── 4b. perm_755: must be exactly 0755 ────────────────────
	for name, checkFile := range Perm755 {
		if _, err := os.Stat(checkFile); err == nil {
			mode, mErr := CapturePermission(checkFile)
			if mErr != nil {
				mode = "unknown"
			}
			if mode != "0755" {
				permissionList = append(permissionList, ValidationEntry{
					Name:     name,
					Desc:     fmt.Sprintf("permission should be 0755 for %s", checkFile),
					Expected: "0755",
					Actual:   mode,
					State:    "False",
				})
				permissionFlag = append(permissionFlag, 1)
			} else {
				permissionList = append(permissionList, ValidationEntry{
					Name:     name,
					Desc:     fmt.Sprintf("permission should be 0755 for %s", checkFile),
					Expected: "0755",
					Actual:   mode,
					State:    "True",
				})
			}
		} else {
			AppendEntry("System Config", ValidationEntry{
				Name:     name,
				Desc:     fmt.Sprintf("file %s should be exists or unable to access file from patcher user", checkFile),
				Type:     "file",
				Expected: "exists",
				Actual:   "not exists",
				State:    "False",
			})
		}
	}

	// ── 4c. mi_temp_perm_755 — COMMENTED OUT in Python ───────
	// Preserved as comment — do not enable until Python does.

	// ── 5. /opt/zoho + deferred AppendList commits ───────────
	//
	// ⚠ PYTHON SILENT-FAILURE BUG (documented, fixed here):
	//   Python calls append_list('System Config','Permission',...) BEFORE
	//   check_perm_opt_zoho runs. It resets flag=[] before the zoho loop,
	//   so zoho failures are appended to the list (visible in JSON via mutable
	//   reference) but the block state was already committed — zoho failures
	//   never cause the Permission block to fail.
	//
	// ⚠ GO SLICE TRAP (documented, fixed here):
	//   AppendList captures the slice header at call time. Any entries added by
	//   CheckPermOptZoho via append() after that call would live in a new backing
	//   array — the committed JSON struct would hold the old stale header and the
	//   zoho entries would be invisible in the output.
	//
	// FIX: Run CheckPermOptZoho first, appending directly into permissionList and
	// ownershipList. Merge zohoFlag into permissionFlag. Only then call AppendList
	// for both lists so they are fully populated when committed.
	zohoFlag := []int{}
	for value, directory := range ZohoCustomBinaryDir {
		CheckPermOptZoho(directory, value, &zohoFlag, &permissionList, &ownershipList)
	}
	// Merge zoho failures so the Permission block state reflects them
	permissionFlag = append(permissionFlag, zohoFlag...)

	// Commit ownership — fully populated (regular + zoho entries)
	AppendList("Access", "Ownership",
		"should have expected ownership",
		"ownership", ownershipList, ownershipFlag)

	// Commit permission — fully populated (4755 + 755 + zoho entries, merged flags)
	AppendList("System Config", "Permission",
		"should have expected permission",
		"permission", permissionList, permissionFlag)
}