package main

import "sync"

// ============================================================
// SCRIPT VERSION
// ============================================================

const ScriptVersion = 1.2

// ============================================================
// SERVICE LISTS
// ============================================================

// DefaultDisableList mirrors: default_disable_list
var DefaultDisableList = []string{
	"atd.service", "firewalld.service", "mdmonitor.service",
	"lvm2-monitor.service", "microcode.service", "tuned.service",
	"libstoragemgmt.service", "dbus-org.fedoraproject.FirewallD1.service",
	"dmraid-activation.service", "abrt-ccpp.service", "abrt-oops.service",
	"abrt-vmcore.service", "abrt-xorg.service", "abrtd.service",
	"systemd-readahead-collect.service", "systemd-readahead-drop.service",
	"systemd-readahead-replay.service", "rexec.socket", "sendmail.service",
	"ksm.service", "ksmtuned.service", "cups.service", "mcelog.service",
	"NetworkManager.service", "rpcbind.socket", "smartd.service",
	"rpcbind.service", "rhel-configure.service", "xinetd.service", "ledmon.service",
}

// DefaultEnableServiceList mirrors: default_enable_service_list
var DefaultEnableServiceList = []string{
	"puppet.service", "rsyslog.service", "fstrim.timer",
	"kdump-tools.service", "jitterentropy-rngd.service",
}

// MaskedService mirrors: masked_service
const MaskedService = "ctrl-alt-del.target"

// ============================================================
// FILE / BINARY PERMISSION AND OWNERSHIP MAPS
// ============================================================

// UserRoot mirrors: user_root
var UserRoot = map[string]string{
	"Fexec":   "/usr/bin/fexec",
	"RunCmd":  "/bin/runcmd",
	"Nlink":   "/usr/bin/nlink",
	"OSQuery": "/etc/osquery/osquery.conf",
	"Python":  "/bin/python",
}

// UserPatcher mirrors: user_patcher
var UserPatcher = map[string]string{
	"HomeDirectoryPatcherUser": "/home/patcher",
}

// UserRootOssec mirrors: user_root_ossec
var UserRootOssec = map[string]string{
	"OSSec Internal Config": "/var/ossec/etc/local_internal_options.conf",
	"OSSec Config":          "/var/ossec/etc/ossec.conf",
}

// SuidAndGuid mirrors: suid_and_guid
var SuidAndGuid = map[string]string{
	"Nlink":           "/usr/bin/nlink",
	"Arping":          "/usr/bin/arping",
	"InterfaceConfig": "/sbin/ifconfig",
	"IngValidPW":      "/bin/ingvalidpw",
	"SendArp":         "/usr/bin/send_arp",
	"NetStat":         "/bin/netstat",
}

// PuppetBinary mirrors: puppet_binary
var PuppetBinary = map[string]string{
	"PuppetBinary": "/usr/bin/puppet",
}

// ZohoCustomBinaryDir mirrors: zoho_custom_binary_dir
var ZohoCustomBinaryDir = map[string]string{
	"OptCustomDirectoryForZoho": "/opt/zoho/bin",
}

// Perm4755 mirrors: perm_4755
var Perm4755 = map[string]string{
	"SocketStatistics_usr_sbin": "/usr/sbin/ss",
	"SocketStatistics_sbin":     "/sbin/ss",
}

// Perm755 mirrors: perm_755
var Perm755 = map[string]string{
	"OSQuery":            "/etc/osquery/osquery.conf",
	"SocCustomLogScript": "/usr/local/zoho/scripts/zoho_soc_custom_log_func.sh",
	"RmpUpSslScript":     "/usr/sbin/rmpupssl",
}

// Perm640 mirrors: perm_640
var Perm640 = map[string]string{
	"OSSec Config": "/var/ossec/etc/ossec.conf",
}

// Perm0640 mirrors: perm_0640
var Perm0640 = map[string]string{
	"OSSec Internal Config": "/var/ossec/etc/local_internal_options.conf",
}

// MiTempPerm755 mirrors: mi_temp_perm_755
var MiTempPerm755 = map[string]string{
	"getAppStatus":             "/usr/local/zoho/bin/getAppStatus",
	"getCassandraStats":        "/usr/local/zoho/bin/getCassandraStats",
	"getFSfeatures":            "/usr/local/zoho/bin/getFSfeatures",
	"getGtype":                 "/usr/local/zoho/bin/getGtype",
	"getHbaseReplication":      "/usr/local/zoho/bin/getHbaseReplication",
	"getKafkaConsumerLagStats": "/usr/local/zoho/bin/getKafkaConsumerLagStats",
	"getL3stats":               "/usr/local/zoho/bin/getL3stats",
	"getLogData":               "/usr/local/zoho/bin/getLogData",
	"getOpenFDDetails":         "/usr/local/zoho/bin/getOpenFDDetails",
	"getProcPidDetails":        "/usr/local/zoho/bin/getProcPidDetails",
	"getThreadDump":            "/usr/local/zoho/bin/getThreadDump",
}

// NewTempPatch mirrors: new_temp_patch
var NewTempPatch = map[string]string{
	"RemoveHere":               "/bin/rm",
	"HomeDirectorySASUser":     "/home/sas",
	"HomeDirectoryPatcherUser": "/home/patcher",
	"getAppStatus":             "/usr/local/zoho/bin/getAppStatus",
	"getCassandraStats":        "/usr/local/zoho/bin/getCassandraStats",
	"getFSfeatures":            "/usr/local/zoho/bin/getFSfeatures",
	"getGtype":                 "/usr/local/zoho/bin/getGtype",
	"getHbaseReplication":      "/usr/local/zoho/bin/getHbaseReplication",
	"getKafkaConsumerLagStats": "/usr/local/zoho/bin/getKafkaConsumerLagStats",
	"getL3stats":               "/usr/local/zoho/bin/getL3stats",
	"getLogData":               "/usr/local/zoho/bin/getLogData",
	"getOpenFDDetails":         "/usr/local/zoho/bin/getOpenFDDetails",
	"getProcPidDetails":        "/usr/local/zoho/bin/getProcPidDetails",
	"getThreadDump":            "/usr/local/zoho/bin/getThreadDump",
}

// LogsConfig mirrors: logs_config
var LogsConfig = map[string]string{
	"Logrotate": "/var/log/systemd-logind.log", // last-write-wins as in Python dict
}

// ============================================================
// SUDO PERMISSION MAPS
// ============================================================

// PatcherSudoTemp mirrors: PATCHER_SUDO_TEMP
var PatcherSudoTemp = map[string][]string{
	"get_vm_mac": {"/bin/sh /root/scripts/get-mac-address.sh"},
}

// PatcherNvmeInitiatorCmds mirrors: PATCHER_NVMEINITIATORCMDS
var PatcherNvmeInitiatorCmds = map[string][]string{
	"NVME_OFCMDS": {
		"/bin/bash /root/storage_manager/initiator/mount_storage_hdd.sh *",
		"/bin/bash /root/storage_manager/initiator/client_lvm_extend.sh *",
		"/bin/bash /root/storage_manager/initiator/initiator_reconnection.sh *",
		"/bin/bash /root/storage_manager/initiator/initiator_validation.sh *",
		"/bin/bash /root/storage_manager/initiator/pre_initiator.sh *",
		"/bin/bash root/storage_manager/storage/initiator.sh *",
		"/bin/bash /root/storage_manager/storage/initiator_to_lunmap.sh *",
		"/bin/bash /root/storage_manager/storage/list_initiators.sh *",
		"/bin/bash /root/storage_manager/storage/precheck.sh *",
		"/bin/bash /root/storage_manager/storage/storage_lvm_extend.sh *",
		"/bin/bash /root/storage_manager/storage/storage_manger.sh *",
		"/bin/bash /root/storage_manager/storage/target.sh *",
		"/bin/bash /root/storage_manager/storage/target_validation.sh *",
	},
}

// PatcherGraidSudo mirrors: PATCHER_GRAID_SUDO
var PatcherGraidSudo = map[string][]string{
	"storecli": {
		"/usr/bin/storcli /c0/vall show all nolog",
		"/usr/bin/storcli /c0 show all nolog",
	},
}

// PatcherSudo mirrors: PATCHER_SUDO
var PatcherSudo = map[string][]string{
	"patcher_debugtools": {
		"/usr/sbin/iotop", "/usr/sbin/nethogs",
		"/usr/sbin/iftop", "/usr/sbin/arpwatch",
	},
	"ipmiutils": {
		"/usr/sbin/isensor", "/usr/sbin/isel -s 2",
		"/usr/sbin/ifru", "/usr/sbin/ilan",
		"/usr/bin/ipmiutil dcmi power get", "/usr/sbin/iseltime -x",
	},
	"lvmcmds": {"/sbin/lvdisplay *"},
	"megaclicmds": {
		"/usr/sbin/megacli -LdPdInfo -aALL -NoLog",
		"/usr/sbin/megacli -AdpBbuCmd -GetBbuStatus -aALL -NoLog",
		"/usr/sbin/megacli -LdPdInfo -a* -NoLog",
		"/usr/sbin/megacli -AdpBbuCmd -GetBbuStatus -a* -NoLog",
		"/usr/sbin/megacli -EncInfo -aALL",
		"/usr/sbin/megacli -AdpAllInfo -aALL",
		"/usr/sbin/megacli -adpgetpciinfo -aALL",
		"/usr/sbin/megacli -LDInfo -Lall -aALL",
		"/usr/sbin/megacli -AdpEventLog -GetEventLogInfo -aALL -NoLog",
		"/usr/sbin/MegaCli -LdPdInfo -aALL -NoLog",
		"/usr/sbin/MegaCli -AdpBbuCmd -GetBbuStatus -aALL -NoLog",
		"/usr/sbin/MegaCli -LdPdInfo -a* -NoLog",
		"/usr/sbin/MegaCli -AdpBbuCmd -GetBbuStatus -a* -NoLog",
		"/usr/sbin/MegaCli -EncInfo -aALL",
		"/usr/sbin/MegaCli -AdpAllInfo -aALL",
		"/usr/sbin/MegaCli -AdpEventLog -GetEventLogInfo -aALL -NoLog",
	},
	"monitorcmds": {
		"/sbin/hwclock -r", "/bin/cat /etc/ssh/sshd_config",
		"/usr/local/zoho/bin/DCI", "/usr/bin/slabtop",
	},
	"mi_root_cmds": {
		"/usr/local/zoho/bin/getProcPidDetails",
		"/usr/local/zoho/bin/getLogData",
		"/usr/local/zoho/bin/getOpenFDDetails",
		"/usr/local/zoho/bin/getThreadDump",
		"/usr/local/zoho/bin/getFSfeatures",
		"/usr/local/zoho/bin/getL3stats",
	},
	"micodeexecmds": {"/usr/local/zoho/bin/miCodeExecutor"},
	"miebpfcmds": {
		"/bin/systemctl status mi-ebpf.service",
		"/bin/systemctl restart mi-ebpf.service",
		"/bin/systemctl reload mi-ebpf.service",
	},
	"mi_sas_cmds": {
		"/usr/local/zoho/bin/getGtype",
		"/usr/local/zoho/bin/getAppStatus",
		"/usr/local/zoho/bin/getKafkaConsumerLagStats",
		"/usr/local/zoho/bin/getCassandraStats",
		"/usr/local/zoho/bin/getHbaseReplication",
	},
	"puppet_cmds": {
		"/usr/bin/puppet agent *", "/etc/init.d/puppet",
		"/usr/sbin/rmpupssl",
		"/bin/systemctl status puppet", "/bin/systemctl stop puppet",
		"/bin/systemctl start puppet", "/bin/systemctl restart puppet",
		"/bin/systemctl enable puppet", "/bin/systemctl disable puppet",
		"/sbin/service puppet stop", "/sbin/service puppet start",
		"/sbin/service puppet restart",
		"/opt/puppetlabs/bin/puppet agent *",
	},
	"sed_utils": {
		"/usr/bin/sedutil-cli --get-discovery0 *",
		"/usr/bin/sedutil-opal --query *",
		"/sbin/hdparm -I *",
		"/usr/bin/sedutil-cli-v2 --query *",
		"/usr/bin/sedutil-cli-v2 --isValidSED *",
	},
	"virtwhat_cmds": {"/usr/sbin/virt-what"},
	"get_hw_cmds": {
		"/usr/bin/isdct",
		"/usr/sbin/smartctl -a /dev/sd?",
		"/usr/sbin/nvme list",
		"/sbin/blkid -t TYPE\\=crypto_LUKS -o device",
	},
	"nvmesmartctl": {"/usr/sbin/smartctl -a /dev/nvme?"},
	"lldp_cmds":    {"/etc/init.d/lldpd", "/usr/sbin/lldpctl"},
	"dmi_decode": {
		"/usr/sbin/dmidecode -t system", "/usr/sbin/dmidecode -t chassis",
		"/usr/sbin/dmidecode -t memory", "/usr/sbin/dmidecode -t bios",
	},
	"iptables_cmds":   {"/sbin/iptables -L*"},
	"lvsrules":        {"/bin/bash /etc/l3lvs_scripts/lbrules_discover.sh*"},
	"lshw":            {"/usr/bin/lshw -class CPU"},
	"patcher_storcli": {"/usr/bin/storcli"},
}

// PatcherKvmVirshCmdSudo mirrors: PATCHER_KVM_VIRSHCMD_SUDO
var PatcherKvmVirshCmdSudo = []string{
	"/usr/bin/virsh list --all",
	"/usr/bin/virsh dominfo *", "/usr/bin/virsh domblkerror *",
	"/usr/bin/virsh domblkinfo *", "/usr/bin/virsh domblklist *",
	"/usr/bin/virsh domblkstat *", "/usr/bin/virsh domcontrol *",
	"/usr/bin/virsh domif-getlink *", "/usr/bin/virsh domifaddr *",
	"/usr/bin/virsh domiflist *", "/usr/bin/virsh domifstat *",
	"/usr/bin/virsh dommemstat *", "/usr/bin/virsh domstate *",
	"/usr/bin/virsh domstats *", "/usr/bin/virsh domtime *",
	"/usr/bin/virt-top",
	"/usr/bin/virsh vcpupin vm[0-9]",
	"/usr/bin/virsh vcpupin vm[0-9][0-9]",
	"/usr/bin/virsh vcpupin vm[0-9][0-9][0-9]",
}

// ============================================================
// PACKAGE LISTS
// ============================================================

// Origlist mirrors: origlist
var Origlist = []string{
	"openssh-server", "bind9utils", "ifenslave", "net-tools", "rsync", "vim",
	"chrony", "strace", "psmisc", "lshw", "iotop", "dstat", "linux-perf",
	"nvme-cli", "rsyslog", "kdump-tools", "nmap", "ncat", "numactl", "wget",
	"curl", "man-db", "mlocate", "ipmiutil", "wazuh-agent", "sudo", "lldpd",
	"smartmontools", "efibootmgr", "bootlogd", "megacli", "jitterentropy-rngd",
	"gnutls-bin", "edac-utils", "intel-cmt-cat", "lm-sensors", "fontconfig",
	"giflib-tools", "rasdaemon", "libecpg-dev", "hdparm", "nicstat", "arpwatch",
	"iptraf-ng", "htop", "nethogs", "iftop", "python3-dmidecode", "crash",
	"makedumpfile", "watchdog", "ipmitool", "sysstat", "virt-what", "tcpdump",
	"fake", "iputils-arping", "bash-completion", "iptables-persistent",
	"libc6-i386", "dnsutils", "unzip", "openscap", "mdadm", "ethtool", "zip",
	"traceroute", "bc", "iputils-tracepath", "lsof", "gawk", "libsgutils2-2",
	"ifstat", "ledmon", "iproute2", "sshpass", "cron", "dbus", "ca-certificates",
	"fakeroot", "manpages-dev", "ncurses-term", "python3",
	"linux-image-5.10.106", "linux-cpupower", "openvox-agent",
}

// ArchAmd mirrors: arch_amd
var ArchAmd = []string{
	"libf2c2-dev:amd64", "libpng-dev:amd64", "libpq5:amd64",
	"libpgtypes3:amd64", "libecpg-compat3:amd64", "libyaml-dev:amd64",
	"libncurses5:amd64", "libtinfo5:amd64", "libidn11:amd64", "libksba8:amd64",
}

// ArchArm mirrors: arch_arm
var ArchArm = []string{
	"libf2c2-dev:arm64", "libpng-dev:arm64", "libpq5:arm64",
	"libpgtypes3:arm64", "libecpg-compat3:arm64", "libyaml-dev:arm64",
	"libncurses5:arm64", "libtinfo5:arm64", "libidn11:arm64", "libksba8:arm64",
}

// OriglistKvmPkg mirrors: origlist_kvm_pkg
var OriglistKvmPkg = []string{
	"libvirt-daemon", "libvirt-daemon-system", "virtinst",
	"libosinfo-bin", "vlan", "virt-top", "osquery",
}

// ArchAmdKvmPkg mirrors: arch_amd_kvm_pkg
var ArchAmdKvmPkg = []string{"qemu-system-x86"}

// ArchArmKvmPkg mirrors: arch_arm_kvm_pkg
var ArchArmKvmPkg = []string{"qemu-system-arm"}

// OriglistPkgIgDebian117 mirrors: origlist_pkg_ig_debian_11_7
var OriglistPkgIgDebian117 = []string{
	"bind9utils", "bootlogd", "fake", "fakeroot", "giflib-tools",
	"intel-cmt-cat", "iptraf-ng", "iputils-tracepath", "libc6-i386",
	"libecpg-compat3:amd64", "libecpg-dev", "libf2c2-dev:amd64",
	"libpgtypes3:amd64", "libpq5:amd64", "nmap", "python3-dmidecode",
	"crash", "gnutls-bin", "linux-image-5.10.106", "openscap",
}

// OriglistPkgIgDebian1111 mirrors: origlist_pkg_ig_debian_11_11
var OriglistPkgIgDebian1111 = []string{
	"bind9utils", "bootlogd", "fake", "fakeroot", "giflib-tools",
	"intel-cmt-cat", "iptraf-ng", "iputils-tracepath", "libc6-i386",
	"libecpg-compat3:amd64", "libecpg-dev", "libf2c2-dev:amd64",
	"libpgtypes3:amd64", "libpq5:amd64", "nmap", "python3-dmidecode",
	"crash", "gnutls-bin", "linux-image-5.10.106", "openscap",
}

// OriglistPkgDebian117 mirrors: origlist_pkg_debian_11_7
var OriglistPkgDebian117 = []string{"linux-image-5.10.191"}

// OriglistPkgDebian113 mirrors: origlist_pkg_debian_11_3
var OriglistPkgDebian113 = []string{"linux-image-5.10.106"}

// OriglistContainerPkgDeb12 mirrors: origlist_container_pkg_deb_12
var OriglistContainerPkgDeb12 = []string{"fuse3"}

// OriglistPkgDebian126 mirrors: origlist_pkg_debian_12_6
var OriglistPkgDebian126 = []string{"linux-image-6.1.112"}

// OriglistPkgDebian129 mirrors: origlist_pkg_debian_12_9
var OriglistPkgDebian129 = []string{"linux-image-6.1.123"}

// OriglistPkgIgDebian12 mirrors: origlist_pkg_ig_debian_12
var OriglistPkgIgDebian12 = []string{
	"bind9utils", "nmap", "bootlogd", "intel-cmt-cat", "giflib-tools",
	"libecpg-dev", "iptraf-ng", "python3-dmidecode", "fake",
	"iputils-tracepath", "libsgutils2-2", "linux-image-5.10.106",
	"libf2c2-dev:amd64", "libpgtypes3:amd64", "libecpg-compat3:amd64",
	"libidn11:amd64", "libc6-i386", "openscap",
}

// OriglistPkgIgContainerDebian12 mirrors: origlist_pkg_ig_container_debian_12
var OriglistPkgIgContainerDebian12 = []string{
	"bind9utils", "nmap", "bootlogd", "intel-cmt-cat", "giflib-tools",
	"libecpg-dev", "iptraf-ng", "python3-dmidecode", "fake",
	"iputils-tracepath", "libsgutils2-2", "linux-image-5.10.106",
	"libf2c2-dev:amd64", "libpgtypes3:amd64", "libecpg-compat3:amd64",
	"libidn11:amd64", "libc6-i386", "openscap",
}

// OriglistPkgDebian12 mirrors: origlist_pkg_debian_12
var OriglistPkgDebian12 = []string{
	"libsgutils2-1.46-2:amd64", "libidn12:amd64", "bzip2",
	"libdeflate-dev:amd64", "publicsuffix", "powermgmt-base", "patch",
	"os-prober", "lockfile-progs", "libpam-systemd:amd64", "gpg",
	"libjson-c5:amd64", "libssl3:amd64", "libargtable2-0",
	"python3-psycopg2", "python3-pymysql", "keyutils",
}

// OriglistIgVmPkg mirrors: origlist_ig_vm_pkg
var OriglistIgVmPkg = []string{
	"ipmitool", "ipmiutil", "ledmon", "megacli", "linux-cpupower",
}

// CustDebPkgList mirrors: cust_deb_pkg_list
var CustDebPkgList = []string{
	"zoho-archive-keyring", "zoho-mi-mysql-files.1.0",
	"zoho-debian-containerhost-files.1.0", "zoho-debian-common-pam-files.1.0",
	"zoho-nic-laurel.0.6.3", "zoho-debian-amd-fix.1.0",
	"zoho-debian-kvmhost-files.1.0", "zoho-secure-apt",
	"zoho-debian-common-files.1.0-nic", "zoho-debian-common-files.1.0",
	"zoho-custom-binary", "zoho-debian-files.1.0",
}

// Debian 13 package lists
// OriglistPkgDebian13 mirrors: origlist_pkg_debian_13 (final assignment)
var OriglistPkgDebian13 = []string{
	"bind9-dnsutils", "plocate",
	"linux-image-6.12.48",
}

// OriglistPkgIgDebian13 mirrors: origlist_pkg_ig_debian_13
var OriglistPkgIgDebian13 = []string{
	"dnsutils", "mlocate", "dstat", "megacli", "bind9utils", "nmap",
	"bootlogd", "intel-cmt-cat", "giflib-tools", "libecpg-dev",
	"iptraf-ng", "python3-dmidecode", "fake", "iputils-tracepath",
	"libsgutils2-2", "linux-image-5.10.106", "libf2c2-dev:amd64",
	"libpgtypes3:amd64", "libecpg-compat3:amd64", "libidn11:amd64",
	"libc6-i386", "openscap", "libncurses5:amd64", "libtinfo5:amd64",
	"libssl1.1", "libprocps8",
}

// OriglistContainerPkgDeb13 mirrors: origlist_container_pkg_deb_13
var OriglistContainerPkgDeb13 = []string{"fuse3"}

// OriglistContainerPkg mirrors: origlist_container_pkg
var OriglistContainerPkg = []string{"fuse"}

// OriglistPkgIgContainerDebian117 mirrors: origlist_pkg_ig_container_debian_11_7
var OriglistPkgIgContainerDebian117 = []string{
	"bind9utils", "bootlogd", "fake", "fakeroot", "giflib-tools",
	"intel-cmt-cat", "iptraf-ng", "iputils-tracepath", "libc6-i386",
	"libecpg-compat3:amd64", "libecpg-dev", "libf2c2-dev:amd64",
	"libpgtypes3:amd64", "libpq5:amd64", "nmap", "python3-dmidecode",
	"crash", "gnutls-bin", "linux-image-5.10.106", "openscap",
}

// OriglistVmPkg mirrors: origlist_vm_pkg
var OriglistVmPkg = []string{"qemu-guest-agent"}

// KvmPackages mirrors: kvm_packages
var KvmPackages = []string{
	"qemu-system-common", "libvirt-daemon", "libvirt-daemon-system",
	"virtinst", "virt-top",
}

// ============================================================
// KERNEL / BOOT OPTIONS
// ============================================================

// Kopts mirrors: kopts
var Kopts = map[string]string{
	"Crashkernel":      `(.*)crashkernel=256M(.*)`,
	"Quite":            "quiet",
	"KernelPanic":      "panic=30",
	"FileSystemRepair": "fsck.repair=yes",
}

// ============================================================
// RUNTIME PACKAGE STATE (mutable, protected by mutex)
// ============================================================

var (
	InstalledRpmList     []string
	AddPackages          []string
	PackagesNotInstalled []string
	PackageMu            sync.Mutex // guards the three slices above
)

// ============================================================
// SYSTEM / HOST PROPERTIES
// ============================================================

// Hostname mirrors: hostname  (populated at runtime in main)
var Hostname string

// VmArpScript mirrors: vm_arp_script
var VmArpScript = map[string]string{
	"System Startup Script": "/root/scripts/vm_arpupdate",
}

// VmDisk mirrors: vm_disk
const VmDisk = "vda"

// RcLocalConfig mirrors: rc_local_config
const RcLocalConfig = "/etc/rc.local"

// LogrotateSyslogConfig mirrors: logrotate_syslog_config
const LogrotateSyslogConfig = "/etc/logrotate.d/syslog"

// ============================================================
// PARTITION / OS VERSION STRINGS
// ============================================================

const PartitionTypeKvm = "kvm"
const PartitionTypeCont = "Container_Host"
const PartitionTypeSan = "san"
const OsDefaultVersion = "11.2"
const OsVersion = "Debian11.7"
const OsVersion11 = "Debian11"
const OsVersionContainer = "11.7"
const OsVersionContainerDeb12 = "12.6"
const OsVersion12 = "Debian12"
const OsVersion13 = "Debian13"

// OsVersion1111 mirrors: os_version_11_11
var OsVersion1111 = []string{"Debian11.11", "Debian11-GRAID-SERVER"}

// ============================================================
// DATA-CENTRE LISTS
// ============================================================

// SecureBootEnabledDCs mirrors: SECURE_BOOT_ENABLED_DCs
var SecureBootEnabledDCs = []string{
	"NCC1", "NCC2", "INEC1NCC", "INEC2NCC",
	"NRC1", "NRC2", "UAE1", "UAE2", "SG1", "SG2", "INEC1", "INEC2",
}

// SecureAptEnabledDCs mirrors: SECURE_APT_ENABLED_DCs
var SecureAptEnabledDCs = []string{
	"CT1", "NICLABS1", "NCC1", "NCC2", "NRC1", "NRC2",
	"UAE1", "UAE2", "SG1", "SG2", "SA1", "SA2",
	"IN1ZCORP", "IN2ZCORP", "INEC1", "INEC2",
}

// AuditdPamEnabledDCs mirrors: AUDITD_PAM_ENABLED_DCs
var AuditdPamEnabledDCs = []string{
	"NICLABS1", "NICLABS2", "NCC1", "NCC2", "NRC1", "NRC2",
	"UAE1", "UAE2", "SG1", "SG2", "IN1ZCORP", "IN2ZCORP", "INEC1", "INEC2",
}

// NicDCs mirrors: NIC_DCs
var NicDCs = []string{
	"NCC1", "NCC2", "IN1NIC", "IN2NIC",
	"NRC1", "NRC2", "NICLABS1", "INEC1", "INEC2",
}

// US4Row mirrors: US4_ROW
var US4Row = []string{
	"601", "602", "603", "604", "605", "606", "607", "608",
	"609", "610", "611", "501", "502", "503", "504", "505",
	"506", "507", "508", "509", "510", "511",
}

// ============================================================
// NTP / TIME-ZONE
// ============================================================

const NtpTimeLagThreshold = 5

// TimeZone mirrors: time_zone
var TimeZone = map[string][]string{
	"US": {"PST", "PDT"}, "IN": {"IST", "IST"}, "AU": {"AEST", "AEDT"},
	"EU": {"CET", "CEST"}, "CT": {"IST", "IST"}, "CA": {"EST", "EDT"},
	"UK": {"GMT", "BST"}, "SA": {"+03", "00"}, "NC": {"IST", "IST"},
	"UA": {"+04", "00"}, "NR": {"IST", "IST"}, "UB": {"IST", "IST"},
	"JP": {"JST", "JST"}, "CN": {"CST", "CST"}, "SL": {"IST", "IST"},
	"SG": {"+08", "00"}, "NI": {"IST", "IST"},
}

// TzInfo mirrors: tz_info
var TzInfo = map[string][]string{
	"CT": {"Asia/Kolkata"}, "US": {"America/Los_Angeles"},
	"IN": {"Asia/Kolkata"}, "NC": {"Asia/Kolkata"},
	"NR": {"Asia/Kolkata"}, "EU": {"Europe/Amsterdam"},
	"AU": {"Australia/Sydney"}, "CA": {"America/Toronto"},
	"UK": {"Europe/London"}, "SA": {"Asia/Riyadh"},
	"UA": {"Asia/Dubai"}, "UB": {"Asia/Kolkata"},
	"JP": {"Asia/Tokyo"}, "CN": {"Asia/Shanghai"},
	"SL": {"Asia/Kolkata"}, "NI": {"Asia/Kolkata"},
	"SG": {"Asia/Singapore"},
}

// ============================================================
// NETWORK CONFIG
// ============================================================

const BondConfig = "bond0"
const MacvtapConfig = "macvtap0"
const BridgeConfig = "br0"
const SriovSvc = "sriov_vf.service"

// KernelVersion mirrors: kernel_version
var KernelVersion = map[string]string{
	"11.2": "5.10.*",
	"12":   "6.1.*",
	"13":   "6.12.*",
}

// ContainerProcesses mirrors: service_status_container
var ContainerProcesses = []string{"rsyslogd", "cron", "sshd"}

// ============================================================
// CIS VALIDATION PATHS
// ============================================================

const CisPath = "/etc/ssh/sshd_config"
const CisPath1 = "/etc/sysctl.conf"
const CisPath2 = "/etc/modprobe.d/hardening.conf"
const CisPath3 = "/etc/security/limits.d/core.conf"
const CisPath4 = "/etc/logrotate.d/alternatives"
const CisPath5 = "/etc/logrotate.d/dpkg"
const CisPath6 = "/etc/logrotate.d/apt"
const CisPath7 = "/lib/systemd/system/rsyslog.service"
const CisPath8 = "/etc/cron.allow"
const CisPath10 = "/etc/sudoers"
const CisPath11 = "/etc/login.defs"
const CisPath12 = "/usr/local/zoho/bin/rm.trash"

// CisPath9 mirrors: cis_path_9 (list)
var CisPath9 = []string{"/etc/bash.bashrc", "/etc/profile"}

// CisLogFiles mirrors: cis_log_files
var CisLogFiles = []string{
	"/var/log/alternatives.log", "/var/log/dpkg.log",
	"/var/log/faillog", "/var/log/lastlog",
	"/var/log/wtmp", "/var/log/fontconfig.log",
	"/var/log/ipmiutil_wdt", "/etc/cron.allow",
}

// CisPathFiles700 mirrors: cis_path_files_700
var CisPathFiles700 = []string{
	"/etc/cron.d", "/etc/cron.monthly", "/etc/cron.weekly",
	"/etc/cron.daily", "/etc/cron.hourly",
}

// CisPathFiles600 mirrors: cis_path_files_600
var CisPathFiles600 = []string{"/etc/ssh/sshd_config", "/etc/crontab"}

// CisPathFiles400 mirrors: cis_path_files_400
var CisPathFiles400 = []string{"/boot/grub/grub.cfg"}

// CisPathFiles0755 mirrors: cis_path_files_0755
var CisPathFiles0755 = []string{
	"/var/ossec/etc/scripts/py_pack.sh",
	"/var/ossec/etc/scripts/npm_pack.sh",
	"/var/ossec/.ssh",
}

// ============================================================
// CIS CHECK LINES
// ============================================================

// CisCheckline mirrors: cis_checkline
var CisCheckline = []string{
	"AllowStreamLocalForwarding no", "PermitUserRC no",
	"AllowUsers patcher root sas zcpops", "AllowGroups *",
	"DenyUsers nobody", "DenyGroups nobody",
	"RekeyLimit 512M 6h", "AcceptEnv LANG LC_*",
	"StrictModes yes", "AllowAgentForwarding no",
	"AllowTcpForwarding no", "PermitTunnel no",
	"GatewayPorts no", "PubkeyAuthentication yes",
	"KerberosAuthentication no", "GSSAPIAuthentication no",
	"GSSAPIKeyExchange no", "LoginGraceTime 60",
	"ClientAliveInterval 300", "ClientAliveCountMax 3",
	"PermitUserEnvironment no", "HostbasedAuthentication no",
	"IgnoreRhosts yes", "MaxSessions 10",
	"MaxStartups 10:30:60", "MaxAuthTries 4",
	"LogLevel VERBOSE", "PermitEmptyPasswords no",
	"KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,ecdh-sha2-nistp384,ecdh-sha2-nistp256",
	"Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr",
	"MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256",
}

// CisCheckline1 mirrors: cis_checkline_1
var CisCheckline1 = []string{
	"Match Address 127.0.0.1,::1",
	"PermitRootLogin prohibit-password",
	"AllowTcpForwarding no",
}

// CisCheckline2 mirrors: cis_checkline_2
var CisCheckline2 = []string{
	"kernel.yama.ptrace_scope=1",
	"net.ipv6.conf.all.accept_source_route = 0",
	"net.ipv6.conf.default.accept_source_route = 0",
	"fs.suid_dumpable = 0",
	"net.ipv6.conf.all.accept_ra = 0",
	"net.ipv6.conf.default.accept_ra = 0",
	"net.ipv6.conf.all.forwarding = 0",
	"net.ipv4.icmp_ignore_bogus_error_responses = 1",
}

// CisCheckline3 mirrors: cis_checkline_3
var CisCheckline3 = []string{
	"install freevxfs /bin/true", "install jffs2 /bin/true",
	"install hfs /bin/true", "install hfsplus /bin/true",
	"install squashfs /bin/true", "install dccp /bin/true",
	"install sctp /bin/true", "install rds /bin/true",
	"install tipc /bin/true", "install tcpd /bin/true",
	"install udf /bin/true", "install vfs /bin/true",
}

// CisCheckline4 mirrors: cis_checkline_4
var CisCheckline4 = []string{"* hard core 0"}

// CisCheckline5 mirrors: cis_checkline_5
var CisCheckline5 = []string{"create 640"}

// CisCheckline6 mirrors: cis_checkline_6
var CisCheckline6 = []string{"UMask=0066"}

// CisCheckline7 mirrors: cis_checkline_7
var CisCheckline7 = []string{"root", "sas"}

// CisCheckline8 mirrors: cis_checkline_8
var CisCheckline8 = []string{"umask 027"}

// CisLineToCheck9 mirrors: cis_line_to_check_9
var CisLineToCheck9 = []string{
	"Defaults use_pty",
	"Defaults logfile=/var/log/sudo.log",
}

// CisLineToCheck10 mirrors: cis_line_to_check_10
var CisLineToCheck10 = []string{"PASS_MIN_DAYS  1"}

// CisLineToCheck11 mirrors: cis_line_to_check_11
var CisLineToCheck11 = []string{
	"mkdir -m755 -p $dest_dir && mkdir -m755 -p $dest_dir/$del_timestamp",
}

// ============================================================
// JSON OUTPUT STRUCTURES
// ============================================================

// ValidationEntry is the common record used in every JSON section.
// Mirrors the OrderedDict entries used throughout the Python script.
type ValidationEntry struct {
	Name     string      `json:"name"`
	Desc     string      `json:"desc,omitempty"`
	Type     string      `json:"type,omitempty"`
	Expected interface{} `json:"expected,omitempty"`
	Actual   interface{} `json:"actual,omitempty"`
	State    string      `json:"state"`
}

// JsonFormat mirrors: json_format  (the primary ordered output dict)
// Using a struct keeps section order deterministic in output.
type JsonFormat struct {
	Access             []ValidationEntry `json:"Access"`
	AssetTag           []ValidationEntry `json:"Asset Tag"`
	CISValidation      []ValidationEntry `json:"CIS Validation"`
	DNSConfig          []ValidationEntry `json:"DNS Config"`
	HWConfig           []ValidationEntry `json:"HW Config"`
	HypervisorPackages []ValidationEntry `json:"Hypervisor Packages"`
	KernelConfig       []ValidationEntry `json:"Kernel Config"`
	NetworkConfig      []ValidationEntry `json:"NetworkConfig"`
	OSConfig           []ValidationEntry `json:"OS Config"`
	OSProperties       []ValidationEntry `json:"OS Properties"`
	OSPackages         []ValidationEntry `json:"OS Packages"`
	SecurityConfig     []ValidationEntry `json:"SecurityConfig"`
	Services           []ValidationEntry `json:"Services"`
	Sudoers            []ValidationEntry `json:"Sudoers"`
	SystemConfig       []ValidationEntry `json:"System Config"`
}

// JsonDetailedFailure mirrors: json_detailed_failure
type JsonDetailedFailure = JsonFormat

// JsonFormatVer mirrors: json_format_ver
type JsonFormatVer struct {
	Version string `json:"version"`
}

// JsonFormatBrief mirrors: json_format_brief  (flat key→state map)
type JsonFormatBrief map[string]string

// JsonFormatBool mirrors: json_format_bool used in server_allocation / all
type JsonFormatBool struct {
	State string `json:"state"`
}

// ============================================================
// GLOBAL OUTPUT INSTANCES  (initialised in main, used globally)
// ============================================================

var (
	GlobalJsonFormat          JsonFormat
	GlobalJsonDetailedFailure JsonDetailedFailure
	GlobalJsonFormatVer       = JsonFormatVer{Version: "1.0"}
	GlobalJsonFormatBrief     JsonFormatBrief
	GlobalJsonFormatBriefSw   JsonFormatBrief
	GlobalJsonFormatBriefHw   JsonFormatBrief
)
