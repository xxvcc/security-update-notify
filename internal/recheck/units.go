package recheck

const (
	PathUnit    = "security-update-notify-recheck.path"
	ServiceUnit = "security-update-notify-recheck.service"
	unitDir     = "/etc/systemd/system/"
	PathFile    = unitDir + PathUnit
	ServiceFile = unitDir + ServiceUnit
	WantsDir    = unitDir + dailyTimer + ".wants"
	WantsLink   = WantsDir + "/" + PathUnit
	WantsTarget = "../" + PathUnit
)

// Wants evaluates the service condition once at timer startup, including
// after boot. PathChanged is edge-triggered so a damaged or stale file cannot
// cause a restart loop. The daily timer controls both units' lifetimes.
const PathContents = `[Unit]
Description=Watch the SUN urgent recheck deadline
After=security-update-notify.timer
PartOf=security-update-notify.timer
Wants=security-update-notify-recheck.service

[Path]
PathChanged=/var/lib/security-update-notify/recheck.at
Unit=security-update-notify-recheck.service
`

const ServiceContents = `[Unit]
Description=Wait for the next SUN urgent recheck
After=security-update-notify.timer
PartOf=security-update-notify.timer
ConditionPathExists=/var/lib/security-update-notify/recheck.at

[Service]
Type=simple
ExecStart=/usr/local/sbin/security-update-notify __recheck
Restart=on-abnormal
RestartSec=1min
NoNewPrivileges=true
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectControlGroups=true
ProtectKernelTunables=true
ProtectKernelModules=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
SystemCallArchitectures=native
RestrictNamespaces=true
RestrictRealtime=true
RestrictAddressFamilies=AF_UNIX
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
UMask=0077
`
