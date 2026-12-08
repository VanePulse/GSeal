//go:build !linux

package keys

import (
	"net"
	"os/exec"
	"regexp"
	"strings"
)

// hardwareFacts (macOS): the serial number stands in for the disk and the
// platform UUID for the machine id.
func hardwareFacts() Facts {
	f := Facts{}
	set := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" {
			f[k] = v
		}
	}
	if i, err := net.InterfaceByName("en0"); err == nil {
		set(FactMAC, i.HardwareAddr.String())
	}
	out, _ := exec.Command("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	for k, prop := range map[string]string{FactDisk: "IOPlatformSerialNumber", FactMachineID: "IOPlatformUUID"} {
		if m := regexp.MustCompile(`"` + prop + `" = "([^"]+)"`).FindSubmatch(out); m != nil {
			set(k, string(m[1]))
		}
	}
	for k, name := range map[string]string{FactCPU: "machdep.cpu.brand_string", FactModel: "hw.model"} {
		out, _ := exec.Command("/usr/sbin/sysctl", "-n", name).Output()
		set(k, string(out))
	}
	return f
}
