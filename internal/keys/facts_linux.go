package keys

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// hardwareFacts reads what an ordinary user can read; nothing is executed.
func hardwareFacts() Facts {
	f := Facts{
		FactMAC:       macIn("/sys/class/net"),
		FactDisk:      rootDisk(),
		FactCPU:       cpuIn("/proc/cpuinfo"),
		FactMachineID: line("/etc/machine-id"),
	}
	model := strings.TrimSpace(line("/sys/class/dmi/id/sys_vendor") + " " + line("/sys/class/dmi/id/product_name"))
	if model == "" {
		model = strings.Trim(line("/proc/device-tree/model"), "\x00 ")
	}
	f[FactModel] = model
	for k, v := range f {
		if v == "" {
			delete(f, k)
		}
	}
	return f
}

func line(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// macIn returns the address of the first physical network card, by bus
// position (interface names can change). Virtual interfaces have no device;
// USB adapters come and go; only permanent addresses count
// (addr_assign_type 0), not random or configured ones.
func macIn(dir string) string {
	ents, _ := os.ReadDir(dir)
	var found []string
	for _, e := range ents {
		d := filepath.Join(dir, e.Name())
		dev, err := filepath.EvalSymlinks(filepath.Join(d, "device"))
		if err != nil || strings.Contains(dev, "/usb") || line(filepath.Join(d, "addr_assign_type")) != "0" {
			continue
		}
		mac := strings.ToLower(line(filepath.Join(d, "address")))
		if strings.Trim(mac, "0:") == "" {
			continue
		}
		found = append(found, dev+"\x00"+mac)
	}
	if len(found) == 0 {
		return ""
	}
	sort.Strings(found)
	_, mac, _ := strings.Cut(found[0], "\x00")
	return mac
}

func cpuIn(p string) string {
	f, err := os.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	arm := map[string]string{}
	for s := bufio.NewScanner(f); s.Scan(); {
		k, v, _ := strings.Cut(s.Text(), ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "model name":
			return v
		case "CPU implementer", "CPU part":
			if arm[k] == "" {
				arm[k] = v
			}
		}
	}
	return strings.TrimSpace(arm["CPU implementer"] + " " + arm["CPU part"])
}

// rootDisk is the serial number of the disk that holds /.
func rootDisk() string {
	var st unix.Stat_t
	if unix.Stat("/", &st) != nil {
		return ""
	}
	dev := uint64(st.Dev)
	if unix.Major(dev) == 0 { // btrfs, zfs, overlay: no block device number
		src := rootSource()
		if src == "" || unix.Stat(src, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFBLK {
			return ""
		}
		dev = uint64(st.Rdev)
	}
	n := strconv.Itoa(int(unix.Major(dev))) + ":" + strconv.Itoa(int(unix.Minor(dev)))
	d, err := filepath.EvalSymlinks(filepath.Join("/sys/dev/block", n))
	if err != nil {
		return ""
	}
	return diskSerial(d)
}

// rootSource is the mount source of / if it is a device path.
func rootSource() string {
	b, _ := os.ReadFile("/proc/self/mountinfo")
	src := ""
	for _, l := range strings.Split(string(b), "\n") {
		a, z, ok := strings.Cut(l, " - ")
		f, g := strings.Fields(a), strings.Fields(z)
		if ok && len(f) > 4 && f[4] == "/" && len(g) > 1 && strings.HasPrefix(g[1], "/dev/") {
			src = g[1]
		}
	}
	return src
}

// diskSerial goes from a partition to its disk and through device mapper /
// RAID to the first underlying disk.
func diskSerial(d string) string {
	for range 8 {
		if _, err := os.Stat(filepath.Join(d, "partition")); err == nil {
			d = filepath.Dir(d)
			continue
		}
		slaves, _ := os.ReadDir(filepath.Join(d, "slaves"))
		if len(slaves) == 0 {
			break
		}
		next, err := filepath.EvalSymlinks(filepath.Join(d, "slaves", slaves[0].Name()))
		if err != nil {
			return ""
		}
		d = next
	}
	for _, n := range []string{"serial", "device/serial", "wwid", "device/wwid"} {
		if s := strings.Join(strings.Fields(line(filepath.Join(d, n))), " "); distinctiveSerial(s) {
			return s
		}
	}
	return ""
}

var genericSerial = regexp.MustCompile(`(?i)^(qm0*\d{1,3}|drive-.*|[0-]*|0*1?234567890?)$`)

// distinctiveSerial rejects empty serials and the ones hypervisors give to
// every machine (QM00001, drive-scsi0, ...).
func distinctiveSerial(s string) bool {
	f := strings.Fields(s)
	if len(f) == 0 {
		return false
	}
	last := f[len(f)-1]
	return len(last) >= 6 && strings.ContainsAny(last, "0123456789") && !genericSerial.MatchString(last)
}
