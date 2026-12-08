package keys

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDistinctiveSerial(t *testing.T) {
	for s, want := range map[string]bool{
		"": false, "QM00001": false, "drive-scsi0": false, "0QEMU QEMU HARDDISK drive-scsi0": false,
		"t10.ATA QEMU HARDDISK QM00001": false, "QEMU HARDDISK": false, "00000000": false,
		"0QEMU QEMU HARDDISK 48151623": true, "naa.5002538e40b0c1d2": true, "S3Z9NB0K123456": true,
	} {
		if distinctiveSerial(s) != want {
			t.Errorf("%q: want %v", s, want)
		}
	}
}

func TestMACIn(t *testing.T) {
	root := t.TempDir()
	add := func(name, dev, assign, mac string) {
		d := filepath.Join(root, "net", name)
		os.MkdirAll(d, 0o700)
		os.WriteFile(filepath.Join(d, "addr_assign_type"), []byte(assign+"\n"), 0o600)
		os.WriteFile(filepath.Join(d, "address"), []byte(mac+"\n"), 0o600)
		if dev != "" {
			os.MkdirAll(filepath.Join(root, dev), 0o700)
			os.Symlink(filepath.Join(root, dev), filepath.Join(d, "device"))
		}
	}
	add("docker0", "", "0", "02:00:00:00:00:01")
	add("a-usb", "pci0/usb1/1-1", "0", "02:00:00:00:00:02")
	add("a-random", "pci0/01", "3", "02:00:00:00:00:03")
	if got := macIn(filepath.Join(root, "net")); got != "" {
		t.Errorf("virtual, USB or random address used: %s", got)
	}
	add("a-second", "pci0/03", "0", "02:00:00:00:00:05")
	add("z-first", "pci0/02", "0", "02:00:00:00:00:04")
	if got := macIn(filepath.Join(root, "net")); got != "02:00:00:00:00:04" {
		t.Errorf("want the first card by bus position, got %s", got)
	}
}
