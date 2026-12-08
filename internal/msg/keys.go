package msg

// Messages of the automatic backend choice and the tpm2 and machine backends.
const (
	BackendReason ID = "backend-reason"
	NoBackend     ID = "no-backend"
	CredBad       ID = "cred-bad"
	TPMFailed     ID = "tpm-failed"
	TPMDenied     ID = "tpm-denied"
	AppKeyRead    ID = "app-key-read"
	AppKeyBad     ID = "app-key-bad"
	MachineFew    ID = "machine-few-facts"
	MachineOther  ID = "machine-other"
	MachineNote   ID = "machine-note"
	FactSame      ID = "fact-same"
	FactChanged   ID = "fact-changed"
	FactMissing   ID = "fact-missing"
	DocMachine    ID = "doc-machine"
	DocMachineDue ID = "doc-machine-due"
	DocAppKeyMode ID = "doc-app-key-mode"
)

func init() {
	for id, text := range map[ID]string{
		BackendReason: "  %s: %s",
		NoBackend:     "no automatic key backend works here:\n%s\na store passphrase always works, but is asked for on every use: --backend passphrase",
		CredBad:       "the credential file is damaged or for another purpose",
		TPMFailed:     "TPM: %s",
		TPMDenied:     "this machine has a TPM 2.0, which protects better, but this user may not use it. To use it: sudo usermod -aG tss <user>, log in again, then make a backup and restore it (the restore chooses the backend again)",
		AppKeyRead:    "cannot read the app key: %s",
		AppKeyBad:     "the app key %s is damaged",
		MachineFew:    "not enough hardware identifiers (needs three, one of them a network card or disk)",
		MachineOther:  "the hardware does not match (another machine, another app key or user, or too many parts changed at once)",
		MachineNote:   "the data key is bound to this machine's hardware and to %s; keep that file private and out of copies of the store. If it is lost or too much hardware changes at once, only a backup helps",
		FactSame:      "matches",
		FactChanged:   "changed",
		FactMissing:   "not available",
		DocMachine:    "hardware: %s",
		DocMachineDue: "hardware: %s (the next command that uses the data key updates the binding)",
		DocAppKeyMode: "the app key %s must belong to you with mode 600 (mode %s)",
	} {
		if _, dup := table[id]; dup {
			panic("msg: duplicate id " + string(id))
		}
		table[id] = text
	}
}
