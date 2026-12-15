package msg

// Messages of the node commands: --remove, --rename, --desc.
const (
	RemoveUsage ID = "remove-usage"
	RenameUsage ID = "rename-usage"
	DescUsage   ID = "desc-usage"

	NodeNoFile     ID = "node-no-file"
	NodeMissing    ID = "node-missing"
	NodeDefault    ID = "node-default"
	NodeBadName    ID = "node-bad-name"
	NodeSameName   ID = "node-same-name"
	NodeExists     ID = "node-exists"
	NodeClashName  ID = "node-clash-name"
	NodeClashVar   ID = "node-clash-var"
	NodeBadVar     ID = "node-bad-var"
	NodeReserved   ID = "node-reserved"
	NodeLoadFailed ID = "node-load-failed"
	NodePending    ID = "node-pending"
	NodeCheck      ID = "node-check"
	NodeBackup     ID = "node-backup"

	RemoveDone   ID = "remove-done"
	RemoveKeys   ID = "remove-keys"
	RenameDone   ID = "rename-done"
	RenameVars   ID = "rename-vars"
	RenameReEnc  ID = "rename-reencrypted"
	DescControl  ID = "desc-control"
	DescBlank    ID = "desc-blank"
	DescTagLine  ID = "desc-tag-line"
	DescAssign   ID = "desc-assign"
	DescSecret   ID = "desc-secret"
	DescNoCheck  ID = "desc-no-check"
	DescDone     ID = "desc-done"
	DescCleared  ID = "desc-cleared"
	DescNoChange ID = "desc-no-change"
	DescLine     ID = "desc-line"
	DescFileDoc  ID = "desc-file-doc"

	NodeAuditWrite ID = "node-audit-write"
	NodeNotRegular ID = "node-not-regular"
	NodeTooLarge   ID = "node-too-large"

	NodeResultTooLarge ID = "node-result-too-large"
)

var nodesTable = map[ID]string{
	RemoveUsage: "--remove needs <file>.<node>",
	RenameUsage: "--rename needs <file>.<node> <new node>",
	DescUsage:   "--desc needs <file>[.<node>] '<text>' ('' removes the description)",

	NodeNoFile:     "%s does not exist",
	NodeMissing:    "%s has no node [%s]",
	NodeDefault:    "[DEFAULT] is not a node (it holds keys every node inherits); for the file description use --desc <file>",
	NodeBadName:    "invalid node name: %s (letters, digits, _ and - only)",
	NodeSameName:   "the node is already called %s",
	NodeExists:     "%s already has a node [%s]",
	NodeClashName:  "%s would inject the same variables (%s*) as %s",
	NodeClashVar:   "variable %s would be produced by both %s and %s",
	NodeBadVar:     "%s: key %s would not form a valid variable name (%s)",
	NodeReserved:   "%s: variable %s would use the reserved %s prefix",
	NodeLoadFailed: "cannot check %s.ini: %s",
	NodePending:    "an import file for %s is waiting: %s; run with-secrets --import %s or delete it first",
	NodeCheck:      "check before writing failed, nothing changed: %s",
	NodeBackup:     "previous file: %s",

	RemoveDone:   "removed %s.%s (node, its description and %d key(s))",
	RemoveKeys:   "  keys: %s",
	RenameDone:   "renamed %s.%s to %s.%s",
	RenameVars:   "  variables: %s* -> %s*",
	RenameReEnc:  "  %d encrypted value(s) re-encrypted for the new name",
	DescControl:  "line %d of the description holds a control character",
	DescBlank:    "the description holds nothing visible (only white space or invisible characters); nothing changed; pass '' to remove it",
	DescTagLine:  "line %d of the description starts with a @tag; doc tags cannot be set this way",
	DescAssign:   "line %d of the description looks like KEY = value (possibly a credential); write the meaning without a value",
	DescSecret:   "line %d of the description contains a stored secret value; nothing changed",
	DescNoCheck:  "cannot check the description for secret values (%s); nothing changed",
	DescDone:     "description of %s set (%d line(s)):",
	DescCleared:  "description of %s removed",
	DescNoChange: "description of %s is already like that; nothing changed",
	DescLine:     "  %s",
	DescFileDoc:  "file %s",

	NodeAuditWrite: "audit log write failed (%s); the command result above is not affected",
	NodeNotRegular: "%s.ini is not a regular file; nothing changed",
	NodeTooLarge:   "%s.ini is larger than %d bytes; nothing changed",

	NodeResultTooLarge: "the new %s.ini would be %d bytes, more than the %d bytes the node commands read; nothing changed",
}

func init() {
	for id, text := range nodesTable {
		if _, dup := table[id]; dup {
			panic("msg: duplicate id " + string(id))
		}
		table[id] = text
	}
}
