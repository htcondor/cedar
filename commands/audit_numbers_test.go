package commands

import "testing"

// The audit commands' numbers are on the wire: a daemon and its readers must
// agree on them, and they must stay out of HTCondorDB's half of the block.
func TestAuditCommandNumbers(t *testing.T) {
	if AUDIT_READ != 74500 {
		t.Errorf("AUDIT_READ = %d, want 74500", AUDIT_READ)
	}
	if AUDIT_READ < HTCONDORDB_BASE+500 {
		t.Errorf("AUDIT_READ %d is in HTCondorDB's commands (%d-%d)", AUDIT_READ, HTCONDORDB_BASE, HTCONDORDB_BASE+499)
	}
}
