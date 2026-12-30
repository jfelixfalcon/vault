package store

import (
	"testing"
	"time"
)

func TestAuditHashChainDetectsTampering(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	st.LogAudit("admin", "auth.setup", "user", "u1", "admin", "Initial setup", "127.0.0.1")
	st.LogAudit("admin", "vault.initialized", "vault", "v1", "primary", "Created VMK", "127.0.0.1")
	st.LogAudit("admin", "archive.sealed", "archive", "a1", "a1.evlt", "Sealed 4 chunks", "127.0.0.1")

	status, err := st.VerifyAuditChain()
	if err != nil {
		t.Fatal(err)
	}
	if !status.Valid || status.TotalEvents != 3 {
		t.Fatalf("expected valid 3-event chain, got %+v", status)
	}

	// Simulate an attacker directly tampering with row 2 in SQLite
	if _, err := st.db.Exec(`UPDATE audit_logs SET details = 'tampered' WHERE id = 2`); err != nil {
		t.Fatal(err)
	}

	status, err = st.VerifyAuditChain()
	if err != nil {
		t.Fatal(err)
	}
	if status.Valid || status.BrokenAtID != 2 {
		t.Fatalf("expected chain break detected at id=2, got %+v", status)
	}
}

func TestUserAuthAndSessionLifecycle(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	uid, err := st.CreateUser("admin", "StrongPassword!123")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.AuthenticateUser("admin", "wrong"); err == nil {
		t.Fatalf("expected wrong password to fail")
	}
	gotID, gotUser, err := st.AuthenticateUser("admin", "StrongPassword!123")
	if err != nil || gotID != uid || gotUser != "admin" {
		t.Fatalf("auth failed: %v", err)
	}

	tok, _, err := st.CreateSession(uid, "admin", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	suid, suser, err := st.ValidateSession(tok)
	if err != nil || suid != uid || suser != "admin" {
		t.Fatalf("session validation failed: %v", err)
	}
	if err := st.DeleteSession(tok); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.ValidateSession(tok); err == nil {
		t.Fatalf("expected deleted session to fail")
	}
}
