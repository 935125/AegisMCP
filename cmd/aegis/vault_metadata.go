package main

import (
	"encoding/json"
	"fmt"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/vault"
	"io"
	"time"
)

func writeVaultMetadata(output io.Writer, v *vault.Vault) error {
	registry := &scanner.Registry{}
	// Trusted offline initialization enrolls inspection values but performs no
	// execution retrieval. No matcher exposes those enrolled bytes to the caller.
	if err := v.AttachRegistry(registry); err != nil {
		return fmt.Errorf("credential metadata inspection unavailable")
	}
	metadata := v.Metadata()
	raw, err := json.Marshal(metadata)
	if err != nil || len(raw) > 1<<20 || scanner.NewScanner(nil, registry).Scan(string(raw)).Blocked {
		return fmt.Errorf("sensitive or unsupported credential metadata withheld")
	}
	if _, err := fmt.Fprintf(output, "DPAPI Vault (%d stored credentials):\n", len(metadata)); err != nil {
		return err
	}
	for _, m := range metadata {
		if _, err := fmt.Fprintf(output, " - Alias: %s, Provider: %s, Scope: %s, Created: %s\n", m.Alias, m.Provider, m.Scope, m.CreatedAt.Format(time.RFC3339)); err != nil {
			return err
		}
	}
	return nil
}
