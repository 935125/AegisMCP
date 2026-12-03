package main

import (
	"bytes"
	"github.com/intern_ali/aegismcp/internal/vault"
	"testing"
)

func TestAgentVaultMetadataCLIWithholdsRegisteredMaterial(t *testing.T) {
	v := vault.NewMemoryVault()
	const mock = "MOCK_CLI_METADATA_NONFUNCTIONAL"
	if err := v.Set("fixture", "github", mock, mock); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := writeVaultMetadata(&output, v); err == nil || output.Len() != 0 || v.ResolutionCount() != 0 {
		t.Fatal("metadata listing exposed material or performed execution retrieval")
	}
}
