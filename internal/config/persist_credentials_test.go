package config

import "testing"

func TestPersistedCredentialsRequireExplicitSyntheticDemo(t *testing.T) {
	cfg := Defaults()
	cfg.Demo.PersistCredentials = true
	if err := cfg.Validate(); err == nil {
		t.Fatal("persisted demo option accepted outside explicit synthetic mode")
	}
	cfg.Demo.Enabled = true
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
}
