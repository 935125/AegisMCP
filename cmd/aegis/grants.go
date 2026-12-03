package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/localipc"
	"io"
	"net/http"
	"os"
	"time"
)

func credentialGrantCommand(args []string) error {
	if len(args) == 0 || (args[0] != "list" && args[0] != "revoke") {
		return fmt.Errorf("usage: aegis agentvault grants list|revoke [--config file] [grant-id]")
	}
	operation := args[0]
	flags := flag.NewFlagSet("agentvault grants", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	path := flags.String("config", "", "Configuration file")
	if flags.Parse(args[1:]) != nil || (operation == "list" && flags.NArg() != 0) || (operation == "revoke" && flags.NArg() != 1) {
		return fmt.Errorf("invalid grant command arguments")
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	role, method, target := "mgmt-read", http.MethodGet, "/api/v1/agentvault/grants"
	var body []byte
	if operation == "revoke" {
		role, method, target = "mgmt", http.MethodPost, target+"/revoke"
		body, _ = json.Marshal(map[string]string{"grant_id": flags.Arg(0)})
	}
	token, err := localipc.ReadToken(cfg.DataDir, role)
	if err != nil {
		return fmt.Errorf("authenticated daemon must be running")
	}
	request, err := http.NewRequest(method, baseURL(cfg)+target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response, err := (&http.Client{Timeout: 10 * time.Second}).Do(request)
	if err != nil {
		return fmt.Errorf("grant management unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return fmt.Errorf("grant request rejected (HTTP %d)", response.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || len(raw) > 1<<20 || !json.Valid(raw) {
		return fmt.Errorf("invalid bounded grant metadata response")
	}
	fmt.Fprintln(os.Stdout, string(raw))
	return nil
}
