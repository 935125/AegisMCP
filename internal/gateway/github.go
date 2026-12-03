package gateway

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/identity"
)

type githubArgs struct {
	Action      string `json:"action"`
	Resource    string `json:"resource"`
	Handle      string `json:"handle"`
	Title       string `json:"title"`
	ChallengeID string `json:"challenge_id"`
	ExposeRaw   bool   `json:"expose_raw"`
}

func (g *Gateway) prepareGitHub(_ context.Context, auth *identity.AuthorizationContext, args json.RawMessage) (*broker.ExecuteRequest, error) {
	var input githubArgs
	if json.Unmarshal(args, &input) != nil {
		return nil, fmt.Errorf("invalid GitHub operation")
	}
	described, err := g.broker.DescribeOperation("github", input.Action, input.Resource)
	if err != nil {
		return nil, err
	}
	providerArgs := json.RawMessage(`{}`)
	handles := []string(nil)
	if !described.ReadOnly {
		if input.Handle == "" || input.Title == "" || auth.GetTaintClassification() > identity.ClassPublic {
			return nil, fmt.Errorf("GitHub publication requires public managed content in an unexposed context")
		}
		if err := g.provStore.EvaluateTransfer(input.Handle, auth.ID, "public"); err != nil {
			return nil, err
		}
		content, err := g.provStore.ResolveContent(input.Handle, auth.ID)
		if err != nil {
			return nil, err
		}
		providerArgs, err = json.Marshal(map[string]string{"title": input.Title, "body": string(content)})
		if err != nil {
			return nil, err
		}
		handles = []string{input.Handle}
	} else if input.Handle != "" || input.Title != "" {
		return nil, fmt.Errorf("GitHub read does not accept publication data")
	}
	return &broker.ExecuteRequest{Principal: auth.Principal.ID, ContextID: auth.ID, WorkspaceID: auth.WorkspaceID, Tool: "aegis_github", Provider: "github", Action: input.Action, Resource: input.Resource, Args: providerArgs, CredentialAlias: "github", ChallengeID: input.ChallengeID, ObjectHandles: handles}, nil
}
