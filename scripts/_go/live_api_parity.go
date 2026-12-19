package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	effectv1 "github.com/cerbos/cerbos/api/genpb/cerbos/effect/v1"
	enginev1 "github.com/cerbos/cerbos/api/genpb/cerbos/engine/v1"
	requestv1 "github.com/cerbos/cerbos/api/genpb/cerbos/request/v1"
	svcv1 "github.com/cerbos/cerbos/api/genpb/cerbos/svc/v1"
)

func failIf(err error) {
	if err != nil {
		panic(err)
	}
}

func post(path string, value any) map[string]any {
	data, err := json.Marshal(value)
	failIf(err)
	req, err := http.NewRequest(http.MethodPost, os.Getenv("CERBOS_TEST_BASE")+path, bytes.NewReader(data))
	failIf(err)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	failIf(err)
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		panic(fmt.Sprintf("HTTP %d: %s", resp.StatusCode, body))
	}
	var result map[string]any
	failIf(json.NewDecoder(resp.Body).Decode(&result))
	return result
}

func main() {
	conn, err := grpc.NewClient(os.Getenv("CERBOS_TEST_GRPC"), grpc.WithTransportCredentials(insecure.NewCredentials()))
	failIf(err)
	defer conn.Close()
	grpcClient := svcv1.NewCerbosServiceClient(conn)
	results := make(map[string]map[string]bool)

	for _, role := range []string{"reader", "guest"} {
		expected := role == "reader"
		httpCheck := post("/api/check/resources", map[string]any{
			"principal": map[string]any{"id": "local-test", "roles": []string{role}},
			"resources": []any{map[string]any{
				"resource": map[string]any{"kind": "audit_demo", "id": "doc-1"},
				"actions":  []string{"view"},
			}},
		})
		entries := httpCheck["results"].([]any)
		httpAllowed := entries[0].(map[string]any)["actions"].(map[string]any)["view"] == "EFFECT_ALLOW"

		authzen := post("/access/v1/evaluation", map[string]any{
			"subject":  map[string]any{"type": "user", "id": "local-test", "properties": map[string]any{"cerbos.roles": []string{role}}},
			"resource": map[string]any{"type": "audit_demo", "id": "doc-1", "properties": map[string]any{}},
			"action":   map[string]any{"name": "view", "properties": map[string]any{}},
			"context":  map[string]any{},
		})
		authzenAllowed := authzen["decision"].(bool)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		grpcCheck, err := grpcClient.CheckResources(ctx, &requestv1.CheckResourcesRequest{
			Principal: &enginev1.Principal{Id: "local-test", Roles: []string{role}},
			Resources: []*requestv1.CheckResourcesRequest_ResourceEntry{{
				Resource: &enginev1.Resource{Kind: "audit_demo", Id: "doc-1"},
				Actions:  []string{"view"},
			}},
		})
		cancel()
		failIf(err)
		grpcAllowed := grpcCheck.GetResults()[0].GetActions()["view"] == effectv1.Effect_EFFECT_ALLOW
		if httpAllowed != expected || authzenAllowed != expected || grpcAllowed != expected {
			panic(fmt.Sprintf("parity failed for role %s", role))
		}
		results[role] = map[string]bool{"http": httpAllowed, "authzen": authzenAllowed, "grpc": grpcAllowed}
	}

	data, err := json.MarshalIndent(results, "", "  ")
	failIf(err)
	failIf(os.WriteFile(os.Getenv("CERBOS_TEST_WORK")+"/api-parity-results.json", append(data, '\n'), 0600))
	fmt.Println("PASS: HTTP, gRPC and AuthZEN agree for allow and deny")
}
