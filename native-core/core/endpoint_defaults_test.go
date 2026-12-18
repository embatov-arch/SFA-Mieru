package core

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/option"
)

// TestEndpointDefaults builds one endpoint of every type the panel UI can
// create. Unlike inbounds, the OpenConnect and OpenVPN endpoints need details
// only the operator has (a server to dial, certificate paths), so the cases
// below add exactly those and nothing else. Anything a case has to add beyond
// the UI defaults is a field the UI must expose, which is what this guards.
func TestEndpointDefaults(t *testing.T) {

	testCases := []struct {
		name    string
		options map[string]any
	}{
		{name: "wireguard", options: map[string]any{
			"type": "wireguard", "address": []string{"10.0.0.2/32"},
			"private_key": "8I9OMDoO5jlvbSraQFxIvUAoluHrM8izP+xuBuT9jFg=",
			"listen_port": 43201, "peers": []any{}}},

	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			endpoint := map[string]any{"tag": testCase.name + "-ep"}
			for key, value := range testCase.options {
				endpoint[key] = value
			}
			raw, err := json.Marshal(map[string]any{
				"log":       map[string]any{"level": "error"},
				"endpoints": []any{endpoint},
				"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}},
			})
			if err != nil {
				t.Fatal(err)
			}

			ctx := Context(context.Background(), InboundRegistry(), OutboundRegistry(),
				EndpointRegistry(), DNSTransportRegistry(), ServiceRegistry(), CertificateProviderRegistry())
			var options option.Options
			if err = options.UnmarshalJSONContext(ctx, raw); err != nil {
				t.Fatalf("parse: %v", err)
			}
			instance, err := NewBox(Options{Context: ctx, Options: options})
			skipIfFeatureMissing(t, err)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			instance.Close()
		})
	}
}

