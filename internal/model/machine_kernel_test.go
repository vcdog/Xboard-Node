package model

import "testing"

func TestResolveMachineKernel(t *testing.T) {
	tests := []struct {
		name        string
		spec        NodeSpec
		mode        string
		defaultType string
		want        string
		wantErr     bool
	}{
		{name: "missing mode uses shared default", spec: NodeSpec{Protocol: "vmess"}, defaultType: "singbox", want: "singbox"},
		{name: "shared protocol keeps xray default", spec: NodeSpec{Protocol: "trojan"}, mode: "auto", defaultType: "xray", want: "xray"},
		{name: "reality prefers xray", spec: NodeSpec{Protocol: "vless", TLS: 2}, mode: "auto", defaultType: "singbox", want: "xray"},
		{name: "vision prefers xray", spec: NodeSpec{Protocol: "vless", Flow: "xtls-rprx-vision"}, mode: "auto", defaultType: "singbox", want: "xray"},
		{name: "reality may force singbox", spec: NodeSpec{Protocol: "vless", TLS: 2}, mode: "singbox", defaultType: "xray", want: "singbox"},
		{name: "vless encryption requires xray", spec: NodeSpec{Protocol: "vless", Decryption: "mlkem768x25519plus.native.0rtt"}, mode: "auto", defaultType: "singbox", want: "xray"},
		{name: "vless encryption rejects singbox", spec: NodeSpec{Protocol: "vless", Decryption: "mlkem768x25519plus.native.0rtt"}, mode: "singbox", defaultType: "singbox", wantErr: true},
		{name: "xhttp rejects singbox", spec: NodeSpec{Protocol: "vless", Network: "xhttp"}, mode: "singbox", defaultType: "singbox", wantErr: true},
		{name: "vmess splithttp requires xray", spec: NodeSpec{Protocol: "vmess", Network: "splithttp"}, mode: "auto", defaultType: "singbox", want: "xray"},
		{name: "hysteria auto prefers singbox", spec: NodeSpec{Protocol: "hysteria", Version: 2}, mode: "auto", defaultType: "xray", want: "singbox"},
		{name: "hysteria v2 may force xray", spec: NodeSpec{Protocol: "hysteria", Version: 2}, mode: "xray", defaultType: "singbox", want: "xray"},
		{name: "hysteria v1 rejects xray", spec: NodeSpec{Protocol: "hysteria", Version: 1}, mode: "xray", defaultType: "xray", wantErr: true},
		{name: "singbox only protocol rejects xray", spec: NodeSpec{Protocol: "hysteria2"}, mode: "xray", defaultType: "xray", wantErr: true},
		{name: "invalid mode rejected", spec: NodeSpec{Protocol: "vmess"}, mode: "other", defaultType: "singbox", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ResolveMachineKernel(&tt.spec, tt.mode, tt.defaultType)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ResolveMachineKernel() = %q, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolveMachineKernel() error = %v", err)
			}
			if got != tt.want {
				t.Fatalf("ResolveMachineKernel() = %q, want %q", got, tt.want)
			}
		})
	}
}
