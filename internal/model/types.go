package model

import "github.com/cedar2025/xboard-node/internal/config"

type NodeSpec struct {
	// SnellPreview is local/test-only; panel JSON must not populate it.
	SnellPreview *SnellPreviewSpec `json:"-"`
	Protocol        string
	ListenIP        string
	ServerPort      int
	Network         string
	NetworkSettings map[string]any
	Routes          []RouteRule

	KernelType       string
	KernelLogLevel   string
	CustomOutbounds  []OutboundConfig
	CustomRoutes     []map[string]any
	CustomRouteRules []CustomRouteRule
	CertConfig       *config.CertConfig
	AutoTLS          bool
	Domain           string

	Cipher    string
	Plugin    string
	PluginOpt string
	ServerKey string

	TLS         int
	Flow        string
	Decryption  string
	TLSSettings map[string]any

	Host       string
	ServerName string

	Version      int
	UpMbps       int
	DownMbps     int
	Obfs         string
	ObfsPassword string

	CongestionControl string
	PaddingScheme     string
	Transport         string
	TrafficPattern    string

	Multiplex           *MultiplexConfig
	AcceptProxyProtocol bool
}

type SnellPreviewSpec struct {
	NodeID int64
	// ServerPSK is retained only to reject old shared-PSK configurations.
	ServerPSK string
	DerivationKey string `json:"-"`
	Mode string
	Obfs string `json:"-"`
	EnableUDP bool `json:"-"` // explicit local M4 test gate
	NetworkMode bool `json:"-"` // explicit local configuration and negotiated panel contract
	QuotaReservation bool `json:"-"` // local M5.3 isolated preview only
	Ingress *SnellIngressPreviewSpec `json:"-"` // explicit private TCP fixture
	ShadowTLS *SnellShadowTLSPreviewSpec `json:"-"` // local R5 fixture only
	TransportGeneration *int64 `json:"-"` // only negotiated R5 capability
}

type SnellShadowTLSPreviewSpec struct {
	Password string `json:"-"`
	HandshakePort int
	TargetPort int
	Network bool
	SNI string
}

type SnellIngressPreviewSpec struct {
	ListenIP string
	SourceIP string
	TargetPort int
}

type OutboundConfig struct {
	Tag      string
	Protocol string
	Settings map[string]any
	ProxyTag string
}

type RouteRule struct {
	ID          int
	Match       []string
	Action      string
	ActionValue string
}

type MultiplexConfig struct {
	Enabled        bool
	Protocol       string
	MaxConnections int
	MinStreams     int
	MaxStreams     int
	Padding        bool
	Brutal         *BrutalConfig
}

type BrutalConfig struct {
	Enabled  bool
	UpMbps   int
	DownMbps int
}

type UserSpec struct {
	ID          int
	UUID        string
	SpeedLimit  int
	DeviceLimit int
	// Internal Snell billing identity; never a public credential or panel user ID.
	SnellAuthName string
	SnellAccountingSlot int
	SnellQuotaRawLimit int64 `json:"-"`
	SnellQuotaBaseUsed int64 `json:"-"`
}

func (n *NodeSpec) GetProxyProtocol() bool {
	if n == nil {
		return false
	}
	if n.AcceptProxyProtocol {
		return true
	}
	if n.NetworkSettings != nil {
		if v, ok := n.NetworkSettings["acceptProxyProtocol"]; ok {
			if b, ok := v.(bool); ok {
				return b
			}
		}
	}
	return false
}

func cloneAnyMap(src map[string]any) map[string]any {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func cloneMapSlice(src []map[string]any) []map[string]any {
	if len(src) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(src))
	for _, item := range src {
		out = append(out, cloneAnyMap(item))
	}
	return out
}

func cloneStringSlice(src []string) []string {
	if len(src) == 0 {
		return nil
	}
	out := make([]string, len(src))
	copy(out, src)
	return out
}
