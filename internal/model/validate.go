package model

import (
	"fmt"
	"strings"

	"github.com/cedar2025/xboard-node/internal/config"
)

func ValidateNodeSpec(n *NodeSpec, kcfg config.KernelConfig) error {
	if n == nil {
		return nil
	}

	effectiveKernelType := strings.TrimSpace(kcfg.Type)
	if effectiveKernelType == "" {
		effectiveKernelType = strings.TrimSpace(n.KernelType)
	}
	kernelType, err := normalizeKernelType(effectiveKernelType)
	if err != nil {
		return fmt.Errorf("normalize kernel type: %w", err)
	}

	additionalOutboundSources, err := collectAdditionalOutboundTagSources(kcfg.CustomConfig, kcfg.CustomOutbound)
	if err != nil {
		return fmt.Errorf("collect additional outbound tags: %w", err)
	}
	if err := validateOutboundTagCollisions(n.CustomOutbounds, additionalOutboundSources); err != nil {
		return fmt.Errorf("validate outbound tags: %w", err)
	}
	additionalTags := additionalTagNames(additionalOutboundSources)
	availableTags := buildAvailableOutboundTags(n.CustomOutbounds, additionalTags)
	if err := ValidateCustomOutboundsForKernel(n.CustomOutbounds, kernelType, additionalTags); err != nil {
		return fmt.Errorf("validate custom outbounds: %w", err)
	}
	if err := ValidateCustomRouteRules(n.CustomRouteRules, kernelType, availableTags); err != nil {
		return fmt.Errorf("validate custom route rules: %w", err)
	}
	if err := validateTransportKernel(n.Network, kernelType); err != nil {
		return err
	}
	return nil
}

// singboxUnsupportedTransports lists transport types that sing-box does not support.
var singboxUnsupportedTransports = map[string]bool{
	"xhttp":     true,
	"splithttp": true,
}

var singboxRequiredProtocols = map[string]bool{
	"hysteria":  true,
	"hysteria2": true,
	"tuic":      true,
	"naive":     true,
	"socks":     true,
	"http":      true,
	"anytls":    true,
	"mieru":     true,
}

var sharedKernelProtocols = map[string]bool{
	"vmess":       true,
	"vless":       true,
	"trojan":      true,
	"shadowsocks": true,
}

func validateTransportKernel(network, kernelType string) error {
	net := strings.ToLower(strings.TrimSpace(network))
	if kernelType == "singbox" && singboxUnsupportedTransports[net] {
		return fmt.Errorf("transport %q is not supported by sing-box kernel; use xray kernel instead", net)
	}
	return nil
}

// ResolveKernelForTransport returns the kernel type required by the given
// transport. If the configured kernel cannot handle the transport, it returns
// the kernel that can. Otherwise it returns configuredKernel unchanged.
// This is used in machine mode to auto-switch kernel per node.
func ResolveKernelForTransport(network, configuredKernel string) string {
	net := strings.ToLower(strings.TrimSpace(network))
	if configuredKernel == "singbox" && singboxUnsupportedTransports[net] {
		return "xray"
	}
	return configuredKernel
}

// ResolveMachineKernel selects the kernel for a machine-managed node. Auto
// mode follows hard protocol/feature requirements first, then preferences,
// then the machine's configured default. Explicit modes never silently fall
// back to a different kernel.
func ResolveMachineKernel(spec *NodeSpec, mode, configuredKernel string) (string, error) {
	if spec == nil {
		return "", fmt.Errorf("node spec is nil")
	}

	normalizedMode := strings.ToLower(strings.TrimSpace(mode))
	if normalizedMode == "" {
		normalizedMode = "auto"
	}
	if normalizedMode != "auto" && normalizedMode != "singbox" && normalizedMode != "xray" {
		return "", fmt.Errorf("unsupported kernel mode %q", mode)
	}

	defaultKernel, err := normalizeKernelType(configuredKernel)
	if err != nil {
		return "", fmt.Errorf("normalize configured kernel: %w", err)
	}

	protocol := strings.ToLower(strings.TrimSpace(spec.Protocol))
	required := ""
	preferred := ""
	switch {
	case protocol == "hysteria":
		// Machine auto mode keeps Hysteria on sing-box. Xray's implementation
		// only supports Hysteria v2, so that is the sole valid forced exception.
		if normalizedMode == "auto" {
			required = "singbox"
		} else if normalizedMode == "xray" && spec.Version != 2 {
			return "", fmt.Errorf("kernel mode %q only supports hysteria version 2", normalizedMode)
		}
	case singboxRequiredProtocols[protocol]:
		required = "singbox"
	case sharedKernelProtocols[protocol]:
		network := strings.ToLower(strings.TrimSpace(spec.Network))
		if singboxUnsupportedTransports[network] {
			required = "xray"
		}
		if protocol == "vless" {
			decryption := strings.ToLower(strings.TrimSpace(spec.Decryption))
			if decryption != "" && decryption != "none" {
				required = "xray"
			} else if required == "" && (spec.TLS == 2 || strings.Contains(strings.ToLower(spec.Flow), "vision")) {
				preferred = "xray"
			}
		}
	default:
		return "", fmt.Errorf("protocol %q is not supported by an available kernel", protocol)
	}

	if normalizedMode != "auto" {
		if required != "" && normalizedMode != required {
			return "", fmt.Errorf("kernel mode %q is incompatible with protocol %q requirements (requires %s)", normalizedMode, protocol, required)
		}
		return normalizedMode, nil
	}
	if required != "" {
		return required, nil
	}
	if preferred != "" {
		return preferred, nil
	}
	return defaultKernel, nil
}

func normalizeKernelType(value string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "singbox", "sing-box":
		return "singbox", nil
	case "xray":
		return "xray", nil
	default:
		return "", fmt.Errorf("unsupported kernel type %q", value)
	}
}

func buildAvailableOutboundTags(structured []OutboundConfig, rawTags []string) map[string]struct{} {
	available := map[string]struct{}{
		"direct": {},
		"block":  {},
	}
	for _, outbound := range structured {
		tag := strings.ToLower(strings.TrimSpace(outbound.Tag))
		if tag != "" {
			available[tag] = struct{}{}
		}
	}
	for _, tag := range rawTags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag != "" {
			available[tag] = struct{}{}
		}
	}
	return available
}
