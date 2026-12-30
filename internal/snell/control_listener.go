package snell

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

const MaxRetiredListeners = 64

// RetiredListener is a server-bound, short-lived request to prove that a
// retired Snell port is no longer owned by a local TCP or UDP socket. The
// challenge is opaque and must be returned unchanged.
type RetiredListener struct {
	RequireDrained bool   `json:"require_drained,omitempty"`
	ExpectedUnused bool   `json:"expected_unused,omitempty"`
	Drained        bool   `json:"drained,omitempty"`
	NodeID         int64  `json:"node_id"`
	Port           int    `json:"port"`
	Revision       int64  `json:"revision"`
	Challenge      string `json:"challenge"`
}

type machineListenerInventoryReply struct {
	TLSDirective      json.RawMessage `json:"managed_tls,omitempty"`
	LeaseSeconds      *int            `json:"lease_seconds,omitempty"`
	ScopeID           int64           `json:"scope_id"`
	Kind              string          `json:"kind"`
	NativeMachineID   int64           `json:"native_machine_id"`
	Nodes             []int64         `json:"nodes"`
	TransportContract int             `json:"transport_contract,omitempty"`
	NetworkContract   int             `json:"network_contract,omitempty"`
	RetiredListeners  json.RawMessage `json:"retired_listeners,omitempty"`
}

// MachineInventoryWithListenerEvidence opts the supervisor into retired
// listener challenges. MachineInventory deliberately retains its legacy wire
// contract for xbctl and other callers.
func (c *ControlClient) MachineInventoryWithListenerEvidence(ctx context.Context, machineID int64, stopped []RetiredListener) ([]int64, []RetiredListener, error) {
	return c.MachineInventoryWithFaults(ctx, machineID, stopped, nil)
}

// RuntimeBuild identifies the independently built candidate reported by Machine.
type RuntimeBuild struct {
	Tag  string `json:"tag"`
	Node string `json:"node"`
	Core string `json:"core"`
}

func (c *ControlClient) WithRuntimeBuild(v RuntimeBuild) *ControlClient {
	clone := *c
	clone.runtimeBuild = &v
	return &clone
}

// MachineFault carries no raw child error, credentials or accounting data.
type MachineFault struct {
	NodeID int64  `json:"node_id"`
	Reason string `json:"reason"`
}

func (c *ControlClient) MachineInventoryWithFaults(ctx context.Context, machineID int64, stopped []RetiredListener, faults []MachineFault) ([]int64, []RetiredListener, error) {
	return c.InventoryWithLease(ctx, machineID, stopped, faults, nil)
}

func (c *ControlClient) InventoryWithLease(ctx context.Context, machineID int64, stopped []RetiredListener, faults []MachineFault, lease *MachineInventoryLease) ([]int64, []RetiredListener, error) {
	start := time.Now()
	negotiate := 0
	if lease != nil {
		negotiate = 1
	}
	if c.nodeID != 0 || machineID <= 0 {
		return nil, nil, errors.New("snell: invalid machine inventory client")
	}
	request := struct {
		TLSReport        *ManagedTLSReport `json:"managed_tls,omitempty"`
		Lease            int               `json:"inventory_lease,omitempty"`
		ShadowLab        *ShadowTLSLab     `json:"shadowtls_lab,omitempty"`
		NetworkContract  int               `json:"network_contract,omitempty"`
		NetworkShadow    *ShadowTLSNetwork `json:"network_shadowtls,omitempty"`
		ListenerProbe    int               `json:"listener_probe"`
		Build            *RuntimeBuild     `json:"runtime_build,omitempty"`
		Faults           []MachineFault    `json:"settlement_faults,omitempty"`
		StoppedListeners []RetiredListener `json:"stopped_listeners,omitempty"`
	}{c.tlsReport, negotiate, c.shadowLab, c.NetworkContract(), c.networkShadow, 1, c.runtimeBuild, faults, validStoppedListeners(stopped)}
	var reply machineListenerInventoryReply
	if e := c.post(ctx, "inventory", request, &reply); e != nil {
		return nil, nil, e
	}
	nodes, e := c.validateListenerMachineInventory(machineID, reply)
	if e != nil {
		return nil, nil, e
	}
	if lease != nil {
		var next MachineInventoryLease
		if reply.LeaseSeconds != nil {
			sec := *reply.LeaseSeconds
			next = MachineInventoryLease{Nodes: nodes, ReceivedAt: time.Now(), ValidUntil: start.Add(time.Duration(sec) * time.Second)}
			if sec < 1 || sec > 60 || !next.Valid(time.Now()) {
				return nil, nil, errors.New("invalid machine lease")
			}
		}
		if c.tlsReport != nil && next.Valid(time.Now()) {
			next.TLSDirective = reply.TLSDirective
		}
		*lease = next
	}
	retired, ok := decodeRetiredListeners(reply.RetiredListeners)
	if !ok {
		return nodes, nil, nil
	}
	return nodes, retired, nil
}

func (c *ControlClient) validateListenerMachineInventory(machineID int64, reply machineListenerInventoryReply) ([]int64, error) {
	if reply.TransportContract != c.TransportContract() {
		return nil, errors.New("snell: invalid inventory transport contract")
	}
	if reply.NetworkContract != c.NetworkContract() {
		return nil, errors.New("snell: invalid inventory network contract")
	}
	if reply.ScopeID != c.scopeID || reply.Kind != "machine" || reply.NativeMachineID != machineID || reply.Nodes == nil || len(reply.Nodes) > MaxMachineNodes {
		return nil, errors.New("snell: invalid managed machine inventory")
	}
	var last int64
	for _, id := range reply.Nodes {
		if id <= last {
			return nil, errors.New("snell: invalid machine node order or identity")
		}
		last = id
	}
	return reply.Nodes, nil
}

func validStoppedListeners(in []RetiredListener) []RetiredListener {
	if len(in) == 0 || len(in) > MaxRetiredListeners {
		return nil
	}
	seen := make(map[int64]bool, len(in))
	out := make([]RetiredListener, 0, len(in))
	for _, v := range in {
		if !validRetiredListener(v) || seen[v.NodeID] {
			return nil
		}
		seen[v.NodeID] = true
		out = append(out, v)
	}
	return out
}

func decodeRetiredListeners(raw json.RawMessage) ([]RetiredListener, bool) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, true
	}
	var retired []RetiredListener
	if json.Unmarshal(raw, &retired) != nil || retired == nil || len(retired) > MaxRetiredListeners {
		return nil, false
	}
	seen := make(map[int64]bool, len(retired))
	for _, v := range retired {
		if !validRetiredListener(v) || seen[v.NodeID] {
			return nil, false
		}
		seen[v.NodeID] = true
	}
	return retired, true
}

func validRetiredListener(v RetiredListener) bool {
	return (!v.ExpectedUnused || v.RequireDrained) && (!v.Drained || v.RequireDrained) && v.NodeID > 0 && v.Port > 0 && v.Port <= 65535 && v.Revision > 0 && controlTokenPattern.MatchString(v.Challenge)
}
