package snell

// RuntimeObservation is a short-lived local diagnostic, never a grant,
// settlement proof or independent network reachability attestation.
type RuntimeObservation struct {
 ScopeID int64 `json:"scope_id"`
 NodeID int64 `json:"node_id"`
 Version int `json:"version"`
 Mode string `json:"mode"`
 // Older observations omit obfs. Only an explicit "none" confirms plain Snell.
 Obfs string `json:"obfs,omitempty"`
 ListenIP string `json:"listen_ip"`
 Port int `json:"port"`
 Users int `json:"authorized_users"`
 Listener bool `json:"kernel_listener_started"`
 AppliedAt int64 `json:"applied_at"`
 ExpiresAt int64 `json:"expires_at"`
 Transport string `json:"transport,omitempty"`
}
func(c *ControlClient) WithRuntimeObserver(fn func(RuntimeObservation))*ControlClient{
 next:=*c;next.runtimeObserver=fn;return &next
}
func(c *ControlClient) ObserveRuntime(v RuntimeObservation){
 if c.runtimeObserver!=nil{c.runtimeObserver(v)}
}
