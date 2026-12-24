//go:build xboard_snell_preview

package singbox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"

	"github.com/cedar2025/xboard-node/internal/kernel"
	"github.com/cedar2025/xboard-node/internal/model"
	snellcfg "github.com/cedar2025/xboard-node/internal/snell"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
)

func snellPreviewConfig(n *model.NodeSpec, users []model.UserSpec) (snellcfg.PSKInbound, error) {
	if n == nil || n.Protocol != "snell" || n.SnellPreview == nil ||
		n.TLS != 0 || n.SnellPreview.ServerPSK != "" {
		return snellcfg.PSKInbound{}, errors.New("snell: local loopback preview only")
	}
	if n.SnellPreview.NetworkMode {
		if !snellcfg.ValidNetworkListenIP(n.ListenIP)||n.SnellPreview.Ingress!=nil||(n.SnellPreview.ShadowTLS!=nil&&!n.SnellPreview.ShadowTLS.Network)||n.SnellPreview.QuotaReservation{return snellcfg.PSKInbound{},errors.New("snell: invalid managed network listener")}
	}else if n.SnellPreview.Ingress==nil {
		if n.ListenIP!=""&&n.ListenIP!="127.0.0.1"{return snellcfg.PSKInbound{},errors.New("snell: local loopback preview only")}
	}else{
		p:=n.SnellPreview.Ingress
		if (snellcfg.IngressConfig{ListenIP:p.ListenIP,SourceIP:p.SourceIP,TargetPort:p.TargetPort}).Validate()!=nil||
			n.ListenIP!=p.ListenIP||n.SnellPreview.EnableUDP||n.SnellPreview.QuotaReservation||p.TargetPort==n.ServerPort{
			return snellcfg.PSKInbound{},errors.New("snell: invalid restricted private ingress")
		}
	}
	if n.SnellPreview.Obfs!=""&&n.SnellPreview.EnableUDP&&!n.SnellPreview.NetworkMode {return snellcfg.PSKInbound{},errors.New("snell: managed HTTP obfs is TCP-only")}
	if p:=n.SnellPreview.ShadowTLS;p!=nil{
		if n.Version==4||n.SnellPreview.Obfs!="" {return snellcfg.PSKInbound{},errors.New("snell: incompatible ShadowTLS transport")}
		c:=snellcfg.ShadowTLSConfig{Password:p.Password,HandshakePort:p.HandshakePort,TargetPort:p.TargetPort,Network:p.Network,SNI:p.SNI}
		if c.ValidateNode(n.ServerPort,n.SnellPreview.DerivationKey)!=nil||n.SnellPreview.Ingress!=nil||n.SnellPreview.EnableUDP||
			n.SnellPreview.QuotaReservation||p.Network!=n.SnellPreview.NetworkMode||(!p.Network&&n.ListenIP!="127.0.0.1"){return snellcfg.PSKInbound{},errors.New("snell: invalid restricted ShadowTLS preview")}
	}
	list := make([]snellcfg.User, len(users))
	for i,u := range users { list[i] = snellcfg.User{ID:int64(u.ID), UUID:u.UUID} }
	in,err:=snellcfg.BuildPSKPreview(snellcfg.PSKConfig{
		NodeID:n.SnellPreview.NodeID, Port:n.ServerPort, Version:n.Version,
		DerivationKey:n.SnellPreview.DerivationKey, Mode:n.SnellPreview.Mode, Obfs:n.SnellPreview.Obfs,
	}, list)
	if err!=nil{return snellcfg.PSKInbound{},err}
	if n.SnellPreview.NetworkMode{in.Listen=n.ListenIP}
	if n.SnellPreview.Ingress!=nil{in.Listen=n.SnellPreview.Ingress.ListenIP}
	if p:=n.SnellPreview.ShadowTLS;p!=nil{
		in.ShadowTLS=&snellcfg.ShadowTLSWire{Password:p.Password,HandshakePort:p.HandshakePort,NetworkMode:p.Network}
		if p.Network && p.HandshakePort==443 {in.ShadowTLS.HandshakeServer=p.SNI}
	}
	// Preserve real UID/UUID for independent PSK derivation, but use a
	// distinct internal authenticated name per grant counter slot.
	aliases:=map[string]string{}
	slots:=map[int]bool{}
	for _,u:=range users{
		if n.SnellPreview.QuotaReservation{
			if u.SnellQuotaRawLimit<=0||u.SnellAccountingSlot<=0||u.SnellQuotaBaseUsed<0||u.SnellQuotaBaseUsed>u.SnellQuotaRawLimit{return snellcfg.PSKInbound{},errors.New("snell: quota mode requires a bounded accounting slot")}
		}else if u.SnellQuotaRawLimit!=0||u.SnellQuotaBaseUsed!=0{return snellcfg.PSKInbound{},errors.New("snell: unexpected quota limit")}
		if u.SnellAuthName==""&&u.SnellAccountingSlot==0{continue}
		if u.SnellAccountingSlot<=0||u.SnellAuthName!="billing-slot-"+strconv.Itoa(u.SnellAccountingSlot)||slots[u.SnellAccountingSlot]{
			return snellcfg.PSKInbound{},errors.New("snell: invalid billing counter slot")
		}
		aliases[u.UUID]=u.SnellAuthName;slots[u.SnellAccountingSlot]=true
	}
	if len(aliases)!=0&&len(aliases)!=len(users){return snellcfg.PSKInbound{},errors.New("snell: mixed accounting identities")}
	for i:=range in.Users{if alias,ok:=aliases[in.Users[i].Name];ok{in.Users[i].Name=alias}}
	return in,nil
}

func (s *SingBox) startSnellPreviewLocked(n *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	if s.box != nil { return errors.New("snell: preview must start on a stopped instance") }
	// A closed, local-only fixture; panel dispatch and custom routing are
	// not enabled yet. Do not merge arbitrary custom inbounds.
	if s.cfg.CustomConfig != "" || len(s.cfg.CustomOutbound) != 0 || len(s.cfg.CustomRoute) != 0 ||
		len(n.CustomOutbounds) != 0 || len(n.CustomRoutes) != 0 || len(n.CustomRouteRules) != 0 || len(n.Routes) != 0 {
		return errors.New("snell: custom routing is not enabled in preview")
	}
	in,err := snellPreviewConfig(n,users)
	if err != nil { return err }
	cfg := M{"log":M{"level":"error"}, "inbounds":[]snellcfg.PSKInbound{in},
		"outbounds":[]M{{"type":"direct","tag":"direct"}},
		"route":M{"final":"direct"}}
	if n.SnellPreview.NetworkMode{
		// Resolve before filtering; host egress policy is also required.
		cfg["route"]=M{"final":"direct","rules":[]M{
			{"inbound":in.Tag,"action":"resolve"},
			{"inbound":in.Tag,"ip_is_private":true,"action":"reject"},
			{"inbound":in.Tag,"ip_cidr":[]string{"0.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","224.0.0.0/4","240.0.0.0/4","::/128","::1/128","::ffff:0:0/96","fc00::/7","fe80::/10","ff00::/8"},"action":"reject"},
		}}
	}
	if p:=n.SnellPreview.Ingress;p!=nil{
		// Only the explicitly configured private source may reach a
		// disposable local TCP echo target. No generic egress, DNS,
		// UDP, public wildcard listener or routing override from panel.
		cfg["route"]=M{"final":"direct","rules":[]M{
			{"inbound":in.Tag,"network":"tcp","source_ip_cidr":p.SourceIP+"/32","ip_cidr":"127.0.0.1/32",
				"port":p.TargetPort,"action":"route","outbound":"direct","override_address":"127.0.0.1","override_port":p.TargetPort},
			{"inbound":in.Tag,"action":"reject"},
		}}
	}
	if p:=n.SnellPreview.ShadowTLS;p!=nil&&!p.Network{
		// Outer handshake is an operator-owned local TLS fixture. Only
		// successfully inner-authenticated TCP can reach the local echo
		// destination via the normal tracker, never arbitrary egress.
		cfg["route"]=M{"final":"direct","rules":[]M{
			{"inbound":in.Tag,"network":"tcp","ip_cidr":"127.0.0.1/32","port":p.TargetPort,
				"action":"route","outbound":"direct","override_address":"127.0.0.1","override_port":p.TargetPort},
			{"inbound":in.Tag,"action":"reject"},
		}}
	}
	data,err := json.Marshal(cfg)
	if err != nil { return err }
	ctx,cancel := context.WithCancel(context.Background())
	ctx = include.Context(ctx)
	opts,err := singJSON.UnmarshalExtendedContext[option.Options](ctx,data)
	if err != nil { cancel(); return errors.New("snell: failed to parse preview config") }
	instance,err := box.New(box.Options{Context:ctx,Options:opts})
	if err != nil { cancel(); return fmt.Errorf("create snell preview: %w",err) }
	ct := NewConnTracker(0)
	ct.snellUDPEnabled.Store(n.SnellPreview.EnableUDP)
	ct.snellUDPPublicOnly = n.SnellPreview.NetworkMode
	ct.snellQuotaRequired.Store(n.SnellPreview.QuotaReservation)
	if err=ct.installSnellQuotaUsers(users);err!=nil{_ = instance.Close();cancel();return err}
	ct.SetUserMap(buildSnellUserMap(users))
	if s.speedLimitFunc != nil { ct.SetSpeedLimitFunc(s.speedLimitFunc) }
	if s.deviceLimitFunc != nil { ct.SetDeviceLimitFunc(s.deviceLimitFunc) }
	// Mandatory: install the tracker before opening the listener.
	instance.Router().AppendTracker(ct)
	if err = instance.Start(); err != nil {
		_ = instance.Close()
		cancel()
		return fmt.Errorf("start snell preview: %w",err)
	}
	nc := *n
	spec := *n.SnellPreview
	if spec.ShadowTLS!=nil{copy:=*spec.ShadowTLS;spec.ShadowTLS=&copy}
	nc.SnellPreview = &spec
	s.box,s.ctx,s.cancel = instance,ctx,cancel
	s.users = append([]model.UserSpec(nil),users...)
	s.nodeConfig,s.tls = &nc,tls
	s.connTracker,s.trackerRegistered = ct,true
	return nil
}

func (s *SingBox) reloadSnellPreviewLocked(n *model.NodeSpec, users []model.UserSpec, tls kernel.TLSCert) error {
	if s.box == nil || s.nodeConfig == nil || s.nodeConfig.Protocol != "snell" ||
		!reflect.DeepEqual(s.nodeConfig,n) || !reflect.DeepEqual(s.tls,tls) {
		return errors.New("snell: config change requires planned restart; only user updates supported")
	}
	if err := s.updateSnellPreviewLocked(users); err != nil { return err }
	s.users = append([]model.UserSpec(nil),users...)
	return nil
}

func (s *SingBox) snellPreviewInboundLocked() (adapter.Inbound,error) {
	if s.box == nil || s.nodeConfig == nil || s.nodeConfig.SnellPreview == nil {
		return nil,errors.New("snell: preview not running")
	}
	in,ok := s.box.Inbound().Get("snell-"+strconv.FormatInt(s.nodeConfig.SnellPreview.NodeID,10))
	if !ok || in.Type() != "snell" { return nil,errors.New("snell: managed inbound missing") }
	return in,nil
}

func (s *SingBox) updateSnellPreviewLocked(users []model.UserSpec) error {
	in,err := s.snellPreviewInboundLocked()
	if err != nil { return err }
	updater,ok := in.(adapter.UpdatableInbound[option.SnellUser])
	if !ok || s.connTracker == nil { return errors.New("snell: missing user updater or tracker") }
	next := make([]option.SnellUser,0,len(users))
	if len(users) != 0 {
		cfg,err := snellPreviewConfig(s.nodeConfig,users)
		if err != nil { return err }
		for _,u := range cfg.Users { next = append(next,option.SnellUser{Name:u.Name,PSK:u.PSK}) }
	}
	oldMap,newMap := buildSnellUserMap(s.users),buildSnellUserMap(users)
	union := make(map[string]int,len(oldMap)+len(newMap))
	for uuid,id := range oldMap { union[uuid] = id }
	for uuid,id := range newMap {
		if old,ok := union[uuid]; ok && old != id { return errors.New("snell: UUID reassigned to different user ID") }
		union[uuid] = id
	}
	// New users must have accounting entries before authentication is
	// published. Retain old counters while removed transports drain.
	if err:=s.connTracker.installSnellQuotaUsers(users);err!=nil{return err}
	s.connTracker.SetUserMap(union)
	if err := updater.UpdateUsers(next); err != nil {
		s.connTracker.SetUserMap(oldMap)
		return err
	}
	s.connTracker.SetUserMap(newMap)
	return nil
}

func (s *SingBox) closeSnellPreviewUserLocked(uuid string) error {
	in,err := s.snellPreviewInboundLocked()
	if err != nil { return err }
	closer,ok := in.(interface{ CloseUserTransports(string) int })
	if !ok { return errors.New("snell: physical transport close unavailable") }
	for _,u:=range s.users{if u.UUID==uuid&&u.SnellAuthName!=""{uuid=u.SnellAuthName;break}}
	closer.CloseUserTransports(uuid)
	return nil
}

func buildSnellUserMap(users []model.UserSpec)map[string]int{
 m:=make(map[string]int,len(users))
 for _,u:=range users{
  if u.SnellAccountingSlot>0&&u.SnellAuthName!=""{m[u.SnellAuthName]=u.SnellAccountingSlot}else{m[u.UUID]=u.ID}
 }
 return m
}
