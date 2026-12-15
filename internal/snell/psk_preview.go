package snell

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"sort"
	"strconv"
)

const pskDomain = "xboard-snell/psk/v1:"
const MaxPSKPreviewUsers = 2000

var derivationKeyPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// IndependentPSK derives a 256-bit PSK using a separate, randomly generated
// per-node 32-byte secret. The derivation key is not a shared wire PSK and
// must never appear in subscriptions, logs, or client config. UUID changes
// rotate that user's credential; rotating the derivation key rotates all.
func IndependentPSK(nodeID, userID int64, uuid, derivationKey string) (string,error) {
	if nodeID <= 0 || userID <= 0 || !uuidPattern.MatchString(uuid) || !derivationKeyPattern.MatchString(derivationKey) {
		return "",errors.New("snell: invalid PSK derivation parameters")
	}
	secret,err := hex.DecodeString(derivationKey)
	if err != nil { return "",errors.New("snell: invalid derivation key") }
	mac := hmac.New(sha256.New,secret)
	_,_ = mac.Write([]byte(pskDomain+strconv.FormatInt(nodeID,10)+":"+strconv.FormatInt(userID,10)+":"+uuid))
	return hex.EncodeToString(mac.Sum(nil)),nil
}

type PSKConfig struct {
	NodeID int64
	Port int
	Version int
	DerivationKey string
	Mode string
	Obfs string
}

type PSKInboundUser struct {
	Name string `json:"name"`
	PSK string `json:"psk"`
}

type PSKInbound struct {
	Type string `json:"type"`
	Tag string `json:"tag"`
	Listen string `json:"listen"`
	ListenPort int `json:"listen_port"`
	Version int `json:"version"`
	MultiUserAuthentication string `json:"multi_user_authentication"`
	RequireUsers bool `json:"require_users"`
	Mode string `json:"mode,omitempty"`
	Obfs string `json:"obfs,omitempty"`
	Users []PSKInboundUser `json:"users"`
	ShadowTLS *ShadowTLSWire `json:"shadowtls_preview,omitempty"`
}

func validManagedObfs(version int, obfs string) bool {
	return obfs == "" || obfs == "http" && (version == 4 || version == 5)
}

// BuildPSKPreview accepts only an already authorized local/test snapshot.
// No network access, entitlement polling, or billing occurs here.
func BuildPSKPreview(c PSKConfig,users []User)(PSKInbound,error) {
	if c.NodeID <= 0 || c.Port < 1 || c.Port > 65535 || !derivationKeyPattern.MatchString(c.DerivationKey) ||
		(c.Version != 4 && c.Version != 5 && c.Version != 6) || !validManagedObfs(c.Version,c.Obfs) || len(users) == 0 || len(users)>MaxPSKPreviewUsers {
		return PSKInbound{},errors.New("snell: invalid or empty PSK preview configuration")
	}
	if c.Version != 6 {
		if c.Mode != "" && c.Mode != "default" { return PSKInbound{},errors.New("snell: mode only supported for v6") }
		c.Mode = ""
	} else {
		if c.Mode == "" { c.Mode = "default" }
		if c.Mode != "default" && c.Mode != "unshaped" { return PSKInbound{},errors.New("snell: invalid or unsafe mode") }
	}
	ordered := append([]User(nil),users...)
	sort.Slice(ordered,func(i,j int)bool{return ordered[i].ID<ordered[j].ID})
	out:=PSKInbound{
		Type:"snell",Tag:"snell-"+strconv.FormatInt(c.NodeID,10),
		Listen:"127.0.0.1",ListenPort:c.Port,Version:c.Version,
		MultiUserAuthentication:"psk",RequireUsers:true,Mode:c.Mode,Obfs:c.Obfs,
		Users:make([]PSKInboundUser,0,len(ordered)),
	}
	ids:=map[int64]bool{}
	uuids:=map[string]bool{}
	keys:=map[string]bool{}
	for _,u:=range ordered {
		if ids[u.ID]||uuids[u.UUID] { return PSKInbound{},errors.New("snell: duplicate user identity") }
		key,err:=IndependentPSK(c.NodeID,u.ID,u.UUID,c.DerivationKey)
		if err!=nil { return PSKInbound{},err }
		if keys[key] { return PSKInbound{},errors.New("snell: duplicate derived credential") }
		ids[u.ID],uuids[u.UUID],keys[key]=true,true,true
		out.Users=append(out.Users,PSKInboundUser{Name:u.UUID,PSK:key})
	}
	return out,nil
}
