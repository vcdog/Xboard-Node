// Package snell contains the managed Snell UserKey preview contract.
// It has no network side effects and is deliberately not registered as a
// runtime kernel until the pinned cedar fork, hot updates, and accounting
// are verified end to end.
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

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var pskPattern = regexp.MustCompile(`^[a-zA-Z0-9]{32,64}$`)

const keyDomain = "xboard-snell/userkey/v1:"

// UserKey derives a node-scoped key from the Xboard user's existing UUID.
// The UUID is a secret credential, not a public identifier. Never expose it
// in the generated subscription or log it. A changed UUID rotates the key.
// The shared node PSK is deliberately NOT the HMAC secret.
func UserKey(nodeID int64, uuid string) (string, error) {
	if nodeID <= 0 || !uuidPattern.MatchString(uuid) {
		return "", errors.New("snell: invalid node or user identity")
	}
	mac := hmac.New(sha256.New, []byte(uuid))
	_, _ = mac.Write([]byte(keyDomain + strconv.FormatInt(nodeID, 10)))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

type User struct {
	ID   int64
	UUID string
}

type Config struct {
	NodeID    int64
	Port      int
	Version   int
	ServerPSK string
	Mode      string
}

type InboundUser struct {
	// Name is internal metadata for the existing ConnTracker UUID map.
	// Never return this structure from a public subscription API.
	Name    string `json:"name"`
	UserKey string `json:"userkey"`
}

type Inbound struct {
	Type         string        `json:"type"`
	Tag          string        `json:"tag"`
	Listen       string        `json:"listen"`
	ListenPort   int           `json:"listen_port"`
	Version      int           `json:"version"`
	PSK          string        `json:"psk"`
	RequireUsers bool          `json:"require_users"`
	Mode         string        `json:"mode,omitempty"`
	Users        []InboundUser `json:"users"`
}

// BuildPreview creates one loopback-only inbound per logical node. The user
// set is assumed to be an already filtered Xboard snapshot. An empty set must
// fail closed; the caller must stop/disable its managed listener. No fallback
// to shared PSK is permitted. It does not start a listener or enforce limits.
func BuildPreview(c Config, users []User) (Inbound, error) {
	if c.NodeID <= 0 || c.Port < 1 || c.Port > 65535 || !pskPattern.MatchString(c.ServerPSK) {
		return Inbound{}, errors.New("snell: invalid node ID, port or server PSK")
	}
	if c.Version != 5 && c.Version != 6 {
		return Inbound{}, errors.New("snell: unsupported preview version")
	}
	if c.Version == 5 {
		if c.Mode != "" && c.Mode != "default" {
			return Inbound{}, errors.New("snell: mode is only configurable for v6")
		}
		c.Mode = ""
	} else {
		if c.Mode == "" {
			c.Mode = "default"
		}
		if c.Mode != "default" && c.Mode != "unshaped" {
			return Inbound{}, errors.New("snell: unsupported or unsafe mode")
		}
	}
	if len(users) == 0 {
		return Inbound{}, errors.New("snell: no authorized users; listener must remain disabled")
	}
	ordered := append([]User(nil), users...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].ID < ordered[j].ID })
	seenIDs := make(map[int64]bool, len(ordered))
	seenUUIDs := make(map[string]bool, len(ordered))
	out := Inbound{
		Type: "snell", Tag: "snell-" + strconv.FormatInt(c.NodeID, 10),
		Listen: "127.0.0.1", ListenPort: c.Port, Version: c.Version,
		PSK: c.ServerPSK, RequireUsers: true, Mode: c.Mode,
		Users: make([]InboundUser, 0, len(ordered)),
	}
	for _, u := range ordered {
		if u.ID <= 0 || seenIDs[u.ID] || seenUUIDs[u.UUID] {
			return Inbound{}, errors.New("snell: invalid or duplicate user identity")
		}
		key, err := UserKey(c.NodeID, u.UUID)
		if err != nil {
			return Inbound{}, err
		}
		if key == c.ServerPSK {
			return Inbound{}, errors.New("snell: user key conflicts with server PSK")
		}
		seenIDs[u.ID], seenUUIDs[u.UUID] = true, true
		out.Users = append(out.Users, InboundUser{Name: u.UUID, UserKey: key})
	}
	return out, nil
}
