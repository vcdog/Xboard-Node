package snell

import (
	"errors"
	"time"
)

// Entitlement is an isolated snapshot fixture for the future authenticated
// panel control plane. Byte counts are already in the panel's billed units.
// Match cedar ServerService::getAvailableUsers: expiry at or after the
// current Unix second or explicitly lifetime (SQL NULL), not banned,
// and upload+download strictly less than billed quota.
type Entitlement struct {
	User User
	ExpiresAt time.Time
	Lifetime bool // explicit normalization of SQL NULL expired_at
	QuotaBytes int64
	UploadBytes int64
	DownloadBytes int64
	Banned bool
	SpeedLimit int
	DeviceLimit int
}

// EligibleEntitlements validates the whole snapshot before applying it.
// Overflow-safe quota check; no negative or duplicate identities/counters.
func EligibleEntitlements(now time.Time, rows []Entitlement) ([]Entitlement,error) {
	if now.IsZero(){return nil,errors.New("snell: invalid entitlement clock")}
	out:=make([]Entitlement,0,len(rows))
	ids:=map[int64]bool{}
	uuids:=map[string]bool{}
	for _,r:=range rows{
		if r.User.ID<=0||!uuidPattern.MatchString(r.User.UUID)||ids[r.User.ID]||uuids[r.User.UUID]||
			r.QuotaBytes<0||r.UploadBytes<0||r.DownloadBytes<0||r.SpeedLimit<0||r.DeviceLimit<0||
			r.Lifetime!=r.ExpiresAt.IsZero(){
			return nil,errors.New("snell: invalid entitlement snapshot")
		}
		ids[r.User.ID],uuids[r.User.UUID]=true,true
		if r.Banned||(!r.Lifetime&&r.ExpiresAt.Unix()<now.Unix())||r.UploadBytes>=r.QuotaBytes||r.DownloadBytes>=r.QuotaBytes-r.UploadBytes{continue}
		out=append(out,r)
	}
	return out,nil
}
