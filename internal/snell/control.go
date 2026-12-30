package snell

import (
 "bytes"
 "context"
 "crypto/rand"
 "crypto/tls"
 "crypto/x509"
 "encoding/hex"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "net/url"
 "regexp"
 "time"
)

var controlTokenPattern=regexp.MustCompile(`^[a-f0-9]{64}$`)
var reportIDPattern=regexp.MustCompile(`^[a-f0-9]{32}$`)
var ErrControlDenied=errors.New("snell: control explicitly denied authorization")

type ControlClient struct {
 recoveryMachine int64
 continuity bool
 origin string
 token string
 scopeID,nodeID int64
 http *http.Client
 billing bool
 isolate bool
 resetDrain bool
 quotaReservation bool
 quotaInstance string // bound to fsynced accounting generation
 watch watchPreference // advisory WSS invalidation policy
 runtimeWatch chan RuntimeSample // ephemeral, unbuffered, never persisted
 devices bool // native-compatible device observations
 ingressIP string // explicit restricted private single-node preview
 networkListenIP string // local operator consent; never supplied by panel
 networkShadow *ShadowTLSNetwork // fixed operator-selected TLS backend
 shadowLab *ShadowTLSLab // explicit local fixture ports
 runtimeObserver func(RuntimeObservation) // optional, diagnostic only
 tlsReport *ManagedTLSReport
 runtimeBuild *RuntimeBuild // advisory version observation, never authorization
 settlementObserver func(string) // optional allowlisted settlement lifecycle events
}

type SnapshotUser struct {
 ID int64 `json:"id"`
 UUID string `json:"uuid"`
 SpeedLimit int `json:"speed_limit"`
 DeviceLimit int `json:"device_limit"`
 GrantID string `json:"grant_id,omitempty"`
 QuotaRawLimit int64 `json:"quota_raw_limit,omitempty"`
 QuotaBaseUsed int64 `json:"-"`
 AccountingSlot int `json:"-"`
 AuthName string `json:"-"`
}
type Snapshot struct {
 ScopeID int64 `json:"scope_id"`
 NodeID int64 `json:"node_id"`
 Nonce string `json:"nonce"`
 LeaseSeconds int `json:"lease_seconds"`
 Version int `json:"version"`
 Mode string `json:"mode"`
 Obfs string `json:"obfs,omitempty"`
 UDPRelay bool `json:"udp_relay,omitempty"`
 Port int `json:"port"`
 IngressIP string `json:"ingress_ip,omitempty"`
 NetworkContract int `json:"network_contract,omitempty"`
 NetworkSubscriptionReady bool `json:"network_subscription_ready,omitempty"`
 TransportContract int `json:"transport_contract,omitempty"`
 TransportGeneration *int64 `json:"transport_generation,omitempty"`
 ShadowTLS *ShadowTLSOffer `json:"shadowtls,omitempty"`
 ShadowTLSSubscriptionReady bool `json:"shadowtls_subscription_ready,omitempty"`
 DerivationKey string `json:"derivation_key"`
 Users []SnapshotUser `json:"users"`
 DrainTargets *[]DrainTarget `json:"drain_targets,omitempty"`
 QuotaInstance string `json:"quota_instance,omitempty"`
 Deadline time.Time `json:"-"`
 watchDirective watchDirective
}

func NewControlClient(origin,token string,scopeID,nodeID int64)(*ControlClient,error){
 return NewControlClientWithRoots(origin,token,scopeID,nodeID,nil)
}

// Optional explicit trust roots for private staging PKI. Hostname and
// certificate verification remain mandatory, even with custom roots.
func NewControlClientWithRoots(origin,token string,scopeID,nodeID int64,roots *x509.CertPool)(*ControlClient,error){
 u,e:=url.Parse(origin)
 if e!=nil||u.Scheme!="https"||u.Hostname()==""||u.User!=nil||u.RawQuery!=""||u.Fragment!=""||(u.Path!=""&&u.Path!="/")||u.RawPath!=""||!controlTokenPattern.MatchString(token)||scopeID<=0||nodeID<=0{
  return nil,errors.New("snell: invalid HTTPS control configuration")
 }
 transport:=http.DefaultTransport.(*http.Transport).Clone()
 transport.Proxy=nil
 transport.TLSClientConfig=&tls.Config{MinVersion:tls.VersionTLS12}
 if roots!=nil{transport.TLSClientConfig.RootCAs=roots.Clone()}
 return &ControlClient{origin:"https://"+u.Host,token:token,scopeID:scopeID,nodeID:nodeID,http:&http.Client{
  Transport:transport,Timeout:5*time.Second,
  CheckRedirect:func(*http.Request,[]*http.Request)error{return errors.New("snell: control redirects forbidden")},
 }},nil
}

// BillingPreview explicitly opts into the separate UAT settlement contract.
// The original observational client is unchanged.
func(c *ControlClient) BillingPreview()*ControlClient{next:=*c;next.billing=true;return &next}
func(c *ControlClient) IsBillingPreview()bool{return c.billing}
// IsolatedBillingPreview opts in to durable mixed outcomes. The panel must
// explicitly enable the corresponding contract. It is not a production mode.
func(c *ControlClient) IsolatedBillingPreview()*ControlClient{next:=*c;next.billing=true;next.isolate=true;return &next}
func(c *ControlClient) IsIsolationPreview()bool{return c.isolate}
func(c *ControlClient) ResetDrainPreview()*ControlClient{next:=*c;next.billing=true;next.isolate=true;next.resetDrain=true;return &next}
func(c *ControlClient) IsResetDrainPreview()bool{return c.resetDrain}

// Explicit loopback quota preview; the actual instance identity must be
// issued from an opened, fsynced accounting generation before Fetch.
func(c *ControlClient) QuotaReservationPreview()*ControlClient{next:=*c.ResetDrainPreview();next.quotaReservation=true;return &next}
func(c *ControlClient) IsQuotaReservationPreview()bool{return c.quotaReservation}

// WithSettlementObserver attaches an optional diagnostic observer. Events do
// not contain report, grant, user or transport details.
func(c *ControlClient) WithSettlementObserver(fn func(event string))*ControlClient{next:=*c;next.settlementObserver=fn;return &next}

func randomID()(string,error){var b [16]byte;_,e:=rand.Read(b[:]);return hex.EncodeToString(b[:]),e}

func(c *ControlClient) post(ctx context.Context,path string,body,out any)error{
 _,e:=c.postResponse(ctx,path,body,out)
 return e
}

func(c *ControlClient) postResponse(ctx context.Context,path string,body,out any)(http.Header,error){
 data,e:=json.Marshal(body);if e!=nil{return nil,errors.New("snell: encode control request")}
 if len(data)>524288{return nil,errors.New("snell: control request too large")}
 return c.postResponseData(ctx,path,data,out)
}

func(c *ControlClient) postResponseData(ctx context.Context,path string,data []byte,out any)(http.Header,error){
 req,e:=http.NewRequestWithContext(ctx,http.MethodPost,c.origin+"/api/v2/server/snell/native/"+path,bytes.NewReader(data))
 if e!=nil{return nil,errors.New("snell: invalid control request")}
 req.Header.Set("Authorization","Bearer "+c.token)
 req.Header.Set("Content-Type","application/json")
 req.Header.Set("Accept","application/json")
 res,e:=c.http.Do(req)
 if e!=nil{
  if path=="settle"{
   if ctx.Err()!=nil{return nil,ctx.Err()}
   if transientSettlementTransport(e){return nil,settlementRetryableError{event:"retry_transport"}}
   return nil,ErrSettlementInvalid
  }
  if transientSettlementTransport(e){return nil,&ControlError{Class:ControlFailureTransient}}
  return nil,errors.New("snell: control request failed")
 }
 defer res.Body.Close()
 if res.StatusCode!=http.StatusOK{
  if path=="settle"&&res.StatusCode==http.StatusInsufficientStorage{return nil,ErrSettlementCapacity}
  if path=="settle"&&temporarySettlementStatus(res.StatusCode){return nil,settlementRetryableError{event:"retry_http",after:parseRetryAfter(res.Header.Get("Retry-After"))}}
  switch res.StatusCode{case 401,403,404,409:return nil,ErrControlDenied}
  if path=="settle"{return nil,ErrSettlementInvalid}
  if temporarySettlementStatus(res.StatusCode){return nil,&ControlError{Class:ControlFailureTransient,Status:res.StatusCode,RetryAfter:parseRetryAfter(res.Header.Get("Retry-After"))}}
  return nil,errors.New("snell: control rejected request")
 }
 raw,e:=io.ReadAll(io.LimitReader(res.Body,1048577))
 if e!=nil{
  if path=="settle"{
   if ctx.Err()!=nil{return nil,ctx.Err()}
   if transientSettlementTransport(e){return nil,settlementRetryableError{event:"retry_transport"}}
   return nil,ErrSettlementInvalid
  }
  return nil,errors.New("snell: control response too large or unreadable")
 }
 if len(raw)>1048576{if path=="settle"{return nil,ErrSettlementInvalid};return nil,errors.New("snell: control response too large or unreadable")}
 d:=json.NewDecoder(bytes.NewReader(raw));d.DisallowUnknownFields()
 if e=d.Decode(out);e!=nil{if path=="settle"{return nil,ErrSettlementInvalid};return nil,errors.New("snell: invalid control response")}
 var extra any
 if d.Decode(&extra)!=io.EOF{if path=="settle"{return nil,ErrSettlementInvalid};return nil,errors.New("snell: trailing control response")}
 return res.Header.Clone(),nil
}

func(c *ControlClient) Fetch(ctx context.Context)(Snapshot,error){
 if c.nodeID<=0{return Snapshot{},errors.New("snell: node control required")}
 if c.quotaReservation&&!reportIDPattern.MatchString(c.quotaInstance){return Snapshot{},errors.New("snell: quota reservation requires durable instance identity")}
 start:=time.Now()
 nonce,e:=randomID();if e!=nil{return Snapshot{},e}
 var s Snapshot
 headers,e:=c.postResponse(ctx,"snapshot",struct{NodeID int64 `json:"node_id"`;Nonce string `json:"nonce"`;Billing bool `json:"billing,omitempty"`;ResetDrain bool `json:"reset_drain,omitempty"`;QuotaReservation bool `json:"quota_reservation,omitempty"`;QuotaInstance string `json:"quota_instance,omitempty"`;IngressIP string `json:"ingress_ip,omitempty"`;ShadowLab *ShadowTLSLab `json:"shadowtls_lab,omitempty"`;NetworkContract int `json:"network_contract,omitempty"`;NetworkShadow *ShadowTLSNetwork `json:"network_shadowtls,omitempty"`;UDPContract int `json:"udp_contract,omitempty"`}{c.nodeID,nonce,c.billing,c.resetDrain,c.quotaReservation,c.quotaInstance,c.ingressIP,c.shadowLab,c.NetworkContract(),c.networkShadow,c.NetworkContract()},&s);if e!=nil{return Snapshot{},e}
 if s.ScopeID!=c.scopeID||s.NodeID!=c.nodeID||s.Nonce!=nonce||s.LeaseSeconds<1||s.LeaseSeconds>60||s.Users==nil||len(s.Users)>MaxPSKPreviewUsers||
  s.Port<1024||s.Port>65535||!derivationKeyPattern.MatchString(s.DerivationKey)||(s.Version!=4&&s.Version!=5&&s.Version!=6)||
  (s.Mode!="default"&&s.Mode!="unshaped")||(s.Version!=6&&s.Mode!="default")||!validManagedObfs(s.Version,s.Obfs)||
  (s.ShadowTLS!=nil&&(s.Version==4||s.Obfs!="")){
  return Snapshot{},errors.New("snell: invalid scope, nonce or snapshot fields")
 }
 if s.IngressIP!=c.ingressIP{return Snapshot{},errors.New("snell: ingress approval mismatch")}
 if e=c.validateTransport(s);e!=nil{return Snapshot{},e}
 if e=c.validateNetwork(s);e!=nil{return Snapshot{},e}
 if s.UDPRelay&&(c.NetworkContract()!=1||s.ShadowTLS!=nil){return Snapshot{},errors.New("snell: invalid managed UDP offer")}
 if s.QuotaInstance!=c.quotaInstance||(!c.quotaReservation&&s.QuotaInstance!=""){return Snapshot{},errors.New("snell: wrong quota instance")}
 ids:=map[int64]bool{};uuids:=map[string]bool{}
 for _,u:=range s.Users{
  if u.ID<=0||int64(int(u.ID))!=u.ID||!uuidPattern.MatchString(u.UUID)||ids[u.ID]||uuids[u.UUID]||u.SpeedLimit<0||u.SpeedLimit>100000||u.DeviceLimit<0||u.DeviceLimit>100000{
   return Snapshot{},errors.New("snell: invalid snapshot user")
  }
  if c.billing {if !controlTokenPattern.MatchString(u.GrantID){return Snapshot{},errors.New("snell: missing billing grant")}}else if u.GrantID!=""{return Snapshot{},errors.New("snell: unexpected billing grant")}
  if c.quotaReservation{if u.QuotaRawLimit<=0{return Snapshot{},errors.New("snell: missing quota ceiling")}}else if u.QuotaRawLimit!=0{return Snapshot{},errors.New("snell: unexpected quota ceiling")}
  ids[u.ID],uuids[u.UUID]=true,true
 }
 if e=validateDrainSnapshot(s,c.resetDrain);e!=nil{return Snapshot{},e}
 // Relative monotonic deadline from request START, not receive time.
 s.Deadline=start.Add(time.Duration(s.LeaseSeconds)*time.Second)
 if !time.Now().Before(s.Deadline){return Snapshot{},errors.New("snell: expired snapshot")}
 s.watchDirective=parseWatchDirective(headers)
 return s,nil
}

// RunLease serializes refresh and local apply/revoke. Request timeout is
// bounded by the current lease. Callbacks must be local and bounded; a
// blocked runtime update/stop is a separate failure mode to test in UAT.
func(c *ControlClient) RunLease(ctx context.Context,interval time.Duration,apply func(Snapshot)error,revoke func()error) error{
 return c.RunLeaseWithHints(ctx,interval,apply,revoke,nil)
}

// Local hints (e.g. a rejected drain revision) have exactly the same
// bounded authority as WSS hints: request a fresh authenticated snapshot.
func(c *ControlClient) RunLeaseWithHints(ctx context.Context,interval time.Duration,apply func(Snapshot)error,revoke func()error,hints <-chan struct{}) error{
 if interval<=0||interval>15*time.Second||apply==nil||revoke==nil||(c.watch==watchExplicit&&(!c.billing||interval<time.Second)){return errors.New("snell: invalid refresh policy")}
 if err:=revoke();err!=nil{return err}
 var wake chan struct{}
 var watchChanges chan bool
 watchManaged:=c.watch==watchExplicit||c.watch==watchAutomatic&&c.billing&&interval>=time.Second
 if watchManaged{
  watchCtx,stopWatch:=context.WithCancel(ctx)
  wake=make(chan struct{},1);watchChanges=make(chan bool,1);done:=make(chan struct{})
  go func(){defer close(done);c.runWatchSupervisor(watchCtx,wake,watchChanges)}()
  defer func(){stopWatch();<-done}()
 }
 var deadline,retryFloor time.Time
 attempts:=0
 active:=false
 defer func(){if active{_ = revoke()}}()
 for ctx.Err()==nil{
  if active&&!time.Now().Before(deadline){if e:=revoke();e!=nil{return e};active=false}
  if time.Now().Before(retryFloor){
   until:=retryFloor;if active{until=minTime(until,deadline)}
   timer:=time.NewTimer(max(0,time.Until(until)))
   select{case <-ctx.Done():timer.Stop();case <-timer.C:}
   continue
  }
  attempt:=time.Now()
  reqCtx,cancel:=context.WithTimeout(ctx,5*time.Second)
  if active{cancel();reqCtx,cancel=context.WithDeadline(ctx,minTime(deadline,time.Now().Add(5*time.Second)))}
  s,e:=c.Fetch(reqCtx);cancel()
  // Explicit authoritative rejection revokes immediately; a transport
  // failure still obeys the existing monotonic lease expiration.
  if errors.Is(e,ErrControlDenied)||e!=nil&&ControlFailure(e)!=ControlFailureTransient{
   setWatchDesired(watchChanges,false)
   if active{if err:=revoke();err!=nil{return err};active=false}
  }
  if e==nil&&ctx.Err()==nil{
   setWatchDesired(watchChanges,c.watchDesired(s.watchDirective))
   // Never publish a late result. Revoke the previous ACL first if
   // its lease elapsed during fetch.
   if active&&!time.Now().Before(deadline){if e=revoke();e!=nil{return e};active=false}
   if time.Now().Before(s.Deadline){
    active=true
    if e=apply(s);e!=nil{return e}
    deadline=s.Deadline
   }
  }
  if active&&!time.Now().Before(deadline){if e=revoke();e!=nil{return e};active=false}
  delay:=interval
  if c.continuity&&ControlFailure(e)==ControlFailureTransient{
   attempts=min(attempts+1,6)
   remaining:=time.Duration(0)
   if active{remaining=time.Until(deadline)}
   delay=LeaseRetryDelay(attempts,e,remaining)
   retryFloor=time.Now().Add(delay)
  }else{attempts=0;retryFloor=time.Time{}}
  if active{delay=min(delay,time.Until(deadline))}
  timer:=time.NewTimer(max(delay,0))
  hinted:=false
  select{
  case <-ctx.Done():timer.Stop()
  case <-timer.C:
  case <-wake:hinted=true
  case <-hints:hinted=true
  }
  if hinted{
   timer.Stop()
   // Collapse bursts and limit accelerated HTTP requests to one per second.
   // Never postpone a due lease revocation to wait for this debounce.
   next:=attempt.Add(time.Second);if active{next=minTime(next,deadline)}
   wait:=time.NewTimer(max(0,time.Until(next)))
   select{case <-ctx.Done():wait.Stop();case <-wait.C:}
  }
 }
 if active{if e:=revoke();e!=nil{return e};active=false}
 return ctx.Err()
}
func minTime(a,b time.Time)time.Time{if a.Before(b){return a};return b}
