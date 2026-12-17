package snell
import(
 "encoding/json"
 "strings"
 "testing"
)
func TestShadowTLSMetricsValidation(t *testing.T){
 c:=&ControlClient{nodeID:1,shadowLab:&ShadowTLSLab{HandshakePort:41001,TargetPort:41002}}
 o:=ShadowTLSMetrics{Active:2,Pending:1,Accepted:6,Completed:3,Failed:1,Canceled:1,Rejected:1}
 m:=RuntimeMetrics{KernelStatus:true,AppliedTransport:&TransportObservation{Mode:"shadowtls-v3",Generation:1,Outer:&o}}
 if _,e:=c.runtimeSample(0,m);e!=nil{t.Fatal(e)}
 for _,bad:=range []ShadowTLSMetrics{{Active:1,Pending:2},{Accepted:1,Completed:2},{Active:2,Accepted:1,Completed:1},{Accepted:9007199254740992}}{
  m.AppliedTransport.Outer=&bad;if _,e:=c.runtimeSample(0,m);e==nil{t.Fatal("bad outer sample accepted")}
 }
 m.AppliedTransport.Outer=&o;m.AppliedTransport.Mode="snell";if _,e:=c.runtimeSample(0,m);e==nil{t.Fatal("plain mode accepted outer counters")}
}

func TestNetworkShadowTLSRuntimeSamples(t *testing.T) {
 c:=&ControlClient{nodeID:58,billing:true,isolate:true}
 n,err:=c.WithNetworkListenIP("0.0.0.0");if err!=nil{t.Fatal(err)}
 managed,err:=n.WithNetworkShadowTLS(ShadowTLSNetwork{HandshakePort:443,SNI:"tls.example.com"})
 if err!=nil{t.Fatal(err)}
 for _,p:=range []*TransportObservation{
  {Mode:"snell",Generation:0},
  {Mode:"shadowtls-v3",Generation:1,Outer:&ShadowTLSMetrics{Accepted:1,Completed:1}},
 }{
  m:=RuntimeMetrics{KernelStatus:true,AppliedTransport:p}
  if _,err:=managed.runtimeSample(0,m);err!=nil{t.Fatal("negotiated transport dropped",err)}
  if _,err:=n.runtimeSample(0,m);err==nil{t.Fatal("unnegotiated transport accepted")}
  m.KernelStatus=false
  if _,err:=managed.runtimeSample(0,m);err==nil{t.Fatal("stopped kernel reported applied transport")}
 }
}

func TestShadowTLSQualityMetricsValidation(t *testing.T){
 valid:=ShadowTLSMetrics{Active:1,Accepted:5,Completed:2,Failed:1,Canceled:1,Pending:1,Quality:&ShadowTLSQualityMetrics{
  HandshakeUSTotal:55,OuterUnverified:1,InnerTimeout:1,InnerRejected:1,TCPSampled:4,TCPRetransmitted:1,
 }}
 if !valid.Valid(){t.Fatal("valid quality sample rejected")}
 bad:=[]ShadowTLSQualityMetrics{
  {OuterTimeout:2},
  {OuterUnverified:1,InnerTimeout:2,InnerRejected:1},
  {OuterUnverified:1,TCPSampled:5},
  {OuterUnverified:1,TCPSampled:4,TCPRetransmitted:5},
  {OuterUnverified:1,HandshakeUSTotal:9007199254740992},
 }
 for i:=range bad{valid.Quality=&bad[i];if valid.Valid(){t.Fatal("bad quality sample accepted",i)}}
 valid.Quality=nil;if !valid.Valid(){t.Fatal("legacy core sample rejected")}
 noCompletion:=ShadowTLSMetrics{Accepted:1,Failed:1,Quality:&ShadowTLSQualityMetrics{HandshakeUSTotal:1,OuterUnverified:1}}
 if noCompletion.Valid(){t.Fatal("handshake duration accepted without a completed handshake")}
}

func TestShadowTLSQualityJSONContract(t *testing.T){
 outer:=ShadowTLSMetrics{Quality:&ShadowTLSQualityMetrics{HandshakeUSTotal:1}}
 encoded,err:=json.Marshal(outer);if err!=nil{t.Fatal(err)}
 text:=string(encoded)
 for _,key:=range []string{"handshake_us_total","outer_timeout","outer_disconnect","outer_unverified","inner_timeout","inner_disconnect","inner_rejected","tcp_sampled","tcp_retransmitted"}{
  if !strings.Contains(text,`"`+key+`"`){t.Fatal("missing quality key",key,text)}
 }
 legacy,err:=json.Marshal(ShadowTLSMetrics{})
 if err!=nil||strings.Contains(string(legacy),`"quality"`){t.Fatal("legacy sample emitted optional extension",string(legacy),err)}
}
