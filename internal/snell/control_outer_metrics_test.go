package snell
import "testing"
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
