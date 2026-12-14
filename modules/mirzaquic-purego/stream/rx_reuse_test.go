package stream
import ("bytes"; "errors"; "io"; "testing")
func TestRXReuseReorderAndPartialRead(t *testing.T) {
 const block=1400
 const count=96
 const size=block*count
 c,_:=NewCredit(size); b:=NewBudget(size); r,_:=NewRX(c,b,size)
 want:=make([]byte,size); for i:=range want {want[i]=byte(i*17+i/251)}
 // FIN and some data arrive out of order; overlap is never charged twice.
 if e:=r.Buffer(size-block,want[size-block:],true);e!=nil{t.Fatal(e)}
 for i:=0;i<count-1;i++{if e:=r.Buffer(uint64(i*block),want[i*block:(i+1)*block],false);e!=nil{t.Fatal(e)}}
 if e:=r.Buffer(block-100,want[block-100:block+100],false);e!=nil{t.Fatal(e)}
 if b.Used()!=size{t.Fatal("wrong budget",b.Used())}
 got:=make([]byte,size);off:=0
 for off<size{n,e:=r.ReadBuffered(got[off:min(size,off+1777)]);if e!=nil||n==0{t.Fatal(n,e)};off+=n}
 if !bytes.Equal(got,want)||b.Used()!=0||!r.Done(){t.Fatal("delivery/budget mismatch",b.Used())}
 if n,e:=r.ReadBuffered(got[:1]);n!=0||!errors.Is(e,io.EOF){t.Fatal(n,e)}
}
func TestRXReuseResetAndBudget(t *testing.T){
 c,_:=NewCredit(2800);b:=NewBudget(1400);r,_:=NewRX(c,b,2800)
 if e:=r.Buffer(1400,make([]byte,1400),false);e!=nil{t.Fatal(e)}
 if e:=r.Buffer(0,make([]byte,1400),false);!errors.Is(e,ErrBlocked){t.Fatal(e)}
 if b.Used()!=1400||r.Offset()!=0{t.Fatal("failed admission mutated state")}
 if e:=r.Reset(2800);e!=nil||b.Used()!=0{t.Fatal(e,b.Used())}
}
func TestRXReusePushAfterReorder(t *testing.T){
 c,_:=NewCredit(4200);b:=NewBudget(4200);r,_:=NewRX(c,b,4200)
 want:=make([]byte,4200);for i:=range want{want[i]=byte(i*7)}
 got:=make([]byte,0,len(want));consume:=func(x []byte){got=append(got,x...)}
 if e:=r.Push(1400,want[1400:2800],false,consume);e!=nil{t.Fatal(e)}
 if e:=r.Push(0,want[:1400],false,consume);e!=nil{t.Fatal(e)}
 if e:=r.Push(2800,want[2800:],true,consume);e!=nil{t.Fatal(e)}
 if !bytes.Equal(got,want)||b.Used()!=0||!r.Done(){t.Fatal("push delivery/budget mismatch")}
}
