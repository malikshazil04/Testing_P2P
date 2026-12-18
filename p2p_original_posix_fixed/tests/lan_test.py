#!/usr/bin/env python3
"""Real UDP sockets and real node processes; Python is only a test runner."""
import hashlib, os, pathlib, socket, subprocess, tempfile, time, select, threading
ROOT=pathlib.Path(__file__).resolve().parents[1]
KEY="test-only-lan-group-67edb19f41"
def port():
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1",0));return s.getsockname()[1]
def wait(fn,label,timeout=60):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if fn():return
        time.sleep(.2)
    raise AssertionError(label)
class Node:
    def __init__(self,home,p,bootstrap=None,key=KEY):
        self.home=home;home.mkdir(exist_ok=True)
        self.port=p; self.log=home/"node.log"; self.fp=self.log.open("a")
        args=[str(ROOT/"p2p_node"),"--port",str(p),"--data-dir",str(home/"data"),"--no-broadcast"]
        if bootstrap:args+=["--bootstrap",f"127.0.0.1:{bootstrap}"]
        self.p=subprocess.Popen(args,cwd=home,stdin=subprocess.PIPE,stdout=self.fp,stderr=subprocess.STDOUT,text=True,env=dict(os.environ,P2P_GROUP_KEY=key,P2P_FILE_KEY="test-only-file-key"))
    def send(self,s):
        self.p.stdin.write(s+"\n");self.p.stdin.flush()
    def text(self):return self.log.read_text(errors="replace")
    def count(self,n):
        start=len(self.text())
        self.send("/peers")
        time.sleep(.18)
        return f"peers={n}" in self.text()[start:]
    def stop(self):
        if self.p.poll() is None:
            self.p.kill();self.p.wait()
        if not self.fp.closed:self.fp.close()
class LossLink:
    """Two-port UDP relay only for the tests; preserve an observable endpoint at each peer."""
    def __init__(self,a,b):
        self.ends=[socket.socket(socket.AF_INET,socket.SOCK_DGRAM) for _ in range(2)]
        for s in self.ends:s.bind(("127.0.0.1",0))
        self.front=self.ends[0].getsockname()[1]; self.back=self.ends[1].getsockname()[1]
        self.nodes=[a,b];self.dropped=set();self.data_seen=0;self.stop_flag=False
        self.thread=threading.Thread(target=self.loop,daemon=True);self.thread.start()
    def loop(self):
        while not self.stop_flag:
            ready,_,_=select.select(self.ends,[],[],.05)
            for sock in ready:
                packet,_=sock.recvfrom(4096)
                i=self.ends.index(sock)
                if len(packet)>20 and packet[1]==3 and packet[20] in (0,2) and packet[20] not in self.dropped:
                    self.dropped.add(packet[20]);continue
                if len(packet)>16 and packet[1]==13:
                    self.data_seen+=1
                    if self.data_seen%31==0:continue
                self.ends[1-i].sendto(packet,("127.0.0.1",self.nodes[1-i]))
    def close(self):
        self.stop_flag=True;self.thread.join()
        for sock in self.ends:sock.close()

with tempfile.TemporaryDirectory(prefix="original-p2p-") as tmp:
    root=pathlib.Path(tmp);nodes=[]
    try:
        ports=[port() for _ in range(4)]
        a=Node(root/"a",ports[0]);nodes.append(a)
        b=Node(root/"b",ports[1],ports[0]);nodes.append(b)
        c=Node(root/"c",ports[2],ports[0]);nodes.append(c)
        d=Node(root/"d",ports[3],ports[2]);nodes.append(d)
        wait(lambda:all(n.count(3) for n in [a,b,c,d]),"four-member full mesh did not form",35)
        print("PASS: 4 nodes, one bootstrap chain, broadcasts disabled, every node sees all 3 peers",flush=True)
        wrong=Node(root/"wrong",port(),ports[0],"wrong-group-key-123456789");nodes.append(wrong)
        time.sleep(3)
        assert wrong.count(0) and a.count(3)
        print("PASS: wrong group key cannot enter mesh",flush=True)
        source=root/"source.bin";data=os.urandom(2*1024*1024+137);source.write_bytes(data)
        digest=hashlib.sha256(data).hexdigest();short=digest[:8]
        a.send("/share "+str(source))
        wait(lambda:"shared source.bin id="+short in a.text(),"share failed",20)
        def catalog(n):
            n.send("/files");time.sleep(.2);return short in n.text()
        wait(lambda:catalog(d),"d did not receive manifest",25)
        d.send("/download "+short+" result.bin")
        wait(lambda:(d.home/"result.bin").exists(),"download failed",100)
        assert (d.home/"result.bin").read_bytes()==data
        print("PASS: encrypted file transfer of non-aligned >2 MiB, byte-for-byte and SHA-256 match",flush=True)
        # No clobber: a different existing output must survive.
        sent=b"DO NOT OVERWRITE";(d.home/"keep.bin").write_bytes(sent)
        d.send("/download "+short+" keep.bin")
        wait(lambda:"output exists" in d.text(),"existing output not refused",10)
        assert (d.home/"keep.bin").read_bytes()==sent
        print("PASS: existing output protected",flush=True)
        # Bootstrap disappears: authenticated mesh among remaining.
        a.stop()
        wait(lambda:all(n.count(2) for n in [b,c,d]),"dead bootstrap not removed",25)
        b.send("/chat mesh-still-alive")
        wait(lambda:"mesh-still-alive" in c.text() and "mesh-still-alive" in d.text(),"remaining direct chat failed",20)
        print("PASS: bootstrap removal does not collapse remaining mesh",flush=True)
        # Restart a node with no bootstrap argument. Persistent peer cache and verified chunks.
        old_id=(d.home/"data/node.id").read_bytes()
        d.stop();d=Node(root/"d",ports[3]);nodes.append(d)
        assert old_id==(d.home/"data/node.id").read_bytes()
        wait(lambda:d.count(2),"restart without explicit bootstrap failed",35)
        d.send("/download "+short+" recovered.bin")
        wait(lambda:(d.home/"recovered.bin").exists(),"stored data not recovered",30)
        assert (d.home/"recovered.bin").read_bytes()==data
        print("PASS: persistent identity, peer-cache rejoin, catalog and verified chunks recovered",flush=True)
        # A delayed bootstrap joins after several discovery intervals.
        late=port();e=Node(root/"e",port(),late);nodes.append(e);time.sleep(5)
        f=Node(root/"f",late);nodes.append(f)
        wait(lambda:e.count(1) and f.count(1),"late bootstrap failed",25)
        print("PASS: delayed bootstrap retried",flush=True)
        # New downloader joins a surviving member after original publisher has vanished.
        live=Node(root/"live",port(),ports[1]);nodes.append(live)
        wait(lambda:catalog(live),"new member lacks catalog after publisher departure",35)
        live.send("/download "+short+" post-bootstrap.bin")
        wait(lambda:(live.home/"post-bootstrap.bin").exists(),"download without original publisher failed",100)
        assert (live.home/"post-bootstrap.bin").read_bytes()==data
        print("PASS: new member downloads verified file after original publisher/bootstrap is gone",flush=True)
        # Deliberate dropped JOIN_ACK and confirmation, plus ~3% lost chunk frames on a UDP relay.
        xport,yport=port(),port();link=LossLink(xport,yport)
        try:
            x=Node(root/"x",xport,link.front);nodes.append(x)
            y=Node(root/"y",yport);nodes.append(y)
            # Ensure deterministic direction if higher-id joins first; either endpoint can initiate.
            wait(lambda:x.count(1) and y.count(1) and {0,2}<=link.dropped,"lossy challenge handshake failed",45)
            x.send("/share "+str(source))
            wait(lambda:catalog(y),"lossy link manifest missing",25)
            y.send("/download "+short+" loss.bin")
            wait(lambda:(y.home/"loss.bin").exists(),"lossy link transfer failed",120)
            assert (y.home/"loss.bin").read_bytes()==data and link.data_seen>31
            print("PASS: dropped JOIN_ACK/CONFIRM and deterministic CHUNK_DATA loss recovered",flush=True)
        finally:link.close()
    except BaseException:
        for n in nodes:print(n.home.name,n.text()[-3500:],flush=True)
        raise
    finally:
        for n in nodes:n.stop()
