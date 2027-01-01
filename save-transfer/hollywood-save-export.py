"""Project Hollywood read-only USB save exporter. No game/device writes, cloud or uninstall."""
from pathlib import Path
import datetime, hashlib, io, json, os, re, shlex, shutil, struct, subprocess, tempfile, zipfile
PKG='com.glu.stardomkim'
REVIVAL='1e08a903aef9c3a721510b64ec764d01d3d094eb954161b62544ea8f187b5953'
HOLLYWOOD='38c142eabc8370f9894d0e86c40692ae873e3ff92ff5d19d283ab70e4e12666e'
SIGNERS={REVIVAL,HOLLYWOOD}
FILES={'default.sav':32<<20,'compressed_default.sav':32<<20,'default.sav_bak0':32<<20,'bak0.sav':32<<20,'permdata.blpd':1<<20,'id.txt':4096,'device_id.txt':4096,'responder_state.json':1<<20,'kkh_new_save_v244':4096}
LIMIT=140<<20
class TransferError(Exception):pass
def require(v,msg):
    if not v:raise TransferError(msg)
def digest(x):return hashlib.sha256(x).hexdigest()
def check_file(n,b):
    require(n in FILES and len(b)<=FILES[n],'Unexpected save file or size')
    if n=='default.sav':require(len(b)>8 and b.startswith(b'BLFFBLSZ'),'This is not a supported KKH save')
def find_adb():
    candidates=[shutil.which('adb'),Path.home()/'Library/Android/sdk/platform-tools/adb',Path.home()/'AppData/Local/Android/Sdk/platform-tools/adb.exe']
    for e in ('ANDROID_HOME','ANDROID_SDK_ROOT'):
        if os.environ.get(e):candidates.append(Path(os.environ[e])/'platform-tools'/('adb.exe' if os.name=='nt' else 'adb'))
    return next((str(x) for x in candidates if x and Path(x).is_file()),None)
class Device:
    def __init__(self,adb=None):
        self.adb=adb or find_adb();require(self.adb,'Android platform-tools (ADB) not found. Install the official platform-tools or choose adb.')
        r=subprocess.run([self.adb,'devices'],capture_output=True,text=True,check=True,timeout=20);devices=[line.split()[0] for line in r.stdout.splitlines()[1:] if len(line.split())==2 and line.split()[1]=='device'];require(len(devices)==1,'Connect exactly one authorised Android device by USB.');self.serial=devices[0]
    def run(self,*args,data=None,check=True):
        r=subprocess.run([self.adb,'-s',self.serial,*args],input=data,capture_output=True,timeout=60)
        if check and r.returncode:raise TransferError('ADB operation failed: '+args[0]+' '+r.stderr.decode(errors='replace')[:160])
        return r if not check else r.stdout
    def text(self,*args):return self.run(*args).decode().strip()
    def closed(self):require(self.text('shell','am','get-current-user')=='0','Use the device owner profile.');require(self.run('shell','pidof',PKG,check=False).returncode!=0,'Save and close the game first.')
    def identity(self):
        paths=self.text('shell','pm','path',PKG).splitlines();require(len(paths)==1 and paths[0].startswith('package:'),'Expected an installed supported single APK.');p=paths[0][8:];size=int(self.text('shell','stat','-c','%s',p))
        def rd(start,n):
            require(0<=start and 0<n<=4*1024*1024 and start+n<=size,'Invalid APK signature range');off=start%4096
            r=self.run('exec-out','dd','if='+p,'bs=4096','skip='+str(start//4096),'count='+str((off+n+4095)//4096+1));require(len(r)>=off+n,'Truncated APK read');return r[off:off+n]
        tail=rd(size-min(size,65557),min(size,65557));e=tail.rfind(b'PK\x05\x06');require(e>=0,'Invalid APK ZIP');cd=struct.unpack_from('<I',tail,e+16)[0];foot=rd(cd-24,24);require(foot[8:]==b'APK Sig Block 42','Unsupported APK signer');length=struct.unpack_from('<Q',foot)[0];block=rd(cd-length-8,length+8);require(struct.unpack_from('<Q',block)[0]==length,'Invalid signing block')
        def lp(b,o=0):
            require(o+4<=len(b),'Invalid signing block');s=struct.unpack_from('<I',b,o)[0];require(o+4+s<=len(b),'Invalid signing block');return b[o+4:o+4+s],o+4+s
        pos=8;certs=set()
        while pos<len(block)-24:
            require(pos+12<=len(block),'Invalid signer record');n=struct.unpack_from('<Q',block,pos)[0];require(4<=n<=len(block)-pos-8,'Invalid signer record');ident=struct.unpack_from('<I',block,pos+8)[0];v=block[pos+12:pos+8+n];pos+=8+n
            if ident not in (0x7109871a,0xf05368c0):continue
            ss,_=lp(v);s,_=lp(ss);signed,_=lp(s);_,o=lp(signed);cs,_=lp(signed,o);cert,_=lp(cs);certs.add(digest(cert))
        require(len(certs)==1 and next(iter(certs)) in SIGNERS,'This installer has an unsupported signing certificate.');return next(iter(certs))
    def exists(self,n):return self.run('shell','run-as',PKG,'test','-f','files/'+n,check=False).returncode==0
    def sha(self,n):return self.text('shell','run-as',PKG,'sha256sum','files/'+n).split()[0]
    def read_save(self):
        self.closed();signer=self.identity();data={}
        for n in ('default.sav','id.txt'):
            if not self.exists(n):continue
            size=int(self.text('shell','run-as',PKG,'stat','-c','%s','files/'+n));require(size<=FILES[n],'Save file too large');before=self.sha(n);b=self.run('exec-out','run-as',PKG,'cat','files/'+n);require(len(b)==size and digest(b)==before==self.sha(n),'Save changed; close game and retry');data[n]=b
        self.closed();require('default.sav' in data and self.sha('default.sav')==digest(data['default.sav']),'Save not stable');return signer,data

def verify_native(raw):
    from zlib import decompressobj
    require(116<=len(raw)<=64*1024*1024 and raw[:8]==b"BLFFBLSZ","Unsupported native save")
    u=lambda b,p: struct.unpack_from("<I",b,p)[0]
    require(u(raw,8)==3 and u(raw,16)==len(raw)-44,"Invalid native save header")
    if u(raw,20)&1:
        size=u(raw,44);require(72<=size<=64*1024*1024,"Invalid compressed save length")
        inflater=decompressobj();payload=inflater.decompress(raw[48:],size+1)
        require(len(payload)==size and inflater.eof and not inflater.unused_data and not inflater.unconsumed_tail,"Invalid compressed save")
    else:payload=raw[44:]
    h=5381
    for b in payload:h=(h*33+b)&0xffffffff
    require(h==u(raw,12),"Save checksum failed")
    count,texts=u(payload,0),u(payload,4);at=8
    if count&0x80000000:
        at=72;require(len(payload)>=72 and digest(payload[72:]).encode()==payload[8:72],"Save integrity seal failed")
    count &= 0x7fffffff
    require(1<=count<=4096 and at<=texts<=len(payload),"Invalid save sections")
    player=False
    for _ in range(count):
        require(at+20<=texts,"Truncated save section")
        size=u(payload,at+12);require(size<=texts-at-20,"Invalid section size")
        if u(payload,at)==0x52594c50:
            require(u(payload,at+8)<=21,"Unsupported player version");player=True
        at+=20+size
    require(player,"Save contains no player")
def write_portable(path,data):
    path=Path(path);require(not path.exists(),"Choose a new filename; existing files are never overwritten")
    sav=data["default.sav"];verify_native(sav)
    selected={"default.sav":sav}
    if "id.txt" in data:
        player=data["id.txt"];require(len(player)<=4096 and re.fullmatch(rb"[0-9a-fA-F]{16}",player.strip()),"Invalid player ID")
        selected["id.txt"]=player
    fd,tmp=tempfile.mkstemp(prefix=".hollywood-portable-",suffix=".zip",dir=path.parent);os.close(fd)
    try:
        with zipfile.ZipFile(tmp,"w",zipfile.ZIP_DEFLATED) as out:
            for n,b in selected.items():out.writestr(n,b)
        with zipfile.ZipFile(tmp) as z:
            require(z.testzip() is None and all(z.read(n)==b for n,b in selected.items()),"Export verification failed")
        require(os.stat(tmp).st_size<=64*1024*1024,"Portable export too large")
        with open(path,"xb") as out,open(tmp,"rb") as source:shutil.copyfileobj(source,out)
        os.chmod(path,0o600)
        with zipfile.ZipFile(path) as z:require(z.testzip() is None and all(z.read(n)==b for n,b in selected.items()),"Final file verification failed")
    finally:os.unlink(tmp)
    return "id.txt" in selected
def main():
    import argparse
    parser=argparse.ArgumentParser(description="Read-only USB export from a supported, authorized Android game. The game is never changed.")
    parser.add_argument("--output",type=Path,help="New output ZIP file");parser.add_argument("--adb",help="Path to official adb")
    args=parser.parse_args()
    print("Save and close your Android game before exporting. Connect one authorized device. No game files will be changed.")
    output=args.output
    if output is None:
        try:
            import tkinter as tk, tkinter.filedialog as fd
            root=tk.Tk();root.withdraw();p=fd.asksaveasfilename(title="Save your portable game",defaultextension=".zip",initialfile="Project-Hollywood-Save-Transfer.zip",filetypes=[("Game save ZIP","*.zip")]);root.destroy()
            if not p:return
            output=Path(p)
        except ImportError:output=Path(input("New output ZIP path: ").strip())
    require(not output.exists(),"Choose a new output filename")
    _,data=Device(args.adb).read_save();has_id=write_portable(output,data)
    print("Verified portable save created:",output)
    if not has_id:print("No separate player ID was found; original player ID cannot be guaranteed.")
    print("Keep the original game until the new game shows your correct progress.")
if __name__=="__main__":
    try:main()
    except Exception as e:
        print("Stopped safely:",e);raise SystemExit(1)
