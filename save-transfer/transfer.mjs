const MiB=1024*1024,LIMIT=64*MiB,ZIPLIMIT=140*MiB;
const enc=new TextEncoder(),dec=new TextDecoder('utf-8',{fatal:true});
const require=(ok,msg)=>{if(!ok)throw Error(msg)};
const dv=b=>new DataView(b.buffer,b.byteOffset,b.byteLength),U=(v,i)=>v.getUint32(i,true),H=(v,i)=>v.getUint16(i,true);
const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
const sha=async b=>hex(new Uint8Array(await crypto.subtle.digest('SHA-256',b)));
const crcTable=Uint32Array.from({length:256},(_,i)=>{for(let j=0;j<8;j++)i=(i>>>1)^((i&1)?0xedb88320:0);return i>>>0});
export function crc(b){let c=0xffffffff;for(const x of b)c=(c>>>8)^crcTable[(c^x)&255];return (c^0xffffffff)>>>0}
async function inflate(blob,format,max){
 require(typeof DecompressionStream==='function','Use a current browser to open compressed saves.');
 const reader=blob.stream().pipeThrough(new DecompressionStream(format)).getReader();let size=0;const parts=[];
 try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.length;require(size<=max,'Compressed data exceeds its declared size.');parts.push(value);}}
 finally{await reader.cancel().catch(()=>{});reader.releaseLock()}
 return new Uint8Array(await new Blob(parts).arrayBuffer());
}
export async function verifyNative(b){
 require(b.length>=116&&b.length<=LIMIT&&dec.decode(b.subarray(0,8))==='BLFFBLSZ','Not a supported native game save.');
 const v=dv(b);require(U(v,8)===3&&U(v,16)===b.length-44,'Invalid save header or length.');
 let payload;if(U(v,20)&1){const n=U(v,44);require(n>=72&&n<=LIMIT,'Invalid compressed save size.');payload=await inflate(new Blob([b.subarray(48)]),'deflate',n);require(payload.length===n,'Truncated compressed save.');}else payload=b.subarray(44);
 let hash=5381;for(const n of payload)hash=(Math.imul(hash,33)+n)>>>0;require(hash===U(v,12),'Save checksum failed.');
 const pv=dv(payload);let count=U(pv,0),texts=U(pv,4),at=8;
 if(count&0x80000000){at=72;require(payload.length>=72&&await sha(payload.subarray(72))===dec.decode(payload.subarray(8,72)),'Save integrity seal failed.');}
 count&=0x7fffffff;require(count>=1&&count<=4096&&texts<=payload.length&&texts>=at,'Invalid save sections.');
 let player=false;for(let i=0;i<count;i++){require(at+20<=texts,'Truncated save section.');const size=U(pv,at+12);require(size<=texts-at-20,'Invalid save section size.');if(U(pv,at)===0x52594c50){require(U(pv,at+8)<=21,'Unsupported player version.');player=true;}at+=20+size;}
 require(player,'No player data was found.');return b;
}
const caps={'default.sav':LIMIT,'compressed_default.sav':32*MiB,'default.sav_bak0':32*MiB,'bak0.sav':32*MiB,'permdata.blpd':MiB,'id.txt':4096,'device_id.txt':4096,'responder_state.json':MiB,'kkh_new_save_v244':4096,'manifest.json':65536};
export function checkID(b){require(b.length<=4096&&/^[0-9a-fA-F]{16}$/.test(dec.decode(b).trim()),'Invalid player ID. Choose the original id.txt.');return b}
async function readZip(blob){
 require(blob.size>=22&&blob.size<=ZIPLIMIT,'Save archive size is not supported.');const bytes=new Uint8Array(await blob.arrayBuffer()),v=dv(bytes);let end=-1;
 for(let i=bytes.length-22;i>=Math.max(0,bytes.length-65557);i--)if(U(v,i)===0x06054b50&&i+22+H(v,i+20)===bytes.length){end=i;break;}
 require(end>=0&&H(v,end+4)===0&&H(v,end+6)===0,'Invalid or multi-part ZIP.');
 const n=H(v,end+10),len=U(v,end+12),off=U(v,end+16);require(n>=1&&n<=10&&H(v,end+8)===n&&off+len===end,'Invalid ZIP index.');
 const files=new Map();let at=off,total=0;const ranges=[];
 for(let i=0;i<n;i++){
  require(at+46<=end&&U(v,at)===0x02014b50,'Invalid archive entry.');
  const flags=H(v,at+8),method=H(v,at+10),expectedCRC=U(v,at+16),comp=U(v,at+20),plain=U(v,at+24),nl=H(v,at+28),el=H(v,at+30),cl=H(v,at+32),loc=U(v,at+42);
  require(at+46+nl+el+cl<=end&&!(flags&1)&&(method===0||method===8),'Encrypted or unsupported archive.');
  const name=dec.decode(bytes.subarray(at+46,at+46+nl));require(Object.hasOwn(caps,name)&&!files.has(name)&&plain<=caps[name],'Unexpected, duplicate or oversized save file.');
  total+=plain;require(total<=ZIPLIMIT,'Archive expands beyond its size limit.');
  require(loc+30<=off&&U(v,loc)===0x04034b50&&H(v,loc+8)===method&&H(v,loc+6)===flags,'Invalid archive data header.');
  const localNL=H(v,loc+26),localEL=H(v,loc+28),start=loc+30+localNL+localEL;require(start+comp<=off&&dec.decode(bytes.subarray(loc+30,loc+30+localNL))===name,'Archive entry mismatch.');
  require(!ranges.some(([a,b])=>loc<b&&start+comp>a),'Overlapping ZIP entries.');ranges.push([loc,start+comp]);
  const raw=bytes.subarray(start,start+comp);const data=method===0?raw:await inflate(new Blob([raw]),'deflate-raw',plain);
  require(data.length===plain&&crc(data)===expectedCRC,'Archive checksum failed: '+name);files.set(name,data);at+=46+nl+el+cl;
 }
 require(at===end&&files.has('default.sav'),'Archive does not contain default.sav.');
 if(files.has('manifest.json')){
  const m=JSON.parse(dec.decode(files.get('manifest.json')));require(m.schema===1&&m.package==='com.glu.stardomkim'&&['1e08a903aef9c3a721510b64ec764d01d3d094eb954161b62544ea8f187b5953','38c142eabc8370f9894d0e86c40692ae873e3ff92ff5d19d283ab70e4e12666e'].includes(m.source_signer_sha256)&&m.files&&typeof m.files==='object','Unsupported legacy transfer manifest.');
  require(Object.keys(m.files).length===files.size-1,'Legacy backup manifest does not match files.');
  for(const[name,data]of files)if(name!=='manifest.json'){const x=m.files[name];require(x&&x.bytes===data.length&&x.sha256===await sha(data),'Legacy backup checksum failed: '+name);}
 }
 return files;
}
export async function prepareSave(input,idFile=null){
 require(input&&input.size<=ZIPLIMIT,'Choose a supported save file.');
 const magic=new Uint8Array(await input.slice(0,4).arrayBuffer());let save,id;
 if(magic[0]===80&&magic[1]===75){const files=await readZip(input);save=files.get('default.sav');id=files.get('id.txt');}
 else{require(input.size<=LIMIT,'Save exceeds size limit.');save=new Uint8Array(await input.arrayBuffer());}
 if(idFile){require(idFile.size<=4096,'Player ID file is too large.');const supplied=checkID(new Uint8Array(await idFile.arrayBuffer())); if(id)require(dec.decode(id).trim().toLowerCase()===dec.decode(supplied).trim().toLowerCase(),'The two player IDs do not match.');else id=supplied;}
 await verifyNative(save);if(id)checkID(id);
 const portable=zipStore([['default.sav',save],...(id?[['id.txt',id]]:[])]);
 require(portable.size<=LIMIT,'Portable archive exceeds the game import size limit.');
 return{portable,hasID:!!id,saveBytes:save.length};
}
export function zipStore(entries){
 const chunks=[],directory=[];let offset=0,dirSize=0;
 for(const[name,b]of entries){const n=enc.encode(name),c=crc(b);const local=new Uint8Array(30+n.length),l=dv(local);l.setUint32(0,0x04034b50,true);l.setUint16(4,20,true);l.setUint32(14,c,true);l.setUint32(18,b.length,true);l.setUint32(22,b.length,true);l.setUint16(26,n.length,true);local.set(n,30);
 const central=new Uint8Array(46+n.length),v=dv(central);v.setUint32(0,0x02014b50,true);v.setUint16(4,20,true);v.setUint16(6,20,true);v.setUint32(16,c,true);v.setUint32(20,b.length,true);v.setUint32(24,b.length,true);v.setUint16(28,n.length,true);v.setUint32(42,offset,true);central.set(n,46);
 chunks.push(local,b);directory.push(central);offset+=local.length+b.length;dirSize+=central.length;
 }
 const end=new Uint8Array(22),v=dv(end);v.setUint32(0,0x06054b50,true);v.setUint16(8,entries.length,true);v.setUint16(10,entries.length,true);v.setUint32(12,dirSize,true);v.setUint32(16,offset,true);return new Blob([...chunks,...directory,end],{type:'application/zip'});
}
if(typeof document!=='undefined'){
 const $=id=>document.getElementById(id);let outputURL=null;
 const clear=()=>{if(outputURL)URL.revokeObjectURL(outputURL);outputURL=null;$('result').hidden=true;$('make').disabled=!$('save').files.length;$('status').textContent=''};
 $('save').addEventListener('change',clear);$('identity').addEventListener('change',clear);clear();
 $('make').addEventListener('click',async()=>{clear();$('make').disabled=true;$('save').disabled=true;$('identity').disabled=true;$('status').textContent='Checking your save and building a portable copy…';
 try{const r=await prepareSave($('save').files[0],$('identity').files[0]);outputURL=URL.createObjectURL(r.portable);$('download').href=outputURL;$('result').hidden=false;$('status').textContent='Verified. Your save is ready to transfer.';$('id-status').textContent=r.hasID?'Your original player ID is included.':'No id.txt was provided. Character progress is included, but the original player ID cannot be guaranteed.';}
 catch(e){$('status').textContent='Stopped safely: '+e.message;}finally{$('make').disabled=false;$('save').disabled=false;$('identity').disabled=false;}
 });
}
