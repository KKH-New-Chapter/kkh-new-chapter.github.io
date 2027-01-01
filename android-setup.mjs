const K=Uint32Array.from([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
const rot=(x,r)=>(x>>>r)|(x<<(32-r));
const assert=(cond,msg)=>{if(!cond)throw new Error(msg);};
const hex=b=>Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
const b64=s=>Uint8Array.from(atob(s.trim()),x=>x.charCodeAt(0));
const MAX_APK=2*1024**3,MAX_PATCH=192*1024**2,MAX_META=8*1024**2;
const KEY='KnYIqBkd0WAKrWe/YNNKFvhOovYRRgx9edyu3yqvEKo=';
const SIGNER='38c142eabc8370f9894d0e86c40692ae873e3ff92ff5d19d283ab70e4e12666e';
export class SHA256 {
 constructor(){this.h=Uint32Array.from([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);this.buf=new Uint8Array(64);this.used=0;this.bytes=0;this.w=new Uint32Array(64);this.done=false;}
 block(d,o){const w=this.w;for(let t=0;t<16;t++,o+=4)w[t]=(d[o]<<24)|(d[o+1]<<16)|(d[o+2]<<8)|d[o+3];for(let t=16;t<64;t++){const a=w[t-15],b=w[t-2];w[t]=(w[t-16]+(rot(a,7)^rot(a,18)^(a>>>3))+w[t-7]+(rot(b,17)^rot(b,19)^(b>>>10)))>>>0;}let[a,b,c,e,d0,f,g,h]=[this.h[0],this.h[1],this.h[2],this.h[3],this.h[4],this.h[5],this.h[6],this.h[7]];
  // e is the SHA-256 d register, d0 is the e register.
  for(let t=0;t<64;t++){const s1=rot(d0,6)^rot(d0,11)^rot(d0,25),ch=(d0&f)^(~d0&g),t1=(h+s1+ch+K[t]+w[t])>>>0;const s0=rot(a,2)^rot(a,13)^rot(a,22),maj=(a&b)^(a&c)^(b&c),t2=(s0+maj)>>>0;h=g;g=f;f=d0;d0=(e+t1)>>>0;e=c;c=b;b=a;a=(t1+t2)>>>0;}const v=[a,b,c,e,d0,f,g,h];for(let i=0;i<8;i++)this.h[i]=(this.h[i]+v[i])>>>0;
 }
 update(d){assert(!this.done,'Hash already finished');this.bytes+=d.length;let i=0;if(this.used){const n=Math.min(64-this.used,d.length);this.buf.set(d.subarray(0,n),this.used);i+=n;this.used+=n;if(this.used===64){this.block(this.buf,0);this.used=0;}}for(;i+64<=d.length;i+=64)this.block(d,i);if(i<d.length){this.buf.set(d.subarray(i),0);this.used=d.length-i;}return this;}
 digest(){assert(!this.done,'Hash already finished');this.done=true;const len=BigInt(this.bytes)*8n;this.buf[this.used++]=0x80;if(this.used>56){this.buf.fill(0,this.used);this.block(this.buf,0);this.used=0;}this.buf.fill(0,this.used,56);for(let i=0;i<8;i++)this.buf[63-i]=Number((len>>BigInt(i*8))&255n);this.block(this.buf,0);const out=new Uint8Array(32);const dv=new DataView(out.buffer);this.h.forEach((x,i)=>dv.setUint32(i*4,x));return hex(out);}
}
export async function shaBlob(blob,progress=()=>{}){const h=new SHA256();let seen=0;const r=blob.stream().getReader();try{for(;;){const{done,value}=await r.read();if(done)break;h.update(value);seen+=value.length;progress(seen,blob.size);}}finally{r.releaseLock();}assert(seen===blob.size,'Truncated input');return h.digest();}
const u16=(v,i)=>v.getUint16(i,true),u32=(v,i)=>v.getUint32(i,true);
async function view(blob){return new DataView(await blob.arrayBuffer());}
async function zipEntries(blob){
 assert(blob.size>=22&&blob.size<=MAX_APK,'Invalid ZIP size');const start=Math.max(0,blob.size-65557),end=await view(blob.slice(start));let at=-1;
 for(let i=end.byteLength-22;i>=0;i--)if(u32(end,i)===0x06054b50&&i+22+u16(end,i+20)===end.byteLength){at=i;break;}
 assert(at>=0&&!u16(end,at+4)&&!u16(end,at+6),'Invalid ZIP directory');const count=u16(end,at+10),size=u32(end,at+12),off=u32(end,at+16);
 assert(count<=32&&size<=MAX_META&&off+size<=start+at,'Unexpected ZIP directory');const cd=await view(blob.slice(off,off+size));const entries=new Map();let i=0;
 for(let n=0;n<count;n++){assert(i+46<=size&&u32(cd,i)===0x02014b50,'Invalid ZIP entry');const flags=u16(cd,i+8),method=u16(cd,i+10),compressed=u32(cd,i+20),plain=u32(cd,i+24),nl=u16(cd,i+28),el=u16(cd,i+30),cl=u16(cd,i+32),loc=u32(cd,i+42);
  assert(!(flags&1)&&(method===0||method===8)&&i+46+nl+el+cl<=size&&plain<=MAX_PATCH&&compressed<=MAX_PATCH,'Unsupported ZIP entry');const name=new TextDecoder('utf-8',{fatal:true}).decode(new Uint8Array(cd.buffer,i+46,nl));assert(/^[A-Za-z0-9._/-]+$/.test(name)&&!name.startsWith('/')&&!name.split('/').includes('..')&&!entries.has(name),'Invalid ZIP path');entries.set(name,{method,compressed,plain,loc});i+=46+nl+el+cl;}
 assert(i===size,'Invalid ZIP directory length');return entries;
}
async function zipMember(blob,entries,name,cap){
 const e=entries.get(name);assert(e&&e.plain<=cap&&e.loc+30<=blob.size,'Missing or oversized file');const local=await view(blob.slice(e.loc,e.loc+30));assert(u32(local,0)===0x04034b50,'Invalid ZIP local header');const start=e.loc+30+u16(local,26)+u16(local,28);assert(start+e.compressed<=blob.size,'Truncated ZIP entry');const data=blob.slice(start,start+e.compressed);
 if(e.method===0){assert(e.compressed===e.plain,'Invalid stored entry');return data;}
 assert(typeof DecompressionStream==='function','This browser cannot decompress the setup; use the desktop tool.');const r=data.stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();const chunks=[];let n=0;try{for(;;){const{done,value}=await r.read();if(done)break;n+=value.length;assert(n<=e.plain&&n<=cap,'ZIP expansion limit exceeded');chunks.push(value);}}finally{await r.cancel().catch(()=>{});r.releaseLock();}assert(n===e.plain,'Truncated ZIP expansion');return new Blob(chunks);
}
async function verifyManifest(outer,entries,prefix){const raw=new Uint8Array(await(await zipMember(outer,entries,prefix+'/bridge.json',65536)).arrayBuffer());const sig=b64(await(await zipMember(outer,entries,prefix+'/bridge.sig',256)).text());let key;try{key=await crypto.subtle.importKey('raw',b64(KEY),{name:'Ed25519'},false,['verify']);}catch(e){throw new Error('This browser cannot verify the signed installer. Use current Chrome or the included desktop tool.');}assert(sig.length===64&&await crypto.subtle.verify('Ed25519',key,sig,raw),'Invalid installer signature');const m=JSON.parse(new TextDecoder().decode(raw));assert(m.schema===1&&((m.channel==='private-test'&&m.public_release===false)||(m.channel==='stable'&&m.public_release===true))&&m.platform==='android-arm64'&&m.kind==='one-time-signed-apk-bridge'&&m.package==='com.glu.stardomkim'&&m.target_signer_sha256===SIGNER,'Unexpected signed installer');assert(['standard','unlimited'].includes(m.edition.toLowerCase())&&/^[A-Za-z0-9._-]+\.zip$/.test(m.patch_file),'Invalid edition or patch name');
 for(const k of ['source_sha256','target_sha256','patch_sha256'])assert(/^[0-9a-f]{64}$/.test(m[k]),'Invalid signed hash');
 for(const [k,max] of [['source_size',MAX_APK],['target_size',MAX_APK],['patch_size',MAX_PATCH]])assert(Number.isSafeInteger(m[k])&&m[k]>0&&m[k]<=max,'Invalid signed size');
 return m;}
export async function buildApk(original,kit,progress=()=>{}){
 assert(original.size<=MAX_APK&&kit.size<=2*MAX_PATCH,'File exceeds supported limits');const outer=await zipEntries(kit);const choices=[];
 for(const prefix of ['from-standard','from-unlimited'])choices.push({prefix,m:await verifyManifest(kit,outer,prefix)});
 assert(choices[0].m.edition.toLowerCase()===choices[1].m.edition.toLowerCase()&&choices[0].m.target_sha256===choices[1].m.target_sha256,'Inconsistent installer editions');
 progress('Checking your original APK',0);const hash=await shaBlob(original,(i,n)=>progress('Checking your original APK',i/n));
 const match=choices.find(x=>x.m.source_size===original.size&&x.m.source_sha256===hash);assert(match,'This original APK is not supported. No files or saves were changed.');
 const {prefix,m}=match;progress('Verifying the signed update',0);const patch=await zipMember(kit,outer,prefix+'/'+m.patch_file,MAX_PATCH);assert(patch.size===m.patch_size&&await shaBlob(patch)==m.patch_sha256,'Damaged update package');const e=await zipEntries(patch);assert(e.size===2&&e.has('content.json')&&e.has('content.bin'),'Unexpected patch contents');
 const j=JSON.parse(await(await zipMember(patch,e,'content.json',MAX_META)).text());assert(j.format===1&&j.data==='content.bin'&&j.base_sha256===m.source_sha256&&j.target_sha256===m.target_sha256&&j.base_size===m.source_size&&j.target_size===m.target_size&&Array.isArray(j.commands)&&j.commands.length>0&&j.commands.length<=200000,'Patch metadata mismatch');
 const literal=await zipMember(patch,e,'content.bin',MAX_PATCH);let pos=0,dp=0;const parts=[];
 for(const row of j.commands){assert(Array.isArray(row)&&row.length===3,'Invalid patch instruction');const [op,off,n]=row;assert(Number.isSafeInteger(off)&&Number.isSafeInteger(n)&&off>=0&&n>0&&pos+n<=m.target_size,'Invalid patch bounds');if(op==='copy'){assert(off+n<=original.size,'Invalid original copy');parts.push(original.slice(off,off+n));}else{assert(op==='data'&&off===dp&&off+n<=literal.size,'Invalid update segment');parts.push(literal.slice(off,off+n));dp+=n;}pos+=n;}
 assert(pos===m.target_size&&dp===literal.size,'Incomplete update');const apk=new Blob(parts,{type:'application/vnd.android.package-archive'});assert(apk.size===m.target_size,'Incorrect output size');progress('Verifying the new APK',0);assert(await shaBlob(apk,(i,n)=>progress('Verifying the new APK',i/n))===m.target_sha256,'The final signed APK did not match. Nothing was installed.');progress('Verified and ready',1);return {apk,edition:m.edition,privateTest:!m.public_release};
}
if(typeof document!=='undefined'){
 const $=id=>document.getElementById(id);let url;const edition=new URLSearchParams(location.search).get('edition');
 const editions={standard:'Standard',unlimited:'Unlimited'},chosen=Object.hasOwn(editions,edition)?editions[edition]:null;
 const inputs=chosen?[$('original')]:[$('kit'),$('original')];
 if(chosen){$('kit-step').hidden=true;$('edition-heading').textContent=chosen+' • Version 14.2';$('edition-info').textContent=chosen==='Unlimited'?'Unlimited diamonds, K-stars, cash and energy.':'Standard gameplay with normal resource rules.';}
 const enable=()=>$('build').disabled=!inputs.every(x=>x.files.length===1);
 inputs.forEach(x=>x.addEventListener('change',enable));enable();
 $('build').addEventListener('click',async()=>{if(url){URL.revokeObjectURL(url);url=null;}$('download').hidden=true;$('build').disabled=true;inputs.forEach(x=>x.disabled=true);$('progress').hidden=false;
  try{let kit=$('kit').files[0];if(chosen){$('status').textContent='Downloading the signed '+chosen+' update…';const response=await fetch('downloads/android/14.2/Project-Hollywood-Version14.2-Android-'+chosen+'-Setup-UploadSave.zip');assert(response.ok,'Update download unavailable. Please try again.');kit=await response.blob();}
  const r=await buildApk($('original').files[0],kit,(stage,p)=>{$('status').textContent=stage+' '+Math.round(p*100)+'%';$('progress').value=p;});url=URL.createObjectURL(r.apk);$('download').href=url;$('download').download='Project-Hollywood-Version14.2-Android-'+r.edition+'.apk';$('download').hidden=false;$('status').textContent=(r.privateTest?'Verified private test candidate. ':'Verified signed 14.2 beta. ')+'Your APK is ready to download. No game or save has been installed.';}
  catch(e){$('status').textContent=e.message||'Setup could not be verified.';$('progress').hidden=true;}
  finally{inputs.forEach(x=>x.disabled=false);enable();}
 });
}
