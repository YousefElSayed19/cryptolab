
import { useMemo, useState } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import { Activity, ArrowDownToLine, Check, Clipboard, Code2, Cpu, FileUp, Fingerprint, KeyRound, Lock, Moon, RotateCcw, ShieldCheck, Sun, Unlock, Zap } from 'lucide-react'
import { aesDecrypt, aesEncrypt, generateAesKey, aesFile, type AesMode } from './crypto/aes'
import { hashText, hashFile, type ShaName } from './crypto/sha'
import { generateRsa, rsaEncrypt, rsaDecrypt, rsaSign, rsaVerify, type RsaBits } from './crypto/rsa'
import { generateEcc, eccEncrypt, eccDecrypt, eccSign, eccVerify, type Curve } from './crypto/ecc'
import { copy, download } from './crypto/utils'

type Tab='AES'|'SHA'|'RSA'|'ECC'
type Notice={kind:'ok'|'error';text:string}|null
const tabs: {id:Tab;desc:string;icon:any}[]=[
 {id:'AES',desc:'Symmetric encryption',icon:Lock},
 {id:'SHA',desc:'Secure hashing',icon:Fingerprint},
 {id:'RSA',desc:'Public-key cryptography',icon:KeyRound},
 {id:'ECC',desc:'Elliptic curves',icon:ShieldCheck}
]
function App(){
 const [tab,setTab]=useState<Tab>('AES'),[light,setLight]=useState(false),[notice,setNotice]=useState<Notice>(null)
 const [busy,setBusy]=useState(false)
 const [aesMode,setAesMode]=useState<AesMode>('AES-GCM'),[aesBits,setAesBits]=useState<128|192|256>(256),[aesFormat,setAesFormat]=useState<'HEX'|'BASE64'>('BASE64')
 const [aesKey,setAesKey]=useState(''),[aesText,setAesText]=useState(''),[aesCipher,setAesCipher]=useState(''),[aesIv,setAesIv]=useState(''),[aesOut,setAesOut]=useState(''),[aesFileInput,setAesFileInput]=useState<File|null>(null)
 const [shaAlgo,setShaAlgo]=useState<ShaName>('SHA-256'),[shaText,setShaText]=useState(''),[shaOut,setShaOut]=useState(''),[shaExpected,setShaExpected]=useState(''),[shaStatus,setShaStatus]=useState<boolean|null>(null),[shaFileInput,setShaFileInput]=useState<File|null>(null)
 const [rsaBits,setRsaBits]=useState<RsaBits>(2048),[rsaPub,setRsaPub]=useState(''),[rsaPriv,setRsaPriv]=useState(''),[rsaSignPub,setRsaSignPub]=useState(''),[rsaSignPriv,setRsaSignPriv]=useState(''),[rsaText,setRsaText]=useState(''),[rsaCipher,setRsaCipher]=useState(''),[rsaSig,setRsaSig]=useState(''),[rsaVerifyStatus,setRsaVerifyStatus]=useState<boolean|null>(null)
 const [curve,setCurve]=useState<Curve>('P-256'),[eccPub,setEccPub]=useState(''),[eccPriv,setEccPriv]=useState(''),[eccSignPub,setEccSignPub]=useState(''),[eccSignPriv,setEccSignPriv]=useState(''),[eccText,setEccText]=useState(''),[eccPayload,setEccPayload]=useState(''),[eccSig,setEccSig]=useState(''),[eccVerifyStatus,setEccVerifyStatus]=useState<boolean|null>(null)
 const [aesAction,setAesAction]=useState<'encrypt'|'decrypt'>('encrypt')
 const notify=(kind:'ok'|'error',text:string)=>{setNotice({kind,text});window.setTimeout(()=>setNotice(null),4500)}
 async function run(fn:()=>Promise<void>){setBusy(true);try{await fn()}catch(e){notify('error',e instanceof Error?e.message:'Operation failed. Check your input and try again.')}finally{setBusy(false)}}
 const onFile=(setter:(f:File|null)=>void)=>(e:React.ChangeEvent<HTMLInputElement>)=>setter(e.target.files?.[0]??null)
 const reset=()=>{if(!confirm('Clear all fields and generated key material in this workspace?'))return
  if(tab==='AES'){setAesKey('');setAesText('');setAesCipher('');setAesIv('');setAesOut('');setAesFileInput(null)}
  if(tab==='SHA'){setShaText('');setShaOut('');setShaExpected('');setShaStatus(null);setShaFileInput(null)}
  if(tab==='RSA'){setRsaPub('');setRsaPriv('');setRsaSignPub('');setRsaSignPriv('');setRsaText('');setRsaCipher('');setRsaSig('');setRsaVerifyStatus(null)}
  if(tab==='ECC'){setEccPub('');setEccPriv('');setEccSignPub('');setEccSignPriv('');setEccText('');setEccPayload('');setEccSig('');setEccVerifyStatus(null)}
 }
 const copyField=async(v:string)=>{if(!v)return notify('error','There is nothing to copy.');try{await copy(v);notify('ok','Copied to clipboard.')}catch{notify('error','Clipboard access is unavailable. Use HTTPS or localhost.')}}
 const save=(name:string,v:string)=>{if(!v)return notify('error','There is nothing to download.');download(name,v,'text/plain');notify('ok','Download started.')}
 const FilePicker=({file,onFileChange}:{file:File|null;onFileChange:(e:React.ChangeEvent<HTMLInputElement>)=>void})=><label className="filepick"><FileUp size={16}/><span>{file?file.name:'Choose a file'}</span><input type="file" onChange={onFileChange}/></label>
 const Field=({label,children,hint}:{label:string;children:React.ReactNode;hint?:string})=><div className="field"><div className="fieldhead"><label>{label}</label>{hint&&<small>{hint}</small>}</div>{children}</div>
 const Textarea=({value,onChange,placeholder,rows=5}:{value:string;onChange:(v:string)=>void;placeholder:string;rows?:number})=><textarea rows={rows} value={value} onChange={e=>onChange(e.target.value)} placeholder={placeholder} spellCheck={false}/>
 const Select=({value,onChange,options}:{value:string;onChange:(v:any)=>void;options:string[]})=><select value={value} onChange={e=>onChange(e.target.value)}>{options.map(x=><option key={x}>{x}</option>)}</select>
 const Output=({value,label='Output'}:{value:string;label?:string})=><div className="outputbox"><div className="outputhead"><span>{label}</span><div className="actions"><button className="iconbtn" onClick={()=>copyField(value)} title="Copy"><Clipboard size={15}/></button><button className="iconbtn" onClick={()=>save(`${label.toLowerCase().replaceAll(' ','-')}.txt`,value)} title="Download"><ArrowDownToLine size={15}/></button></div></div><pre>{value||'Your result will appear here.'}</pre></div>
 const KeyBox=({label,value,onChange,secret=false}:{label:string;value:string;onChange:(v:string)=>void;secret?:boolean})=><Field label={label} hint={secret?'Keep this private.':'PEM encoded key'}><Textarea value={value} onChange={onChange} placeholder={`Paste ${label.toLowerCase()} here...`} rows={4}/></Field>
 return <div className={light?'app light':'app'}>
  <div className="ambient a1"/><div className="ambient a2"/><div className="gridbg"/>
  <header className="topbar"><button className="brand" onClick={()=>setTab('AES')}><span className="brandmark"><Code2 size={20}/></span><span>CRYPTO<span className="brandaccent">LAB</span><small>CRYPTOGRAPHY WORKSPACE</small></span></button><div className="topright"><span className="status"><i/> LOCAL ENGINE ACTIVE</span><button className="themebtn" onClick={()=>setLight(!light)} title="Toggle theme">{light?<Moon size={17}/>:<Sun size={17}/>}</button></div></header>
  <main className="main">
   <section className="hero"><div className="eyebrow"><span className="pulse"/> SECURE • LOCAL • PRIVATE</div><h1>Cryptography, <em>in action.</em></h1><p>Powerful cryptographic operations in one focused workspace. Your data stays in your browser.</p>
    <div className="heroart" aria-hidden="true"><div className="orbit o1"/><div className="orbit o2"/><div className="orbit o3"/><div className="core"><ShieldCheck size={32}/></div><span className="float f1">AES-256</span><span className="float f2">SHA-512</span><span className="float f3">RSA</span><span className="float f4">ECDH</span></div>
   </section>
   <nav className="tabs">{tabs.map(({id,desc,icon:Icon})=><button key={id} className={tab===id?'tab active':'tab'} onClick={()=>setTab(id)}><Icon size={18}/><span>{id}</span><small>{desc}</small></button>)}</nav>
   <div className="workspacehead"><div><span className="sectionkicker">CRYPTOGRAPHIC MODULE</span><h2>{tab} <span>Workspace</span></h2></div><button className="clearbtn" onClick={reset}><RotateCcw size={14}/> Clear all</button></div>
   <AnimatePresence mode="wait">
   <motion.section key={tab} className="workspace" initial={{opacity:0,y:12}} animate={{opacity:1,y:0}} exit={{opacity:0,y:-8}} transition={{duration:.22}}>
   {tab==='AES'&&<div className="columns">
    <div className="card"><div className="cardtitle"><span className="cardicon cyan"><Lock size={17}/></span><div><h3>Key management</h3><p>Generate or provide an AES secret key.</p></div></div>
     <div className="inlinefields"><Field label="Key size"><Select value={`AES-${aesBits}`} onChange={(v:string)=>setAesBits(Number(v.replace('AES-','')) as 128|192|256)} options={['AES-128','AES-192','AES-256']}/></Field><Field label="Key format"><Select value={aesFormat} onChange={setAesFormat} options={['BASE64','HEX']}/></Field></div>
     <button className="btn secondary full" onClick={()=>run(async()=>{const k=await generateAesKey(aesBits);setAesKey(aesFormat==='HEX'?k.hex:k.base64);notify('ok',`AES-${aesBits} key generated.`)})}><Zap size={16}/> Generate secure key</button>
     <Field label="Secret key"><Textarea value={aesKey} onChange={setAesKey} placeholder="Paste key in selected format..." rows={3}/></Field>
     <div className="miniactions"><button onClick={()=>copyField(aesKey)}><Clipboard size={14}/> Copy key</button><button onClick={()=>save('aes-key.txt',aesKey)}><ArrowDownToLine size={14}/> Download key</button></div>
    </div>
    <div className="card"><div className="cardtitle"><span className="cardicon purple"><Activity size={17}/></span><div><h3>Encryption settings</h3><p>Select an AES mode and operation.</p></div></div>
     <Field label="AES mode"><Select value={aesMode} onChange={setAesMode} options={['AES-GCM','AES-CBC','AES-CTR']}/></Field>
     <div className="segmented"><button className={aesAction==='encrypt'?'selected':''} onClick={()=>setAesAction('encrypt')}><Lock size={14}/> Encrypt</button><button className={aesAction==='decrypt'?'selected':''} onClick={()=>setAesAction('decrypt')}><Unlock size={14}/> Decrypt</button></div>
     <Field label={aesAction==='encrypt'?'Plaintext':'Ciphertext (Base64)'}><Textarea value={aesAction==='encrypt'?aesText:aesCipher} onChange={aesAction==='encrypt'?setAesText:setAesCipher} placeholder={aesAction==='encrypt'?'Enter plaintext...':'Paste Base64 ciphertext...'} rows={5}/></Field>
     {aesAction==='decrypt'&&<Field label="IV / Nonce (Base64)"><input value={aesIv} onChange={e=>setAesIv(e.target.value)} placeholder="Paste IV or nonce..."/></Field>}
     <button className="btn primary full" disabled={busy} onClick={()=>run(async()=>{if(!aesKey.trim())throw Error('Enter an AES key first.');if(aesAction==='encrypt'){const r=await aesEncrypt(new TextEncoder().encode(aesText),aesKey,aesFormat,aesMode);setAesCipher(r.ciphertext);setAesIv(r.iv);setAesOut(`Mode: ${r.mode}\\nKey size: ${r.keyBits}-bit\\nIV / Nonce (Base64): ${r.iv}\\nIV / Nonce (HEX): ${r.ivHex}\\n\\nCiphertext (Base64):\\n${r.ciphertext}\\n\\nCiphertext (HEX):\\n${r.ciphertextHex}`);notify('ok','Encryption completed.')}else{const p=await aesDecrypt(aesCipher,aesKey,aesIv,aesFormat,aesMode);setAesOut(new TextDecoder().decode(p));notify('ok','Decryption completed.')}})}>{busy?'Processing...':aesAction==='encrypt'?'Encrypt message':'Decrypt message'}</button>
     <Output value={aesOut}/>
    </div>
    <div className="card wide"><div className="cardtitle"><span className="cardicon blue"><FileUp size={17}/></span><div><h3>File encryption / decryption</h3><p>Encrypt files into a metadata-wrapped CryptoLab payload, or decrypt a payload back to binary.</p></div></div>
     <div className="fileline"><FilePicker file={aesFileInput} onFileChange={onFile(setAesFileInput)}/><button className="btn secondary" disabled={!aesFileInput||busy} onClick={()=>run(async()=>{if(!aesKey)throw Error('Enter an AES key first.');if(!aesFileInput) return;const blob=await aesFile(aesFileInput,aesKey,aesFormat,aesMode,aesAction,aesIv);download(aesAction==='encrypt'?`${aesFileInput.name}.cryptolab.json`:`decrypted-${aesFileInput.name}`,blob);notify('ok','File operation completed.')})}>{aesAction==='encrypt'?'Encrypt file':'Decrypt payload'}</button></div>
     <p className="hint">Encrypted file payloads are JSON containers with mode, key size, IV and ciphertext. AES-GCM provides authentication; CBC and CTR do not authenticate data.</p>
    </div>
   </div>}
   {tab==='SHA'&&<div className="columns">
    <div className="card"><div className="cardtitle"><span className="cardicon cyan"><Fingerprint size={17}/></span><div><h3>Hash generator</h3><p>Generate a one-way digest from text or a file.</p></div></div>
     <Field label="Hash algorithm"><Select value={shaAlgo} onChange={setShaAlgo} options={['SHA-1','SHA-224','SHA-256','SHA-384','SHA-512']}/></Field>
     <Field label="Input text"><Textarea value={shaText} onChange={setShaText} placeholder="Enter text to hash..." rows={7}/></Field>
     <div className="fileline"><FilePicker file={shaFileInput} onFileChange={onFile(setShaFileInput)}/><span className="hint">Text or binary file</span></div>
     <button className="btn primary full" disabled={busy} onClick={()=>run(async()=>{if(shaFileInput){setShaOut(await hashFile(shaFileInput,shaAlgo));notify('ok',`${shaAlgo} file digest generated.`)}else{if(!shaText)throw Error('Enter text or choose a file.');setShaOut(await hashText(shaText,shaAlgo));notify('ok',`${shaAlgo} digest generated.`)}setShaStatus(null)})}><Fingerprint size={16}/> Generate hash</button>
     <Output value={shaOut} label="Digest (HEX)"/>
    </div>
    <div className="card"><div className="cardtitle"><span className="cardicon purple"><ShieldCheck size={17}/></span><div><h3>Hash verification</h3><p>Compare a newly computed digest with an expected value.</p></div></div>
     <Field label="Original message"><Textarea value={shaText} onChange={setShaText} placeholder="Enter the original message..." rows={5}/></Field>
     <Field label="Expected hash (HEX)"><Textarea value={shaExpected} onChange={setShaExpected} placeholder="Paste expected digest..." rows={3}/></Field>
     <button className="btn secondary full" disabled={busy} onClick={()=>run(async()=>{if(!shaText||!shaExpected.trim())throw Error('Enter the original message and expected hash.');const actual=await hashText(shaText,shaAlgo);const match=actual.toLowerCase()===shaExpected.trim().toLowerCase();setShaOut(actual);setShaStatus(match);notify(match?'ok':'error',match?'MATCH — hashes are identical.':'MISMATCH — hashes differ.')})}>Verify digest</button>
     {shaStatus!==null&&<div className={shaStatus?'resultstatus good':'resultstatus bad'}>{shaStatus?<Check size={17}/>:<Activity size={17}/>} {shaStatus?'MATCH':'MISMATCH'}</div>}
     <div className="noticebox"><strong>Hashing is one-way.</strong><span>SHA does not encrypt data and has no decryption operation. SHA-1 is included for compatibility, not recommended for security-sensitive use.</span></div>
    </div>
   </div>}
   {tab==='RSA'&&<div className="columns">
    <div className="card wide"><div className="cardtitle"><span className="cardicon cyan"><KeyRound size={17}/></span><div><h3>RSA key generation</h3><p>Generate separate RSA-OAEP encryption and RSA-PSS signing key pairs.</p></div></div>
     <div className="inlinefields"><Field label="Modulus length"><Select value={String(rsaBits)} onChange={(v:string)=>setRsaBits(Number(v) as RsaBits)} options={['2048','3072','4096']}/></Field><div className="field"><div className="fieldhead"><label>Key algorithms</label></div><div className="readonly">RSA-OAEP / SHA-256 · RSA-PSS / SHA-256</div></div></div>
     <button className="btn primary" disabled={busy} onClick={()=>run(async()=>{const k=await generateRsa(rsaBits);setRsaPub(k.publicPem);setRsaPriv(k.privatePem);setRsaSignPub(k.signPublicPem);setRsaSignPriv(k.signPrivatePem);notify(`ok`,`RSA-${rsaBits} key pairs generated.`)})}><Zap size={16}/> Generate RSA key pairs</button>
     <div className="keygrid"><KeyBox label="Encryption public key (SPKI)" value={rsaPub} onChange={setRsaPub}/><KeyBox label="Encryption private key (PKCS#8)" value={rsaPriv} onChange={setRsaPriv} secret/><KeyBox label="Signing public key (SPKI)" value={rsaSignPub} onChange={setRsaSignPub}/><KeyBox label="Signing private key (PKCS#8)" value={rsaSignPriv} onChange={setRsaSignPriv} secret/></div>
     <div className="miniactions"><button onClick={()=>save('rsa-encryption-public.pem',rsaPub)}>Download encryption public</button><button onClick={()=>save('rsa-encryption-private.pem',rsaPriv)}>Download encryption private</button><button onClick={()=>save('rsa-signing-public.pem',rsaSignPub)}>Download signing public</button><button onClick={()=>save('rsa-signing-private.pem',rsaSignPriv)}>Download signing private</button></div>
    </div>
    <div className="card"><div className="cardtitle"><span className="cardicon purple"><Lock size={17}/></span><div><h3>RSA encryption</h3><p>RSA-OAEP with SHA-256.</p></div></div>
     <Field label="Plaintext"><Textarea value={rsaText} onChange={setRsaText} placeholder="Enter a short message..." rows={4}/></Field>
     <button className="btn secondary full" disabled={busy} onClick={()=>run(async()=>{if(!rsaPub||!rsaText)throw Error('Provide a public key and message.');setRsaCipher(await rsaEncrypt(rsaText,rsaPub));notify('ok','RSA encryption completed.')})}>Encrypt with public key</button>
     <Field label="Ciphertext (Base64)"><Textarea value={rsaCipher} onChange={setRsaCipher} placeholder="Encrypted output..." rows={4}/></Field>
     <button className="btn secondary full" disabled={busy} onClick={()=>run(async()=>{if(!rsaPriv||!rsaCipher)throw Error('Provide a private key and ciphertext.');setRsaText(await rsaDecrypt(rsaCipher,rsaPriv));notify('ok','RSA decryption completed.')})}>Decrypt with private key</button>
    </div>
    <div className="card"><div className="cardtitle"><span className="cardicon blue"><ShieldCheck size={17}/></span><div><h3>Digital signatures</h3><p>RSA-PSS with SHA-256 and 32-byte salt.</p></div></div>
     <Field label="Message to sign / verify"><Textarea value={rsaText} onChange={setRsaText} placeholder="Enter message..." rows={4}/></Field>
     <button className="btn secondary full" disabled={busy} onClick={()=>run(async()=>{if(!rsaSignPriv||!rsaText)throw Error('Provide a signing private key and message.');setRsaSig(await rsaSign(rsaText,rsaSignPriv));setRsaVerifyStatus(null);notify('ok','Signature generated.')})}>Sign with private key</button>
     <Field label="Signature (Base64)"><Textarea value={rsaSig} onChange={setRsaSig} placeholder="Paste signature..." rows={3}/></Field>
     <button className="btn secondary full" disabled={busy} onClick={()=>run(async()=>{if(!rsaSignPub||!rsaSig)throw Error('Provide a signing public key and signature.');const ok=await rsaVerify(rsaText,rsaSig,rsaSignPub);setRsaVerifyStatus(ok);notify(ok?'ok':'error',ok?'Signature is valid.':'Signature is invalid.')})}>Verify signature</button>
     {rsaVerifyStatus!==null&&<div className={rsaVerifyStatus?'resultstatus good':'resultstatus bad'}>{rsaVerifyStatus?'VALID SIGNATURE':'INVALID SIGNATURE'}</div>}
    </div>
    <div className="card wide noticebox"><strong>RSA size limits</strong><span>RSA-OAEP is for short messages. With SHA-256, maximum plaintext is modulusBytes − 2 × 32 − 2 (e.g. 190 bytes for RSA-2048). Use hybrid encryption for larger data. The generated OAEP and PSS key pairs are separate by design.</span></div>
   </div>}
   {tab==='ECC'&&<div className="columns">
    <div className="card wide"><div className="cardtitle"><span className="cardicon cyan"><ShieldCheck size={17}/></span><div><h3>Elliptic-curve key generation</h3><p>Generate separate ECDH key agreement and ECDSA signing pairs.</p></div></div>
     <div className="inlinefields"><Field label="Curve"><Select value={curve} onChange={setCurve} options={['P-256','P-384','P-521']}/></Field><div className="field"><div className="fieldhead"><label>Algorithms</label></div><div className="readonly">ECDH / HKDF-SHA-256 · ECDSA / SHA-256</div></div></div>
     <button className="btn primary" disabled={busy} onClick={()=>run(async()=>{const k=await generateEcc(curve);setEccPub(k.publicPem);setEccPriv(k.privatePem);setEccSignPub(k.signPublicPem);setEccSignPriv(k.signPrivatePem);notify('ok',`${curve} key pairs generated.`)})}><Zap size={16}/> Generate ECC key pairs</button>
     <div className="keygrid"><KeyBox label="ECDH public key (SPKI)" value={eccPub} onChange={setEccPub}/><KeyBox label="ECDH private key (PKCS#8)" value={eccPriv} onChange={setEccPriv} secret/><KeyBox label="ECDSA public key (SPKI)" value={eccSignPub} onChange={setEccSignPub}/><KeyBox label="ECDSA private key (PKCS#8)" value={eccSignPriv} onChange={setEccSignPriv} secret/></div>
     <div className="miniactions"><button onClick={()=>save('ecdh-public.pem',eccPub)}>Download ECDH public</button><button onClick={()=>save('ecdh-private.pem',eccPriv)}>Download ECDH private</button><button onClick={()=>save('ecdsa-public.pem',eccSignPub)}>Download ECDSA public</button><button onClick={()=>save('ecdsa-private.pem',eccSignPriv)}>Download ECDSA private</button></div>
    </div>
    <div className="card"><div className="cardtitle"><span className="cardicon purple"><Lock size={17}/></span><div><h3>ECIES-style encryption</h3><p>ECDH + HKDF-SHA-256 + AES-256-GCM.</p></div></div>
     <Field label="Plaintext"><Textarea value={eccText} onChange={setEccText} placeholder="Enter message to encrypt..." rows={4}/></Field>
     <button className="btn secondary full" disabled={busy} onClick={()=>run(async()=>{if(!eccPub||!eccText)throw Error('Provide the recipient public key and plaintext.');setEccPayload(await eccEncrypt(eccText,eccPub,curve));notify('ok','ECIES payload created.')})}>Encrypt with recipient public key</button>
     <Field label="Encrypted payload (JSON)"><Textarea value={eccPayload} onChange={setEccPayload} placeholder="Paste complete CryptoLab-ECIES payload..." rows={7}/></Field>
     <button className="btn secondary full" disabled={busy} onClick={()=>run(async()=>{if(!eccPriv||!eccPayload)throw Error('Provide the recipient private key and encrypted payload.');setEccText(await eccDecrypt(eccPayload,eccPriv));notify('ok','ECIES decryption completed.')})}>Decrypt with recipient private key</button>
    </div>
    <div className="card"><div className="cardtitle"><span className="cardicon blue"><Fingerprint size={17}/></span><div><h3>ECDSA digital signatures</h3><p>ECDSA with SHA-256.</p></div></div>
     <Field label="Message to sign / verify"><Textarea value={eccText} onChange={setEccText} placeholder="Enter message..." rows={4}/></Field>
     <button className="btn secondary full" disabled={busy} onClick={()=>run(async()=>{if(!eccSignPriv||!eccText)throw Error('Provide a signing private key and message.');setEccSig(await eccSign(eccText,eccSignPriv,curve));setEccVerifyStatus(null);notify('ok','ECDSA signature generated.')})}>Sign with private key</button>
     <Field label="Signature (Base64)"><Textarea value={eccSig} onChange={setEccSig} placeholder="Paste signature..." rows={3}/></Field>
     <button className="btn secondary full" disabled={busy} onClick={()=>run(async()=>{if(!eccSignPub||!eccSig)throw Error('Provide a signing public key and signature.');const ok=await eccVerify(eccText,eccSig,eccSignPub,curve);setEccVerifyStatus(ok);notify(ok?'ok':'error',ok?'Signature is valid.':'Signature is invalid.')})}>Verify signature</button>
     {eccVerifyStatus!==null&&<div className={eccVerifyStatus?'resultstatus good':'resultstatus bad'}>{eccVerifyStatus?'VALID SIGNATURE':'INVALID SIGNATURE'}</div>}
    </div>
    <div className="card wide noticebox"><strong>ECC encryption model</strong><span>ECC does not directly encrypt arbitrary messages. CryptoLab uses an ephemeral ECDH key pair, HKDF-SHA-256 and AES-256-GCM. The encrypted JSON includes the curve, ephemeral public key, salt, nonce and authenticated ciphertext. Use the matching recipient private key and curve to decrypt.</span></div>
   </div>}
   </motion.section></AnimatePresence>
   <footer><span>CRYPTOLAB <b>v1.0</b></span><span><i/> ALL OPERATIONS RUN LOCALLY IN YOUR BROWSER</span><span>WEB CRYPTO API</span></footer>
  </main>
  <AnimatePresence>{notice&&<motion.div className={`toast ${notice.kind}`} initial={{opacity:0,y:15}} animate={{opacity:1,y:0}} exit={{opacity:0,y:10}}><span>{notice.kind==='ok'?<Check size={17}/>:<Activity size={17}/>}</span>{notice.text}</motion.div>}</AnimatePresence>
  {busy&&<div className="busy"><div className="spinner"/><span>PROCESSING CRYPTOGRAPHIC OPERATION</span></div>}
 </div>
}
export default App
