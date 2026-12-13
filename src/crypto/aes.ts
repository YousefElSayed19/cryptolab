
import {enc,dec,toB64,fromB64,toHex,fromHex,random} from './utils'
export type AesMode='AES-GCM'|'AES-CBC'|'AES-CTR'
export async function generateAesKey(bits:128|192|256) {
  const k=await crypto.subtle.generateKey({name:'AES-GCM',length:bits},true,['encrypt','decrypt'])
  const raw=await crypto.subtle.exportKey('raw',k)
  return {hex:toHex(raw),base64:toB64(raw)}
}
async function importAes(raw:Uint8Array,mode:AesMode,usage:KeyUsage[]) {
  if(![16,24,32].includes(raw.length)) throw new Error('AES key must be 16, 24, or 32 bytes (128, 192, or 256 bits).')
  return crypto.subtle.importKey('raw',raw,{name:mode},false,usage)
}
export async function aesEncrypt(data:Uint8Array,keyText:string,format:'HEX'|'BASE64',mode:AesMode) {
  const raw=format==='HEX'?fromHex(keyText):fromB64(keyText)
  const key=await importAes(raw,mode,['encrypt'])
  const iv=random(mode==='AES-GCM'?12:16)
  let algorithm: AesGcmParams|AesCbcParams|AesCtrParams
  if(mode==='AES-GCM') algorithm={name:mode,iv,tagLength:128}
  else if(mode==='AES-CBC') algorithm={name:mode,iv}
  else algorithm={name:mode,counter:iv,length:64}
  const ciphertext=await crypto.subtle.encrypt(algorithm,key,data)
  return {ciphertext:toB64(ciphertext),ciphertextHex:toHex(ciphertext),iv:toB64(iv),ivHex:toHex(iv),mode,keyBits:raw.length*8}
}
export async function aesDecrypt(cipherText:string,keyText:string,ivText:string,format:'HEX'|'BASE64',mode:AesMode) {
  const raw=format==='HEX'?fromHex(keyText):fromB64(keyText), iv=fromB64(ivText)
  const ciphertext=fromB64(cipherText)
  const key=await importAes(raw,mode,['decrypt'])
  let algorithm: AesGcmParams|AesCbcParams|AesCtrParams
  if(mode==='AES-GCM') algorithm={name:mode,iv,tagLength:128}
  else if(mode==='AES-CBC') algorithm={name:mode,iv}
  else algorithm={name:mode,counter:iv,length:64}
  return new Uint8Array(await crypto.subtle.decrypt(algorithm,key,ciphertext))
}
export async function aesFile(file:File,keyText:string,format:'HEX'|'BASE64',mode:AesMode,action:'encrypt'|'decrypt',ivText='') {
  if(action==='encrypt') {
    const out=await aesEncrypt(new Uint8Array(await file.arrayBuffer()),keyText,format,mode)
    const payload={format:'CryptoLab-AES-v1',mode,keyBits:out.keyBits,iv:out.iv,ciphertext:out.ciphertext}
    return new Blob([JSON.stringify(payload,null,2)],{type:'application/json'})
  }
  const payload=JSON.parse(await file.text())
  if(payload.format!=='CryptoLab-AES-v1') throw new Error('Unsupported encrypted file format.')
  return new Blob([await aesDecrypt(payload.ciphertext,keyText,payload.iv,format,payload.mode)],{type:'application/octet-stream'})
}
