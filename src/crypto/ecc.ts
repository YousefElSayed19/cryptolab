
import {enc,dec,toB64,fromB64,pem,unpem,random} from './utils'
export type Curve='P-256'|'P-384'|'P-521'
export async function generateEcc(curve:Curve) {
 const ecdh=await crypto.subtle.generateKey({name:'ECDH',namedCurve:curve},true,['deriveBits'])
 const [pub,priv]=await Promise.all([crypto.subtle.exportKey('spki',ecdh.publicKey),crypto.subtle.exportKey('pkcs8',ecdh.privateKey)])
 const sig=await crypto.subtle.generateKey({name:'ECDSA',namedCurve:curve},true,['sign','verify'])
 const [sp,sv]=await Promise.all([crypto.subtle.exportKey('spki',sig.publicKey),crypto.subtle.exportKey('pkcs8',sig.privateKey)])
 return {publicPem:pem('PUBLIC KEY',pub),privatePem:pem('PRIVATE KEY',priv),signPublicPem:pem('PUBLIC KEY',sp),signPrivatePem:pem('PRIVATE KEY',sv)}
}
async function deriveAes(privateKey:CryptoKey,publicKey:CryptoKey,salt:Uint8Array) {
 const bits=await crypto.subtle.deriveBits({name:'ECDH',public:publicKey},privateKey,256)
 const material=await crypto.subtle.importKey('raw',bits,'HKDF',false,['deriveKey'])
 return crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:enc.encode('CryptoLab ECIES v1')},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])
}
export async function eccEncrypt(message:string,recipientPublicPem:string,curve:Curve) {
 const recipient=await crypto.subtle.importKey('spki',unpem(recipientPublicPem),{name:'ECDH',namedCurve:curve},false,[])
 const ephemeral=await crypto.subtle.generateKey({name:'ECDH',namedCurve:curve},true,['deriveBits'])
 const ephemeralSpki=await crypto.subtle.exportKey('spki',ephemeral.publicKey)
 const salt=random(16),iv=random(12),key=await deriveAes(ephemeral.privateKey,recipient,salt)
 const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv,tagLength:128},key,enc.encode(message))
 return JSON.stringify({format:'CryptoLab-ECIES-v1',curve,ephemeralPublicKey:pem('PUBLIC KEY',ephemeralSpki),salt:toB64(salt),iv:toB64(iv),ciphertext:toB64(ciphertext)},null,2)
}
export async function eccDecrypt(payloadText:string,recipientPrivatePem:string) {
 const p=JSON.parse(payloadText); if(p.format!=='CryptoLab-ECIES-v1') throw new Error('Unsupported ECIES payload.')
 const priv=await crypto.subtle.importKey('pkcs8',unpem(recipientPrivatePem),{name:'ECDH',namedCurve:p.curve},false,['deriveBits'])
 const ephemeral=await crypto.subtle.importKey('spki',unpem(p.ephemeralPublicKey),{name:'ECDH',namedCurve:p.curve},false,[])
 const key=await deriveAes(priv,ephemeral,fromB64(p.salt))
 return dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:fromB64(p.iv),tagLength:128},key,fromB64(p.ciphertext)))
}
export async function eccSign(message:string,privatePem:string,curve:Curve) {
 const key=await crypto.subtle.importKey('pkcs8',unpem(privatePem),{name:'ECDSA',namedCurve:curve},false,['sign'])
 return toB64(await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'},key,enc.encode(message)))
}
export async function eccVerify(message:string,signature:string,publicPem:string,curve:Curve) {
 const key=await crypto.subtle.importKey('spki',unpem(publicPem),{name:'ECDSA',namedCurve:curve},false,['verify'])
 return crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},key,fromB64(signature),enc.encode(message))
}
