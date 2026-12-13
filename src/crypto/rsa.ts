
import {enc,dec,toB64,fromB64,pem,unpem} from './utils'
export type RsaBits=2048|3072|4096
export async function generateRsa(bits:RsaBits) {
 const pair=await crypto.subtle.generateKey({name:'RSA-OAEP',modulusLength:bits,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['encrypt','decrypt'])
 const [pub,priv]=await Promise.all([crypto.subtle.exportKey('spki',pair.publicKey),crypto.subtle.exportKey('pkcs8',pair.privateKey)])
 const signPair=await crypto.subtle.generateKey({name:'RSA-PSS',modulusLength:bits,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify'])
 const [signPub,signPriv]=await Promise.all([crypto.subtle.exportKey('spki',signPair.publicKey),crypto.subtle.exportKey('pkcs8',signPair.privateKey)])
 return {publicPem:pem('PUBLIC KEY',pub),privatePem:pem('PRIVATE KEY',priv),signPublicPem:pem('PUBLIC KEY',signPub),signPrivatePem:pem('PRIVATE KEY',signPriv)}
}
export async function rsaEncrypt(message:string,publicPem:string) {
 const key=await crypto.subtle.importKey('spki',unpem(publicPem),{name:'RSA-OAEP',hash:'SHA-256'},false,['encrypt'])
 const max=Math.floor((key.algorithm as RsaHashedKeyAlgorithm).modulusLength/8)-2*32-2
 const bytes=enc.encode(message); if(bytes.length>max) throw new Error(`Message is too long for this RSA key. Maximum: ${max} UTF-8 bytes. Use hybrid encryption for larger data.`)
 return toB64(await crypto.subtle.encrypt({name:'RSA-OAEP'},key,bytes))
}
export async function rsaDecrypt(cipher:string,privatePem:string) {
 const key=await crypto.subtle.importKey('pkcs8',unpem(privatePem),{name:'RSA-OAEP',hash:'SHA-256'},false,['decrypt'])
 return dec.decode(await crypto.subtle.decrypt({name:'RSA-OAEP'},key,fromB64(cipher)))
}
export async function rsaSign(message:string,privatePem:string) {
 const key=await crypto.subtle.importKey('pkcs8',unpem(privatePem),{name:'RSA-PSS',hash:'SHA-256'},false,['sign'])
 return toB64(await crypto.subtle.sign({name:'RSA-PSS',saltLength:32},key,enc.encode(message)))
}
export async function rsaVerify(message:string,signature:string,publicPem:string) {
 const key=await crypto.subtle.importKey('spki',unpem(publicPem),{name:'RSA-PSS',hash:'SHA-256'},false,['verify'])
 return crypto.subtle.verify({name:'RSA-PSS',saltLength:32},key,fromB64(signature),enc.encode(message))
}
