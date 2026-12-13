
import {sha224} from '@noble/hashes/sha2.js'
import {enc,toHex} from './utils'
export type ShaName='SHA-1'|'SHA-224'|'SHA-256'|'SHA-384'|'SHA-512'
export async function hashBytes(data:Uint8Array,algorithm:ShaName) {
  if(algorithm==='SHA-224') return toHex(sha224(data))
  return toHex(await crypto.subtle.digest(algorithm,data))
}
export async function hashText(text:string,algorithm:ShaName) { return hashBytes(enc.encode(text),algorithm) }
export async function hashFile(file:File,algorithm:ShaName) {
  // Web Crypto digest is one-shot; read the file as bytes. Suitable for normal assignment-sized files.
  return hashBytes(new Uint8Array(await file.arrayBuffer()),algorithm)
}
