
export const enc = new TextEncoder()
export const dec = new TextDecoder()
export const toB64 = (data: ArrayBuffer | Uint8Array) => {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data)
  let s = ''; for (let i=0;i<bytes.length;i+=0x8000) s += String.fromCharCode(...bytes.subarray(i, i+0x8000))
  return btoa(s)
}
export const fromB64 = (s: string) => Uint8Array.from(atob(s.replace(/\s/g,'')), c=>c.charCodeAt(0))
export const toHex = (data: ArrayBuffer | Uint8Array) => Array.from(data instanceof Uint8Array ? data : new Uint8Array(data), b=>b.toString(16).padStart(2,'0')).join('')
export const fromHex = (s: string) => {
  const v=s.replace(/\s/g,''); if(!/^(?:[0-9a-fA-F]{2})+$/.test(v)) throw new Error('Enter valid even-length hexadecimal data.')
  return Uint8Array.from(v.match(/.{2}/g)!, x=>parseInt(x,16))
}
export const pem = (label:string, data:ArrayBuffer) => `-----BEGIN ${label}-----\n${toB64(data).match(/.{1,64}/g)?.join('\n')}\n-----END ${label}-----`
export const unpem = (value:string) => {
  const m=value.match(/-----BEGIN [^-]+-----([\s\S]*?)-----END [^-]+-----/)
  if(!m) throw new Error('Invalid PEM format.')
  return fromB64(m[1])
}
export const download = (name:string, data:BlobPart, type='application/octet-stream') => {
  const url=URL.createObjectURL(new Blob([data],{type})); const a=document.createElement('a'); a.href=url; a.download=name; a.click(); URL.revokeObjectURL(url)
}
export const copy = async (s:string) => { await navigator.clipboard.writeText(s) }
export const random = (n:number) => crypto.getRandomValues(new Uint8Array(n))
export const equal = (a:Uint8Array,b:Uint8Array) => {
  if(a.length!==b.length) return false
  let d=0; for(let i=0;i<a.length;i++) d |= a[i]^b[i]; return d===0
}
