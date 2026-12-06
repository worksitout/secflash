// Careful version: an unsigned token is refused, the algorithm is fixed, and a key address
// from the token's header is only used when it is on the list.
import { decode } from 'jwt-simple'
import * as jose from 'jose'
import { expressjwt } from 'express-jwt'

const KEY_SERVERS = ['https://login.example.com/keys.json']

function parts (token: string): [any, unknown] {
  const [head, body] = token.split('.')
  return [JSON.parse(atob(head)), JSON.parse(atob(body))]
}

export function readSession (token: string, key: string) {
  const [header] = parts(token)
  if (header.alg === 'none') {
    throw new Error('unsigned token')
  }
  return decode(token, key, false, 'HS256')
}

export async function withListedKeyServer (token: string, http: any) {
  const [header] = parts(token)
  const where = header.jku
  if (!KEY_SERVERS.includes(where)) throw new Error('unknown key server')
  const key = await jose.importJWK(await http.getJson(where))
  return await jose.jwtVerify(token, key, { algorithms: ['RS256'] })
}

export function hasKeyId (token: string) {
  const [header] = parts(token)
  return Boolean(header.kid) && header.alg === 'RS256'
}

export const signedIn = (publicKey: string) => expressjwt({ secret: publicKey, algorithms: ['RS256'] })
export const nobody = () => expressjwt({ secret: '' + Math.random() } as any)
