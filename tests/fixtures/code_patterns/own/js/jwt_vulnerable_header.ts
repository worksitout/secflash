// Sample for the own-js-jwt rules: tokens that vouch for themselves. "none" is let through,
// the signature check is skipped, and the key or the algorithm is read from the token's header.
import { decode } from 'jwt-simple'
import * as jose from 'jose'

function parts (token: string): [any, unknown] {
  const [head, body] = token.split('.')
  return [JSON.parse(atob(head)), JSON.parse(atob(body))]
}

export function readSession (token: string, key: string) {
  const [header, claims] = parts(token)
  if (header.alg === 'none') { // expect: own-js-jwt-none
    return claims
  }
  return decode(token, key, false, header.alg) // expect: own-js-jwt-header
}

export function peek (token: string, key: string) {
  return decode(token, key, true, 'RS256') // expect: own-js-jwt-noverify
}

export async function withEmbeddedKey (token: string) {
  const [header] = parts(token)
  const key = await jose.importJWK(header.jwk) // expect: own-js-jwt-header
  return await jose.jwtVerify(token, key)
}

export async function withKeyFromAnywhere (token: string, http: any) {
  const [header] = parts(token)
  const where = header.jku // expect: own-js-jwt-header
  const key = await jose.importJWK(await http.getJson(where))
  return await jose.jwtVerify(token, key)
}
