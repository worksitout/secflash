// Fixture for the code pattern scan (not real code): TLS checks turned off and weak crypto.
// Uses: node:https, node:crypto. Used by: tests/test_code_patterns.py.
import https from 'node:https'
import crypto from 'node:crypto'

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'

export function get(url) {
  return https.get(url, { rejectUnauthorized: false })
}

export function digest(data) {
  return crypto.createHash('md5').update(data).digest('hex')
}

export function encrypt(key, data) {
  return crypto.createCipheriv('aes-128-ecb', key, null).update(data)
}
