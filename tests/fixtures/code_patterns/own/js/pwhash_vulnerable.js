// Sample for own-js-pwhash: a password hashed with MD5 or SHA-1.
const crypto = require('crypto')
const md5 = require('md5')

function store(user, password) {
  user.hash = crypto.createHash('md5').update(password).digest('hex') // expect: own-js-pwhash
}

function check(user, pwd) {
  return md5(pwd) === user.hash // expect: own-js-pwhash
}

function legacy(req) {
  return crypto
    .createHash('sha1') // expect: own-js-pwhash
    .update(req.body.password)
    .digest('hex')
}
