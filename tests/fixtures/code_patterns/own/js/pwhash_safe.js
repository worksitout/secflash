// Careful version: a password hasher for passwords, MD5 only for a cache key.
const crypto = require('crypto')
const bcrypt = require('bcrypt')

async function store(user, password) {
  user.hash = await bcrypt.hash(password, 12)
}

function cacheKey(url) {
  return crypto.createHash('md5').update(url).digest('hex')
}

function signed(password, body) {
  return crypto.createHmac('sha1', password).update(body).digest('hex')
}
