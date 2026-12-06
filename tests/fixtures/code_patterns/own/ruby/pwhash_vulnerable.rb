# Sample for own-rb-pwhash: a password hashed with MD5 or SHA-1.
require 'digest'

class User
  def password=(plain)
    self.password_hash = Digest::MD5.hexdigest(plain) # expect: own-rb-pwhash
  end

  def check(pwd)
    Digest::SHA1.hexdigest(pwd) == digest # expect: own-rb-pwhash
  end
end
