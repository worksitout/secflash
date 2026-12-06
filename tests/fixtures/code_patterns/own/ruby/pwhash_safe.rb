# Careful version: bcrypt for passwords, MD5 only for a cache key.
require 'bcrypt'
require 'digest'

class User
  def password=(plain)
    self.password_hash = BCrypt::Password.create(plain)
  end

  def avatar_key
    Digest::MD5.hexdigest(email.downcase)
  end
end
