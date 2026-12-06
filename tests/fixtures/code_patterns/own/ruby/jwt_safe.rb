# Careful version: the signature is checked with a key from the environment.
require 'jwt'

class Tokens
  SECRET = ENV.fetch('JWT_SECRET')

  def self.read(token)
    JWT.decode(token, SECRET, true, algorithm: 'HS256')
  end

  def self.issue(user)
    JWT.encode({ sub: user.id }, SECRET, 'HS256')
  end
end
