# Sample for the own-rb-jwt rules: tokens read unchecked, "none" allowed, a short secret.
require 'jwt'

class Tokens
  def self.read(token)
    JWT.decode(token, nil, false) # expect: own-rb-jwt-noverify
  end

  def self.issue(user)
    JWT.encode({ sub: user.id }, 'dev-secret', 'HS256') # expect: own-rb-jwt-secret
  end

  def self.issue_open(user)
    JWT.encode({ sub: user.id }, nil, 'none') # expect: own-rb-jwt-none
  end
end
