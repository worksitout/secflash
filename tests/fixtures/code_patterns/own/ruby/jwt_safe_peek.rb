# Careful version: the token is read unchecked only to find who issued it, then checked with
# that issuer's key.
require 'jwt'

class PartnerTokens
  KEYS = { 'https://partner.example.com' => ENV.fetch('PARTNER_PUBLIC_KEY') }.freeze

  def self.read(token)
    issuer = JWT.decode(token, nil, false).first['iss']
    key = OpenSSL::PKey::RSA.new(KEYS.fetch(issuer))
    JWT.decode(token, key, true, algorithm: 'RS256')
  end
end
