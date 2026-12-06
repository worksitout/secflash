# Careful counterpart of key_vulnerable.rb: the keys come from the environment or credentials,
# and the constants written here are names, not keys.
Rails.application.config.secret_key_base = ENV.fetch("SECRET_KEY_BASE")
ENCRYPTION_KEY = Rails.application.credentials.encryption_key
API_TOKEN_HEADER = "X-Api-Token-Header"
SESSION_KEY = "_shop_session"
