# Sample for own-rb-key: keys written into the app's settings.
Rails.application.config.secret_key_base = "d0c8a6f1b2e94e7a9c3f5b1d8e2a7c64" # expect: own-rb-key

if Rails.env.production?
  ENCRYPTION_KEY = ENV.fetch("ENCRYPTION_KEY")
else
  ENCRYPTION_KEY = "123456789101112123456789101112" # expect: own-rb-key
end
