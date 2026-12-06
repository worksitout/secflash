# The config of the sample app next to it: no load_defaults line, so Rails does not switch the
# forgery check on by itself.
require_relative 'boot'
require 'rails/all'

module Clubhouse
  class Application < Rails::Application
    config.time_zone = 'UTC'
    config.encoding = 'utf-8'
  end
end
