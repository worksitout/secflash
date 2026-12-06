# The config of the older careful app: no load_defaults line.
require_relative 'boot'
require 'rails/all'

module Clubhouse
  class Application < Rails::Application
    config.time_zone = 'UTC'
  end
end
