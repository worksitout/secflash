# The config of the careful app: the framework defaults are loaded.
require_relative 'boot'
require 'rails/all'

module Clubhouse
  class Application < Rails::Application
    config.load_defaults 7.1
    config.time_zone = 'UTC'
  end
end
