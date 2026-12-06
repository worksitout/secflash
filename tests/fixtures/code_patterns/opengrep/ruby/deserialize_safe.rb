# Sample for sf-rb-deserialize: must stay quiet. Safe loaders, or data that is the app's own.
require "json"
require "yaml"

class ImportController < ApplicationController
  def settings
    @config = YAML.safe_load(params[:config])
    @data = JSON.parse(request.body.read)
    @cached = Marshal.load(Rails.cache.read("report"))
    @seed = YAML.load(File.read(Rails.root.join("config", "seed.yml")))
    @named = YAML.load(File.read(Rails.root.join("config", File.basename(params[:name]))))
  end
end
