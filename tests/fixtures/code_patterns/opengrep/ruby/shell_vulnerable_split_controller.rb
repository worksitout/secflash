# Sample for sf-rb-shell, first half of a two-file case (Rails): the parameter is read here and
# handed on. The command runs in shell_vulnerable_split_service.rb, where it must be caught.
require_relative "shell_vulnerable_split_service"

class HostsController < ApplicationController
  def ping
    HostCheck.ping(params[:host])
    head :ok
  end
end
