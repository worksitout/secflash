# Sample for own-rb-redos: request data matched against regexes with a repeat inside a repeat.
# Uses: rails. Used by: tests/test_own_rules.py.

class SignupsController < ApplicationController
  NAME = /\A(\w+\s?)+\z/

  def check_email
    email = params[:email]
    pattern = /^([a-zA-Z0-9_\-\.]+)@(([a-zA-Z0-9\-]+\.)+)([a-zA-Z]{2,4})$/
    valid = email =~ pattern # expect: own-rb-redos-nested
    render json: { valid: !valid.nil? }
  end

  def check_name
    render json: { ok: NAME.match?(params[:name].to_s) } # expect: own-rb-redos
  end

  def check_code
    ok = params[:code] =~ /\A([a-z]+[a-z0-9]*)+-\d+\z/ # expect: own-rb-redos
    render json: { ok: !ok.nil? }
  end
end
