# Careful sample for own-rb-redos: linear regexes on request data, and a nested one only on a
# value the code wrote itself.
# Uses: rails. Used by: tests/test_own_rules.py.

class SignupsController < ApplicationController
  EMAIL = /\A[\w+\-.]+@[a-z\d\-]+\.[a-z.]+\z/i
  WORDS = /\A(\w+\s?)+\z/

  def check_email
    email = params[:email].to_s
    valid = email =~ EMAIL
    render json: { valid: !valid.nil? }
  end

  def check_title
    title = "hello there"
    render json: { ok: WORDS.match?(title), q: params[:q] }
  end
end
