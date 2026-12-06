# Sample for sf-rb-code (Rails): must be caught on the marked lines.
class AdminController < ApplicationController
  def calc
    @result = eval(params[:formula]) # expect: sf-rb-code
    @user.instance_eval(params[:script]) # expect: sf-rb-code
  end

  def call
    @value = @user.send(params[:field]) # expect: sf-rb-code
    @other = @user.public_send("#{params[:field]}_label") # expect: sf-rb-code
  end

  def build
    klass = params[:type].constantize # expect: sf-rb-code
    model = Object.const_get(params[:model]) # expect: sf-rb-code
    @record = klass.new && model.new
  end

  def preview
    render inline: params[:template] # expect: sf-rb-code
  end

  def letter
    @body = ERB.new(params[:body]).result(binding) # expect: sf-rb-code
  end
end
