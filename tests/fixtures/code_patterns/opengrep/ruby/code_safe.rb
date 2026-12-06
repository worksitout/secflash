# Sample for sf-rb-code: must stay quiet. The method or class is fixed or checked against a list.
class AdminController < ApplicationController
  FIELDS = %w[name email].freeze
  TYPES = { "post" => Post, "page" => Page }.freeze

  def call
    @name = @user.send(:name)
    @label = @user.public_send(:label_for, params[:field])
    field = params[:field]
    @value = @user.public_send(field) if FIELDS.include?(field)
  end

  def build
    klass = TYPES.fetch(params[:type])
    @record = klass.new
    @const = "Post".constantize
  end

  def calc
    @result = eval("1 + 1")
    @template = ERB.new(File.read(Rails.root.join("app/views/letter.erb"))).result(binding)
  end

  def preview
    render inline: "<p>Preview</p>"
    render plain: params[:template]
  end
end
