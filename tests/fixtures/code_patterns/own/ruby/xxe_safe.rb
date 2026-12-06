# Careful version: the default, strict parse with the network off.
require 'nokogiri'

class OrdersController < ApplicationController
  def import
    doc = Nokogiri::XML(request.body.read) { |config| config.strict.nonet }
    render json: { id: doc.at('id').text }
  end
end
