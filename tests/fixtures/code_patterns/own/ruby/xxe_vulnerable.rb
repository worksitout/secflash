# Sample for own-rb-xxe: Nokogiri told to replace entities, which loads outside files.
require 'nokogiri'

class OrdersController < ApplicationController
  def import
    doc = Nokogiri::XML(request.body.read) { |config| config.noent } # expect: own-rb-xxe
    render json: { id: doc.at('id').text }
  end

  def import_feed
    options = Nokogiri::XML::ParseOptions::NOENT # expect: own-rb-xxe
    render json: Nokogiri::XML(request.body.read, nil, nil, options).to_s
  end
end
