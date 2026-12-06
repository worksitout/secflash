# Sample for sf-rb-xss: must stay quiet. The value is escaped first, or the HTML is the app's own.
class ProfilesController < ApplicationController
  def show
    @bio = ERB::Util.html_escape(params[:bio]).html_safe
    @title = "<h1>#{h(params[:title])}</h1>".html_safe
    @clean = sanitize(params[:bio]).html_safe
    @count = "<b>#{params[:count].to_i}</b>".html_safe
    @fixed = "<hr>".html_safe
    @data = params[:filter].to_json.html_safe
  end

  def blocked
    existing = DomainBlock.rule_for(params[:domain])
    flash.now[:alert] = I18n.t('blocks.existing_html', name: existing.domain).html_safe
  end

  def badge
    render html: "<b>#{CGI.escapeHTML(params[:name])}</b>".html_safe
    render plain: params[:name]
    render json: { name: params[:name] }
  end
end
