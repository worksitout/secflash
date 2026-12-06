# Sample for own-rb-massassign (Sinatra): every field of the record is the visitor's to set.
require 'sinatra'

post '/users' do
  user = User.create(params[:user]) # expect: own-rb-massassign
  user.to_json
end

put '/users/:id' do
  user = User.find(params[:id])
  user.update(params[:user]) # expect: own-rb-massassign
  user.to_json
end
