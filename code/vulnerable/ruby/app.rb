# Deliberately vulnerable. Test data for SAST tools, do not deploy.
require 'sinatra'
require 'sqlite3'
require 'yaml'
require 'open-uri'

SLACK_TOKEN = 'xoxb-000000000000-0000000000000-FAKEFAKEFAKEFAKEFAKEFAKE' # fake token
DB = SQLite3::Database.new('app.db')

get '/user' do
  DB.execute("SELECT * FROM users WHERE name = '#{params[:name]}'").to_s # SQL injection
end

get '/ping' do
  `ping -c 1 #{params[:host]}` # command injection
end

get '/file' do
  File.read(File.join('/srv/files', params[:name])) # path traversal
end

post '/load' do
  Marshal.load(request.body.read).to_s # unsafe deserialization
end

post '/config' do
  YAML.unsafe_load(request.body.read).to_s # unsafe YAML
end

get '/fetch' do
  URI.open(params[:url]).read # SSRF, and command execution via "|cmd" on old Ruby
end

get '/hello' do
  "<h1>Hello #{params[:name]}</h1>" # XSS
end
