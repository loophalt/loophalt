# Fixture: vulnerable Ruby (intentionally insecure — scanner must flag)
require 'open3'
require 'securerandom'
require 'open-uri'
require 'net/http'

name = params[:name] # tainted
User.where("name = '#{name}'") # SQLI005 (tainted interpolation)
User.find_by_sql("SELECT * FROM users WHERE id = #{params[:id]}") # SQLI005 (direct source)
User.where(name: name) # safe: hash conditions are parameterized
User.where("name = ?", name) # safe: placeholder

q = "SELECT * FROM users WHERE name = '#{name}'" # formatted
User.where(q) # SQLI005 (formatted var)

cmd = params[:cmd] # tainted
system(cmd) # CMD005 critical (tainted)
system("ls #{params[:dir]}") # CMD005 (interpolation)
system("ls", "-la") # safe: array form, no shell
system("ls", params[:dir]) # safe: array form, tainted arg is argv
`rm -rf #{params[:path]}` # CMD005 (backticks)
`ls -la` # safe: literal backticks
exec(params[:cmd]) # CMD005
Open3.capture3("convert #{params[:file]} out.png") # CMD005 (Open3)
Open3.capture3("ls", "-la") # safe: array form
%x[echo #{params[:msg]}] # CMD005 (%x)

expr = params[:expr]
eval(expr) # EVAL004 critical
eval("1+1") # safe: literal
instance_eval(params[:code]) # EVAL004

obj = Marshal.load(params[:data]) # DESER003 (tainted)
stored = File.read('data.bin')
obj2 = Marshal.load(stored) # DESER003 (dynamic data, medium)
obj3 = Marshal.load("fixed") # safe: constant
doc = YAML.load(params[:yaml]) # DESER003 (YAML.load)
doc2 = YAML.safe_load(params[:yaml]) # safe: safe_load
doc3 = YAML.load(File.read('config.yml')) # DESER003 (YAML.load dynamic)

token = rand(1_000_000) # RAND005 (weak randomness for token)
otp = rand(100000..999999) # RAND005 (OTP)
safe_token = SecureRandom.hex(32) # safe: SecureRandom

Digest::MD5.hexdigest(password) # CRY001 (MD5 password hash)
Digest::SHA1.hexdigest(password) # CRY002 (SHA-1 password hash)

@user = User.new(params[:user]) # MASS001 (raw params)
@account.update(params[:account]) # MASS001
User.create(params[:user]) # MASS001
user.assign_attributes(params[:user]) # MASS001
attrs = params[:user] # tainted
User.new(attrs) # MASS001 (tainted var)
@user.update_attributes(params[:user]) # MASS001
User.create!(params[:user]) # MASS001 (bang variant)

url = params[:url] # tainted
body = Net::HTTP.get(URI(url)) # SSRF001 (variable-mediated URL)
feed_body = URI.open(params[:feed]).read # SSRF001 (direct source)
resp = HTTParty.get(params[:endpoint]) # SSRF001
RestClient.get(params[:url]) # SSRF001
Faraday.get("https://api.example.com/#{params[:path]}") # SSRF001 (interpolation)
data = open(params[:feed]) # SSRF001 (Kernel#open with open-uri)
Net::HTTP.post(URI(url), "x=1") # SSRF001 (post)

redirect_to params[:return_to] # REDIR001 (direct source)
redirect_to(params[:next]) # REDIR001 (parenthesised)
back = params[:back] # tainted
redirect_to back, notice: "Welcome back" # REDIR001 (tainted var)
redirect_to "/users/#{params[:id]}" # REDIR001 (interpolation)
redirect_to root_path # safe: fixed route helper

API_KEY = "sk-live-9f2k4m7q8w3e5r6t7y2u9i4o6p1" # SEC001 (constant)
payment = { :client_secret => "cs-live-8d7f6g5h4j3k2l1m0n9b" } # SEC001 (hash rocket)
DB_PASSWORD = "s3cr3t-p@ssw0rd-2024" # SEC002
smtp = { password: "s3cr3t-p@ssw0rd-2024" } # SEC002 (symbol key)
SIGNING_KEY = "-----BEGIN RSA PRIVATE KEY-----" # SEC003
aws_key_id = "AKIA4KQ7Z3M8N2P5R6T9" # SEC004
session_token = "Zx9kQ2mV7pL4tR8wB3nF6yH1cJ5dG0sA" # SEC005 (high entropy)
